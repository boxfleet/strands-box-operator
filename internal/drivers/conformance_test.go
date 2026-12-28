/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package drivers

import (
	"slices"
	"testing"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/boxdriver"
	"github.com/strands-agents/box/operator/internal/driver"
	"github.com/strands-agents/box/operator/internal/kubedriver"
	"github.com/strands-agents/box/operator/internal/modaldriver"
	"github.com/strands-agents/box/operator/internal/openshelldriver"
)

const (
	box       = agentsv1alpha1.DriverStrandsBox
	kube      = agentsv1alpha1.DriverKubernetes
	openshell = agentsv1alpha1.DriverOpenShell
	modal     = agentsv1alpha1.DriverModal

	site = "example.com"
)

type hosts = []agentsv1alpha1.Host
type paths = []agentsv1alpha1.AbsolutePath

// conformance is one rule list and, for each sandbox type, the rules that the type cannot enforce.
// A type that the map does not name enforces every rule of the case. A new sandbox type adds its
// name to sandboxes and to each case that it cannot enforce.
var conformance = []struct {
	name string
	// opens is what a policy of the agent opens before the rules under test.
	opens *agentsv1alpha1.Rules
	rules agentsv1alpha1.Rules
	// native is text in the language of the sandbox type under test.
	native      bool
	notEnforced map[string][]string
}{
	{name: "allow a site by its name", rules: agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Allow: hosts{site}}}},
	{
		name:        "allow a site with a wildcard",
		rules:       agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Allow: hosts{"*.python.org"}}},
		notEnforced: map[string][]string{kube: {"network.allow *.python.org"}},
	},
	{
		name:  "block a site",
		opens: &agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Allow: hosts{site}}},
		rules: agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Block: hosts{site}}},
	},
	{
		name:  "block one name below an allowed wildcard",
		opens: &agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Allow: hosts{"*.python.org"}}},
		rules: agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Block: hosts{"docs.python.org"}}},
		notEnforced: map[string][]string{
			kube:      {"own: network.allow *.python.org"},
			openshell: {"network.block docs.python.org"},
			modal:     {"network.block docs.python.org"},
		},
	},
	{
		name:        "open a folder",
		rules:       agentsv1alpha1.Rules{Files: &agentsv1alpha1.FileRules{Read: paths{"/data"}, Write: paths{"/out"}}},
		notEnforced: map[string][]string{kube: {driver.RuleFiles}, modal: {driver.RuleFiles}},
	},
	{
		name:        "deny a folder below a folder that no rule opens",
		rules:       agentsv1alpha1.Rules{Files: &agentsv1alpha1.FileRules{Deny: paths{"/srv/keys"}}},
		notEnforced: map[string][]string{kube: {driver.RuleFiles}, modal: {driver.RuleFiles}},
	},
	{
		name:  "deny a folder below an open folder",
		opens: &agentsv1alpha1.Rules{Files: &agentsv1alpha1.FileRules{Read: paths{"/data"}}},
		rules: agentsv1alpha1.Rules{Files: &agentsv1alpha1.FileRules{Deny: paths{"/data/keys"}}},
		notEnforced: map[string][]string{
			kube: {"own: " + driver.RuleFiles, driver.RuleFiles}, openshell: {"files.deny /data/keys"}, modal: {"own: " + driver.RuleFiles, driver.RuleFiles},
		},
	},
	{
		name:        "block a program",
		rules:       agentsv1alpha1.Rules{Commands: &agentsv1alpha1.CommandRules{Block: []string{"wget"}}},
		notEnforced: map[string][]string{kube: {driver.RuleCommands}, openshell: {driver.RuleCommands}, modal: {driver.RuleCommands}},
	},
	{
		name:        "text in the language of the sandbox",
		native:      true,
		notEnforced: map[string][]string{kube: {driver.RuleNative}, openshell: {driver.RuleNative}, modal: {driver.RuleNative}},
	},
}

func sandboxes() map[string]driver.Driver {
	return map[string]driver.Driver{
		box:       boxdriver.New("example.com/runtime:test"),
		kube:      kubedriver.FromClass(nil, ""),
		openshell: &openshelldriver.Driver{},
		modal:     &modaldriver.Driver{},
	}
}

// TestConformance holds every sandbox type to one contract: the type enforces a rule, or it names
// the rule as not enforced. No type drops a rule in silence.
func TestConformance(t *testing.T) {
	for name, sandbox := range sandboxes() {
		if sandbox.Name() != name {
			t.Errorf("the driver of %s has the name %s", name, sandbox.Name())
		}
		for _, c := range conformance {
			for _, guard := range []bool{false, true} {
				part := driver.PolicyPart{Name: "policy", Rules: &c.rules, Guard: guard}
				if c.native {
					part.Rules, part.Text = nil, `forbid (principal, action == Box::Action::"shell:exec", resource);`
				}
				parts := []driver.PolicyPart{part}
				if c.opens != nil {
					parts = []driver.PolicyPart{{Name: "own", Rules: c.opens}, part}
				}
				policy := sandbox.Compose(parts)
				var got []string
				for _, miss := range policy.NotEnforced {
					switch {
					case miss.Policy == "own" && !miss.Guard:
						got = append(got, "own: "+miss.Rule)
					case miss.Policy == "policy" && miss.Guard == guard:
						got = append(got, miss.Rule)
					default:
						t.Errorf("%s, %s: the rule %q names the wrong policy or guard: %+v", name, c.name, miss.Rule, miss)
					}
				}
				if !slices.Equal(got, c.notEnforced[name]) {
					t.Errorf("%s, %s (guard %v): not enforced = %v, want %v", name, c.name, guard, got, c.notEnforced[name])
				}
				if policy.Digest != driver.Digest(policy.Text) || len(policy.Parts) != len(parts) {
					t.Errorf("%s, %s: the digest or the parts do not describe the text", name, c.name)
				}
				if again := sandbox.Compose(parts); again.Text != policy.Text {
					t.Errorf("%s, %s: the same rules gave two texts", name, c.name)
				}
			}
		}
	}
}

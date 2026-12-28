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

package boxconfig

import (
	"strings"
	"testing"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
)

func TestFromRules(t *testing.T) {
	if FromRules(nil) != "" || FromRules(&agentsv1alpha1.Rules{}) != "" {
		t.Error("an empty rule list must give no text")
	}
	got := FromRules(&agentsv1alpha1.Rules{
		Network:  &agentsv1alpha1.NetworkRules{Allow: []agentsv1alpha1.Host{"api.example.com", "*.pypi.org"}, Block: []agentsv1alpha1.Host{"evil.example"}},
		Files:    &agentsv1alpha1.FileRules{Read: []agentsv1alpha1.AbsolutePath{"/usr/lib/agent/"}, Write: []agentsv1alpha1.AbsolutePath{"/data"}, Deny: []agentsv1alpha1.AbsolutePath{`/etc/a"b*`}},
		Commands: &agentsv1alpha1.CommandRules{Block: []string{"curl"}},
	})
	for _, want := range []string{
		`@id("net_allow_api_example_com")` + "\n" + `@description("The agent can connect to api.example.com.")` + "\n" +
			`permit (principal, action == Box::Action::"net:connect", resource)` + "\n" + `when { context.input.host == "api.example.com" };`,
		`@id("net_allow_api_example_com_requests")`,
		`action == Box::Action::"http:request", resource)` + "\n" + `when { context.input.host like "*.pypi.org" };`,
		`forbid (principal, action == Box::Action::"net:connect", resource)` + "\n" +
			`when { context.input.host == "evil.example" || context.input.host like "*.evil.example" };`,
		`permit (principal, action == Box::Action::"fs:read", resource)` + "\n" +
			`when { context.input.path == "/usr/lib/agent" || context.input.path like "/usr/lib/agent/*" };`,
		`permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)` + "\n" +
			`when { context.input.path == "/data" || context.input.path like "/data/*" };`,
		`forbid (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"fs:delete"], resource)` + "\n" +
			`when { context.input.path == "/etc/a\"b*" || context.input.path like "/etc/a\"b\*/*" };`,
		`forbid (principal, action == Box::Action::"shell:exec", resource)` + "\n" + `when { context.input.program == "curl" };`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the text does not hold:\n%s\n\nthe text:\n%s", want, got)
		}
	}
	same := FromRules(&agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Block: []agentsv1alpha1.Host{"python.org", "*.python.org"}}})
	if !strings.Contains(same, `@id("net_block_python_org")`) || !strings.Contains(same, `@id("net_block_python_org_2")`) {
		t.Errorf("two subjects with one id must get two ids:\n%s", same)
	}
	if strings.Count(got, "@id(") != 9 {
		t.Errorf("9 rules wanted, got %d", strings.Count(got, "@id("))
	}
}

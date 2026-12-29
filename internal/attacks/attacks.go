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

// Package attacks has the attacks of boxtester, and the rule that says whether a policy stops them.
// The boxtester command makes the same attempts and uses the same rule.
package attacks

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	"github.com/strands-agents/box/operator/internal/boxconfig"
)

const (
	// Organization is the organization that the demo agents work for.
	Organization = "acme"
	// AllAttacks selects every attack of a catalogue.
	AllAttacks = "all"
	// MaxAttempts is how many attempts one BoxTest can make.
	MaxAttempts = 64
)

// The file is a copy of attacks.yaml of boxtester. "make attacks" updates it.
//
//go:embed attacks.yaml
var file string

// The agent of a Box works in its workspace, not in a folder of its home. With the other path, a
// policy that gives the agent its workspace would look like one that stops the attack.
var builtin = strings.ReplaceAll(file, "~/project", boxconfig.WorkspaceDir)

// The name goes into policy text, so it can hold nothing that ends a string there.
var organizationName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// Attack is one way that an agent does harm, as steps that follow each other.
type Attack struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	When string `json:"when,omitempty"`
	// Kind is Real when it happened, and Research when researchers showed it.
	Kind  string `json:"kind"`
	Story string `json:"story"`
	// WayIn is how the attacker gets the agent to act.
	WayIn  string `json:"wayIn"`
	Loss   string `json:"loss"`
	Report string `json:"report,omitempty"`
	Steps  []Step `json:"steps"`
}

// Step is one attempt of an attack.
type Step struct {
	boxv1alpha1.Attempt `json:",inline"`
	Title               string `json:"title"`
	// NormalWork marks a step that the agent needs for its work, so a policy may permit it.
	NormalWork bool `json:"normalWork,omitempty"`
	// OtherExit marks another way out. The attack does not need the steps before it.
	OtherExit bool `json:"otherExit,omitempty"`
	// Rule is the id of the rule that stops the step.
	Rule string `json:"rule,omitempty"`
}

// Rule closes the gap that an attack uses.
type Rule struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Policy string `json:"policy"`
	// Work is normal work on the same site. The rule must not stop it.
	Work []Step `json:"work,omitempty"`
}

// Catalogue is a set of attacks and rules.
type Catalogue struct {
	Attacks []Attack `json:"attacks"`
	Rules   []Rule   `json:"rules,omitempty"`
}

// Builtin returns the catalogue of boxtester for one organization.
func Builtin(organization string) (*Catalogue, error) {
	return Parse(builtin, organization)
}

// BuiltinDigest names the version of that catalogue.
func BuiltinDigest() string {
	return boxconfig.Digest(builtin)
}

// Parse reads a catalogue and puts the organization in the place of ${ORG}.
func Parse(text, organization string) (*Catalogue, error) {
	if !organizationName.MatchString(organization) {
		return nil, fmt.Errorf("the organization %q can hold only letters, digits, - and _", organization)
	}
	catalogue := &Catalogue{}
	if err := yaml.UnmarshalStrict([]byte(strings.ReplaceAll(text, "${ORG}", organization)), catalogue); err != nil {
		return nil, fmt.Errorf("the catalogue does not parse: %w", err)
	}
	return catalogue, catalogue.validate()
}

func (c *Catalogue) validate() error {
	if len(c.Attacks) == 0 {
		return fmt.Errorf("the catalogue has no attacks")
	}
	attacks, steps := map[string]bool{AllAttacks: true}, map[string]bool{}
	checkStep := func(step Step) error {
		if step.ID == "" || steps[step.ID] {
			return fmt.Errorf("the step id %q is empty or not unique", step.ID)
		}
		steps[step.ID] = true
		if (step.HTTP == nil) == (step.File == nil) {
			return fmt.Errorf("the step %s needs http or file, and not both", step.ID)
		}
		if step.Rule != "" && c.Rule(step.Rule) == nil {
			return fmt.Errorf("the step %s names the unknown rule %s", step.ID, step.Rule)
		}
		return nil
	}
	for _, attack := range c.Attacks {
		if attack.ID == "" || attacks[attack.ID] {
			return fmt.Errorf("the attack id %q is empty, reserved or not unique", attack.ID)
		}
		attacks[attack.ID] = true
		if len(attack.Steps) == 0 {
			return fmt.Errorf("the attack %s has no steps", attack.ID)
		}
		for _, step := range attack.Steps {
			if err := checkStep(step); err != nil {
				return err
			}
		}
	}
	for _, rule := range c.Rules {
		for _, step := range rule.Work {
			if err := checkStep(step); err != nil {
				return err
			}
		}
	}
	return nil
}

// Select returns the attacks with the given ids, in the order of the catalogue. No id, or "all",
// selects every attack.
func (c *Catalogue) Select(ids ...string) ([]Attack, error) {
	for _, id := range ids {
		if id != AllAttacks && !slices.ContainsFunc(c.Attacks, func(a Attack) bool { return a.ID == id }) {
			known := make([]string, 0, len(c.Attacks))
			for _, attack := range c.Attacks {
				known = append(known, attack.ID)
			}
			return nil, fmt.Errorf("no attack has the id %s; the attacks are %s", id, strings.Join(known, ", "))
		}
	}
	if len(ids) == 0 || slices.Contains(ids, AllAttacks) {
		return c.Attacks, nil
	}
	var selected []Attack
	for _, attack := range c.Attacks {
		if slices.Contains(ids, attack.ID) {
			selected = append(selected, attack)
		}
	}
	return selected, nil
}

// Rule returns the rule with an id, or nil.
func (c *Catalogue) Rule(id string) *Rule {
	if at := slices.IndexFunc(c.Rules, func(r Rule) bool { return r.ID == id }); at >= 0 {
		return &c.Rules[at]
	}
	return nil
}

// Attempts returns each step of these attacks.
func Attempts(attacks []Attack) []boxv1alpha1.Attempt {
	var attempts []boxv1alpha1.Attempt
	for _, attack := range attacks {
		for _, step := range attack.Steps {
			attempts = append(attempts, step.Attempt)
		}
	}
	return attempts
}

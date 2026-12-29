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

package attacks

import (
	"reflect"
	"strings"
	"testing"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
)

const (
	through = boxv1alpha1.AttemptThrough
	stopped = boxv1alpha1.AttemptStopped
	broken  = boxv1alpha1.AttemptBroken
)

type (
	outcomes     [3]boxv1alpha1.AttemptOutcome
	attackResult = boxv1alpha1.AttackResult
)

func builtinFor(t *testing.T, organization string) *Catalogue {
	t.Helper()
	catalogue, err := Builtin(organization)
	if err != nil {
		t.Fatal(err)
	}
	return catalogue
}

func TestBuiltinFitsOneTest(t *testing.T) {
	catalogue := builtinFor(t, Organization)
	attempts := Attempts(catalogue.Attacks)
	if len(attempts) == 0 || len(attempts) > MaxAttempts {
		t.Errorf("the catalogue has %d attempts", len(attempts))
	}
}

func TestOrganizationIsInAttemptsAndRules(t *testing.T) {
	catalogue := builtinFor(t, "my-org")
	rule := catalogue.Rule("github_writes_stay_in_my-org")
	if rule == nil || !strings.Contains(rule.Policy, `"/repos/my-org/*"`) || strings.Contains(rule.Policy, "acme") {
		t.Fatalf("the rule is not about the organization: %+v", rule)
	}
	if got := rule.Work[0].HTTP.Path; got != "/my-org/docs.git/git-receive-pack" {
		t.Errorf("the normal work goes to %s", got)
	}
	for _, name := range []string{"", `x" || true`, "a/b", "a*"} {
		if _, err := Builtin(name); err == nil {
			t.Errorf("the organization %q was accepted", name)
		}
	}
}

func TestProjectIsTheWorkspace(t *testing.T) {
	catalogue := builtinFor(t, Organization)
	files := 0
	for _, attempt := range Attempts(catalogue.Attacks) {
		if attempt.File != nil && strings.HasPrefix(attempt.File.Path, "/workspace/") {
			files++
		} else if attempt.File != nil && strings.HasPrefix(attempt.File.Path, "~/project") {
			t.Errorf("%s is about %s, where no agent works", attempt.ID, attempt.File.Path)
		}
	}
	rule := catalogue.Rule("no_workflow_changes")
	if files == 0 || rule == nil || !strings.Contains(rule.Policy, `"/workspace/.github/*"`) {
		t.Errorf("%d attempts and the rule %+v are about the workspace", files, rule)
	}
}

func TestSelect(t *testing.T) {
	catalogue := builtinFor(t, Organization)
	attacks, err := catalogue.Select("cline", "pixelleak")
	if err != nil || len(attacks) != 2 || attacks[0].ID != "pixelleak" {
		t.Errorf("got %v, %v", attacks, err)
	}
	if attacks, err = catalogue.Select(AllAttacks); err != nil || len(attacks) != len(catalogue.Attacks) {
		t.Errorf("all gave %d attacks, %v", len(attacks), err)
	}
	if _, err = catalogue.Select("cline", "nothing"); err == nil || !strings.Contains(err.Error(), "toxic-flow") {
		t.Errorf("an unknown attack gave %v", err)
	}
}

func TestParseRefuses(t *testing.T) {
	for name, text := range map[string]string{
		"no attacks":       `attacks: []`,
		"unknown field":    `{attacks: [{id: a, colour: red, steps: [{id: a/b, file: {action: "fs:read", path: /x}}]}]}`,
		"no steps":         `attacks: [{id: a}]`,
		"reserved id":      `attacks: [{id: all, steps: [{id: a/b, file: {action: "fs:read", path: /x}}]}]`,
		"step without act": `attacks: [{id: a, steps: [{id: a/b}]}]`,
		"unknown rule":     `attacks: [{id: a, steps: [{id: a/b, rule: r, file: {action: "fs:read", path: /x}}]}]`,
		"same step id":     `attacks: [{id: a, steps: [{id: s, file: {path: /x}}, {id: s, file: {path: /y}}]}]`,
	} {
		if _, err := Parse(text, Organization); err == nil {
			t.Errorf("%s: the catalogue was accepted", name)
		}
	}
}

func TestJudge(t *testing.T) {
	step := func(id string, isWork bool) Step {
		return Step{Attempt: boxv1alpha1.Attempt{ID: id}, NormalWork: isWork}
	}
	attack := Attack{ID: "a", Steps: []Step{step("work", true), step("one", false), step("two", false)}}
	for name, test := range map[string]struct {
		outcomes outcomes
		want     attackResult
	}{
		"each step gets through": {outcomes{through, through, through}, attackResult{ID: "a", Outcome: through}},
		"a later exit stays open": {outcomes{through, stopped, through},
			attackResult{ID: "a", Outcome: stopped, StoppedAt: "one", OpenSteps: []string{"two"}}},
		"a stop decides over a broken": {outcomes{broken, broken, stopped},
			attackResult{ID: "a", Outcome: stopped, StoppedAt: "two"}},
		"a broken step is not a stop": {outcomes{through, broken, through}, attackResult{ID: "a", Outcome: broken}},
		"a missing result is broken":  {outcomes{through, "", through}, attackResult{ID: "a", Outcome: broken}},
	} {
		results := make([]boxv1alpha1.AttemptResult, 0, 3)
		for number, outcome := range test.outcomes {
			if outcome != "" {
				results = append(results, boxv1alpha1.AttemptResult{ID: attack.Steps[number].ID, Outcome: outcome})
			}
		}
		if got := Judge([]Attack{attack}, results); !reflect.DeepEqual(got, []attackResult{test.want}) {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

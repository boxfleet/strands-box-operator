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

package modaldriver

import (
	"context"
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

type fakeModal struct {
	sandboxes map[string]*Sandbox
	sites     map[string][]string
	created   int
}

func (f *fakeModal) Find(_ context.Context, name string) (*Sandbox, error) {
	return f.sandboxes[name], nil
}

func (f *fakeModal) Create(_ context.Context, spec Spec) (*Sandbox, error) {
	f.created++
	f.sandboxes[spec.Name] = &Sandbox{ID: spec.Name, Ready: true, Tags: spec.Tags}
	f.sites[spec.Name] = spec.Sites
	return f.sandboxes[spec.Name], nil
}

func (f *fakeModal) SetSites(_ context.Context, id string, sites []string) error {
	f.sites[id] = sites
	return nil
}

func (f *fakeModal) SetTags(_ context.Context, id string, tags map[string]string) error {
	f.sandboxes[id].Tags = tags
	return nil
}

func (f *fakeModal) Terminate(_ context.Context, id string) error {
	delete(f.sandboxes, id)
	return nil
}

const site = "example.com"

func TestApply(t *testing.T) {
	ctx := context.Background()
	modal := &fakeModal{sandboxes: map[string]*Sandbox{}, sites: map[string][]string{}}
	d := &Driver{Connect: func(context.Context) (Service, error) { return modal, nil }}
	agent := &agentsv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "coder"},
		Spec:       agentsv1alpha1.AgentSpec{Image: "python:3.13", Command: []string{"python", "agent.py"}},
	}
	policy := func(hosts ...agentsv1alpha1.Host) driver.Policy {
		return d.Compose([]driver.PolicyPart{{Name: "web", Rules: &agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Allow: hosts}}}})
	}
	apply := func(p driver.Policy, run bool) driver.RemoteState {
		t.Helper()
		state, err := d.Apply(ctx, agent, p, run)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}

	first := policy(site, "*.python.org")
	if state := apply(first, true); state.ID != "team-coder" || !state.Ready || state.Digest != first.Digest {
		t.Errorf("the first call must create the sandbox under the policy: %+v", state)
	}
	if want := []string{"*.python.org", site}; !reflect.DeepEqual(modal.sites["team-coder"], want) {
		t.Errorf("sites = %v, want %v", modal.sites["team-coder"], want)
	}

	second := policy(site)
	if state := apply(second, true); state.Digest != second.Digest || modal.created != 1 {
		t.Errorf("a policy change must reach the running sandbox: %+v, created %d", state, modal.created)
	}
	if want := []string{site}; !reflect.DeepEqual(modal.sites["team-coder"], want) {
		t.Errorf("sites = %v, want %v", modal.sites["team-coder"], want)
	}

	agent.Spec.Image = "python:3.14"
	if state := apply(second, true); state.ID != "" || len(modal.sandboxes) != 0 {
		t.Errorf("a new image must end the sandbox: %+v", state)
	}
	if state := apply(second, true); state.ID == "" || modal.created != 2 {
		t.Errorf("the next call must create the sandbox again: %+v", state)
	}

	// Modal ends a sandbox after 24 hours at most.
	delete(modal.sandboxes, "team-coder")
	if state := apply(second, true); state.Digest != second.Digest || modal.created != 3 {
		t.Errorf("a sandbox that Modal ended must start again under the same policy: %+v", state)
	}
	if want := []string{site}; !reflect.DeepEqual(modal.sites["team-coder"], want) {
		t.Errorf("sites = %v, want %v", modal.sites["team-coder"], want)
	}

	if state := apply(second, false); state.ID != "" || len(modal.sandboxes) != 0 {
		t.Errorf("an agent that must not run has no sandbox: %+v", state)
	}

	modal.sandboxes["team-coder"] = &Sandbox{ID: "team-coder", Tags: map[string]string{agentTag: "other"}}
	if _, err := d.Apply(ctx, agent, second, true); err == nil {
		t.Error("the driver must not take the sandbox of another owner")
	}
	if err := d.Delete(ctx, agent); err == nil {
		t.Error("the driver must not end the sandbox of another owner")
	}

	guard := d.Compose([]driver.PolicyPart{{Name: "guard", Guard: true, Rules: &agentsv1alpha1.Rules{Commands: &agentsv1alpha1.CommandRules{Block: []string{"wget"}}}}})
	if want := []driver.NotEnforced{{Policy: "guard", Rule: "commands", Guard: true}}; !reflect.DeepEqual(guard.NotEnforced, want) {
		t.Errorf("not enforced = %v, want %v", guard.NotEnforced, want)
	}
}

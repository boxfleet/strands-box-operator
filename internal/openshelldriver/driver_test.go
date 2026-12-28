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

package openshelldriver

import (
	"context"
	"testing"

	v1 "github.com/ai-openshell/sdk-go/openshell/v1"
	"github.com/ai-openshell/sdk-go/openshell/v1/fake"
	"github.com/ai-openshell/sdk-go/openshell/v1/types"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

// gateway is the fake gateway of the SDK with the policy calls that the fake does not have.
type gateway struct {
	*fake.Client
	policy  *types.SandboxPolicy
	status  types.PolicyLoadStatus
	updates int
}

type policyCalls struct {
	v1.PolicyInterface
	g *gateway
}

func (p policyCalls) GetStatus(context.Context, string, string, ...types.GetStatusOption) (*types.PolicyStatusResult, error) {
	return &types.PolicyStatusResult{Revision: types.SandboxPolicyRevision{Policy: p.g.policy, Status: p.g.status}}, nil
}

type configCalls struct {
	v1.ConfigInterface
	g *gateway
}

func (c configCalls) Update(_ context.Context, _ string, update *types.ConfigUpdate) (*types.ConfigUpdateResult, error) {
	c.g.policy = update.Policy
	c.g.updates++
	return &types.ConfigUpdateResult{}, nil
}

func (g *gateway) Policy() v1.PolicyInterface { return policyCalls{g: g} }
func (g *gateway) Config() v1.ConfigInterface { return configCalls{g: g} }

func TestApply(t *testing.T) {
	ctx := context.Background()
	g := &gateway{Client: fake.NewClient(), status: types.PolicyLoadStatusLoaded}
	d := &Driver{Client: g, Workspace: defaultWorkspace}
	agent := &agentsv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "coder"},
		Spec:       agentsv1alpha1.AgentSpec{Image: "ubuntu:24.04", Command: []string{"/bin/agent"}},
	}
	policy := func(hosts ...agentsv1alpha1.Host) driver.Policy {
		return d.Compose([]driver.PolicyPart{{Name: "web", Rules: &agentsv1alpha1.Rules{
			Network: &agentsv1alpha1.NetworkRules{Allow: hosts},
			Files:   &agentsv1alpha1.FileRules{Write: []agentsv1alpha1.AbsolutePath{"/out"}},
		}}})
	}
	apply := func(p driver.Policy, run bool) driver.RemoteState {
		t.Helper()
		state, err := d.Apply(ctx, agent, p, run)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	stored := func() *types.Sandbox {
		sandbox, err := g.Sandboxes().Get(ctx, defaultWorkspace, sandboxName(agent))
		if v1.IsNotFound(err) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return sandbox
	}

	first := policy("example.com", "*.python.org")
	if state := apply(first, true); state.Digest != "" {
		t.Errorf("the first call must create the sandbox and report no loaded policy: %+v", state)
	}
	created := stored()
	if created == nil || created.Spec.Template.Image != "ubuntu:24.04" || created.Labels[agentLabel] != "coder" {
		t.Fatalf("the sandbox is not the sandbox of the agent: %+v", created)
	}
	if files := created.Spec.Policy.Filesystem; files == nil || files.ReadWrite[len(files.ReadWrite)-1] != "/out" {
		t.Errorf("the sandbox must open /out for writes: %+v", files)
	}
	if !opens(created.Spec.Policy, []string{"*.python.org", "example.com"}) {
		t.Errorf("the sandbox must open the two sites: %+v", created.Spec.Policy.NetworkPolicies)
	}

	g.policy = created.Spec.Policy
	if state := apply(first, true); state.Digest != first.Digest || g.updates != 0 {
		t.Errorf("a loaded policy with the same sites is the policy of the operator: %+v", state)
	}

	g.policy.NetworkPolicies["added-in-the-gateway"] = types.NetworkPolicyRule{}
	if state := apply(first, true); state.Digest != "" || g.updates != 1 || !opens(g.policy, []string{"*.python.org", "example.com"}) {
		t.Errorf("the operator must remove a rule that it did not write: %+v, updates %d", state, g.updates)
	}

	second := policy("example.com")
	if state := apply(second, true); state.Digest != "" || g.updates != 2 || !opens(g.policy, []string{"example.com"}) {
		t.Errorf("a policy change must go to the gateway: %+v, updates %d", state, g.updates)
	}
	g.status = types.PolicyLoadStatusFailed
	if state := apply(second, true); state.Digest != "" || state.Message == "" {
		t.Errorf("a refused policy is not loaded: %+v", state)
	}
	g.status = types.PolicyLoadStatusLoaded

	agent.Spec.Image = "ubuntu:26.04"
	apply(second, true)
	if stored() != nil {
		t.Error("a new image must remove the sandbox")
	}
	apply(second, true)
	if again := stored(); again == nil || again.Spec.Template.Image != "ubuntu:26.04" {
		t.Errorf("the next call must create the sandbox with the new image: %+v", again)
	}

	if state := apply(second, false); state.ID != "" || stored() != nil {
		t.Errorf("an agent that must not run has no sandbox: %+v", state)
	}

	g.AddSandbox(defaultWorkspace, &types.Sandbox{Name: sandboxName(agent), Labels: map[string]string{agentLabel: "other"}})
	if _, err := d.Apply(ctx, agent, second, true); err == nil {
		t.Error("the driver must not take the sandbox of another owner")
	}
	if err := d.Delete(ctx, agent); err == nil {
		t.Error("the driver must not remove the sandbox of another owner")
	}
}

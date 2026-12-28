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

package kubedriver

import (
	"context"
	"net"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

func TestPlan(t *testing.T) {
	d := FromClass(&agentsv1alpha1.KubernetesSettings{Workload: agentsv1alpha1.WorkloadSandbox, RuntimeClassName: "gvisor"}, "example.com/runtime:1")
	d.Resolve = func(_ context.Context, host string) ([]string, error) {
		if host == "gone.example" {
			return nil, &net.DNSError{IsNotFound: true}
		}
		return []string{"203.0.113.7", "2001:db8::7", "203.0.113.7"}, nil
	}
	agent := &agentsv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "coder"},
		Spec:       agentsv1alpha1.AgentSpec{Image: "python:3.13", Command: []string{"python"}},
	}
	policy := d.Compose([]driver.PolicyPart{{Name: "web", Rules: &agentsv1alpha1.Rules{
		Network: &agentsv1alpha1.NetworkRules{Allow: []agentsv1alpha1.Host{"example.com", "gone.example"}},
	}}})
	plan, err := d.Plan(agent, policy, "coder-box")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Workload != driver.WorkloadSandbox || *plan.Pod.RuntimeClassName != "gvisor" {
		t.Errorf("the plan does not follow the class: %s, %v", plan.Workload, plan.Pod.RuntimeClassName)
	}
	egress := *plan.Egress
	if len(egress) != 2 || len(egress[0].Ports) != 2 {
		t.Fatalf("the agent must reach the DNS of the cluster and the sites, and no other destination: %+v", egress)
	}
	blocks := make([]string, 0, len(egress[1].To))
	for _, peer := range egress[1].To {
		blocks = append(blocks, peer.IPBlock.CIDR)
	}
	if len(blocks) != 2 || blocks[0] != "2001:db8::7/128" || blocks[1] != "203.0.113.7/32" {
		t.Errorf("addresses = %v", blocks)
	}
	gate := plan.Pod.InitContainers
	if len(gate) != 1 || gate[0].Image != "example.com/runtime:1" || !slices.Contains(gate[0].Command, "wait-closed") {
		t.Errorf("the agent must start after the cluster enforces the NetworkPolicy: %+v", gate)
	}
	container := plan.Pod.Containers[0].SecurityContext
	if *container.AllowPrivilegeEscalation || *container.Privileged || !*plan.Pod.SecurityContext.RunAsNonRoot {
		t.Error("the pod must not be privileged")
	}

	addresses := map[string][]string{"www.python.org": {"151.101.0.223", "151.101.64.223"}, "pypi.org": {"151.101.0.223"}}
	d.Resolve = func(_ context.Context, host string) ([]string, error) { return addresses[host], nil }
	cidrs := func(parts ...driver.PolicyPart) []string {
		t.Helper()
		plan, err := d.Plan(agent, d.Compose(parts), "coder-box")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, rule := range (*plan.Egress)[1:] {
			for _, peer := range rule.To {
				out = append(out, peer.IPBlock.CIDR)
			}
		}
		return out
	}
	python := driver.PolicyPart{Name: "web", Rules: &agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Allow: []agentsv1alpha1.Host{"www.python.org"}}}}
	noPypi := driver.PolicyPart{Name: "guard", Guard: true, Rules: &agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Block: []agentsv1alpha1.Host{"pypi.org"}}}}
	if got := cidrs(python, noPypi); len(got) != 1 || got[0] != "151.101.64.223/32" {
		t.Errorf("an open site must lose the address that it shares with a blocked name: %v", got)
	}
	addresses["www.python.org"] = []string{"198.51.100.9"}
	if got := cidrs(python, noPypi); len(got) != 1 || got[0] != "198.51.100.9/32" {
		t.Errorf("the next plan must follow the new addresses of a site: %v", got)
	}

	closed, err := d.Plan(agent, d.Compose(nil), "coder-box")
	if err != nil {
		t.Fatal(err)
	}
	if len(*closed.Egress) != 1 {
		t.Errorf("an agent with no policy reaches the DNS only: %+v", *closed.Egress)
	}
}

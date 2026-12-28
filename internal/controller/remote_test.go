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

package controller

import (
	"context"
	"errors"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

// hostedService plays a sandbox service outside the cluster. It opens sites and knows no program.
type hostedService struct {
	mu        sync.Mutex
	sandboxes map[string]string
	// down is true while the service refuses each call.
	down bool
}

var errDown = errors.New("the service is down")

func (h *hostedService) setDown(down bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.down = down
}

var hosted = &hostedService{sandboxes: map[string]string{}}

func (h *hostedService) Name() string { return agentsv1alpha1.DriverModal }

func (h *hostedService) Compose(parts []driver.PolicyPart) driver.Policy {
	return driver.ComposeAllowList(parts, driver.AllowListSupport{Wildcards: true})
}

func (h *hostedService) Apply(_ context.Context, agent *agentsv1alpha1.Agent, policy driver.Policy, run bool) (driver.RemoteState, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := agent.Namespace + "/" + agent.Name
	if h.down {
		return driver.RemoteState{}, errDown
	}
	if !run {
		delete(h.sandboxes, key)
		return driver.RemoteState{}, nil
	}
	h.sandboxes[key] = policy.Text
	return driver.RemoteState{ID: "sb-" + agent.Name, Ready: true, Digest: policy.Digest}, nil
}

func (h *hostedService) Delete(_ context.Context, agent *agentsv1alpha1.Agent) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.down {
		return errDown
	}
	delete(h.sandboxes, agent.Namespace+"/"+agent.Name)
	return nil
}

func (h *hostedService) policyOf(agent *agentsv1alpha1.Agent) func() string {
	return func() string {
		h.mu.Lock()
		defer h.mu.Unlock()
		policy, found := h.sandboxes[agent.Namespace+"/"+agent.Name]
		if !found {
			return "no sandbox"
		}
		return policy
	}
}

var _ = Describe("Agent in a hosted sandbox service", func() {
	It("runs the agent in the service, sends each policy change, and removes the sandbox with the agent", func() {
		namespace := newNamespace()
		class := &agentsv1alpha1.SandboxClass{
			ObjectMeta: metav1.ObjectMeta{Name: "hosted-" + namespace},
			Spec: agentsv1alpha1.SandboxClassSpec{Driver: agentsv1alpha1.DriverModal, Modal: &agentsv1alpha1.ModalSettings{
				App: agentsNamespace, TokenSecretRef: agentsv1alpha1.SecretReference{Namespace: namespace, Name: "modal"},
			}},
		}
		Expect(k8sClient.Create(ctx, class)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, class) })
		newAgentPolicy("sites-"+namespace, agentsv1alpha1.AgentPolicySpec{
			Rules: &agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Allow: []agentsv1alpha1.Host{"example.com", "pypi.org"}}},
		})
		agent := newAgent(namespace, class.Name, "sites-"+namespace)

		Eventually(agentReady(agent)).Should(Equal("True/" + agentsv1alpha1.AgentReasonRunning))
		Expect(hosted.policyOf(agent)()).To(Equal(`{"allow":["example.com","pypi.org"]}`))
		running := agentNow(agent)
		Expect(running.Status.SandboxID).To(Equal("sb-" + agentName))
		Expect(running.Status.LoadedDigest).To(Equal(running.Status.DesiredDigest))
		Expect(running.Finalizers).To(ContainElement(SandboxFinalizer))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(agent), &appsv1.StatefulSet{}))).To(BeTrue())
		report := &agentsv1alpha1.AgentReport{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: ReportName(namespace, agentName)}, report)).To(Succeed())
		Expect(report.Spec.Driver).To(Equal(agentsv1alpha1.DriverModal))

		selector := &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": namespace}}
		newAgentPolicy("no-pypi-"+namespace, agentsv1alpha1.AgentPolicySpec{
			NamespaceSelector: selector,
			Rules:             &agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Block: []agentsv1alpha1.Host{"pypi.org"}}},
		})
		Eventually(hosted.policyOf(agent)).Should(Equal(`{"allow":["example.com"]}`))

		commands := newAgentPolicy("no-wget-"+namespace, agentsv1alpha1.AgentPolicySpec{
			NamespaceSelector: selector,
			Rules:             &agentsv1alpha1.Rules{Commands: &agentsv1alpha1.CommandRules{Block: []string{"wget"}}},
		})
		Eventually(agentReady(agent)).Should(Equal("False/" + agentsv1alpha1.AgentReasonRulesNotEnforced))
		Expect(hosted.policyOf(agent)()).To(Equal("no sandbox"))
		Expect(k8sClient.Delete(ctx, commands)).To(Succeed())
		Eventually(hosted.policyOf(agent)).Should(Equal(`{"allow":["example.com"]}`))

		Expect(k8sClient.Delete(ctx, agent)).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(agent), &agentsv1alpha1.Agent{}))
		}).Should(BeTrue())
		Expect(hosted.policyOf(agent)()).To(Equal("no sandbox"))
	})

	hostedClass := func(namespace string) *agentsv1alpha1.SandboxClass {
		class := &agentsv1alpha1.SandboxClass{
			ObjectMeta: metav1.ObjectMeta{Name: "hosted-" + namespace},
			Spec: agentsv1alpha1.SandboxClassSpec{Driver: agentsv1alpha1.DriverModal, Modal: &agentsv1alpha1.ModalSettings{
				App: agentsNamespace, TokenSecretRef: agentsv1alpha1.SecretReference{Namespace: namespace, Name: "modal"},
			}},
		}
		Expect(k8sClient.Create(ctx, class)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, class) })
		return class
	}
	setClass := func(agent *agentsv1alpha1.Agent, class string) {
		current := agentNow(agent)
		current.Spec.SandboxClassName = class
		Expect(k8sClient.Update(ctx, current)).To(Succeed())
	}
	// The test cluster has no garbage collector, so a deleted StatefulSet stays with a deletion time.
	podWorkload := func(agent *agentsv1alpha1.Agent) func() string {
		return func() string {
			statefulSet := &appsv1.StatefulSet{}
			err := k8sClient.Get(ctx, client.ObjectKeyFromObject(agent), statefulSet)
			switch {
			case apierrors.IsNotFound(err) || (err == nil && statefulSet.DeletionTimestamp != nil):
				return "removed"
			case err != nil:
				return err.Error()
			}
			return "present"
		}
	}

	It("leaves one sandbox when an agent moves between a pod class and a hosted class", func() {
		namespace := newNamespace()
		pods := newClass("pods-"+namespace, nil)
		service := hostedClass(namespace)
		agent := newAgent(namespace, pods.Name)
		Eventually(podWorkload(agent)).Should(Equal("present"))
		Expect(hosted.policyOf(agent)()).To(Equal("no sandbox"))

		setClass(agent, service.Name)
		Eventually(hosted.policyOf(agent)).Should(Equal(`{"allow":[]}`))
		Eventually(podWorkload(agent)).Should(Equal("removed"))
		Eventually(func() string { return agentNow(agent).Status.SandboxID }).Should(Equal("sb-" + agentName))

		setClass(agent, pods.Name)
		Eventually(hosted.policyOf(agent)).Should(Equal("no sandbox"))
		Eventually(func() string { return agentNow(agent).Status.SandboxID }).Should(BeEmpty())
	})

	It("keeps a deleted agent until the service has removed its sandbox", func() {
		namespace := newNamespace()
		agent := newAgent(namespace, hostedClass(namespace).Name)
		Eventually(agentReady(agent)).Should(Equal("True/" + agentsv1alpha1.AgentReasonRunning))

		hosted.setDown(true)
		DeferCleanup(func() { hosted.setDown(false) })
		Expect(k8sClient.Delete(ctx, agent)).To(Succeed())
		Consistently(func() error { return k8sClient.Get(ctx, client.ObjectKeyFromObject(agent), &agentsv1alpha1.Agent{}) }, "3s").Should(Succeed())
		Expect(hosted.policyOf(agent)()).NotTo(Equal("no sandbox"))

		hosted.setDown(false)
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(agent), &agentsv1alpha1.Agent{}))
		}, "30s").Should(BeTrue())
		Expect(hosted.policyOf(agent)()).To(Equal("no sandbox"))
	})
})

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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/boxconfig"
	"github.com/strands-agents/box/operator/internal/boxdriver"
	"github.com/strands-agents/box/operator/internal/driver"
	"github.com/strands-agents/box/operator/internal/records"
)

const classImage = "example.com/box-runtime:class"

func newClass(name string, annotations map[string]string) *agentsv1alpha1.SandboxClass {
	class := &agentsv1alpha1.SandboxClass{
		ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: annotations},
		Spec: agentsv1alpha1.SandboxClassSpec{Driver: agentsv1alpha1.DriverStrandsBox,
			StrandsBox: &agentsv1alpha1.StrandsBoxSettings{RuntimeImage: classImage}},
	}
	Expect(k8sClient.Create(ctx, class)).To(Succeed())
	DeferCleanup(func() { _ = k8sClient.Delete(ctx, class) })
	return class
}

func newAgent(namespace, class string, policies ...string) *agentsv1alpha1.Agent {
	agent := &agentsv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: agentName},
		Spec:       agentsv1alpha1.AgentSpec{SandboxClassName: class, Image: agentImage, Command: []string{agentCommand}},
	}
	for _, policy := range policies {
		agent.Spec.PolicyRefs = append(agent.Spec.PolicyRefs, agentsv1alpha1.PolicyReference{Name: policy})
	}
	Expect(k8sClient.Create(ctx, agent)).To(Succeed())
	return agent
}

func newAgentPolicy(name string, spec agentsv1alpha1.AgentPolicySpec) *agentsv1alpha1.AgentPolicy {
	policy := &agentsv1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec}
	Expect(k8sClient.Create(ctx, policy)).To(Succeed())
	DeferCleanup(func() { _ = k8sClient.Delete(ctx, policy) })
	return policy
}

func agentNow(agent *agentsv1alpha1.Agent) *agentsv1alpha1.Agent {
	current := &agentsv1alpha1.Agent{}
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(agent), current)).To(Succeed())
	return current
}

func agentCondition(agent *agentsv1alpha1.Agent, conditionType string) func() string {
	return func() string {
		condition := meta.FindStatusCondition(agentNow(agent).Status.Conditions, conditionType)
		if condition == nil {
			return ""
		}
		return string(condition.Status) + "/" + condition.Reason
	}
}

func agentFiles(agent *agentsv1alpha1.Agent) func() string {
	return func() string {
		configMap := &corev1.ConfigMap{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: agent.Namespace, Name: configMapName(agent.Name)}, configMap); err != nil {
			return "error: " + err.Error()
		}
		return configMap.Data[boxconfig.PolicyFile]
	}
}

// weakDriver is Strands Box without file rules: it cannot enforce the files part of a rule list.
type weakDriver struct {
	*boxdriver.Driver
}

func (d weakDriver) Compose(parts []driver.PolicyPart) driver.Policy {
	policy := d.Driver.Compose(parts)
	for _, part := range parts {
		if part.Rules != nil && part.Rules.Files != nil {
			policy.NotEnforced = append(policy.NotEnforced, driver.NotEnforced{Policy: part.Name, Rule: "files", Guard: part.Guard})
		}
	}
	return policy
}

var _ = Describe("Agent controller", func() {
	SetDefaultEventuallyTimeout(15 * time.Second)
	SetDefaultEventuallyPollingInterval(100 * time.Millisecond)

	It("runs an agent in the class it names, under its rules and the guards", func() {
		namespace := newNamespace()
		class := newClass("box-"+namespace, nil)
		newAgentPolicy("own-"+namespace, agentsv1alpha1.AgentPolicySpec{
			Rules:  &agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Allow: []agentsv1alpha1.Host{"api.example.com"}}},
			Native: []agentsv1alpha1.NativePolicy{{Driver: agentsv1alpha1.DriverStrandsBox, Text: ownText}, {Driver: "another", Text: "not for box"}},
		})
		newAgentPolicy("guard-"+namespace, agentsv1alpha1.AgentPolicySpec{
			NamespaceSelector: inNamespaces(namespace),
			Rules:             &agentsv1alpha1.Rules{Commands: &agentsv1alpha1.CommandRules{Block: []string{"curl"}}},
		})
		agent := newAgent(namespace, class.Name, "own-"+namespace)

		Eventually(agentFiles(agent)).Should(SatisfyAll(
			ContainSubstring(`@id("net_allow_api_example_com")`),
			ContainSubstring(`context.input.host == "api.example.com"`),
			ContainSubstring(ownText),
			ContainSubstring(`forbid (principal, action == Box::Action::"shell:exec", resource)`),
			ContainSubstring(`context.input.program == "curl"`),
			Not(ContainSubstring("not for box")),
		))

		statefulSet := &appsv1.StatefulSet{}
		Eventually(func() error { return k8sClient.Get(ctx, client.ObjectKeyFromObject(agent), statefulSet) }).Should(Succeed())
		Expect(*statefulSet.Spec.Replicas).To(Equal(int32(1)))
		Expect(statefulSet.Spec.Template.Spec.InitContainers[0].Image).To(Equal(classImage))
		Expect(statefulSet.Spec.Template.Labels).To(HaveKeyWithValue(AgentLabel, agentName))
		Expect(agentNow(agent).Status.SandboxClass).To(Equal(class.Name))

		template := statefulSet.Spec.Template
		template.Spec.Volumes = append(template.Spec.Volumes, corev1.Volume{Name: "state",
			VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: agentName + "-0", Labels: template.Labels, Annotations: template.Annotations},
			Spec:       template.Spec,
		}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		pod.Status = corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.1",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
		boxSays(pod, records.Run{Digest: driver.Digest(agentFiles(agent)()), Enforcement: enforced})

		Eventually(agentCondition(agent, agentsv1alpha1.AgentConditionReady)).Should(Equal("True/Running"))
		report := &agentsv1alpha1.AgentReport{}
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKey{Name: ReportName(namespace, agentName)}, report)
		}).Should(Succeed())
		Expect(report.Spec.SandboxClass).To(Equal(class.Name))
		Expect(report.Spec.Driver).To(Equal(agentsv1alpha1.DriverStrandsBox))
		Expect(report.Spec.Policies).To(HaveLen(2))
	})

	It("takes the class of the namespace, then the default class of the cluster", func() {
		namespace := newNamespace()
		agent := newAgent(namespace, "")
		Eventually(agentCondition(agent, agentsv1alpha1.AgentConditionReady)).Should(Equal("False/NoSandboxClass"))

		fallback := newClass("default-"+namespace, map[string]string{agentsv1alpha1.DefaultClassAnnotation: "true"})
		Eventually(func() string { return agentNow(agent).Status.SandboxClass }).Should(Equal(fallback.Name))

		own := newClass("own-"+namespace, nil)
		object := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, object)).To(Succeed())
		object.Annotations = map[string]string{agentsv1alpha1.NamespaceClassAnnotation: own.Name}
		Expect(k8sClient.Update(ctx, object)).To(Succeed())
		Eventually(func() string { return agentNow(agent).Status.SandboxClass }).Should(Equal(own.Name))
	})

	It("reports a class that does not exist", func() {
		agent := newAgent(newNamespace(), "no-such-class")
		Eventually(agentCondition(agent, agentsv1alpha1.AgentConditionReady)).Should(Equal("False/NoSandboxClass"))
	})

	It("refuses a guard that permits", func() {
		namespace := newNamespace()
		guard := newAgentPolicy("permits-"+namespace, agentsv1alpha1.AgentPolicySpec{
			NamespaceSelector: inNamespaces(namespace),
			Rules:             &agentsv1alpha1.Rules{Network: &agentsv1alpha1.NetworkRules{Allow: []agentsv1alpha1.Host{"example.com"}}},
		})
		Eventually(func() string {
			current := &agentsv1alpha1.AgentPolicy{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(guard), current)).To(Succeed())
			condition := meta.FindStatusCondition(current.Status.Conditions, agentsv1alpha1.AgentPolicyConditionAccepted)
			if condition == nil {
				return ""
			}
			return condition.Reason
		}).Should(Equal(agentsv1alpha1.AgentPolicyReasonGuardPermits))
	})

	It("does not start an agent when its sandbox cannot enforce a guard", func() {
		namespace := newNamespace()
		agent := newAgent(namespace, "no-class-"+namespace)
		weak := weakDriver{boxdriver.New(testRuntimeImage)}
		rules := &agentsv1alpha1.Rules{Files: &agentsv1alpha1.FileRules{Deny: []agentsv1alpha1.AbsolutePath{"/etc/secrets"}}}
		run := func(guard bool) *agentsv1alpha1.Agent {
			current := agentNow(agent)
			file := composedBy(weak, policyFile{parts: []driver.PolicyPart{{Name: "files", Rules: rules, Guard: guard}}})
			_, err := (&Core{Client: k8sClient, Scheme: k8sClient.Scheme(), Now: time.Now}).run(ctx, &subject{
				owner: current, agent: current, noun: "agent", labelKey: AgentLabel, driver: weak, policy: file,
				noReport: func(context.Context) error { return nil },
			})
			Expect(err).NotTo(HaveOccurred())
			return current
		}
		replicas := func() int32 {
			statefulSet := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(agent), statefulSet)).To(Succeed())
			return *statefulSet.Spec.Replicas
		}

		blocked := run(true)
		Expect(replicas()).To(Equal(int32(0)))
		Expect(blocked.Status.NotEnforced).To(Equal([]agentsv1alpha1.NotEnforcedRule{{Policy: "files", Rule: "files", Guard: true}}))
		condition := meta.FindStatusCondition(blocked.Status.Conditions, agentsv1alpha1.AgentConditionReady)
		Expect(condition.Reason).To(Equal(agentsv1alpha1.AgentReasonRulesNotEnforced))

		own := run(false)
		Expect(replicas()).To(Equal(int32(1)))
		Expect(own.Status.NotEnforced).To(HaveLen(1))
	})
})

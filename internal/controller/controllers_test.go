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
	"fmt"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
	"github.com/strands-agents/box/operator/internal/boxconfig"
	"github.com/strands-agents/box/operator/internal/records"
)

const (
	agentCommand = "/usr/bin/agent"
	agentImage   = "example.com/agent:1"
	agentName    = "agent"
	trustEnv     = "SSL_CERT_FILE"
	enforced     = "enforce"
	ownText      = "permit(principal, action, resource);\n"
	guardText    = `@id("native_00000000_connect") forbid(principal, action == Box::Action::"net:connect", resource);`
)

var fakeRuns sync.Map

func fetchFake(_ context.Context, pod *corev1.Pod) (records.Run, error) {
	run, found := fakeRuns.Load(pod.Namespace + "/" + pod.Name)
	if !found {
		return records.Run{}, errors.New("the launcher does not answer")
	}
	return run.(records.Run), nil
}

var testCounter int

func newNamespace() string {
	testCounter++
	name := fmt.Sprintf("agents-%d", testCounter)
	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
	return name
}

func newPolicy(name, text string, selector *metav1.LabelSelector) *boxv1alpha2.BoxPolicy {
	policy := &boxv1alpha2.BoxPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       boxv1alpha2.BoxPolicySpec{Policy: text, NamespaceSelector: selector},
	}
	Expect(k8sClient.Create(ctx, policy)).To(Succeed())
	DeferCleanup(func() { _ = k8sClient.Delete(ctx, policy) })
	return policy
}

func inNamespaces(names ...string) *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
		Key: NamespaceNameLabel, Operator: metav1.LabelSelectorOpIn, Values: names}}}
}

func newBox(namespace, name, policy string) *boxv1alpha1.Box {
	box := &boxv1alpha1.Box{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec:       boxv1alpha1.BoxSpec{Image: agentImage, Command: []string{agentCommand}},
	}
	if policy != "" {
		box.Spec.PolicyRef = &boxv1alpha1.PolicyReference{Name: policy}
	}
	Expect(k8sClient.Create(ctx, box)).To(Succeed())
	return box
}

func policyFileOf(box *boxv1alpha1.Box) func() string {
	return func() string {
		configMap := &corev1.ConfigMap{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: box.Namespace, Name: box.Name + "-box"}, configMap); err != nil {
			return "error: " + err.Error()
		}
		return configMap.Data[boxconfig.PolicyFile]
	}
}

func statefulSetOf(box *boxv1alpha1.Box) *appsv1.StatefulSet {
	statefulSet := &appsv1.StatefulSet{}
	Eventually(func() error {
		return k8sClient.Get(ctx, client.ObjectKeyFromObject(box), statefulSet)
	}).Should(Succeed())
	return statefulSet
}

// startPod plays the StatefulSet controller and the kubelet: it creates the pod of the template and
// reports it ready.
func startPod(box *boxv1alpha1.Box) *corev1.Pod {
	statefulSet := statefulSetOf(box)
	template := statefulSet.Spec.Template
	for _, claim := range statefulSet.Spec.VolumeClaimTemplates {
		template.Spec.Volumes = append(template.Spec.Volumes, corev1.Volume{Name: claim.Name,
			VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: box.Namespace, Name: box.Name + "-0",
			Labels: template.Labels, Annotations: template.Annotations},
		Spec: template.Spec,
	}
	Expect(k8sClient.Create(ctx, pod)).To(Succeed())
	pod.Status = corev1.PodStatus{
		Phase:      corev1.PodRunning,
		PodIP:      "10.0.0.1",
		Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
	}
	Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
	return pod
}

func boxSays(pod *corev1.Pod, run records.Run) {
	fakeRuns.Store(pod.Namespace+"/"+pod.Name, run)
	// A pod event stands in for the short requeue of a Box that waits for its policy.
	Eventually(func() error {
		current := &corev1.Pod{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(pod), current); err != nil {
			return err
		}
		metav1.SetMetaDataAnnotation(&current.ObjectMeta, "test/poke", time.Now().String())
		return k8sClient.Update(ctx, current)
	}).Should(Succeed())
}

func reportOf(box *boxv1alpha1.Box) func() (*boxv1alpha1.BoxReport, error) {
	return func() (*boxv1alpha1.BoxReport, error) {
		report := &boxv1alpha1.BoxReport{}
		err := k8sClient.Get(ctx, client.ObjectKey{Name: ReportName(box.Namespace, box.Name)}, report)
		return report, err
	}
}

func conditionOf(box *boxv1alpha1.Box, conditionType string) func() string {
	return func() string {
		current := &boxv1alpha1.Box{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(box), current); err != nil {
			return "error: " + err.Error()
		}
		condition := meta.FindStatusCondition(current.Status.Conditions, conditionType)
		if condition == nil {
			return ""
		}
		return string(condition.Status) + "/" + condition.Reason
	}
}

var _ = Describe("Box controller", func() {
	SetDefaultEventuallyTimeout(15 * time.Second)
	SetDefaultEventuallyPollingInterval(100 * time.Millisecond)

	It("writes the own policy, then the guards by name, before the workload", func() {
		namespace := newNamespace()
		newPolicy("own-"+namespace, ownText, nil)
		newPolicy("guard-b-"+namespace, guardText+" // b", inNamespaces(namespace))
		newPolicy("guard-a-"+namespace, guardText+" // a", inNamespaces(namespace))
		newPolicy("guard-other-"+namespace, guardText+" // other", inNamespaces("another-namespace"))
		box := newBox(namespace, agentName, "own-"+namespace)

		renamed := strings.Replace(guardText, `@id("`, `@id("guard_b_`+strings.ReplaceAll(namespace, "-", "_")+`__`, 1)
		Eventually(policyFileOf(box)).Should(Equal(ownText + "\n" + guardText + " // a\n" + renamed + " // b"))

		statefulSet := statefulSetOf(box)
		Expect(*statefulSet.Spec.Replicas).To(Equal(int32(1)))
		pod := statefulSet.Spec.Template.Spec
		Expect(*pod.HostUsers).To(BeFalse())
		Expect(*pod.AutomountServiceAccountToken).To(BeFalse())
		Expect(pod.RestartPolicy).To(Equal(corev1.RestartPolicyAlways))
		container := pod.Containers[0]
		Expect(*container.SecurityContext.ProcMount).To(Equal(corev1.UnmaskedProcMount))
		Expect(container.SecurityContext.SeccompProfile.Type).To(Equal(corev1.SeccompProfileTypeUnconfined))
		Expect(container.SecurityContext.AppArmorProfile.Type).To(Equal(corev1.AppArmorProfileTypeUnconfined))
		Expect(container.Command).NotTo(ContainElement(agentCommand))
		Expect(container.Args).To(BeEmpty())
		for _, mount := range container.VolumeMounts {
			if mount.Name == configVolume {
				Expect(mount.SubPath).To(BeEmpty())
			}
		}
	})

	It("gives the guards to a Box with no policy and to a Box whose policy does not exist", func() {
		namespace := newNamespace()
		newPolicy("guard-"+namespace, guardText, &metav1.LabelSelector{})
		none := newBox(namespace, "none", "")
		absent := newBox(namespace, "absent", "no-such-policy")

		Eventually(policyFileOf(none)).Should(Equal(guardText))
		Eventually(policyFileOf(absent)).Should(Equal(guardText))
	})

	It("gives a policy with boxes to the listed agents only", func() {
		namespace := newNamespace()
		create := func(name, text string, boxes []boxv1alpha2.BoxReference, selector *metav1.LabelSelector) *boxv1alpha2.BoxPolicy {
			policy := &boxv1alpha2.BoxPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: name + "-" + namespace},
				Spec:       boxv1alpha2.BoxPolicySpec{Policy: text, Boxes: &boxes, NamespaceSelector: selector},
			}
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, policy) })
			return policy
		}
		listed := []boxv1alpha2.BoxReference{{Namespace: namespace, Name: "listed"}, {Namespace: namespace, Name: "later"}}
		create("boxes", guardText, listed, nil)
		create("boxes-empty", guardText+" // empty", []boxv1alpha2.BoxReference{}, nil)
		permits := create("boxes-permits", "permit(principal, action, resource);", listed, nil)
		both := create("boxes-both", guardText+" // both", listed, inNamespaces(namespace))

		listedBox := newBox(namespace, "listed", "")
		other := newBox(namespace, "other", "")
		Eventually(policyFileOf(listedBox)).Should(Equal(guardText))
		Eventually(policyFileOf(other)).Should(BeEmpty())
		Consistently(policyFileOf(other), time.Second).Should(BeEmpty())

		later := newBox(namespace, "later", "")
		Eventually(policyFileOf(later)).Should(Equal(guardText))

		for policy, reason := range map[*boxv1alpha2.BoxPolicy]string{
			permits: boxv1alpha2.BoxPolicyReasonGuardPermits,
			both:    boxv1alpha2.BoxPolicyReasonBoxesAndSelector,
		} {
			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
				condition := meta.FindStatusCondition(policy.Status.Conditions, boxv1alpha2.BoxPolicyConditionAccepted)
				g.Expect(condition).NotTo(BeNil())
				g.Expect(condition.Reason).To(Equal(reason))
			}).Should(Succeed())
		}

		stored := &boxv1alpha2.BoxPolicy{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "boxes-empty-" + namespace}, stored)).To(Succeed())
		Expect(stored.Spec.Boxes).NotTo(BeNil())
		Expect(*stored.Spec.Boxes).To(BeEmpty())
	})

	It("joins every policy a Box names and gives a shared rule id a new name", func() {
		namespace := newNamespace()
		newPolicy("first-"+namespace, `@id("a") permit(x);`, nil)
		newPolicy("second-"+namespace, `@id("a") permit(y);`, nil)
		box := &boxv1alpha1.Box{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "two"},
			Spec: boxv1alpha1.BoxSpec{Image: agentImage, Command: []string{agentCommand},
				PolicyRef: &boxv1alpha1.PolicyReference{Name: "first-" + namespace},
				PolicyRefs: []boxv1alpha1.PolicyReference{
					{Name: "second-" + namespace}, {Name: "no-such-policy"}}},
		}
		Expect(k8sClient.Create(ctx, box)).To(Succeed())

		second := strings.ReplaceAll("second-"+namespace, "-", "_")
		Eventually(policyFileOf(box)).Should(Equal(`@id("a") permit(x);` + "\n" + `@id("` + second + `__a") permit(y);`))
	})

	It("leaves out a guard for an exempt Box, a namespace it does not select and a guard that permits", func() {
		namespace := newNamespace()
		exemptGuard := &boxv1alpha2.BoxPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "guard-exempt-" + namespace},
			Spec: boxv1alpha2.BoxPolicySpec{Policy: guardText, NamespaceSelector: inNamespaces(namespace),
				ExemptBoxes: []boxv1alpha2.BoxReference{{Namespace: namespace, Name: "exempt"}}},
		}
		Expect(k8sClient.Create(ctx, exemptGuard)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, exemptGuard) })
		newPolicy("guard-notin-"+namespace, guardText+" // not in", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key: NamespaceNameLabel, Operator: metav1.LabelSelectorOpNotIn, Values: []string{namespace}}}})
		permits := newPolicy("guard-permits-"+namespace, "permit(principal, action, resource);", inNamespaces(namespace))
		badKey := newPolicy("guard-badkey-"+namespace, guardText, &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}})

		exemptBox := newBox(namespace, "exempt", "")
		other := newBox(namespace, "other", "")
		Eventually(policyFileOf(other)).Should(Equal(guardText))
		Eventually(policyFileOf(exemptBox)).Should(BeEmpty())

		for policy, reason := range map[*boxv1alpha2.BoxPolicy]string{
			permits: boxv1alpha2.BoxPolicyReasonGuardPermits, badKey: boxv1alpha2.BoxPolicyReasonBadSelector} {
			Eventually(func() string {
				current := &boxv1alpha2.BoxPolicy{}
				_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), current)
				condition := meta.FindStatusCondition(current.Status.Conditions, boxv1alpha2.BoxPolicyConditionAccepted)
				if condition == nil {
					return ""
				}
				return condition.Reason
			}).Should(Equal(reason))
		}
	})

	It("changes the policy of a running agent without a new pod and reports what the box loaded", func() {
		namespace := newNamespace()
		own := newPolicy("own-"+namespace, ownText, nil)
		box := newBox(namespace, agentName, own.Name)
		first := boxconfig.Digest(ownText)
		pod := startPod(box)
		template := statefulSetOf(box).Spec.Template.DeepCopy()

		Eventually(conditionOf(box, boxv1alpha1.BoxConditionPolicyLoaded)).Should(Equal("Unknown/NoAnswer"))
		Consistently(func() bool {
			_, err := reportOf(box)()
			return apierrors.IsNotFound(err)
		}, time.Second).Should(BeTrue())

		boxSays(pod, records.Run{Digest: first, Enforcement: enforced})
		Eventually(conditionOf(box, boxv1alpha1.BoxConditionReady)).Should(Equal("True/Running"))
		Eventually(func(g Gomega) {
			report, err := reportOf(box)()
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(report.Spec.Box).To(Equal(boxv1alpha1.BoxReference{Namespace: namespace, Name: agentName}))
			g.Expect(report.Spec.LoadedDigest).To(Equal(first))
			g.Expect(report.Spec.Policies).To(Equal([]boxv1alpha1.LoadedPolicy{{Name: own.Name, Digest: first, Generation: 1}}))
			g.Expect(report.Spec.Checked).To(HaveLen(3))
			g.Expect(report.Spec.Unsafe).To(BeEmpty())
		}).Should(Succeed())

		guard := newPolicy("guard-"+namespace, guardText, inNamespaces(namespace))
		second := boxconfig.Digest(ownText + "\n" + guardText)
		Eventually(policyFileOf(box)).Should(Equal(ownText + "\n" + guardText))
		Eventually(func() string {
			current := &corev1.Pod{}
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(pod), current)
			return current.Annotations[PolicyDigestAnnotation]
		}).Should(Equal(second))
		Expect(statefulSetOf(box).Spec.Template).To(Equal(*template))

		By("keeping the old digest in the report while the box has not loaded the new file")
		Eventually(conditionOf(box, boxv1alpha1.BoxConditionPolicyLoaded)).Should(Equal("Unknown/Loading"))
		report, err := reportOf(box)()
		Expect(err).NotTo(HaveOccurred())
		Expect(report.Spec.LoadedDigest).To(Equal(first))
		Expect(report.Spec.Policies).To(Equal([]boxv1alpha1.LoadedPolicy{{Name: own.Name, Digest: first, Generation: 1}}))

		By("keeping the old digest when the box refuses the new file")
		boxSays(pod, records.Run{Digest: first, Enforcement: enforced, PolicyRefusal: "line 2: unknown action", RefusedDigest: second})
		Eventually(conditionOf(box, boxv1alpha1.BoxConditionPolicyLoaded)).Should(Equal("False/Refused"))
		report, err = reportOf(box)()
		Expect(err).NotTo(HaveOccurred())
		Expect(report.Spec.LoadedDigest).To(Equal(first))

		By("naming both policies when the box loads the new file")
		boxSays(pod, records.Run{Digest: second, Enforcement: enforced})
		Eventually(func(g Gomega) {
			report, err := reportOf(box)()
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(report.Spec.LoadedDigest).To(Equal(second))
			g.Expect(report.Spec.Policies).To(Equal([]boxv1alpha1.LoadedPolicy{
				{Name: own.Name, Digest: first, Generation: 1},
				{Name: guard.Name, Digest: boxconfig.Digest(guardText), Generation: 1}}))
		}).Should(Succeed())

		By("taking the guard out of the file when it is deleted")
		Expect(k8sClient.Delete(ctx, guard)).To(Succeed())
		Eventually(policyFileOf(box)).Should(Equal(ownText))

		By("deleting the report with the Box")
		Expect(k8sClient.Delete(ctx, box)).To(Succeed())
		Eventually(func() bool {
			_, err := reportOf(box)()
			return apierrors.IsNotFound(err)
		}).Should(BeTrue())
	})

	It("counts in the status of a policy the agents that loaded its current spec", func() {
		namespace := newNamespace()
		own := newPolicy("own-"+namespace, ownText, nil)
		guard := newPolicy("guard-"+namespace, guardText, inNamespaces(namespace))
		first, second := newBox(namespace, "first", own.Name), newBox(namespace, "second", own.Name)
		firstRef := boxv1alpha2.BoxReference{Namespace: namespace, Name: "first"}
		secondRef := boxv1alpha2.BoxReference{Namespace: namespace, Name: "second"}
		statusOf := func(policy *boxv1alpha2.BoxPolicy) func() boxv1alpha2.BoxPolicyStatus {
			return func() boxv1alpha2.BoxPolicyStatus {
				current := &boxv1alpha2.BoxPolicy{}
				_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), current)
				current.Status.Conditions = nil
				return current.Status
			}
		}
		status := func(generation int64, boxes, loaded int32, notLoaded ...boxv1alpha2.BoxReference) boxv1alpha2.BoxPolicyStatus {
			return boxv1alpha2.BoxPolicyStatus{ObservedGeneration: generation, Boxes: boxes, Loaded: loaded, NotLoaded: notLoaded}
		}

		Eventually(statusOf(own)).Should(Equal(status(1, 2, 0, firstRef, secondRef)))
		Eventually(statusOf(guard)).Should(Equal(status(1, 2, 0, firstRef, secondRef)))

		pod := startPod(first)
		boxSays(pod, records.Run{Digest: boxconfig.Digest(ownText + "\n" + guardText), Enforcement: enforced})
		Eventually(statusOf(own)).Should(Equal(status(1, 2, 1, secondRef)))
		Eventually(statusOf(guard)).Should(Equal(status(1, 2, 1, secondRef)))

		By("counting no agent as loaded after the policy changes")
		changed := ownText + " // changed"
		Eventually(func() error {
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(own), own); err != nil {
				return err
			}
			own.Spec.Policy = changed
			return k8sClient.Update(ctx, own)
		}).Should(Succeed())
		Eventually(statusOf(own)).Should(Equal(status(2, 2, 0, firstRef, secondRef)))
		Expect(statusOf(guard)()).To(Equal(status(1, 2, 1, secondRef)))

		boxSays(pod, records.Run{Digest: boxconfig.Digest(changed + "\n" + guardText), Enforcement: enforced})
		Eventually(statusOf(own)).Should(Equal(status(2, 2, 1, secondRef)))

		By("leaving out a suspended agent")
		Eventually(func() error {
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(second), second); err != nil {
				return err
			}
			second.Spec.Suspend = true
			return k8sClient.Update(ctx, second)
		}).Should(Succeed())
		Eventually(statusOf(own)).Should(Equal(status(2, 1, 1)))
		Eventually(statusOf(guard)).Should(Equal(status(1, 1, 1)))
	})

	It("reports a box that only logs as unsafe", func() {
		namespace := newNamespace()
		box := newBox(namespace, agentName, "")
		pod := startPod(box)
		boxSays(pod, records.Run{Digest: boxconfig.Digest(""), Enforcement: "log_only"})
		Eventually(func(g Gomega) {
			report, err := reportOf(box)()
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(report.Spec.Unsafe).To(Equal([]string{boxv1alpha1.CheckLogOnly}))
		}).Should(Succeed())
	})

	It("stops a suspended Box and deletes its report", func() {
		namespace := newNamespace()
		box := newBox(namespace, agentName, "")
		pod := startPod(box)
		boxSays(pod, records.Run{Digest: boxconfig.Digest(""), Enforcement: enforced})
		Eventually(func() error { _, err := reportOf(box)(); return err }).Should(Succeed())

		Eventually(func() error {
			current := &boxv1alpha1.Box{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(box), current); err != nil {
				return err
			}
			current.Spec.Suspend = true
			return k8sClient.Update(ctx, current)
		}).Should(Succeed())
		Eventually(func() int32 { return *statefulSetOf(box).Spec.Replicas }).Should(Equal(int32(0)))
		Eventually(func() bool {
			_, err := reportOf(box)()
			return apierrors.IsNotFound(err)
		}).Should(BeTrue())
		Eventually(conditionOf(box, boxv1alpha1.BoxConditionReady)).Should(Equal("False/Suspended"))
	})

	It("puts back a workload that someone changed, and is not ready on a pod it did not ask for", func() {
		namespace := newNamespace()
		box := newBox(namespace, agentName, "")
		statefulSet := statefulSetOf(box)
		hash := statefulSet.Annotations[specHashAnnotation]

		statefulSet.Spec.Template.Spec.Containers[0].Env = append(statefulSet.Spec.Template.Spec.Containers[0].Env,
			corev1.EnvVar{Name: trustEnv, Value: "/tmp/other.pem"})
		statefulSet.Spec.Template.Spec.AutomountServiceAccountToken = new(true)
		statefulSet.Spec.MinReadySeconds = 30
		Expect(k8sClient.Update(ctx, statefulSet)).To(Succeed())
		Expect(statefulSet.Annotations[specHashAnnotation]).To(Equal(hash))

		Eventually(func(g Gomega) {
			current := statefulSetOf(box)
			g.Expect(current.Spec.Template.Spec.Containers[0].Env).To(HaveLen(2))
			g.Expect(current.Spec.Template.Spec.AutomountServiceAccountToken).To(HaveValue(BeFalse()))
			g.Expect(current.Spec.MinReadySeconds).To(BeZero())
			stored := &boxv1alpha1.Box{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(box), stored)).To(Succeed())
			g.Expect(stored.Status.WorkloadGeneration).To(Equal(current.Generation))
		}).Should(Succeed())

		restored := statefulSetOf(box)
		template := restored.Spec.Template
		for _, claim := range restored.Spec.VolumeClaimTemplates {
			template.Spec.Volumes = append(template.Spec.Volumes, corev1.Volume{Name: claim.Name,
				VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		}
		template.Spec.Containers[0].Env[0].Value = "/tmp/other"
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "agent-0", Labels: template.Labels, Annotations: template.Annotations},
			Spec:       template.Spec,
		}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		pod.Status = corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.9",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
		boxSays(pod, records.Run{PolicyInstalled: true, WorkloadStarted: true, Enforcement: enforced,
			Digest: boxconfig.Digest(policyFileOf(box)())})

		Eventually(conditionOf(box, boxv1alpha1.BoxConditionReady)).Should(Equal("False/PodChanged"))
	})

	It("refuses a grant on the trusted state and still serves the next Box", func() {
		namespace := newNamespace()
		broken := &boxv1alpha1.Box{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "broken"},
			Spec: boxv1alpha1.BoxSpec{Image: agentImage, Command: []string{agentCommand},
				Filesystem: boxv1alpha1.FilesystemSpec{Write: []boxv1alpha1.AbsolutePath{"/etc/box"}}},
		}
		Expect(k8sClient.Create(ctx, broken)).To(Succeed())
		healthy := newBox(namespace, "healthy", "")

		Eventually(conditionOf(broken, boxv1alpha1.BoxConditionReady)).Should(Equal("False/ConfigInvalid"))
		statefulSetOf(healthy)
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(broken), &appsv1.StatefulSet{}))).To(BeTrue())
	})
})

var _ = Describe("BoxPolicy controller", func() {
	It("keeps a policy exactly as it was written", func() {
		policy := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": boxv1alpha1.GroupVersion.String(),
			"kind":       "BoxPolicy",
			"metadata": map[string]any{
				"name":        "as-written",
				"labels":      map[string]any{"app.kubernetes.io/managed-by": "native"},
				"annotations": map[string]any{"native.security/content-hash": "abc"},
			},
			"spec": map[string]any{
				"policy":            guardText,
				"namespaceSelector": map[string]any{},
				"futureField":       map[string]any{"kept": true},
			},
		}}
		Expect(k8sClient.Create(ctx, policy)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, policy) })
		written := policy.DeepCopy()

		Eventually(func() any {
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)
			conditions, _, _ := unstructured.NestedSlice(policy.Object, "status", "conditions")
			return conditions
		}).Should(HaveLen(1))
		Expect(policy.Object["spec"]).To(Equal(written.Object["spec"]))
		Expect(policy.GetLabels()).To(Equal(written.GetLabels()))
		Expect(policy.GetAnnotations()).To(Equal(written.GetAnnotations()))
		Expect(policy.GetFinalizers()).To(BeEmpty())
		Expect(policy.GetGeneration()).To(Equal(int64(1)))
	})
})

var _ = Describe("Short names", func() {
	It("lets kubectl find the Box kinds by a short name", func() {
		dc, err := discovery.NewDiscoveryClientForConfig(cfg)
		Expect(err).NotTo(HaveOccurred())
		served, err := dc.ServerResourcesForGroupVersion(boxv1alpha1.GroupVersion.String())
		Expect(err).NotTo(HaveOccurred())
		shortNames := map[string][]string{}
		for _, resource := range served.APIResources {
			shortNames[resource.Name] = resource.ShortNames
		}

		Expect(shortNames).To(HaveKeyWithValue("boxes", []string{"bx"}))
		Expect(shortNames).To(HaveKeyWithValue("boxtests", []string{"bxt"}))
		Expect(shortNames).To(HaveKeyWithValue("boxpolicies", []string{"bxp"}))
		Expect(shortNames).To(HaveKeyWithValue("boxreports", []string{"bxr"}))
	})
})

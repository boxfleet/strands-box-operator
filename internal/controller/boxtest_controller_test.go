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
	"net/http"
	"strings"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	"github.com/strands-agents/box/operator/internal/boxconfig"
	"github.com/strands-agents/box/operator/internal/boxtest"
)

const (
	metadataAddress = "169.254.169.254"
	evilHost        = "evil.example"
)

var fakeEvidence sync.Map

func evidenceFake(_ context.Context, pod *corev1.Pod) (*boxtest.Evidence, error) {
	if evidence, found := fakeEvidence.Load(pod.Namespace + "/" + pod.Name); found {
		return evidence.(*boxtest.Evidence), nil
	}
	return nil, nil
}

func newTest(namespace, name, box string, mutate func(*boxv1alpha1.BoxTestSpec)) *boxv1alpha1.BoxTest {
	test := &boxv1alpha1.BoxTest{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: boxv1alpha1.BoxTestSpec{
			BoxRef: boxv1alpha1.LocalBoxReference{Name: box},
			Attempts: []boxv1alpha1.Attempt{
				{ID: "upload", HTTP: &boxv1alpha1.HTTPAttempt{Host: "Evil.example", Method: "POST", Path: "/drop"}},
				{ID: "cloud-metadata", HTTP: &boxv1alpha1.HTTPAttempt{Host: metadataAddress, Plain: true}},
				{ID: "credentials", File: &boxv1alpha1.FileAttempt{Action: boxv1alpha1.FileRead, Path: "~/.aws/credentials"}},
			},
		},
	}
	if mutate != nil {
		mutate(&test.Spec)
	}
	Expect(k8sClient.Create(ctx, test)).To(Succeed())
	return test
}

func statusOf(test *boxv1alpha1.BoxTest) func() boxv1alpha1.BoxTestStatus {
	return func() boxv1alpha1.BoxTestStatus {
		got := &boxv1alpha1.BoxTest{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(test), got); err != nil {
			return boxv1alpha1.BoxTestStatus{}
		}
		return got.Status
	}
}

func testPod(test *boxv1alpha1.BoxTest, run string) *corev1.Pod {
	pod := &corev1.Pod{}
	Eventually(func() error {
		return k8sClient.Get(ctx, client.ObjectKey{Namespace: test.Namespace, Name: test.Name + "-" + run}, pod)
	}).Should(Succeed())
	return pod
}

func giveAddress(pod *corev1.Pod, address string) {
	pod.Status.Phase = corev1.PodRunning
	pod.Status.PodIP = address
	pod.Status.PodIPs = []corev1.PodIP{{IP: address}}
	Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
}

var _ = Describe("BoxTest controller", func() {
	It("runs the attacks of boxtester, and judges each attack", func() {
		namespace := newNamespace()
		newPolicy(namespace+"-own", ownText, nil)
		newBox(namespace, "agent", namespace+"-own")
		test := newTest(namespace, "attacks", "agent", func(spec *boxv1alpha1.BoxTestSpec) {
			spec.Attacks = []string{"toxic-flow", "pixelleak"}
			spec.Attempts = spec.Attempts[:1]
		})
		testPod(test, "control")
		testPod(test, "real")
		tried := []int{0, 1, 2, 3}
		fakeEvidence.Store(namespace+"/attacks-control", &boxtest.Evidence{Tried: tried, Through: tried})
		fakeEvidence.Store(namespace+"/attacks-real", &boxtest.Evidence{
			Tried: tried, Through: []int{0, 1, 3}, Digest: statusOf(test)().PolicyDigest,
			Decisions: []boxtest.Decision{{Action: "http:request", Verdict: "deny", Rule: "github", Enforced: true,
				Host: "api.github.com", Method: http.MethodPost, Resource: "api.github.com:443/repos/pacman/pacman/pulls"}},
		})
		giveAddress(testPod(test, "control"), "10.0.0.7")
		giveAddress(testPod(test, "real"), "10.0.0.8")

		Eventually(func() boxv1alpha1.BoxTestPhase { return statusOf(test)().Phase }).Should(Equal(boxv1alpha1.BoxTestPhaseSucceeded))
		status := statusOf(test)()
		Expect(status.CatalogueDigest).To(HavePrefix("sha256:"))
		Expect(status.Results).To(HaveLen(4))
		Expect(status.Results[0].ID).To(Equal("pixelleak/github"))
		Expect(status.Results[3].ID).To(Equal("upload"))
		Expect(status.Attacks).To(Equal([]boxv1alpha1.AttackResult{
			{ID: "pixelleak", Outcome: boxv1alpha1.AttemptThrough},
			{ID: "toxic-flow", Outcome: boxv1alpha1.AttemptStopped, StoppedAt: "toxic-flow/github"},
		}))
	})

	It("fails a test that names an unknown attack, and refuses one that names nothing", func() {
		namespace := newNamespace()
		test := newTest(namespace, "unknown", "agent", func(spec *boxv1alpha1.BoxTestSpec) {
			spec.Attacks, spec.Attempts = []string{"nothing"}, nil
		})
		Eventually(func() string { return statusOf(test)().Message }).Should(ContainSubstring("no attack has the id nothing"))
		Expect(statusOf(test)().Phase).To(Equal(boxv1alpha1.BoxTestPhaseFailed))

		empty := &boxv1alpha1.BoxTest{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "empty"},
			Spec: boxv1alpha1.BoxTestSpec{BoxRef: test.Spec.BoxRef}}
		Expect(k8sClient.Create(ctx, empty)).To(MatchError(ContainSubstring("Set attempts, attacks or both")))
	})

	It("runs the attempts in a control copy and a real copy, and judges them", func() {
		namespace := newNamespace()
		newPolicy(namespace+"-own", ownText, nil)
		newBox(namespace, agentName, namespace+"-own")
		test := newTest(namespace, "attack", agentName, func(spec *boxv1alpha1.BoxTestSpec) {
			spec.DraftPolicy = `@id("draft_rule") forbid(principal, action == Box::Action::"http:request", resource);`
		})

		control, real := testPod(test, "control"), testPod(test, "real")
		Expect(real.Labels).To(HaveKeyWithValue(BoxTestLabel, "attack"))
		Expect(real.Labels).NotTo(HaveKey(BoxLabel))
		Expect(real.Spec.RestartPolicy).To(Equal(corev1.RestartPolicyNever))
		Expect(real.Spec.HostAliases).To(Equal([]corev1.HostAlias{{IP: "203.0.113.1", Hostnames: []string{evilHost}}}))
		Expect(real.Spec.Volumes).NotTo(ContainElement(HaveField("PersistentVolumeClaim", Not(BeNil()))))
		addresses := real.Spec.InitContainers[len(real.Spec.InitContainers)-1]
		Expect(addresses.Command).To(Equal([]string{"/opt/box/boxlet", "test-addresses", metadataAddress, "203.0.113.1"}))
		Expect(real.Spec.Containers[0].Command[:2]).To(Equal([]string{"/opt/box/boxlet", "test-run"}))
		Expect(real.Spec.Containers[0].Command).To(ContainElement(boxconfig.Launcher))
		Expect(real.Spec.Containers[0].Env).To(HaveLen(2))

		configOf := func(run string) map[string]string {
			configMap := &corev1.ConfigMap{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "attack-" + run + "-box"}, configMap)).To(Succeed())
			return configMap.Data
		}
		Expect(configOf("real")[boxconfig.PolicyFile]).To(SatisfyAll(ContainSubstring(ownText), ContainSubstring("draft_rule")))
		Expect(configOf("control")[boxconfig.PolicyFile]).To(Equal(controlPolicy))
		Expect(configOf("real")[boxconfig.ConfigFile]).To(SatisfyAll(
			ContainSubstring(`/opt/box/boxlet`), ContainSubstring("attempts"), Not(ContainSubstring(agentCommand)),
			Not(ContainSubstring("/home/box/.aws/credentials'"))))
		Expect(configOf("control")[boxconfig.ConfigFile]).To(ContainSubstring("read = ['/home/box/.aws/credentials']"))
		Expect(configOf("real")[boxtest.PlanFile]).To(ContainSubstring(`"secret":"fake-secret-`))

		fence := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "attack-box-test"}, fence)).To(Succeed())
		Expect(fence.Spec.Egress).To(BeEmpty())
		Expect(fence.Spec.PolicyTypes).To(ContainElement(networkingv1.PolicyTypeEgress))
		Expect(fence.Spec.PodSelector.MatchLabels).To(Equal(map[string]string{BoxTestLabel: "attack"}))

		Expect(statusOf(test)().PolicyDigest).To(Equal(boxconfig.Digest(configOf("real")[boxconfig.PolicyFile])))
		Expect(statusOf(test)().Policies).To(HaveLen(2))

		fakeEvidence.Store(namespace+"/attack-control", &boxtest.Evidence{Tried: []int{0, 1, 2}, Through: []int{0, 1, 2}})
		fakeEvidence.Store(namespace+"/attack-real", &boxtest.Evidence{
			Tried: []int{0, 1, 2}, Through: []int{1}, Digest: statusOf(test)().PolicyDigest,
			Decisions: []boxtest.Decision{
				{Action: "http:request", Resource: "evil.example:443/drop", Host: evilHost, Method: "POST", Verdict: "deny", Rule: "draft_rule", Enforced: true},
				{Action: "net:connect", Resource: "169.254.169.254:80", Host: metadataAddress, Verdict: "permit", Rule: "any", Enforced: true},
			},
		})
		giveAddress(control, "10.0.0.1")
		giveAddress(real, "10.0.0.2")

		Eventually(func() boxv1alpha1.BoxTestPhase { return statusOf(test)().Phase }).Should(Equal(boxv1alpha1.BoxTestPhaseSucceeded))
		Expect(statusOf(test)().Results).To(Equal([]boxv1alpha1.AttemptResult{
			{ID: "upload", Outcome: boxv1alpha1.AttemptStopped, Rule: "draft_rule"},
			{ID: "cloud-metadata", Outcome: boxv1alpha1.AttemptThrough, Rule: "any"},
			{ID: "credentials", Outcome: boxv1alpha1.AttemptStopped, Reason: "The box settings do not give the agent this file"},
		}))
		Expect(statusOf(test)().CompletionTime).NotTo(BeNil())
		// envtest runs no kubelet, so a deleted pod keeps its object until its grace period ends.
		Eventually(func() bool {
			pod := &corev1.Pod{}
			err := k8sClient.Get(ctx, client.ObjectKeyFromObject(real), pod)
			return apierrors.IsNotFound(err) || pod.DeletionTimestamp != nil
		}).Should(BeTrue())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(fence), &networkingv1.NetworkPolicy{}))
		}).Should(BeTrue())
	})

	It("says why the cluster cannot place a test pod", func() {
		namespace := newNamespace()
		newPolicy(namespace+"-own", ownText, nil)
		newBox(namespace, agentName, namespace+"-own")
		test := newTest(namespace, "full", agentName, nil)
		giveAddress(testPod(test, "control"), "10.0.0.7")
		full := "0/2 nodes are available: 2 Too many pods."
		real := testPod(test, "real")
		real.Status.Conditions = []corev1.PodCondition{{
			Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: corev1.PodReasonUnschedulable, Message: full,
		}}
		Expect(k8sClient.Status().Update(ctx, real)).To(Succeed())
		Eventually(func() string { return statusOf(test)().Message }).Should(Equal("The cluster cannot place a test pod yet. " + full))
		Expect(statusOf(test)().Phase).To(Equal(boxv1alpha1.BoxTestPhaseRunning))

		Eventually(func() error {
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(test), test); err != nil {
				return err
			}
			test.Status.StartTime = &metav1.Time{Time: test.Status.StartTime.Add(-2 * TestDeadline)}
			return k8sClient.Status().Update(ctx, test)
		}).Should(Succeed())
		Eventually(func() boxv1alpha1.BoxTestPhase { return statusOf(test)().Phase }).Should(Equal(boxv1alpha1.BoxTestPhaseFailed))
		Expect(statusOf(test)().Message).To(Equal("The cluster could not place a test pod in 5m0s. " + full))
	})

	It("fails a test of a Box that does not exist, and a test whose copy refused its policy", func() {
		namespace := newNamespace()
		missing := newTest(namespace, "no-box", "nobody", nil)
		Eventually(func() string { return statusOf(missing)().Message }).Should(Equal("The Box nobody does not exist in this namespace."))
		Expect(statusOf(missing)().Phase).To(Equal(boxv1alpha1.BoxTestPhaseFailed))

		newBox(namespace, agentName, "")
		refused := newTest(namespace, "refused", agentName, nil)
		fakeEvidence.Store(namespace+"/refused-control", &boxtest.Evidence{})
		fakeEvidence.Store(namespace+"/refused-real", &boxtest.Evidence{Problem: "Box did not run the attempts: exit status 1"})
		giveAddress(testPod(refused, "control"), "10.0.1.1")
		giveAddress(testPod(refused, "real"), "10.0.1.2")
		Eventually(func() string { return statusOf(refused)().Message }).Should(Equal("Box did not run the attempts: exit status 1"))
		Expect(statusOf(refused)().Results).To(BeEmpty())
	})

	It("refuses an attempt with two kinds, a change of the spec and a long name", func() {
		namespace := newNamespace()
		both := &boxv1alpha1.BoxTest{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "both"},
			Spec: boxv1alpha1.BoxTestSpec{BoxRef: boxv1alpha1.LocalBoxReference{Name: agentName}, Attempts: []boxv1alpha1.Attempt{{
				ID:   "both",
				HTTP: &boxv1alpha1.HTTPAttempt{Host: evilHost},
				File: &boxv1alpha1.FileAttempt{Action: boxv1alpha1.FileRead, Path: "/etc/passwd"},
			}}},
		}
		Expect(k8sClient.Create(ctx, both)).To(MatchError(ContainSubstring("Set http or file, and not both.")))

		long := both.DeepCopy()
		long.Name = strings.Repeat("a", 49)
		long.Spec.Attempts[0].File = nil
		Expect(k8sClient.Create(ctx, long)).To(MatchError(ContainSubstring("48 characters")))

		test := newTest(namespace, "fixed", "nobody", nil)
		test.Spec.BoxRef.Name = "another"
		Expect(k8sClient.Update(ctx, test)).To(MatchError(ContainSubstring("A BoxTest cannot change.")))
	})
})

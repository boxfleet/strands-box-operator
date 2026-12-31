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
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
)

const (
	setName      = "workers"
	setNamespace = "agents"
	firstMember  = "workers-0"
	secondMember = "workers-1"
	thirdMember  = "workers-2"
	otherImage   = "example.com/other:1"
	servedPort   = "http"
)

// setFixture is a BoxSet controller on a fake cluster. No Box controller runs, so a test reports
// each agent ready itself.
type setFixture struct {
	t *testing.T
	client.Client
	reconciler *BoxSetReconciler
}

func newSetFixture(t *testing.T, replicas int32, ports ...boxv1alpha1.BoxPort) *setFixture {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := boxv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	set := &boxv1alpha1.BoxSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: setNamespace, Name: setName, UID: "set-uid"},
		Spec: boxv1alpha1.BoxSetSpec{Replicas: new(replicas),
			Template: boxv1alpha1.BoxSpec{Image: agentImage, Command: []string{agentCommand}, Ports: ports}},
	}
	cluster := fake.NewClientBuilder().WithScheme(scheme).WithObjects(set).
		WithStatusSubresource(&boxv1alpha1.BoxSet{}, &boxv1alpha1.Box{}).Build()
	return &setFixture{t: t, Client: cluster, reconciler: &BoxSetReconciler{Client: cluster, Scheme: scheme}}
}

func (f *setFixture) reconcile() error {
	_, err := f.reconciler.Reconcile(context.Background(),
		ctrl.Request{NamespacedName: client.ObjectKey{Namespace: setNamespace, Name: setName}})
	return err
}

func (f *setFixture) mustReconcile() {
	f.t.Helper()
	if err := f.reconcile(); err != nil {
		f.t.Fatal(err)
	}
}

func (f *setFixture) set() *boxv1alpha1.BoxSet {
	f.t.Helper()
	set := &boxv1alpha1.BoxSet{}
	if err := f.Get(context.Background(), client.ObjectKey{Namespace: setNamespace, Name: setName}, set); err != nil {
		f.t.Fatal(err)
	}
	return set
}

func (f *setFixture) change(change func(*boxv1alpha1.BoxSet)) {
	f.t.Helper()
	set := f.set()
	change(set)
	set.Generation++
	if err := f.Update(context.Background(), set); err != nil {
		f.t.Fatal(err)
	}
}

// images returns the image of each agent of the set, by name.
func (f *setFixture) images() map[string]string {
	f.t.Helper()
	list := &boxv1alpha1.BoxList{}
	if err := f.List(context.Background(), list, client.InNamespace(setNamespace)); err != nil {
		f.t.Fatal(err)
	}
	images := map[string]string{}
	for _, box := range list.Items {
		images[box.Name] = box.Spec.Image
	}
	return images
}

func (f *setFixture) ready(names ...string) {
	f.t.Helper()
	for _, name := range names {
		box := &boxv1alpha1.Box{}
		if err := f.Get(context.Background(), client.ObjectKey{Namespace: setNamespace, Name: name}, box); err != nil {
			f.t.Fatal(err)
		}
		box.Status.ObservedGeneration = box.Generation
		meta.SetStatusCondition(&box.Status.Conditions, metav1.Condition{
			Type: boxv1alpha1.BoxConditionReady, Status: metav1.ConditionTrue, Reason: boxv1alpha1.BoxReasonRunning})
		if err := f.Status().Update(context.Background(), box); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *setFixture) wantImages(want map[string]string) {
	f.t.Helper()
	got := f.images()
	if len(got) != len(want) {
		f.t.Fatalf("agents = %v, want %v", got, want)
	}
	for name, image := range want {
		if got[name] != image {
			f.t.Fatalf("agents = %v, want %v", got, want)
		}
	}
}

func TestBoxSetCreatesAndScales(t *testing.T) {
	f := newSetFixture(t, 3)
	f.mustReconcile()
	f.wantImages(map[string]string{firstMember: agentImage, secondMember: agentImage, thirdMember: agentImage})

	box := &boxv1alpha1.Box{}
	if err := f.Get(context.Background(), client.ObjectKey{Namespace: setNamespace, Name: secondMember}, box); err != nil {
		t.Fatal(err)
	}
	if !metav1.IsControlledBy(box, f.set()) || box.Labels[BoxSetLabel] != setName {
		t.Errorf("owner = %v, labels = %v", box.OwnerReferences, box.Labels)
	}
	status := f.set().Status
	if status.Replicas != 3 || status.ReadyReplicas != 0 || status.UpdatedReplicas != 3 || status.Selector != BoxSetLabel+"="+setName {
		t.Errorf("status = %+v", status)
	}
	if meta.IsStatusConditionTrue(status.Conditions, boxv1alpha1.BoxSetConditionReady) {
		t.Error("the set is ready before its agents are")
	}

	f.ready(firstMember, secondMember, thirdMember)
	f.mustReconcile()
	if status := f.set().Status; status.ReadyReplicas != 3 || !meta.IsStatusConditionTrue(status.Conditions, boxv1alpha1.BoxSetConditionReady) {
		t.Errorf("status = %+v", status)
	}

	f.change(func(set *boxv1alpha1.BoxSet) { set.Spec.Replicas = new(int32(1)) })
	f.mustReconcile()
	f.wantImages(map[string]string{firstMember: agentImage})

	f.change(func(set *boxv1alpha1.BoxSet) { set.Spec.Replicas = new(int32(0)) })
	f.mustReconcile()
	f.wantImages(map[string]string{})
}

func TestBoxSetChangesOneAgentAtATime(t *testing.T) {
	const next = "example.com/agent:2"
	f := newSetFixture(t, 3)
	f.mustReconcile()
	f.change(func(set *boxv1alpha1.BoxSet) { set.Spec.Template.Image = next })

	// No agent is ready yet, but each one has the earlier template, so the first change starts.
	f.mustReconcile()
	f.wantImages(map[string]string{firstMember: next, secondMember: agentImage, thirdMember: agentImage})

	f.ready(secondMember, thirdMember)
	f.mustReconcile()
	f.wantImages(map[string]string{firstMember: next, secondMember: agentImage, thirdMember: agentImage})

	f.ready(firstMember)
	f.mustReconcile()
	f.wantImages(map[string]string{firstMember: next, secondMember: next, thirdMember: agentImage})
	if status := f.set().Status; status.UpdatedReplicas != 2 {
		t.Errorf("status = %+v", status)
	}

	f.ready(secondMember)
	f.mustReconcile()
	f.wantImages(map[string]string{firstMember: next, secondMember: next, thirdMember: next})
}

func TestBoxSetLeavesOtherBoxes(t *testing.T) {
	f := newSetFixture(t, 1)
	other := &boxv1alpha1.Box{
		ObjectMeta: metav1.ObjectMeta{Namespace: setNamespace, Name: "workers-7", Labels: map[string]string{BoxSetLabel: setName}},
		Spec:       boxv1alpha1.BoxSpec{Image: otherImage, Command: []string{agentCommand}},
	}
	if err := f.Create(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	f.mustReconcile()
	f.wantImages(map[string]string{firstMember: agentImage, "workers-7": otherImage})
}

func TestBoxSetService(t *testing.T) {
	f := newSetFixture(t, 2, boxv1alpha1.BoxPort{Name: servedPort, Port: 8080})
	f.mustReconcile()
	service := &corev1.Service{}
	key := client.ObjectKey{Namespace: setNamespace, Name: setName}
	if err := f.Get(context.Background(), key, service); err != nil {
		t.Fatal(err)
	}
	if service.Spec.Selector[BoxSetLabel] != setName || service.Spec.SessionAffinity != corev1.ServiceAffinityClientIP ||
		len(service.Spec.Ports) != 1 || service.Spec.Ports[0].Port != 8080 || service.Spec.Ports[0].TargetPort.StrVal != servedPort ||
		service.Labels[ManagedByLabel] != ManagedByValue || !metav1.IsControlledBy(service, f.set()) {
		t.Errorf("service = %+v, labels = %v", service.Spec, service.Labels)
	}

	f.change(func(set *boxv1alpha1.BoxSet) { set.Spec.Template.Ports = nil })
	f.mustReconcile()
	if err := f.Get(context.Background(), key, service); !apierrors.IsNotFound(err) {
		t.Errorf("the Service of a set with no port stays: %v", err)
	}
}

func TestBoxSetKeepsAServiceOfSomeoneElse(t *testing.T) {
	f := newSetFixture(t, 1, boxv1alpha1.BoxPort{Name: servedPort, Port: 8080})
	theirs := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: setNamespace, Name: setName},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "theirs"}},
	}
	if err := f.Create(context.Background(), theirs); err != nil {
		t.Fatal(err)
	}
	if err := f.reconcile(); err == nil {
		t.Fatal("the set took the Service of someone else")
	}
	if err := f.Get(context.Background(), client.ObjectKeyFromObject(theirs), theirs); err != nil || theirs.Spec.Selector["app"] != "theirs" {
		t.Errorf("service = %+v, %v", theirs.Spec, err)
	}
	condition := meta.FindStatusCondition(f.set().Status.Conditions, boxv1alpha1.BoxSetConditionReady)
	if condition == nil || condition.Reason != boxv1alpha1.BoxSetReasonServiceFailed {
		t.Errorf("condition = %+v", condition)
	}
}

func TestSetLabelOnThePod(t *testing.T) {
	reconciler := &BoxReconciler{RuntimeImage: testRuntimeImage, AppArmor: &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}}
	box := &boxv1alpha1.Box{
		ObjectMeta: metav1.ObjectMeta{Namespace: setNamespace, Name: firstMember, Labels: map[string]string{BoxSetLabel: setName}},
		Spec: boxv1alpha1.BoxSpec{Image: agentImage, Command: []string{agentCommand},
			Ports: []boxv1alpha1.BoxPort{{Name: servedPort, Port: 8080}}},
	}
	template := reconciler.buildWorkload(box, "hash").template
	if _, found := template.Labels[BoxSetLabel]; found {
		t.Error("a Box that no BoxSet made joins the Service of the set")
	}
	ports := template.Spec.Containers[0].Ports
	if len(ports) != 2 || ports[1].Name != servedPort || ports[1].ContainerPort != 8080 {
		t.Errorf("ports = %v", ports)
	}

	box.OwnerReferences = []metav1.OwnerReference{{Kind: "BoxSet", Name: setName, Controller: new(true)}}
	if got := reconciler.buildWorkload(box, "hash").template.Labels[BoxSetLabel]; got != setName {
		t.Errorf("set label = %q", got)
	}
}

func TestPodOfABoxWithAWSDestinations(t *testing.T) {
	reconciler := &BoxReconciler{RuntimeImage: testRuntimeImage, AppArmor: &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}}
	box := &boxv1alpha1.Box{
		ObjectMeta: metav1.ObjectMeta{Namespace: setNamespace, Name: firstMember},
		Spec:       boxv1alpha1.BoxSpec{Image: agentImage, Command: []string{agentCommand}},
	}
	nodeIdentityOff := func(pod corev1.PodSpec) bool {
		return slices.ContainsFunc(pod.Containers[0].Env, func(variable corev1.EnvVar) bool {
			return variable.Name == "AWS_EC2_METADATA_DISABLED" && variable.Value == "true"
		})
	}
	plain := reconciler.buildWorkload(box, "hash").template.Spec
	if plain.ServiceAccountName != "" || nodeIdentityOff(plain) {
		t.Errorf("a Box with no identity: service account %q, variables %v", plain.ServiceAccountName, plain.Containers[0].Env)
	}

	box.Spec.ServiceAccountName = "store"
	box.Spec.AWSDestinations = []string{"s3.eu-west-1.amazonaws.com/sessions"}
	pod := reconciler.buildWorkload(box, "hash").template.Spec
	if pod.ServiceAccountName != "store" || !nodeIdentityOff(pod) {
		t.Errorf("service account %q, variables %v", pod.ServiceAccountName, pod.Containers[0].Env)
	}
	if pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken {
		t.Error("the pod mounts the token of the service account")
	}
}

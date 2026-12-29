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
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	"github.com/strands-agents/box/operator/internal/boxconfig"
)

// BoxSetReconciler keeps the Boxes of each BoxSet, and the Service of a set with ports.
type BoxSetReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxsets,verbs=get;list;watch
// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxsets/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxes,verbs=create;update;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;delete

// Reconcile creates the missing agents of one BoxSet, deletes the agents above its replicas, gives
// one agent at a time a changed template, and writes its Service.
func (r *BoxSetReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	set := &boxv1alpha1.BoxSet{}
	if err := r.Get(ctx, req.NamespacedName, set); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !set.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	before := set.DeepCopy()
	members, err := r.reconcileBoxes(ctx, set)
	if err != nil {
		return ctrl.Result{}, err
	}
	serviceErr := r.reconcileService(ctx, set)

	hash := templateHash(&set.Spec.Template)
	set.Status.ObservedGeneration = set.Generation
	set.Status.Selector = BoxSetLabel + "=" + set.Name
	set.Status.Replicas, set.Status.ReadyReplicas, set.Status.UpdatedReplicas = int32(len(members)), 0, 0
	for _, box := range members {
		if box.Annotations[templateHashAnnotation] == hash {
			set.Status.UpdatedReplicas++
		}
		if boxReady(box) {
			set.Status.ReadyReplicas++
		}
	}
	want := ptr.Deref(set.Spec.Replicas, 1)
	condition := metav1.Condition{
		Type: boxv1alpha1.BoxSetConditionReady, Status: metav1.ConditionTrue, ObservedGeneration: set.Generation,
		Reason: boxv1alpha1.BoxSetReasonAllReady, Message: "Each agent runs the current template.",
	}
	switch {
	case serviceErr != nil:
		condition.Status, condition.Reason = metav1.ConditionFalse, boxv1alpha1.BoxSetReasonServiceFailed
		condition.Message = serviceErr.Error()
	case set.Status.Replicas != want || set.Status.UpdatedReplicas != want || set.Status.ReadyReplicas != want:
		condition.Status, condition.Reason = metav1.ConditionFalse, boxv1alpha1.BoxSetReasonProgressing
		condition.Message = fmt.Sprintf("%d of %d agents are ready and %d have the current template.",
			set.Status.ReadyReplicas, want, set.Status.UpdatedReplicas)
	}
	meta.SetStatusCondition(&set.Status.Conditions, condition)
	if err := r.Status().Patch(ctx, set, client.MergeFrom(before)); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	return ctrl.Result{}, serviceErr
}

// reconcileBoxes returns the agents of the set after its writes, without the agents it deleted.
func (r *BoxSetReconciler) reconcileBoxes(ctx context.Context, set *boxv1alpha1.BoxSet) ([]*boxv1alpha1.Box, error) {
	list := &boxv1alpha1.BoxList{}
	if err := r.List(ctx, list, client.InNamespace(set.Namespace), client.MatchingLabels{BoxSetLabel: set.Name}); err != nil {
		return nil, err
	}
	replicas := int(ptr.Deref(set.Spec.Replicas, 1))
	hash := templateHash(&set.Spec.Template)
	members := make([]*boxv1alpha1.Box, replicas)
	for i := range list.Items {
		box := &list.Items[i]
		if !metav1.IsControlledBy(box, set) {
			continue
		}
		index := memberIndex(set.Name, box.Name)
		if index >= 0 && index < replicas {
			members[index] = box
			continue
		}
		if box.DeletionTimestamp.IsZero() {
			if err := r.Delete(ctx, box); client.IgnoreNotFound(err) != nil {
				return nil, err
			}
		}
	}
	for index, box := range members {
		if box != nil {
			continue
		}
		box = &boxv1alpha1.Box{
			ObjectMeta: metav1.ObjectMeta{
				Name: memberName(set.Name, index), Namespace: set.Namespace,
				Labels:      map[string]string{BoxSetLabel: set.Name},
				Annotations: map[string]string{templateHashAnnotation: hash},
			},
			Spec: *set.Spec.Template.DeepCopy(),
		}
		if err := controllerutil.SetControllerReference(set, box, r.Scheme); err != nil {
			return nil, err
		}
		if err := r.Create(ctx, box); err != nil {
			if apierrors.IsAlreadyExists(err) {
				return nil, fmt.Errorf("a Box named %s exists and is not of this BoxSet", box.Name)
			}
			return nil, err
		}
		members[index] = box
	}

	// One agent gets the changed template only while each agent that has it is ready, so the set
	// never has two agents down for the change. A suspended template never becomes ready.
	var outdated *boxv1alpha1.Box
	for _, box := range members {
		if box.Annotations[templateHashAnnotation] != hash {
			if outdated == nil {
				outdated = box
			}
			continue
		}
		if !boxReady(box) && !set.Spec.Template.Suspend {
			return members, nil
		}
	}
	if outdated != nil {
		outdated.Spec = *set.Spec.Template.DeepCopy()
		if outdated.Annotations == nil {
			outdated.Annotations = map[string]string{}
		}
		outdated.Annotations[templateHashAnnotation] = hash
		if err := r.Update(ctx, outdated); err != nil {
			return nil, err
		}
	}
	return members, nil
}

// reconcileService writes the Service of a set with ports and deletes the Service of a set without.
func (r *BoxSetReconciler) reconcileService(ctx context.Context, set *boxv1alpha1.BoxSet) error {
	service := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: set.Name, Namespace: set.Namespace}}
	if len(set.Spec.Template.Ports) == 0 {
		if err := r.Get(ctx, client.ObjectKeyFromObject(service), service); err != nil {
			return client.IgnoreNotFound(err)
		}
		if !metav1.IsControlledBy(service, set) {
			return nil
		}
		return client.IgnoreNotFound(r.Delete(ctx, service))
	}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, service, func() error {
		if service.ResourceVersion != "" && !metav1.IsControlledBy(service, set) {
			return fmt.Errorf("a Service named %s exists and is not of this BoxSet", service.Name)
		}
		service.Labels = managedLabels(map[string]string{BoxSetLabel: set.Name})
		service.Spec.Selector = map[string]string{BoxSetLabel: set.Name}
		// An agent keeps a conversation in memory, so one caller stays with one agent.
		service.Spec.SessionAffinity = corev1.ServiceAffinityClientIP
		ports := make([]corev1.ServicePort, 0, len(set.Spec.Template.Ports))
		for _, port := range set.Spec.Template.Ports {
			ports = append(ports, corev1.ServicePort{
				Name: port.Name, Port: port.Port, TargetPort: intstr.FromString(port.Name), Protocol: corev1.ProtocolTCP})
		}
		service.Spec.Ports = ports
		return controllerutil.SetControllerReference(set, service, r.Scheme)
	})
	if apierrors.IsAlreadyExists(err) {
		// The cache holds only the Services of the operator, so another Service shows here.
		return fmt.Errorf("a Service named %s exists and is not of this BoxSet", service.Name)
	}
	return err
}

func memberName(set string, index int) string {
	return set + "-" + strconv.Itoa(index)
}

// memberIndex returns the index in the name of an agent of the set, or -1.
func memberIndex(set, name string) int {
	suffix, found := strings.CutPrefix(name, set+"-")
	index, err := strconv.Atoi(suffix)
	if !found || err != nil || index < 0 || memberName(set, index) != name {
		return -1
	}
	return index
}

func templateHash(template *boxv1alpha1.BoxSpec) string {
	// A BoxSpec holds no type that json cannot write.
	text, _ := json.Marshal(template)
	return boxconfig.Hash(string(text))
}

func boxReady(box *boxv1alpha1.Box) bool {
	return box.Status.ObservedGeneration == box.Generation &&
		meta.IsStatusConditionTrue(box.Status.Conditions, boxv1alpha1.BoxConditionReady)
}

// SetupWithManager sets up the controller with the Manager.
func (r *BoxSetReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&boxv1alpha1.BoxSet{}).
		Owns(&boxv1alpha1.Box{}).
		Owns(&corev1.Service{}).
		Named("boxset").
		Complete(r)
}

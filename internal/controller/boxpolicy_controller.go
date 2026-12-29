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

	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlbuilder "sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
)

// BoxPolicyReconciler reports on each BoxPolicy in its status. It never changes a spec, a label, an
// annotation or a finalizer: the policy belongs to whoever wrote it.
type BoxPolicyReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// Reconcile sets the Accepted condition of one BoxPolicy, and counts the agents that loaded it.
func (r *BoxPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	policy := &boxv1alpha2.BoxPolicy{}
	if err := r.Get(ctx, req.NamespacedName, policy); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	condition := metav1.Condition{
		Type:               boxv1alpha2.BoxPolicyConditionAccepted,
		Status:             metav1.ConditionTrue,
		Reason:             boxv1alpha2.BoxPolicyReasonAccepted,
		Message:            "The operator uses this policy.",
		ObservedGeneration: policy.Generation,
	}
	if reason, message := guardProblem(policy); reason != "" {
		condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, reason, message
	}
	boxes, reports := &boxv1alpha1.BoxList{}, &boxv1alpha1.BoxReportList{}
	if err := r.List(ctx, boxes); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.List(ctx, reports); err != nil {
		return ctrl.Result{}, err
	}
	var gets []agentKey
	for i := range boxes.Items {
		box := &boxes.Items[i]
		named := slices.Contains(ownPolicies(box), policy.Name)
		if getsPolicy(box, box.Spec.Suspend, named || len(guards([]boxv1alpha2.BoxPolicy{*policy}, box)) > 0) {
			gets = append(gets, agentKey{box.Namespace, box.Name})
		}
	}
	loaded := map[agentKey]bool{}
	for _, report := range reports.Items {
		for _, part := range report.Spec.Policies {
			if part.Name == policy.Name && part.Generation == policy.Generation {
				loaded[agentKey{report.Spec.Box.Namespace, report.Spec.Box.Name}] = true
			}
		}
	}
	count := rolloutOf(gets, loaded)
	before := policy.DeepCopy()
	policy.Status.ObservedGeneration = policy.Generation
	policy.Status.Boxes, policy.Status.Loaded, policy.Status.NotLoaded = count.gets, count.loaded, nil
	for _, box := range count.notLoaded {
		policy.Status.NotLoaded = append(policy.Status.NotLoaded, boxv1alpha2.BoxReference{Namespace: box.namespace, Name: box.name})
	}
	meta.SetStatusCondition(&policy.Status.Conditions, condition)
	if apiequality.Semantic.DeepEqual(before.Status, policy.Status) {
		return ctrl.Result{}, nil
	}
	return ctrl.Result{}, client.IgnoreNotFound(r.Status().Patch(ctx, policy, client.MergeFrom(before)))
}

// SetupWithManager sets up the controller with the Manager.
func (r *BoxPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&boxv1alpha2.BoxPolicy{}).
		// A Box that starts, stops or names another policy changes who gets each policy.
		Watches(&boxv1alpha1.Box{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
			all := &boxv1alpha2.BoxPolicyList{}
			if err := r.List(ctx, all); err != nil {
				logf.FromContext(ctx).Error(err, "Failed to list the BoxPolicies")
				return nil
			}
			names := make([]string, 0, len(all.Items))
			for i := range all.Items {
				names = append(names, all.Items[i].Name)
			}
			return policiesNamed(names)
		}), ctrlbuilder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&boxv1alpha1.BoxReport{}, handler.EnqueueRequestsFromMapFunc(func(_ context.Context, report client.Object) []reconcile.Request {
			parts := report.(*boxv1alpha1.BoxReport).Spec.Policies
			names := make([]string, 0, len(parts))
			for _, part := range parts {
				names = append(names, part.Name)
			}
			return policiesNamed(names)
		}), ctrlbuilder.WithPredicates(loadedPoliciesChanged(func(report client.Object) any {
			return report.(*boxv1alpha1.BoxReport).Spec.Policies
		}))).
		Named("boxpolicy").
		Complete(r)
}

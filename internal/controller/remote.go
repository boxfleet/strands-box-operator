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
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

// SandboxFinalizer keeps an Agent until the operator has removed its sandbox from a hosted service.
const SandboxFinalizer = "agents.boxfleet.dev/sandbox"

// remotePoll is how often the operator asks a hosted service for the state of a sandbox. The
// service sends no event.
const remotePoll = ReportInterval / 5

// runRemote brings the sandbox of an agent in a hosted service to its spec and its policies.
func (r *AgentReconciler) runRemote(ctx context.Context, core *Core, agent *agentsv1alpha1.Agent, class *agentsv1alpha1.SandboxClass, remote driver.RemoteDriver, policy policyFile) (ctrl.Result, error) {
	status := &agent.Status
	status.DesiredDigest = policy.digest
	status.Workload = nil
	condition := func(conditionType string, state metav1.ConditionStatus, reason, message string) {
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type: conditionType, Status: state, Reason: reason, Message: message, ObservedGeneration: agent.Generation,
		})
	}
	meta.RemoveStatusCondition(&status.Conditions, agentsv1alpha1.AgentConditionSandboxSettingsPreserved)

	// A pod of an earlier class must not run beside the sandbox of the service.
	s := &subject{owner: agent, agent: agent, labelKey: AgentLabel}
	if err := core.deleteOther(ctx, s, &appsv1.StatefulSet{}); err != nil {
		return ctrl.Result{}, err
	}
	sandbox := &unstructured.Unstructured{}
	sandbox.SetGroupVersionKind(SandboxGVK)
	if err := core.deleteOther(ctx, s, sandbox); err != nil && !meta.IsNoMatchError(err) {
		return ctrl.Result{}, err
	}

	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(agent.Namespace), client.MatchingLabels{AgentLabel: agent.Name}); err != nil {
		return ctrl.Result{}, err
	}
	if len(pods.Items) > 0 {
		status.Phase = agentsv1alpha1.AgentPhasePending
		condition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonWorkloadNotReady,
			"The pod of the earlier sandbox class stops. The sandbox starts after it.")
		return ctrl.Result{RequeueAfter: requeueSoon}, nil
	}

	status.NotEnforced = nil
	var unguarded []string
	for _, rule := range policy.composed.NotEnforced {
		status.NotEnforced = append(status.NotEnforced, agentsv1alpha1.NotEnforcedRule{Policy: rule.Policy, Rule: rule.Rule, Guard: rule.Guard})
		if rule.Guard {
			unguarded = append(unguarded, rule.Policy+" ("+rule.Rule+")")
		}
	}
	blocked := len(unguarded) > 0

	state, err := remote.Apply(ctx, agent, policy.composed, !agent.Spec.Suspend && !blocked)
	if err != nil {
		status.Phase = agentsv1alpha1.AgentPhaseDegraded
		condition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonSandboxError,
			"The sandbox service did not do what the operator asked: "+err.Error())
		return ctrl.Result{RequeueAfter: remotePoll}, nil
	}
	status.SandboxID = state.ID
	status.LoadedDigest = state.Digest

	if agent.Spec.Suspend || blocked {
		meta.RemoveStatusCondition(&status.Conditions, agentsv1alpha1.AgentConditionPolicyLoaded)
		if blocked {
			status.Phase = agentsv1alpha1.AgentPhaseDegraded
			condition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonRulesNotEnforced,
				"The sandbox of the agent cannot enforce these guards, so the agent does not start: "+strings.Join(unguarded, ", ")+".")
		} else {
			status.Phase = agentsv1alpha1.AgentPhaseSuspended
			condition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonSuspended, "The agent is suspended.")
		}
		return ctrl.Result{}, r.deleteReport(ctx, agent.Namespace, agent.Name)
	}

	loaded := state.Digest == policy.digest
	if loaded {
		condition(agentsv1alpha1.AgentConditionPolicyLoaded, metav1.ConditionTrue, agentsv1alpha1.AgentReasonLoaded, "The sandbox loaded the policy.")
	} else {
		message := state.Message
		if message == "" {
			message = "The sandbox has not loaded the policy yet."
		}
		condition(agentsv1alpha1.AgentConditionPolicyLoaded, metav1.ConditionFalse, agentsv1alpha1.AgentReasonLoading, message)
	}
	if state.ID != "" {
		if err := r.writeReport(ctx, agent, class, driver.Observation{Digest: state.Digest, Checked: []string{}, Unsafe: []string{}}, policy); err != nil {
			return ctrl.Result{}, err
		}
	}
	if loaded && state.Ready {
		status.Phase = agentsv1alpha1.AgentPhaseRunning
		condition(agentsv1alpha1.AgentConditionReady, metav1.ConditionTrue, agentsv1alpha1.AgentReasonRunning,
			"The agent runs under the policy that the operator wrote.")
		return ctrl.Result{RequeueAfter: remotePoll}, nil
	}
	status.Phase = agentsv1alpha1.AgentPhasePending
	message := state.Message
	if message == "" {
		message = "The sandbox has not loaded the policy yet."
	}
	condition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonWorkloadNotReady, message)
	return ctrl.Result{RequeueAfter: requeueSoon}, nil
}

// deleteRemote removes the sandbox that the class in the status of the agent runs in a hosted
// service. A class that is gone or that runs pods has no such sandbox.
func (r *AgentReconciler) deleteRemote(ctx context.Context, agent *agentsv1alpha1.Agent) error {
	if agent.Status.SandboxClass == "" {
		return nil
	}
	class := &agentsv1alpha1.SandboxClass{}
	if err := r.Get(ctx, client.ObjectKey{Name: agent.Status.SandboxClass}, class); err != nil {
		if apierrors.IsNotFound(err) {
			logf.FromContext(ctx).Info("The SandboxClass is gone, so the operator cannot remove the sandbox of the agent", "sandboxID", agent.Status.SandboxID)
			return nil
		}
		return err
	}
	sandbox, err := r.Drivers.For(class)
	if err != nil {
		logf.FromContext(ctx).Info("The operator cannot use the SandboxClass to remove the sandbox of the agent", "reason", err.Error())
		return nil
	}
	if remote, ok := sandbox.(driver.RemoteDriver); ok {
		return remote.Delete(ctx, agent)
	}
	return nil
}

// release removes the sandbox of a deleted agent, then lets the cluster remove the agent.
func (r *AgentReconciler) release(ctx context.Context, agent *agentsv1alpha1.Agent) error {
	if !controllerutil.ContainsFinalizer(agent, SandboxFinalizer) {
		return nil
	}
	if err := r.deleteRemote(ctx, agent); err != nil {
		return err
	}
	patch := client.MergeFrom(agent.DeepCopy())
	controllerutil.RemoveFinalizer(agent, SandboxFinalizer)
	return client.IgnoreNotFound(r.Patch(ctx, agent, patch))
}

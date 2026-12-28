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
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlbuilder "sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
	"github.com/strands-agents/box/operator/internal/drivers"
)

// AgentReconciler reconciles an Agent: an agent in the sandbox type that its SandboxClass names.
type AgentReconciler struct {
	client.Client
	Scheme  *runtime.Scheme
	Drivers *drivers.Registry
	Now     func() time.Time
}

// +kubebuilder:rbac:groups=agents.boxfleet.dev,resources=agents,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=agents.boxfleet.dev,resources=agents/finalizers,verbs=update
// +kubebuilder:rbac:groups=agents.boxfleet.dev,resources=agents/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=agents.boxfleet.dev,resources=agentpolicies;sandboxclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=agents.boxfleet.dev,resources=agentpolicies/status;sandboxclasses/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=agents.boxfleet.dev,resources=agentreports,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete

// Reconcile brings one Agent to what its spec, its class and its policies ask for.
func (r *AgentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	agent := &agentsv1alpha1.Agent{}
	if err := r.Get(ctx, req.NamespacedName, agent); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.deleteReport(ctx, req.Namespace, req.Name)
		}
		return ctrl.Result{}, err
	}
	if agent.DeletionTimestamp != nil {
		if err := r.deleteReport(ctx, agent.Namespace, agent.Name); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.release(ctx, agent)
	}
	// A hosted service keeps the sandbox of an agent after the agent is gone, so each agent
	// stays until the operator has removed its sandbox.
	if !controllerutil.ContainsFinalizer(agent, SandboxFinalizer) {
		patch := client.MergeFrom(agent.DeepCopy())
		controllerutil.AddFinalizer(agent, SandboxFinalizer)
		if err := r.Patch(ctx, agent, patch); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}

	before := agent.DeepCopy()
	agent.Status.ObservedGeneration = agent.Generation
	result, err := r.reconcile(ctx, agent)
	if statusErr := r.Status().Patch(ctx, agent, client.MergeFrom(before)); statusErr != nil && err == nil {
		err = client.IgnoreNotFound(statusErr)
	}
	return result, err
}

func (r *AgentReconciler) reconcile(ctx context.Context, agent *agentsv1alpha1.Agent) (ctrl.Result, error) {
	noSandbox := func(reason, message string) (ctrl.Result, error) {
		agent.Status.Phase = agentsv1alpha1.AgentPhasePending
		meta.SetStatusCondition(&agent.Status.Conditions, metav1.Condition{
			Type: agentsv1alpha1.AgentConditionReady, Status: metav1.ConditionFalse, Reason: reason, Message: message, ObservedGeneration: agent.Generation,
		})
		return ctrl.Result{}, nil
	}
	class, name, err := r.classFor(ctx, agent)
	if err != nil {
		return ctrl.Result{}, err
	}
	if agent.Status.SandboxID != "" && agent.Status.SandboxClass != name {
		if err := r.deleteRemote(ctx, agent); err != nil {
			return ctrl.Result{}, err
		}
		agent.Status.SandboxID = ""
	}
	agent.Status.SandboxClass = name
	if name == "" {
		return noSandbox(agentsv1alpha1.AgentReasonNoSandboxClass,
			"The agent names no SandboxClass, its namespace names none, and the cluster has no default SandboxClass.")
	}
	if class == nil {
		return noSandbox(agentsv1alpha1.AgentReasonNoSandboxClass, "The SandboxClass "+name+" does not exist.")
	}
	sandbox, err := r.Drivers.For(class)
	if err != nil {
		return noSandbox(agentsv1alpha1.AgentReasonSandboxClassInvalid, "The operator cannot use the SandboxClass "+name+": "+err.Error())
	}

	policy, err := r.policyFor(ctx, agent, sandbox)
	if err != nil {
		return ctrl.Result{}, err
	}
	core := &Core{Client: r.Client, Scheme: r.Scheme, Now: r.Now}
	pods, inPod := sandbox.(driver.PodDriver)
	if !inPod {
		return r.runRemote(ctx, core, agent, class, sandbox.(driver.RemoteDriver), policy)
	}
	return core.run(ctx, &subject{
		owner:    agent,
		agent:    agent,
		noun:     "agent",
		labelKey: AgentLabel,
		driver:   pods,
		policy:   policy,
		report: func(ctx context.Context, run driver.Observation) error {
			return r.writeReport(ctx, agent, class, run, policy)
		},
		noReport: func(ctx context.Context) error { return r.deleteReport(ctx, agent.Namespace, agent.Name) },
	})
}

// classFor returns the SandboxClass of an agent and its name: the class that the agent names, then
// the class that its namespace names, then the default class of the cluster. The class is nil when
// no object has the name.
func (r *AgentReconciler) classFor(ctx context.Context, agent *agentsv1alpha1.Agent) (*agentsv1alpha1.SandboxClass, string, error) {
	name := agent.Spec.SandboxClassName
	if name == "" {
		namespace := &corev1.Namespace{}
		if err := r.Get(ctx, client.ObjectKey{Name: agent.Namespace}, namespace); err != nil {
			return nil, "", err
		}
		name = namespace.Annotations[agentsv1alpha1.NamespaceClassAnnotation]
	}
	if name == "" {
		classes := &agentsv1alpha1.SandboxClassList{}
		if err := r.List(ctx, classes); err != nil {
			return nil, "", err
		}
		var defaults []string
		for i := range classes.Items {
			if classes.Items[i].Annotations[agentsv1alpha1.DefaultClassAnnotation] == "true" {
				defaults = append(defaults, classes.Items[i].Name)
			}
		}
		if len(defaults) == 0 {
			return nil, "", nil
		}
		// Two default classes are a mistake of the admin. The first name keeps the choice stable.
		name = slices.Min(defaults)
	}
	class := &agentsv1alpha1.SandboxClass{}
	if err := r.Get(ctx, client.ObjectKey{Name: name}, class); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, name, nil
		}
		return nil, "", err
	}
	return class, name, nil
}

// policyFor composes the policy of an Agent: its own policies, then each guard that reaches it.
// A policy gives the sandbox its rules and the text in the language of that sandbox.
func (r *AgentReconciler) policyFor(ctx context.Context, agent *agentsv1alpha1.Agent, sandbox driver.Driver) (policyFile, error) {
	all := &agentsv1alpha1.AgentPolicyList{}
	if err := r.List(ctx, all); err != nil {
		return policyFile{}, err
	}
	part := func(policy *agentsv1alpha1.AgentPolicy, guard bool) driver.PolicyPart {
		out := driver.PolicyPart{Name: policy.Name, Rules: policy.Spec.Rules, Guard: guard}
		for _, native := range policy.Spec.Native {
			if native.Driver == sandbox.Name() {
				out.Text = native.Text
			}
		}
		return out
	}
	var file policyFile
	existing := make(map[string]*agentsv1alpha1.AgentPolicy, len(all.Items))
	for i := range all.Items {
		if all.Items[i].DeletionTimestamp == nil {
			existing[all.Items[i].Name] = &all.Items[i]
		}
	}
	own := map[string]bool{}
	for _, ref := range agent.Spec.PolicyRefs {
		own[ref.Name] = true
		if policy, ok := existing[ref.Name]; ok {
			file.parts = append(file.parts, part(policy, false))
		} else {
			file.missing = append(file.missing, ref.Name)
		}
	}
	for _, guard := range agentGuards(all.Items, agent) {
		if !own[guard.Name] {
			file.parts = append(file.parts, part(guard, true))
		}
	}
	return composedBy(sandbox, file), nil
}

// agentGuardProblem says why the operator leaves a guard out of every agent. A policy with no
// namespace selector and no agents is not a guard and has no problem.
func agentGuardProblem(policy *agentsv1alpha1.AgentPolicy) (reason, message string) {
	selector := policy.Spec.NamespaceSelector
	if selector == nil && policy.Spec.Agents == nil {
		return "", ""
	}
	if selector != nil && policy.Spec.Agents != nil {
		return agentsv1alpha1.AgentPolicyReasonAgentsAndSelector,
			"A policy names agents or selects namespaces, not the two. No agent gets it."
	}
	if selector != nil {
		if _, err := metav1.LabelSelectorAsSelector(selector); err != nil {
			return agentsv1alpha1.AgentPolicyReasonBadSelector, "The namespace selector is not valid: " + err.Error()
		}
		for key := range selector.MatchLabels {
			if key != NamespaceNameLabel {
				return agentsv1alpha1.AgentPolicyReasonBadSelector, selectorKeyMessage(key)
			}
		}
		for _, expression := range selector.MatchExpressions {
			if expression.Key != NamespaceNameLabel {
				return agentsv1alpha1.AgentPolicyReasonBadSelector, selectorKeyMessage(expression.Key)
			}
		}
	}
	permits := driver.RulesPermit(policy.Spec.Rules)
	for _, native := range policy.Spec.Native {
		permits = permits || drivers.NativePermits(native.Driver, native.Text)
	}
	if permits {
		return agentsv1alpha1.AgentPolicyReasonGuardPermits,
			"A guard can only forbid. This policy has a rule that permits, so no agent gets it."
	}
	return "", ""
}

// agentGuards returns the guards that reach an Agent, sorted by name.
func agentGuards(policies []agentsv1alpha1.AgentPolicy, agent *agentsv1alpha1.Agent) []*agentsv1alpha1.AgentPolicy {
	namespace := labels.Set{NamespaceNameLabel: agent.Namespace}
	named := func(refs []agentsv1alpha1.AgentReference) bool {
		return slices.Contains(refs, agentsv1alpha1.AgentReference{Namespace: agent.Namespace, Name: agent.Name})
	}
	var out []*agentsv1alpha1.AgentPolicy
	for i := range policies {
		policy := &policies[i]
		if (policy.Spec.NamespaceSelector == nil && policy.Spec.Agents == nil) || policy.DeletionTimestamp != nil {
			continue
		}
		if reason, _ := agentGuardProblem(policy); reason != "" || named(policy.Spec.ExemptAgents) {
			continue
		}
		if policy.Spec.Agents != nil {
			if named(*policy.Spec.Agents) {
				out = append(out, policy)
			}
			continue
		}
		if selector, _ := metav1.LabelSelectorAsSelector(policy.Spec.NamespaceSelector); selector.Matches(namespace) {
			out = append(out, policy)
		}
	}
	slices.SortFunc(out, func(a, b *agentsv1alpha1.AgentPolicy) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// writeReport records what the sandbox says it loaded. The policy names come from the operator
// only when the sandbox loaded exactly the policy that the operator composed from them.
func (r *AgentReconciler) writeReport(ctx context.Context, agent *agentsv1alpha1.Agent, class *agentsv1alpha1.SandboxClass, run driver.Observation, policy policyFile) error {
	report := &agentsv1alpha1.AgentReport{ObjectMeta: metav1.ObjectMeta{Name: ReportName(agent.Namespace, agent.Name)}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, report, func() error {
		policies := []agentsv1alpha1.LoadedPolicy{}
		switch {
		case run.Digest == policy.digest:
			for _, part := range policy.composed.Parts {
				policies = append(policies, agentsv1alpha1.LoadedPolicy{Name: part.Name, Digest: part.Digest})
			}
		case run.Digest == report.Spec.LoadedDigest && report.Spec.Policies != nil:
			policies = report.Spec.Policies
		}
		report.Labels = managedLabels(map[string]string{AgentLabel: agent.Name})
		report.Spec = agentsv1alpha1.AgentReportSpec{
			Agent:        agentsv1alpha1.AgentReference{Namespace: agent.Namespace, Name: agent.Name},
			SandboxClass: class.Name,
			Driver:       class.Spec.Driver,
			LoadedDigest: run.Digest,
			Policies:     policies,
			ObservedAt:   metav1.NewTime(r.Now().UTC().Truncate(time.Second)),
			Checked:      run.Checked,
			Unsafe:       run.Unsafe,
		}
		return nil
	})
	return err
}

func (r *AgentReconciler) deleteReport(ctx context.Context, namespace, name string) error {
	report := &agentsv1alpha1.AgentReport{ObjectMeta: metav1.ObjectMeta{Name: ReportName(namespace, name)}}
	return client.IgnoreNotFound(r.Delete(ctx, report))
}

// SetupWithManager sets up the controller with the Manager. It does not watch the Sandbox kind,
// which a cluster can lack: a change of a Sandbox reaches the controller through its pod.
func (r *AgentReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Now == nil {
		r.Now = time.Now
	}
	changed := ctrlbuilder.WithPredicates(predicate.GenerationChangedPredicate{})
	return ctrl.NewControllerManagedBy(mgr).
		For(&agentsv1alpha1.Agent{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&appsv1.StatefulSet{}).
		Watches(&agentsv1alpha1.AgentPolicy{}, handler.EnqueueRequestsFromMapFunc(r.agentsIn("")), changed).
		Watches(&agentsv1alpha1.SandboxClass{}, handler.EnqueueRequestsFromMapFunc(r.agentsIn(""))).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, namespace client.Object) []reconcile.Request {
			return r.agentsIn(namespace.GetName())(ctx, namespace)
		}), ctrlbuilder.WithPredicates(predicate.AnnotationChangedPredicate{})).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(agentOfPod(AgentLabel))).
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Named("agent").
		Complete(r)
}

// agentsIn maps an object to every Agent of a namespace, or of the cluster when the name is empty.
func (r *AgentReconciler) agentsIn(namespace string) handler.MapFunc {
	return func(ctx context.Context, _ client.Object) []reconcile.Request {
		agents := &agentsv1alpha1.AgentList{}
		if err := r.List(ctx, agents, client.InNamespace(namespace)); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to list the Agents")
			return nil
		}
		requests := make([]reconcile.Request, 0, len(agents.Items))
		for i := range agents.Items {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&agents.Items[i])})
		}
		return requests
	}
}

// AgentPolicyReconciler reports on each AgentPolicy in its status.
type AgentPolicyReconciler struct {
	client.Client
}

// Reconcile sets the Accepted condition of one AgentPolicy.
func (r *AgentPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	policy := &agentsv1alpha1.AgentPolicy{}
	if err := r.Get(ctx, req.NamespacedName, policy); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	condition := metav1.Condition{
		Type: agentsv1alpha1.AgentPolicyConditionAccepted, Status: metav1.ConditionTrue,
		Reason: agentsv1alpha1.AgentPolicyReasonAccepted, Message: "The operator uses this policy.", ObservedGeneration: policy.Generation,
	}
	if reason, message := agentGuardProblem(policy); reason != "" {
		condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, reason, message
	}
	before := policy.DeepCopy()
	policy.Status.ObservedGeneration = policy.Generation
	if !meta.SetStatusCondition(&policy.Status.Conditions, condition) && before.Status.ObservedGeneration == policy.Generation {
		return ctrl.Result{}, nil
	}
	return ctrl.Result{}, client.IgnoreNotFound(r.Status().Patch(ctx, policy, client.MergeFrom(before)))
}

// SetupWithManager sets up the controller with the Manager.
func (r *AgentPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&agentsv1alpha1.AgentPolicy{}).Named("agentpolicy").Complete(r)
}

// SandboxClassReconciler reports in the status of each SandboxClass if the operator can use it.
type SandboxClassReconciler struct {
	client.Client
	Drivers *drivers.Registry
}

// Reconcile sets the Accepted condition of one SandboxClass.
func (r *SandboxClassReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	class := &agentsv1alpha1.SandboxClass{}
	if err := r.Get(ctx, req.NamespacedName, class); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	condition := metav1.Condition{
		Type: agentsv1alpha1.SandboxClassConditionAccepted, Status: metav1.ConditionTrue,
		Reason: agentsv1alpha1.SandboxClassReasonAccepted, Message: "Agents can run in this class.", ObservedGeneration: class.Generation,
	}
	if _, err := r.Drivers.For(class); err != nil {
		condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, agentsv1alpha1.SandboxClassReasonInvalidSettings, err.Error()
	}
	before := class.DeepCopy()
	class.Status.ObservedGeneration = class.Generation
	if !meta.SetStatusCondition(&class.Status.Conditions, condition) && before.Status.ObservedGeneration == class.Generation {
		return ctrl.Result{}, nil
	}
	return ctrl.Result{}, client.IgnoreNotFound(r.Status().Patch(ctx, class, client.MergeFrom(before)))
}

// SetupWithManager sets up the controller with the Manager.
func (r *SandboxClassReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&agentsv1alpha1.SandboxClass{}).Named("sandboxclass").Complete(r)
}

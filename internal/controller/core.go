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
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

// SandboxGVK is the Agent Sandbox kind that can run an agent in place of a StatefulSet.
var SandboxGVK = schema.GroupVersionKind{Group: "agents.x-k8s.io", Version: "v1beta1", Kind: "Sandbox"}

// Core runs one agent in its sandbox. A Box and an Agent share it.
type Core struct {
	client.Client
	Scheme *runtime.Scheme
	Now    func() time.Time
}

// policyFile is the policy the operator wants an agent to load.
type policyFile struct {
	parts  []driver.PolicyPart
	text   string
	digest string
	// composed names each part as the sandbox gets it, and the rules that the sandbox cannot enforce.
	composed driver.Policy
	// missing names the policies that the agent references and that do not exist.
	missing []string
}

func composedBy(d driver.Driver, file policyFile) policyFile {
	file.composed = d.Compose(file.parts)
	file.text, file.digest = file.composed.Text, file.composed.Digest
	return file
}

// subject is one agent as the core sees it. The stored object is a Box or an Agent.
type subject struct {
	// owner is the stored object. It owns what the core creates.
	owner client.Object
	// agent holds the spec in the neutral form. The core writes the status into it.
	agent *agentsv1alpha1.Agent
	// noun is what messages call the object.
	noun string
	// labelKey is the label that names the agent on its pod.
	labelKey string
	driver   driver.PodDriver
	policy   policyFile
	report   func(ctx context.Context, run driver.Observation) error
	noReport func(ctx context.Context) error
}

func (s *subject) labels() map[string]string {
	return managedLabels(map[string]string{s.labelKey: s.agent.Name})
}

func (s *subject) setCondition(conditionType string, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&s.agent.Status.Conditions, metav1.Condition{
		Type: conditionType, Status: status, Reason: reason, Message: message, ObservedGeneration: s.agent.Generation,
	})
}

// run brings the workload, the policy and the report of one agent to what its spec and its
// policies ask for.
func (c *Core) run(ctx context.Context, s *subject) (ctrl.Result, error) {
	status := &s.agent.Status
	policy := s.policy
	status.DesiredDigest = policy.digest

	plan, err := s.driver.Plan(s.agent, policy.composed, configMapName(s.agent.Name))
	if err != nil {
		status.Phase = agentsv1alpha1.AgentPhaseDegraded
		s.setCondition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonConfigInvalid, err.Error())
		return ctrl.Result{}, nil
	}

	status.NotEnforced = nil
	var unguarded []string
	for _, rule := range slices.Concat(policy.composed.NotEnforced, plan.NotEnforced) {
		status.NotEnforced = append(status.NotEnforced, agentsv1alpha1.NotEnforcedRule{Policy: rule.Policy, Rule: rule.Rule, Guard: rule.Guard})
		if rule.Guard {
			unguarded = append(unguarded, rule.Policy+" ("+rule.Rule+")")
		}
	}
	blocked := len(unguarded) > 0

	// The policy exists before the workload, so no agent starts without its complete policy.
	if err := c.applyConfigMap(ctx, s, plan.Files); err != nil {
		return ctrl.Result{}, err
	}
	if err := c.applyEgress(ctx, s, plan.Egress); err != nil {
		return ctrl.Result{}, err
	}
	if err := c.applyWorkload(ctx, s, plan, policy.digest, !s.agent.Spec.Suspend && !blocked); err != nil {
		if meta.IsNoMatchError(err) {
			status.Phase = agentsv1alpha1.AgentPhaseDegraded
			s.setCondition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonWorkloadMissing,
				"The cluster does not have the "+SandboxGVK.Kind+" kind of "+SandboxGVK.Group+". Install Agent Sandbox.")
			return ctrl.Result{RequeueAfter: ReportInterval}, nil
		}
		return ctrl.Result{}, err
	}

	if s.agent.Spec.Suspend || blocked {
		status.LoadedDigest = ""
		meta.RemoveStatusCondition(&status.Conditions, agentsv1alpha1.AgentConditionPolicyLoaded)
		meta.RemoveStatusCondition(&status.Conditions, agentsv1alpha1.AgentConditionSandboxSettingsPreserved)
		if blocked {
			status.Phase = agentsv1alpha1.AgentPhaseDegraded
			s.setCondition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonRulesNotEnforced,
				"The sandbox of the "+s.noun+" cannot enforce these guards, so the "+s.noun+" does not start: "+strings.Join(unguarded, ", ")+".")
		} else {
			status.Phase = agentsv1alpha1.AgentPhaseSuspended
			s.setCondition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonSuspended, "The "+s.noun+" is suspended.")
		}
		return ctrl.Result{}, s.noReport(ctx)
	}

	pod, err := c.podOf(ctx, s)
	if err != nil {
		return ctrl.Result{}, err
	}
	if pod == nil || pod.Annotations[ConfigHashAnnotation] != plan.Hash {
		status.Phase = agentsv1alpha1.AgentPhasePending
		s.setCondition(agentsv1alpha1.AgentConditionPolicyLoaded, metav1.ConditionUnknown, agentsv1alpha1.AgentReasonNoAnswer, "No pod runs the "+s.noun+" yet.")
		s.setCondition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonWorkloadNotReady, "No pod runs the "+s.noun+" yet.")
		return ctrl.Result{}, nil
	}

	if changed := s.driver.LostSettings(pod); len(changed) > 0 {
		s.setCondition(agentsv1alpha1.AgentConditionSandboxSettingsPreserved, metav1.ConditionFalse, agentsv1alpha1.AgentReasonChangedByCluster,
			"The cluster changed the pod: "+strings.Join(changed, ", ")+". The sandbox cannot start.")
	} else {
		s.setCondition(agentsv1alpha1.AgentConditionSandboxSettingsPreserved, metav1.ConditionTrue, agentsv1alpha1.AgentReasonPreserved,
			"The pod keeps the settings that the sandbox needs.")
	}

	if differences := podDifferences(pod, &plan.Pod); len(differences) > 0 {
		status.Phase = agentsv1alpha1.AgentPhaseDegraded
		s.setCondition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonPodChanged,
			"The pod is not the pod that the operator asked for: "+strings.Join(differences, ", ")+".")
		return ctrl.Result{RequeueAfter: requeueSoon}, nil
	}

	// A Sandbox carries the annotation in its pod template, and its controller copies it to the pod.
	if plan.Workload != driver.WorkloadSandbox && pod.Annotations[PolicyDigestAnnotation] != policy.digest {
		patch := client.MergeFrom(pod.DeepCopy())
		metav1.SetMetaDataAnnotation(&pod.ObjectMeta, PolicyDigestAnnotation, policy.digest)
		if err := c.Patch(ctx, pod, patch); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}

	loaded := c.observe(ctx, s, pod)
	ready := podReady(pod)
	switch {
	case loaded && ready:
		status.Phase = agentsv1alpha1.AgentPhaseRunning
		s.setCondition(agentsv1alpha1.AgentConditionReady, metav1.ConditionTrue, agentsv1alpha1.AgentReasonRunning,
			"The agent runs under the policy that the operator wrote.")
		return ctrl.Result{RequeueAfter: ReportInterval}, nil
	case meta.IsStatusConditionFalse(status.Conditions, agentsv1alpha1.AgentConditionPolicyLoaded):
		status.Phase = agentsv1alpha1.AgentPhaseDegraded
		s.setCondition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonRefused,
			"The agent runs under an older policy, because the sandbox refused the new one.")
		return ctrl.Result{RequeueAfter: ReportInterval}, nil
	}
	if ready {
		status.Phase = agentsv1alpha1.AgentPhaseRunning
	} else {
		status.Phase = agentsv1alpha1.AgentPhasePending
	}
	s.setCondition(agentsv1alpha1.AgentConditionReady, metav1.ConditionFalse, agentsv1alpha1.AgentReasonWorkloadNotReady,
		"The sandbox has not loaded the policy yet.")
	return ctrl.Result{RequeueAfter: requeueSoon}, nil
}

func configMapName(agent string) string {
	return agent + "-box"
}

func (c *Core) applyConfigMap(ctx context.Context, s *subject, files map[string]string) error {
	configMap := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: configMapName(s.agent.Name), Namespace: s.agent.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, c.Client, configMap, func() error {
		configMap.Labels = s.labels()
		configMap.Data = files
		return controllerutil.SetControllerReference(s.owner, configMap, c.Scheme)
	})
	return err
}

// applyEgress writes the NetworkPolicy of an agent whose sandbox leaves the network to the cluster.
// The policy exists before the workload, so the pod never runs with an open network.
func (c *Core) applyEgress(ctx context.Context, s *subject, egress *[]networkingv1.NetworkPolicyEgressRule) error {
	if egress == nil {
		return nil
	}
	policy := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: s.agent.Name + "-egress", Namespace: s.agent.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, c.Client, policy, func() error {
		policy.Labels = s.labels()
		policy.Spec = networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{s.labelKey: s.agent.Name}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress:      *egress,
		}
		return controllerutil.SetControllerReference(s.owner, policy, c.Scheme)
	})
	return err
}

// observe reads what the running sandbox says it loaded, sets the PolicyLoaded condition and writes
// the report. It returns true when the sandbox runs under the wanted policy.
func (c *Core) observe(ctx context.Context, s *subject, pod *corev1.Pod) bool {
	policy := s.policy
	run, err := s.driver.Observe(ctx, pod)
	if err != nil || run.Digest == "" {
		message := "The sandbox has not reported a policy yet."
		if err != nil {
			message = "The operator cannot read what the sandbox loaded: " + err.Error()
		}
		s.setCondition(agentsv1alpha1.AgentConditionPolicyLoaded, metav1.ConditionUnknown, agentsv1alpha1.AgentReasonNoAnswer, message)
		return false
	}
	s.agent.Status.LoadedDigest = run.Digest
	if err := s.report(ctx, run); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to write the report")
	}
	note := ""
	if len(policy.missing) > 0 {
		note = fmt.Sprintf(" The %s names policies that do not exist, so the file leaves them out: %s.",
			s.noun, strings.Join(policy.missing, ", "))
	}
	switch {
	case run.Digest == policy.digest:
		s.setCondition(agentsv1alpha1.AgentConditionPolicyLoaded, metav1.ConditionTrue, agentsv1alpha1.AgentReasonLoaded,
			"The sandbox loaded the policy."+note)
		return true
	case run.Refusal != "" && run.RefusedDigest == policy.digest:
		s.setCondition(agentsv1alpha1.AgentConditionPolicyLoaded, metav1.ConditionFalse, agentsv1alpha1.AgentReasonRefused,
			"The sandbox refused the policy and keeps the earlier one: "+run.Refusal)
	default:
		s.setCondition(agentsv1alpha1.AgentConditionPolicyLoaded, metav1.ConditionUnknown, agentsv1alpha1.AgentReasonLoading,
			"The sandbox still runs under an earlier policy."+note)
	}
	return false
}

func (c *Core) podOf(ctx context.Context, s *subject) (*corev1.Pod, error) {
	pods := &corev1.PodList{}
	if err := c.List(ctx, pods, client.InNamespace(s.agent.Namespace), client.MatchingLabels{s.labelKey: s.agent.Name}); err != nil {
		return nil, err
	}
	for i := range pods.Items {
		if pods.Items[i].DeletionTimestamp == nil {
			return &pods.Items[i], nil
		}
	}
	return nil, nil
}

// workload is the part of an agent that the StatefulSet and the Sandbox share.
type workload struct {
	labels   map[string]string
	selector map[string]string
	template corev1.PodTemplateSpec
	claims   []corev1.PersistentVolumeClaim
	running  bool
}

func newWorkload(s *subject, plan driver.PodPlan, running bool) workload {
	labels := s.labels()
	claims := make([]corev1.PersistentVolumeClaim, len(plan.Claims))
	for i := range plan.Claims {
		claims[i] = *plan.Claims[i].DeepCopy()
		claims[i].Labels = labels
	}
	return workload{
		labels:   labels,
		selector: map[string]string{s.labelKey: s.agent.Name},
		template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: map[string]string{ConfigHashAnnotation: plan.Hash}},
			Spec:       plan.Pod,
		},
		claims:  claims,
		running: running,
	}
}

// applyWorkload creates or updates the one workload of the agent and removes a workload of the
// other kind, so that a change of the setting never leaves two pods for one agent.
func (c *Core) applyWorkload(ctx context.Context, s *subject, plan driver.PodPlan, policyDigest string, running bool) error {
	w := newWorkload(s, plan, running)
	name := s.agent.Name
	if plan.Workload == driver.WorkloadSandbox {
		w.template.Annotations[PolicyDigestAnnotation] = policyDigest
		if err := c.deleteOther(ctx, s, &appsv1.StatefulSet{}); err != nil {
			return err
		}
		s.agent.Status.Workload = &corev1.TypedLocalObjectReference{APIGroup: new(SandboxGVK.Group), Kind: SandboxGVK.Kind, Name: name}
		return c.applySandbox(ctx, s, w)
	}
	sandbox := &unstructured.Unstructured{}
	sandbox.SetGroupVersionKind(SandboxGVK)
	if err := c.deleteOther(ctx, s, sandbox); err != nil && !meta.IsNoMatchError(err) {
		return err
	}
	s.agent.Status.Workload = &corev1.TypedLocalObjectReference{APIGroup: new(appsv1.GroupName), Kind: "StatefulSet", Name: name}
	return c.applyStatefulSet(ctx, s, w)
}

func (c *Core) deleteOther(ctx context.Context, s *subject, other client.Object) error {
	other.SetNamespace(s.agent.Namespace)
	other.SetName(s.agent.Name)
	return client.IgnoreNotFound(c.Delete(ctx, other, client.PropagationPolicy(metav1.DeletePropagationForeground)))
}

func (c *Core) applyStatefulSet(ctx context.Context, s *subject, w workload) error {
	replicas := int32(0)
	if w.running {
		replicas = 1
	}
	desired := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: s.agent.Name, Namespace: s.agent.Namespace, Labels: w.labels},
		Spec: appsv1.StatefulSetSpec{
			Replicas:    &replicas,
			ServiceName: s.agent.Name,
			Selector:    &metav1.LabelSelector{MatchLabels: w.selector},
			// One run owns one state directory, so the old pod must stop before the new one starts.
			UpdateStrategy: appsv1.StatefulSetUpdateStrategy{Type: appsv1.RollingUpdateStatefulSetStrategyType},
			PersistentVolumeClaimRetentionPolicy: &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
				WhenDeleted: appsv1.DeletePersistentVolumeClaimRetentionPolicyType,
				WhenScaled:  appsv1.RetainPersistentVolumeClaimRetentionPolicyType,
			},
			VolumeClaimTemplates: w.claims,
			Template:             w.template,
		},
	}
	hash, err := specHash(desired.Spec)
	if err != nil {
		return err
	}
	desired.Annotations = map[string]string{specHashAnnotation: hash}
	if err := controllerutil.SetControllerReference(s.owner, desired, c.Scheme); err != nil {
		return err
	}

	existing := &appsv1.StatefulSet{}
	err = c.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if apierrors.IsNotFound(err) {
		return c.created(ctx, s, desired)
	}
	if err != nil || asWritten(s, existing, hash) {
		return err
	}
	metav1.SetMetaDataAnnotation(&existing.ObjectMeta, specHashAnnotation, hash)
	// The cluster refuses a change of these three fields, and it stored them with its defaults.
	spec := desired.Spec
	spec.Selector, spec.ServiceName, spec.VolumeClaimTemplates = existing.Spec.Selector, existing.Spec.ServiceName, existing.Spec.VolumeClaimTemplates
	existing.Spec = spec
	return c.replaced(ctx, s, existing)
}

// asWritten is true when the workload is what the operator wrote last. The hash annotation alone
// does not show it: who edits the workload leaves the annotation as it is. The generation changes
// with every change of the spec, and the status that holds it needs another permission.
func asWritten(s *subject, existing client.Object, hash string) bool {
	return existing.GetAnnotations()[specHashAnnotation] == hash && existing.GetGeneration() == s.agent.Status.WorkloadGeneration
}

func (c *Core) created(ctx context.Context, s *subject, desired client.Object) error {
	if err := c.Create(ctx, desired); err != nil {
		return err
	}
	s.agent.Status.WorkloadGeneration = desired.GetGeneration()
	return nil
}

// replaced writes the whole object, so a field that someone added to the pod template does not stay.
func (c *Core) replaced(ctx context.Context, s *subject, existing client.Object) error {
	if err := c.Update(ctx, existing); err != nil {
		return err
	}
	s.agent.Status.WorkloadGeneration = existing.GetGeneration()
	return nil
}

func (c *Core) applySandbox(ctx context.Context, s *subject, w workload) error {
	mode := "Suspended"
	if w.running {
		mode = "Running"
	}
	// The Sandbox schema has no creationTimestamp, and the typed structs always write one.
	template, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&corev1.PodTemplateSpec{Spec: w.template.Spec})
	if err != nil {
		return err
	}
	template["metadata"] = map[string]any{"labels": toAny(w.template.Labels), "annotations": toAny(w.template.Annotations)}
	claims := make([]any, 0, len(w.claims))
	for i := range w.claims {
		claim, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&corev1.PersistentVolumeClaim{Spec: w.claims[i].Spec})
		if err != nil {
			return err
		}
		claims = append(claims, map[string]any{
			"metadata": map[string]any{"name": w.claims[i].Name, "labels": toAny(w.labels)},
			"spec":     claim["spec"],
		})
	}
	spec := map[string]any{
		"operatingMode":   mode,
		"failedPodPolicy": "Recreate",
		"podTemplate":     template,
	}
	if len(claims) > 0 {
		spec["volumeClaimTemplates"] = claims
	}
	hash, err := specHash(spec)
	if err != nil {
		return err
	}

	desired := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	desired.SetGroupVersionKind(SandboxGVK)
	desired.SetNamespace(s.agent.Namespace)
	desired.SetName(s.agent.Name)
	desired.SetLabels(w.labels)
	desired.SetAnnotations(map[string]string{specHashAnnotation: hash})
	if err := controllerutil.SetControllerReference(s.owner, desired, c.Scheme); err != nil {
		return err
	}

	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(SandboxGVK)
	err = c.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if apierrors.IsNotFound(err) {
		return c.created(ctx, s, desired)
	}
	if err != nil || asWritten(s, existing, hash) {
		return err
	}
	annotations := existing.GetAnnotations()
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[specHashAnnotation] = hash
	existing.SetAnnotations(annotations)
	shape, _, _ := unstructured.NestedString(existing.Object, "spec", "podTemplate", "metadata", "annotations", ConfigHashAnnotation)
	existing.Object["spec"] = spec
	if err := c.replaced(ctx, s, existing); err != nil {
		return err
	}
	// Agent Sandbox copies new annotations to the running pod and keeps the pod, so a pod of the
	// old shape stays until someone deletes it.
	if shape == w.template.Annotations[ConfigHashAnnotation] {
		return nil
	}
	pod, err := c.podOf(ctx, s)
	if err != nil || pod == nil {
		return err
	}
	return client.IgnoreNotFound(c.Delete(ctx, pod))
}

func toAny(in map[string]string) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func specHash(spec any) (string, error) {
	data, err := json.Marshal(spec)
	return driver.Hash(string(data)), err
}

func podReady(pod *corev1.Pod) bool {
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodReady {
			return condition.Status == corev1.ConditionTrue
		}
	}
	return false
}

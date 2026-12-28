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
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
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
	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
	"github.com/strands-agents/box/operator/internal/driver"
)

// BoxReconciler reconciles a Box object: an agent of Strands Box in the kinds of box.strandsagents.com.
type BoxReconciler struct {
	client.Client
	Scheme *runtime.Scheme

	// Driver is the sandbox type that runs every Box.
	Driver driver.PodDriver
	// SandboxKind is true when the driver runs each Box in a Sandbox of Agent Sandbox.
	SandboxKind bool
	Now         func() time.Time
}

// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxes,verbs=get;list;watch
// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxpolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxreports,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=agents.x-k8s.io,resources=sandboxes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;patch

func (r *BoxReconciler) core() *Core {
	return &Core{Client: r.Client, Scheme: r.Scheme, Now: r.Now}
}

// Reconcile brings the workload, the policy file and the report of one Box to what its spec and the
// guards of its namespace ask for.
func (r *BoxReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	box := &boxv1alpha1.Box{}
	if err := r.Get(ctx, req.NamespacedName, box); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.deleteReport(ctx, req.Namespace, req.Name)
		}
		return ctrl.Result{}, err
	}
	if box.DeletionTimestamp != nil {
		return ctrl.Result{}, r.deleteReport(ctx, box.Namespace, box.Name)
	}

	before := box.DeepCopy()
	box.Status.ObservedGeneration = box.Generation
	result, err := r.reconcile(ctx, box)
	if statusErr := r.Status().Patch(ctx, box, client.MergeFrom(before)); statusErr != nil && err == nil {
		err = client.IgnoreNotFound(statusErr)
	}
	return result, err
}

func (r *BoxReconciler) reconcile(ctx context.Context, box *boxv1alpha1.Box) (ctrl.Result, error) {
	policy, err := r.policyFor(ctx, box)
	if err != nil {
		return ctrl.Result{}, err
	}
	agent := agentOfBox(box)
	result, err := r.core().run(ctx, &subject{
		owner:    box,
		agent:    agent,
		noun:     "Box",
		labelKey: BoxLabel,
		driver:   r.Driver,
		policy:   policy,
		report: func(ctx context.Context, run driver.Observation) error {
			return r.writeReport(ctx, box, run, policy)
		},
		noReport: func(ctx context.Context) error { return r.deleteReport(ctx, box.Namespace, box.Name) },
	})
	statusToBox(&agent.Status, &box.Status)
	return result, err
}

// policyFor composes the policy file of a Box: its own policy, then each guard of its namespace.
func (r *BoxReconciler) policyFor(ctx context.Context, box *boxv1alpha1.Box) (policyFile, error) {
	all := &boxv1alpha2.BoxPolicyList{}
	if err := r.List(ctx, all); err != nil {
		return policyFile{}, err
	}
	var file policyFile
	existing := make(map[string]*boxv1alpha2.BoxPolicy, len(all.Items))
	for i := range all.Items {
		if all.Items[i].DeletionTimestamp == nil {
			existing[all.Items[i].Name] = &all.Items[i]
		}
	}
	own := map[string]bool{}
	for _, name := range ownPolicies(box) {
		own[name] = true
		if policy, ok := existing[name]; ok {
			file.parts = append(file.parts, driver.PolicyPart{Name: name, Text: policy.Spec.Policy})
		} else {
			file.missing = append(file.missing, name)
		}
	}
	for _, guard := range guards(all.Items, box) {
		if !own[guard.Name] {
			file.parts = append(file.parts, driver.PolicyPart{Name: guard.Name, Text: guard.Spec.Policy, Guard: true})
		}
	}
	return composedBy(r.Driver, file), nil
}

// ownPolicies returns the names of the policies a Box names, policyRef first, each name once.
func ownPolicies(box *boxv1alpha1.Box) []string {
	var names []string
	if box.Spec.PolicyRef != nil {
		names = append(names, box.Spec.PolicyRef.Name)
	}
	for _, ref := range box.Spec.PolicyRefs {
		if !slices.Contains(names, ref.Name) {
			names = append(names, ref.Name)
		}
	}
	return names
}

// writeReport records what the box says it loaded. The policy names come from the operator only
// when the box loaded exactly the file that the operator composed from them.
func (r *BoxReconciler) writeReport(ctx context.Context, box *boxv1alpha1.Box, run driver.Observation, policy policyFile) error {
	report := &boxv1alpha1.BoxReport{ObjectMeta: metav1.ObjectMeta{Name: ReportName(box.Namespace, box.Name)}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, report, func() error {
		policies := []boxv1alpha1.LoadedPolicy{}
		switch {
		case run.Digest == policy.digest:
			for _, part := range policy.composed.Parts {
				policies = append(policies, boxv1alpha1.LoadedPolicy{Name: part.Name, Digest: part.Digest})
			}
		case run.Digest == report.Spec.LoadedDigest && report.Spec.Policies != nil:
			policies = report.Spec.Policies
		}
		report.Labels = managedLabels(map[string]string{BoxLabel: box.Name})
		report.Spec = boxv1alpha1.BoxReportSpec{
			Box:          boxv1alpha1.BoxReference{Namespace: box.Namespace, Name: box.Name},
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

func (r *BoxReconciler) deleteReport(ctx context.Context, namespace, name string) error {
	report := &boxv1alpha1.BoxReport{ObjectMeta: metav1.ObjectMeta{Name: ReportName(namespace, name)}}
	return client.IgnoreNotFound(r.Delete(ctx, report))
}

// agentOfBox returns a Box in the neutral form. The policies of a Box are not part of it: a Box
// names BoxPolicies.
func agentOfBox(box *boxv1alpha1.Box) *agentsv1alpha1.Agent {
	spec := &box.Spec
	paths := func(list []boxv1alpha1.AbsolutePath) []agentsv1alpha1.AbsolutePath {
		if list == nil {
			return nil
		}
		out := make([]agentsv1alpha1.AbsolutePath, 0, len(list))
		for _, p := range list {
			out = append(out, agentsv1alpha1.AbsolutePath(p))
		}
		return out
	}
	volume := func(v boxv1alpha1.VolumeSpec) agentsv1alpha1.VolumeSpec {
		return agentsv1alpha1.VolumeSpec{Ephemeral: v.Ephemeral, Size: v.Size, StorageClassName: v.StorageClassName}
	}
	agent := &agentsv1alpha1.Agent{
		ObjectMeta: *box.ObjectMeta.DeepCopy(),
		Spec: agentsv1alpha1.AgentSpec{
			Image:            spec.Image,
			ImagePullPolicy:  spec.ImagePullPolicy,
			ImagePullSecrets: spec.ImagePullSecrets,
			Command:          spec.Command,
			Filesystem: agentsv1alpha1.FilesystemSpec{
				Read: paths(spec.Filesystem.Read), Write: paths(spec.Filesystem.Write),
				Exec: paths(spec.Filesystem.Exec), Deny: paths(spec.Filesystem.Deny),
			},
			State:        volume(spec.State),
			Resources:    spec.Resources,
			NodeSelector: spec.NodeSelector,
			Tolerations:  spec.Tolerations,
			Suspend:      spec.Suspend,
		},
		Status: agentsv1alpha1.AgentStatus{
			ObservedGeneration: box.Status.ObservedGeneration,
			Phase:              agentsv1alpha1.AgentPhase(box.Status.Phase),
			Workload:           box.Status.Workload,
			WorkloadGeneration: box.Status.WorkloadGeneration,
			DesiredDigest:      box.Status.DesiredDigest,
			LoadedDigest:       box.Status.LoadedDigest,
			Conditions:         box.Status.Conditions,
		},
	}
	for _, variable := range spec.Env {
		agent.Spec.Env = append(agent.Spec.Env, agentsv1alpha1.EnvVar{Name: variable.Name, Value: variable.Value})
	}
	if spec.Workspace != nil {
		workspace := volume(*spec.Workspace)
		agent.Spec.Workspace = &workspace
	}
	return agent
}

func statusToBox(from *agentsv1alpha1.AgentStatus, to *boxv1alpha1.BoxStatus) {
	to.Phase = boxv1alpha1.BoxPhase(from.Phase)
	to.Workload = from.Workload
	to.WorkloadGeneration = from.WorkloadGeneration
	to.DesiredDigest = from.DesiredDigest
	to.LoadedDigest = from.LoadedDigest
	to.Conditions = from.Conditions
}

// SetupWithManager sets up the controller with the Manager.
func (r *BoxReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Now == nil {
		r.Now = time.Now
	}
	builder := ctrl.NewControllerManagedBy(mgr).
		For(&boxv1alpha1.Box{}).
		Owns(&corev1.ConfigMap{}).
		// The status of a policy changes no policy file.
		Watches(&boxv1alpha2.BoxPolicy{}, handler.EnqueueRequestsFromMapFunc(r.allBoxes),
			ctrlbuilder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(agentOfPod(BoxLabel))).
		// One Box that fails or waits must not hold up the others.
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Named("box")
	// The cluster has the Sandbox kind only when Agent Sandbox is installed.
	if r.SandboxKind {
		sandbox := &unstructured.Unstructured{}
		sandbox.SetGroupVersionKind(SandboxGVK)
		builder = builder.Owns(sandbox)
	} else {
		builder = builder.Owns(&appsv1.StatefulSet{})
	}
	return builder.Complete(r)
}

// allBoxes maps a BoxPolicy to every Box: a guard can reach any namespace, and a deleted guard no
// longer says which ones it reached.
func (r *BoxReconciler) allBoxes(ctx context.Context, _ client.Object) []reconcile.Request {
	boxes := &boxv1alpha1.BoxList{}
	if err := r.List(ctx, boxes); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list the Boxes")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(boxes.Items))
	for i := range boxes.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&boxes.Items[i])})
	}
	return requests
}

// agentOfPod maps a pod to the agent that its label names.
func agentOfPod(labelKey string) handler.MapFunc {
	return func(_ context.Context, pod client.Object) []reconcile.Request {
		name := pod.GetLabels()[labelKey]
		if name == "" {
			return nil
		}
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: pod.GetNamespace(), Name: name}}}
	}
}

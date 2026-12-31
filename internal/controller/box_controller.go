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
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlbuilder "sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
	"github.com/strands-agents/box/operator/internal/boxconfig"
	"github.com/strands-agents/box/operator/internal/records"
)

// SandboxGVK is the Agent Sandbox kind that can run a Box in place of a StatefulSet.
var SandboxGVK = schema.GroupVersionKind{Group: "agents.x-k8s.io", Version: "v1beta1", Kind: "Sandbox"}

// A policy object is at most 64 KiB, and a file holds many of them.
const maxPolicyBytes = 16 << 20

// RecordsFetcher reads what the box in a pod recorded about itself.
type RecordsFetcher func(ctx context.Context, pod *corev1.Pod) (records.Run, error)

// BoxReconciler reconciles a Box object
type BoxReconciler struct {
	client.Client
	Scheme *runtime.Scheme

	// RuntimeImage holds the launcher, the Box helpers and boxlet.
	RuntimeImage string
	// WorkloadMode is WorkloadStatefulSet or WorkloadSandbox.
	WorkloadMode string
	AppArmor     *corev1.AppArmorProfile
	// Telemetry is where every Box also sends its records. Without an address, nowhere.
	Telemetry boxconfig.TelemetryTargets
	Fetch     RecordsFetcher
	Now       func() time.Time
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

// policyFile is the policy file the operator wants a Box to load.
type policyFile struct {
	parts  []boxconfig.PolicyPart
	text   string
	digest string
	// missing names the policies that the Box references and that do not exist.
	missing []string
	// generations has the generation of each part's BoxPolicy, for the report.
	generations map[string]int64
}

func (f policyFile) loaded() []boxv1alpha1.LoadedPolicy {
	out := make([]boxv1alpha1.LoadedPolicy, 0, len(f.parts))
	for _, part := range f.parts {
		out = append(out, boxv1alpha1.LoadedPolicy{
			Name: part.Name, Digest: boxconfig.Digest(part.Text), Generation: f.generations[part.Name],
		})
	}
	return out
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
	box.Status.DesiredDigest = policy.digest

	boxToml, err := boxconfig.Render(box, r.Telemetry)
	if err != nil {
		box.Status.Phase = boxv1alpha1.BoxPhaseDegraded
		r.setCondition(box, boxv1alpha1.BoxConditionReady, metav1.ConditionFalse, boxv1alpha1.BoxReasonConfigInvalid, err.Error())
		return ctrl.Result{}, nil
	}

	// The policy file exists before the workload, so no agent starts without its complete policy.
	if err := r.applyConfigMap(ctx, box, boxToml, policy.text); err != nil {
		return ctrl.Result{}, err
	}
	configHash := boxconfig.Hash(boxToml, r.RuntimeImage)
	if err := r.applyWorkload(ctx, box, configHash, policy.digest); err != nil {
		if meta.IsNoMatchError(err) {
			box.Status.Phase = boxv1alpha1.BoxPhaseDegraded
			r.setCondition(box, boxv1alpha1.BoxConditionReady, metav1.ConditionFalse, boxv1alpha1.BoxReasonWorkloadMissing,
				"The cluster does not have the "+SandboxGVK.Kind+" kind of "+SandboxGVK.Group+". Install Agent Sandbox.")
			return ctrl.Result{RequeueAfter: ReportInterval}, nil
		}
		return ctrl.Result{}, err
	}

	if box.Spec.Suspend {
		box.Status.Phase = boxv1alpha1.BoxPhaseSuspended
		box.Status.LoadedDigest = ""
		meta.RemoveStatusCondition(&box.Status.Conditions, boxv1alpha1.BoxConditionPolicyLoaded)
		meta.RemoveStatusCondition(&box.Status.Conditions, boxv1alpha1.BoxConditionSandboxSettingsPreserved)
		r.setCondition(box, boxv1alpha1.BoxConditionReady, metav1.ConditionFalse, boxv1alpha1.BoxReasonSuspended, "The Box is suspended.")
		return ctrl.Result{}, r.deleteReport(ctx, box.Namespace, box.Name)
	}

	pod, err := r.podOf(ctx, box)
	if err != nil {
		return ctrl.Result{}, err
	}
	if pod == nil || pod.Annotations[ConfigHashAnnotation] != configHash {
		box.Status.Phase = boxv1alpha1.BoxPhasePending
		r.setCondition(box, boxv1alpha1.BoxConditionPolicyLoaded, metav1.ConditionUnknown, boxv1alpha1.BoxReasonNoAnswer, "No pod runs the Box yet.")
		r.setCondition(box, boxv1alpha1.BoxConditionReady, metav1.ConditionFalse, boxv1alpha1.BoxReasonWorkloadNotReady, "No pod runs the Box yet.")
		return ctrl.Result{}, nil
	}

	if changed := changedSandboxSettings(pod); len(changed) > 0 {
		r.setCondition(box, boxv1alpha1.BoxConditionSandboxSettingsPreserved, metav1.ConditionFalse, boxv1alpha1.BoxReasonChangedByCluster,
			"The cluster changed the pod: "+strings.Join(changed, ", ")+". Box cannot build its sandbox.")
	} else {
		r.setCondition(box, boxv1alpha1.BoxConditionSandboxSettingsPreserved, metav1.ConditionTrue, boxv1alpha1.BoxReasonPreserved,
			"The pod keeps the settings that Box needs.")
	}

	wanted := r.buildWorkload(box, configHash).template.Spec
	if differences := podDifferences(pod, &wanted); len(differences) > 0 {
		box.Status.Phase = boxv1alpha1.BoxPhaseDegraded
		r.setCondition(box, boxv1alpha1.BoxConditionReady, metav1.ConditionFalse, boxv1alpha1.BoxReasonPodChanged,
			"The pod is not the pod that the operator asked for: "+strings.Join(differences, ", ")+".")
		return ctrl.Result{RequeueAfter: requeueSoon}, nil
	}

	// A Sandbox carries the annotation in its pod template, and its controller copies it to the pod.
	if r.WorkloadMode != WorkloadSandbox && pod.Annotations[PolicyDigestAnnotation] != policy.digest {
		patch := client.MergeFrom(pod.DeepCopy())
		metav1.SetMetaDataAnnotation(&pod.ObjectMeta, PolicyDigestAnnotation, policy.digest)
		if err := r.Patch(ctx, pod, patch); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}

	loaded := r.observe(ctx, box, pod, policy)
	ready := podReady(pod)
	switch {
	case loaded && ready:
		box.Status.Phase = boxv1alpha1.BoxPhaseRunning
		r.setCondition(box, boxv1alpha1.BoxConditionReady, metav1.ConditionTrue, boxv1alpha1.BoxReasonRunning,
			"The agent runs under the policy file the operator wrote.")
		return ctrl.Result{RequeueAfter: ReportInterval}, nil
	case meta.IsStatusConditionFalse(box.Status.Conditions, boxv1alpha1.BoxConditionPolicyLoaded):
		box.Status.Phase = boxv1alpha1.BoxPhaseDegraded
		r.setCondition(box, boxv1alpha1.BoxConditionReady, metav1.ConditionFalse, boxv1alpha1.BoxReasonRefused,
			"The agent runs under an older policy file, because the box refused the new one.")
		return ctrl.Result{RequeueAfter: ReportInterval}, nil
	}
	if ready {
		box.Status.Phase = boxv1alpha1.BoxPhaseRunning
	} else {
		box.Status.Phase = boxv1alpha1.BoxPhasePending
	}
	r.setCondition(box, boxv1alpha1.BoxConditionReady, metav1.ConditionFalse, boxv1alpha1.BoxReasonWorkloadNotReady,
		"The box has not loaded the policy file yet.")
	return ctrl.Result{RequeueAfter: requeueSoon}, nil
}

// policyFor composes the policy file of a Box: its own policy, then each guard of its namespace.
func (r *BoxReconciler) policyFor(ctx context.Context, box *boxv1alpha1.Box) (policyFile, error) {
	all := &boxv1alpha2.BoxPolicyList{}
	if err := r.List(ctx, all); err != nil {
		return policyFile{}, err
	}
	file := policyFile{generations: map[string]int64{}}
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
			file.parts = append(file.parts, boxconfig.PolicyPart{Name: name, Text: policy.Spec.Policy})
			file.generations[name] = policy.Generation
		} else {
			file.missing = append(file.missing, name)
		}
	}
	for _, guard := range guards(all.Items, box) {
		if !own[guard.Name] {
			file.parts = append(file.parts, boxconfig.PolicyPart{Name: guard.Name, Text: guard.Spec.Policy})
			file.generations[guard.Name] = guard.Generation
		}
	}
	file.text = boxconfig.Compose(file.parts)
	file.digest = boxconfig.Digest(file.text)
	return file, nil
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

func configMapName(box *boxv1alpha1.Box) string {
	return box.Name + "-box"
}

func (r *BoxReconciler) applyConfigMap(ctx context.Context, box *boxv1alpha1.Box, boxToml, policyText string) error {
	configMap := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: configMapName(box), Namespace: box.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, configMap, func() error {
		configMap.Labels = managedLabels(map[string]string{BoxLabel: box.Name})
		configMap.Data = map[string]string{boxconfig.ConfigFile: boxToml, boxconfig.PolicyFile: policyText}
		return controllerutil.SetControllerReference(box, configMap, r.Scheme)
	})
	return err
}

// observe reads what the running box says it loaded, sets the PolicyLoaded condition and writes the
// report. It returns true when the box runs under the wanted policy file.
func (r *BoxReconciler) observe(ctx context.Context, box *boxv1alpha1.Box, pod *corev1.Pod, policy policyFile) bool {
	run, err := r.Fetch(ctx, pod)
	if err != nil || run.Digest == "" {
		message := "The box has not recorded a policy yet."
		if err != nil {
			message = "The operator cannot read the records of the box: " + err.Error()
		}
		r.setCondition(box, boxv1alpha1.BoxConditionPolicyLoaded, metav1.ConditionUnknown, boxv1alpha1.BoxReasonNoAnswer, message)
		return false
	}
	box.Status.LoadedDigest = run.Digest
	if err := r.writeReport(ctx, box, run, policy); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to write the BoxReport")
	}
	note := ""
	if len(policy.missing) > 0 {
		note = fmt.Sprintf(" The Box names policies that do not exist, so the file leaves them out: %s.",
			strings.Join(policy.missing, ", "))
	}
	switch {
	case run.Digest == policy.digest:
		r.setCondition(box, boxv1alpha1.BoxConditionPolicyLoaded, metav1.ConditionTrue, boxv1alpha1.BoxReasonLoaded,
			"The box loaded the policy file."+note)
		return true
	case run.PolicyRefusal != "" && run.RefusedDigest == policy.digest:
		r.setCondition(box, boxv1alpha1.BoxConditionPolicyLoaded, metav1.ConditionFalse, boxv1alpha1.BoxReasonRefused,
			"The box refused the policy file and keeps the earlier one: "+run.PolicyRefusal)
	default:
		r.setCondition(box, boxv1alpha1.BoxConditionPolicyLoaded, metav1.ConditionUnknown, boxv1alpha1.BoxReasonLoading,
			"The box still runs under an earlier policy file."+note)
	}
	return false
}

// writeReport records what the box says it loaded. The policy names come from the operator only
// when the box loaded exactly the file that the operator composed from them.
func (r *BoxReconciler) writeReport(ctx context.Context, box *boxv1alpha1.Box, run records.Run, policy policyFile) error {
	report := &boxv1alpha1.BoxReport{ObjectMeta: metav1.ObjectMeta{Name: ReportName(box.Namespace, box.Name)}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, report, func() error {
		policies := []boxv1alpha1.LoadedPolicy{}
		switch {
		case run.Digest == policy.digest:
			policies = policy.loaded()
		case run.Digest == report.Spec.LoadedDigest && report.Spec.Policies != nil:
			policies = report.Spec.Policies
		}
		unsafe := []string{}
		if run.Enforcement != "" && run.Enforcement != "enforce" {
			unsafe = append(unsafe, boxv1alpha1.CheckLogOnly)
		}
		report.Labels = managedLabels(map[string]string{BoxLabel: box.Name})
		report.Spec = boxv1alpha1.BoxReportSpec{
			Box:          boxv1alpha1.BoxReference{Namespace: box.Namespace, Name: box.Name},
			LoadedDigest: run.Digest,
			Policies:     policies,
			ObservedAt:   metav1.NewTime(r.Now().UTC().Truncate(time.Second)),
			Checked:      []string{boxv1alpha1.CheckContainEgressOff, boxv1alpha1.CheckLogOnly, boxv1alpha1.CheckBackendReroute},
			Unsafe:       unsafe,
		}
		return nil
	})
	return err
}

func (r *BoxReconciler) deleteReport(ctx context.Context, namespace, name string) error {
	report := &boxv1alpha1.BoxReport{ObjectMeta: metav1.ObjectMeta{Name: ReportName(namespace, name)}}
	return client.IgnoreNotFound(r.Delete(ctx, report))
}

func (r *BoxReconciler) setCondition(box *boxv1alpha1.Box, conditionType string, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&box.Status.Conditions, metav1.Condition{
		Type: conditionType, Status: status, Reason: reason, Message: message, ObservedGeneration: box.Generation,
	})
}

func (r *BoxReconciler) podOf(ctx context.Context, box *boxv1alpha1.Box) (*corev1.Pod, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(box.Namespace), client.MatchingLabels{BoxLabel: box.Name}); err != nil {
		return nil, err
	}
	for i := range pods.Items {
		if pods.Items[i].DeletionTimestamp == nil {
			return &pods.Items[i], nil
		}
	}
	return nil, nil
}

// workload is the part of a Box that the StatefulSet and the Sandbox share.
type workload struct {
	labels   map[string]string
	template corev1.PodTemplateSpec
	claims   []corev1.PersistentVolumeClaim
	running  bool
}

func (r *BoxReconciler) buildWorkload(box *boxv1alpha1.Box, configHash string) workload {
	spec := &box.Spec
	labels := managedLabels(map[string]string{BoxLabel: box.Name})
	podLabels := maps.Clone(labels)
	// Only an agent that a BoxSet made joins the Service of that set.
	if owner := metav1.GetControllerOf(box); owner != nil && owner.Kind == "BoxSet" && owner.Name == box.Labels[BoxSetLabel] {
		podLabels[BoxSetLabel] = owner.Name
	}
	ports := make([]corev1.ContainerPort, 0, 1+len(spec.Ports))
	ports = append(ports, corev1.ContainerPort{Name: boxconfig.LauncherPortName, ContainerPort: boxconfig.LauncherPort})
	for _, port := range spec.Ports {
		ports = append(ports, corev1.ContainerPort{Name: port.Name, ContainerPort: port.Port})
	}

	volumes := []corev1.Volume{
		{Name: runtimeVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: configVolume, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: configMapName(box)}}}},
		{Name: homeVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: passwdVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
	}
	var claims []corev1.PersistentVolumeClaim
	addStorage := func(name string, volume *boxv1alpha1.VolumeSpec) {
		if volume == nil || volume.Ephemeral {
			volumes = append(volumes, corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
			return
		}
		claims = append(claims, corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				StorageClassName: volume.StorageClassName,
				Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{
					corev1.ResourceStorage: ptr.Deref(volume.Size, defaultVolumeSize)}},
			},
		})
	}
	addStorage("state", &spec.State)
	addStorage("workspace", spec.Workspace)

	pod := corev1.PodSpec{
		RestartPolicy:                 corev1.RestartPolicyAlways,
		ImagePullSecrets:              spec.ImagePullSecrets,
		NodeSelector:                  spec.NodeSelector,
		Tolerations:                   spec.Tolerations,
		TerminationGracePeriodSeconds: new(int64(30)),
		InitContainers: []corev1.Container{{
			Name:            "install-box",
			Image:           r.RuntimeImage,
			Command:         []string{boxconfig.RuntimeDir + "/boxlet", "install", "/box-runtime"},
			SecurityContext: restrictedContainerSecurity(),
			VolumeMounts:    []corev1.VolumeMount{{Name: runtimeVolume, MountPath: "/box-runtime"}},
		}, {
			// It runs in the agent image, so the passwd file keeps the users of that image.
			Name:            "prepare-passwd",
			Image:           spec.Image,
			ImagePullPolicy: spec.ImagePullPolicy,
			Command: []string{boxconfig.RuntimeDir + "/boxlet", "passwd", "--out", "/box-etc/passwd",
				"--uid", fmt.Sprint(sandboxUID), "--gid", fmt.Sprint(sandboxGID), "--home", boxconfig.HomeDir},
			SecurityContext: restrictedContainerSecurity(),
			VolumeMounts: []corev1.VolumeMount{
				{Name: runtimeVolume, MountPath: boxconfig.RuntimeDir, ReadOnly: true},
				{Name: passwdVolume, MountPath: "/box-etc"},
			},
		}},
		Containers: []corev1.Container{{
			Name:            boxContainerName,
			Image:           spec.Image,
			ImagePullPolicy: spec.ImagePullPolicy,
			// The agent's command is in box.toml, so a pod reader learns nothing about it from here.
			Command: []string{boxconfig.Launcher,
				"--config-dir", boxconfig.ConfigDir,
				"--work-dir", boxconfig.WorkDir,
				"--records", boxconfig.RecordsFile,
				"--listen", net.JoinHostPort("0.0.0.0", strconv.Itoa(boxconfig.LauncherPort))},
			WorkingDir: boxconfig.WorkspaceDir,
			Env: []corev1.EnvVar{
				{Name: "HOME", Value: boxconfig.HomeDir},
				{Name: "PATH", Value: "/usr/local/bin:/usr/bin:/bin"},
			},
			Ports:           ports,
			Resources:       spec.Resources,
			SecurityContext: sandboxContainerSecurity(r.AppArmor),
			ReadinessProbe: &corev1.Probe{
				ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
					Path: "/ready", Port: intstr.FromInt32(boxconfig.LauncherPort)}},
				PeriodSeconds:    5,
				TimeoutSeconds:   3,
				FailureThreshold: 2,
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: runtimeVolume, MountPath: boxconfig.RuntimeDir, ReadOnly: true},
				{Name: configVolume, MountPath: boxconfig.ConfigDir, ReadOnly: true},
				{Name: "state", MountPath: boxconfig.StateMount},
				{Name: "workspace", MountPath: boxconfig.WorkspaceDir},
				{Name: homeVolume, MountPath: boxconfig.HomeDir},
				{Name: passwdVolume, MountPath: "/etc/passwd", SubPath: "passwd", ReadOnly: true},
			},
		}},
		Volumes: volumes,
	}
	sandboxPodSecurity(&pod)
	pod.ServiceAccountName = spec.ServiceAccountName
	if len(spec.AWSDestinations) > 0 {
		// Without it, a pod with no identity of its own signs as the node.
		pod.Containers[0].Env = append(pod.Containers[0].Env, corev1.EnvVar{Name: "AWS_EC2_METADATA_DISABLED", Value: "true"})
	}

	return workload{
		labels: labels,
		template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: podLabels, Annotations: map[string]string{ConfigHashAnnotation: configHash}},
			Spec:       pod,
		},
		claims:  claims,
		running: !spec.Suspend,
	}
}

// applyWorkload creates or updates the one workload of the Box and removes a workload of the other
// kind, so that a change of the operator setting never leaves two pods for one agent.
func (r *BoxReconciler) applyWorkload(ctx context.Context, box *boxv1alpha1.Box, configHash, policyDigest string) error {
	w := r.buildWorkload(box, configHash)
	if r.WorkloadMode == WorkloadSandbox {
		w.template.Annotations[PolicyDigestAnnotation] = policyDigest
		if err := r.deleteOther(ctx, box, &appsv1.StatefulSet{}); err != nil {
			return err
		}
		box.Status.Workload = &corev1.TypedLocalObjectReference{APIGroup: new(SandboxGVK.Group), Kind: SandboxGVK.Kind, Name: box.Name}
		return r.applySandbox(ctx, box, w)
	}
	sandbox := &unstructured.Unstructured{}
	sandbox.SetGroupVersionKind(SandboxGVK)
	if err := r.deleteOther(ctx, box, sandbox); err != nil && !meta.IsNoMatchError(err) {
		return err
	}
	box.Status.Workload = &corev1.TypedLocalObjectReference{APIGroup: new(appsv1.GroupName), Kind: "StatefulSet", Name: box.Name}
	return r.applyStatefulSet(ctx, box, w)
}

func (r *BoxReconciler) deleteOther(ctx context.Context, box *boxv1alpha1.Box, other client.Object) error {
	other.SetNamespace(box.Namespace)
	other.SetName(box.Name)
	return client.IgnoreNotFound(r.Delete(ctx, other, client.PropagationPolicy(metav1.DeletePropagationForeground)))
}

func (r *BoxReconciler) applyStatefulSet(ctx context.Context, box *boxv1alpha1.Box, w workload) error {
	replicas := int32(0)
	if w.running {
		replicas = 1
	}
	desired := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: box.Name, Namespace: box.Namespace, Labels: w.labels},
		Spec: appsv1.StatefulSetSpec{
			Replicas:    &replicas,
			ServiceName: box.Name,
			Selector:    &metav1.LabelSelector{MatchLabels: map[string]string{BoxLabel: box.Name}},
			// One run owns one box directory, so the old pod must stop before the new one starts.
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
	if err := controllerutil.SetControllerReference(box, desired, r.Scheme); err != nil {
		return err
	}

	existing := &appsv1.StatefulSet{}
	err = r.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if apierrors.IsNotFound(err) {
		return r.created(ctx, box, desired)
	}
	if err != nil || r.asWritten(box, existing, hash) {
		return err
	}
	metav1.SetMetaDataAnnotation(&existing.ObjectMeta, specHashAnnotation, hash)
	// The cluster refuses a change of these three fields, and it stored them with its defaults.
	spec := desired.Spec
	spec.Selector, spec.ServiceName, spec.VolumeClaimTemplates = existing.Spec.Selector, existing.Spec.ServiceName, existing.Spec.VolumeClaimTemplates
	existing.Spec = spec
	return r.replaced(ctx, box, existing)
}

// asWritten is true when the workload is what the operator wrote last. The hash annotation alone
// does not show it: who edits the workload leaves the annotation as it is. The generation changes
// with every change of the spec, and the Box status that holds it needs another permission.
func (r *BoxReconciler) asWritten(box *boxv1alpha1.Box, existing client.Object, hash string) bool {
	return existing.GetAnnotations()[specHashAnnotation] == hash && existing.GetGeneration() == box.Status.WorkloadGeneration
}

func (r *BoxReconciler) created(ctx context.Context, box *boxv1alpha1.Box, desired client.Object) error {
	if err := r.Create(ctx, desired); err != nil {
		return err
	}
	box.Status.WorkloadGeneration = desired.GetGeneration()
	return nil
}

// replaced writes the whole object, so a field that someone added to the pod template does not stay.
func (r *BoxReconciler) replaced(ctx context.Context, box *boxv1alpha1.Box, existing client.Object) error {
	if err := r.Update(ctx, existing); err != nil {
		return err
	}
	box.Status.WorkloadGeneration = existing.GetGeneration()
	return nil
}

func (r *BoxReconciler) applySandbox(ctx context.Context, box *boxv1alpha1.Box, w workload) error {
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
	desired.SetNamespace(box.Namespace)
	desired.SetName(box.Name)
	desired.SetLabels(w.labels)
	desired.SetAnnotations(map[string]string{specHashAnnotation: hash})
	if err := controllerutil.SetControllerReference(box, desired, r.Scheme); err != nil {
		return err
	}

	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(SandboxGVK)
	err = r.Get(ctx, client.ObjectKeyFromObject(desired), existing)
	if apierrors.IsNotFound(err) {
		return r.created(ctx, box, desired)
	}
	if err != nil || r.asWritten(box, existing, hash) {
		return err
	}
	annotations := existing.GetAnnotations()
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[specHashAnnotation] = hash
	existing.SetAnnotations(annotations)
	existing.Object["spec"] = spec
	return r.replaced(ctx, box, existing)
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
	return boxconfig.Hash(string(data)), err
}

func podReady(pod *corev1.Pod) bool {
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodReady {
			return condition.Status == corev1.ConditionTrue
		}
	}
	return false
}

// FetchOverHTTP reads the records that the launcher of a pod serves, and the policy text that the
// box refused last. The refusal record of a box does not name the text.
func FetchOverHTTP(httpClient *http.Client) RecordsFetcher {
	read := func(ctx context.Context, pod *corev1.Pod, path string) (io.ReadCloser, int, error) {
		url := "http://" + net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(boxconfig.LauncherPort)) + path
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, 0, err
		}
		response, err := httpClient.Do(request)
		if err != nil {
			return nil, 0, err
		}
		return response.Body, response.StatusCode, nil
	}
	return func(ctx context.Context, pod *corev1.Pod) (records.Run, error) {
		if pod.Status.PodIP == "" {
			return records.Run{}, errors.New("the pod has no address yet")
		}
		body, code, err := read(ctx, pod, "/records")
		if err != nil {
			return records.Run{}, err
		}
		defer func() { _ = body.Close() }()
		if code != http.StatusOK {
			return records.Run{}, fmt.Errorf("the launcher answered status %d", code)
		}
		run, err := records.LastRun(body)
		if err != nil || run.PolicyRefusal == "" {
			return run, err
		}
		refused, code, err := read(ctx, pod, "/refused")
		if err != nil {
			return records.Run{}, err
		}
		defer func() { _ = refused.Close() }()
		run.RefusedDigest = ""
		if code == http.StatusOK {
			text, err := io.ReadAll(io.LimitReader(refused, maxPolicyBytes))
			if err != nil {
				return records.Run{}, err
			}
			run.RefusedDigest = boxconfig.Digest(string(text))
		}
		return run, nil
	}
}

// SetupWithManager sets up the controller with the Manager.
func (r *BoxReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Now == nil {
		r.Now = time.Now
	}
	if r.Fetch == nil {
		r.Fetch = FetchOverHTTP(&http.Client{Timeout: 3 * time.Second})
	}
	if r.WorkloadMode == "" {
		r.WorkloadMode = WorkloadStatefulSet
	}
	if r.AppArmor == nil {
		r.AppArmor = &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}
	}
	builder := ctrl.NewControllerManagedBy(mgr).
		For(&boxv1alpha1.Box{}).
		Owns(&corev1.ConfigMap{}).
		// The status of a policy changes no policy file.
		Watches(&boxv1alpha2.BoxPolicy{}, handler.EnqueueRequestsFromMapFunc(r.allBoxes),
			ctrlbuilder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(boxOfPod)).
		// One Box that fails or waits must not hold up the others.
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Named("box")
	if r.WorkloadMode == WorkloadSandbox {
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

func boxOfPod(_ context.Context, pod client.Object) []reconcile.Request {
	name := pod.GetLabels()[BoxLabel]
	if name == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: pod.GetNamespace(), Name: name}}}
}

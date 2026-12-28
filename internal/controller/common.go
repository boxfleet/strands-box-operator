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
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
)

const (
	requeueSoon = 2 * time.Second

	// ReportInterval is how often the operator writes each BoxReport again. A reader treats an
	// older report as stale.
	ReportInterval = 5 * time.Minute

	// ManagedByLabel selects every object the operator creates. The manager cache holds only these.
	ManagedByLabel = "app.kubernetes.io/managed-by"
	ManagedByValue = "box-operator"

	BoxLabel = "box.strandsagents.com/box"
	// AgentLabel names the Agent of a pod.
	AgentLabel = "agents.boxfleet.dev/agent"

	// PolicyDigestAnnotation is set on the running pod after each policy change. The kubelet then
	// syncs the mounted policy file at once and does not wait for its next period.
	PolicyDigestAnnotation = "box.strandsagents.com/policy-digest"
	ConfigHashAnnotation   = "box.strandsagents.com/config-hash"
	specHashAnnotation     = "box.strandsagents.com/spec-hash"

	// NamespaceNameLabel is the only label a guard selects namespaces by.
	NamespaceNameLabel = "kubernetes.io/metadata.name"

	allCapabilities corev1.Capability = "ALL"
)

// podDifferences names each way in which a stored pod is not the pod of the wanted template, for
// the parts that reach Box: its container, the containers that prepare its files, and the volumes
// they use. A pod can get other containers from the cluster, such as a mesh proxy. Those count only
// when they mount a volume of Box.
func podDifferences(pod *corev1.Pod, wanted *corev1.PodSpec) []string {
	var differences []string
	if pod.Spec.HostNetwork || pod.Spec.HostPID || pod.Spec.HostIPC {
		differences = append(differences, "the pod shares a namespace of the node")
	}
	if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		differences = append(differences, "the pod gets a service account token")
	}
	own := map[string]bool{}
	for i := range wanted.Volumes {
		volume := &wanted.Volumes[i]
		own[volume.Name] = true
		at := slices.IndexFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == volume.Name })
		switch {
		case at < 0:
			differences = append(differences, "the volume "+volume.Name+" is absent")
		case volume.ConfigMap != nil && (pod.Spec.Volumes[at].ConfigMap == nil || pod.Spec.Volumes[at].ConfigMap.Name != volume.ConfigMap.Name):
			differences = append(differences, "the volume "+volume.Name+" has another source")
		case volume.EmptyDir != nil && pod.Spec.Volumes[at].EmptyDir == nil:
			differences = append(differences, "the volume "+volume.Name+" has another source")
		}
	}
	// A claim of the workload becomes a volume of the pod with the name of the claim.
	own["state"], own["workspace"] = true, true

	names := map[string]bool{}
	check := func(kind string, stored, asked []corev1.Container) {
		for i := range asked {
			names[asked[i].Name] = true
			at := slices.IndexFunc(stored, func(c corev1.Container) bool { return c.Name == asked[i].Name })
			if at < 0 {
				differences = append(differences, "the "+kind+" "+asked[i].Name+" is absent")
				continue
			}
			for _, part := range containerDifferences(&stored[at], &asked[i], own) {
				differences = append(differences, part+" of the "+kind+" "+asked[i].Name)
			}
		}
		for i := range stored {
			if names[stored[i].Name] {
				continue
			}
			for _, mount := range stored[i].VolumeMounts {
				if own[mount.Name] {
					differences = append(differences, "the "+kind+" "+stored[i].Name+" mounts the volume "+mount.Name)
				}
			}
		}
	}
	check("init container", pod.Spec.InitContainers, wanted.InitContainers)
	check("container", pod.Spec.Containers, wanted.Containers)
	for i := range pod.Spec.EphemeralContainers {
		differences = append(differences, "the ephemeral container "+pod.Spec.EphemeralContainers[i].Name+" is in the pod")
	}
	return differences
}

// containerDifferences accepts what a cluster adds to a container, such as the variables and the
// token mount of a cloud identity webhook. It reports a change of what the operator wrote.
func containerDifferences(stored, asked *corev1.Container, own map[string]bool) []string {
	var parts []string
	if stored.Image != asked.Image {
		parts = append(parts, "the image")
	}
	if !slices.Equal(stored.Command, asked.Command) || !slices.Equal(stored.Args, asked.Args) {
		parts = append(parts, "the command")
	}
	// The last variable of a name is the one that the container gets.
	last := map[string]corev1.EnvVar{}
	for _, variable := range stored.Env {
		last[variable.Name] = variable
	}
	if slices.ContainsFunc(asked.Env, func(variable corev1.EnvVar) bool {
		got, found := last[variable.Name]
		return !found || !apiequality.Semantic.DeepEqual(got, variable)
	}) {
		parts = append(parts, "the variables")
	}
	if mountsChanged(stored.VolumeMounts, asked.VolumeMounts, own) || len(stored.VolumeDevices) > 0 {
		parts = append(parts, "the mounts")
	}
	if !apiequality.Semantic.DeepEqual(stored.SecurityContext, asked.SecurityContext) {
		parts = append(parts, "the security settings")
	}
	return parts
}

// mountsChanged is true when a mount of the operator is absent or different, and when one more
// mount uses a volume of the operator or a path that the operator mounts.
func mountsChanged(stored, asked []corev1.VolumeMount, own map[string]bool) bool {
	within := func(path, parent string) bool {
		return path == parent || strings.HasPrefix(path, strings.TrimSuffix(parent, "/")+"/")
	}
	for i := range asked {
		if !slices.ContainsFunc(stored, func(mount corev1.VolumeMount) bool {
			return apiequality.Semantic.DeepEqual(mount, asked[i])
		}) {
			return true
		}
	}
	for i := range stored {
		added := &stored[i]
		if slices.ContainsFunc(asked, func(mount corev1.VolumeMount) bool {
			return apiequality.Semantic.DeepEqual(mount, *added)
		}) {
			continue
		}
		if own[added.Name] {
			return true
		}
		for j := range asked {
			if within(added.MountPath, asked[j].MountPath) || within(asked[j].MountPath, added.MountPath) {
				return true
			}
		}
	}
	return false
}

func managedLabels(extra map[string]string) map[string]string {
	out := map[string]string{ManagedByLabel: ManagedByValue}
	maps.Copy(out, extra)
	return out
}

var (
	policyComment = regexp.MustCompile(`//[^\n]*`)
	policyString  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	permitRule    = regexp.MustCompile(`\bpermit\s*\(`)
)

// guardProblem says why the operator leaves a guard out of every policy file. A policy with no
// namespace selector and no boxes is not a guard and has no problem.
func guardProblem(policy *boxv1alpha2.BoxPolicy) (reason, message string) {
	selector := policy.Spec.NamespaceSelector
	if selector == nil && policy.Spec.Boxes == nil {
		return "", ""
	}
	if selector != nil && policy.Spec.Boxes != nil {
		return boxv1alpha2.BoxPolicyReasonBoxesAndSelector,
			"A policy names agents in boxes or selects namespaces, not the two. No agent gets it."
	}
	if selector == nil {
		selector = &metav1.LabelSelector{}
	}
	if _, err := metav1.LabelSelectorAsSelector(selector); err != nil {
		return boxv1alpha2.BoxPolicyReasonBadSelector, "The namespace selector is not valid: " + err.Error()
	}
	for key := range selector.MatchLabels {
		if key != NamespaceNameLabel {
			return boxv1alpha2.BoxPolicyReasonBadSelector, selectorKeyMessage(key)
		}
	}
	for _, expression := range selector.MatchExpressions {
		if expression.Key != NamespaceNameLabel {
			return boxv1alpha2.BoxPolicyReasonBadSelector, selectorKeyMessage(expression.Key)
		}
	}
	text := policyString.ReplaceAllString(policyComment.ReplaceAllString(policy.Spec.Policy, ""), `""`)
	if permitRule.MatchString(text) {
		return boxv1alpha2.BoxPolicyReasonGuardPermits,
			"A guard can only forbid. This policy has a permit rule, so no agent gets it."
	}
	return "", ""
}

func selectorKeyMessage(key string) string {
	return fmt.Sprintf("A guard selects namespaces by the %s label only, and this selector uses %q.", NamespaceNameLabel, key)
}

// guards returns the guards that apply to a Box, sorted by name.
func guards(policies []boxv1alpha2.BoxPolicy, box *boxv1alpha1.Box) []*boxv1alpha2.BoxPolicy {
	namespace := labels.Set{NamespaceNameLabel: box.Namespace}
	var out []*boxv1alpha2.BoxPolicy
	for i := range policies {
		policy := &policies[i]
		if (policy.Spec.NamespaceSelector == nil && policy.Spec.Boxes == nil) || policy.DeletionTimestamp != nil {
			continue
		}
		if reason, _ := guardProblem(policy); reason != "" {
			continue
		}
		if policy.Spec.Boxes != nil {
			if !names(*policy.Spec.Boxes, box) || exempt(policy, box) {
				continue
			}
			out = append(out, policy)
			continue
		}
		selector, _ := metav1.LabelSelectorAsSelector(policy.Spec.NamespaceSelector)
		if !selector.Matches(namespace) || exempt(policy, box) {
			continue
		}
		out = append(out, policy)
	}
	slices.SortFunc(out, func(a, b *boxv1alpha2.BoxPolicy) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func exempt(policy *boxv1alpha2.BoxPolicy, box *boxv1alpha1.Box) bool {
	return names(policy.Spec.ExemptBoxes, box)
}

func names(refs []boxv1alpha2.BoxReference, box *boxv1alpha1.Box) bool {
	for _, ref := range refs {
		if ref.Namespace == box.Namespace && ref.Name == box.Name {
			return true
		}
	}
	return false
}

// ReportName is the name of the BoxReport of a Box.
func ReportName(namespace, name string) string {
	return namespace + "." + name
}

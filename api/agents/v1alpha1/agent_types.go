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

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// DefaultClassAnnotation on a SandboxClass makes it the class of an agent that names none, in
	// a namespace that names none.
	DefaultClassAnnotation = "agents.boxfleet.dev/is-default-class"
	// NamespaceClassAnnotation on a namespace names the class of its agents that name none.
	NamespaceClassAnnotation = "agents.boxfleet.dev/default-sandbox-class"

	// AgentConditionReady is True when the agent runs inside its sandbox.
	AgentConditionReady = "Ready"
	// AgentConditionPolicyLoaded is True when the sandbox says it loaded the policy the operator wrote.
	AgentConditionPolicyLoaded = "PolicyLoaded"
	// AgentConditionSandboxSettingsPreserved is False when the cluster changed a pod setting that the sandbox needs.
	AgentConditionSandboxSettingsPreserved = "SandboxSettingsPreserved"

	// AgentReasonNoSandboxClass means no SandboxClass applies to the agent.
	AgentReasonNoSandboxClass = "NoSandboxClass"
	// AgentReasonSandboxError means the service that runs the sandbox refused a request or did not answer.
	AgentReasonSandboxError = "SandboxError"
	// AgentReasonSandboxClassInvalid means the SandboxClass of the agent cannot be used.
	AgentReasonSandboxClassInvalid = "SandboxClassInvalid"
	// AgentReasonRulesNotEnforced means the sandbox cannot enforce a rule of a guard, so the agent does not start.
	AgentReasonRulesNotEnforced = "RulesNotEnforced"
	// AgentReasonConfigInvalid means the sandbox cannot run an agent with this spec.
	AgentReasonConfigInvalid = "ConfigInvalid"
	// AgentReasonWorkloadMissing means the cluster has no kind for the chosen workload, such as Sandbox.
	AgentReasonWorkloadMissing = "WorkloadKindMissing"
	AgentReasonLoaded          = "Loaded"
	AgentReasonLoading         = "Loading"
	// AgentReasonRefused means the sandbox refused the desired policy and keeps the earlier one.
	AgentReasonRefused          = "Refused"
	AgentReasonNoAnswer         = "NoAnswer"
	AgentReasonSuspended        = "Suspended"
	AgentReasonRunning          = "Running"
	AgentReasonWorkloadNotReady = "WorkloadNotReady"
	AgentReasonPreserved        = "Preserved"
	// AgentReasonChangedByCluster means admission changed or removed a required sandbox setting.
	AgentReasonChangedByCluster = "ChangedByCluster"
	// AgentReasonPodChanged means the running pod is not the pod that the operator asked for.
	AgentReasonPodChanged = "PodChanged"
)

// AgentPhase is a one-word summary of the agent for lists. The conditions hold the detail.
// +kubebuilder:validation:Enum=Pending;Running;Degraded;Suspended
type AgentPhase string

const (
	AgentPhasePending   AgentPhase = "Pending"
	AgentPhaseRunning   AgentPhase = "Running"
	AgentPhaseDegraded  AgentPhase = "Degraded"
	AgentPhaseSuspended AgentPhase = "Suspended"
)

// EnvVar is one literal environment variable of the agent.
type EnvVar struct {
	// +kubebuilder:validation:Pattern=`^[A-Za-z_][A-Za-z0-9_]*$`
	// +required
	Name string `json:"name"`
	// +optional
	Value string `json:"value,omitempty"`
}

// AbsolutePath is an absolute path inside the agent's image.
// +kubebuilder:validation:Pattern=`^/`
// +kubebuilder:validation:MaxLength=4096
type AbsolutePath string

// FilesystemSpec lists what the agent can reach beside its workspace.
type FilesystemSpec struct {
	// read lists directories the agent can read.
	// +optional
	Read []AbsolutePath `json:"read,omitempty"`
	// write lists directories the agent can read and write.
	// +optional
	Write []AbsolutePath `json:"write,omitempty"`
	// exec lists files and directories the agent can execute.
	// +optional
	Exec []AbsolutePath `json:"exec,omitempty"`
	// deny lists paths the agent can never reach.
	// +optional
	Deny []AbsolutePath `json:"deny,omitempty"`
}

// VolumeSpec describes the storage of one directory of the agent.
type VolumeSpec struct {
	// ephemeral uses the node's scratch space. The data ends with the pod.
	// +optional
	Ephemeral bool `json:"ephemeral,omitempty"`
	// size of the volume. The operator uses 1Gi when it is not set.
	// +optional
	Size *resource.Quantity `json:"size,omitempty"`
	// +optional
	StorageClassName *string `json:"storageClassName,omitempty"`
}

// PolicyReference names an AgentPolicy of the agent.
type PolicyReference struct {
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
}

// AgentSpec is one agent.
type AgentSpec struct {
	// sandboxClassName names the SandboxClass that runs the agent. When it is not set, the
	// namespace names the class, and then the default class of the cluster applies.
	// +optional
	SandboxClassName string `json:"sandboxClassName,omitempty"`

	// image holds the agent. It needs no sandbox binary: the operator adds the sandbox.
	// +kubebuilder:validation:MinLength=1
	// +required
	Image string `json:"image"`
	// +optional
	ImagePullPolicy corev1.PullPolicy `json:"imagePullPolicy,omitempty"`
	// +optional
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`

	// command starts the agent inside the sandbox.
	// +kubebuilder:validation:MinItems=1
	// +required
	Command []string `json:"command"`

	// env is given to the agent.
	// +optional
	Env []EnvVar `json:"env,omitempty"`

	// +optional
	Filesystem FilesystemSpec `json:"filesystem,omitzero"`

	// policyRefs names the agent's own AgentPolicies, joined in this order. A permit in any of
	// them counts, and a forbid in any of them wins. Every guard that reaches the agent applies too.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=17
	// +optional
	PolicyRefs []PolicyReference `json:"policyRefs,omitempty"`

	// state stores the sandbox's own data. The agent cannot reach it.
	// +optional
	State VolumeSpec `json:"state,omitzero"`
	// workspace is the agent's working directory. It is ephemeral when not set.
	// +optional
	Workspace *VolumeSpec `json:"workspace,omitempty"`

	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitzero"`
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`

	// suspend stops the agent and keeps its storage.
	// +optional
	Suspend bool `json:"suspend,omitempty"`
}

// NotEnforcedRule is one rule that the sandbox of the agent cannot enforce.
type NotEnforcedRule struct {
	// policy is the AgentPolicy that holds the rule.
	// +required
	Policy string `json:"policy"`
	// rule names the part of the policy, such as files.deny.
	// +required
	Rule string `json:"rule"`
	// guard is true when the policy is a guard. Such a rule keeps the agent stopped.
	// +optional
	Guard bool `json:"guard,omitempty"`
}

// AgentStatus is what the operator saw. The AgentReport holds what the sandbox says it loaded.
type AgentStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	Phase AgentPhase `json:"phase,omitempty"`
	// sandboxClass is the SandboxClass that the operator chose for the agent.
	// +optional
	SandboxClass string `json:"sandboxClass,omitempty"`
	// workload is the object that runs the agent, such as a StatefulSet or a Sandbox.
	// +optional
	Workload *corev1.TypedLocalObjectReference `json:"workload,omitempty"`
	// sandboxID names the sandbox of the agent in a service that runs outside the pods of the operator.
	// +optional
	SandboxID string `json:"sandboxID,omitempty"`
	// workloadGeneration is the generation of the workload after the last write of the operator.
	// +optional
	WorkloadGeneration int64 `json:"workloadGeneration,omitempty"`
	// desiredDigest is the digest of the policy the operator wrote for the agent.
	// +optional
	DesiredDigest string `json:"desiredDigest,omitempty"`
	// loadedDigest is the digest of the policy the running sandbox says it loaded.
	// +optional
	LoadedDigest string `json:"loadedDigest,omitempty"`
	// notEnforced lists the rules that the sandbox of the agent cannot enforce.
	// +optional
	NotEnforced []NotEnforcedRule `json:"notEnforced,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Sandbox",type=string,JSONPath=`.status.sandboxClass`
// +kubebuilder:printcolumn:name="Loaded",type=string,JSONPath=`.status.conditions[?(@.type=="PolicyLoaded")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Agent is one sandboxed agent.
type Agent struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec AgentSpec `json:"spec"`

	// +optional
	Status AgentStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// AgentList contains a list of Agent.
type AgentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Agent `json:"items"`
}

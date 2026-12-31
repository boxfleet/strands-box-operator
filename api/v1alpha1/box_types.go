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
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	// BoxConditionReady is True when the agent runs inside its sandbox.
	BoxConditionReady = "Ready"
	// BoxConditionPolicyLoaded is True when the running box says it loaded the policy file the operator wrote.
	BoxConditionPolicyLoaded = "PolicyLoaded"
	// BoxConditionSandboxSettingsPreserved is False when the cluster changed a pod setting that the sandbox needs.
	BoxConditionSandboxSettingsPreserved = "SandboxSettingsPreserved"

	// BoxReasonConfigInvalid means the operator refused to render a configuration from the spec.
	BoxReasonConfigInvalid = "ConfigInvalid"
	// BoxReasonWorkloadMissing means the cluster has no kind for the chosen workload, such as Sandbox.
	BoxReasonWorkloadMissing = "WorkloadKindMissing"
	// BoxReasonLoaded means the box recorded the load of the desired policy file.
	BoxReasonLoaded = "Loaded"
	// BoxReasonLoading means the box has not yet recorded the load of the desired policy file.
	BoxReasonLoading = "Loading"
	// BoxReasonRefused means Box refused the desired policy file and keeps the earlier one.
	BoxReasonRefused = "Refused"
	// BoxReasonNoAnswer means the agent's pod did not answer the operator.
	BoxReasonNoAnswer = "NoAnswer"
	// BoxReasonSuspended means spec.suspend stopped the agent.
	BoxReasonSuspended = "Suspended"
	// BoxReasonRunning means the agent runs.
	BoxReasonRunning = "Running"
	// BoxReasonWorkloadNotReady means the pod is not ready.
	BoxReasonWorkloadNotReady = "WorkloadNotReady"
	// BoxReasonPreserved means the pod kept each required sandbox setting.
	BoxReasonPreserved = "Preserved"
	// BoxReasonChangedByCluster means admission changed or removed a required sandbox setting.
	BoxReasonChangedByCluster = "ChangedByCluster"
	// BoxReasonPodChanged means the running pod is not the pod that the operator asked for.
	BoxReasonPodChanged = "PodChanged"
)

// BoxPhase is a one-word summary of the Box for lists. The conditions hold the detail.
// +kubebuilder:validation:Enum=Pending;Running;Degraded;Suspended
type BoxPhase string

const (
	BoxPhasePending   BoxPhase = "Pending"
	BoxPhaseRunning   BoxPhase = "Running"
	BoxPhaseDegraded  BoxPhase = "Degraded"
	BoxPhaseSuspended BoxPhase = "Suspended"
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

// FilesystemSpec lists what the agent can reach beside its workspace. Box Core enforces it.
type FilesystemSpec struct {
	// read lists directories the agent can read.
	// +optional
	Read []AbsolutePath `json:"read,omitempty"`
	// write lists directories the agent can read and write.
	// +optional
	Write []AbsolutePath `json:"write,omitempty"`
	// exec lists files and directories the agent can execute. Compiled modules need it.
	// +optional
	Exec []AbsolutePath `json:"exec,omitempty"`
	// deny lists paths the agent can never reach.
	// +optional
	Deny []AbsolutePath `json:"deny,omitempty"`
}

// VolumeSpec describes the storage of one Box directory.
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

// PolicyReference names a BoxPolicy of the agent.
type PolicyReference struct {
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
}

// BoxPort is one port on which the agent serves callers.
type BoxPort struct {
	// +kubebuilder:validation:Pattern=`^[a-z]([-a-z0-9]{0,13}[a-z0-9])?$`
	// +required
	Name string `json:"name"`
	// port is the port of the pod that callers use. The agent listens on the same port inside its
	// sandbox, on 127.0.0.1 or 0.0.0.0. The operator keeps port 8686 for itself.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:validation:XValidation:rule="self != 8686",message="port 8686 belongs to the operator"
	// +required
	Port int32 `json:"port"`
}

// ToolServerFilesystem lists what a tool server's own program can reach beside its program file.
type ToolServerFilesystem struct {
	// read lists files and directories the server can read.
	// +optional
	Read []AbsolutePath `json:"read,omitempty"`
	// write lists files and directories the server can write. It gives no read access.
	// +optional
	Write []AbsolutePath `json:"write,omitempty"`
}

// StdioToolServer is a program of the agent's image. Box starts it in a sandbox of its own when
// the agent runs the program's file name with the same arguments.
type StdioToolServer struct {
	// command is the program and its arguments. The program is an absolute path in the image,
	// outside every write grant of the agent.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:XValidation:rule="self[0].startsWith('/')",message="the program must be an absolute path"
	// +required
	Command []string `json:"command"`
	// +optional
	Filesystem ToolServerFilesystem `json:"filesystem,omitzero"`
}

// HTTPToolServer is a server outside the pod. The agent reaches it through the egress gateway of Box.
type HTTPToolServer struct {
	// destinations lists the server's addresses: a host, host:port, or a host with a path prefix.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:MinLength=1
	// +required
	Destinations []string `json:"destinations"`
}

// ToolServer declares one MCP server of the agent. Box then knows each tool call to it, and a
// BoxPolicy can permit or forbid a tool by name and by its arguments.
// +kubebuilder:validation:XValidation:rule="has(self.stdio) != has(self.http)",message="set stdio or http, not both"
type ToolServer struct {
	// name is the server's name in the policy: context.input.server.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9._-]+$`
	// +kubebuilder:validation:MaxLength=63
	// +required
	Name string `json:"name"`
	// +optional
	Stdio *StdioToolServer `json:"stdio,omitempty"`
	// +optional
	HTTP *HTTPToolServer `json:"http,omitempty"`
}

// BoxSpec is one agent.
// +kubebuilder:validation:XValidation:rule="!has(self.awsDestinations) || size(self.awsDestinations) == 0 || has(self.serviceAccountName)",message="awsDestinations needs serviceAccountName: without it Box has no AWS identity to sign with"
type BoxSpec struct {
	// image holds the agent. It needs no Box binary: the operator adds Box to the pod.
	// +kubebuilder:validation:MinLength=1
	// +required
	Image string `json:"image"`
	// +optional
	ImagePullPolicy corev1.PullPolicy `json:"imagePullPolicy,omitempty"`
	// +optional
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`

	// command starts the agent inside the sandbox. The operator keeps it out of the pod spec.
	// +kubebuilder:validation:MinItems=1
	// +required
	Command []string `json:"command"`

	// env is given to the agent. Variables of the pod and of the image do not reach it.
	// +optional
	Env []EnvVar `json:"env,omitempty"`

	// +optional
	Filesystem FilesystemSpec `json:"filesystem,omitzero"`

	// policyRef names the agent's own BoxPolicy. Every guard that selects the namespace applies
	// too, also when policyRef is not set or names no object.
	// +optional
	PolicyRef *PolicyReference `json:"policyRef,omitempty"`

	// policyRefs names more BoxPolicies of the agent. The operator joins them after policyRef, in
	// this order. A permit in any of them counts, and a forbid in any of them wins.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	// +optional
	PolicyRefs []PolicyReference `json:"policyRefs,omitempty"`

	// ports lets callers reach the agent. Box relays each TCP connection to the agent, and no policy
	// rule covers a caller: the network of the cluster decides who can connect.
	// +listType=map
	// +listMapKey=port
	// +kubebuilder:validation:MaxItems=5
	// +kubebuilder:validation:XValidation:rule="self.all(a, self.exists_one(b, b.name == a.name))",message="each port needs its own name"
	// +optional
	Ports []BoxPort `json:"ports,omitempty"`

	// toolServers declares the agent's MCP servers. Without it, Box sees a tool call only as the
	// process or the connection behind it.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	// +optional
	ToolServers []ToolServer `json:"toolServers,omitempty"`

	// serviceAccountName is the service account of the pod. Its token is not mounted. A cloud
	// identity bound to it, such as an IAM role on EKS, reaches Box and not the agent.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	ServiceAccountName string `json:"serviceAccountName,omitempty"`

	// awsDestinations names the AWS hosts that Box signs the agent's requests for, each in the form
	// <service>.<region>.amazonaws.com, with an optional path: s3.eu-west-1.amazonaws.com/my-bucket
	// signs for one bucket only. Box signs for no other form of host, so an S3 client must use path
	// addressing. Box signs with the AWS identity of serviceAccountName. The agent holds placeholder
	// keys only, and a policy rule must still permit each request.
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9-]+(\.[a-z0-9-]+)?\.amazonaws\.com(\.cn)?(/[A-Za-z0-9._~-]+)*$`
	// +kubebuilder:validation:items:MaxLength=512
	// +optional
	AWSDestinations []string `json:"awsDestinations,omitempty"`

	// state stores the box's own data. The agent cannot reach it.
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

// BoxStatus is what the operator saw. The BoxReport holds what the box says it loaded.
type BoxStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	Phase BoxPhase `json:"phase,omitempty"`
	// workload is the object that runs the pod: a StatefulSet or a Sandbox.
	// +optional
	Workload *corev1.TypedLocalObjectReference `json:"workload,omitempty"`
	// workloadGeneration is the generation of the workload after the last write of the operator.
	// Another generation means that someone else changed the workload, and the operator writes it again.
	// +optional
	WorkloadGeneration int64 `json:"workloadGeneration,omitempty"`
	// desiredDigest is the SHA-256 of the policy file the operator wrote for the agent.
	// +optional
	DesiredDigest string `json:"desiredDigest,omitempty"`
	// loadedDigest is the SHA-256 of the policy file the running box says it loaded.
	// +optional
	LoadedDigest string `json:"loadedDigest,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Policy",type=string,JSONPath=`.spec.policyRef.name`
// +kubebuilder:printcolumn:name="Loaded",type=string,JSONPath=`.status.conditions[?(@.type=="PolicyLoaded")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Box is one sandboxed agent.
type Box struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec BoxSpec `json:"spec"`

	// +optional
	Status BoxStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// BoxList contains a list of Box.
type BoxList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Box `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Box{}, &BoxList{})
		return nil
	})
}

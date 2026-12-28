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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// DriverStrandsBox runs the agent in Strands Box, inside the agent's pod.
	DriverStrandsBox = "strands-box"

	// WorkloadStatefulSet and WorkloadSandbox are the objects that can run the pod of an agent.
	WorkloadStatefulSet = "StatefulSet"
	WorkloadSandbox     = "Sandbox"

	// SandboxClassConditionAccepted is False when the operator cannot use the class.
	SandboxClassConditionAccepted = "Accepted"

	SandboxClassReasonAccepted = "Accepted"
	// SandboxClassReasonInvalidSettings means the settings of the driver are absent or not valid.
	SandboxClassReasonInvalidSettings = "InvalidSettings"
)

// TelemetryTarget is where the sandboxes of a class also send their records, as OTLP over HTTP.
type TelemetryTarget struct {
	// +kubebuilder:validation:MinLength=1
	// +required
	Endpoint string `json:"endpoint"`
	// headers go with each request. A value can hold {agent} and {namespace}.
	// +optional
	Headers map[string]string `json:"headers,omitempty"`
}

// StrandsBoxSettings are the settings of the strands-box driver.
type StrandsBoxSettings struct {
	// runtimeImage holds the launcher and the Box helpers.
	// +kubebuilder:validation:MinLength=1
	// +required
	RuntimeImage string `json:"runtimeImage"`
	// appArmorProfile of each sandbox container: Unconfined, RuntimeDefault or localhost/<name>.
	// It is Unconfined when not set.
	// +optional
	AppArmorProfile string `json:"appArmorProfile,omitempty"`
	// workload is the object that runs the pod. It is StatefulSet when not set. Sandbox needs
	// Kubernetes Agent Sandbox in the cluster.
	// +kubebuilder:validation:Enum=StatefulSet;Sandbox
	// +optional
	Workload string `json:"workload,omitempty"`
	// +optional
	Telemetry *TelemetryTarget `json:"telemetry,omitempty"`
}

// SandboxClassSpec is one sandbox type, with its settings.
// +kubebuilder:validation:XValidation:rule="self.driver != 'strands-box' || has(self.strandsBox)",message="the strands-box driver needs strandsBox settings"
type SandboxClassSpec struct {
	// driver names the code of the operator that runs the agents of this class.
	// +kubebuilder:validation:Enum=strands-box
	// +required
	Driver string `json:"driver"`
	// +optional
	StrandsBox *StrandsBoxSettings `json:"strandsBox,omitempty"`
}

// SandboxClassStatus says if the operator can use the class.
type SandboxClassStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Driver",type=string,JSONPath=`.spec.driver`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SandboxClass is one sandbox type that agents can run in.
type SandboxClass struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec SandboxClassSpec `json:"spec"`

	// +optional
	Status SandboxClassStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// SandboxClassList contains a list of SandboxClass.
type SandboxClassList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []SandboxClass `json:"items"`
}

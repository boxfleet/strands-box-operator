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

// LoadedPolicy is one AgentPolicy of a loaded policy.
type LoadedPolicy struct {
	// +required
	Name string `json:"name"`
	// digest is the digest of the text that the driver made from that AgentPolicy.
	// +required
	Digest string `json:"digest"`
}

// AgentReportSpec is what the running sandbox says it loaded. Only the operator writes it.
type AgentReportSpec struct {
	// +required
	Agent AgentReference `json:"agent"`
	// sandboxClass and driver say which sandbox runs the agent.
	// +optional
	SandboxClass string `json:"sandboxClass,omitempty"`
	// +optional
	Driver string `json:"driver,omitempty"`
	// loadedDigest is the digest of the whole policy that the sandbox says it loaded.
	// +optional
	LoadedDigest string `json:"loadedDigest,omitempty"`
	// policies are the parts of that policy. It is empty when the operator does not know them.
	// +optional
	Policies []LoadedPolicy `json:"policies"`
	// observedAt is when the operator last asked the sandbox.
	// +required
	ObservedAt metav1.Time `json:"observedAt"`
	// checked names the checks the driver ran for settings that weaken the sandbox.
	// +optional
	Checked []string `json:"checked"`
	// unsafe names the checks that found such a setting.
	// +optional
	Unsafe []string `json:"unsafe"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.agent.namespace`
// +kubebuilder:printcolumn:name="Agent",type=string,JSONPath=`.spec.agent.name`
// +kubebuilder:printcolumn:name="Sandbox",type=string,JSONPath=`.spec.sandboxClass`
// +kubebuilder:printcolumn:name="Loaded",type=string,JSONPath=`.spec.loadedDigest`
// +kubebuilder:printcolumn:name="Observed",type=date,JSONPath=`.spec.observedAt`

// AgentReport is the operator's report of one agent, named <namespace>.<name>.
type AgentReport struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec AgentReportSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// AgentReportList contains a list of AgentReport.
type AgentReportList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []AgentReport `json:"items"`
}

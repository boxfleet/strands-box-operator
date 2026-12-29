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
package v1alpha2

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	// BoxPolicyConditionAccepted is False when the operator leaves the policy out of every agent.
	BoxPolicyConditionAccepted = "Accepted"

	// BoxPolicyReasonAccepted means the operator uses the policy.
	BoxPolicyReasonAccepted = "Accepted"
	// BoxPolicyReasonGuardPermits means a policy with a namespace selector holds a permit rule.
	BoxPolicyReasonGuardPermits = "GuardPermits"
	// BoxPolicyReasonBadSelector means the namespace selector cannot be read.
	BoxPolicyReasonBadSelector = "BadSelector"
	// BoxPolicyReasonBoxesAndSelector means the policy has boxes and a namespace selector.
	BoxPolicyReasonBoxesAndSelector = "BoxesAndSelector"
)

// BoxReference names one Box.
type BoxReference struct {
	// +required
	Namespace string `json:"namespace"`
	// +required
	Name string `json:"name"`
}

// BoxPolicySpec is kept exactly as its writer sent it: the schema sets no default value and keeps
// fields it does not know, because the writer compares the stored spec with what it sent.
// +kubebuilder:pruning:PreserveUnknownFields
type BoxPolicySpec struct {
	// policy is the Dogwood policy text.
	// +required
	Policy string `json:"policy"`

	// namespaceSelector makes the policy a guard: the operator adds it to the policy file of every
	// agent in the namespaces it selects, whatever policy the agent names. A guard can only forbid.
	// A policy without a selector applies only to the agents that name it in spec.policyRef.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`

	// boxes makes the policy a guard for the listed agents only, in place of a namespace selector.
	// An empty list reaches no agent. An agent that does not exist is ignored, and the guard
	// reaches it when it is created. A policy with boxes can only forbid.
	// +optional
	Boxes *[]BoxReference `json:"boxes,omitempty"`

	// exemptBoxes lists agents that a guard does not cover.
	// +optional
	ExemptBoxes []BoxReference `json:"exemptBoxes,omitempty"`
}

// BoxPolicyStatus says if the operator uses the policy.
type BoxPolicyStatus struct {
	// observedGeneration is the generation that the conditions and the counts are about.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// boxes is how many agents get the policy: the ones that name it, and the ones that it
	// reaches as a guard.
	// +optional
	Boxes int32 `json:"boxes"`
	// loaded is how many of them run a box that loaded this generation of the policy.
	// +optional
	Loaded int32 `json:"loaded"`
	// notLoaded names the first agents that get the policy and did not load it, by namespace and
	// name. It has at most 20.
	// +optional
	// +listType=atomic
	NotLoaded []BoxReference `json:"notLoaded,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster,shortName=bxp
// +kubebuilder:subresource:status
// +kubebuilder:storageversion
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Boxes",type=integer,JSONPath=`.status.boxes`
// +kubebuilder:printcolumn:name="Loaded",type=integer,JSONPath=`.status.loaded`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// BoxPolicy is one policy that agents share.
type BoxPolicy struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec BoxPolicySpec `json:"spec"`

	// +optional
	Status BoxPolicyStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// BoxPolicyList contains a list of BoxPolicy.
type BoxPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []BoxPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &BoxPolicy{}, &BoxPolicyList{})
		return nil
	})
}

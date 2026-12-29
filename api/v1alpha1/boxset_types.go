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
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	// BoxSetConditionReady is True when each agent of the set runs the current template.
	BoxSetConditionReady = "Ready"

	// BoxSetReasonAllReady means each agent runs the current template and is ready.
	BoxSetReasonAllReady = "AllReady"
	// BoxSetReasonProgressing means the operator still creates, changes or waits for agents.
	BoxSetReasonProgressing = "Progressing"
	// BoxSetReasonServiceFailed means the operator could not write the Service of the set.
	BoxSetReasonServiceFailed = "ServiceFailed"
)

// BoxSetSpec is a number of equal agents.
type BoxSetSpec struct {
	// replicas is the number of agents.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1000
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// template is the spec of each agent. After a change, the operator changes one agent at a time
	// and waits until it is ready. With ports, the operator also makes a Service with the name of
	// the set, which sends one caller to the same agent each time.
	// +required
	Template BoxSpec `json:"template"`
}

// BoxSetStatus is what the operator saw.
type BoxSetStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// replicas is the number of agents that exist.
	// +optional
	Replicas int32 `json:"replicas"`
	// readyReplicas is the number of agents that are ready.
	// +optional
	ReadyReplicas int32 `json:"readyReplicas"`
	// updatedReplicas is the number of agents that have the current template.
	// +optional
	UpdatedReplicas int32 `json:"updatedReplicas"`
	// selector selects the pods of the set, for the scale subresource.
	// +optional
	Selector string `json:"selector,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:subresource:scale:specpath=.spec.replicas,statuspath=.status.replicas,selectorpath=.status.selector
// +kubebuilder:printcolumn:name="Replicas",type=integer,JSONPath=`.spec.replicas`
// +kubebuilder:printcolumn:name="Ready",type=integer,JSONPath=`.status.readyReplicas`
// +kubebuilder:printcolumn:name="Updated",type=integer,JSONPath=`.status.updatedReplicas`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name.size() <= 47 && self.metadata.name.matches('^[a-z]([-a-z0-9]*[a-z0-9])?$')",message="the name must be a DNS label of at most 47 characters that starts with a letter"

// BoxSet runs a number of equal agents. Each agent is a Box with the name of the set and an index.
type BoxSet struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec BoxSetSpec `json:"spec"`

	// +optional
	Status BoxSetStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// BoxSetList contains a list of BoxSet.
type BoxSetList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []BoxSet `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &BoxSet{}, &BoxSetList{})
		return nil
	})
}

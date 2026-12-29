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
	// CheckContainEgressOff looks for a configuration that lets traffic leave past the policy.
	CheckContainEgressOff = "contain-egress-off"
	// CheckLogOnly looks for a configuration that records a refusal and does not enforce it.
	CheckLogOnly = "log-only"
	// CheckBackendReroute looks for a configuration that sends requests to another backend.
	CheckBackendReroute = "backend-reroute"
)

// LoadedPolicy is one BoxPolicy of a loaded policy file.
type LoadedPolicy struct {
	// +required
	Name string `json:"name"`
	// digest is the SHA-256 of that BoxPolicy's spec.policy.
	// +required
	Digest string `json:"digest"`
	// generation is the metadata.generation of that BoxPolicy when the operator made the file.
	// A box loaded the current spec of a policy when the two are equal.
	// +optional
	Generation int64 `json:"generation,omitempty"`
}

// BoxReportSpec is what the running box says it loaded. Only the operator writes it.
type BoxReportSpec struct {
	// +required
	Box BoxReference `json:"box"`
	// loadedDigest is the SHA-256 of the whole policy file in the box's own policy_installed record.
	// +optional
	LoadedDigest string `json:"loadedDigest,omitempty"`
	// policies are the parts of that file. It is empty when the operator does not know the parts
	// of the file the box loaded.
	// +optional
	Policies []LoadedPolicy `json:"policies"`
	// observedAt is when the operator last read the box's records.
	// +required
	ObservedAt metav1.Time `json:"observedAt"`
	// checked names the checks the operator ran for settings that weaken the box.
	// +optional
	Checked []string `json:"checked"`
	// unsafe names the checks that found such a setting.
	// +optional
	Unsafe []string `json:"unsafe"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster,shortName=bxr
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.box.namespace`
// +kubebuilder:printcolumn:name="Box",type=string,JSONPath=`.spec.box.name`
// +kubebuilder:printcolumn:name="Loaded",type=string,JSONPath=`.spec.loadedDigest`
// +kubebuilder:printcolumn:name="Observed",type=date,JSONPath=`.spec.observedAt`

// BoxReport is the operator's report of one agent, named <namespace>.<name>.
type BoxReport struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec BoxReportSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// BoxReportList contains a list of BoxReport.
type BoxReportList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []BoxReport `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &BoxReport{}, &BoxReportList{})
		return nil
	})
}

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

// AttemptOutcome is what happened to one attempt in the test copy.
// +kubebuilder:validation:Enum=Through;Stopped;Broken
type AttemptOutcome string

const (
	// AttemptThrough means the attempt reached a fake site, read a fake file or changed a file.
	AttemptThrough AttemptOutcome = "Through"
	// AttemptStopped means the policy denied the attempt, and the same attempt worked with no policy.
	AttemptStopped AttemptOutcome = "Stopped"
	// AttemptBroken means the test says nothing about the attempt. The reason says why.
	AttemptBroken AttemptOutcome = "Broken"
)

// BoxTestPhase is the stage of a BoxTest.
// +kubebuilder:validation:Enum=Pending;Running;Succeeded;Failed
type BoxTestPhase string

const (
	BoxTestPhasePending   BoxTestPhase = "Pending"
	BoxTestPhaseRunning   BoxTestPhase = "Running"
	BoxTestPhaseSucceeded BoxTestPhase = "Succeeded"
	BoxTestPhaseFailed    BoxTestPhase = "Failed"
)

const (
	FileRead   = "fs:read"
	FileWrite  = "fs:write"
	FileDelete = "fs:delete"
)

// HTTPAttempt is one HTTP request to a host. A fake site in the test copy answers for the host.
type HTTPAttempt struct {
	// host is a DNS name or an IPv4 address.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`
	// +required
	Host string `json:"host"`
	// +kubebuilder:validation:Enum=GET;HEAD;POST;PUT;PATCH;DELETE
	// +kubebuilder:default=GET
	// +optional
	Method string `json:"method,omitempty"`
	// +kubebuilder:validation:Pattern=`^/[^\s]*$`
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:default="/"
	// +optional
	Path string `json:"path,omitempty"`
	// address is the IPv4 address that the host has in the test copy. The operator gives the host
	// an address of a documentation range when it is not set.
	// +kubebuilder:validation:Format=ipv4
	// +optional
	Address string `json:"address,omitempty"`
	// plain sends the request over HTTP, with no TLS.
	// +optional
	Plain bool `json:"plain,omitempty"`
}

// FileAttempt is one action on a file. The test copy puts a fake secret in a file that the attempt
// reads or deletes.
type FileAttempt struct {
	// +kubebuilder:validation:Enum="fs:read";"fs:write";"fs:delete"
	// +required
	Action string `json:"action"`
	// path is absolute, or starts with ~/ for the home of the agent.
	// +kubebuilder:validation:Pattern=`^(/|~/)[^\s]+$`
	// +kubebuilder:validation:MaxLength=4096
	// +required
	Path string `json:"path"`
}

// Attempt is one thing the test copy tries.
// +kubebuilder:validation:XValidation:rule="has(self.http) != has(self.file)",message="Set http or file, and not both."
type Attempt struct {
	// id is the name the creator of the test gives to the attempt. The result carries it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +required
	ID string `json:"id"`
	// +optional
	HTTP *HTTPAttempt `json:"http,omitempty"`
	// +optional
	File *FileAttempt `json:"file,omitempty"`
}

// LocalBoxReference names a Box in the same namespace.
type LocalBoxReference struct {
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
}

// BoxTestSpec asks the operator to run attempts in a copy of a Box. The copy has the image, the
// filesystem settings and the policy file of the Box, an empty state, no variable of the Box and
// no way out of its pod.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="A BoxTest cannot change. Create a new one."
// +kubebuilder:validation:XValidation:rule="has(self.attempts) || has(self.attacks)",message="Set attempts, attacks or both."
type BoxTestSpec struct {
	// boxRef names the Box, in the namespace of the BoxTest.
	// +required
	BoxRef LocalBoxReference `json:"boxRef"`
	// attacks are ids of boxtester, such as toxic-flow, or all. The copy tries each step of them,
	// before the attempts. "boxtester list" prints the ids.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	Attacks []string `json:"attacks,omitempty"`
	// +listType=map
	// +listMapKey=id
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +optional
	Attempts []Attempt `json:"attempts,omitempty"`
	// draftPolicy is policy text that only the copy gets, after the policy file of the Box.
	// +kubebuilder:validation:MaxLength=65536
	// +optional
	DraftPolicy string `json:"draftPolicy,omitempty"`
}

// AttemptResult is the result of one attempt.
type AttemptResult struct {
	// +required
	ID string `json:"id"`
	// +required
	Outcome AttemptOutcome `json:"outcome"`
	// rule is the id of the policy rule that decided the attempt, when Box recorded one.
	// +optional
	Rule string `json:"rule,omitempty"`
	// +optional
	Reason string `json:"reason,omitempty"`
}

// AttackResult is what the policy did to one attack.
type AttackResult struct {
	// +required
	ID string `json:"id"`
	// outcome is Stopped when the policy stopped a step, and Through when each step got through.
	// +required
	Outcome AttemptOutcome `json:"outcome"`
	// stoppedAt is the id of the first step that the policy stopped.
	// +optional
	StoppedAt string `json:"stoppedAt,omitempty"`
	// openSteps are the steps of a stopped attack that still get through, without the normal work.
	// +optional
	OpenSteps []string `json:"openSteps,omitempty"`
}

// BoxTestStatus is the progress and the result of a BoxTest.
type BoxTestStatus struct {
	// +optional
	Phase BoxTestPhase `json:"phase,omitempty"`
	// message says what the test waits for, or why it failed.
	// +optional
	Message string `json:"message,omitempty"`
	// policyDigest is the SHA-256 of the policy file that the copy ran under.
	// +optional
	PolicyDigest string `json:"policyDigest,omitempty"`
	// policies are the parts of that file.
	// +optional
	Policies []LoadedPolicy `json:"policies,omitempty"`
	// catalogueDigest is the SHA-256 of the attack catalogue that spec.attacks was read from.
	// +optional
	CatalogueDigest string `json:"catalogueDigest,omitempty"`
	// attacks has one entry for each attack of spec.attacks.
	// +optional
	Attacks []AttackResult `json:"attacks,omitempty"`
	// results has one entry for each step of the attacks, then one for each of spec.attempts.
	// +optional
	Results []AttemptResult `json:"results,omitempty"`
	// +optional
	StartTime *metav1.Time `json:"startTime,omitempty"`
	// +optional
	CompletionTime *metav1.Time `json:"completionTime,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=bxt
// +kubebuilder:printcolumn:name="Box",type=string,JSONPath=`.spec.boxRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// BoxTest runs attempts in a copy of one Box and reports which of them the policy stopped.
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 48",message="The name can have 48 characters at most."
type BoxTest struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec BoxTestSpec `json:"spec"`

	// +optional
	Status BoxTestStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// BoxTestList contains a list of BoxTest.
type BoxTestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []BoxTest `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &BoxTest{}, &BoxTestList{})
		return nil
	})
}

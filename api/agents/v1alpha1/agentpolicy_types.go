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
	// AgentPolicyConditionAccepted is False when the operator leaves the policy out of every agent.
	AgentPolicyConditionAccepted = "Accepted"

	AgentPolicyReasonAccepted = "Accepted"
	// AgentPolicyReasonGuardPermits means a guard holds a rule that permits.
	AgentPolicyReasonGuardPermits = "GuardPermits"
	// AgentPolicyReasonBadSelector means the namespace selector cannot be read.
	AgentPolicyReasonBadSelector = "BadSelector"
	// AgentPolicyReasonAgentsAndSelector means the policy has agents and a namespace selector.
	AgentPolicyReasonAgentsAndSelector = "AgentsAndSelector"
)

// AgentReference names one Agent.
type AgentReference struct {
	// +required
	Namespace string `json:"namespace"`
	// +required
	Name string `json:"name"`
}

// Host is a DNS name, with an optional leading "*." for every name below it.
// +kubebuilder:validation:Pattern=`^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`
// +kubebuilder:validation:MaxLength=253
type Host string

// NetworkRules are the sites of an agent.
type NetworkRules struct {
	// allow lists the hosts the agent can connect to.
	// +optional
	Allow []Host `json:"allow,omitempty"`
	// block lists the hosts the agent can never connect to.
	// +optional
	Block []Host `json:"block,omitempty"`
}

// FileRules are the folders of an agent.
type FileRules struct {
	// read lists the folders the agent can read.
	// +optional
	Read []AbsolutePath `json:"read,omitempty"`
	// write lists the folders the agent can read and write.
	// +optional
	Write []AbsolutePath `json:"write,omitempty"`
	// deny lists the paths the agent can never reach.
	// +optional
	Deny []AbsolutePath `json:"deny,omitempty"`
}

// CommandRules are the programs of an agent.
type CommandRules struct {
	// block lists the programs the agent can never start, by name or by absolute path.
	// +optional
	Block []string `json:"block,omitempty"`
}

// Rules is the rule list that every sandbox type reads. The driver of each sandbox translates it.
type Rules struct {
	// +optional
	Network *NetworkRules `json:"network,omitempty"`
	// +optional
	Files *FileRules `json:"files,omitempty"`
	// +optional
	Commands *CommandRules `json:"commands,omitempty"`
}

// NativePolicy is policy text in the language of one sandbox type.
type NativePolicy struct {
	// driver names the sandbox type that reads the text, such as strands-box. Agents of another
	// sandbox type do not get it.
	// +kubebuilder:validation:MinLength=1
	// +required
	Driver string `json:"driver"`
	// +required
	Text string `json:"text"`
}

// AgentPolicySpec is one policy that agents share.
type AgentPolicySpec struct {
	// rules are read by every sandbox type.
	// +optional
	Rules *Rules `json:"rules,omitempty"`

	// native adds what rules cannot say, for one sandbox type each.
	// +listType=map
	// +listMapKey=driver
	// +optional
	Native []NativePolicy `json:"native,omitempty"`

	// namespaceSelector makes the policy a guard: the operator adds it to every agent in the
	// namespaces it selects, whatever policy the agent names. A guard can only forbid.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`

	// agents makes the policy a guard for the listed agents only. An empty list reaches no agent.
	// +optional
	Agents *[]AgentReference `json:"agents,omitempty"`

	// exemptAgents lists agents that a guard does not cover.
	// +optional
	ExemptAgents []AgentReference `json:"exemptAgents,omitempty"`
}

// AgentPolicyStatus says if the operator uses the policy.
type AgentPolicyStatus struct {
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
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// AgentPolicy is one policy that agents share.
type AgentPolicy struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec AgentPolicySpec `json:"spec"`

	// +optional
	Status AgentPolicyStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// AgentPolicyList contains a list of AgentPolicy.
type AgentPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []AgentPolicy `json:"items"`
}

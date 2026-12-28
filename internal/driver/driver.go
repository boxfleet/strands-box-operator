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

// Package driver is the contract between the operator and one sandbox type. The operator decides
// which policies an agent gets and keeps its workload as written. A driver knows how its sandbox
// runs an agent, reads a policy and says what it loaded.
package driver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
)

const (
	// WorkloadStatefulSet and WorkloadSandbox are the objects that can run the pod of an agent.
	WorkloadStatefulSet = "statefulset"
	WorkloadSandbox     = "sandbox"

	// PolicyDigestAnnotation is set on the running pod after each policy change. The kubelet then
	// syncs the mounted policy file at once and does not wait for its next period.
	PolicyDigestAnnotation = "box.strandsagents.com/policy-digest"
)

// PolicyPart is one policy object of an agent's policy.
type PolicyPart struct {
	Name string
	// Text is in the language of the sandbox.
	Text string
	// Rules are the rules that every sandbox type reads. The driver translates them.
	Rules *agentsv1alpha1.Rules
	// Guard is true when the agent did not name the policy: a guard reaches it.
	Guard bool
}

// ComposedPart is one policy object as the sandbox gets it.
type ComposedPart struct {
	Name string
	// Digest is the digest of the text that the driver made from the policy object.
	Digest string
}

// NotEnforced is one rule that the sandbox cannot enforce.
type NotEnforced struct {
	Policy string
	// Rule names the part of the rules, such as files.deny.
	Rule  string
	Guard bool
}

// Denied is one folder that a policy closes.
type Denied struct {
	Policy string
	Path   string
	Guard  bool
}

// Policy is the one policy that a sandbox loads for an agent.
type Policy struct {
	Text string
	// Digest is the value that the sandbox reports after it loads Text.
	Digest string
	Parts  []ComposedPart
	// NotEnforced lists the rules that Text leaves out, because the sandbox cannot enforce them.
	NotEnforced []NotEnforced
	// Denied lists the folders that Text closes, for a sandbox that gives the folders of the
	// agent spec with no policy decision.
	Denied []Denied
}

// PodPlan is how a sandbox that runs inside the agent's pod wants that pod.
type PodPlan struct {
	// Files are the content of the agent's ConfigMap.
	Files map[string]string
	// Hash changes when the pod must start again. A change of the policy alone does not change it.
	Hash string
	Pod  corev1.PodSpec
	// Claims are the volumes that outlive the pod. Pod mounts each one by its name.
	Claims []corev1.PersistentVolumeClaim
	// Workload is WorkloadStatefulSet or WorkloadSandbox.
	Workload string
	// NotEnforced lists the rules that the sandbox cannot enforce for the spec of this agent.
	NotEnforced []NotEnforced
	// Egress, when it is set, is every destination that the pod can reach. The operator writes a
	// NetworkPolicy from it. Nil means that the sandbox itself controls the network.
	Egress *[]networkingv1.NetworkPolicyEgressRule
}

// Observation is what a running sandbox says about itself.
type Observation struct {
	// Digest is the digest of the policy that the sandbox runs under. Empty means none yet.
	Digest string
	// Refusal is the reason the sandbox gave when it refused a later policy, and RefusedDigest is
	// the digest of that policy.
	Refusal       string
	RefusedDigest string
	// Checked names the unsafe settings that the driver looked for, and Unsafe the ones it found.
	Checked []string
	Unsafe  []string
}

// Driver is one sandbox type.
type Driver interface {
	// Name is the driver name that a SandboxClass and a native policy use.
	Name() string
	// Compose joins the policies of one agent, in the order given.
	Compose(parts []PolicyPart) Policy
}

// RemoteState is the sandbox of an agent as its service reports it.
type RemoteState struct {
	// ID names the sandbox in its service. Empty means that no sandbox exists.
	ID    string
	Ready bool
	// Digest is the digest of the policy that the sandbox runs under. Empty means none yet.
	Digest string
	// Message says why the sandbox is not ready or why it refused the policy.
	Message string
}

// RemoteDriver is a sandbox type that a service runs. The operator writes no pod for it.
type RemoteDriver interface {
	Driver
	// Apply brings the sandbox of an agent to its spec and its policy, one step for each call,
	// and returns its state. With run false it removes the sandbox.
	Apply(ctx context.Context, agent *agentsv1alpha1.Agent, policy Policy, run bool) (RemoteState, error)
	// Delete removes the sandbox of an agent. No sandbox is not an error.
	Delete(ctx context.Context, agent *agentsv1alpha1.Agent) error
}

// PodDriver is a sandbox type that runs inside the agent's pod.
type PodDriver interface {
	Driver
	// Plan returns the pod of an agent, which mounts the ConfigMap of the given name. An error
	// means that the sandbox cannot run an agent with this spec.
	Plan(agent *agentsv1alpha1.Agent, policy Policy, configMap string) (PodPlan, error)
	// LostSettings names each setting that the sandbox needs and that a stored pod does not have.
	LostSettings(pod *corev1.Pod) []string
	Observe(ctx context.Context, pod *corev1.Pod) (Observation, error)
}

// Digest returns the SHA-256 of a text in the form "sha256:<hex>".
func Digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Hash returns a short stable hash of the given texts, for restart triggers.
func Hash(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, "%d:", len(p))
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:10]
}

// RulesPermit is true when a rule list holds a rule that permits. A guard cannot hold one.
func RulesPermit(rules *agentsv1alpha1.Rules) bool {
	if rules == nil {
		return false
	}
	return (rules.Network != nil && len(rules.Network.Allow) > 0) ||
		(rules.Files != nil && len(rules.Files.Read)+len(rules.Files.Write) > 0)
}

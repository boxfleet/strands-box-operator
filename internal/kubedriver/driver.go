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

// Package kubedriver runs an agent in a plain hardened pod. Kubernetes enforces the sites of the
// agent with a NetworkPolicy. It has no rule for a file or a program.
package kubedriver

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

const (
	containerName = "agent"
	gateName      = "start-gate"
	workspace     = "workspace"
	workspaceDir  = "/workspace"
	// PolicyFile holds the sites that the NetworkPolicy of the agent permits.
	PolicyFile = "policy.json"

	agentUID int64 = 65532
)

var defaultSize = resource.MustParse("1Gi")

// Driver is the plain Kubernetes sandbox type.
type Driver struct {
	// Workload is driver.WorkloadStatefulSet or driver.WorkloadSandbox.
	Workload string
	// RuntimeClassName names a sandboxed container runtime, such as gVisor or Kata. Empty means the default runtime.
	RuntimeClassName string
	// GateImage holds boxlet. When it is set, the agent starts only after the cluster enforces the
	// NetworkPolicy of the pod.
	GateImage string
	// Resolve returns the addresses of a host. A NetworkPolicy knows addresses, not names.
	Resolve func(ctx context.Context, host string) ([]string, error)
}

var _ driver.PodDriver = &Driver{}

// FromClass returns the driver of a SandboxClass.
func FromClass(settings *agentsv1alpha1.KubernetesSettings, gateImage string) *Driver {
	d := &Driver{GateImage: gateImage, Workload: driver.WorkloadStatefulSet, Resolve: net.DefaultResolver.LookupHost}
	if settings != nil {
		d.RuntimeClassName = settings.RuntimeClassName
		if settings.Workload == agentsv1alpha1.WorkloadSandbox {
			d.Workload = driver.WorkloadSandbox
		}
	}
	return d
}

// Name is the driver name of plain Kubernetes.
func (d *Driver) Name() string {
	return agentsv1alpha1.DriverKubernetes
}

// Compose returns the sites that the agent can reach. Every other destination is closed. A
// NetworkPolicy cannot allow a name with a wildcard, and Kubernetes has no rule for a file or a
// program, so those rules are not enforced.
func (d *Driver) Compose(parts []driver.PolicyPart) driver.Policy {
	return driver.ComposeAllowList(parts, driver.AllowListSupport{ByAddress: true})
}

// Plan returns the pod of the agent and the egress rules of its NetworkPolicy: the cluster DNS and
// the addresses of the permitted sites. A site that changes its addresses is reached again after
// the next pass of the operator.
func (d *Driver) Plan(agent *agentsv1alpha1.Agent, policy driver.Policy, configMap string) (driver.PodPlan, error) {
	allowed, err := driver.ParseAllowList(policy)
	if err != nil {
		return driver.PodPlan{}, err
	}
	dns := intstr.FromInt32(53)
	egress := []networkingv1.NetworkPolicyEgressRule{{
		To: []networkingv1.NetworkPolicyPeer{{
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}},
			PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
		}},
		Ports: []networkingv1.NetworkPolicyPort{
			{Protocol: ptr.To(corev1.ProtocolUDP), Port: &dns}, {Protocol: ptr.To(corev1.ProtocolTCP), Port: &dns},
		},
	}}
	var peers []networkingv1.NetworkPolicyPeer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolve := func(host string) ([]string, error) {
		addresses, err := d.Resolve(ctx, host)
		if missing, ok := errors.AsType[*net.DNSError](err); ok && missing.IsNotFound {
			return nil, nil
		}
		if err != nil {
			return nil, errors.New("the operator cannot find the addresses of " + host + ": " + err.Error())
		}
		return addresses, nil
	}
	// A block wins: an open site loses each address that it shares with a blocked name.
	var closed []string
	for _, host := range allowed.Block {
		addresses, err := resolve(host)
		if err != nil {
			return driver.PodPlan{}, err
		}
		closed = append(closed, addresses...)
	}
	var open []string
	for _, host := range allowed.Allow {
		addresses, err := resolve(host)
		if err != nil {
			return driver.PodPlan{}, err
		}
		open = append(open, addresses...)
	}
	slices.Sort(open)
	for _, address := range slices.Compact(open) {
		if slices.Contains(closed, address) {
			continue
		}
		bits := "/32"
		if strings.Contains(address, ":") {
			bits = "/128"
		}
		peers = append(peers, networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: address + bits}})
	}
	if len(peers) > 0 {
		egress = append(egress, networkingv1.NetworkPolicyEgressRule{To: peers})
	}

	spec := &agent.Spec
	env := make([]corev1.EnvVar, 0, len(spec.Env))
	for _, variable := range spec.Env {
		env = append(env, corev1.EnvVar{Name: variable.Name, Value: variable.Value})
	}
	pod := corev1.PodSpec{
		RestartPolicy:                 corev1.RestartPolicyAlways,
		ImagePullSecrets:              spec.ImagePullSecrets,
		NodeSelector:                  spec.NodeSelector,
		Tolerations:                   spec.Tolerations,
		AutomountServiceAccountToken:  new(false),
		TerminationGracePeriodSeconds: new(int64(30)),
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: new(true), RunAsUser: new(agentUID), RunAsGroup: new(agentUID), FSGroup: new(agentUID),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Containers: []corev1.Container{{
			Name:            containerName,
			Image:           spec.Image,
			ImagePullPolicy: spec.ImagePullPolicy,
			Command:         spec.Command,
			WorkingDir:      workspaceDir,
			Env:             env,
			Resources:       spec.Resources,
			SecurityContext: &corev1.SecurityContext{
				Privileged:               new(false),
				AllowPrivilegeEscalation: new(false),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
			VolumeMounts: []corev1.VolumeMount{{Name: workspace, MountPath: workspaceDir}},
		}},
	}
	if d.RuntimeClassName != "" {
		pod.RuntimeClassName = &d.RuntimeClassName
	}
	if d.GateImage != "" {
		pod.InitContainers = []corev1.Container{{
			Name:            gateName,
			Image:           d.GateImage,
			Command:         []string{"/opt/box/boxlet", "wait-closed"},
			SecurityContext: pod.Containers[0].SecurityContext,
		}}
	}
	var claims []corev1.PersistentVolumeClaim
	if spec.Workspace == nil || spec.Workspace.Ephemeral {
		pod.Volumes = []corev1.Volume{{Name: workspace, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
	} else {
		claims = []corev1.PersistentVolumeClaim{{
			ObjectMeta: metav1.ObjectMeta{Name: workspace},
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				StorageClassName: spec.Workspace.StorageClassName,
				Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: ptr.Deref(spec.Workspace.Size, defaultSize)}},
			},
		}}
	}
	shape, err := json.Marshal(pod)
	if err != nil {
		return driver.PodPlan{}, err
	}
	return driver.PodPlan{
		Files:    map[string]string{PolicyFile: policy.Text},
		Hash:     driver.Hash(string(shape)),
		Pod:      pod,
		Claims:   claims,
		Workload: d.Workload,
		Egress:   &egress,
	}, nil
}

// LostSettings is empty: the pod needs no setting that a cluster removes.
func (d *Driver) LostSettings(*corev1.Pod) []string {
	return nil
}

// Observe returns the digest that the operator wrote on the pod after it wrote the NetworkPolicy.
// The cluster enforces the NetworkPolicy, and nothing inside the pod reports it.
func (d *Driver) Observe(_ context.Context, pod *corev1.Pod) (driver.Observation, error) {
	return driver.Observation{Digest: pod.Annotations[driver.PolicyDigestAnnotation], Checked: []string{}, Unsafe: []string{}}, nil
}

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

// Package boxdriver runs an agent in Strands Box: the launcher starts Box inside the agent's pod.
package boxdriver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	"github.com/strands-agents/box/operator/internal/boxconfig"
	"github.com/strands-agents/box/operator/internal/driver"
	"github.com/strands-agents/box/operator/internal/records"
)

const (
	RuntimeVolume = "box-runtime"
	ConfigVolume  = "box-config"
	homeVolume    = "home"
	passwdVolume  = "box-etc"

	ContainerName = "box"

	AppArmorUnconfined     = "Unconfined"
	AppArmorRuntimeDefault = "RuntimeDefault"
	appArmorLocalhost      = "localhost/"

	allCapabilities corev1.Capability = "ALL"

	// The user and group that run Box and the workload. The upstream EKS example uses the same IDs.
	sandboxUID int64 = 991
	sandboxGID int64 = 991

	// A policy object is at most 64 KiB, and a file holds many of them.
	maxPolicyBytes = 16 << 20
)

var defaultVolumeSize = resource.MustParse("1Gi")

// RecordsFetcher reads what the box in a pod recorded about itself.
type RecordsFetcher func(ctx context.Context, pod *corev1.Pod) (records.Run, error)

// Driver is the Strands Box sandbox type.
type Driver struct {
	// RuntimeImage holds the launcher, the Box helpers and boxlet.
	RuntimeImage string
	AppArmor     *corev1.AppArmorProfile
	// Telemetry is where every Box also sends its records. Nil means nowhere.
	Telemetry boxconfig.TelemetryTargets
	// Workload is driver.WorkloadStatefulSet or driver.WorkloadSandbox.
	Workload string
	Fetch    RecordsFetcher
}

var _ driver.PodDriver = &Driver{}

// New returns a driver with an unconfined AppArmor profile that reads the records over HTTP.
func New(runtimeImage string) *Driver {
	return &Driver{
		RuntimeImage: runtimeImage,
		AppArmor:     &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined},
		Workload:     driver.WorkloadStatefulSet,
		Fetch:        FetchOverHTTP(&http.Client{Timeout: 3 * time.Second}),
	}
}

// ParseAppArmorProfile reads the operator setting: Unconfined, RuntimeDefault or localhost/<name>.
func ParseAppArmorProfile(value string) (*corev1.AppArmorProfile, error) {
	switch {
	case value == AppArmorUnconfined:
		return &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}, nil
	case value == AppArmorRuntimeDefault:
		return &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeRuntimeDefault}, nil
	case strings.HasPrefix(value, appArmorLocalhost) && len(value) > len(appArmorLocalhost):
		return &corev1.AppArmorProfile{
			Type:             corev1.AppArmorProfileTypeLocalhost,
			LocalhostProfile: new(strings.TrimPrefix(value, appArmorLocalhost)),
		}, nil
	}
	return nil, fmt.Errorf("AppArmor profile %q is not Unconfined, RuntimeDefault or localhost/<name>", value)
}

// FromClass returns the driver of a SandboxClass.
func FromClass(settings *agentsv1alpha1.StrandsBoxSettings) (*Driver, error) {
	if settings == nil || settings.RuntimeImage == "" {
		return nil, errors.New("the class has no strandsBox.runtimeImage")
	}
	d := New(settings.RuntimeImage)
	if settings.AppArmorProfile != "" {
		profile, err := ParseAppArmorProfile(settings.AppArmorProfile)
		if err != nil {
			return nil, err
		}
		d.AppArmor = profile
	}
	if settings.Workload == agentsv1alpha1.WorkloadSandbox {
		d.Workload = driver.WorkloadSandbox
	}
	if settings.Telemetry != nil {
		d.Telemetry = boxconfig.TelemetryTargets{{Endpoint: settings.Telemetry.Endpoint, Headers: settings.Telemetry.Headers}}
	}
	return d, nil
}

// Name is the driver name of Strands Box.
func (d *Driver) Name() string {
	return agentsv1alpha1.DriverStrandsBox
}

var (
	policyComment = regexp.MustCompile(`//[^\n]*`)
	policyString  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	permitRule    = regexp.MustCompile(`\bpermit\s*\(`)
)

// Permits is true when Dogwood text holds a permit rule. A guard cannot hold one.
func Permits(text string) bool {
	return permitRule.MatchString(policyString.ReplaceAllString(policyComment.ReplaceAllString(text, ""), `""`))
}

// Compose returns the policy file of an agent and the digest that Box records for it. Box enforces
// every kind of rule, so nothing is left out. The rules of a policy come before its own text.
func (d *Driver) Compose(parts []driver.PolicyPart) driver.Policy {
	texts := make([]driver.PolicyPart, 0, len(parts))
	composed := make([]driver.ComposedPart, 0, len(parts))
	var denied []driver.Denied
	for _, part := range parts {
		text := part.Text
		if rules := boxconfig.FromRules(part.Rules); rules != "" {
			text = strings.TrimSuffix(rules+"\n\n"+text, "\n\n")
		}
		texts = append(texts, driver.PolicyPart{Name: part.Name, Text: text})
		if part.Rules != nil && part.Rules.Files != nil {
			for _, path := range part.Rules.Files.Deny {
				denied = append(denied, driver.Denied{Policy: part.Name, Path: string(path), Guard: part.Guard})
			}
		}
		composed = append(composed, driver.ComposedPart{Name: part.Name, Digest: driver.Digest(text)})
	}
	text := boxconfig.Compose(texts)
	return driver.Policy{Text: text, Digest: driver.Digest(text), Parts: composed, Denied: denied}
}

// Plan renders box.toml and the pod. The policy file is in the ConfigMap, so a new policy reaches
// the running Box with no restart.
func (d *Driver) Plan(agent *agentsv1alpha1.Agent, policy driver.Policy, configMap string) (driver.PodPlan, error) {
	boxToml, err := boxconfig.Render(agent, d.Telemetry)
	if err != nil {
		return driver.PodPlan{}, err
	}
	pod, claims := d.Pod(agent, configMap)
	// Box asks the policy about a file in its own shell only. A program that the agent starts
	// uses the folders of the spec with no policy decision, so a rule cannot close such a folder.
	files := agent.Spec.Filesystem
	var missed []driver.NotEnforced
	for _, denied := range policy.Denied {
		for _, given := range slices.Concat(files.Read, files.Write, files.Exec) {
			if driver.PathCovers(string(given), denied.Path) || driver.PathCovers(denied.Path, string(given)) {
				missed = append(missed, driver.NotEnforced{Policy: denied.Policy, Rule: "files.deny " + denied.Path, Guard: denied.Guard})
				break
			}
		}
	}
	return driver.PodPlan{
		NotEnforced: missed,
		Files:       map[string]string{boxconfig.ConfigFile: boxToml, boxconfig.PolicyFile: policy.Text},
		Hash:        driver.Hash(boxToml, d.RuntimeImage),
		Pod:         pod,
		Claims:      claims,
		Workload:    d.Workload,
	}, nil
}

// Pod returns the pod of a Box and the claims of its storage.
func (d *Driver) Pod(agent *agentsv1alpha1.Agent, configMap string) (corev1.PodSpec, []corev1.PersistentVolumeClaim) {
	spec := &agent.Spec
	volumes := []corev1.Volume{
		{Name: RuntimeVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: ConfigVolume, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: configMap}}}},
		{Name: homeVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: passwdVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
	}
	var claims []corev1.PersistentVolumeClaim
	addStorage := func(name string, volume *agentsv1alpha1.VolumeSpec) {
		if volume == nil || volume.Ephemeral {
			volumes = append(volumes, corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
			return
		}
		claims = append(claims, corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				StorageClassName: volume.StorageClassName,
				Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{
					corev1.ResourceStorage: ptr.Deref(volume.Size, defaultVolumeSize)}},
			},
		})
	}
	addStorage("state", &spec.State)
	addStorage("workspace", spec.Workspace)

	pod := corev1.PodSpec{
		RestartPolicy:                 corev1.RestartPolicyAlways,
		ImagePullSecrets:              spec.ImagePullSecrets,
		NodeSelector:                  spec.NodeSelector,
		Tolerations:                   spec.Tolerations,
		TerminationGracePeriodSeconds: new(int64(30)),
		InitContainers: []corev1.Container{{
			Name:            "install-box",
			Image:           d.RuntimeImage,
			Command:         []string{boxconfig.RuntimeDir + "/boxlet", "install", "/box-runtime"},
			SecurityContext: restrictedContainerSecurity(),
			VolumeMounts:    []corev1.VolumeMount{{Name: RuntimeVolume, MountPath: "/box-runtime"}},
		}, {
			// It runs in the agent image, so the passwd file keeps the users of that image.
			Name:            "prepare-passwd",
			Image:           spec.Image,
			ImagePullPolicy: spec.ImagePullPolicy,
			Command: []string{boxconfig.RuntimeDir + "/boxlet", "passwd", "--out", "/box-etc/passwd",
				"--uid", fmt.Sprint(sandboxUID), "--gid", fmt.Sprint(sandboxGID), "--home", boxconfig.HomeDir},
			SecurityContext: restrictedContainerSecurity(),
			VolumeMounts: []corev1.VolumeMount{
				{Name: RuntimeVolume, MountPath: boxconfig.RuntimeDir, ReadOnly: true},
				{Name: passwdVolume, MountPath: "/box-etc"},
			},
		}},
		Containers: []corev1.Container{{
			Name:            ContainerName,
			Image:           spec.Image,
			ImagePullPolicy: spec.ImagePullPolicy,
			// The agent's command is in box.toml, so a pod reader learns nothing about it from here.
			Command: []string{boxconfig.Launcher,
				"--config-dir", boxconfig.ConfigDir,
				"--work-dir", boxconfig.WorkDir,
				"--records", boxconfig.RecordsFile,
				"--listen", net.JoinHostPort("0.0.0.0", strconv.Itoa(boxconfig.LauncherPort))},
			WorkingDir: boxconfig.WorkspaceDir,
			Env: []corev1.EnvVar{
				{Name: "HOME", Value: boxconfig.HomeDir},
				{Name: "PATH", Value: "/usr/local/bin:/usr/bin:/bin"},
			},
			Ports:           []corev1.ContainerPort{{Name: "records", ContainerPort: boxconfig.LauncherPort}},
			Resources:       spec.Resources,
			SecurityContext: sandboxContainerSecurity(d.AppArmor),
			ReadinessProbe: &corev1.Probe{
				ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
					Path: "/ready", Port: intstr.FromInt32(boxconfig.LauncherPort)}},
				PeriodSeconds:    5,
				TimeoutSeconds:   3,
				FailureThreshold: 2,
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: RuntimeVolume, MountPath: boxconfig.RuntimeDir, ReadOnly: true},
				{Name: ConfigVolume, MountPath: boxconfig.ConfigDir, ReadOnly: true},
				{Name: "state", MountPath: boxconfig.StateMount},
				{Name: "workspace", MountPath: boxconfig.WorkspaceDir},
				{Name: homeVolume, MountPath: boxconfig.HomeDir},
				{Name: passwdVolume, MountPath: "/etc/passwd", SubPath: "passwd", ReadOnly: true},
			},
		}},
		Volumes: volumes,
	}
	sandboxPodSecurity(&pod)
	return pod, claims
}

// sandboxPodSecurity applies the pod settings that Box needs to build its sandbox: a pod user
// namespace, so that the capabilities Box uses during setup hold only inside it.
func sandboxPodSecurity(pod *corev1.PodSpec) {
	pod.HostUsers = new(false)
	pod.AutomountServiceAccountToken = new(false)
	pod.SecurityContext = &corev1.PodSecurityContext{
		RunAsNonRoot: new(true),
		RunAsUser:    new(sandboxUID),
		RunAsGroup:   new(sandboxGID),
		FSGroup:      new(sandboxGID),
	}
}

// sandboxContainerSecurity returns the container settings that Box needs. The outer seccomp
// profile and the /proc mask are relaxed because Box creates namespaces and mounts a fresh /proc.
// Box then installs its own seccomp filter and drops every capability before the workload runs.
func sandboxContainerSecurity(appArmor *corev1.AppArmorProfile) *corev1.SecurityContext {
	return &corev1.SecurityContext{
		RunAsNonRoot:             new(true),
		RunAsUser:                new(sandboxUID),
		RunAsGroup:               new(sandboxGID),
		Privileged:               new(false),
		AllowPrivilegeEscalation: new(false),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{allCapabilities}},
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined},
		AppArmorProfile:          appArmor,
		ProcMount:                new(corev1.UnmaskedProcMount),
	}
}

// restrictedContainerSecurity is for a container that starts no sandbox.
func restrictedContainerSecurity() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		RunAsNonRoot:             new(true),
		RunAsUser:                new(sandboxUID),
		RunAsGroup:               new(sandboxGID),
		Privileged:               new(false),
		AllowPrivilegeEscalation: new(false),
		ReadOnlyRootFilesystem:   new(true),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{allCapabilities}},
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
}

// LostSettings names each required sandbox setting that a stored pod lost. Admission can change a
// pod, and Box cannot start its sandbox without these settings.
func (d *Driver) LostSettings(pod *corev1.Pod) []string {
	var changed []string
	if pod.Spec.HostUsers == nil || *pod.Spec.HostUsers {
		changed = append(changed, "hostUsers is not false")
	}
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		if c.Name != ContainerName {
			continue
		}
		sc := c.SecurityContext
		if sc == nil || sc.ProcMount == nil || *sc.ProcMount != corev1.UnmaskedProcMount {
			changed = append(changed, "procMount is not Unmasked")
		}
		var seccomp *corev1.SeccompProfile
		if pod.Spec.SecurityContext != nil {
			seccomp = pod.Spec.SecurityContext.SeccompProfile
		}
		if sc != nil && sc.SeccompProfile != nil {
			seccomp = sc.SeccompProfile
		}
		if seccomp == nil || seccomp.Type != corev1.SeccompProfileTypeUnconfined {
			changed = append(changed, "seccompProfile.type is not Unconfined")
		}
		return changed
	}
	return append(changed, "the "+ContainerName+" container is absent")
}

// Observe reads the records of the box in a pod.
func (d *Driver) Observe(ctx context.Context, pod *corev1.Pod) (driver.Observation, error) {
	run, err := d.Fetch(ctx, pod)
	if err != nil {
		return driver.Observation{}, err
	}
	unsafe := []string{}
	if run.Enforcement != "" && run.Enforcement != "enforce" {
		unsafe = append(unsafe, boxv1alpha1.CheckLogOnly)
	}
	return driver.Observation{
		Digest:        run.Digest,
		Refusal:       run.PolicyRefusal,
		RefusedDigest: run.RefusedDigest,
		Checked:       []string{boxv1alpha1.CheckContainEgressOff, boxv1alpha1.CheckLogOnly, boxv1alpha1.CheckBackendReroute},
		Unsafe:        unsafe,
	}, nil
}

// FetchOverHTTP reads the records that the launcher of a pod serves, and the policy text that the
// box refused last. The refusal record of a box does not name the text.
func FetchOverHTTP(httpClient *http.Client) RecordsFetcher {
	read := func(ctx context.Context, pod *corev1.Pod, path string) (io.ReadCloser, int, error) {
		url := "http://" + net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(boxconfig.LauncherPort)) + path
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, 0, err
		}
		response, err := httpClient.Do(request)
		if err != nil {
			return nil, 0, err
		}
		return response.Body, response.StatusCode, nil
	}
	return func(ctx context.Context, pod *corev1.Pod) (records.Run, error) {
		if pod.Status.PodIP == "" {
			return records.Run{}, errors.New("the pod has no address yet")
		}
		body, code, err := read(ctx, pod, "/records")
		if err != nil {
			return records.Run{}, err
		}
		defer func() { _ = body.Close() }()
		if code != http.StatusOK {
			return records.Run{}, fmt.Errorf("the launcher answered status %d", code)
		}
		run, err := records.LastRun(body)
		if err != nil || run.PolicyRefusal == "" {
			return run, err
		}
		refused, code, err := read(ctx, pod, "/refused")
		if err != nil {
			return records.Run{}, err
		}
		defer func() { _ = refused.Close() }()
		run.RefusedDigest = ""
		if code == http.StatusOK {
			text, err := io.ReadAll(io.LimitReader(refused, maxPolicyBytes))
			if err != nil {
				return records.Run{}, err
			}
			run.RefusedDigest = driver.Digest(string(text))
		}
		return run, nil
	}
}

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

// Package openshelldriver runs an agent in a sandbox of an OpenShell gateway. OpenShell closes the
// network and the files of a sandbox and opens a list. It has no rule for a program.
package openshelldriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	v1 "github.com/ai-openshell/sdk-go/openshell/v1"
	"github.com/ai-openshell/sdk-go/openshell/v1/types"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

const (
	defaultWorkspace = "default"
	sitesRule        = "agent-sites"
	shapeAnnotation  = "agents.boxfleet.dev/shape"
	namespaceLabel   = "agents.boxfleet.dev/namespace"
	agentLabel       = "agents.boxfleet.dev/agent"
)

// The folders that the gateway opens for a sandbox with no file policy.
var (
	readOnly  = []string{"/usr", "/lib", "/etc", "/var/log", "/proc", "/dev/urandom"}
	readWrite = []string{"/tmp", "/dev/null"}
)

// Driver is the OpenShell sandbox type.
type Driver struct {
	Client    v1.ClientInterface
	Workspace string
}

var _ driver.RemoteDriver = &Driver{}

// FromClass returns the driver of a SandboxClass. It does not call the gateway.
func FromClass(settings *agentsv1alpha1.OpenShellSettings) (*Driver, error) {
	if settings == nil {
		return nil, errors.New("the openshell driver needs spec.openShell")
	}
	address := settings.Address
	if settings.Plaintext {
		address = "http://" + address
	}
	client, err := v1.NewClient(v1.Config{Address: address, Auth: v1.NoAuth(), Timeout: 15 * time.Second})
	if err != nil {
		return nil, err
	}
	workspace := settings.Workspace
	if workspace == "" {
		workspace = defaultWorkspace
	}
	return &Driver{Client: client, Workspace: workspace}, nil
}

// Close ends the connection to the gateway.
func (d *Driver) Close() error {
	return d.Client.Close()
}

// Name is the driver name of OpenShell.
func (d *Driver) Name() string {
	return agentsv1alpha1.DriverOpenShell
}

// Compose returns the sites and the folders that the agent can use.
func (d *Driver) Compose(parts []driver.PolicyPart) driver.Policy {
	return driver.ComposeAllowList(parts, driver.AllowListSupport{
		Wildcards: true, Files: true, OpenPaths: slices.Concat(readOnly, readWrite),
	})
}

// sandboxName is short because OpenShell permits 19 characters. The labels of the sandbox name the agent.
func sandboxName(agent *agentsv1alpha1.Agent) string {
	return "agent-" + driver.Hash(agent.Namespace+"/"+agent.Name)
}

func texts(paths []agentsv1alpha1.AbsolutePath) []string {
	out := make([]string, 0, len(paths))
	for _, path := range paths {
		out = append(out, string(path))
	}
	return out
}

// spec returns the sandbox of an agent and a hash of every part that OpenShell fixes at the start.
func spec(agent *agentsv1alpha1.Agent, list driver.AllowList) (*types.SandboxSpec, string, error) {
	files := agent.Spec.Filesystem
	if len(files.Deny) > 0 {
		return nil, "", errors.New("the openshell driver cannot close a folder: remove spec.filesystem.deny")
	}
	out := &types.SandboxSpec{
		Command:     agent.Spec.Command,
		Environment: map[string]string{},
		Template:    &types.SandboxTemplate{Image: agent.Spec.Image},
		Policy:      &types.SandboxPolicy{Version: 1, NetworkPolicies: sites(list.Allow)},
	}
	for _, variable := range agent.Spec.Env {
		out.Environment[variable.Name] = variable.Value
	}
	read := slices.Concat(list.Read, texts(files.Read), texts(files.Exec))
	write := slices.Concat(list.Write, texts(files.Write))
	if len(read)+len(write) > 0 {
		out.Policy.Filesystem = &types.FilesystemPolicy{
			IncludeWorkdir: true,
			ReadOnly:       slices.Concat(readOnly, read),
			ReadWrite:      slices.Concat(readWrite, write),
		}
	}
	fixed, err := json.Marshal([]any{out.Command, out.Environment, out.Template.Image, out.Policy.Filesystem})
	if err != nil {
		return nil, "", err
	}
	return out, driver.Hash(string(fixed)), nil
}

func sites(hosts []string) map[string]types.NetworkPolicyRule {
	if len(hosts) == 0 {
		return map[string]types.NetworkPolicyRule{}
	}
	rule := types.NetworkPolicyRule{Name: sitesRule, Binaries: []types.PolicyNetworkBinary{{Path: "/**"}}}
	for _, host := range hosts {
		rule.Endpoints = append(rule.Endpoints,
			types.PolicyNetworkEndpoint{Host: host, Port: 443}, types.PolicyNetworkEndpoint{Host: host, Port: 80})
	}
	return map[string]types.NetworkPolicyRule{sitesRule: rule}
}

// opens is true when a policy of the gateway opens the given sites and no other destination.
// A rule that someone added in the gateway makes it false, so the operator removes that rule.
func opens(policy *types.SandboxPolicy, hosts []string) bool {
	if policy == nil {
		return false
	}
	if len(hosts) == 0 {
		return len(policy.NetworkPolicies) == 0
	}
	rule, found := policy.NetworkPolicies[sitesRule]
	if !found || len(policy.NetworkPolicies) != 1 {
		return false
	}
	var open []string
	for _, endpoint := range rule.Endpoints {
		if !slices.Contains(open, endpoint.Host) {
			open = append(open, endpoint.Host)
		}
	}
	slices.Sort(open)
	return slices.Equal(open, hosts)
}

func (d *Driver) own(sandbox *types.Sandbox, agent *agentsv1alpha1.Agent) error {
	if sandbox.Labels[namespaceLabel] != agent.Namespace || sandbox.Labels[agentLabel] != agent.Name {
		return fmt.Errorf("the OpenShell sandbox %s belongs to another owner", sandbox.Name)
	}
	return nil
}

// Apply creates the sandbox, replaces it when a fixed part changed, or gives it the new sites.
// OpenShell changes the sites of a running sandbox and fixes its files at the start.
func (d *Driver) Apply(ctx context.Context, agent *agentsv1alpha1.Agent, policy driver.Policy, run bool) (driver.RemoteState, error) {
	list, err := driver.ParseAllowList(policy)
	if err != nil {
		return driver.RemoteState{}, err
	}
	want, shape, err := spec(agent, list)
	if err != nil {
		return driver.RemoteState{}, err
	}
	name := sandboxName(agent)
	sandbox, err := d.Client.Sandboxes().Get(ctx, d.Workspace, name)
	if v1.IsNotFound(err) {
		if !run {
			return driver.RemoteState{}, nil
		}
		sandbox, err = d.Client.Sandboxes().Create(ctx, d.Workspace, name, want,
			types.WithLabels(map[string]string{namespaceLabel: agent.Namespace, agentLabel: agent.Name}),
			types.WithAnnotations(map[string]string{shapeAnnotation: shape}))
		if err != nil {
			return driver.RemoteState{}, err
		}
		return driver.RemoteState{ID: sandbox.ID, Message: "The sandbox starts."}, nil
	}
	if err != nil {
		return driver.RemoteState{}, err
	}
	if err := d.own(sandbox, agent); err != nil {
		return driver.RemoteState{}, err
	}
	state := driver.RemoteState{ID: sandbox.ID}
	if sandbox.DeletionTimestamp != nil {
		state.Message = "The earlier sandbox stops."
		return state, nil
	}
	if !run || sandbox.Annotations[shapeAnnotation] != shape {
		if _, err := d.Client.Sandboxes().Delete(ctx, d.Workspace, name); err != nil && !v1.IsNotFound(err) {
			return state, err
		}
		if !run {
			return driver.RemoteState{}, nil
		}
		state.Message = "The sandbox starts again with the new settings."
		return state, nil
	}

	state.Ready = sandbox.Status.Phase == types.SandboxReady
	if !state.Ready {
		state.Message = "The sandbox is in the phase " + string(sandbox.Status.Phase) + "."
	}
	status, err := d.Client.Policy().GetStatus(ctx, d.Workspace, name)
	if err != nil {
		return state, err
	}
	latest := status.Revision
	if !opens(latest.Policy, list.Allow) {
		next := types.SandboxPolicy{Version: 1}
		if latest.Policy != nil {
			next = *latest.Policy
		}
		next.NetworkPolicies = sites(list.Allow)
		_, err := d.Client.Config().Update(ctx, d.Workspace, &types.ConfigUpdate{Name: name, Policy: &next})
		return state, err
	}
	switch latest.Status {
	case types.PolicyLoadStatusLoaded:
		state.Digest = policy.Digest
	case types.PolicyLoadStatusFailed:
		state.Message = "The sandbox refused the policy: " + latest.LoadError
	}
	return state, nil
}

// Delete removes the sandbox of an agent.
func (d *Driver) Delete(ctx context.Context, agent *agentsv1alpha1.Agent) error {
	name := sandboxName(agent)
	sandbox, err := d.Client.Sandboxes().Get(ctx, d.Workspace, name)
	if v1.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := d.own(sandbox, agent); err != nil {
		return err
	}
	if _, err := d.Client.Sandboxes().Delete(ctx, d.Workspace, name); err != nil && !v1.IsNotFound(err) {
		return err
	}
	return nil
}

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

// Package modaldriver runs an agent in a Modal Sandbox. Modal is a hosted service: the sandbox
// runs in the cloud of Modal, not in the cluster. Modal closes the network of a sandbox and opens
// a list of sites. It has no rule for a file or a program.
package modaldriver

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

const (
	shapeTag     = "boxfleet-shape"
	digestTag    = "boxfleet-policy"
	namespaceTag = "boxfleet-namespace"
	agentTag     = "boxfleet-agent"
)

// Sandbox is one running Modal Sandbox.
type Sandbox struct {
	ID    string
	Ready bool
	Tags  map[string]string
}

// Spec is what the driver asks Modal to run.
type Spec struct {
	Name    string
	Image   string
	Command []string
	Env     map[string]string
	// Sites are the only destinations that the sandbox can reach.
	Sites []string
	Tags  map[string]string
}

// Service is the part of Modal that the driver uses.
type Service interface {
	// Find returns the running sandbox with the name, or nil.
	Find(ctx context.Context, name string) (*Sandbox, error)
	Create(ctx context.Context, spec Spec) (*Sandbox, error)
	SetSites(ctx context.Context, id string, sites []string) error
	SetTags(ctx context.Context, id string, tags map[string]string) error
	Terminate(ctx context.Context, id string) error
}

// Driver is the Modal sandbox type.
type Driver struct {
	// Connect returns the Modal account of the class.
	Connect func(ctx context.Context) (Service, error)
}

var _ driver.RemoteDriver = &Driver{}

// FromClass returns the driver of a SandboxClass. It reads the token and calls Modal only when an
// agent needs a sandbox.
func FromClass(settings *agentsv1alpha1.ModalSettings, secrets client.Reader) (*Driver, error) {
	if settings == nil {
		return nil, errors.New("the modal driver needs spec.modal")
	}
	if secrets == nil {
		return nil, errors.New("the operator has no reader for the Modal token")
	}
	var mu sync.Mutex
	var service Service
	return &Driver{Connect: func(ctx context.Context) (Service, error) {
		mu.Lock()
		defer mu.Unlock()
		if service != nil {
			return service, nil
		}
		ref := types.NamespacedName{Namespace: settings.TokenSecretRef.Namespace, Name: settings.TokenSecretRef.Name}
		made, err := connect(ctx, secrets, ref, settings.App, settings.Environment)
		if err != nil {
			return nil, err
		}
		service = made
		return service, nil
	}}, nil
}

// Name is the driver name of Modal.
func (d *Driver) Name() string {
	return agentsv1alpha1.DriverModal
}

// Compose returns the sites that the agent can reach.
func (d *Driver) Compose(parts []driver.PolicyPart) driver.Policy {
	return driver.ComposeAllowList(parts, driver.AllowListSupport{Wildcards: true})
}

func sandboxName(agent *agentsv1alpha1.Agent) string {
	return agent.Namespace + "-" + agent.Name
}

func spec(agent *agentsv1alpha1.Agent, list driver.AllowList, digest string) (Spec, error) {
	files := agent.Spec.Filesystem
	if len(files.Read)+len(files.Write)+len(files.Exec)+len(files.Deny) > 0 {
		return Spec{}, errors.New("the modal driver has no rule for a file: remove spec.filesystem")
	}
	out := Spec{Name: sandboxName(agent), Image: agent.Spec.Image, Command: agent.Spec.Command, Env: map[string]string{}, Sites: list.Allow}
	for _, variable := range agent.Spec.Env {
		out.Env[variable.Name] = variable.Value
	}
	fixed, err := json.Marshal([]any{out.Image, out.Command, out.Env})
	if err != nil {
		return Spec{}, err
	}
	out.Tags = map[string]string{
		shapeTag: driver.Hash(string(fixed)), digestTag: digest, namespaceTag: agent.Namespace, agentTag: agent.Name,
	}
	return out, nil
}

func own(sandbox *Sandbox, agent *agentsv1alpha1.Agent) error {
	if sandbox.Tags[namespaceTag] != agent.Namespace || sandbox.Tags[agentTag] != agent.Name {
		return errors.New("the Modal sandbox " + sandboxName(agent) + " belongs to another owner")
	}
	return nil
}

// Apply creates the sandbox, ends it when its image or its command changed, or gives it the new
// sites. Modal ends each sandbox after 24 hours at most. The next call then creates a new one.
func (d *Driver) Apply(ctx context.Context, agent *agentsv1alpha1.Agent, policy driver.Policy, run bool) (driver.RemoteState, error) {
	list, err := driver.ParseAllowList(policy)
	if err != nil {
		return driver.RemoteState{}, err
	}
	want, err := spec(agent, list, policy.Digest)
	if err != nil {
		return driver.RemoteState{}, err
	}
	modal, err := d.Connect(ctx)
	if err != nil {
		return driver.RemoteState{}, err
	}
	sandbox, err := modal.Find(ctx, want.Name)
	if err != nil {
		return driver.RemoteState{}, err
	}
	if sandbox == nil {
		if !run {
			return driver.RemoteState{}, nil
		}
		sandbox, err = modal.Create(ctx, want)
		if err != nil {
			return driver.RemoteState{}, err
		}
		return driver.RemoteState{ID: sandbox.ID, Ready: sandbox.Ready, Digest: policy.Digest}, nil
	}
	if err := own(sandbox, agent); err != nil {
		return driver.RemoteState{}, err
	}
	if !run || sandbox.Tags[shapeTag] != want.Tags[shapeTag] {
		if err := modal.Terminate(ctx, sandbox.ID); err != nil || !run {
			return driver.RemoteState{}, err
		}
		return driver.RemoteState{Message: "The sandbox starts again with the new settings."}, nil
	}
	state := driver.RemoteState{ID: sandbox.ID, Ready: sandbox.Ready, Digest: sandbox.Tags[digestTag]}
	if state.Digest != policy.Digest {
		// The tag changes after the sites, so the tag never names sites that Modal does not enforce.
		if err := modal.SetSites(ctx, sandbox.ID, want.Sites); err != nil {
			return state, err
		}
		if err := modal.SetTags(ctx, sandbox.ID, want.Tags); err != nil {
			return state, err
		}
		state.Digest = policy.Digest
	}
	return state, nil
}

// Delete ends the sandbox of an agent.
func (d *Driver) Delete(ctx context.Context, agent *agentsv1alpha1.Agent) error {
	modal, err := d.Connect(ctx)
	if err != nil {
		return err
	}
	sandbox, err := modal.Find(ctx, sandboxName(agent))
	if err != nil || sandbox == nil {
		return err
	}
	if err := own(sandbox, agent); err != nil {
		return err
	}
	return modal.Terminate(ctx, sandbox.ID)
}

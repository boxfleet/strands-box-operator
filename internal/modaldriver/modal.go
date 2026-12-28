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

package modaldriver

import (
	"context"
	"errors"
	"time"

	modal "github.com/modal-labs/modal-client/go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Modal ends a sandbox after this time at most.
const lifetime = 24 * time.Hour

type account struct {
	client      *modal.Client
	app         string
	environment string
}

func connect(ctx context.Context, secrets client.Reader, ref types.NamespacedName, app, environment string) (Service, error) {
	secret := &corev1.Secret{}
	if err := secrets.Get(ctx, ref, secret); err != nil {
		return nil, errors.New("the operator cannot read the Modal token in the Secret " + ref.String() + ": " + err.Error())
	}
	id, key := string(secret.Data["MODAL_TOKEN_ID"]), string(secret.Data["MODAL_TOKEN_SECRET"])
	if id == "" || key == "" {
		return nil, errors.New("the Secret " + ref.String() + " needs the keys MODAL_TOKEN_ID and MODAL_TOKEN_SECRET")
	}
	made, err := modal.NewClientWithOptions(&modal.ClientParams{TokenID: id, TokenSecret: key, Environment: environment})
	if err != nil {
		return nil, err
	}
	return &account{client: made, app: app, environment: environment}, nil
}

func outbound(sites []string) *modal.OutboundPolicy {
	policy := &modal.OutboundPolicy{}
	if len(sites) > 0 {
		policy.Routes = append(policy.Routes, modal.OutboundRouteTLS{Domains: sites})
	}
	policy.Routes = append(policy.Routes, modal.OutboundRouteAny{Redirect: modal.OutboundBlock{}})
	return policy
}

func (a *account) Find(ctx context.Context, name string) (*Sandbox, error) {
	found, err := a.client.Sandboxes.FromName(ctx, a.app, name, &modal.SandboxFromNameParams{Environment: a.environment})
	if _, missing := errors.AsType[modal.NotFoundError](err); missing {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a.read(ctx, found)
}

func (a *account) read(ctx context.Context, found *modal.Sandbox) (*Sandbox, error) {
	tags, err := found.GetTags(ctx, nil)
	if err != nil {
		return nil, err
	}
	status, err := found.Status(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &Sandbox{ID: found.SandboxID, Ready: status.State == modal.SandboxStateReady, Tags: tags}, nil
}

func (a *account) Create(ctx context.Context, spec Spec) (*Sandbox, error) {
	app, err := a.client.Apps.FromName(ctx, a.app, &modal.AppFromNameParams{Environment: a.environment, CreateIfMissing: true})
	if err != nil {
		return nil, err
	}
	created, err := a.client.Sandboxes.Create(ctx, app, a.client.Images.FromRegistry(spec.Image, nil), &modal.SandboxCreateParams{
		Name:           spec.Name,
		Command:        spec.Command,
		Env:            spec.Env,
		Tags:           spec.Tags,
		Timeout:        lifetime,
		OutboundPolicy: outbound(spec.Sites),
	})
	if err != nil {
		return nil, err
	}
	return &Sandbox{ID: created.SandboxID, Tags: spec.Tags}, nil
}

func (a *account) SetSites(ctx context.Context, id string, sites []string) error {
	found, err := a.client.Sandboxes.FromID(ctx, id, nil)
	if err != nil {
		return err
	}
	return found.SetOutboundPolicy(ctx, outbound(sites))
}

func (a *account) SetTags(ctx context.Context, id string, tags map[string]string) error {
	found, err := a.client.Sandboxes.FromID(ctx, id, nil)
	if err != nil {
		return err
	}
	return found.SetTags(ctx, tags, nil)
}

func (a *account) Terminate(ctx context.Context, id string) error {
	found, err := a.client.Sandboxes.FromID(ctx, id, nil)
	if err != nil {
		return err
	}
	_, err = found.Terminate(ctx, nil)
	return err
}

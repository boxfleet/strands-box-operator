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

// Package drivers holds the sandbox types that the operator can run.
package drivers

import (
	"fmt"
	"io"
	"sync"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/boxdriver"
	"github.com/strands-agents/box/operator/internal/driver"
	"github.com/strands-agents/box/operator/internal/kubedriver"
	"github.com/strands-agents/box/operator/internal/modaldriver"
	"github.com/strands-agents/box/operator/internal/openshelldriver"
)

type entry struct {
	uid        types.UID
	generation int64
	driver     driver.Driver
}

// Registry returns the driver of each SandboxClass. It keeps one driver for one version of a class.
type Registry struct {
	// BoxFetch reads the records of Strands Box in place of HTTP. Tests set it.
	BoxFetch boxdriver.RecordsFetcher
	// GateImage holds boxlet, for the start gate of the kubernetes driver.
	GateImage string
	// Secrets reads the token of a hosted sandbox service.
	Secrets client.Reader
	// Remote makes the driver of a hosted sandbox service in place of the real one. Tests set it.
	Remote func(class *agentsv1alpha1.SandboxClass) (driver.RemoteDriver, error)

	mu     sync.Mutex
	cached map[string]entry
}

// For returns the driver of a class, or the reason why the operator cannot use the class.
func (r *Registry) For(class *agentsv1alpha1.SandboxClass) (driver.Driver, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if found, ok := r.cached[class.Name]; ok && found.uid == class.UID && found.generation == class.Generation {
		return found.driver, nil
	}
	made, err := r.build(class)
	if err != nil {
		return nil, err
	}
	if r.cached == nil {
		r.cached = map[string]entry{}
	}
	if old, ok := r.cached[class.Name].driver.(io.Closer); ok {
		_ = old.Close()
	}
	r.cached[class.Name] = entry{uid: class.UID, generation: class.Generation, driver: made}
	return made, nil
}

func (r *Registry) build(class *agentsv1alpha1.SandboxClass) (driver.Driver, error) {
	remote := class.Spec.Driver == agentsv1alpha1.DriverOpenShell || class.Spec.Driver == agentsv1alpha1.DriverModal
	if remote && r.Remote != nil {
		return r.Remote(class)
	}
	switch class.Spec.Driver {
	case agentsv1alpha1.DriverStrandsBox:
		made, err := boxdriver.FromClass(class.Spec.StrandsBox)
		if err != nil {
			return nil, err
		}
		if r.BoxFetch != nil {
			made.Fetch = r.BoxFetch
		}
		return made, nil
	case agentsv1alpha1.DriverKubernetes:
		return kubedriver.FromClass(class.Spec.Kubernetes, r.GateImage), nil
	case agentsv1alpha1.DriverOpenShell:
		return openshelldriver.FromClass(class.Spec.OpenShell)
	case agentsv1alpha1.DriverModal:
		return modaldriver.FromClass(class.Spec.Modal, r.Secrets)
	}
	return nil, fmt.Errorf("the operator has no driver named %q", class.Spec.Driver)
}

// NativePermits is true when policy text in the language of a driver holds a rule that permits.
func NativePermits(driverName, text string) bool {
	if driverName == agentsv1alpha1.DriverStrandsBox {
		return boxdriver.Permits(text)
	}
	return false
}

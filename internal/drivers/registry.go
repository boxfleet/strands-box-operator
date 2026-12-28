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
	"sync"

	"k8s.io/apimachinery/pkg/types"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/boxdriver"
	"github.com/strands-agents/box/operator/internal/driver"
)

type entry struct {
	uid        types.UID
	generation int64
	driver     driver.PodDriver
}

// Registry returns the driver of each SandboxClass. It keeps one driver for one version of a class.
type Registry struct {
	// BoxFetch reads the records of Strands Box in place of HTTP. Tests set it.
	BoxFetch boxdriver.RecordsFetcher

	mu     sync.Mutex
	cached map[string]entry
}

// For returns the driver of a class, or the reason why the operator cannot use the class.
func (r *Registry) For(class *agentsv1alpha1.SandboxClass) (driver.PodDriver, error) {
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
	r.cached[class.Name] = entry{uid: class.UID, generation: class.Generation, driver: made}
	return made, nil
}

func (r *Registry) build(class *agentsv1alpha1.SandboxClass) (driver.PodDriver, error) {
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

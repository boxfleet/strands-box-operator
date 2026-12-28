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

package boxdriver

import (
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

const guardName = "guard"

func TestPlanReportsADenyOnAFolderOfTheSpec(t *testing.T) {
	d := New("example.com/runtime:test")
	agent := &agentsv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "coder"},
		Spec: agentsv1alpha1.AgentSpec{
			Image: "python:3.13", Command: []string{"/usr/bin/python3"},
			Filesystem: agentsv1alpha1.FilesystemSpec{Read: []agentsv1alpha1.AbsolutePath{"/data"}, Exec: []agentsv1alpha1.AbsolutePath{"/opt/tools/bin/jq"}},
		},
	}
	deny := func(paths ...agentsv1alpha1.AbsolutePath) driver.Policy {
		return d.Compose([]driver.PolicyPart{{Name: guardName, Guard: true, Rules: &agentsv1alpha1.Rules{Files: &agentsv1alpha1.FileRules{Deny: paths}}}})
	}
	missed := func(policy driver.Policy) []driver.NotEnforced {
		t.Helper()
		plan, err := d.Plan(agent, policy, "coder-box")
		if err != nil {
			t.Fatal(err)
		}
		return plan.NotEnforced
	}

	if got := missed(deny("/workspace/keys", "/srv")); got != nil {
		t.Errorf("Box enforces a deny on a folder that the spec does not give: %v", got)
	}
	want := []driver.NotEnforced{
		{Policy: guardName, Rule: "files.deny /data/keys", Guard: true},
		{Policy: guardName, Rule: "files.deny /opt/tools", Guard: true},
	}
	if got := missed(deny("/data/keys", "/opt/tools", "/srv")); !reflect.DeepEqual(got, want) {
		t.Errorf("not enforced = %v, want %v", got, want)
	}
}

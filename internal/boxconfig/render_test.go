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

package boxconfig

import (
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

func sampleBox() *agentsv1alpha1.Agent {
	return &agentsv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Name: "agent-a"},
		Spec: agentsv1alpha1.AgentSpec{
			Image:   "example/agent:1",
			Command: []string{"/usr/bin/agent", "--say", `a "quoted" value`},
			Env:     []agentsv1alpha1.EnvVar{{Name: "LANG", Value: "C.UTF-8"}},
			Filesystem: agentsv1alpha1.FilesystemSpec{
				Read: []agentsv1alpha1.AbsolutePath{"/usr/lib/agent"},
				Exec: []agentsv1alpha1.AbsolutePath{"/usr/bin/sleep"},
			},
		},
	}
}

func TestRender(t *testing.T) {
	text, err := Render(sampleBox(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := toml.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("the rendered file is not TOML: %v\n%s", err, text)
	}
	policy := got["policy"].(map[string]any)
	if policy["source"] != "/var/lib/box/config/policy.dw" || policy["enforcement"] != "enforce" {
		t.Errorf("policy table = %v", policy)
	}
	agent := got["agent"].(map[string]any)
	command := agent["command"].([]any)
	if len(command) != 3 || command[2] != `a "quoted" value` {
		t.Errorf("command = %v", command)
	}
	if agent["env"].(map[string]any)["LANG"] != "C.UTF-8" {
		t.Errorf("env = %v", agent["env"])
	}
	if got["name"] != "agent-a" || got["box_dir"] != BoxDir {
		t.Errorf("name = %v, box_dir = %v", got["name"], got["box_dir"])
	}
	for _, table := range []string{"limits", "telemetry", "egress", "secret-source", "gateway"} {
		if _, found := got[table]; found {
			t.Errorf("the rendered file has a %s table", table)
		}
	}
}

func TestRenderSendsRecordsToTheOperatorsTarget(t *testing.T) {
	box := sampleBox()
	box.Namespace = "agents"
	text, err := Render(box, &Telemetry{
		Endpoint: "http://hub.fleet:4318",
		Headers:  map[string]string{"x-fleet-box": "{box}", "x-fleet-group": "{namespace}", "x-fixed": "a"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Telemetry map[string]struct {
			Kind, Destination string
			Headers           map[string]string
		}
	}
	if err := toml.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("the rendered file is not TOML: %v\n%s", err, text)
	}
	if records := got.Telemetry["records"]; records.Kind != "file" || records.Destination != RecordsFile {
		t.Errorf("records target = %+v", records)
	}
	target := got.Telemetry["operator"]
	if target.Kind != "otlp" || target.Destination != "http://hub.fleet:4318" {
		t.Errorf("target = %+v", target)
	}
	if target.Headers["x-fleet-box"] != box.Name || target.Headers["x-fleet-group"] != "agents" || target.Headers["x-fixed"] != "a" {
		t.Errorf("headers = %v", target.Headers)
	}
}

func TestRenderRefusesGrantOnTrustedState(t *testing.T) {
	for _, p := range []string{"/", "/opt/box", "/etc/box/policy.dw", "/var/lib", "/var/lib/box/state", "relative", "/a/../b"} {
		box := sampleBox()
		box.Spec.Filesystem.Write = []agentsv1alpha1.AbsolutePath{agentsv1alpha1.AbsolutePath(p)}
		if _, err := Render(box, nil); err == nil {
			t.Errorf("Render accepted a write grant on %q", p)
		}
	}
}

func TestCompose(t *testing.T) {
	got := Compose([]driver.PolicyPart{{Name: "own", Text: "permit(a);\n"}, {Name: "g1", Text: "forbid(b);"}, {Name: "g2", Text: "forbid(c);"}})
	want := "permit(a);\n\nforbid(b);\nforbid(c);"
	if got != want {
		t.Errorf("Compose = %q, want %q", got, want)
	}
	if Compose([]driver.PolicyPart{{Text: "x"}}) != "x" {
		t.Error("Compose changed a single part")
	}
	shared := Compose([]driver.PolicyPart{
		{Name: "open", Text: `@id("a") permit(x); @id("a") permit(y);`},
		{Name: "no-local", Text: `@id("a") forbid(x); @id("b") forbid(y);`},
		{Name: "third", Text: `@id("a") forbid(z); @id("no_local__a") forbid(w);`},
	})
	wantShared := `@id("a") permit(x); @id("a") permit(y);` + "\n" +
		`@id("no_local__a") forbid(x); @id("b") forbid(y);` + "\n" +
		`@id("third__a") forbid(z); @id("third__no_local__a") forbid(w);`
	if shared != wantShared {
		t.Errorf("Compose with shared rule ids =\n%s\nwant\n%s", shared, wantShared)
	}
	if !strings.HasPrefix(driver.Digest("x"), "sha256:2d71") {
		t.Errorf("Digest = %s", driver.Digest("x"))
	}
}

func TestCoreName(t *testing.T) {
	long := strings.Repeat("a", 40)
	if got := CoreName(long); len(got) > 32 || got == CoreName(long+"b") {
		t.Errorf("CoreName(%q) = %q", long, got)
	}
}

func TestRenderGrantsReadWithWrite(t *testing.T) {
	box := sampleBox()
	box.Spec.Filesystem.Write = []agentsv1alpha1.AbsolutePath{"/data/out", "/usr/lib/agent"}
	text, err := Render(box, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Agent struct {
			Filesystem struct{ Read, Write []string }
		}
	}
	if err := toml.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	if read := strings.Join(got.Agent.Filesystem.Read, " "); read != "/usr/lib/agent /data/out" {
		t.Errorf("read = %q", read)
	}
}

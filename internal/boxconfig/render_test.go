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

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
)

func sampleBox() *boxv1alpha1.Box {
	return &boxv1alpha1.Box{
		ObjectMeta: metav1.ObjectMeta{Name: "agent-a"},
		Spec: boxv1alpha1.BoxSpec{
			Image:   "example/agent:1",
			Command: []string{"/usr/bin/agent", "--say", `a "quoted" value`},
			Env:     []boxv1alpha1.EnvVar{{Name: "LANG", Value: "C.UTF-8"}},
			Filesystem: boxv1alpha1.FilesystemSpec{
				Read: []boxv1alpha1.AbsolutePath{"/usr/lib/agent"},
				Exec: []boxv1alpha1.AbsolutePath{"/usr/bin/sleep"},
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

func TestRenderRefusesGrantOnTrustedState(t *testing.T) {
	for _, p := range []string{"/", "/opt/box", "/etc/box/policy.dw", "/var/lib", "/var/lib/box/state", "relative", "/a/../b"} {
		box := sampleBox()
		box.Spec.Filesystem.Write = []boxv1alpha1.AbsolutePath{boxv1alpha1.AbsolutePath(p)}
		if _, err := Render(box, nil); err == nil {
			t.Errorf("Render accepted a write grant on %q", p)
		}
	}
}

func TestCompose(t *testing.T) {
	got := Compose([]PolicyPart{{Name: "own", Text: "permit(a);\n"}, {Name: "g1", Text: "forbid(b);"}, {Name: "g2", Text: "forbid(c);"}})
	want := "permit(a);\n\nforbid(b);\nforbid(c);"
	if got != want {
		t.Errorf("Compose = %q, want %q", got, want)
	}
	if Compose([]PolicyPart{{Text: "x"}}) != "x" {
		t.Error("Compose changed a single part")
	}
	shared := Compose([]PolicyPart{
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
	if !strings.HasPrefix(Digest("x"), "sha256:2d71") {
		t.Errorf("Digest = %s", Digest("x"))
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
	box.Spec.Filesystem.Write = []boxv1alpha1.AbsolutePath{"/data/out", "/usr/lib/agent"}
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

func TestRenderPorts(t *testing.T) {
	box := sampleBox()
	if text, err := Render(box, nil); err != nil || strings.Contains(text, "ingress") {
		t.Fatalf("a Box with no port has ingress: %v\n%s", err, text)
	}
	box.Spec.Ports = []boxv1alpha1.BoxPort{{Name: "http", Port: 8080}, {Name: "mcp", Port: 8000}}
	text, err := Render(box, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := toml.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("the rendered file is not TOML: %v\n%s", err, text)
	}
	if got["experimental-features"].(map[string]any)["ingress"] != true {
		t.Errorf("experimental-features = %v", got["experimental-features"])
	}
	entries := got["agent"].(map[string]any)["ingress"].([]any)
	if len(entries) != 2 {
		t.Fatalf("ingress = %v", entries)
	}
	second := entries[1].(map[string]any)
	if second["listen"] != "0.0.0.0:8000" || second["workload_port"] != int64(8000) {
		t.Errorf("second entry = %v", second)
	}

	for _, taken := range []boxv1alpha1.BoxPort{{Name: "http", Port: LauncherPort}, {Name: LauncherPortName, Port: 8080}} {
		box.Spec.Ports = []boxv1alpha1.BoxPort{taken}
		if _, err := Render(box, nil); err == nil {
			t.Errorf("port %v of the operator is accepted", taken)
		}
	}
}

func TestRenderToolServers(t *testing.T) {
	box := sampleBox()
	box.Spec.ToolServers = []boxv1alpha1.ToolServer{
		{Name: "pay", Stdio: &boxv1alpha1.StdioToolServer{
			Command:    []string{"/srv/pay/pay-server", "--stdio"},
			Filesystem: boxv1alpha1.ToolServerFilesystem{Read: []boxv1alpha1.AbsolutePath{"/srv/pay"}},
		}},
		{Name: "github", HTTP: &boxv1alpha1.HTTPToolServer{Destinations: []string{"api.githubcopilot.com"}}},
	}
	text, err := Render(box, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		MCP map[string]struct {
			Type         string
			Command      []string
			Destinations []string
			Filesystem   map[string][]string
		}
	}
	if err := toml.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("the rendered file is not TOML: %v\n%s", err, text)
	}
	pay := got.MCP["pay"]
	if pay.Type != mcpStdio || strings.Join(pay.Command, " ") != "/srv/pay/pay-server --stdio" ||
		strings.Join(pay.Filesystem["read"], " ") != "/srv/pay" || len(pay.Filesystem["write"]) != 0 {
		t.Errorf("mcp.pay = %+v", pay)
	}
	github := got.MCP["github"]
	if github.Type != mcpHTTP || strings.Join(github.Destinations, " ") != "api.githubcopilot.com" ||
		github.Command != nil || github.Filesystem != nil {
		t.Errorf("mcp.github = %+v", github)
	}
}

func TestRenderWithoutToolServersHasNoMCPTable(t *testing.T) {
	text, err := Render(sampleBox(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "mcp") {
		t.Errorf("the rendered file names mcp:\n%s", text)
	}
}

func TestRenderRefusesToolServer(t *testing.T) {
	stdio := func(command string, read ...boxv1alpha1.AbsolutePath) *boxv1alpha1.StdioToolServer {
		return &boxv1alpha1.StdioToolServer{
			Command: []string{command}, Filesystem: boxv1alpha1.ToolServerFilesystem{Read: read}}
	}
	http := &boxv1alpha1.HTTPToolServer{Destinations: []string{"mcp.example.com"}}
	cases := map[string][]boxv1alpha1.ToolServer{
		"a program of Box":         {{Name: "a", Stdio: stdio("/opt/box/box-launcher")}},
		"a relative program":       {{Name: "a", Stdio: stdio("pay-server")}},
		"a grant on trusted state": {{Name: "a", Stdio: stdio("/srv/pay/pay-server", "/var/lib/box/state")}},
		"both kinds":               {{Name: "a", Stdio: stdio("/srv/pay/pay-server"), HTTP: http}},
		"no kind":                  {{Name: "a"}},
		"one name twice":           {{Name: "a", HTTP: http}, {Name: "a", HTTP: http}},
	}
	for name, servers := range cases {
		box := sampleBox()
		box.Spec.ToolServers = servers
		if _, err := Render(box, nil); err == nil {
			t.Errorf("Render accepted %s", name)
		}
	}
}

const (
	storeHost      = "s3.eu-west-1.amazonaws.com/sessions"
	storeAccount   = "session-store"
	identityFolder = "/var/run/secrets"
)

func TestRenderSignsAWSRequestsWithThePodIdentity(t *testing.T) {
	box := sampleBox()
	box.Spec.ServiceAccountName = storeAccount
	box.Spec.AWSDestinations = []string{storeHost}
	text, err := Render(box, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Egress map[string]struct {
			Destinations []string
			Secret       struct{ Ref string }
		}
		Agent struct{ Env map[string]string }
	}
	if err := toml.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("the rendered file is not TOML: %v\n%s", err, text)
	}
	route, found := got.Egress["aws"]
	if !found || len(got.Egress) != 1 {
		t.Fatalf("egress = %v", got.Egress)
	}
	if len(route.Destinations) != 1 || route.Destinations[0] != storeHost || route.Secret.Ref != "aws://" {
		t.Errorf("route = %+v", route)
	}
	for name := range got.Agent.Env {
		if strings.HasPrefix(name, "AWS_") {
			t.Errorf("the agent gets the variable %s from the operator", name)
		}
	}
}

func TestRenderWithoutAWSDestinationsHasNoEgressTable(t *testing.T) {
	box := sampleBox()
	box.Spec.ServiceAccountName = storeAccount
	text, err := Render(box, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "[egress") {
		t.Errorf("a Box with no AWS destination has a credential route:\n%s", text)
	}
}

func TestRenderRefusesAWSDestinations(t *testing.T) {
	cases := map[string]func(*boxv1alpha1.BoxSpec){
		"no service account": func(spec *boxv1alpha1.BoxSpec) { spec.ServiceAccountName = "" },
		"a read grant on the token": func(spec *boxv1alpha1.BoxSpec) {
			spec.Filesystem.Read = []boxv1alpha1.AbsolutePath{identityFolder + "/eks.amazonaws.com"}
		},
		"a read grant above the token": func(spec *boxv1alpha1.BoxSpec) {
			spec.Filesystem.Read = []boxv1alpha1.AbsolutePath{"/run"}
		},
		"a tool server grant on the token": func(spec *boxv1alpha1.BoxSpec) {
			spec.ToolServers = []boxv1alpha1.ToolServer{{Name: "files", Stdio: &boxv1alpha1.StdioToolServer{
				Command:    []string{"/usr/bin/files"},
				Filesystem: boxv1alpha1.ToolServerFilesystem{Read: []boxv1alpha1.AbsolutePath{identityFolder}},
			}}}
		},
	}
	for name, change := range cases {
		box := sampleBox()
		box.Spec.ServiceAccountName = storeAccount
		box.Spec.AWSDestinations = []string{storeHost}
		change(&box.Spec)
		if _, err := Render(box, nil); err == nil {
			t.Errorf("%s: Render accepted the Box", name)
		}
	}
}

func TestRenderKeepsAGrantNearTheTokenWithoutAWSDestinations(t *testing.T) {
	box := sampleBox()
	box.Spec.Filesystem.Read = []boxv1alpha1.AbsolutePath{"/run"}
	if _, err := Render(box, nil); err != nil {
		t.Errorf("a Box with no AWS destination lost a grant that it had: %v", err)
	}
}

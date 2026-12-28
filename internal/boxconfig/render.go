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

// Package boxconfig renders a Box into the files its launcher reads: box.toml and the policy file.
package boxconfig

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	"github.com/strands-agents/box/operator/internal/driver"
)

// The fixed layout of a Box pod. The agent gets no grant on the first three.
const (
	RuntimeDir   = "/opt/box"
	ConfigDir    = "/etc/box"
	StateMount   = "/var/lib/box"
	BoxDir       = StateMount + "/state"
	WorkspaceDir = "/workspace"
	HomeDir      = "/home/box"

	// WorkDir holds the launcher's own copies of box.toml and the policy file. Box starts on the
	// copies, because the kubelet replaces a mounted ConfigMap file on every change.
	WorkDir = StateMount + "/config"

	ConfigFile = "box.toml"
	PolicyFile = "policy.dw"

	RecordsFile  = BoxDir + "/private/telemetry/records.jsonl"
	Launcher     = RuntimeDir + "/box-launcher"
	LauncherPort = 8686
)

var trustedDirs = []string{RuntimeDir, ConfigDir, StateMount}

var (
	ruleID      = regexp.MustCompile(`@id\(\s*"([^"]*)"\s*\)`)
	notIDLetter = regexp.MustCompile(`[^A-Za-z0-9_]`)
)

// Compose returns the policy file of an agent: its own policies first, then the guards in the
// order given, with one line break between two parts. Box refuses a file that gives one rule id
// to two rules, and the agent then does not start. So a rule id that an earlier part already uses
// gets the name of its policy in front. No other text changes, and a single part never changes.
func Compose(parts []driver.PolicyPart) string {
	used := map[string]bool{}
	texts := make([]string, 0, len(parts))
	for _, part := range parts {
		mine := map[string]bool{}
		renamed := map[string]string{}
		text := ruleID.ReplaceAllStringFunc(part.Text, func(match string) string {
			id := ruleID.FindStringSubmatch(match)[1]
			if !used[id] {
				mine[id] = true
				return match
			}
			if _, ok := renamed[id]; !ok {
				name := notIDLetter.ReplaceAllString(part.Name, "_") + "__" + id
				for n := 2; used[name] || mine[name]; n++ {
					name = fmt.Sprintf("%s__%s_%d", notIDLetter.ReplaceAllString(part.Name, "_"), id, n)
				}
				renamed[id] = name
			}
			return `@id("` + renamed[id] + `")`
		})
		for id := range mine {
			used[id] = true
		}
		for _, name := range renamed {
			used[name] = true
		}
		texts = append(texts, text)
	}
	return strings.Join(texts, "\n")
}

// CoreName returns a box name that Box accepts: one component of at most 32 bytes.
func CoreName(name string) string {
	if len(name) <= 32 {
		return name
	}
	return strings.TrimRight(name[:21], ".-") + "-" + driver.Hash(name)
}

type config struct {
	Name      string                    `toml:"name"`
	BoxDir    string                    `toml:"box_dir"`
	Policy    policyTable               `toml:"policy"`
	Agent     agentTable                `toml:"agent"`
	Telemetry map[string]telemetryTable `toml:"telemetry,omitempty"`
}

type telemetryTable struct {
	Kind        string            `toml:"kind"`
	Destination string            `toml:"destination"`
	Headers     map[string]string `toml:"headers,omitempty"`
}

// Telemetry is where every Box of the operator also sends its records, as OTLP over HTTP. It is a
// setting of the operator: a Box spec cannot name a target.
type Telemetry struct {
	Endpoint string
	// Headers go with each request. A value can hold {agent}, {box} (the same name) and {namespace}.
	Headers map[string]string
}

const (
	telemetryTarget = "operator"
	recordsTarget   = "records"
)

type policyTable struct {
	Source      string `toml:"source"`
	Enforcement string `toml:"enforcement"`
}

type agentTable struct {
	Command    []string          `toml:"command"`
	Workspace  string            `toml:"workspace"`
	Env        map[string]string `toml:"env,omitempty"`
	Filesystem *filesystemTable  `toml:"filesystem,omitempty"`
}

type filesystemTable struct {
	Read  []string `toml:"read,omitempty"`
	Write []string `toml:"write,omitempty"`
	Exec  []string `toml:"exec,omitempty"`
	Deny  []string `toml:"deny,omitempty"`
}

// Render returns the box.toml of a Box. The operator writes every table itself: the policy is always
// enforced, and a spec has no way to add a telemetry target, a secret source or a backend. It also
// refuses a grant that reaches the trusted directories of the pod.
func Render(box *agentsv1alpha1.Agent, telemetry *Telemetry) (string, error) {
	spec := &box.Spec
	if err := checkGrants(spec.Filesystem); err != nil {
		return "", err
	}
	// Box passes the agent no variable of the pod, so the two that a shell needs are set here.
	agent := agentTable{Command: spec.Command, Workspace: WorkspaceDir,
		Env: map[string]string{"HOME": HomeDir, "PATH": "/usr/local/bin:/usr/bin:/bin"}}
	for _, variable := range spec.Env {
		agent.Env[variable.Name] = variable.Value
	}
	fs := filesystemTable{
		Read: paths(spec.Filesystem.Read), Write: paths(spec.Filesystem.Write),
		Exec: paths(spec.Filesystem.Exec), Deny: paths(spec.Filesystem.Deny),
	}
	// Box refuses a write grant that no read grant covers: Linux cannot enforce write-only access.
	for _, written := range fs.Write {
		if !slices.Contains(fs.Read, written) {
			fs.Read = append(fs.Read, written)
		}
	}
	if len(fs.Read)+len(fs.Write)+len(fs.Exec)+len(fs.Deny) > 0 {
		agent.Filesystem = &fs
	}
	file := config{
		Name:   CoreName(box.Name),
		BoxDir: BoxDir,
		Policy: policyTable{Source: WorkDir + "/" + PolicyFile, Enforcement: "enforce"},
		Agent:  agent,
	}
	if telemetry != nil && telemetry.Endpoint != "" {
		names := strings.NewReplacer("{box}", box.Name, "{agent}", box.Name, "{namespace}", box.Namespace)
		target := telemetryTable{Kind: "otlp", Destination: telemetry.Endpoint}
		if len(telemetry.Headers) > 0 {
			target.Headers = make(map[string]string, len(telemetry.Headers))
			for name, value := range telemetry.Headers {
				target.Headers[name] = names.Replace(value)
			}
		}
		// A declared target replaces the default file of Box, which the launcher serves to the operator.
		file.Telemetry = map[string]telemetryTable{
			telemetryTarget: target,
			recordsTarget:   {Kind: "file", Destination: RecordsFile},
		}
	}
	out, err := toml.Marshal(file)
	return string(out), err
}

func paths(list []agentsv1alpha1.AbsolutePath) []string {
	out := make([]string, 0, len(list))
	for _, p := range list {
		out = append(out, string(p))
	}
	return out
}

func checkGrants(fs agentsv1alpha1.FilesystemSpec) error {
	grants := map[string][]agentsv1alpha1.AbsolutePath{"read": fs.Read, "write": fs.Write, "exec": fs.Exec}
	for list, granted := range grants {
		for _, p := range granted {
			if err := checkGrant(string(p)); err != nil {
				return fmt.Errorf("filesystem.%s: %w", list, err)
			}
		}
	}
	return nil
}

func checkGrant(p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p {
		return fmt.Errorf("path %q is not a clean absolute path", p)
	}
	for _, trusted := range trustedDirs {
		if p == "/" || p == trusted || strings.HasPrefix(p, trusted+"/") || strings.HasPrefix(trusted, p+"/") {
			return fmt.Errorf("path %q reaches %s, which holds trusted Box state", p, trusted)
		}
	}
	return nil
}

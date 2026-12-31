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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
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

	RecordsFile      = BoxDir + "/private/telemetry/records.jsonl"
	Launcher         = RuntimeDir + "/box-launcher"
	LauncherPort     = 8686
	LauncherPortName = "records"
)

var trustedDirs = []string{RuntimeDir, ConfigDir, StateMount}

// PolicyPart is one BoxPolicy of an agent's policy file.
type PolicyPart struct {
	Name string
	Text string
}

var (
	ruleID      = regexp.MustCompile(`@id\(\s*"([^"]*)"\s*\)`)
	notIDLetter = regexp.MustCompile(`[^A-Za-z0-9_]`)
)

// Compose returns the policy file of an agent: its own policies first, then the guards in the
// order given, with one line break between two parts. Box refuses a file that gives one rule id
// to two rules, and the agent then does not start. So a rule id that an earlier part already uses
// gets the name of its policy in front. No other text changes, and a single part never changes.
func Compose(parts []PolicyPart) string {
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

// Digest returns the SHA-256 of a policy text in the form Box records it.
func Digest(policyText string) string {
	sum := sha256.Sum256([]byte(policyText))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Hash returns a short stable hash of the given texts, for restart triggers.
func Hash(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, "%d:", len(p))
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:10]
}

// CoreName returns a box name that Box accepts: one component of at most 32 bytes.
func CoreName(name string) string {
	if len(name) <= 32 {
		return name
	}
	return strings.TrimRight(name[:21], ".-") + "-" + Hash(name)
}

type config struct {
	Name         string                    `toml:"name"`
	BoxDir       string                    `toml:"box_dir"`
	Experimental map[string]bool           `toml:"experimental-features,omitempty"`
	Policy       policyTable               `toml:"policy"`
	Agent        agentTable                `toml:"agent"`
	Telemetry    map[string]telemetryTable `toml:"telemetry,omitempty"`
	MCP          map[string]mcpTable       `toml:"mcp,omitempty"`
	Egress       map[string]egressTable    `toml:"egress,omitempty"`
}

type egressTable struct {
	Destinations []string    `toml:"destinations"`
	Secret       secretTable `toml:"secret"`
}

type secretTable struct {
	Ref string `toml:"ref"`
}

const (
	awsRoute = "aws"
	// A bare aws:// signs with the default credential chain of the pod, which is the identity of
	// its service account.
	awsIdentity = "aws://"
)

// IdentityDirs hold the token of a pod's cloud identity. An agent that reads one can take the
// identity for itself, around Box.
var IdentityDirs = []string{"/var/run/secrets", "/run/secrets"}

type mcpTable struct {
	Type         string              `toml:"type"`
	Command      []string            `toml:"command,omitempty"`
	Destinations []string            `toml:"destinations,omitempty"`
	Filesystem   *mcpFilesystemTable `toml:"filesystem,omitempty"`
}

const (
	mcpStdio = "stdio"
	mcpHTTP  = "http"
)

type mcpFilesystemTable struct {
	Read  []string `toml:"read,omitempty"`
	Write []string `toml:"write,omitempty"`
}

type telemetryTable struct {
	Kind        string            `toml:"kind"`
	Destination string            `toml:"destination"`
	Include     []string          `toml:"include,omitempty"`
	Accepts     []string          `toml:"accepts,omitempty"`
	Headers     map[string]string `toml:"headers,omitempty"`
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
	Ingress    []ingressTable    `toml:"ingress,omitempty"`
}

type ingressTable struct {
	Listen       string `toml:"listen"`
	WorkloadPort int32  `toml:"workload_port"`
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
func Render(box *boxv1alpha1.Box, telemetry TelemetryTargets) (string, error) {
	spec := &box.Spec
	if err := checkGrants(spec.Filesystem); err != nil {
		return "", err
	}
	if len(spec.AWSDestinations) > 0 {
		if spec.ServiceAccountName == "" {
			return "", fmt.Errorf("awsDestinations: serviceAccountName is empty, so Box has no AWS identity to sign with")
		}
		if err := checkIdentityGrants(spec); err != nil {
			return "", err
		}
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
		Name:      CoreName(box.Name),
		BoxDir:    BoxDir,
		Policy:    policyTable{Source: WorkDir + "/" + PolicyFile, Enforcement: "enforce"},
		Telemetry: telemetry.tables(box.Name, box.Namespace),
	}
	for _, port := range spec.Ports {
		if port.Port == LauncherPort || port.Name == LauncherPortName {
			return "", fmt.Errorf("ports: port %d and the name %q belong to the operator", LauncherPort, LauncherPortName)
		}
		// The agent has its own network namespace on Linux, so it can listen on the port of the pod.
		agent.Ingress = append(agent.Ingress, ingressTable{
			Listen: net.JoinHostPort("0.0.0.0", strconv.Itoa(int(port.Port))), WorkloadPort: port.Port})
	}
	if len(agent.Ingress) > 0 {
		// Box loads [[agent.ingress]] only with this switch.
		file.Experimental = map[string]bool{"ingress": true}
	}
	file.Agent = agent
	if len(spec.AWSDestinations) > 0 {
		file.Egress = map[string]egressTable{awsRoute: {
			Destinations: spec.AWSDestinations, Secret: secretTable{Ref: awsIdentity}}}
	}
	mcp, err := toolServers(spec.ToolServers)
	if err != nil {
		return "", err
	}
	file.MCP = mcp
	out, err := toml.Marshal(file)
	return string(out), err
}

func toolServers(servers []boxv1alpha1.ToolServer) (map[string]mcpTable, error) {
	tables := map[string]mcpTable{}
	for _, server := range servers {
		field := fmt.Sprintf("toolServers[%s]", server.Name)
		if _, twice := tables[server.Name]; twice {
			return nil, fmt.Errorf("%s: the name is used twice", field)
		}
		switch {
		case server.Stdio != nil && server.HTTP == nil:
			table, err := stdioTable(server.Stdio)
			if err != nil {
				return nil, fmt.Errorf("%s: stdio.%w", field, err)
			}
			tables[server.Name] = table
		case server.HTTP != nil && server.Stdio == nil:
			if len(server.HTTP.Destinations) == 0 {
				return nil, fmt.Errorf("%s: http.destinations is empty", field)
			}
			tables[server.Name] = mcpTable{Type: mcpHTTP, Destinations: server.HTTP.Destinations}
		default:
			return nil, fmt.Errorf("%s: set stdio or http, not both", field)
		}
	}
	return tables, nil
}

func stdioTable(stdio *boxv1alpha1.StdioToolServer) (mcpTable, error) {
	if len(stdio.Command) == 0 {
		return mcpTable{}, fmt.Errorf("command is empty")
	}
	// A program in a trusted directory is a part of Box itself, such as the launcher.
	if err := checkGrant(stdio.Command[0]); err != nil {
		return mcpTable{}, fmt.Errorf("command: %w", err)
	}
	grants := map[string][]boxv1alpha1.AbsolutePath{"read": stdio.Filesystem.Read, "write": stdio.Filesystem.Write}
	for list, granted := range grants {
		for _, p := range granted {
			if err := checkGrant(string(p)); err != nil {
				return mcpTable{}, fmt.Errorf("filesystem.%s: %w", list, err)
			}
		}
	}
	table := mcpTable{Type: mcpStdio, Command: stdio.Command}
	if len(stdio.Filesystem.Read)+len(stdio.Filesystem.Write) > 0 {
		table.Filesystem = &mcpFilesystemTable{Read: paths(stdio.Filesystem.Read), Write: paths(stdio.Filesystem.Write)}
	}
	return table, nil
}

func paths(list []boxv1alpha1.AbsolutePath) []string {
	out := make([]string, 0, len(list))
	for _, p := range list {
		out = append(out, string(p))
	}
	return out
}

func checkGrants(fs boxv1alpha1.FilesystemSpec) error {
	grants := map[string][]boxv1alpha1.AbsolutePath{"read": fs.Read, "write": fs.Write, "exec": fs.Exec}
	for list, granted := range grants {
		for _, p := range granted {
			if err := checkGrant(string(p)); err != nil {
				return fmt.Errorf("filesystem.%s: %w", list, err)
			}
		}
	}
	return nil
}

// checkIdentityGrants refuses a grant of the agent or of a tool server that reaches the token of
// the pod's cloud identity.
func checkIdentityGrants(spec *boxv1alpha1.BoxSpec) error {
	grants := map[string][]boxv1alpha1.AbsolutePath{
		"filesystem.read": spec.Filesystem.Read, "filesystem.write": spec.Filesystem.Write,
		"filesystem.exec": spec.Filesystem.Exec,
	}
	for _, server := range spec.ToolServers {
		if server.Stdio != nil {
			field := fmt.Sprintf("toolServers[%s].stdio.filesystem.", server.Name)
			grants[field+"read"], grants[field+"write"] = server.Stdio.Filesystem.Read, server.Stdio.Filesystem.Write
		}
	}
	for list, granted := range grants {
		for _, p := range granted {
			for _, dir := range IdentityDirs {
				if reaches(string(p), dir) {
					return fmt.Errorf("%s: path %q reaches %s, which holds the AWS identity that awsDestinations keeps from the agent", list, p, dir)
				}
			}
		}
	}
	return nil
}

func reaches(p, dir string) bool {
	return p == "/" || p == dir || strings.HasPrefix(p, dir+"/") || strings.HasPrefix(dir, p+"/")
}

func checkGrant(p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p {
		return fmt.Errorf("path %q is not a clean absolute path", p)
	}
	for _, trusted := range trustedDirs {
		if reaches(p, trusted) {
			return fmt.Errorf("path %q reaches %s, which holds trusted Box state", p, trusted)
		}
	}
	return nil
}

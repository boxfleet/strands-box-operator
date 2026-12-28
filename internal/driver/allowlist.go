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

package driver

import (
	"encoding/json"
	"slices"
	"strings"
)

// AllowList is the policy of a sandbox type that closes everything and opens a list.
type AllowList struct {
	Allow []string `json:"allow"`
	Read  []string `json:"read,omitempty"`
	Write []string `json:"write,omitempty"`
}

// AllowListSupport says which rules a sandbox type with an allow list can enforce.
type AllowListSupport struct {
	// Wildcards is true when the sandbox can open "*.example.com".
	Wildcards bool
	// Files is true when the sandbox can open folders.
	Files bool
	// OpenPaths are the folders that the sandbox opens for every agent.
	OpenPaths []string
}

func hostCovers(block, host string) bool {
	if rest, wildcard := strings.CutPrefix(block, "*."); wildcard {
		return strings.HasSuffix(host, "."+rest)
	}
	return host == block || strings.HasSuffix(host, "."+block)
}

func pathCovers(parent, path string) bool {
	return path == parent || strings.HasPrefix(path, strings.TrimSuffix(parent, "/")+"/")
}

// ComposeAllowList returns the sites and the folders that the agent can use: each one that a
// policy allows and no policy blocks. The list cannot hold a block, a program or text in another
// language, so a rule that the list cannot express is not enforced.
func ComposeAllowList(parts []PolicyPart, support AllowListSupport) Policy {
	var policy Policy
	var total AllowList
	type block struct {
		host string
		part PolicyPart
	}
	var blocks []block
	var denies []block
	for _, part := range parts {
		miss := func(rule string) {
			policy.NotEnforced = append(policy.NotEnforced, NotEnforced{Policy: part.Name, Rule: rule, Guard: part.Guard})
		}
		var own AllowList
		if part.Text != "" {
			miss("native")
		}
		if rules := part.Rules; rules != nil {
			if rules.Network != nil {
				for _, host := range rules.Network.Allow {
					if strings.HasPrefix(string(host), "*.") && !support.Wildcards {
						miss("network.allow " + string(host))
						continue
					}
					own.Allow = append(own.Allow, strings.ToLower(string(host)))
				}
				for _, host := range rules.Network.Block {
					blocks = append(blocks, block{strings.ToLower(string(host)), part})
				}
			}
			if rules.Files != nil {
				if !support.Files && len(rules.Files.Read)+len(rules.Files.Write)+len(rules.Files.Deny) > 0 {
					miss("files")
				}
				if support.Files {
					for _, path := range rules.Files.Read {
						own.Read = append(own.Read, string(path))
					}
					for _, path := range rules.Files.Write {
						own.Write = append(own.Write, string(path))
					}
					for _, path := range rules.Files.Deny {
						denies = append(denies, block{string(path), part})
					}
				}
			}
			if rules.Commands != nil && len(rules.Commands.Block) > 0 {
				miss("commands")
			}
		}
		slices.Sort(own.Allow)
		text, _ := json.Marshal(own)
		policy.Parts = append(policy.Parts, ComposedPart{Name: part.Name, Digest: Digest(string(text))})
		// A guard only forbids, so its allow list opens nothing.
		if !part.Guard {
			total.Allow = append(total.Allow, own.Allow...)
			total.Read = append(total.Read, own.Read...)
			total.Write = append(total.Write, own.Write...)
		}
	}

	effective := AllowList{Allow: []string{}}
	for _, host := range total.Allow {
		blocked := slices.ContainsFunc(blocks, func(b block) bool { return hostCovers(b.host, host) })
		if !blocked && !slices.Contains(effective.Allow, host) {
			effective.Allow = append(effective.Allow, host)
		}
	}
	slices.Sort(effective.Allow)
	for _, b := range blocks {
		// The list cannot close one name inside an open wildcard.
		if slices.ContainsFunc(effective.Allow, func(host string) bool { return hostCovers(host, b.host) }) {
			policy.NotEnforced = append(policy.NotEnforced, NotEnforced{Policy: b.part.Name, Rule: "network.block " + b.host, Guard: b.part.Guard})
		}
	}
	denied := func(path string) bool {
		return slices.ContainsFunc(denies, func(d block) bool { return pathCovers(d.host, path) })
	}
	for _, path := range total.Read {
		if !denied(path) && !slices.Contains(effective.Read, path) {
			effective.Read = append(effective.Read, path)
		}
	}
	for _, path := range total.Write {
		if !denied(path) && !slices.Contains(effective.Write, path) {
			effective.Write = append(effective.Write, path)
		}
	}
	slices.Sort(effective.Read)
	slices.Sort(effective.Write)
	open := slices.Concat(support.OpenPaths, effective.Read, effective.Write)
	for _, d := range denies {
		// The list cannot close one folder inside an open folder.
		if slices.ContainsFunc(open, func(path string) bool { return pathCovers(path, d.host) }) {
			policy.NotEnforced = append(policy.NotEnforced, NotEnforced{Policy: d.part.Name, Rule: "files.deny " + d.host, Guard: d.part.Guard})
		}
	}

	text, _ := json.Marshal(effective)
	policy.Text = string(text)
	policy.Digest = Digest(policy.Text)
	return policy
}

// ParseAllowList reads the text of a policy that ComposeAllowList made.
func ParseAllowList(policy Policy) (AllowList, error) {
	var list AllowList
	err := json.Unmarshal([]byte(policy.Text), &list)
	return list, err
}

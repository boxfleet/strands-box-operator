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
	// Block holds the blocked names for a sandbox that opens addresses and not names.
	Block []string `json:"block,omitempty"`
	Read  []string `json:"read,omitempty"`
	Write []string `json:"write,omitempty"`
}

// AllowListSupport says which rules a sandbox type with an allow list can enforce.
type AllowListSupport struct {
	// Wildcards is true when the sandbox can open "*.example.com".
	Wildcards bool
	// ByAddress is true when the sandbox opens the addresses of a site. The list then keeps
	// each blocked name, so the sandbox can close an address that an open site shares with it.
	ByAddress bool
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

// PathCovers is true when a path is a folder or below it.
func PathCovers(parent, path string) bool {
	return path == parent || strings.HasPrefix(path, strings.TrimSuffix(parent, "/")+"/")
}

// The names of the rules that an allow list cannot express, as the status of an agent shows them.
const (
	RuleNative   = "native"
	RuleFiles    = "files"
	RuleCommands = "commands"
)

// closed is one name or folder that a policy closes.
type closed struct {
	subject string
	part    PolicyPart
}

func (c closed) missed(rule string) NotEnforced {
	return NotEnforced{Policy: c.part.Name, Rule: rule + " " + c.subject, Guard: c.part.Guard}
}

// read returns what one policy opens, the names and the folders that it closes, and its rules
// that the list cannot express.
func (support AllowListSupport) read(part PolicyPart) (own AllowList, hosts, folders []closed, missed []string) {
	if part.Text != "" {
		missed = append(missed, RuleNative)
	}
	rules := part.Rules
	if rules == nil {
		return own, nil, nil, missed
	}
	if rules.Network != nil {
		for _, host := range rules.Network.Allow {
			if strings.HasPrefix(string(host), "*.") && !support.Wildcards {
				missed = append(missed, "network.allow "+string(host))
				continue
			}
			own.Allow = append(own.Allow, strings.ToLower(string(host)))
		}
		for _, host := range rules.Network.Block {
			hosts = append(hosts, closed{strings.ToLower(string(host)), part})
		}
	}
	if files := rules.Files; files != nil && support.Files {
		for _, path := range files.Read {
			own.Read = append(own.Read, string(path))
		}
		for _, path := range files.Write {
			own.Write = append(own.Write, string(path))
		}
		for _, path := range files.Deny {
			folders = append(folders, closed{string(path), part})
		}
	} else if files != nil && len(files.Read)+len(files.Write)+len(files.Deny) > 0 {
		missed = append(missed, RuleFiles)
	}
	if rules.Commands != nil && len(rules.Commands.Block) > 0 {
		missed = append(missed, RuleCommands)
	}
	slices.Sort(own.Allow)
	return own, hosts, folders, missed
}

// open returns each entry once, in order, without the entries that a policy closes.
func open(entries []string, closes []closed, covers func(parent, entry string) bool) []string {
	out := []string{}
	for _, entry := range entries {
		isClosed := slices.ContainsFunc(closes, func(c closed) bool { return covers(c.subject, entry) })
		if !isClosed && !slices.Contains(out, entry) {
			out = append(out, entry)
		}
	}
	slices.Sort(out)
	return out
}

// ComposeAllowList returns the sites and the folders that the agent can use: each one that a
// policy allows and no policy blocks. The list cannot hold a block, a program or text in another
// language, so a rule that the list cannot express is not enforced.
func ComposeAllowList(parts []PolicyPart, support AllowListSupport) Policy {
	var policy Policy
	var total AllowList
	var hosts, folders []closed
	for _, part := range parts {
		own, closedHosts, closedFolders, missed := support.read(part)
		for _, rule := range missed {
			policy.NotEnforced = append(policy.NotEnforced, NotEnforced{Policy: part.Name, Rule: rule, Guard: part.Guard})
		}
		hosts, folders = append(hosts, closedHosts...), append(folders, closedFolders...)
		text, _ := json.Marshal(own)
		policy.Parts = append(policy.Parts, ComposedPart{Name: part.Name, Digest: Digest(string(text))})
		// A guard only forbids, so its allow list opens nothing.
		if !part.Guard {
			total.Allow = append(total.Allow, own.Allow...)
			total.Read = append(total.Read, own.Read...)
			total.Write = append(total.Write, own.Write...)
		}
	}

	effective := AllowList{Allow: open(total.Allow, hosts, hostCovers)}
	if len(total.Read) > 0 {
		effective.Read = open(total.Read, folders, PathCovers)
	}
	if len(total.Write) > 0 {
		effective.Write = open(total.Write, folders, PathCovers)
	}
	for _, block := range hosts {
		// The list cannot close one name inside an open wildcard.
		if slices.ContainsFunc(effective.Allow, func(host string) bool { return hostCovers(host, block.subject) }) {
			policy.NotEnforced = append(policy.NotEnforced, block.missed("network.block"))
		}
		exact := !strings.HasPrefix(block.subject, "*.")
		if support.ByAddress && exact && len(effective.Allow) > 0 && !slices.Contains(effective.Block, block.subject) {
			effective.Block = append(effective.Block, block.subject)
		}
	}
	slices.Sort(effective.Block)
	given := slices.Concat(support.OpenPaths, effective.Read, effective.Write)
	for _, deny := range folders {
		// The list cannot close one folder inside an open folder.
		if slices.ContainsFunc(given, func(path string) bool { return PathCovers(path, deny.subject) }) {
			policy.NotEnforced = append(policy.NotEnforced, deny.missed("files.deny"))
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

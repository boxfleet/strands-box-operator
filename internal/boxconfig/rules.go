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
	"fmt"
	"regexp"
	"strings"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
)

var notSlugLetter = regexp.MustCompile(`[^a-z0-9]+`)

func slug(text string) string {
	return strings.Trim(notSlugLetter.ReplaceAllString(strings.ToLower(text), "_"), "_")
}

func quoted(text string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
}

// pattern is a quoted text for the like operator, where a star in the text is not a wildcard.
func pattern(text, wildcard string) string {
	return strings.TrimSuffix(strings.ReplaceAll(quoted(text), "*", `\*`), `"`) + wildcard + `"`
}

// FromRules returns the Dogwood text of a rule list. Box enforces each kind of rule, so the text
// leaves nothing out. A rule id starts with the kind of the rule and names its subject.
func FromRules(rules *agentsv1alpha1.Rules) string {
	if rules == nil {
		return ""
	}
	var out []string
	used := map[string]bool{}
	rule := func(id, description, effect, actions, condition string) {
		// Two subjects can give one id, such as python.org and *.python.org, and Box refuses a
		// file that gives one id to two rules.
		for base, n := id, 2; used[id]; n++ {
			id = fmt.Sprintf("%s_%d", base, n)
		}
		used[id] = true
		out = append(out, fmt.Sprintf("@id(%s)\n@description(%s)\n%s (principal, action %s, resource)\nwhen { %s };",
			quoted(id), quoted(description), effect, actions, condition))
	}
	action := func(names ...string) string {
		list := make([]string, 0, len(names))
		for _, name := range names {
			list = append(list, "Box::Action::"+quoted(name))
		}
		if len(list) == 1 {
			return "== " + list[0]
		}
		return "in [" + strings.Join(list, ", ") + "]"
	}
	host := func(h agentsv1alpha1.Host, below bool) string {
		name := string(h)
		if rest, wildcard := strings.CutPrefix(name, "*."); wildcard {
			return "context.input.host like " + quoted("*."+rest)
		}
		if below {
			return "context.input.host == " + quoted(name) + " || context.input.host like " + quoted("*."+name)
		}
		return "context.input.host == " + quoted(name)
	}
	under := func(p agentsv1alpha1.AbsolutePath) string {
		dir := strings.TrimSuffix(string(p), "/")
		return "context.input.path == " + quoted(dir) + " || context.input.path like " + pattern(dir+"/", "*")
	}

	if network := rules.Network; network != nil {
		for _, h := range network.Allow {
			// Box refuses one rule that reads the input of two action families.
			rule("net_allow_"+slug(string(h)), "The agent can connect to "+string(h)+".", "permit", action("net:connect"), host(h, false))
			rule("net_allow_"+slug(string(h))+"_requests", "The agent can send requests to "+string(h)+".", "permit", action("http:request"), host(h, false))
		}
		for _, h := range network.Block {
			rule("net_block_"+slug(string(h)), "The agent cannot connect to "+string(h)+".", "forbid", action("net:connect"), host(h, true))
		}
	}
	if files := rules.Files; files != nil {
		for _, p := range files.Read {
			rule("fs_read_"+slug(string(p)), "The agent can read "+string(p)+".", "permit", action("fs:read"), under(p))
		}
		for _, p := range files.Write {
			rule("fs_write_"+slug(string(p)), "The agent can read and write "+string(p)+".", "permit", action("fs:read", "fs:write"), under(p))
		}
		for _, p := range files.Deny {
			rule("fs_deny_"+slug(string(p)), "The agent cannot reach "+string(p)+".", "forbid", action("fs:read", "fs:write", "fs:delete"), under(p))
		}
	}
	if commands := rules.Commands; commands != nil {
		for _, program := range commands.Block {
			rule("cmd_block_"+slug(program), "The agent cannot start "+program+".", "forbid", action("shell:exec"), "context.input.program == "+quoted(program))
		}
	}
	return strings.Join(out, "\n\n")
}

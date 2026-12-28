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
	"reflect"
	"testing"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
)

func TestComposeAllowList(t *testing.T) {
	own := PolicyPart{Name: "web", Rules: &agentsv1alpha1.Rules{
		Network: &agentsv1alpha1.NetworkRules{Allow: []agentsv1alpha1.Host{"Example.com", "*.python.org", "api.evil.example"}},
		Files:   &agentsv1alpha1.FileRules{Read: []agentsv1alpha1.AbsolutePath{"/data"}, Write: []agentsv1alpha1.AbsolutePath{"/out"}},
	}}
	guard := PolicyPart{Name: "guard", Guard: true, Rules: &agentsv1alpha1.Rules{
		Network:  &agentsv1alpha1.NetworkRules{Allow: []agentsv1alpha1.Host{"opened-by-guard.example"}, Block: []agentsv1alpha1.Host{"evil.example", "docs.python.org"}},
		Files:    &agentsv1alpha1.FileRules{Deny: []agentsv1alpha1.AbsolutePath{"/etc/ssl/private", "/out", "/secret"}},
		Commands: &agentsv1alpha1.CommandRules{Block: []string{"wget"}},
	}}

	full := ComposeAllowList([]PolicyPart{own, guard}, AllowListSupport{Wildcards: true, Files: true, OpenPaths: []string{"/etc"}})
	if want := `{"allow":["*.python.org","example.com"],"read":["/data"]}`; full.Text != want {
		t.Errorf("text = %s, want %s", full.Text, want)
	}
	wantMissed := []NotEnforced{
		{Policy: "guard", Rule: "commands", Guard: true},
		{Policy: "guard", Rule: "network.block docs.python.org", Guard: true},
		{Policy: "guard", Rule: "files.deny /etc/ssl/private", Guard: true},
	}
	if !reflect.DeepEqual(full.NotEnforced, wantMissed) {
		t.Errorf("not enforced = %v, want %v", full.NotEnforced, wantMissed)
	}
	if full.Digest != Digest(full.Text) || len(full.Parts) != 2 {
		t.Errorf("digest or parts are wrong: %+v", full)
	}

	plain := ComposeAllowList([]PolicyPart{own, {Name: "native", Text: "anything"}}, AllowListSupport{})
	if want := `{"allow":["api.evil.example","example.com"]}`; plain.Text != want {
		t.Errorf("text = %s, want %s", plain.Text, want)
	}
	wantMissed = []NotEnforced{
		{Policy: "web", Rule: "network.allow *.python.org"}, {Policy: "web", Rule: "files"}, {Policy: "native", Rule: "native"},
	}
	if !reflect.DeepEqual(plain.NotEnforced, wantMissed) {
		t.Errorf("not enforced = %v, want %v", plain.NotEnforced, wantMissed)
	}

	if empty := ComposeAllowList(nil, AllowListSupport{}); empty.Text != `{"allow":[]}` {
		t.Errorf("no policy must open nothing, got %s", empty.Text)
	}
}

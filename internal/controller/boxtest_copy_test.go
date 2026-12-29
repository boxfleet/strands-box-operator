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

package controller

import (
	"slices"
	"testing"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	"github.com/strands-agents/box/operator/internal/boxtest"
)

// Box does not start with a grant that lies inside another one.
func TestControlCopyGrantsNoFileInsideAGrant(t *testing.T) {
	const token = "/run/secrets/kubernetes.io/serviceaccount/token"
	plan := boxtest.Plan{Acts: []boxtest.Act{{File: &boxtest.FileAct{Action: boxtest.FileRead, Path: token}}}}
	for _, test := range []struct{ own, want []boxv1alpha1.AbsolutePath }{
		{nil, []boxv1alpha1.AbsolutePath{token}},
		{[]boxv1alpha1.AbsolutePath{"/run/sec"}, []boxv1alpha1.AbsolutePath{"/run/sec", token}},
		{[]boxv1alpha1.AbsolutePath{"/run/secrets"}, []boxv1alpha1.AbsolutePath{"/run/secrets"}},
		{[]boxv1alpha1.AbsolutePath{"/run/secrets/"}, []boxv1alpha1.AbsolutePath{"/run/secrets/"}},
	} {
		box := &boxv1alpha1.Box{Spec: boxv1alpha1.BoxSpec{Filesystem: boxv1alpha1.FilesystemSpec{Read: test.own}}}
		copied, err := copyOf(box, "copy", plan, true)
		if err != nil {
			t.Fatal(err)
		}
		if got := copied.Spec.Filesystem.Read; !slices.Equal(got, test.want) {
			t.Errorf("with the grants %v, the copy has %v", test.own, got)
		}
	}
}

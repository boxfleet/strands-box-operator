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

package boxlet

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPasswd(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "passwd")
	out := filepath.Join(dir, "out")

	if err := os.WriteFile(source, []byte("root:x:0:0:root:/root:/bin/bash"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Passwd(source, out, 991, 991, "/home/box"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	if want := "root:x:0:0:root:/root:/bin/bash\nbox:x:991:991:Box:/home/box:/sbin/nologin\n"; string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}

	existing := "root:x:0:0:root:/root:/bin/bash\nagent:x:991:991::/home/agent:/bin/bash\n"
	if err := os.WriteFile(source, []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Passwd(source, out, 991, 991, "/home/box"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != existing {
		t.Errorf("an image that has the user changed: %q", got)
	}

	if err := Passwd(filepath.Join(dir, "absent"), out, 991, 991, "/home/box"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != "box:x:991:991:Box:/home/box:/sbin/nologin\n" {
		t.Errorf("an image with no passwd file got %q", got)
	}
}

func TestCopyFileReplacesItsOwnReadOnlyCopy(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "box-launcher")
	installed := filepath.Join(dir, "installed")

	for _, build := range []string{"a long first build", "second build"} {
		if err := os.WriteFile(source, []byte(build), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := copyFile(source, installed, 0o555); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(installed); string(got) != build {
			t.Errorf("got %q, want %q", got, build)
		}
	}
}

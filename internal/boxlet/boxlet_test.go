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
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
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
	_ = os.Remove(out)
	if err := Passwd(source, out, 991, 991, "/home/box"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != existing {
		t.Errorf("an image that has the user changed: %q", got)
	}

	_ = os.Remove(out)
	if err := Passwd(filepath.Join(dir, "absent"), out, 991, 991, "/home/box"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != "box:x:991:991:Box:/home/box:/sbin/nologin\n" {
		t.Errorf("an image with no passwd file got %q", got)
	}
}

func TestWaitClosed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	pause := 10 * time.Millisecond
	if err := waitClosed(address, 50*time.Millisecond, 300*time.Millisecond, pause); err == nil {
		t.Error("an address that stays open must fail the wait")
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = listener.Close()
	}()
	start := time.Now()
	if err := waitClosed(address, 50*time.Millisecond, 5*time.Second, pause); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited < 150*time.Millisecond {
		t.Errorf("the wait ended %s after the start: before the address was closed for the full time", waited)
	}
}

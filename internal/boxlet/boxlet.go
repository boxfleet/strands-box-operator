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

// Package boxlet implements the in-pod helper commands.
package boxlet

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The files of the Box build that the launcher needs beside it.
var runtimeFiles = []string{"box-launcher", "strands-box-contain-trampoline", "strands-box-sock-alias"}

// Install copies the launcher, the Box helpers and this helper from the directory of the running executable into dir.
// Box Core refuses helpers that are links, so each file is an independent copy.
func Install(dir string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	source := filepath.Dir(self)
	for _, name := range append([]string{filepath.Base(self)}, runtimeFiles...) {
		if err := copyFile(filepath.Join(source, name), filepath.Join(dir, name), 0o555); err != nil {
			return err
		}
	}
	return nil
}

// Passwd writes a copy of the passwd file of the image to out, with an entry for uid when the
// image has none. Box Core reads the home of its user from the passwd database and refuses to
// start a sandbox without it.
func Passwd(source, out string, uid, gid int, home string) error {
	data, err := os.ReadFile(source)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	content := string(data)
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	found := false
	for entry := range strings.SplitSeq(content, "\n") {
		fields := strings.Split(entry, ":")
		if len(fields) >= 3 && fields[2] == fmt.Sprint(uid) {
			found = true
		}
	}
	if !found {
		content += fmt.Sprintf("box:x:%d:%d:Box:%s:/sbin/nologin\n", uid, gid, home)
	}
	return os.WriteFile(out, []byte(content), 0o444)
}

// WaitClosed returns when the pod cannot open a connection to address for the time quiet. The
// address is one that the NetworkPolicy of the pod does not permit and that answers when the
// network is open. A cluster can start a pod before it enforces the policy of the pod, and a
// cluster with no enforcement never closes the address: WaitClosed then fails after limit.
func WaitClosed(address string, quiet, limit time.Duration) error {
	return waitClosed(address, quiet, limit, 200*time.Millisecond)
}

func waitClosed(address string, quiet, limit, pause time.Duration) error {
	end := time.Now().Add(limit)
	closedSince := time.Now()
	for time.Now().Before(end) {
		conn, err := net.DialTimeout("tcp", address, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			closedSince = time.Now().Add(pause)
		} else if time.Since(closedSince) >= quiet {
			return nil
		}
		time.Sleep(pause)
	}
	return errors.New("the cluster does not enforce the NetworkPolicy of this pod: " + address + " is open")
}

func copyFile(from, to string, mode os.FileMode) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

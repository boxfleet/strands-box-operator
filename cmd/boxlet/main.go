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

// Command boxlet is the helper that the operator runs beside Box Core inside a pod.
//
//	boxlet install <dir>   copy the launcher, the Box helpers and boxlet into a shared volume
//	boxlet passwd          write a passwd file that names the user of the pod
//	boxlet wait-closed     wait until the cluster enforces the NetworkPolicy of the pod
//	boxlet test-addresses  add the addresses of the fake sites of a test pod to its loopback interface
//	boxlet test-run        run the launcher of a test pod between its fake sites, then serve the evidence
//	boxlet attempts <json> make the attempts of a BoxTest, as the agent
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/strands-agents/box/operator/internal/boxlet"
	"github.com/strands-agents/box/operator/internal/boxtest"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: boxlet install|passwd|wait-closed|test-addresses|test-run|attempts")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "install":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: boxlet install <dir>")
			os.Exit(2)
		}
		exit(boxlet.Install(os.Args[2]))
	case "passwd":
		fs := flag.NewFlagSet("passwd", flag.ExitOnError)
		source := fs.String("source", "/etc/passwd", "the passwd file of the image")
		out := fs.String("out", "", "the file to write")
		uid := fs.Int("uid", 0, "the user ID that runs Box Core")
		gid := fs.Int("gid", 0, "the group ID that runs Box Core")
		home := fs.String("home", "", "the home of that user")
		_ = fs.Parse(os.Args[2:])
		exit(boxlet.Passwd(*source, *out, *uid, *gid, *home))
	case "wait-closed":
		fs := flag.NewFlagSet("wait-closed", flag.ExitOnError)
		address := fs.String("address", "", "an address that the NetworkPolicy of the pod does not permit")
		quiet := fs.Duration("quiet", 2*time.Second, "how long the address must stay closed")
		limit := fs.Duration("limit", time.Minute, "when to stop")
		_ = fs.Parse(os.Args[2:])
		if *address == "" {
			*address = net.JoinHostPort(os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT"))
		}
		exit(boxlet.WaitClosed(*address, *quiet, *limit))
	case "test-addresses":
		exit(boxtest.AddAddresses(os.Args[2:]))
	case "test-run":
		fs := flag.NewFlagSet("test-run", flag.ExitOnError)
		plan := fs.String("plan", "", "the plan file of the test")
		records := fs.String("records", "", "the records file of Box")
		listen := fs.String("listen", "", "the address to serve the evidence on")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() == 0 {
			fmt.Fprintln(os.Stderr,
				"usage: boxlet test-run --plan <file> --records <file> --listen <addr:port> -- <launcher> [args]")
			os.Exit(2)
		}
		exit(boxtest.Run(*plan, *records, *listen, fs.Args()))
	case "attempts":
		var acts []boxtest.Act
		if len(os.Args) != 3 || json.Unmarshal([]byte(os.Args[2]), &acts) != nil {
			fmt.Fprintln(os.Stderr, "usage: boxlet attempts <json>")
			os.Exit(2)
		}
		boxtest.Attempt(acts, os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "boxlet:", err)
		os.Exit(1)
	}
}

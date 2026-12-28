//go:build e2e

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

package e2e

import (
	"fmt"
	"os"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	conformanceNamespace = "conformance"
	openShellNamespace   = "openshell"
	openShellChart       = "oci://quay.io/ai-openshell/charts/openshell"
	openShellVersion     = "0.1.14"

	openSite    = "www.python.org"
	guardedSite = "example.com"
	closedSite  = "github.com"

	// A round of the probe takes longer when a closed site holds the request until its time limit.
	probeWindow = "30s"
)

// sandboxType is one sandbox type under the conformance steps. A new type adds one entry.
type sandboxType struct {
	name string
	// class is the spec of its SandboxClass.
	class string
	image string
	// boxShell is true when the image needs full paths and exec grants, as Strands Box does.
	boxShell bool
	// hosted is true when a service runs the sandbox and the operator writes no pod.
	hosted bool
	// blocksPrograms is true when the type can enforce a rule that blocks a program.
	blocksPrograms bool
}

func sandboxTypes() []sandboxType {
	types := []sandboxType{
		{
			name:  "strands-box",
			class: "driver: strands-box\n  strandsBox:\n    runtimeImage: " + runtimeImage,
			image: "amazonlinux:2023", boxShell: true, blocksPrograms: true,
		},
		{name: "kubernetes", class: "driver: kubernetes", image: "curlimages/curl:8.11.1"},
		{name: "agent-sandbox", class: "driver: kubernetes\n  kubernetes:\n    workload: Sandbox", image: "curlimages/curl:8.11.1"},
	}
	if os.Getenv("E2E_SKIP_OPENSHELL") != "true" {
		types = append(types, sandboxType{
			name:   "openshell",
			class:  "driver: openshell\n  openShell:\n    address: openshell." + openShellNamespace + ".svc:8080\n    plaintext: true",
			image:  "buildpack-deps:24.04-curl",
			hosted: true,
		})
	}
	return types
}

func (s sandboxType) agent() string { return "conf-" + s.name }

func (s sandboxType) manifest() string {
	shell, curl, sleep, grants := "/bin/sh", "curl", "sleep", ""
	if s.boxShell {
		shell, curl, sleep = "/usr/bin/bash", "/usr/bin/curl", "/usr/bin/sleep"
		grants = "  filesystem:\n    exec:\n      - /usr/bin/curl\n      - /usr/bin/sleep\n      - /usr/bin/coreutils\n  state:\n    ephemeral: true\n"
	}
	return fmt.Sprintf(`apiVersion: agents.boxfleet.dev/v1alpha1
kind: SandboxClass
metadata:
  name: conf-%[1]s
spec:
  %[2]s
---
apiVersion: agents.boxfleet.dev/v1alpha1
kind: Agent
metadata:
  name: %[3]s
  namespace: %[4]s
spec:
  sandboxClassName: conf-%[1]s
  image: %[5]s
  policyRefs:
    - name: conf-sites
  command:
    - %[6]s
    - -c
    - |
      while true; do
        for site in %[9]s; do
          if %[7]s -sS -o /dev/null --max-time 8 "https://$site/" 2>/dev/null; then
            echo "SITE $site REACHED"
          else
            echo "SITE $site BLOCKED"
          fi
        done
        %[8]s 5
      done
%[10]s`, s.name, s.class, s.agent(), conformanceNamespace, s.image, shell, curl, sleep,
		strings.Join([]string{openSite, guardedSite, closedSite}, " "), grants)
}

// logs returns the recent output of the agent, from its pod or from the pod of the service.
func (s sandboxType) logs() string {
	if !s.hosted {
		out, _ := kubectl("-n", conformanceNamespace, "logs", "-l", "agents.boxfleet.dev/agent="+s.agent(),
			"--all-containers", "--since="+probeWindow, "--tail=-1")
		return out
	}
	var out string
	for _, name := range s.servicePods() {
		text, _ := kubectl("-n", openShellNamespace, "logs", name, "-c", "agent", "--since="+probeWindow)
		out += text
	}
	return out
}

func (s sandboxType) servicePods() []string {
	names, _ := kubectl("-n", openShellNamespace, "get", "pods", "-o", "jsonpath={.items[*].metadata.name}")
	var out []string
	for name := range strings.FieldsSeq(names) {
		if strings.HasPrefix(name, "default--agent-") {
			out = append(out, name)
		}
	}
	return out
}

// sandboxes counts the pods that run the agent, in the cluster or in the service.
func (s sandboxType) sandboxes() int {
	if s.hosted {
		return len(s.servicePods())
	}
	names, _ := kubectl("-n", conformanceNamespace, "get", "pods", "-l", "agents.boxfleet.dev/agent="+s.agent(),
		"-o", "jsonpath={.items[*].metadata.name}")
	return len(strings.Fields(names))
}

// site returns the last result that the agent printed for a site: REACHED, BLOCKED or nothing.
func (s sandboxType) site(site string) func() string {
	return func() string {
		last := ""
		for line := range strings.SplitSeq(s.logs(), "\n") {
			if rest, found := strings.CutPrefix(strings.TrimSpace(line), "SITE "+site+" "); found {
				last = rest
			}
		}
		return last
	}
}

func (s sandboxType) status(jsonpath string) string {
	out, err := kubectl("-n", conformanceNamespace, "get", "agent", s.agent(), "-o", "jsonpath="+jsonpath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func (s sandboxType) ready() string {
	return s.status(`{.status.conditions[?(@.type=="Ready")].status}/{.status.conditions[?(@.type=="Ready")].reason}`)
}

const conformancePolicies = `apiVersion: v1
kind: Namespace
metadata:
  name: conformance
  labels:
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: agents.boxfleet.dev/v1alpha1
kind: AgentPolicy
metadata:
  name: conf-sites
spec:
  rules:
    network:
      allow:
        - www.python.org
        - example.com
  native:
    - driver: strands-box
      text: |
        @id("shell_commands")
        permit (principal, action == Box::Action::"shell:exec", resource);

        @id("dev_null")
        permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
        when { context.input.path == "/dev/null" };
`

func conformanceGuard(name, rules string) []byte {
	return []byte(`apiVersion: agents.boxfleet.dev/v1alpha1
kind: AgentPolicy
metadata:
  name: ` + name + `
spec:
  namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: conformance
  rules:
` + rules)
}

// The same steps run for each sandbox type. Each type enforces a rule, or the operator names the
// rule and keeps the agent stopped.
var _ = Describe("Agents of every sandbox type", Ordered, func() {
	types := sandboxTypes()

	BeforeAll(func() {
		installOperator("statefulset")
		if os.Getenv("E2E_SKIP_OPENSHELL") != "true" {
			_, err := helm("upgrade", "--install", "openshell", openShellChart, "--version", openShellVersion,
				"--namespace", openShellNamespace, "--create-namespace",
				"--set", "server.auth.allowUnauthenticatedUsers=true", "--set", "server.disableTls=true",
				"--wait", "--timeout", "300s")
			Expect(err).NotTo(HaveOccurred())
		}
		applyText([]byte(conformancePolicies))
	})

	AfterEach(func() {
		if !CurrentSpecReport().Failed() {
			return
		}
		for _, args := range [][]string{
			{"get", "sandboxclasses,agentpolicies,agentreports"},
			{"-n", conformanceNamespace, "get", "agents,statefulsets,sandboxes,networkpolicies,pods", "-o", "wide"},
			{"-n", conformanceNamespace, "get", "agents", "-o", "jsonpath={range .items[*]}{.metadata.name} {.status}{\"\\n\"}{end}"},
			{"-n", openShellNamespace, "get", "pods"},
			{"-n", releaseNamespace, "logs", "-l", "control-plane=controller-manager", "--tail=80"},
		} {
			out, err := kubectl(args...)
			_, _ = fmt.Fprintf(GinkgoWriter, "--- kubectl %s\n%s\n%v\n", strings.Join(args, " "), out, err)
		}
	})

	AfterAll(func() {
		_, _ = kubectl("delete", "namespace", conformanceNamespace, "--ignore-not-found", "--timeout=180s")
		_, _ = kubectl("delete", "agentpolicy", "conf-sites", "conf-no-site", "conf-no-program", "--ignore-not-found")
		for _, s := range types {
			_, _ = kubectl("delete", "sandboxclass", "conf-"+s.name, "--ignore-not-found")
		}
	})

	It("runs an agent of each type under the same policy", func() {
		for _, s := range types {
			applyText([]byte(s.manifest()))
		}
		for _, s := range types {
			By(s.name)
			Eventually(s.ready, rollout, poll).Should(Equal("True/Running"))
			Expect(s.status("{.status.sandboxClass}")).To(Equal("conf-" + s.name))
			Expect(s.status("{.status.loadedDigest}")).To(Equal(s.status("{.status.desiredDigest}")))
			Expect(s.status("{.status.notEnforced}")).To(BeEmpty())
			Eventually(s.site(openSite), rollout, poll).Should(Equal("REACHED"))
			Eventually(s.site(guardedSite), rollout, poll).Should(Equal("REACHED"))
			Eventually(s.site(closedSite), rollout, poll).Should(Equal("BLOCKED"))
			report, err := kubectl("get", "agentreport", conformanceNamespace+"."+s.agent(), "-o", "jsonpath={.spec.policies[*].name}")
			Expect(err).NotTo(HaveOccurred())
			Expect(report).To(Equal("conf-sites"))
		}
	})

	It("closes a site for each type when a guard blocks it", func() {
		applyText(conformanceGuard("conf-no-site", "    network:\n      block:\n        - "+guardedSite+"\n"))
		for _, s := range types {
			By(s.name)
			Eventually(s.site(guardedSite), rollout, poll).Should(Equal("BLOCKED"))
			Eventually(s.site(openSite), rollout, poll).Should(Equal("REACHED"))
			Eventually(s.ready, rollout, poll).Should(Equal("True/Running"))
			Expect(s.status("{.status.loadedDigest}")).To(Equal(s.status("{.status.desiredDigest}")))
		}
	})

	It("stops each agent whose sandbox cannot enforce a guard, and names the rule", func() {
		applyText(conformanceGuard("conf-no-program", "    commands:\n      block:\n        - wget\n"))
		for _, s := range types {
			By(s.name)
			if s.blocksPrograms {
				Eventually(func() string {
					report, _ := kubectl("get", "agentreport", conformanceNamespace+"."+s.agent(), "-o", "jsonpath={.spec.policies[*].name}")
					return s.ready() + " " + report
				}, rollout, poll).Should(And(HavePrefix("True/Running "), ContainSubstring("conf-no-program")))
				Expect(s.status("{.status.notEnforced}")).To(BeEmpty())
				continue
			}
			Eventually(s.ready, rollout, poll).Should(Equal("False/RulesNotEnforced"))
			Expect(s.status("{.status.notEnforced[0].policy}/{.status.notEnforced[0].rule}")).To(Equal("conf-no-program/commands"))
			Eventually(s.sandboxes, rollout, poll).Should(BeZero())
		}
	})

	It("starts each agent again when the guard is deleted", func() {
		_, err := kubectl("delete", "agentpolicy", "conf-no-program")
		Expect(err).NotTo(HaveOccurred())
		for _, s := range types {
			By(s.name)
			Eventually(s.ready, rollout, poll).Should(Equal("True/Running"))
			Eventually(s.site(guardedSite), rollout, poll).Should(Equal("BLOCKED"))
		}
	})

	It("removes the sandbox and the report of a deleted agent", func() {
		_, err := kubectl("-n", conformanceNamespace, "delete", "agents", "--all", "--timeout=180s")
		Expect(err).NotTo(HaveOccurred())
		for _, s := range types {
			By(s.name)
			Eventually(s.sandboxes, rollout, poll).Should(BeZero())
			_, err := kubectl("get", "agentreport", conformanceNamespace+"."+s.agent())
			Expect(err).To(HaveOccurred())
		}
	})
})

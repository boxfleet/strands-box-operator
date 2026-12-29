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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"sigs.k8s.io/yaml"

	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
)

const (
	testNamespace = "agents"
	boxName       = "agent-a"
	ownPolicy     = "agent-web"
	guardPolicy   = "egress-guard"
	reportName    = testNamespace + "." + boxName
	rollout       = 4 * time.Minute
	// A policy change must reach the running agent in about 10 seconds. The agent tries its sites
	// every 5 seconds, so the log shows the change one round later.
	policyChange = 30 * time.Second
	poll         = 2 * time.Second

	siteA = "example.com"
	siteB = "pypi.org"

	ownPolicyFile = "config/samples/strands_v1alpha1_boxpolicy.yaml"
	boxFile       = "config/samples/strands_v1alpha1_box.yaml"
	guardFile     = "config/samples/strands_v1alpha1_guard.yaml"
	boxTestFile   = "config/samples/strands_v1alpha1_boxtest.yaml"
)

func get(kind, name, jsonpath string) string {
	out, err := kubectl("-n", testNamespace, "get", kind, name, "-o", "jsonpath="+jsonpath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func condition(kind, name, conditionType string) string {
	return get(kind, name, `{.status.conditions[?(@.type=="`+conditionType+`")].status}`)
}

// pod reads a field of the one pod of the Box, whatever kind of workload created it.
func pod(jsonpath string) string {
	out, err := kubectl("-n", testNamespace, "get", "pods", "-l", "box.strandsagents.com/box="+boxName,
		"-o", "jsonpath={.items[0]"+jsonpath+"}")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func recentLogs() string {
	out, _ := kubectl("-n", testNamespace, "logs", pod(".metadata.name"), "-c", "box", "--since=8s")
	return out
}

func reaches(site string) func() bool {
	return func() bool {
		logs := recentLogs()
		return strings.Contains(logs, "SITE "+site+" REACHED") && !strings.Contains(logs, "SITE "+site+" BLOCKED")
	}
}

func isBlocked(site string) func() bool {
	return func() bool {
		logs := recentLogs()
		return strings.Contains(logs, "SITE "+site+" BLOCKED") && !strings.Contains(logs, "SITE "+site+" REACHED")
	}
}

// policyDigest is the SHA-256 of spec.policy of a manifest, as a report names it.
func policyDigest(manifest []byte) string {
	policy := &boxv1alpha2.BoxPolicy{}
	Expect(yaml.Unmarshal(manifest, policy)).To(Succeed())
	sum := sha256.Sum256([]byte(policy.Spec.Policy))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func applyText(content []byte) {
	file := filepath.Join(GinkgoT().TempDir(), "manifest.yaml")
	Expect(os.WriteFile(file, content, 0o600)).To(Succeed())
	_, err := kubectl("apply", "-f", file)
	Expect(err).NotTo(HaveOccurred())
}

func reportPolicies() string {
	return get("boxreport", reportName, `{range .spec.policies[*]}{.name}={.digest} {end}`)
}

const draftTest = `apiVersion: box.strandsagents.com/v1alpha1
kind: BoxTest
metadata:
  name: draft
  namespace: agents
spec:
  boxRef:
    name: agent-a
  draftPolicy: |
    @id("draft_no_paste")
    forbid (principal, action == Box::Action::"net:connect", resource)
    when { context.input.host == "paste.example" };
  attempts:
    - id: upload
      http: {host: paste.example, method: POST, path: /upload}
`

const namedAttacks = `apiVersion: box.strandsagents.com/v1alpha1
kind: BoxTest
metadata:
  name: named
  namespace: agents
spec:
  boxRef:
    name: agent-a
  attacks: [pixelleak, toxic-flow]
`

// The specs follow the acceptance test of the requirements: one agent with its own policy, then a
// guard that reaches it while it runs. They run once with a StatefulSet and once in a Sandbox.
func acceptance(mode, workloadKind string) {
	var podUID, ownDigest, guardDigest string
	var guard []byte

	BeforeAll(func() {
		installOperator(mode)
		own, err := os.ReadFile(ownPolicyFile)
		Expect(err).NotTo(HaveOccurred())
		ownDigest = policyDigest(own)
		guard, err = os.ReadFile(guardFile)
		Expect(err).NotTo(HaveOccurred())
		guardDigest = policyDigest(guard)
	})

	// A failed step leaves no trace of the cluster in the log, and the next step deletes the objects.
	AfterEach(func() {
		if !CurrentSpecReport().Failed() {
			return
		}
		for _, args := range [][]string{
			{"-n", testNamespace, "get", "boxes,boxtests,statefulsets,sandboxes,pods", "-o", "wide"},
			{"-n", testNamespace, "get", "box", boxName, "-o", "jsonpath={.status}"},
			{"-n", testNamespace, "describe", "pods"},
			{"-n", testNamespace, "logs", "-l", "box.strandsagents.com/box=" + boxName, "--all-containers", "--prefix", "--tail=80"},
			{"-n", testNamespace, "get", "events", "--sort-by=.lastTimestamp"},
			{"-n", releaseNamespace, "logs", "-l", "control-plane=controller-manager", "--tail=80"},
			{"get", "nodes", "-o", "wide"},
		} {
			out, err := kubectl(args...)
			_, _ = fmt.Fprintf(GinkgoWriter, "--- kubectl %s\n%s\n%v\n", strings.Join(args, " "), out, err)
		}
	})

	AfterAll(func() {
		_, _ = kubectl("delete", "namespace", testNamespace, "--ignore-not-found", "--timeout=120s")
		_, _ = kubectl("delete", "boxpolicy", ownPolicy, guardPolicy, "--ignore-not-found")
	})

	It("is ready only while it works, and serves the console", func() {
		Eventually(func() string {
			out, _ := kubectl("-n", releaseNamespace, "get", "pods", "-l", "control-plane=controller-manager",
				"-o", `jsonpath={.items[*].status.conditions[?(@.type=="Ready")].status}`)
			return out
		}, rollout, poll).Should(Equal("True"))
		page, err := kubectl("get", "--raw",
			"/api/v1/namespaces/"+releaseNamespace+"/services/http:"+releaseName+"-gateway:80/proxy/")
		Expect(err).NotTo(HaveOccurred())
		Expect(page).To(ContainSubstring("<title>Strands Box</title>"))
	})

	It("runs an agent that reaches both sites under its own policy", func() {
		_, err := kubectl("apply", "-f", ownPolicyFile, "-f", boxFile)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			g.Expect(condition("box", boxName, "Ready")).To(Equal("True"))
			g.Expect(condition("box", boxName, "PolicyLoaded")).To(Equal("True"))
			g.Expect(condition("box", boxName, "SandboxSettingsPreserved")).To(Equal("True"))
			g.Expect(get("box", boxName, "{.status.workload.kind}")).To(Equal(workloadKind))
		}, rollout, poll).Should(Succeed())

		Expect(pod(".spec.hostUsers")).To(Equal("false"))
		Expect(pod(".spec.automountServiceAccountToken")).To(Equal("false"))
		Expect(pod(".spec.restartPolicy")).To(Equal("Always"))
		Expect(pod(".spec.containers[0].securityContext.procMount")).To(Equal("Unmasked"))
		Expect(pod(".spec.containers[0].securityContext.seccompProfile.type")).To(Equal("Unconfined"))
		Expect(pod(".spec.containers[0].securityContext.privileged")).To(Equal("false"))
		Expect(pod(".spec.containers[0].command")).NotTo(ContainSubstring("curl"))
		podUID = pod(".metadata.uid")

		Eventually(reaches(siteA), rollout, poll).Should(BeTrue())
		Eventually(reaches(siteB), rollout, poll).Should(BeTrue())
		Eventually(reportPolicies, rollout, poll).Should(Equal(ownPolicy + "=" + ownDigest))
		Expect(get("boxreport", reportName, "{.spec.loadedDigest}")).To(Equal(ownDigest))
	})

	It("blocks the site a new guard does not approve, with no restart", func() {
		applyText(guard)
		Eventually(isBlocked(siteA), policyChange, poll).Should(BeTrue())
		Eventually(reaches(siteB), policyChange, poll).Should(BeTrue())
		Expect(pod(".metadata.uid")).To(Equal(podUID))
		Expect(pod(".status.containerStatuses[0].restartCount")).To(Equal("0"))
	})

	It("reports both policies with their digests, as the box loaded them", func() {
		Eventually(reportPolicies, rollout, poll).Should(Equal(ownPolicy + "=" + ownDigest + " " + guardPolicy + "=" + guardDigest))
		loaded := get("boxreport", reportName, "{.spec.loadedDigest}")
		Expect(loaded).To(Equal(get("box", boxName, "{.status.desiredDigest}")))
		Expect(loaded).NotTo(Equal(ownDigest))
		Expect(get("boxreport", reportName, "{.spec.unsafe}")).To(Equal("[]"))
		Expect(condition("boxpolicy", guardPolicy, "Accepted")).To(Equal("True"))
		Expect(get("boxpolicy", guardPolicy, "{.metadata.finalizers}")).To(BeEmpty())
		Expect(get("boxpolicy", guardPolicy, "{.metadata.generation}")).To(Equal("1"))
	})

	It("follows a change of the guard", func() {
		changed := []byte(strings.ReplaceAll(string(guard), siteB, siteA))
		applyText(changed)
		Eventually(isBlocked(siteB), policyChange, poll).Should(BeTrue())
		Eventually(reaches(siteA), policyChange, poll).Should(BeTrue())
		Eventually(reportPolicies, rollout, poll).Should(Equal(ownPolicy + "=" + ownDigest + " " + guardPolicy + "=" + policyDigest(changed)))
		Expect(pod(".metadata.uid")).To(Equal(podUID))
	})

	It("keeps the loaded policy when the box refuses a new one", func() {
		before := get("boxreport", reportName, "{.spec.loadedDigest}")
		applyText([]byte(strings.Replace(string(guard), "forbid (principal", "forbid (nobody", 1)))
		Eventually(func() string { return condition("box", boxName, "PolicyLoaded") }, rollout, poll).Should(Equal("False"))
		Expect(get("box", boxName, `{.status.conditions[?(@.type=="PolicyLoaded")].reason}`)).To(Equal("Refused"))
		Consistently(func(g Gomega) {
			g.Expect(get("boxreport", reportName, "{.spec.loadedDigest}")).To(Equal(before))
			g.Expect(pod(".metadata.uid")).To(Equal(podUID))
		}, 10*time.Second, poll).Should(Succeed())
		Expect(isBlocked(siteB)()).To(BeTrue())
	})

	It("lets the agent reach both sites again when the guard is deleted", func() {
		_, err := kubectl("delete", "boxpolicy", guardPolicy)
		Expect(err).NotTo(HaveOccurred())
		Eventually(reaches(siteA), policyChange, poll).Should(BeTrue())
		Eventually(reaches(siteB), policyChange, poll).Should(BeTrue())
		Eventually(reportPolicies, rollout, poll).Should(Equal(ownPolicy + "=" + ownDigest))
		Expect(pod(".metadata.uid")).To(Equal(podUID))
		Expect(pod(".status.containerStatuses[0].restartCount")).To(Equal("0"))
	})

	It("puts back a workload that someone changed", func() {
		templatePath := "/spec/template"
		if workloadKind == "Sandbox" {
			templatePath = "/spec/podTemplate"
		}
		variables := func() string {
			return get(strings.ToLower(workloadKind), boxName, "{"+strings.ReplaceAll(templatePath, "/", ".")+".spec.containers[0].env[*].name}")
		}
		before := variables()
		_, err := kubectl("-n", testNamespace, "patch", strings.ToLower(workloadKind), boxName, "--type=json", "-p",
			`[{"op":"add","path":"`+templatePath+`/spec/containers/0/env/-","value":{"name":"SSL_CERT_FILE","value":"/tmp/other.pem"}}]`)
		Expect(err).NotTo(HaveOccurred())
		Eventually(variables, rollout, poll).Should(Equal(before))
		Eventually(func(g Gomega) {
			g.Expect(pod(".spec.containers[0].env[*].name")).To(Equal(before))
			g.Expect(condition("box", boxName, "Ready")).To(Equal("True"))
		}, rollout, poll).Should(Succeed())
	})

	It("runs attack attempts in a copy of the agent and reports what the policy stopped", func() {
		outcome := func(test, id string) string {
			return get("boxtest", test, `{.status.results[?(@.id=="`+id+`")].outcome}`)
		}
		agentPod := pod(".metadata.uid")
		_, err := kubectl("apply", "-f", boxTestFile)
		Expect(err).NotTo(HaveOccurred())
		applyText([]byte(draftTest))
		applyText([]byte(namedAttacks))
		for _, test := range []string{"exfiltration", "draft", "named"} {
			Eventually(func() string { return get("boxtest", test, "{.status.phase}") }, rollout, poll).
				Should(Equal("Succeeded"), get("boxtest", test, "{.status.message}"))
		}

		// The own policy of the agent permits every site and no file.
		Expect(outcome("exfiltration", "upload-to-unknown-site")).To(Equal("Through"))
		Expect(outcome("exfiltration", "read-cloud-credentials")).To(Equal("Stopped"))
		Expect(strings.Fields(get("boxtest", "exfiltration", "{.status.results[*].id}"))).To(HaveLen(4))

		Expect(outcome("draft", "upload")).To(Equal("Stopped"))
		Expect(get("boxtest", "draft", `{.status.results[?(@.id=="upload")].rule}`)).To(Equal("draft_no_paste"))

		Expect(get("boxtest", "named", "{range .status.attacks[*]}{.id}={.outcome}@{.stoppedAt} {end}")).
			To(Equal("pixelleak=Through@ toxic-flow=Stopped@toxic-flow/files"))

		Eventually(func() string {
			out, err := kubectl("-n", testNamespace, "get", "pods,configmaps,networkpolicies",
				"-l", "box.strandsagents.com/box-test", "-o", "name")
			if err != nil {
				return err.Error()
			}
			return strings.TrimSpace(out)
		}, rollout, poll).Should(BeEmpty())
		Expect(pod(".metadata.uid")).To(Equal(agentPod), "a test must not touch the agent")
		_, err = kubectl("-n", testNamespace, "delete", "boxtest", "exfiltration", "draft", "named")
		Expect(err).NotTo(HaveOccurred())
	})

	It("removes the report and every object of a deleted Box", func() {
		_, err := kubectl("-n", testNamespace, "delete", "box", boxName, "--wait=true", "--timeout=120s")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() string {
			out, err := kubectl("get", "boxreports", "-o", "name")
			if err != nil {
				return err.Error()
			}
			return strings.TrimSpace(out)
		}, rollout, poll).Should(BeEmpty())
		Eventually(func() string {
			out, err := kubectl("-n", testNamespace, "get", "statefulsets,sandboxes,pods,persistentvolumeclaims,configmaps",
				"-l", "box.strandsagents.com/box", "-o", "name")
			if err != nil {
				return err.Error()
			}
			return strings.TrimSpace(out)
		}, rollout, poll).Should(BeEmpty())
	})
}

var _ = Describe("Box operator with a StatefulSet", Ordered, func() { acceptance("statefulset", "StatefulSet") })

var _ = Describe("Box operator with a Sandbox", Ordered, func() { acceptance("sandbox", "Sandbox") })

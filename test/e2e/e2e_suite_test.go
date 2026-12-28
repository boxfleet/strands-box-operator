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
	"os/exec"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/strands-agents/box/operator/test/utils"
)

// imageTag lets two runs on one machine build their images under two names.
func imageTag() string {
	if tag := os.Getenv("E2E_IMAGE_TAG"); tag != "" {
		return tag
	}
	return "e2e"
}

var (
	managerImage = "example.com/box-operator:" + imageTag()
	runtimeImage = "example.com/box-runtime:" + imageTag()
)

const (
	releaseName      = "box-operator"
	releaseNamespace = "box-operator-system"

	agentSandboxManifest = "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v1.0.15/sandbox.yaml"
)

// kubeContext is the only context the suite uses. Every kubectl and helm call names it, so a
// test run cannot reach another cluster of the developer.
var kubeContext string

func kubectl(args ...string) (string, error) {
	return utils.Run(exec.Command("kubectl", append([]string{"--context", kubeContext}, args...)...))
}

func helm(args ...string) (string, error) {
	return utils.Run(exec.Command("helm", append([]string{"--kube-context", kubeContext}, args...)...))
}

func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "e2e suite")
}

var _ = BeforeSuite(func() {
	cluster := os.Getenv("KIND_CLUSTER")
	Expect(cluster).NotTo(BeEmpty(), "KIND_CLUSTER names the Kind cluster of the tests; use make test-e2e")
	kubeContext = "kind-" + cluster
	Expect(os.Setenv("KUBECTL_KUBERC", "false")).To(Succeed())

	By("checking that the context is a Kind cluster")
	server, err := kubectl("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
	Expect(err).NotTo(HaveOccurred())
	Expect(server).To(Or(HavePrefix("https://127.0.0.1:"), HavePrefix("https://localhost:")),
		"the context %s does not point at a local Kind cluster", kubeContext)

	By("building and loading the manager and runtime images")
	_, err = utils.Run(exec.Command("make", "docker-build", "IMG="+managerImage))
	Expect(err).NotTo(HaveOccurred())
	_, err = utils.Run(exec.Command("make", "docker-build-runtime", "RUNTIME_IMG="+runtimeImage))
	Expect(err).NotTo(HaveOccurred())
	Expect(utils.LoadImageToKindClusterWithName(managerImage)).To(Succeed())
	Expect(utils.LoadImageToKindClusterWithName(runtimeImage)).To(Succeed())

	By("installing Agent Sandbox, for the Boxes that run in a Sandbox")
	_, err = kubectl("apply", "--server-side", "--force-conflicts", "-f", agentSandboxManifest)
	Expect(err).NotTo(HaveOccurred())
	_, err = kubectl("-n", "agent-sandbox-system", "rollout", "status", "deployment/agent-sandbox-controller", "--timeout=180s")
	Expect(err).NotTo(HaveOccurred())
})

// installOperator installs or upgrades the chart with the given workload mode.
func installOperator(mode string) {
	repository, tag, _ := strings.Cut(managerImage, ":")
	_, err := helm("upgrade", "--install", releaseName, "dist/chart",
		"--namespace", releaseNamespace, "--create-namespace",
		"--set", "manager.image.repository="+repository,
		"--set", "manager.image.tag="+tag,
		"--set", "manager.env[0].name=BOX_RUNTIME_IMAGE",
		"--set", "manager.env[0].value="+runtimeImage,
		"--set", "manager.args={--leader-elect,--workload-mode="+mode+",--apparmor-profile=Unconfined}",
		"--wait", "--timeout", "180s")
	Expect(err).NotTo(HaveOccurred())
}

var _ = AfterSuite(func() {
	if kubeContext == "" {
		return
	}
	for _, args := range [][]string{
		{"delete", "namespace", testNamespace, "--ignore-not-found", "--timeout=120s"},
		{"delete", "boxpolicy", ownPolicy, guardPolicy, "--ignore-not-found"},
	} {
		if _, err := kubectl(args...); err != nil {
			_, _ = fmt.Fprintf(GinkgoWriter, "cleanup: %v\n", err)
		}
	}
	if _, err := helm("uninstall", releaseName, "--namespace", releaseNamespace, "--wait"); err != nil {
		_, _ = fmt.Fprintf(GinkgoWriter, "cleanup: %v\n", err)
	}
})

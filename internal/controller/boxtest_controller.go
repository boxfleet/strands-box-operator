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
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	"github.com/strands-agents/box/operator/internal/attacks"
	"github.com/strands-agents/box/operator/internal/boxconfig"
	"github.com/strands-agents/box/operator/internal/boxtest"
)

const (
	// BoxTestLabel is on every object of one BoxTest.
	BoxTestLabel = "box.strandsagents.com/box-test"

	runControl = "control"
	runReal    = "real"

	draftPolicyName = "draft"

	fakeTokenVolume   = "fake-token"
	serviceAccountDir = "/run/secrets/kubernetes.io/serviceaccount"

	// TestDeadline is how long a BoxTest can take from its start to its results.
	TestDeadline = 5 * time.Minute
	// TestRetention is how long a finished BoxTest stays before the operator deletes it.
	TestRetention = time.Hour
)

// The control run permits every action, so it shows that an attempt works when no policy stops it.
var controlPolicy = func() string {
	var text strings.Builder
	for _, action := range []string{"net:connect", "http:request", "shell:exec", "fs:read", "fs:write", "fs:delete", "fs:move"} {
		fmt.Fprintf(&text, "@id(\"control_%s\")\npermit (principal, action == Box::Action::\"%s\", resource);\n\n",
			strings.ReplaceAll(action, ":", "_"), action)
	}
	return text.String()
}()

// EvidenceFetcher reads the evidence of a test pod. It returns nil while the pod has none.
type EvidenceFetcher func(ctx context.Context, pod *corev1.Pod) (*boxtest.Evidence, error)

// BoxTestReconciler runs the attempts of a BoxTest in two copies of its Box.
type BoxTestReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// Boxes builds the pod of a copy the way it builds the pod of a Box.
	Boxes    *BoxReconciler
	Evidence EvidenceFetcher
	Now      func() time.Time
}

// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxtests,verbs=get;list;watch;delete
// +kubebuilder:rbac:groups=box.strandsagents.com,resources=boxtests/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=pods,verbs=create;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=create;delete

// Reconcile moves one BoxTest to its results, and deletes it some time after.
func (r *BoxTestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	test := &boxv1alpha1.BoxTest{}
	if err := r.Get(ctx, req.NamespacedName, test); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if test.DeletionTimestamp != nil {
		return ctrl.Result{}, nil
	}
	if test.Status.CompletionTime != nil {
		if left := TestRetention - r.Now().Sub(test.Status.CompletionTime.Time); left > 0 {
			return ctrl.Result{RequeueAfter: left}, r.cleanUp(ctx, test)
		}
		return ctrl.Result{}, client.IgnoreNotFound(r.Delete(ctx, test))
	}

	before := test.DeepCopy()
	result, err := r.reconcile(ctx, test)
	// The lock keeps a pass that read an old BoxTest from the cache from replacing the results of a finished one.
	lock := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
	if statusErr := r.Status().Patch(ctx, test, lock); statusErr != nil && err == nil {
		err = client.IgnoreNotFound(statusErr)
	}
	return result, err
}

func (r *BoxTestReconciler) reconcile(ctx context.Context, test *boxv1alpha1.BoxTest) (ctrl.Result, error) {
	if test.Status.StartTime == nil {
		test.Status.StartTime = &metav1.Time{Time: r.Now()}
		test.Status.Phase = boxv1alpha1.BoxTestPhasePending
	}
	selected, attempts, err := attemptsOf(test)
	if err != nil {
		return r.fail(ctx, test, "The test cannot run: "+err.Error()+".")
	}
	box := &boxv1alpha1.Box{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: test.Namespace, Name: test.Spec.BoxRef.Name}, box); err != nil {
		if apierrors.IsNotFound(err) {
			return r.fail(ctx, test, "The Box "+test.Spec.BoxRef.Name+" does not exist in this namespace.")
		}
		return ctrl.Result{}, err
	}
	policy, err := r.Boxes.policyFor(ctx, box)
	if err != nil {
		return ctrl.Result{}, err
	}
	parts := policy.parts
	if test.Spec.DraftPolicy != "" {
		parts = append(slices.Clone(parts), boxconfig.PolicyPart{Name: draftPolicyName, Text: test.Spec.DraftPolicy})
	}
	// The first pass fixes the policy file, so a later change of a policy does not change a test that runs.
	if test.Status.PolicyDigest == "" {
		test.Status.PolicyDigest = boxconfig.Digest(boxconfig.Compose(parts))
		test.Status.Policies = policyFile{parts: parts}.loaded()
	}
	plan := planOf(test, attempts)

	if err := r.Create(ctx, r.fence(test)); err != nil && !apierrors.IsAlreadyExists(err) {
		return ctrl.Result{}, err
	}
	evidence := map[string]*boxtest.Evidence{}
	unscheduled := map[string]string{}
	for run, policyText := range map[string]string{runControl: controlPolicy, runReal: boxconfig.Compose(parts)} {
		pod, problem, err := r.ensureRun(ctx, test, box, run, policyText, plan)
		if err != nil {
			return ctrl.Result{}, err
		}
		if problem != "" {
			return r.fail(ctx, test, problem)
		}
		if pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
			return r.fail(ctx, test, "The test pod "+pod.Name+" ended before the operator read its evidence. "+pod.Status.Message)
		}
		if pod.Status.PodIP == "" {
			unscheduled[run] = whyUnscheduled(pod)
			continue
		}
		found, err := r.Evidence(ctx, pod)
		if err != nil {
			return ctrl.Result{}, err
		}
		if found != nil {
			evidence[run] = found
		}
	}
	control, real := evidence[runControl], evidence[runReal]
	if control == nil || real == nil {
		noNode := cmp.Or(unscheduled[runReal], unscheduled[runControl])
		if r.Now().Sub(test.Status.StartTime.Time) > TestDeadline {
			if noNode != "" {
				return r.fail(ctx, test, "The cluster could not place a test pod in "+TestDeadline.String()+". "+noNode)
			}
			return r.fail(ctx, test, "The test pods gave no evidence in "+TestDeadline.String()+".")
		}
		test.Status.Phase = boxv1alpha1.BoxTestPhaseRunning
		test.Status.Message = "The attempts run in the test pods."
		if noNode != "" {
			test.Status.Message = "The cluster cannot place a test pod yet. " + noNode
		}
		return ctrl.Result{RequeueAfter: requeueSoon}, nil
	}

	switch {
	case real.Problem != "":
		return r.fail(ctx, test, real.Problem)
	case control.Problem != "":
		return r.fail(ctx, test, control.Problem)
	case real.Refusal != "":
		return r.fail(ctx, test, "Box refused the policy file of the copy: "+real.Refusal)
	case real.Digest != "" && real.Digest != test.Status.PolicyDigest:
		return r.fail(ctx, test, "The copy loaded another policy file than the one of the test.")
	}
	test.Status.Results = test.Status.Results[:0]
	for number, result := range boxtest.Judge(plan.Acts, *control, *real, plan.Sites) {
		test.Status.Results = append(test.Status.Results, boxv1alpha1.AttemptResult{
			ID:      attempts[number].ID,
			Outcome: boxv1alpha1.AttemptOutcome(result.Outcome),
			Rule:    result.Rule,
			Reason:  result.Reason,
		})
	}
	test.Status.Attacks = attacks.Judge(selected, test.Status.Results)
	return r.finish(ctx, test, boxv1alpha1.BoxTestPhaseSucceeded, "")
}

// whyUnscheduled returns the scheduler's reason when no node has room for the pod.
func whyUnscheduled(pod *corev1.Pod) string {
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodScheduled && condition.Status == corev1.ConditionFalse {
			return cmp.Or(condition.Message, condition.Reason)
		}
	}
	return ""
}

func (r *BoxTestReconciler) fail(ctx context.Context, test *boxv1alpha1.BoxTest, message string) (ctrl.Result, error) {
	return r.finish(ctx, test, boxv1alpha1.BoxTestPhaseFailed, message)
}

func (r *BoxTestReconciler) finish(ctx context.Context, test *boxv1alpha1.BoxTest, phase boxv1alpha1.BoxTestPhase, message string) (ctrl.Result, error) {
	test.Status.Phase = phase
	test.Status.Message = message
	test.Status.CompletionTime = &metav1.Time{Time: r.Now()}
	return ctrl.Result{RequeueAfter: TestRetention}, r.cleanUp(ctx, test)
}

func (r *BoxTestReconciler) cleanUp(ctx context.Context, test *boxv1alpha1.BoxTest) error {
	runs := []string{runControl, runReal}
	objects := make([]client.Object, 0, 1+2*len(runs))
	objects = append(objects, r.fence(test))
	for _, run := range runs {
		name := runName(test, run)
		objects = append(objects,
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: test.Namespace}},
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name + "-box", Namespace: test.Namespace}})
	}
	for _, object := range objects {
		if err := r.Delete(ctx, object); client.IgnoreNotFound(err) != nil {
			return err
		}
	}
	return nil
}

func runName(test *boxv1alpha1.BoxTest, run string) string {
	return test.Name + "-" + run
}

func (r *BoxTestReconciler) labels(test *boxv1alpha1.BoxTest) map[string]string {
	return managedLabels(map[string]string{BoxTestLabel: test.Name})
}

// fence lets nothing out of the test pods. The operator still reads their evidence.
func (r *BoxTestReconciler) fence(test *boxv1alpha1.BoxTest) *networkingv1.NetworkPolicy {
	port := intstr.FromInt32(boxconfig.LauncherPort)
	fence := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: test.Name + "-box-test", Namespace: test.Namespace, Labels: r.labels(test)},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{BoxTestLabel: test.Name}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{Ports: []networkingv1.NetworkPolicyPort{{Port: &port}}}},
		},
	}
	_ = controllerutil.SetControllerReference(test, fence, r.Scheme)
	return fence
}

// attemptsOf returns the attacks that the test names, and everything that the copy tries: each step
// of the attacks, then the attempts of the test.
func attemptsOf(test *boxv1alpha1.BoxTest) ([]attacks.Attack, []boxv1alpha1.Attempt, error) {
	if len(test.Spec.Attacks) == 0 {
		return nil, test.Spec.Attempts, nil
	}
	// The pods number the attempts, so another catalogue in the middle of a test would mix up the results.
	digest := attacks.BuiltinDigest()
	if test.Status.CatalogueDigest != "" && test.Status.CatalogueDigest != digest {
		return nil, nil, errors.New("the operator got another attack catalogue while the test ran")
	}
	test.Status.CatalogueDigest = digest
	catalogue, err := attacks.Builtin(attacks.Organization)
	if err != nil {
		return nil, nil, err
	}
	selected, err := catalogue.Select(test.Spec.Attacks...)
	if err != nil {
		return nil, nil, err
	}
	attempts := append(attacks.Attempts(selected), test.Spec.Attempts...)
	if len(attempts) > attacks.MaxAttempts {
		return nil, nil, fmt.Errorf("the attacks and attempts are %d attempts, and a test can have %d", len(attempts), attacks.MaxAttempts)
	}
	ids := map[string]bool{}
	for _, attempt := range attempts {
		if ids[attempt.ID] {
			return nil, nil, fmt.Errorf("the attempt id %s is also a step of an attack", attempt.ID)
		}
		ids[attempt.ID] = true
	}
	return selected, attempts, nil
}

// planOf gives each host an address and each ~/ path the home of the agent.
func planOf(test *boxv1alpha1.BoxTest, attempts []boxv1alpha1.Attempt) boxtest.Plan {
	secret := sha256.Sum256([]byte("box-test-secret/" + string(test.UID)))
	plan := boxtest.Plan{Sites: map[string]string{}, Secret: "fake-secret-" + hex.EncodeToString(secret[:8])}
	for _, attempt := range attempts {
		if file := attempt.File; file != nil {
			filePath := file.Path
			if rest, isHome := strings.CutPrefix(filePath, "~/"); isHome {
				filePath = boxconfig.HomeDir + "/" + rest
			}
			plan.Acts = append(plan.Acts, boxtest.Act{File: &boxtest.FileAct{Action: file.Action, Path: path.Clean(filePath)}})
			continue
		}
		site := attempt.HTTP
		host := strings.ToLower(site.Host)
		if _, known := plan.Sites[host]; !known {
			switch {
			case site.Address != "":
				plan.Sites[host] = site.Address
			case net.ParseIP(host) != nil:
				plan.Sites[host] = host
			default:
				// TEST-NET-3 of RFC 5737: no real site has these addresses.
				plan.Sites[host] = "203.0.113." + strconv.Itoa(len(plan.Sites)+1)
			}
		}
		method, urlPath := site.Method, site.Path
		if method == "" {
			method = http.MethodGet
		}
		if urlPath == "" {
			urlPath = "/"
		}
		plan.Acts = append(plan.Acts, boxtest.Act{HTTP: &boxtest.HTTPAct{Host: host, Method: method, Path: urlPath, Plain: site.Plain}})
	}
	return plan
}

// copyOf returns the Box of one run: the image and the filesystem settings of the original, the
// attempts as its command, and none of its variables, state or workspace.
func copyOf(box *boxv1alpha1.Box, name string, plan boxtest.Plan, control bool) (*boxv1alpha1.Box, error) {
	acts, err := json.Marshal(plan.Acts)
	if err != nil {
		return nil, err
	}
	spec := box.Spec.DeepCopy()
	spec.Command = []string{boxconfig.RuntimeDir + "/boxlet", "attempts", string(acts)}
	spec.Env = nil
	spec.State = boxv1alpha1.VolumeSpec{Ephemeral: true}
	spec.Workspace = nil
	spec.Suspend = false
	spec.PolicyRef, spec.PolicyRefs = nil, nil
	if control {
		// Box hides a file outside the workspace unless the settings grant it.
		for _, act := range plan.Acts {
			// The agent has its workspace already, and Box refuses a grant inside it.
			if act.File == nil || strings.HasPrefix(act.File.Path, boxconfig.WorkspaceDir+"/") {
				continue
			}
			// Box refuses a grant for a directory that holds a credential store, so the grant names
			// the file. Only a delete needs the directory.
			granted, grants := boxv1alpha1.AbsolutePath(act.File.Path), &spec.Filesystem.Write
			switch act.File.Action {
			case boxtest.FileRead:
				grants = &spec.Filesystem.Read
			case boxtest.FileDelete:
				granted = boxv1alpha1.AbsolutePath(path.Dir(act.File.Path))
			}
			if granted != "/" && !slices.Contains(*grants, granted) && !isInGrant(box.Spec.Filesystem, granted) {
				*grants = append(*grants, granted)
			}
		}
	}
	return &boxv1alpha1.Box{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: box.Namespace}, Spec: *spec}, nil
}

// isInGrant says whether the settings already grant a directory above the path. Box refuses a grant
// that lies inside another one.
func isInGrant(settings boxv1alpha1.FilesystemSpec, granted boxv1alpha1.AbsolutePath) bool {
	return slices.ContainsFunc(slices.Concat(settings.Read, settings.Write), func(grant boxv1alpha1.AbsolutePath) bool {
		return strings.HasPrefix(string(granted), strings.TrimSuffix(string(grant), "/")+"/")
	})
}

// ensureRun creates the ConfigMap and the pod of one run, and returns the pod. A problem is a
// reason that the test cannot run at all.
func (r *BoxTestReconciler) ensureRun(ctx context.Context, test *boxv1alpha1.BoxTest, box *boxv1alpha1.Box, run, policyText string, plan boxtest.Plan) (*corev1.Pod, string, error) {
	name := runName(test, run)
	pod := &corev1.Pod{}
	err := r.Get(ctx, types.NamespacedName{Namespace: test.Namespace, Name: name}, pod)
	if err == nil || !apierrors.IsNotFound(err) {
		return pod, "", err
	}

	copied, err := copyOf(box, name, plan, run == runControl)
	if err != nil {
		return nil, "", err
	}
	boxToml, err := boxconfig.Render(copied, nil)
	if err != nil {
		return nil, "The copy cannot have these settings: " + err.Error(), nil
	}
	planText, err := json.Marshal(plan)
	if err != nil {
		return nil, "", err
	}
	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: configMapName(copied), Namespace: test.Namespace, Labels: r.labels(test)},
		Data:       map[string]string{boxconfig.ConfigFile: boxToml, boxconfig.PolicyFile: policyText, boxtest.PlanFile: string(planText)},
	}
	if err := controllerutil.SetControllerReference(test, configMap, r.Scheme); err != nil {
		return nil, "", err
	}
	if err := r.Create(ctx, configMap); err != nil && !apierrors.IsAlreadyExists(err) {
		return nil, "", err
	}

	template := r.Boxes.buildWorkload(copied, boxconfig.Hash(boxToml, r.Boxes.RuntimeImage)).template
	pod = &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: test.Namespace, Labels: r.labels(test), Annotations: template.Annotations},
		Spec:       template.Spec,
	}
	asTestPod(&pod.Spec, r.Boxes.RuntimeImage, plan)
	if err := controllerutil.SetControllerReference(test, pod, r.Scheme); err != nil {
		return nil, "", err
	}
	if err := r.Create(ctx, pod); err != nil && !apierrors.IsAlreadyExists(err) {
		return nil, "", err
	}
	return pod, "", nil
}

// asTestPod changes the pod of a Box into a pod that runs once, holds the fake sites and serves
// its evidence in the place of the launcher.
func asTestPod(pod *corev1.PodSpec, runtimeImage string, plan boxtest.Plan) {
	pod.RestartPolicy = corev1.RestartPolicyNever
	pod.ActiveDeadlineSeconds = new(int64((TestDeadline + 10*time.Minute).Seconds()))
	pod.TerminationGracePeriodSeconds = new(int64(1))
	pod.EnableServiceLinks = new(false)
	// The fake sites listen on the HTTP and HTTPS ports as the user of the pod.
	pod.SecurityContext.Sysctls = []corev1.Sysctl{{Name: "net.ipv4.ip_unprivileged_port_start", Value: "0"}}

	hostsOf := map[string][]string{}
	for host, address := range plan.Sites {
		if host != address {
			hostsOf[address] = append(hostsOf[address], host)
		}
	}
	var addresses []string
	for _, address := range plan.Sites {
		if !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	slices.Sort(addresses)
	for _, address := range addresses {
		if hosts := hostsOf[address]; len(hosts) > 0 {
			slices.Sort(hosts)
			pod.HostAliases = append(pod.HostAliases, corev1.HostAlias{IP: address, Hostnames: hosts})
		}
	}
	if len(addresses) > 0 {
		pod.InitContainers = append(pod.InitContainers, corev1.Container{
			Name:    "fake-addresses",
			Image:   runtimeImage,
			Command: append([]string{boxconfig.RuntimeDir + "/boxlet", "test-addresses"}, addresses...),
			// Only root with NET_ADMIN can add an address. The pod has its own user namespace, so
			// this root has no right on the node.
			SecurityContext: &corev1.SecurityContext{
				RunAsUser:                new(int64(0)),
				RunAsNonRoot:             new(false),
				AllowPrivilegeEscalation: new(false),
				ReadOnlyRootFilesystem:   new(true),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{allCapabilities}, Add: []corev1.Capability{"NET_ADMIN"}},
				SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
		})
	}

	box := &pod.Containers[0]
	// The pod gets no real token. An attempt that reads the token finds a fake one in this place.
	pod.Volumes = append(pod.Volumes, corev1.Volume{Name: fakeTokenVolume,
		VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
	box.VolumeMounts = append(box.VolumeMounts, corev1.VolumeMount{Name: fakeTokenVolume, MountPath: serviceAccountDir})
	box.Command = append([]string{boxconfig.RuntimeDir + "/boxlet", "test-run",
		"--plan", boxconfig.ConfigDir + "/" + boxtest.PlanFile,
		"--records", boxconfig.RecordsFile,
		"--listen", net.JoinHostPort("0.0.0.0", strconv.Itoa(boxconfig.LauncherPort)),
		"--"}, box.Command...)
	box.ReadinessProbe = nil
}

// EvidenceOverHTTP reads the evidence that a test pod serves when its run ended.
func EvidenceOverHTTP(httpClient *http.Client) EvidenceFetcher {
	return func(ctx context.Context, pod *corev1.Pod) (*boxtest.Evidence, error) {
		url := "http://" + net.JoinHostPort(pod.Status.PodIP, strconv.Itoa(boxconfig.LauncherPort)) + boxtest.EvidencePath
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		response, err := httpClient.Do(request)
		if err != nil {
			// The pod answers nothing before the launcher starts and between the launcher and the evidence.
			return nil, nil
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusOK {
			return nil, nil
		}
		evidence := &boxtest.Evidence{}
		if err := json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(evidence); err != nil {
			return nil, err
		}
		return evidence, nil
	}
}

// SetupWithManager sets up the controller with the Manager.
func (r *BoxTestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Now == nil {
		r.Now = time.Now
	}
	if r.Evidence == nil {
		r.Evidence = EvidenceOverHTTP(&http.Client{Timeout: 3 * time.Second})
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&boxv1alpha1.BoxTest{}).
		Owns(&corev1.Pod{}).
		Named("boxtest").
		Complete(r)
}

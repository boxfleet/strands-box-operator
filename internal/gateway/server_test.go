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

package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
	"github.com/strands-agents/box/operator/internal/boxconfig"
	"github.com/strands-agents/box/operator/internal/controller"
)

const (
	boxesPath  = "/api/v1/namespaces/team-a/boxes"
	namespace  = "team-a"
	goodToken  = "good"
	policyText = "permit(principal, action, resource);\n"
	boxYAML    = `apiVersion: box.strandsagents.com/v1alpha1
kind: Box
metadata:
  name: agent-a
  namespace: somewhere-else
spec:
  image: amazonlinux:2023
  policyRef:
    name: shared
  command: ["/usr/bin/sleep", "60"]
`
)

type fakeSession struct {
	client.Client
	logs string
	// verbs are what the cluster lets the caller do with the Fleet policy.
	verbs []string
	// unknown makes the cluster answer that it does not know the token.
	unknown bool
}

func (s fakeSession) Can(_ context.Context, verb, _, _, _ string) (bool, error) {
	if s.unknown {
		return false, apierrors.NewUnauthorized("the token is not known")
	}
	return slices.Contains(s.verbs, verb), nil
}

func (s fakeSession) WhoAmI(context.Context) (string, error) {
	return "system:serviceaccount:team-a:dev", nil
}

func (s fakeSession) PodLogs(_ context.Context, podNamespace, pod, container string, _ int64) (string, error) {
	return podNamespace + "/" + pod + "/" + container + ": " + s.logs, nil
}

// gatewayFor serves objects to goodToken. Every other token gets the cluster's "forbidden" answer.
func gatewayFor(t *testing.T, objects ...client.Object) *httptest.Server {
	t.Helper()
	build := func() *fake.ClientBuilder {
		return fake.NewClientBuilder().WithScheme(Scheme()).WithObjects(objects...).
			WithIndex(&corev1.Event{}, "involvedObject.name", func(o client.Object) []string {
				return []string{o.(*corev1.Event).InvolvedObject.Name}
			})
	}
	allowed := build().Build()
	denied := build().WithInterceptorFuncs(interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "boxes"}, "", nil)
		},
	}).Build()
	server := httptest.NewServer(Handler(func(token string) (Session, error) {
		if token == goodToken {
			return fakeSession{Client: allowed, logs: "STEP delete REFUSED"}, nil
		}
		return fakeSession{Client: denied}, nil
	}, nil))
	t.Cleanup(server.Close)
	return server
}

func request(t *testing.T, server *httptest.Server, method, path, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	text, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(text)
}

func expect(t *testing.T, gotCode int, gotBody string, wantCode int) {
	t.Helper()
	if gotCode != wantCode {
		t.Fatalf("status %d, want %d: %s", gotCode, wantCode, gotBody)
	}
}

func TestEveryAPICallNeedsAToken(t *testing.T) {
	server := gatewayFor(t)
	for _, path := range []string{"/api/v1/whoami", "/api/v1/namespaces", boxesPath} {
		code, body := request(t, server, http.MethodGet, path, "", "")
		expect(t, code, body, http.StatusUnauthorized)
	}
	code, body := request(t, server, http.MethodGet, "/healthz", "", "")
	expect(t, code, body, http.StatusOK)
}

func TestTheClusterDecidesWhatATokenCanDo(t *testing.T) {
	server := gatewayFor(t)
	code, body := request(t, server, http.MethodGet, boxesPath, "other", "")
	expect(t, code, body, http.StatusForbidden)
	code, body = request(t, server, http.MethodGet, boxesPath, goodToken, "")
	expect(t, code, body, http.StatusOK)
}

func TestABoxLivesThroughTheAPI(t *testing.T) {
	server := gatewayFor(t)
	boxes := boxesPath

	code, body := request(t, server, http.MethodPost, boxes, goodToken, boxYAML)
	expect(t, code, body, http.StatusCreated)
	var created boxv1alpha1.Box
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	if created.Namespace != namespace {
		t.Fatalf("the Box is in %q: the namespace must come from the path", created.Namespace)
	}

	code, body = request(t, server, http.MethodGet, boxes+"/agent-a?format=yaml", goodToken, "")
	expect(t, code, body, http.StatusOK)
	if !strings.Contains(body, "kind: Box") || strings.Contains(body, "status:") {
		t.Fatalf("the editable text is not a clean Box:\n%s", body)
	}

	edited := strings.Replace(body, "amazonlinux:2023", "amazonlinux:2", 1)
	code, body = request(t, server, http.MethodPut, boxes+"/agent-a", goodToken, edited)
	expect(t, code, body, http.StatusOK)

	code, body = request(t, server, http.MethodPatch, boxes+"/agent-a", goodToken, `{"spec":{"suspend":true}}`)
	expect(t, code, body, http.StatusOK)

	code, body = request(t, server, http.MethodGet, boxes+"/agent-a", goodToken, "")
	expect(t, code, body, http.StatusOK)
	var stored boxv1alpha1.Box
	if err := json.Unmarshal([]byte(body), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Spec.Image != "amazonlinux:2" || !stored.Spec.Suspend {
		t.Fatalf("the Box did not keep the edit and the suspend: %+v", stored.Spec)
	}

	code, body = request(t, server, http.MethodDelete, boxes+"/agent-a", goodToken, "")
	expect(t, code, body, http.StatusNoContent)
	code, body = request(t, server, http.MethodGet, boxes+"/agent-a", goodToken, "")
	expect(t, code, body, http.StatusNotFound)
}

func TestAnAgentWithReplicasLivesThroughTheAPI(t *testing.T) {
	server := gatewayFor(t)
	const sets = "/api/v1/namespaces/team-a/sets"
	const setYAML = `apiVersion: box.strandsagents.com/v1alpha1
kind: BoxSet
metadata:
  name: web
spec:
  replicas: 3
  template:
    image: amazonlinux:2023
    policyRef:
      name: shared
    command: ["/usr/bin/sleep", "60"]
`
	code, body := request(t, server, http.MethodPost, sets, goodToken, setYAML)
	expect(t, code, body, http.StatusCreated)

	code, body = request(t, server, http.MethodPatch, sets+"/web", goodToken, `{"spec":{"replicas":5}}`)
	expect(t, code, body, http.StatusOK)

	code, body = request(t, server, http.MethodGet, sets, goodToken, "")
	expect(t, code, body, http.StatusOK)
	var stored boxv1alpha1.BoxSetList
	if err := json.Unmarshal([]byte(body), &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.Items) != 1 || stored.Items[0].Namespace != namespace || *stored.Items[0].Spec.Replicas != 5 {
		t.Fatalf("the set did not keep its namespace and its 5 replicas: %+v", stored.Items)
	}

	code, body = request(t, server, http.MethodDelete, sets+"/web", goodToken, "")
	expect(t, code, body, http.StatusNoContent)
}

func TestABadBodyIsRefused(t *testing.T) {
	server := gatewayFor(t)
	boxes := boxesPath
	for name, body := range map[string]string{
		"an unknown field": strings.Replace(boxYAML, "image:", "imagee:", 1),
		"not an object":    "- a\n- b\n",
	} {
		code, text := request(t, server, http.MethodPost, boxes, goodToken, body)
		if code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400: %s", name, code, text)
		}
	}
	code, text := request(t, server, http.MethodPut, boxes+"/agent-b", goodToken, boxYAML)
	expect(t, code, text, http.StatusBadRequest)
	code, text = request(t, server, http.MethodGet, "/api/v1/namespaces/team-a/secrets", goodToken, "")
	expect(t, code, text, http.StatusNotFound)
	code, text = request(t, server, http.MethodDelete, "/api/v1/reports/team-a.agent-a", goodToken, "")
	expect(t, code, text, http.StatusMethodNotAllowed)
}

func TestABoxShowsItsLogsAndEvents(t *testing.T) {
	event := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "agent-a-0.1", Namespace: namespace},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "agent-a-0"},
		Type:           corev1.EventTypeWarning, Reason: "BackOff", Message: "the container restarts",
	}
	other := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "agent-b-0.1", Namespace: namespace},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "agent-b-0"},
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-a-0", Namespace: namespace,
		Labels: map[string]string{controller.BoxLabel: "agent-a"}}}
	server := gatewayFor(t, event, other, pod)
	box := "/api/v1/namespaces/team-a/boxes/agent-a"

	code, body := request(t, server, http.MethodGet, box+"/logs?tail=10", goodToken, "")
	expect(t, code, body, http.StatusOK)
	if body != "team-a/agent-a-0/box: STEP delete REFUSED" {
		t.Fatalf("logs from the wrong place: %q", body)
	}
	code, body = request(t, server, http.MethodGet, box+"/logs?tail=0", goodToken, "")
	expect(t, code, body, http.StatusBadRequest)

	code, body = request(t, server, http.MethodGet, box+"/events", goodToken, "")
	expect(t, code, body, http.StatusOK)
	var events struct{ Items []Event }
	if err := json.Unmarshal([]byte(body), &events); err != nil {
		t.Fatal(err)
	}
	if len(events.Items) != 1 || events.Items[0].Reason != "BackOff" || events.Items[0].Object != "Pod/agent-a-0" {
		t.Fatalf("events of the wrong Box: %+v", events.Items)
	}
}

func TestPoliciesAndReportsAreClusterWide(t *testing.T) {
	report := &boxv1alpha1.BoxReport{
		ObjectMeta: metav1.ObjectMeta{Name: "team-a.agent-a"},
		Spec: boxv1alpha1.BoxReportSpec{
			Box:          boxv1alpha1.BoxReference{Namespace: namespace, Name: "agent-a"},
			LoadedDigest: boxconfig.Digest(policyText),
			Policies:     []boxv1alpha1.LoadedPolicy{{Name: "shared", Digest: boxconfig.Digest(policyText)}},
		},
	}
	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "agent-a-box", Namespace: namespace},
		Data:       map[string]string{boxconfig.PolicyFile: policyText},
	}
	server := gatewayFor(t, report, configMap)

	guard := "apiVersion: box.strandsagents.com/v1alpha1\nkind: BoxPolicy\nmetadata:\n  name: guard\n  namespace: ignored\n" +
		"spec:\n  policy: forbid(principal, action, resource);\n  namespaceSelector: {}\n"
	code, body := request(t, server, http.MethodPost, "/api/v1/policies", goodToken, guard)
	expect(t, code, body, http.StatusCreated)
	var created boxv1alpha2.BoxPolicy
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	if created.Namespace != "" || created.Spec.NamespaceSelector == nil {
		t.Fatalf("the policy is not a cluster-wide guard: %+v", created)
	}
	code, body = request(t, server, http.MethodGet, "/api/v1/policies", goodToken, "")
	expect(t, code, body, http.StatusOK)
	if !strings.Contains(body, `"name":"guard"`) {
		t.Fatalf("the list does not hold the guard: %s", body)
	}
	code, body = request(t, server, http.MethodDelete, "/api/v1/policies/guard", goodToken, "")
	expect(t, code, body, http.StatusNoContent)

	code, body = request(t, server, http.MethodGet, "/api/v1/reports/team-a.agent-a", goodToken, "")
	expect(t, code, body, http.StatusOK)
	if !strings.Contains(body, boxconfig.Digest(policyText)) {
		t.Fatalf("the report does not hold the digest: %s", body)
	}

	code, body = request(t, server, http.MethodGet, "/api/v1/namespaces/team-a/boxes/agent-a/policy", goodToken, "")
	expect(t, code, body, http.StatusOK)
	var file PolicyFile
	if err := json.Unmarshal([]byte(body), &file); err != nil {
		t.Fatal(err)
	}
	if file.Text != policyText || file.Digest != boxconfig.Digest(policyText) {
		t.Fatalf("the policy file is not the one the operator wrote: %+v", file)
	}
}

func TestTheFixedMapperNamesTheRealResources(t *testing.T) {
	session, err := NewFactory(&rest.Config{Host: "https://127.0.0.1:1"})("token")
	if err != nil {
		t.Fatal(err)
	}
	for kind, resource := range map[string]string{"Box": "boxes", "BoxSet": "boxsets", "BoxPolicy": "boxpolicies", "BoxReport": "boxreports"} {
		version := boxv1alpha1.GroupVersion.Version
		if kind == "BoxPolicy" {
			version = boxv1alpha2.GroupVersion.Version
		}
		mapping, err := session.RESTMapper().RESTMapping(boxv1alpha1.GroupVersion.WithKind(kind).GroupKind(), version)
		if err != nil {
			t.Fatal(err)
		}
		if mapping.Resource.Resource != resource {
			t.Errorf("%s maps to %q, want %q", kind, mapping.Resource.Resource, resource)
		}
	}
}

func TestTheConsoleIsServedWithAStrictContentPolicy(t *testing.T) {
	server := gatewayFor(t)
	response, err := server.Client().Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	page, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || !strings.Contains(string(page), "Strands Box") {
		t.Fatalf("the console did not load: %d", response.StatusCode)
	}
	if policy := response.Header.Get("Content-Security-Policy"); !strings.HasPrefix(policy, "default-src 'self'") {
		t.Fatalf("content policy %q", policy)
	}
	for _, file := range []string{"/app.js", "/style.css"} {
		code, _ := request(t, server, http.MethodGet, file, "", "")
		if code != http.StatusOK {
			t.Errorf("%s: status %d", file, code)
		}
	}
}

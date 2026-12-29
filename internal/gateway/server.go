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

// Package gateway is the control plane in front of the operator: one HTTP API and a web console for Boxes and
// their policies. It holds no credential and no state. Each request runs with the caller's own Kubernetes
// token, so the cluster's RBAC decides what the caller can do.
package gateway

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/yaml"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
	"github.com/strands-agents/box/operator/internal/boxconfig"
	"github.com/strands-agents/box/operator/internal/controller"
)

const (
	maxBodyBytes = 1 << 20
	maxLogBytes  = 4 << 20
	defaultTail  = 200
	maxTail      = 5000

	boxContainer = "box"
	yamlType     = "application/yaml"
)

//go:embed ui
var uiFiles embed.FS

type resource struct {
	object func() client.Object
	list   func() client.ObjectList
}

var (
	boxes = resource{
		object: func() client.Object { return &boxv1alpha1.Box{} },
		list:   func() client.ObjectList { return &boxv1alpha1.BoxList{} },
	}
	sets = resource{
		object: func() client.Object { return &boxv1alpha1.BoxSet{} },
		list:   func() client.ObjectList { return &boxv1alpha1.BoxSetList{} },
	}
	policies = resource{
		object: func() client.Object { return &boxv1alpha2.BoxPolicy{} },
		list:   func() client.ObjectList { return &boxv1alpha2.BoxPolicyList{} },
	}
	reports = resource{
		object: func() client.Object { return &boxv1alpha1.BoxReport{} },
		list:   func() client.ObjectList { return &boxv1alpha1.BoxReportList{} },
	}
)

// Event is one cluster event of a Box or of its pod.
type Event struct {
	Type    string    `json:"type"`
	Reason  string    `json:"reason"`
	Message string    `json:"message"`
	Object  string    `json:"object"`
	Count   int32     `json:"count"`
	Time    time.Time `json:"time"`
}

// PolicyFile is the policy file the operator wrote for a Box: its own policy, then the guards.
type PolicyFile struct {
	Text   string `json:"text"`
	Digest string `json:"digest"`
}

// Handler returns the gateway's API and console. With a Fleet, it also serves that hub under /fleet/.
func Handler(open Factory, fleet *Fleet) http.Handler {
	s := &server{open: open, fleet: fleet}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /api/v1/whoami", s.with(s.whoAmI))
	mux.HandleFunc("GET /api/v1/namespaces", s.with(s.namespaces))
	const box = "/api/v1/namespaces/{namespace}/boxes"
	mux.HandleFunc("GET "+box, s.on(boxes, s.list))
	mux.HandleFunc("POST "+box, s.on(boxes, s.create))
	mux.HandleFunc("GET "+box+"/{name}", s.on(boxes, s.get))
	mux.HandleFunc("PUT "+box+"/{name}", s.on(boxes, s.replace))
	mux.HandleFunc("PATCH "+box+"/{name}", s.on(boxes, s.patch))
	mux.HandleFunc("DELETE "+box+"/{name}", s.on(boxes, s.remove))
	mux.HandleFunc("GET "+box+"/{name}/logs", s.with(s.logs))
	mux.HandleFunc("GET "+box+"/{name}/events", s.with(s.events))
	mux.HandleFunc("GET "+box+"/{name}/policy", s.with(s.policyFile))
	mux.HandleFunc("GET /api/v1/boxes", s.on(boxes, s.list))
	const set = "/api/v1/namespaces/{namespace}/sets"
	mux.HandleFunc("GET "+set, s.on(sets, s.list))
	mux.HandleFunc("POST "+set, s.on(sets, s.create))
	mux.HandleFunc("GET "+set+"/{name}", s.on(sets, s.get))
	mux.HandleFunc("PUT "+set+"/{name}", s.on(sets, s.replace))
	mux.HandleFunc("PATCH "+set+"/{name}", s.on(sets, s.patch))
	mux.HandleFunc("DELETE "+set+"/{name}", s.on(sets, s.remove))
	mux.HandleFunc("GET /api/v1/sets", s.on(sets, s.list))
	mux.HandleFunc("GET /api/v1/policies", s.on(policies, s.list))
	mux.HandleFunc("POST /api/v1/policies", s.on(policies, s.create))
	mux.HandleFunc("GET /api/v1/policies/{name}", s.on(policies, s.get))
	mux.HandleFunc("PUT /api/v1/policies/{name}", s.on(policies, s.replace))
	mux.HandleFunc("PATCH /api/v1/policies/{name}", s.on(policies, s.patch))
	mux.HandleFunc("DELETE /api/v1/policies/{name}", s.on(policies, s.remove))
	mux.HandleFunc("GET /api/v1/reports", s.on(reports, s.list))
	mux.HandleFunc("GET /api/v1/reports/{name}", s.on(reports, s.get))
	mux.HandleFunc("PUT /api/v1/session", s.with(s.startSession))
	mux.HandleFunc("DELETE /api/v1/session", endSession)
	if fleet != nil {
		gate := newFleetGate(*fleet, open)
		mux.Handle("GET "+fleetPrefix+"/", gate)
		mux.Handle("POST "+fleetPrefix+"/", gate)
	}

	ui, err := fs.Sub(uiFiles, "ui")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /", http.FileServerFS(ui))
	return secure(mux)
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		if strings.HasPrefix(r.URL.Path, fleetPrefix+"/") {
			h.Set("Content-Security-Policy", fleetCSP)
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type server struct {
	open  Factory
	fleet *Fleet
}

type call struct {
	Session
	w    http.ResponseWriter
	r    *http.Request
	kind resource
}

func (s *server) on(kind resource, handle func(*call) error) http.HandlerFunc {
	return s.with(func(c *call) error {
		c.kind = kind
		return handle(c)
	})
}

func (s *server) with(handle func(*call) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token = strings.TrimSpace(token); !found || token == "" {
			writeProblem(w, http.StatusUnauthorized, "a Kubernetes bearer token is required")
			return
		}
		session, err := s.open(token)
		if err == nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
			err = handle(&call{Session: session, w: w, r: r})
		}
		if err != nil {
			writeError(w, err)
		}
	}
}

type badRequest struct{ message string }

func (e badRequest) Error() string { return e.message }

func writeError(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	var status apierrors.APIStatus
	var bad badRequest
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &bad):
		code = http.StatusBadRequest
	case errors.As(err, &tooLarge):
		code = http.StatusRequestEntityTooLarge
	case errors.As(err, &status) && status.Status().Code != 0:
		code = int(status.Status().Code)
	}
	writeProblem(w, code, err.Error())
}

// writeProblem tells the caller what is wrong, in the one shape that the console and Fleet read.
func writeProblem(w http.ResponseWriter, code int, message string) {
	writeJSON(w, code, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func (c *call) key() client.ObjectKey {
	return client.ObjectKey{Namespace: c.r.PathValue("namespace"), Name: c.r.PathValue("name")}
}

// decode reads an object as JSON or YAML. The namespace always comes from the path, and a policy has none.
func (c *call) decode(into client.Object) error {
	body, err := io.ReadAll(c.r.Body)
	if err != nil {
		return err
	}
	if err := yaml.UnmarshalStrict(body, into); err != nil {
		return badRequest{"the body is not a valid object: " + err.Error()}
	}
	into.SetNamespace(c.r.PathValue("namespace"))
	return nil
}

func (s *server) whoAmI(c *call) error {
	name, err := c.WhoAmI(c.r.Context())
	if err != nil {
		return err
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"username": name, "fleet": s.fleet != nil})
	return nil
}

func (s *server) namespaces(c *call) error {
	list := &corev1.NamespaceList{}
	if err := c.List(c.r.Context(), list); err != nil {
		return err
	}
	names := make([]string, 0, len(list.Items))
	for i := range list.Items {
		names = append(names, list.Items[i].Name)
	}
	writeJSON(c.w, http.StatusOK, map[string][]string{"items": names})
	return nil
}

func (s *server) list(c *call) error {
	kind := c.kind
	list := kind.list()
	if err := c.List(c.r.Context(), list, client.InNamespace(c.r.PathValue("namespace"))); err != nil {
		return err
	}
	writeJSON(c.w, http.StatusOK, list)
	return nil
}

func (s *server) get(c *call) error {
	kind := c.kind
	object := kind.object()
	if err := c.Get(c.r.Context(), c.key(), object); err != nil {
		return err
	}
	if c.r.URL.Query().Get("format") != "yaml" {
		writeJSON(c.w, http.StatusOK, object)
		return nil
	}
	text, err := editable(c.Session, object)
	if err != nil {
		return err
	}
	c.w.Header().Set("Content-Type", yamlType)
	_, err = c.w.Write(text)
	return err
}

// editable is the object as a person edits it: its kind, name, labels and spec, without the fields the
// cluster owns.
func editable(session Session, object client.Object) ([]byte, error) {
	gvk, err := apiutil.GVKForObject(object, session.Scheme())
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	fields["apiVersion"], fields["kind"] = gvk.GroupVersion().String(), gvk.Kind
	delete(fields, "status")
	if metadata, ok := fields["metadata"].(map[string]any); ok {
		for _, owned := range []string{"managedFields", "uid", "creationTimestamp", "generation", "namespace"} {
			delete(metadata, owned)
		}
	}
	return yaml.Marshal(fields)
}

func (s *server) create(c *call) error {
	kind := c.kind
	object := kind.object()
	if err := c.decode(object); err != nil {
		return err
	}
	if err := c.Create(c.r.Context(), object); err != nil {
		return err
	}
	writeJSON(c.w, http.StatusCreated, object)
	return nil
}

func (s *server) replace(c *call) error {
	kind := c.kind
	object := kind.object()
	if err := c.decode(object); err != nil {
		return err
	}
	if object.GetName() != c.key().Name {
		return badRequest{"the name in the body is not the name in the path"}
	}
	if object.GetResourceVersion() == "" {
		current := kind.object()
		if err := c.Get(c.r.Context(), c.key(), current); err != nil {
			return err
		}
		object.SetResourceVersion(current.GetResourceVersion())
	}
	if err := c.Update(c.r.Context(), object); err != nil {
		return err
	}
	writeJSON(c.w, http.StatusOK, object)
	return nil
}

func (s *server) patch(c *call) error {
	kind := c.kind
	body, err := io.ReadAll(c.r.Body)
	if err != nil {
		return err
	}
	if !json.Valid(body) {
		return badRequest{"the body is not a JSON merge patch"}
	}
	object := kind.object()
	object.SetNamespace(c.key().Namespace)
	object.SetName(c.key().Name)
	if err := c.Patch(c.r.Context(), object, client.RawPatch(types.MergePatchType, body)); err != nil {
		return err
	}
	writeJSON(c.w, http.StatusOK, object)
	return nil
}

func (s *server) remove(c *call) error {
	kind := c.kind
	object := kind.object()
	object.SetNamespace(c.key().Namespace)
	object.SetName(c.key().Name)
	if err := c.Delete(c.r.Context(), object); err != nil {
		return err
	}
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *server) logs(c *call) error {
	tail := int64(defaultTail)
	if asked := c.r.URL.Query().Get("tail"); asked != "" {
		parsed, err := strconv.ParseInt(asked, 10, 64)
		if err != nil || parsed < 1 || parsed > maxTail {
			return badRequest{fmt.Sprintf("tail is a number from 1 to %d", maxTail)}
		}
		tail = parsed
	}
	pods, err := c.pods()
	if err != nil {
		return err
	}
	if len(pods) == 0 {
		return apierrors.NewNotFound(corev1.Resource("pods"), c.key().Name)
	}
	text, err := c.PodLogs(c.r.Context(), c.key().Namespace, pods[0], boxContainer, tail)
	if err != nil {
		return err
	}
	c.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, err = io.WriteString(c.w, text)
	return err
}

func (s *server) events(c *call) error {
	events := []Event{}
	pods, err := c.pods()
	if err != nil {
		return err
	}
	for _, name := range append([]string{c.key().Name}, pods...) {
		list := &corev1.EventList{}
		err := c.List(c.r.Context(), list, client.InNamespace(c.key().Namespace),
			client.MatchingFields{"involvedObject.name": name})
		if err != nil {
			return err
		}
		for i := range list.Items {
			item := &list.Items[i]
			at := item.LastTimestamp.Time
			if at.IsZero() {
				at = item.CreationTimestamp.Time
			}
			events = append(events, Event{
				Type: item.Type, Reason: item.Reason, Message: item.Message, Count: item.Count, Time: at,
				Object: item.InvolvedObject.Kind + "/" + item.InvolvedObject.Name,
			})
		}
	}
	slices.SortFunc(events, func(a, b Event) int { return b.Time.Compare(a.Time) })
	writeJSON(c.w, http.StatusOK, map[string][]Event{"items": events})
	return nil
}

// pods returns the names of the pods of the Box in the path.
func (c *call) pods() ([]string, error) {
	list := &corev1.PodList{}
	err := c.List(c.r.Context(), list, client.InNamespace(c.key().Namespace),
		client.MatchingLabels{controller.BoxLabel: c.key().Name})
	names := make([]string, 0, len(list.Items))
	for i := range list.Items {
		names = append(names, list.Items[i].Name)
	}
	return names, err
}

func (s *server) policyFile(c *call) error {
	configMap := &corev1.ConfigMap{}
	key := client.ObjectKey{Namespace: c.key().Namespace, Name: c.key().Name + "-box"}
	if err := c.Get(c.r.Context(), key, configMap); err != nil {
		return err
	}
	text := configMap.Data[boxconfig.PolicyFile]
	writeJSON(c.w, http.StatusOK, PolicyFile{Text: text, Digest: boxconfig.Digest(text)})
	return nil
}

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
	"io"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
)

// Session is the cluster as one caller sees it: every call carries the caller's own token.
type Session interface {
	client.Client
	WhoAmI(ctx context.Context) (string, error)
	// Can asks the cluster if the caller may use verb on one cluster-scoped object.
	Can(ctx context.Context, verb, group, resource, name string) (bool, error)
	PodLogs(ctx context.Context, namespace, pod, container string, tail int64) (string, error)
}

// Factory opens a Session for a bearer token.
type Factory func(token string) (Session, error)

// Scheme holds the kinds the gateway reads and writes.
func Scheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, boxv1alpha1.AddToScheme, boxv1alpha2.AddToScheme} {
		if err := add(scheme); err != nil {
			panic(err)
		}
	}
	return scheme
}

// NewFactory returns a Factory for the API server of base. It drops every credential of base, so the gateway
// can do only what the caller's token allows.
func NewFactory(base *rest.Config) Factory {
	anonymous := rest.AnonymousClientConfig(base)
	scheme := Scheme()
	// A fixed mapper: a discovery call for each request would need the caller to have discovery access.
	mapper := meta.NewDefaultRESTMapper(nil)
	// The default plural of Box is "boxs".
	mapper.AddSpecific(boxv1alpha1.GroupVersion.WithKind("Box"), boxv1alpha1.GroupVersion.WithResource("boxes"),
		boxv1alpha1.GroupVersion.WithResource("box"), meta.RESTScopeNamespace)
	for _, kind := range []schema.GroupVersionKind{
		boxv1alpha1.GroupVersion.WithKind("BoxSet"),
		corev1.SchemeGroupVersion.WithKind("Event"),
		corev1.SchemeGroupVersion.WithKind("Pod"),
		corev1.SchemeGroupVersion.WithKind("ConfigMap"),
	} {
		mapper.Add(kind, meta.RESTScopeNamespace)
	}
	for _, kind := range []schema.GroupVersionKind{
		boxv1alpha2.GroupVersion.WithKind("BoxPolicy"),
		boxv1alpha1.GroupVersion.WithKind("BoxReport"),
		corev1.SchemeGroupVersion.WithKind("Namespace"),
	} {
		mapper.Add(kind, meta.RESTScopeRoot)
	}

	return func(token string) (Session, error) {
		config := rest.CopyConfig(anonymous)
		config.BearerToken = token
		direct, err := client.New(config, client.Options{Scheme: scheme, Mapper: mapper})
		if err != nil {
			return nil, err
		}
		clientset, err := kubernetes.NewForConfig(config)
		if err != nil {
			return nil, err
		}
		return &session{Client: direct, clientset: clientset}, nil
	}
}

type session struct {
	client.Client
	clientset kubernetes.Interface
}

func (s *session) WhoAmI(ctx context.Context) (string, error) {
	review, err := s.clientset.AuthenticationV1().SelfSubjectReviews().
		Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return "", err
	}
	return review.Status.UserInfo.Username, nil
}

func (s *session) Can(ctx context.Context, verb, group, resource, name string) (bool, error) {
	review, err := s.clientset.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx,
		&authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Verb: verb, Group: group, Resource: resource, Name: name,
			},
		}}, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	return review.Status.Allowed, nil
}

func (s *session) PodLogs(ctx context.Context, namespace, pod, container string, tail int64) (string, error) {
	stream, err := s.clientset.CoreV1().Pods(namespace).
		GetLogs(pod, &corev1.PodLogOptions{Container: container, TailLines: &tail}).Stream(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = stream.Close() }()
	data, err := io.ReadAll(io.LimitReader(stream, maxLogBytes))
	return string(data), err
}

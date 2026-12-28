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
	"context"
	"errors"
	"net/http"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	agentsv1alpha1 "github.com/strands-agents/box/operator/api/agents/v1alpha1"
	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
	boxv1alpha2 "github.com/strands-agents/box/operator/api/v1alpha2"
)

// ReadyCheck passes only while the operator can do its work: its cache follows the cluster and the
// API server lets it read policies. A reader of the pod's readiness learns whether guards are applied.
func ReadyCheck(informers cache.Cache, live client.Reader) healthz.Checker {
	return func(request *http.Request) error {
		ctx, cancel := context.WithTimeout(request.Context(), 2*time.Second)
		defer cancel()
		if !informers.WaitForCacheSync(ctx) {
			return errors.New("the cache does not follow the cluster")
		}
		return live.List(ctx, &boxv1alpha2.BoxPolicyList{}, client.Limit(1))
	}
}

// ReportCollector deletes each BoxReport whose Box is gone. A Box has no finalizer, so a Box that
// is deleted while the operator is down leaves its report behind.
type ReportCollector struct {
	client.Client
	Interval time.Duration
}

// Start runs the collector until the context ends.
func (c *ReportCollector) Start(ctx context.Context) error {
	wait.UntilWithContext(ctx, c.collect, c.Interval)
	return nil
}

// NeedLeaderElection keeps the collector on the instance that reconciles.
func (c *ReportCollector) NeedLeaderElection() bool {
	return true
}

func (c *ReportCollector) collect(ctx context.Context) {
	log := logf.FromContext(ctx).WithName("report-collector")
	reports := &boxv1alpha1.BoxReportList{}
	if err := c.List(ctx, reports); err != nil {
		log.Error(err, "Failed to list the BoxReports")
		return
	}
	for i := range reports.Items {
		report := &reports.Items[i]
		box := &boxv1alpha1.Box{}
		err := c.Get(ctx, client.ObjectKey{Namespace: report.Spec.Box.Namespace, Name: report.Spec.Box.Name}, box)
		if err == nil && !box.Spec.Suspend {
			continue
		}
		if err != nil && !apierrors.IsNotFound(err) {
			log.Error(err, "Failed to read the Box of a report", "report", report.Name)
			continue
		}
		if err := c.Delete(ctx, report); client.IgnoreNotFound(err) != nil {
			log.Error(err, "Failed to delete a report", "report", report.Name)
		}
	}

	agentReports := &agentsv1alpha1.AgentReportList{}
	if err := c.List(ctx, agentReports); err != nil {
		log.Error(err, "Failed to list the AgentReports")
		return
	}
	for i := range agentReports.Items {
		report := &agentReports.Items[i]
		agent := &agentsv1alpha1.Agent{}
		err := c.Get(ctx, client.ObjectKey{Namespace: report.Spec.Agent.Namespace, Name: report.Spec.Agent.Name}, agent)
		if err == nil && !agent.Spec.Suspend {
			continue
		}
		if err != nil && !apierrors.IsNotFound(err) {
			log.Error(err, "Failed to read the Agent of a report", "report", report.Name)
			continue
		}
		if err := c.Delete(ctx, report); client.IgnoreNotFound(err) != nil {
			log.Error(err, "Failed to delete a report", "report", report.Name)
		}
	}
}

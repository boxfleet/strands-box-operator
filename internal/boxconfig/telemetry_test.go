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

package boxconfig

import (
	"flag"
	"io"
	"reflect"
	"strings"
	"testing"
)

const boxHeader = "x-fleet-box"

func parseTelemetry(endpoint string, args ...string) (TelemetryTargets, error) {
	var targets TelemetryTargets
	flags := flag.NewFlagSet("manager", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	targets.BindFlags(flags, endpoint)
	return targets, flags.Parse(args)
}

func TestTelemetryFlags(t *testing.T) {
	const (
		hub, collector = "http://hub.fleet:4318", "http://collector.monitoring:4318"
		box, fixed     = "--telemetry-header=" + boxHeader + "={box}", "--telemetry-header=x-fixed=a=b"
	)
	fleet := Telemetry{Endpoint: hub, Headers: map[string]string{boxHeader: "{box}", "x-fixed": "a=b"}}

	for name, test := range map[string]struct {
		env  string
		args []string
		want TelemetryTargets
	}{
		"no flag": {want: TelemetryTargets{{}}},
		"the variable": {
			env:  hub,
			args: []string{box, fixed},
			want: TelemetryTargets{fleet},
		},
		"a flag replaces the variable":         {env: hub, args: []string{"--telemetry-endpoint=" + collector}, want: TelemetryTargets{{Endpoint: collector}}},
		"an empty flag turns the variable off": {env: hub, args: []string{"--telemetry-endpoint="}, want: TelemetryTargets{{}}},
		"headers before the only endpoint": {
			args: []string{box, fixed, "--telemetry-endpoint=" + hub},
			want: TelemetryTargets{fleet},
		},
		"each endpoint has its own settings": {
			args: []string{
				"--telemetry-endpoint=" + hub, box, fixed,
				"--telemetry-endpoint=" + collector, "--telemetry-include=deny", "--telemetry-accepts=logs",
				"--telemetry-endpoint=" + collector, "--telemetry-include=permit,trace", "--telemetry-accepts=traces,metrics",
			},
			want: TelemetryTargets{
				fleet,
				{Endpoint: collector, Include: []string{"deny"}, Accepts: []string{"logs"}},
				{Endpoint: collector, Include: []string{"permit", "trace"}, Accepts: []string{"traces", "metrics"}},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseTelemetry(test.env, test.args...)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("targets = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestTelemetryFlagsRefuse(t *testing.T) {
	for arg, want := range map[string]string{
		"--telemetry-header=x-fleet-box":                       "is not name=value",
		"--telemetry-header==a":                                "is not name=value",
		"--telemetry-include=":                                 `"" is not one of`,
		"--telemetry-include=deny,permits":                     `"permits" is not one of deny,permit,trace,logs,metrics,mcp_tool_calls`,
		"--telemetry-include=deny,permit,deny":                 `"deny" comes twice`,
		"--telemetry-accepts=trace":                            `"trace" is not one of traces,logs,metrics`,
		"--telemetry-include=deny --telemetry-include=permit":  "already set",
		"--telemetry-accepts=logs --telemetry-accepts=metrics": "already set",
	} {
		if _, err := parseTelemetry("", strings.Fields(arg)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", arg, err, want)
		}
	}
}

func TestTelemetryToolCallsNeedAnAddressThatTakesLogs(t *testing.T) {
	const (
		include = "--telemetry-include=deny," + ToolCalls
		traces  = "--telemetry-accepts=traces"
		other   = "--telemetry-endpoint=http://other:4318"
	)
	for arg, refused := range map[string]bool{
		include:                               false,
		include + " --telemetry-accepts=logs": false,
		"--telemetry-accepts=traces,logs " + include:                      false,
		"--telemetry-include=deny " + traces:                              false,
		include + " " + traces:                                            true,
		traces + ",metrics " + include:                                    true,
		traces + " " + other + " " + include:                              true,
		other + " " + traces + " " + other + " " + include:                false,
		other + " " + include + " " + other + " " + traces:                false,
		other + " " + traces + " " + other + " " + include + " " + traces: true,
	} {
		targets, err := parseTelemetry("http://dashboard:4318", strings.Fields(arg)...)
		if err != nil {
			t.Fatalf("%s: %v", arg, err)
		}
		err = targets.Validate()
		if refused != (err != nil) {
			t.Errorf("%s: Validate() = %v, want refused = %t", arg, err, refused)
		}
		if err != nil && !strings.Contains(err.Error(), "leaves out logs") {
			t.Errorf("%s: error = %v", arg, err)
		}
	}
}

func TestRenderSendsToolCallsOnlyToTheAddressThatNamesThem(t *testing.T) {
	const want = `
[telemetry.operator-2]
kind = 'otlp'
destination = 'http://collector.audit:4318'
include = ['mcp_tool_calls']
accepts = ['logs']

[telemetry.records]
kind = 'file'
destination = '` + RecordsFile + `'
`
	text, err := Render(sampleBox(), TelemetryTargets{
		{Endpoint: "http://dashboard.example:4318"},
		{Endpoint: "http://collector.audit:4318", Include: []string{ToolCalls}, Accepts: []string{acceptsLogs}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(text, want) {
		t.Errorf("the rendered file does not end with:\n%s\nbut is:\n%s", want, text)
	}
	if count := strings.Count(text, ToolCalls); count != 1 {
		t.Errorf("%d targets name %s, want 1:\n%s", count, ToolCalls, text)
	}
}

func TestToolCallAddressesLeaveOutCredentialsAndEmptyAddresses(t *testing.T) {
	const include = "--telemetry-include=" + ToolCalls
	for arg, want := range map[string][]string{
		include:                                  nil,
		"--telemetry-endpoint=http://plain:4318": nil,
		"--telemetry-endpoint=https://user:secret@audit:4318/v1?team=a " + include: {"https://audit:4318/v1?team=a"},
	} {
		targets, err := parseTelemetry("", strings.Fields(arg)...)
		if err != nil {
			t.Fatalf("%s: %v", arg, err)
		}
		if got := targets.ToolCallAddresses(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: addresses = %q, want %q", arg, got, want)
		}
	}

	targets, err := parseTelemetry("", "--telemetry-endpoint=http://user:secret@a:4318", include, "--telemetry-accepts=traces")
	if err != nil {
		t.Fatal(err)
	}
	if err := targets.Validate(); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("Validate() = %v, want an error without the password", err)
	}
}

// A Box restarts when its file changes, so the text for one target must stay as it is.
func TestRenderSendsRecordsToEveryTarget(t *testing.T) {
	const (
		one = `
[telemetry]
[telemetry.operator]
kind = 'otlp'
destination = 'http://hub.fleet:4318'

[telemetry.operator.headers]
x-fleet-box = 'coder'
x-fleet-group = 'agents'
`
		two = `
[telemetry.operator-2]
kind = 'otlp'
destination = 'http://collector.monitoring:4318'
include = ['deny', 'permit']
accepts = ['logs']
`
		records = `
[telemetry.records]
kind = 'file'
destination = '` + RecordsFile + `'
`
	)
	box := sampleBox()
	box.Name, box.Namespace = "coder", "agents"
	targets := TelemetryTargets{
		{Endpoint: "http://hub.fleet:4318", Headers: map[string]string{boxHeader: "{box}", "x-fleet-group": "{namespace}"}},
		{Endpoint: "http://collector.monitoring:4318", Include: []string{"deny", "permit"}, Accepts: []string{"logs"}},
	}
	for count, want := range map[int]string{1: one + records, 2: one + two + records} {
		text, err := Render(box, targets[:count])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(text, want) {
			t.Errorf("%d targets: the rendered file does not end with:\n%s\nbut is:\n%s", count, want, text)
		}
	}
}

func TestRenderWithoutAnAddressKeepsTheDefaultRecordsFile(t *testing.T) {
	text, err := Render(sampleBox(), TelemetryTargets{{Headers: map[string]string{boxHeader: "a"}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "telemetry") {
		t.Errorf("the rendered file has a telemetry table:\n%s", text)
	}
}

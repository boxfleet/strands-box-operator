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
	"errors"
	"flag"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Telemetry is one address that every Box of the operator also sends its records to, as OTLP over
// HTTP. It is a setting of the operator: a Box spec cannot name a target.
type Telemetry struct {
	Endpoint string
	// Headers go with each request. A value can hold {box} and {namespace}.
	Headers map[string]string
	// Include and Accepts are the keys of the same name of a Box target: which of Box's records the
	// address gets, and the OTLP payloads that it takes. Empty means what Box sends without the key.
	Include []string
	Accepts []string
}

// TelemetryTargets are the addresses of the operator, in the order of their flags.
type TelemetryTargets []Telemetry

// ToolCalls is the include word for the arguments and the output of each MCP tool call, in clear
// text. Box sends them only to a target that names the word.
const ToolCalls = "mcp_tool_calls"

const acceptsLogs = "logs"

var (
	includeWords = []string{"deny", "permit", "trace", "logs", "metrics", ToolCalls}
	acceptsWords = []string{"traces", acceptsLogs, "metrics"}
)

var errSetTwice = errors.New("it is already set for this --telemetry-endpoint")

// BindFlags adds the telemetry flags to fs. Each --telemetry-endpoint starts a target, and the other
// flags belong to the endpoint before them, or to the first one when they come before any. Without the
// flag, endpoint is the only address.
func (t *TelemetryTargets) BindFlags(fs *flag.FlagSet, endpoint string) {
	*t = TelemetryTargets{{Endpoint: endpoint}}
	last := func() *Telemetry { return &(*t)[len(*t)-1] }

	named := false
	fs.Func("telemetry-endpoint", "An OTLP/HTTP address that every Box also sends its records to. Repeat it for more. "+
		"Defaults to $BOX_TELEMETRY_ENDPOINT.", func(endpoint string) error {
		if named {
			*t = append(*t, Telemetry{})
		}
		named = true
		last().Endpoint = endpoint
		return nil
	})
	fs.Func("telemetry-header", "A name=value header for the --telemetry-endpoint before it. Repeat it for more. "+
		"A value can hold {box} and {namespace}.", func(header string) error {
		name, value, found := strings.Cut(header, "=")
		if !found || name == "" {
			return fmt.Errorf("%q is not name=value", header)
		}
		if last().Headers == nil {
			last().Headers = map[string]string{}
		}
		last().Headers[name] = value
		return nil
	})
	fs.Func("telemetry-include", "The records of Box that the --telemetry-endpoint before it gets, from "+
		strings.Join(includeWords, ",")+". Defaults to all of them but "+ToolCalls+
		", which is each tool call's arguments and output in clear text.", func(list string) (err error) {
		if last().Include != nil {
			return errSetTwice
		}
		last().Include, err = words(list, includeWords)
		return err
	})
	fs.Func("telemetry-accepts", "The OTLP payloads that the --telemetry-endpoint before it takes, from "+
		strings.Join(acceptsWords, ",")+". Defaults to all of them.", func(list string) (err error) {
		if last().Accepts != nil {
			return errSetTwice
		}
		last().Accepts, err = words(list, acceptsWords)
		return err
	})
}

func (t Telemetry) namesToolCalls() bool {
	return slices.Contains(t.Include, ToolCalls)
}

// address is the endpoint for a log line or an error: without a user name and a password.
func (t Telemetry) address() string {
	parsed, err := url.Parse(t.Endpoint)
	if err != nil {
		return "an address that is not a URL"
	}
	parsed.User = nil
	return parsed.String()
}

// ToolCallAddresses are the addresses that get the tool call records, for the log of the operator.
func (t TelemetryTargets) ToolCallAddresses() []string {
	var out []string
	for _, target := range t {
		if target.Endpoint != "" && target.namesToolCalls() {
			out = append(out, target.address())
		}
	}
	return out
}

// Validate refuses what Box refuses for the settings of one address together. It runs after all the
// flags are read, because their order is free: one bad address would stop every Box from starting.
func (t TelemetryTargets) Validate() error {
	for _, target := range t {
		if target.namesToolCalls() && target.Accepts != nil && !slices.Contains(target.Accepts, acceptsLogs) {
			return fmt.Errorf("--telemetry-endpoint=%s names %s, but tool call records are logs and its "+
				"--telemetry-accepts leaves out %s", target.address(), ToolCalls, acceptsLogs)
		}
	}
	return nil
}

// words reads a comma-separated list. Box does not start on an unknown word or on a word that comes
// twice, so the operator refuses both before it writes the file of any Box.
func words(list string, known []string) ([]string, error) {
	out := strings.Split(list, ",")
	for i, word := range out {
		if !slices.Contains(known, word) {
			return nil, fmt.Errorf("%q is not one of %s", word, strings.Join(known, ","))
		}
		if slices.Contains(out[:i], word) {
			return nil, fmt.Errorf("%q comes twice", word)
		}
	}
	return out, nil
}

// tables returns the targets as Box reads them. The first one keeps the name it had when there was
// only one, so the file of a Box changes only when its targets do.
func (t TelemetryTargets) tables(box, namespace string) map[string]telemetryTable {
	names := strings.NewReplacer("{box}", box, "{namespace}", namespace)
	out := map[string]telemetryTable{}
	for i, target := range t {
		if target.Endpoint == "" {
			continue
		}
		table := telemetryTable{Kind: "otlp", Destination: target.Endpoint, Include: target.Include, Accepts: target.Accepts}
		if len(target.Headers) > 0 {
			table.Headers = make(map[string]string, len(target.Headers))
			for name, value := range target.Headers {
				table.Headers[name] = names.Replace(value)
			}
		}
		name := telemetryTarget
		if i > 0 {
			name = fmt.Sprintf("%s-%d", telemetryTarget, i+1)
		}
		out[name] = table
	}
	if len(out) > 0 {
		// A declared target replaces the default file of Box, which the launcher serves to the operator.
		out[recordsTarget] = telemetryTable{Kind: "file", Destination: RecordsFile}
	}
	return out
}

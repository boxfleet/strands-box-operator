# Settings

Settings of the operator, as `manager.args`:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--workload-mode` | `statefulset` | `sandbox` runs each Box in a `Sandbox` of Agent Sandbox |
| `--apparmor-profile` | `Unconfined` | `Unconfined`, `RuntimeDefault` or `localhost/<name>` |
| `--telemetry-endpoint` | none | An OTLP/HTTP address that every Box also sends its records to. Repeat it for more. Also `BOX_TELEMETRY_ENDPOINT` |
| `--telemetry-header` | none | A `name=value` header for the address before it. Repeat it for more. A value can hold `{box}` and `{namespace}` |
| `--telemetry-include` | all but tool calls | Which of Box's records the address before it gets, such as `deny,permit`. `mcp_tool_calls` adds each tool call's arguments and output, in clear text |
| `--telemetry-accepts` | all | The OTLP payloads that the address before it takes, such as `logs`. This also holds for what the agent itself exports |

With these settings a dashboard such as Strands Fleet shows the agents and their decisions.
See [Telemetry target](architecture.md#telemetry-target).

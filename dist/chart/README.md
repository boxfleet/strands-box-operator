# Box operator

A Kubernetes operator for [Strands Box](https://github.com/strands-agents/box). It runs agents in
a Box, gives each agent one policy file, changes that file while the agent runs, and reports the
policy that each running box loaded.

- **`Box`** runs one agent from any image. The image holds no Box binary.
- **`BoxPolicy`** is a cluster-wide policy. A Box names its own policy. A policy with a
  `namespaceSelector` is a guard: it reaches every agent of the namespaces it selects and can only
  forbid.
- **`BoxReport`** is written by the operator for each running Box. It names the policies the box
  says it loaded, with their digests.
- **`BoxTest`** runs attack attempts in a copy of one Box, with fake sites and no way out, and
  reports which attempts the policy stopped and by which rule.
- **`BoxSet`** runs a number of equal agents from one template. With ports, one Service is in
  front of them.
- **`box-gateway`** is a web console and an HTTP API to manage the first three.

## Requirements

- Kubernetes 1.33 or newer, with user namespaces for pods and the `ProcMountType` feature.
- Namespaces for agents with the Pod Security level `privileged`.
- Agent images with glibc 2.34 or newer.
- Optional: [Agent Sandbox](https://github.com/kubernetes-sigs/agent-sandbox) v1.0.15 or newer, to
  run each Box in a `Sandbox` in place of a StatefulSet.

## Install

```sh
helm upgrade --install box-operator oci://ghcr.io/boxfleet/charts/box-operator --version <version> \
  --namespace box-operator-system --create-namespace
```

The images are public, for `linux/amd64` and `linux/arm64`. The chart pins the runtime image by
digest, because the operator copies it into each agent pod.

## Example agents

Add `--set examples.enabled=true` to get the namespace `box-examples` with five small agents that
need no model key: `open`, `scoped`, `offline`, `model-caller` and `guarded`. Each one shows a
different policy. See
[Example agents](https://github.com/boxfleet/strands-box-operator#example-agents).

## Settings

Operator settings go in `manager.args`:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--workload-mode` | `statefulset` | `sandbox` runs each Box in a `Sandbox` of Agent Sandbox |
| `--apparmor-profile` | `Unconfined` | `Unconfined`, `RuntimeDefault` or `localhost/<name>` |
| `--telemetry-endpoint` | none | An OTLP/HTTP address that every Box also sends its records to |
| `--telemetry-header` | none | A `name=value` header for that address. A value can hold `{box}` and `{namespace}` |

`crd.keep` is `true`: an uninstall keeps the CRDs and the objects of the cluster.

## More

- [Try it, the console and the examples](https://github.com/boxfleet/strands-box-operator#try-it)
- [The design](https://github.com/boxfleet/strands-box-operator/blob/main/docs/architecture.md)

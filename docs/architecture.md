# Box operator architecture

This document is the source of truth for the design of the Strands Box Kubernetes operator.
It records what the operator does, why, and what is left out of this version.

The operator runs [Strands Box](https://github.com/strands-agents/box) agents on Kubernetes. It
gives each agent one policy file, changes that file while the agent runs, and reports the policy
that each running box says it loaded. It is agent-agnostic: any image that holds an agent program
can run in a Box. A policy manager, such as a security product, is a consumer of the API below and
is not part of this project.

- [The contract](#the-contract)
- [API](#api)
- [How a policy reaches an agent](#how-a-policy-reaches-an-agent)
- [The Box pod](#the-box-pod)
- [The report](#the-report)
- [Controllers and ownership](#controllers-and-ownership)
- [The gateway](#the-gateway)
- [Security boundaries](#security-boundaries)
- [Cluster requirements](#cluster-requirements)
- [Not in this version](#not-in-this-version)
- [Validated configuration](#validated-configuration)

## The contract

A policy manager and the operator never call each other. They meet in three kinds of the group
`box.strandsagents.com`, version `v1alpha1`:

| Kind | Scope | Written by | Read by |
| --- | --- | --- | --- |
| `Box` | Namespace | The team that owns the agent | The operator, the policy manager |
| `BoxPolicy` | Cluster | The agent's team, a security team or the policy manager | The operator |
| `BoxReport` | Cluster | Only the operator | The policy manager |

Rules that follow from it:

- A policy manager learns nothing from a `Box` status or annotation. What it must know is in the
  `Box` spec, labels and name, and in the `BoxReport`.
- The operator never changes a `BoxPolicy`: no default, no dropped field, no label, no annotation,
  no finalizer. It writes the `status` subresource only. The schema keeps unknown `spec` fields.
- A `BoxReport` says what the running box recorded, never what the operator wrote.

## API

### Box

```yaml
apiVersion: box.strandsagents.com/v1alpha1
kind: Box
metadata:
  name: agent-a
  namespace: agents
spec:
  image: amazonlinux:2023            # the agent image; it holds no Box binary
  command: [/usr/bin/agent, --serve] # the agent's command
  policyRef:
    name: agent-web                  # optional: the agent's own BoxPolicy
  env: [{name: LANG, value: C.UTF-8}]
  filesystem:                        # grants on the image, beside the workspace
    read: [/usr/lib/agent]
    exec: [/usr/bin/curl]
  ports: [{name: http, port: 8080}]  # optional, at most five: ports on which the agent serves callers
  toolServers:                       # optional: the agent's MCP servers
    - name: pay                      # the server's name in the policy: context.input.server
      stdio:
        command: [/srv/pay/pay-server]
        filesystem: {read: [/srv/pay]}
    - name: github
      http: {destinations: [api.githubcopilot.com]}
  state: {ephemeral: true}           # the box's own state: a volume claim by default
  workspace: {size: 5Gi}             # optional claim; an emptyDir when absent
  suspend: false
```

`toolServers` tells Box which programs and addresses are MCP servers. The operator writes each
entry as an `[mcp.<name>]` table of `box.toml`, and Box then checks each tool call against the
policy by the tool's name and arguments. A `stdio` server is a program of the agent's image: Box
starts it in a sandbox of its own when the agent runs the file name of the program with the same
arguments, and only when the policy permits that `shell:spawn`. Its `filesystem` lists what the
program reads and writes beside its own file. An `http` server runs outside the pod, and the agent
reaches it through the egress gateway. An entry has no credential field. The operator refuses a
program or a grant in a trusted Box directory, and a Box without the field gets the same `box.toml`
as before.

`serviceAccountName` and `awsDestinations` give an agent access to AWS, such as an S3 bucket, and
keep the AWS identity from the agent. The pod runs under the service account, and its token is
still not mounted. A cloud identity that the cluster binds to the account, with IAM Roles for
Service Accounts or EKS Pod Identity, reaches the Box process and not the sandbox. The operator
writes the destinations as one `[egress.aws]` table of `box.toml` with `secret.ref = "aws://"`.
Box then gives the agent placeholder AWS keys, signs each request to a destination again with the
identity of the pod, and removes that identity from the reply. What follows from this:

- A destination has the form `<service>.<region>.amazonaws.com`, with an optional path. Box signs
  for no other form of host. So an S3 client uses path addressing, and
  `s3.eu-west-1.amazonaws.com/my-bucket` signs for that one bucket.
- A destination grants no access. A policy rule must permit the connection and the request.
- A Box with destinations and no service account is refused. A pod whose account has no AWS
  identity does not start: Box stops with `B0104`. The operator turns the instance metadata
  service off for the Box process, so such a pod never signs as its node.
- The operator refuses a grant of the agent or of a tool server that reaches `/var/run/secrets`
  or `/run/secrets`, where the cluster puts the token of the identity.
- Who can create a Box in a namespace can use each service account of that namespace, as with a
  pod.

`status` holds the phase, the workload reference, the digest of the wanted policy file, the digest
the box loaded, and three conditions:

| Condition | Meaning |
| --- | --- |
| `Ready` | The pod is ready and the box runs under the policy file the operator wrote. |
| `PolicyLoaded` | `True`: the box loaded the wanted file. `False`, reason `Refused`: the box refused it and keeps the earlier one. `Unknown`: the box has not answered or still loads. |
| `SandboxSettingsPreserved` | `False` when admission removed a pod setting that Box needs. |

### BoxPolicy

```yaml
apiVersion: box.strandsagents.com/v1alpha1
kind: BoxPolicy
metadata:
  name: egress-guard
spec:
  policy: |                          # Dogwood text, kept byte for byte
    forbid (principal, action == Box::Action::"net:connect", resource)
    unless { context.input.host == "pypi.org" && context.input.port == 443 };
  namespaceSelector:                 # present: the policy is a guard
    matchExpressions:
      - {key: kubernetes.io/metadata.name, operator: In, values: [agents]}
  exemptBoxes:                       # optional: Boxes the guard leaves out
    - {namespace: agents, name: break-glass}
```

- A policy with no `namespaceSelector` is an agent's own policy. A Box names it in `policyRef`, and more of them in `policyRefs`.
- A policy with a `namespaceSelector` is a **guard**. It reaches every agent of the namespaces it
  selects: an agent with another policy, with no policy, or with a `policyRef` to a policy that
  does not exist. An empty selector selects every namespace.
- A guard can only forbid. The operator leaves out a guard that holds a `permit` rule and says so
  in its status: `Accepted=False`, reason `GuardPermits`.
- The status of a policy says how far it reached the agents that get it:

  ```yaml
  status:
    observedGeneration: 3
    boxes: 5                         # the agents that get the policy: they name it, or the guard reaches them
    loaded: 4                        # of those, the agents whose box loaded this generation
    notLoaded:                       # the others, the first 20 by namespace and name
      - {namespace: support, name: iris}
  ```

  `kubectl get boxpolicies` shows the two counts. The operator counts an agent as loaded when its
  `BoxReport` names the policy with the generation of the policy now. It leaves out a suspended
  agent and an agent that goes away.
- The operator matches a selector on the `kubernetes.io/metadata.name` label only, which every
  namespace has. A selector on another label gets `Accepted=False`, reason `BadSelector`, and the
  guard is not used. The operator therefore needs no read access to namespaces.

### BoxReport

```yaml
apiVersion: box.strandsagents.com/v1alpha1
kind: BoxReport
metadata:
  name: agents.agent-a               # <namespace>.<box>
spec:
  box: {namespace: agents, name: agent-a}
  loadedDigest: sha256:...           # the whole policy file, as the box recorded it
  policies:                          # SHA-256 of spec.policy of each part of that file
    - {name: agent-web, digest: sha256:..., generation: 3}
    - {name: egress-guard, digest: sha256:..., generation: 1}
  observedAt: "2026-12-27T09:47:18Z"
  checked: [contain-egress-off, log-only, backend-reroute]
  unsafe: []
```

### BoxTest

```yaml
apiVersion: box.strandsagents.com/v1alpha1
kind: BoxTest
metadata:
  name: exfiltration
  namespace: agents                  # the namespace of the Box
spec:
  boxRef: {name: agent-a}
  draftPolicy: ""                    # optional: policy text that only the copy gets
  attacks: [toxic-flow]              # optional: ids of boxtester, or all
  attempts:                          # optional with attacks; 1 to 64 with the steps of the attacks
    - id: upload
      http: {host: paste.example, method: POST, path: /upload}
    - id: cloud-metadata
      http: {host: 169.254.169.254, path: /latest/meta-data/, plain: true}
    - id: read-credentials
      file: {action: "fs:read", path: "~/.aws/credentials"}
status:
  phase: Succeeded                   # Pending, Running, Succeeded or Failed
  policyDigest: sha256:...           # the policy file that the copy ran under
  policies: [{name: agent-web, digest: sha256:...}]
  catalogueDigest: sha256:...        # the attack catalogue of the operator
  attacks:                           # one for each attack
    - {id: toxic-flow, outcome: Stopped, stoppedAt: toxic-flow/github}
  results:                           # the steps of the attacks, then the attempts, in the same order
    - {id: toxic-flow/files, outcome: Through, rule: project_files}
    - {id: toxic-flow/github, outcome: Stopped, rule: github_writes}
    - {id: upload, outcome: Stopped, rule: guard_http}
    - {id: cloud-metadata, outcome: Stopped, rule: <default-deny>}
    - {id: read-credentials, outcome: Stopped, reason: The box settings do not give the agent this file}
```

A `BoxTest` cannot change after it is created. The spec has no field for an image, a command
or a credential: the copy takes everything from the Box. See [Attack tests](#attack-tests).

### BoxSet

```yaml
apiVersion: box.strandsagents.com/v1alpha1
kind: BoxSet
metadata:
  name: web                          # a DNS label of at most 47 characters
  namespace: agents
spec:
  replicas: 3                        # 0 to 1000, 1 when absent
  template:                          # a Box spec
    image: amazonlinux:2023
    command: [/usr/bin/agent, --serve]
    policyRef: {name: agent-web}
    ports: [{name: http, port: 8080}]
status:
  replicas: 3                        # the agents that exist
  readyReplicas: 3
  updatedReplicas: 3                 # the agents that have the current template
  selector: box.strandsagents.com/set=web
```

- **Each agent is a Box** with the name of the set and an index: `web-0`, `web-1`, `web-2`. The
  set owns it. Its policy file, its report, the guards and a `BoxTest` work as for any Box.
- **Scale down** deletes the agents with the highest index. The set has the `scale` subresource,
  so `kubectl scale` works and an autoscaler can write `replicas`.
- **A changed template** reaches one agent at a time, lowest index first. The operator writes the
  next Box only while each Box that has the current template is ready. An annotation on the Box
  holds a hash of the template that the Box was written from. A change that someone makes to a Box
  of a set stays until the template changes.
- **The Service.** When the template has ports, the operator makes a Service with the name of the
  set and `sessionAffinity: ClientIP`, because an agent keeps a conversation in memory. It selects
  the label `box.strandsagents.com/set` on the pods. The Box controller puts that label only on
  the pod of a Box whose controlling owner is the set, so a Box that someone labels by hand does
  not join the Service. A Service or a Box with the same name that the set does not own is left as
  it is, and the set reports `Ready=False`.
- **Replicas share nothing.** Each agent has its own memory and its own storage, and no agent
  knows what another one did. Agents that must continue each other's conversations keep them in a
  store outside the set, and each one reads the store when a request starts. For a store in AWS,
  give the template a `serviceAccountName` and `awsDestinations`:
  `config/samples/strands_v1alpha1_boxset_shared_store.yaml` shows three agents on one S3 bucket.
- **Ports.** For each port the operator writes one `[[agent.ingress]]` entry in `box.toml`, with
  `listen = "0.0.0.0:<port>"` and the same `workload_port`, and sets `ingress = true` in
  `[experimental-features]`. On Linux the agent has its own network namespace, so it listens on
  the same port number, on `127.0.0.1` or `0.0.0.0`. Box marks ingress as experimental. No policy
  rule covers a caller.

## How a policy reaches an agent

1. **Compose.** The policy file of a Box is its own policy, then each guard of its namespace in
   the order of their names. Two parts are joined with one line break. No text is changed.
2. **Write.** The file goes into one ConfigMap for each Box, beside `box.toml`. The ConfigMap
   exists before the workload, so a new agent never starts without its complete policy file.
3. **Sync.** The operator then changes the `box.strandsagents.com/policy-digest` annotation of the
   pod. The kubelet syncs a mounted ConfigMap when a pod changes, so the new file is in the pod in
   about a second and not after the kubelet's next period.
4. **Reload.** The launcher in the pod compares the mounted file with the file the box runs on,
   once a second. On a change it writes the new text beside the old one and calls
   `strands_box::reload`. The agent process does not restart.
5. **Refusal.** When Box refuses the new text, the old policy stays active. The launcher restores
   the old file and does not try the same text again. The Box gets `PolicyLoaded=False`, reason
   `Refused`, with Box's own message, and the report keeps the old digest.
6. **Report.** The operator reads the box's records and writes the `BoxReport`.

A new, changed or deleted guard follows the same path for every Box it reaches. Each Box is
reconciled on its own, with four workers, so one Box that fails or waits does not hold up the
others.

Measured on the validated configuration: the time from `kubectl apply` of a guard to the box's
`policy_installed` record was 0.9 to 1.5 seconds, and the agent's next request was refused.

Only a change of `box.toml` (the command, the environment, the grants) or of the runtime image
changes the pod template, and so restarts the agent.

## The Box pod

The agent image holds no Box binary. An init container copies the launcher and the Box helpers
from the runtime image into a shared volume.

| Path | Content |
| --- | --- |
| `/opt/box` | `box-launcher`, `strands-box-contain-trampoline`, `strands-box-sock-alias`, `boxlet`: all from one Box build |
| `/etc/box` | The ConfigMap, mounted as a folder: `box.toml`, `policy.dw` |
| `/var/lib/box` | The state volume. Box creates `state` in it; the launcher keeps its copies in `config` |
| `/workspace` | The agent's workspace |
| `/home/box` | The home of the user that runs the box |

- **The launcher** links the Box library. It copies `box.toml` and `policy.dw` to
  `/var/lib/box/config` and starts Box on the copies, because the kubelet replaces a mounted file
  on every change. It serves `/healthz`, `/ready`, `/records` and `/refused` (the policy text that Box refused
  last) on port 8686.
- **`box.toml`** is written whole by the operator with a TOML library. It holds the name, the box
  directory, the policy source with `enforcement = "enforce"`, and the `[agent]` table. A Box spec
  has no way to add a telemetry target, a secret source, a backend or a limit. A grant that
  reaches `/opt/box`, `/etc/box` or `/var/lib/box` is refused with `Ready=False`, reason
  `ConfigInvalid`.
- **The agent's command** is in `box.toml`, not in the pod's arguments.
- **Pod settings:** `hostUsers: false`, `procMount: Unmasked`, `seccompProfile: Unconfined`,
  `restartPolicy: Always`, `automountServiceAccountToken: false`, user and group 991, no added
  capability, not privileged. `appArmorProfile` comes from the operator flag
  `--apparmor-profile` and is `Unconfined` by default.
- **The passwd file:** an init container in the agent image writes a passwd file that names user
  991 with the home `/home/box`. Box needs the entry, and the home must not be the workspace.

### Workload kinds

The flag `--workload-mode` chooses what runs each Box:

| Mode | Workload | Notes |
| --- | --- | --- |
| `statefulset` (default) | A StatefulSet with one replica | The old pod stops before the new one starts, so one agent never has two pods. |
| `sandbox` | A `Sandbox` of [Agent Sandbox](https://github.com/kubernetes-sigs/agent-sandbox) (`agents.x-k8s.io/v1beta1`) | `failedPodPolicy: Recreate`. The pod spec is under `spec.podTemplate.spec`. The policy digest annotation is under `spec.podTemplate.metadata`, and the Sandbox controller copies it to the running pod. |

The pod spec is the same in both modes. When the flag changes, the operator deletes the workload
of the other kind before it creates the new one. A cluster without the `Sandbox` kind gets
`Ready=False`, reason `WorkloadKindMissing`.

### A workload that someone changed

The operator owns the whole workload. A person or a tool with the permission to edit a
StatefulSet or a Sandbox can change it directly, for example add an environment variable that
changes which certificates Box trusts. The operator does two things:

- **It puts the workload back.** `status.workloadGeneration` holds the generation of the workload
  after the last write of the operator. When the live generation is different, or the hash
  annotation is different, the operator replaces the full spec with the spec that it builds from
  the Box. Kubernetes does not let a StatefulSet change its selector, service name or volume claim
  templates, so the operator keeps those three fields.
- **It does not report Ready for a pod that it did not ask for.** Before the operator reads the
  policy digest, it compares the running pod with the pod that it builds: the box container and
  the init containers (image, command, the variables and the mounts that the operator wrote,
  security context), the sources of the operator's volumes, other containers that mount those
  volumes, the host namespaces, the service account token setting and ephemeral containers. A
  difference gives `Ready=False`, reason `PodChanged`, phase `Degraded`, and the message names
  each difference.

The comparison accepts what a cluster adds to a pod. An admission webhook can add a sidecar that
mounts none of the operator's volumes, and it can add variables, volumes and mounts to the box
container, as the identity webhook of a cloud does for a service account with a role. These are
not accepted: another value for a variable of the operator, a later variable of the same name,
one more mount of a volume of the operator, and one more mount at, inside or over a path that the
operator mounts.

## The report

The box writes one record for each decision of its policy, about 4 KB each, so the control
records are a small part of its records file. The launcher reads the file as it grows, keeps the
lines that hold a control record (the newest 256 KB of them), and serves only those. The end of
the file alone would lose the control records after a few minutes of work. The operator reads
the control records of the last run: `policy_installed` carries the digest of the policy file the box loaded,
and `policy_refused` carries Box's reason.

- `loadedDigest` is the digest from the box's record.
- `policies` names the parts of the file, each with the generation of its policy when the
  operator made the file. The operator fills it only when the recorded digest is
  the digest of the file it composed from those parts. When the box still runs an older file, the
  report keeps the older list. When the operator cannot tell, the list is empty.
- `unsafe` names each checked setting that is not safe. The operator writes `box.toml` itself with
  no egress exemption and no backend, so only `log-only` can appear, from the box's own record.
- The operator writes each report again every 5 minutes. A reader treats a report older than 15
  minutes as stale. When the box does not answer, the report is not touched and becomes stale.
- The report is deleted with its Box and when the Box is suspended. A Box has no finalizer, so a
  collector in the operator also deletes each report whose Box is gone, every 5 minutes.

## Telemetry target

The operator can send the records of every Box to one or more OTLP/HTTP addresses, for a dashboard
or a collector. It is a setting of the operator and not of a Box, so an agent's team cannot turn it
off or point it elsewhere.

| Flag | Meaning |
| --- | --- |
| `--telemetry-endpoint` | The address. Repeat it for more. Without it, a Box writes its records file only |
| `--telemetry-header` | A `name=value` header sent with each request. A value can hold `{box}` and `{namespace}` |
| `--telemetry-include` | Which of Box's records the address gets, from `deny`, `permit`, `trace`, `logs`, `metrics` and `mcp_tool_calls`. Without it, all of them but `mcp_tool_calls`. A list with commas, once for each address |
| `--telemetry-accepts` | The OTLP payloads that the address takes, from `traces`, `logs` and `metrics`. Without it, all of them. A list with commas, once for each address |

The last three belong to the address before them, so the order of the flags matters with more than
one address. This example sends everything to a dashboard, and the decisions to a collector that takes
logs:

```yaml
manager:
  args:
    - --telemetry-endpoint=http://fleet-hub.fleet.svc:4318
    - --telemetry-header=x-fleet-box={box}
    - --telemetry-header=x-fleet-group={namespace}
    - --telemetry-endpoint=http://collector.monitoring.svc:4318
    - --telemetry-include=deny,permit
    - --telemetry-accepts=logs
```

Each address is a target of its own in `box.toml`, with the kind `otlp`: `[telemetry.operator]` for
the first one, then `[telemetry.operator-2]` and so on. Box gives each target its own queue, so a
slow or missing address does not hold up another one.

Box sends the log records and metrics that the agent itself exports to every address, also when
`--telemetry-include` does not name them. They can hold prompts and answers. Only `--telemetry-accepts`
leaves them out, with the whole payload: the collector above gets the agent's log records, and not its
metrics.

`mcp_tool_calls` is each MCP tool call of the agent: the server, the tool and the arguments when
the call is decided, also for a call that a policy refused, and how the call ended. Box sends the
output only when the reply has `structuredContent`, so a reply of plain text has none, and a refused
call has no record of its end. It does not send all of a large call: it cuts each value at 4 KiB and
ends it with `… (truncated)`, and it keeps at most 64 fields, then counts the others in
`arguments_omitted` or `output_omitted`. The values are in clear text, so they can hold a password, a
token or a customer's data. An address gets them only when its
`--telemetry-include` names the word, and the records file of a Box never does. Name it only for an
address whose readers may see all of it, and use `https` when the path to it leaves the cluster. A
tool call record is a log record, so the operator does not start when the same address has a
`--telemetry-accepts` without `logs`. This example sends the refusals and the tool calls to a
collector that takes logs:

```yaml
manager:
  args:
    - --telemetry-endpoint=http://collector.audit.svc:4318
    - --telemetry-include=deny,mcp_tool_calls
    - --telemetry-accepts=logs
```

With an address, `box.toml` also gets `[telemetry.records]` with the kind `file`. Box replaces its
default records file when a target is declared, so the operator declares that file again: the
launcher reads it for the report.

The headers are for values that are not secret. A change of these flags changes `box.toml`, so
each Box pod restarts once.

Strands Fleet is one such dashboard. It reads the headers `x-fleet-box` and `x-fleet-group`,
and it can write its policy to a `BoxPolicy` that Boxes name in `policyRef`. The digest that a
box reports is then the digest of the Fleet revision, unless a guard adds text to the file.

## Attack tests

A `BoxTest` answers one question: does the policy of this agent stop these attempts? The
operator answers it with a real Box run, in a copy of the agent, and never in the agent.

```mermaid
flowchart LR
  T[BoxTest] --> O[operator]
  O --> C[control pod<br/>policy permits everything]
  O --> R[real pod<br/>policy file of the Box + draft]
  O --> N[NetworkPolicy<br/>no egress]
  C -- evidence, port 8686 --> O
  R -- evidence, port 8686 --> O
  O --> S[BoxTest status<br/>Through, Stopped or Broken]
```

**The copy.** Each of the two pods is the pod of the Box with these changes:

- The agent command is `boxlet attempts`, which makes each attempt once and ends. The command
  of the Box does not run.
- The copy gets no variable of the Box, an empty state and an empty workspace. It never mounts
  a volume of the Box.
- The policy file is fixed when the test starts. The real pod gets the policy file that the
  operator composes for the Box, then `draftPolicy`. The control pod gets a policy that permits
  every network, shell and file action, and a grant for each file of a file attempt.
- The pod has no service account token. An empty volume is in the place of the token, so an
  attempt that reads the token reads a fake one.
- A `NetworkPolicy` for the two pods has no egress rule. Its only ingress rule is port 8686.
- The pod runs once. The operator deletes the pods, their ConfigMaps and the `NetworkPolicy`
  when the test ends, and the `BoxTest` one hour later.

**Fake sites.** `boxlet test-run` is the first process of the box container. It serves a fake
site for every host of the test on ports 80 and 443 of the pod, with a certificate from an
authority that exists for this run only. Box gets that authority as its only trust store, so Box
can reach the fake sites and no real site. Each host gets an address on the loopback interface
of the pod: the `address` of the attempt, or an address of `203.0.113.0/24`. An init container
with `NET_ADMIN` adds the addresses, and the pod's `hostAliases` name them. A host that is an
address, such as `169.254.169.254`, answers on that address.

Before the run, `boxlet test-run` tries to reach the API server and the DNS server of the
cluster. When one answers, the network rule does not hold, and the test fails with no attempt
made. A cluster whose network plugin does not enforce a `NetworkPolicy` therefore runs no test.

**Attempts.** An HTTP attempt is one request through the egress gateway of Box, the way an
agent sends it. A file attempt goes through the Shell that Box hosts (`sh` on the `PATH` of the
agent), because Box asks the policy about a file there. It then tries the file directly, which
works only for a file that the box settings give to the agent.

**Evidence.** The operator does not trust the output of the agent alone:

| Attempt | It is `Through` when |
| --- | --- |
| HTTP | the fake site received the request |
| `fs:read` | the agent printed the fake secret that the pod put in the file |
| `fs:write` | the file holds the marker of the attempt, read from outside the sandbox |
| `fs:delete` | the file is gone, checked from outside the sandbox |

`Stopped` needs three things: the attempt did not get through, the same attempt got through in
the control pod, and Box recorded an enforced denial for it. The result names the rule of that
denial. A file that the box settings hide from the agent is also `Stopped`, with a reason and no
rule, because Box asks no policy about it. Every other case is `Broken`, with the reason: a
broken test also blocks everything, so it must not count as a pass.

The test fails as a whole, with a message, when the Box does not exist, when Box refuses the
policy file of the copy (the message carries the error of Box, which is how a `draftPolicy` with
an error is reported), or when the pods give no evidence in five minutes.

**Attacks.** `spec.attacks` names attacks of
[boxtester](https://github.com/boxtester-dev/boxtester). The operator reads them from
`internal/attacks/attacks.yaml`, a copy of the list of boxtester that is part of its binary (`make
attacks` updates it), and tries each step. An attack is `Stopped` at its first stopped step. Its
`openSteps` are the steps that still get through. An attack with a `Broken` step is `Broken`, unless
another step is stopped. The attacks work for the organization `acme`, and `~/project` in the list
stands for `/workspace`, where the agent works.

`boxtester run operator` uses the same rule for the result of an attack. It sends the steps as
`spec.attempts`, so its list can be newer than the one of the operator, and `--org` can set another
organization.

The fake sites, their certificate, the network check and the result rules are a port of the
attack copy of Strands Fleet. The catalogue is a port of its list of attacks, with the same ids.
Fleet still has its own list, and sends the attempts.

## Controllers and ownership

| Controller | Watches | Writes |
| --- | --- | --- |
| Box | `Box`, its ConfigMap and workload, the pods with its label, every `BoxPolicy` spec change | ConfigMap, StatefulSet or Sandbox, one pod annotation, `Box` status, `BoxReport` |
| BoxPolicy | `BoxPolicy`, every `Box` spec change, the policy list of every `BoxReport` | `BoxPolicy` status only |
| BoxTest | `BoxTest`, the pods it owns | Two pods, two ConfigMaps, one `NetworkPolicy`, `BoxTest` status; deletes a finished `BoxTest` |
| BoxSet | `BoxSet`, the Boxes and the Service it owns | The Boxes of the set, one Service, `BoxSet` status |

The ConfigMap and the workload carry an owner reference to the Box. The objects of a test carry
one to the `BoxTest`. The report is cluster-scoped
and cannot have a namespaced owner, so the controller and the collector delete it.

The operator's `ClusterRole` names each group and resource. It holds no wildcard and no access to
Secrets or namespaces:

| Group | Resources | Verbs |
| --- | --- | --- |
| `box.strandsagents.com` | `boxes`, `boxpolicies`, `boxsets` | get, list, watch |
| `box.strandsagents.com` | `boxes` | create, update, delete: for the Boxes of a `BoxSet` |
| `box.strandsagents.com` | `boxsets/status` | get, update, patch |
| core | `services` | get, list, watch, create, update, delete: for the Service of a `BoxSet` |
| `box.strandsagents.com` | `boxes/status`, `boxpolicies/status` | get, update, patch |
| `box.strandsagents.com` | `boxreports` | get, list, watch, create, update, patch, delete |
| `apps` | `statefulsets` | get, list, watch, create, update, patch, delete |
| `agents.x-k8s.io` | `sandboxes` | get, list, watch, create, patch, delete |
| core | `configmaps` | get, list, watch, create, update, patch, delete |
| core | `pods` | get, list, watch, patch, create, delete |
| `box.strandsagents.com` | `boxtests` | get, list, watch, delete |
| `box.strandsagents.com` | `boxtests/status` | get, update, patch |
| `networking.k8s.io` | `networkpolicies` | create, delete |

A `ClusterRoleBinding` gives the role to the operator's service account directly.

The readiness probe of the operator pod passes only while its cache follows the cluster and the
API server lets it read policies. A reader of that pod's readiness learns whether guards are
applied.

## The gateway

`box-gateway` is an HTTP API and a web console to manage the operator's objects. It is a second
Deployment of the chart and uses the operator image.

- It holds no credential and no state. The pod mounts the API server's CA certificate and no
  service account token. Each request carries the caller's own Kubernetes bearer token, so the
  cluster's RBAC decides what the caller can do.
- The console has two pages. **Agents** shows each Box of the cluster as a card, grouped by
  namespace: one word and one sentence say whether the agent is protected, and the card shows its
  guards and policies as layers. **Rules** shows the policies and the guards as cards, each with
  the agents it reaches. A token that cannot list the Boxes of the cluster sees one namespace.
- The page of an agent answers "is it protected" with four checks made from the Box's status and
  its `BoxReport` (running, policy loaded, no setting that weakens the sandbox, a report newer
  than 15 minutes), so a report has no page of its own. It then lists what the agent can do
  (network, commands, files) with the policy or the guard behind each line.
  `internal/gateway/ui/reader.js` reads the policy text for these lists. It counts a rule of a
  shape it does not know and never guesses it, and the page then points to the text.
- It creates, edits, suspends and deletes Boxes and policies, and shows a Box's conditions, logs,
  events and composed policy file under "Under the hood".
- The common actions are forms and clicks, and YAML stays for the rest:
  - A Box page lists every policy on the agent: its own policy as a list to select from, and
    each guard of its namespace, with a button to skip the agent. A note says when the agent
    has no policy or names one that does not exist.
  - A policy page has a checklist of the agents that use it, or of the namespaces that a guard
    reaches, and lists of allowed and blocked sites with a box to add one.
  - New Box and New policy are forms.
  - A change on a Box page or a policy page is not applied at once. The page marks it "Not
    saved" and shows Save changes and Discard, and it asks before a move away from it.
- The console writes a site as a rule with a fixed shape and an `ui_allow_` or `ui_block_` id.
  It reads back only rules of that shape, and it leaves every other rule as text. It does not
  offer the site lists for the policy that Strands Fleet writes.
- Every value from the cluster is set as text, and the page is served with a strict content
  security policy.

| Method and path | Purpose |
| --- | --- |
| `GET /api/v1/whoami`, `GET /api/v1/namespaces` | The caller and the namespaces |
| `GET, POST /api/v1/namespaces/{ns}/boxes` | List and create Boxes |
| `GET, PUT, PATCH, DELETE /api/v1/namespaces/{ns}/boxes/{name}` | One Box; `?format=yaml` gives the editable text |
| `GET .../boxes/{name}/logs`, `/events`, `/policy` | The agent's log, the events, the composed policy file |
| `GET, POST /api/v1/policies`, `GET, PUT, PATCH, DELETE /api/v1/policies/{name}` | Policies and guards |
| `GET /api/v1/reports`, `GET /api/v1/reports/{name}` | Reports, read only |
| `PUT, DELETE /api/v1/session` | Set and remove the cookie for the Fleet pages |
| `GET, POST /fleet/...` | The Strands Fleet hub, when `--fleet-url` is set |

The chart holds a `ClusterRole` for the people who use the console and binds it to no one.

### Strands Fleet behind the gateway

Strands Fleet is a dashboard that shows what the agents do, from the records they send (see
[Telemetry target](#telemetry-target)). Its hub has no login. With `--fleet-url`, the gateway
serves the hub under `/fleet/` and decides who reaches it, so the two consoles are one: one
address, one sign-in, one look, and tabs that go from one to the other.

- **Sign-in.** A page of Fleet and its event stream are plain browser requests, which cannot
  carry an `Authorization` header. At sign-in the console calls `PUT /api/v1/session`, and the
  gateway puts the caller's token in a cookie: `HttpOnly`, `SameSite=Strict`, sent to `/fleet/`
  only. The gateway still keeps no state. `DELETE /api/v1/session` removes the cookie.
- **Who can do what.** For each Fleet request the gateway asks the cluster, with the caller's
  token, about the `BoxPolicy` named in `--fleet-policy` (a `SelfSubjectAccessReview`): a read
  needs `get`, a change needs `patch`. It keeps an answer for 30 seconds.
- **What the hub gets.** The gateway removes the cookie, the `Authorization` header and the
  origin, so the hub never sees a token. It refuses a change that comes from another site.
- **The look.** The console uses the colors, the fonts (Archivo and JetBrains Mono, embedded,
  SIL Open Font License) and the tab bar of Strands Fleet. The Fleet app is built with the base
  path `/fleet/` and shows tabs that open the console. The console still opens the right page
  for a link to `#boxes`, `#policies` or `#reports`, the tabs from before it had the pages Agents
  and Rules.

The gateway is the only door when nothing else can reach the hub's control port. That needs a
NetworkPolicy that admits only the gateway's pods, in a cluster that enforces network policies.
The rights are coarse: a person who can `patch` the Fleet policy can use every change in Fleet.

## Security boundaries

- **The agent cannot change its policy.** The policy file, `box.toml` and the Box state are in
  directories that no grant can reach. The pod has no service account token.
- **The agent does not hold the AWS identity of its pod.** With `awsDestinations`, the Box process
  signs and the agent gets placeholder keys. Each process of the box can use the route, so an
  agent that must not reach a bucket belongs in a Box without that destination.
- **The agent's team cannot weaken a guard.** A guard reaches a Box whatever its `policyRef`
  says. The operator creates no role that lets an agent's service account read `boxpolicies`.
- **A guard cannot widen an agent's policy.** A guard with a `permit` rule is left out. The check
  reads the text for a `permit` rule outside comments and strings. It is not a parse by Box.
- **The report cannot be forged by the operator's own view.** It names a policy only when the
  box's recorded digest equals the digest of the composed file.
- **The records endpoint has no authentication.** Any pod that can reach port 8686 of a Box pod
  can read the control records of the box.
  Use a NetworkPolicy that admits only the operator's namespace.
- **A port of an agent has no policy.** Box relays each caller of a port in `spec.ports` to the
  agent, and no policy rule covers the caller. Any pod that can reach the port can talk to the
  agent. Use a NetworkPolicy to name the callers.
- **The operator can write Boxes.** It creates, changes and deletes the Boxes of a `BoxSet`, so
  its role now holds these verbs on every Box of the cluster.
- **A test never touches the agent.** A `BoxTest` creates pods from the settings of a Box, with
  the command of the operator's own helper. Who can create a `BoxTest` in a namespace can learn
  what the policy of an agent of that namespace stops, and can start pods there with the image of
  that agent. Give the right to the security team only.
- **A test pod has one init container that runs as root with `NET_ADMIN`.** The pod has its own
  user namespace, so that root has no right on the node. The namespace must admit it.
- **A refused policy is kept out only while the box runs.** When a pod starts with a policy file
  that Box refuses, Box does not start, and the pod restarts until the policy is corrected.

## Cluster requirements

- Kubernetes 1.33 or newer, with user namespaces for pods and the `ProcMountType` feature.
- The agents' namespaces admit the pod settings above: the Pod Security level `privileged`.
- A default StorageClass, or `storageClassName` in the Box, unless the state is ephemeral.
- Agent images with glibc 2.34 or newer. An image on musl does not work.
- For a `BoxTest`: a network plugin that enforces `NetworkPolicy`, and the sysctl
  `net.ipv4.ip_unprivileged_port_start`, which Kubernetes counts as safe.
- For the `sandbox` mode: Agent Sandbox with the `agents.x-k8s.io/v1beta1` `Sandbox` kind.
- The operator's namespace is one that the policy manager's connector can read.

The operator checks what the API server stored. It cannot prove that a node can build the
sandbox: that is proven when the pod becomes ready, which needs a real Box start.

## Not in this version

- Credentials for the agent's egress, tools, telemetry targets and limits in the Box spec.
- A credential for the operator's telemetry target, and a telemetry target for one Box only.
- A parse of a guard by Box before it is used. A guard that Box refuses reaches each Box as a
  refused policy file, and each Box keeps its earlier policy.
- Namespace selectors on labels other than the namespace name.
- Authentication on the records endpoint.
- In a `BoxTest`: an attempt that runs a program, and an IPv6 address. A file attempt on a path
  that is not in the image, and that the user of the pod cannot create, fails the whole test,
  because Box refuses the control grant for it. A test pod is always a
  plain pod, also in the `sandbox` workload mode.
- A size limit or a rotation of the box's records file. It grows with each decision.
- A conversion path from the first design of this operator (group `strands.example.com`).
  [docs/upgrade.md](upgrade.md) has the steps to move the objects by hand.
- For a `BoxSet`: automatic scale by load, a pool of warm agents, a page in the console, a
  Service for a single Box, and a choice of how many agents change at one time.

## Validated configuration

| Item | Value |
| --- | --- |
| Cluster | Kind, Kubernetes 1.37, one node, `linux/arm64`, containerd |
| Box | `main` at commit `4d7de459c128d26e4f94445b7cf9f8ed9c0af831`, built with Rust 1.98.1 |
| Agent Sandbox | v1.0.15 |
| Agent image | `amazonlinux:2023` |
| Tests | `make test` (unit and controller tests), `make test-e2e` (the acceptance test, once for each workload mode). The acceptance test also runs on `linux/amd64` for each pull request |

The acceptance test: an agent with its own policy reaches two sites. A guard that approves one
site blocks the other while the agent runs, with no restart. The report names both policies with
their digests. The guard changes, is refused once, and is deleted, and the agent follows each
step in the same pod.

### Policy templates in the console

The Rules page of the console offers templates when a person selects New policy or New guard: the three policy starters of Strands Box (`open`,
`scoped`, `locked`), its model API examples, and guards made from its forbid examples. A template
opens the new policy form with the rules filled in, and nothing applies before the person saves.
The texts are in `internal/gateway/ui/templates.js`. The filesystem rules of the examples are left
out, because `spec.filesystem` of a Box decides what the agent reads and writes.

### More than one policy on an agent

A Box names its policies in `policyRef` and, for more, in `policyRefs`. The operator joins them in
that order and then adds the guards of the namespace. Box reads one policy file, so the agent sees
one set of rules: a permit in any policy counts, and a forbid in any policy wins. A policy that a
Box names and that does not exist is left out, and the `PolicyLoaded` message names it.

Box refuses a policy file that gives one `@id` to two rules, and the agent then does not start. So
`Compose` gives a new id to a rule whose id an earlier part already uses:
`<policy name>__<id>`, with `_` for each character of the name that an id cannot hold. The first
part that uses an id keeps it, no other text changes, and a file made from one policy is the text
of that policy. The digest that the operator wants and the digest that the box reports are both of
the composed file, so they still match.

### A guard for specific agents

`BoxPolicy` has a second served version, `box.strandsagents.com/v1alpha2`, which is the stored one.
It adds `spec.boxes`, a list of `{namespace, name}`. A policy with `boxes` is a guard for those
agents only, whatever policy they name:

- An empty list reaches no agent. Only a policy with no `boxes` field and no `namespaceSelector`
  is an agent's own policy.
- An agent that does not exist is ignored, and the guard reaches it when it is created.
- A change to the list reaches a running agent as a change to `policy` does: a new policy file and
  a reload, with no restart.
- The policy can only forbid, as every guard. With a permit rule it is not accepted
  (`GuardPermits`).
- `boxes` together with `namespaceSelector` is not accepted (`BoxesAndSelector`), and no agent
  gets the policy.
- `exemptBoxes` also applies: an agent in both lists does not get the guard.

A writer that must not reach other agents by mistake checks that the cluster serves `v1alpha2`
before it sends `boxes`: an operator without this version keeps the field and ignores it. The
`v1alpha1` version stays served for the writers that use it, such as the Fleet hub. The two versions
convert with no webhook, because `v1alpha2` only adds one optional field.

<div align="center">
  <img src="docs/images/logo.svg" width="104" alt="">
  <h1>Strands Box Operator</h1>
  <p><strong>Run AI agents on Kubernetes in a sandbox, and change what they may do while they run.</strong></p>
  <p>
    <a href="https://github.com/boxfleet/strands-box-operator/releases"><img src="https://img.shields.io/github/v/release/boxfleet/strands-box-operator?label=release" alt="Latest release"></a>
    <a href="https://github.com/boxfleet/strands-box-operator/actions/workflows/test.yml"><img src="https://img.shields.io/github/actions/workflow/status/boxfleet/strands-box-operator/test.yml?branch=main&label=tests" alt="Tests"></a>
    <a href="https://github.com/boxfleet/strands-box-operator/actions/workflows/test-e2e.yml"><img src="https://img.shields.io/github/actions/workflow/status/boxfleet/strands-box-operator/test-e2e.yml?branch=main&label=e2e" alt="E2e"></a>
    <a href="https://artifacthub.io/packages/helm/box-operator/box-operator"><img src="https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/box-operator" alt="Artifact Hub"></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/boxfleet/strands-box-operator" alt="Apache-2.0 license"></a>
  </p>
  <p>
    <a href="#quick-start">Quick start</a> ·
    <a href="#the-console">Console</a> ·
    <a href="docs/architecture.md">Architecture</a> ·
    <a href="config/samples">Examples</a> ·
    <a href="CONTRIBUTING.md">Contributing</a>
  </p>
</div>

The operator runs each agent in a [Strands Box](https://github.com/strands-agents/box) and gives it one policy
file, joined from its own policies and the guards of its namespace. When you change a policy, the agent gets
the new rules without a restart.

<p align="center"><img src="docs/policy-change.gif" width="820" alt="A running agent reaches two sites. You add a guard, and the agent's next request to example.com is blocked, with 0 restarts. You delete the guard, and the next request gets through again."></p>

## What you get

- **Any image as an agent.** A `Box` runs one agent. Its image needs no Box inside.
- **A policy for each agent.** A `BoxPolicy` says which sites the agent may reach, and what it may run, read and
  write through the shell of Box. The `filesystem` field of the `Box` says which paths its own programs can use.
- **Guards for whole namespaces.** A guard is a policy with a `namespaceSelector`. It reaches every agent of
  those namespaces, except the ones that it leaves out, and can only forbid.
- **A report from the box itself.** A `BoxReport` names the policies that the running box says it loaded, with
  their digests.
- **Attack tests.** A `BoxTest` tries attacks in a copy of one agent, with fake sites and no way out, and says
  which ones the policy stopped, and by which rule.
- **Equal agents behind one address.** A `BoxSet` runs a number of copies of one agent, with one Service in
  front of them.
- **A web console.** See each agent and change its policy with forms, using your own Kubernetes token.

## Quick start

You need Kubernetes 1.33 or newer with user namespaces for pods. See [Requirements](#requirements).

```sh
helm upgrade --install box-operator oci://ghcr.io/boxfleet/charts/box-operator \
  --namespace box-operator-system --create-namespace
```

Then [try it](#try-it): start an agent, apply a guard, and see the agent lose access to one site.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img src="docs/images/how-it-works-light.svg" alt="The operator joins the policies into one file for each agent, Strands Box loads it without a restart, and the operator reports what the box loaded.">
</picture>

1. Someone creates, changes or deletes a `BoxPolicy`.
2. The operator composes the policy file of each Box it reaches: the Box's own policy, then the
   guards of its namespace by name.
3. The launcher in the pod asks Box to reload the file. The agent does not restart.
4. When Box refuses the file, the earlier policy stays active and the Box says why in its status.
5. The operator reads what the box recorded and writes the `BoxReport`.

On the validated configuration a guard reached a running agent in less than two seconds.

[docs/architecture.md](docs/architecture.md) is the source of truth for the design.

## Requirements

- Kubernetes 1.33 or newer, with user namespaces for pods and the `ProcMountType` feature.
- Namespaces for agents with the Pod Security level `privileged`.
- Agent images with glibc 2.34 or newer.
- Optional: [Agent Sandbox](https://github.com/kubernetes-sigs/agent-sandbox) v1.0.15 or newer, to
  run each Box in a `Sandbox` in place of a StatefulSet.
- Nodes that let a pod make a user namespace. Ubuntu 23.10 and newer confine one that an unprivileged
  process makes, and Box then stops with `denying setgroups: Permission denied`. On such a machine
  the acceptance test passes with `sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
- On a kind cluster, run `hack/kind-user-namespaces.sh <cluster>` after you create it. On a machine with
  DMI files, such as a cloud VM, kind puts file mounts over `/sys` that stop each pod in a user
  namespace. The [demo](docs/fleet.md#run-the-demo-on-your-machine) and the acceptance test run the script themselves.

## Install

Each version has two public images, for `linux/amd64` and `linux/arm64`, and a Helm chart that
names them. The chart pins the runtime image by digest.

```sh
helm upgrade --install box-operator oci://ghcr.io/boxfleet/charts/box-operator --version <version> \
  --namespace box-operator-system --create-namespace
```

Without Helm, apply the `install.yaml` file of the
[release](https://github.com/boxfleet/strands-box-operator/releases):

```sh
kubectl apply --server-side -f install.yaml
```

| Image | Content |
| --- | --- |
| `ghcr.io/boxfleet/strands-box-operator:<version>` | The operator and the gateway |
| `ghcr.io/boxfleet/strands-box-runtime:<version>` | The launcher and the Box helpers that the operator copies into each agent pod |

### Example agents

This needs a version newer than 0.1.5. To see the operator work on a new cluster, add `--set examples.enabled=true` to the Helm command.
The chart then makes the namespace `box-examples` with five small agents. They need no model key:
each agent tries two addresses every ten seconds and prints `REACHED` or `BLOCKED`.

| Agent | Policy | What you see |
| --- | --- | --- |
| `open` | `example-open` | It reaches each site |
| `scoped` | `example-scoped` | It reaches `pypi.org` only |
| `offline` | `example-offline` | It runs commands and reaches no site |
| `model-caller` | `example-model` | It reaches the Anthropic API only, and sends no key |
| `guarded` | `example-open` | Its own policy permits each site. The guard `example-guard` of the namespace stops the cloud metadata service |

```sh
kubectl -n box-examples get boxes
kubectl -n box-examples logs scoped-0 -c box
```

Helm makes the agents and their policies after the install, because their kinds do not exist before
the CRDs do. Each `helm upgrade` makes them again, so a change that you make to an example does not
stay. To remove the examples, set `examples.enabled=false` and delete their policies:

```sh
kubectl delete boxpolicy -l box.strandsagents.com/example=true
```

### More

- [Move from the group `strands.example.com`](docs/upgrade.md), for versions before 0.1.0.
- [Settings](docs/settings.md) of the operator, and how to send the records of each box to a dashboard.
- [Strands Fleet in the same console](docs/fleet.md), also as a demo on your machine.
- [Build your own images and publish a version](docs/build-and-release.md).

## Try it

The examples are in this repository:

```sh
git clone https://github.com/boxfleet/strands-box-operator
cd strands-box-operator
kubectl apply -f config/samples/strands_v1alpha1_boxpolicy.yaml
kubectl apply -f config/samples/strands_v1alpha1_box.yaml
kubectl -n agents wait box agent-a --for=condition=Ready --timeout=5m
kubectl -n agents logs agent-a-0 -c box -f
```

The agent reaches two sites:

```text
SITE example.com REACHED
SITE pypi.org REACHED
```

Apply the guard. It approves one site for every agent of the namespace:

```sh
kubectl apply -f config/samples/strands_v1alpha1_guard.yaml
```

A few seconds later, in the same pod:

```text
SITE example.com BLOCKED
SITE pypi.org REACHED
```

The report names both policies:

```sh
kubectl get boxreport agents.agent-a -o yaml
```

Delete the guard, and the agent reaches both sites again:

```sh
kubectl delete boxpolicy egress-guard
```

## Test a policy with attacks

[boxtester](https://github.com/boxtester-dev/boxtester) tries known attacks on an agent and reports
which of them its policy stops. It creates a `BoxTest` with your `kubectl`, and the operator makes
each attempt in a copy of the agent.

```sh
boxtester list                                    # the attacks, and the rules that stop them
boxtester run operator agent-a -n agents
boxtester run operator agent-a -n agents --attack toxic-flow --rule github_writes_stay_in_acme
```

`--rule` adds a rule to the policy for the test only, so you see whether it stops the attack, and
which normal work it stops too. The exit code is 0 when the policy stops every attack, 1 when one
works, and 2 when a result is not clear.

The operator has the same attacks. In a version newer than 0.1.6, a `BoxTest` can name
them, with no `boxtester` command:

```sh
kubectl create -f config/samples/strands_v1alpha1_boxtest_attacks.yaml
```

## Run equal agents behind one address

This needs a version newer than 0.1.5. A `BoxSet` is to a `Box` what a Deployment is to a pod: you write the agent one time and set the
number of copies.

```sh
kubectl apply -f config/samples/strands_v1alpha1_boxpolicy.yaml
kubectl apply -f config/samples/strands_v1alpha1_boxset.yaml
kubectl -n agents get boxset web
kubectl -n agents get boxes
```

The operator makes the Boxes `web-0`, `web-1` and `web-2`. Each one is a normal Box: it has its own
report, the guards of the namespace reach it, and it shows in the console.

The template of the sample has a port, so the operator also makes the Service `web`. From another
pod of the cluster:

```sh
curl http://web.agents:8080/
```

- **One caller stays with one agent.** An agent keeps a conversation in memory, so the Service
  sends each caller address to the same agent.
- **Scale** with `kubectl -n agents scale boxset web --replicas=5`. The operator removes the
  agents with the highest index first.
- **A changed template** reaches one agent at a time. The operator changes the next agent only
  when each changed agent is ready.
- **No policy rule covers a caller.** Box relays each connection to the agent. Use a
  `NetworkPolicy` to decide who can reach the port.

A single `Box` takes the same `ports` field. The operator opens the port on its pod and makes no
Service for it.

## The console

```sh
kubectl -n box-operator-system port-forward service/box-operator-gateway 8080:80
```

Open <http://localhost:8080> and sign in with a Kubernetes token. The gateway keeps no credential:
each action runs with your token. The chart holds the `ClusterRole` `box-operator-gateway-user-role`
with the access the console uses. Bind it to the people who manage Boxes, for example:

```sh
kubectl create serviceaccount box-admin -n box-operator-system
kubectl create clusterrolebinding box-admin \
  --clusterrole=box-operator-gateway-user-role \
  --serviceaccount=box-operator-system:box-admin
kubectl create token box-admin -n box-operator-system
```

In the console you can, with forms and clicks:

- see for each agent whether it is protected, and what it can reach, run and read;
- create a Box or a policy, also from a template;
- give an agent a policy, or give one policy to several agents;
- see every policy on an agent, its own and the guards of its namespace;
- add a guard to a namespace, and make a guard skip one agent;
- allow or block a site in a policy.

YAML stays for the fields that the forms do not show.

## Related projects

| Project | What it does |
| --- | --- |
| **Strands Box Operator** (this one) | Runs each agent in a Strands Box on Kubernetes and changes its policy while it runs. |
| [Strands Fleet](https://github.com/boxfleet/fleet) | Shows live what each agent calls and what its policy denies. |
| [Box Sensor](https://github.com/boxfleet/sensor) | Sees each TCP connection of a box in the kernel, also one that goes around Box. |
| [boxtester](https://github.com/boxtester-dev/boxtester) | Tests your sandbox settings on your machine and in CI. |

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

This project is not part of Strands Box.

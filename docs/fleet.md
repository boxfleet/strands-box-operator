# Strands Fleet

[Strands Fleet](https://github.com/boxfleet/fleet) shows live what each agent calls and what its policy denies.

## Strands Fleet in the same console

The gateway can serve a [Strands Fleet](architecture.md#strands-fleet-behind-the-gateway) hub
under `/fleet/`, so one address and one sign-in give the live view and the management pages. Set
the gateway arguments in the chart:

```yaml
gateway:
  args:
    - --fleet-url=http://fleet-hub.fleet.svc:4319
    - --fleet-policy=fleet
```

A person reads Fleet when the cluster lets their token `get` the `BoxPolicy` of `--fleet-policy`,
and changes the policy from Fleet when it lets them `patch` it.

## Run the demo on your machine

One command runs the operator, the console and [Strands Fleet](https://github.com/boxfleet/fleet) on
a local kind cluster. You need Docker, kind, kubectl, helm and a clone of Strands Fleet.

```sh
FLEET_DIR=../fleet hack/demo.sh   # creates the kind cluster box-operator-demo, builds and installs
hack/demo.sh open                 # in another terminal: the console at http://localhost:8080
```

The script prints a sign-in token. The first build of the runtime image compiles Box and takes
several minutes. `hack/demo.sh token` prints a new token and `hack/demo.sh delete` deletes the
cluster. The script keeps the cluster credentials in `bin/demo.kubeconfig` and does not read or change
your kubectl config. To use kubectl on the demo cluster: `KUBECONFIG=bin/demo.kubeconfig kubectl ...`.

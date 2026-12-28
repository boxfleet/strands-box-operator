#!/usr/bin/env bash
# Runs the operator, its console and Strands Fleet on a local kind cluster.
#
#   hack/demo.sh          create the cluster, build, install, print how to open the console
#   hack/demo.sh token    print a new sign-in token
#   hack/demo.sh open     forward the console to http://localhost:$PORT
#   hack/demo.sh delete   delete the cluster
#
# FLEET_DIR is a clone of Strands Fleet on its box-operator branch. Default: ../fleet.
set -euo pipefail

cd "$(dirname "$0")/.."
CLUSTER="${CLUSTER:-box-operator-demo}"
FLEET_DIR="${FLEET_DIR:-../fleet}"
PORT="${PORT:-8080}"
NAMESPACE=box-operator-system
# The cluster credentials go to this file, so the script never reads or changes your kubectl config.
export KUBECONFIG="$PWD/bin/demo.kubeconfig"
k() { kubectl --context "kind-$CLUSTER" "$@"; }

token() { k -n "$NAMESPACE" create token box-admin --duration=24h; }

case "${1:-up}" in
token) token; exit ;;
open) exec kubectl --context "kind-$CLUSTER" -n "$NAMESPACE" port-forward service/box-operator-gateway "$PORT:80" ;;
delete) exec kind delete cluster --name "$CLUSTER" ;;
up) ;;
*) echo "usage: hack/demo.sh [up|token|open|delete]" >&2; exit 2 ;;
esac

for tool in docker kind kubectl helm; do
  command -v "$tool" >/dev/null || { echo "$tool is not installed" >&2; exit 1; }
done
[ -f "$FLEET_DIR/examples/box-operator/hub.yaml" ] || {
  echo "No Strands Fleet clone on the box-operator branch at $FLEET_DIR. Set FLEET_DIR." >&2
  exit 1
}

mkdir -p bin
kind get clusters | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER"
"$(dirname "$0")/kind-user-namespaces.sh" "$CLUSTER"
kind export kubeconfig --name "$CLUSTER"

make docker-build IMG=example.com/box-operator:demo
make docker-build-runtime RUNTIME_IMG=example.com/box-runtime:demo
docker build --build-arg UI_BASE=/fleet/ -t example.com/fleet-hub:dev "$FLEET_DIR"
for image in example.com/box-operator:demo example.com/box-runtime:demo example.com/fleet-hub:dev; do
  kind load docker-image "$image" --name "$CLUSTER"
done

helm upgrade --install box-operator dist/chart --kube-context "kind-$CLUSTER" \
  --namespace "$NAMESPACE" --create-namespace --values hack/demo/values.yaml --wait --timeout 5m
# The images keep one tag, so a second run needs new pods to use a new build.
k -n "$NAMESPACE" rollout restart deployment
k -n "$NAMESPACE" rollout status deployment --timeout=3m
k apply -f hack/demo/admin.yaml
k apply -f "$FLEET_DIR/examples/box-operator/hub.yaml"
k -n fleet rollout restart deployment
k -n fleet rollout status deployment --timeout=3m
k apply -f "$FLEET_DIR/examples/box-operator/boxes.yaml"

cat <<DONE

The demo runs on the kind cluster $CLUSTER.

1. In another terminal:  hack/demo.sh open
2. Open http://localhost:$PORT
3. Sign in with this token (valid for 24 hours, "hack/demo.sh token" prints a new one):

$(token)
DONE

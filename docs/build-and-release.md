# Build and release

## Build your own images

```sh
make docker-build docker-push IMG=<registry>/box-operator:<tag>
make docker-build-runtime RUNTIME_IMG=<registry>/box-runtime:<tag>
docker push <registry>/box-runtime:<tag>
helm upgrade --install box-operator dist/chart \
  --namespace box-operator-system --create-namespace \
  --set manager.image.repository=<registry>/box-operator \
  --set manager.image.tag=<tag> \
  --set 'manager.env[0].name=BOX_RUNTIME_IMAGE' \
  --set 'manager.env[0].value=<registry>/box-runtime@sha256:<digest>'
```

The chart in `dist/chart` holds placeholder image names. The release workflow writes the real
names into the chart that it publishes.

## Publish a version

Push a tag `v<major>.<minor>.<patch>`. The workflow `.github/workflows/release.yml` builds the
two images on an amd64 runner and on an arm64 runner, joins them under one tag, pushes the chart
and creates the GitHub release with `install.yaml`.

## Make the bundle for OperatorHub.io

[OperatorHub.io](https://operatorhub.io) lists an operator from an OLM bundle: the install data of
one version, with the CRDs and the text of the catalog page. `config/manifests` holds that text.

```sh
make bundle VERSION=<version> \
  IMG=ghcr.io/boxfleet/strands-box-operator:<version>@sha256:<digest> \
  RUNTIME_IMG=ghcr.io/boxfleet/strands-box-runtime:<version>@sha256:<digest>
```

The command writes `bundle/` and validates it. Git does not track `bundle/`: copy `bundle/manifests`
and `bundle/metadata` to `operators/strands-box-operator/<version>/` in a pull request to
[k8s-operatorhub/community-operators](https://github.com/k8s-operatorhub/community-operators).

OLM installs the operator for all namespaces, in the namespace of the subscription. It makes the
service account and the role bindings itself, from the bundle.

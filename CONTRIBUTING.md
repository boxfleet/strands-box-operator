# Contributing

Thank you for helping. [Where the code is](#where-the-code-is) lists the folders and what GitHub
checks. [docs/architecture.md](docs/architecture.md) is the source of truth for the design.

## Run the checks

You need the Go version in `go.mod` and `make`. The Makefile downloads its Go tools into `bin/`.

| Command | What it does | Also needs |
| --- | --- | --- |
| `make test` | Unit tests, and controller tests against a local API server | |
| `make lint` | The linter. `make lint-fix` repairs what it can | |
| `make test-e2e` | Builds both images, creates a Kind cluster and runs the acceptance test | Docker, kind, kubectl, helm |
| `node --test test/ui/console.test.mjs` | Tests of the console scripts | Node |

`make test-e2e` uses its own cluster, `box-operator-test-e2e`, and does not touch your kubectl
context. It deletes the cluster when the test passes. After a failure the cluster stays, so that you
can look at it with `KUBECONFIG=bin/e2e.kubeconfig kubectl ...`, and `make cleanup-test-e2e` deletes it. If Box does not start on your machine, see
[Requirements](README.md#requirements).

## Generated files

Do not edit these by hand. Change the source, run the command and commit the result.

| After a change to | Run |
| --- | --- |
| The types or `+kubebuilder` markers in Go | `make manifests generate helm-chart` |
| Files under `config/` or `hack/chart` | `make helm-chart` |

`make helm-chart` regenerates `dist/chart` and `dist/install.yaml`. It needs `perl` and
[kubebuilder](https://book.kubebuilder.io/). Use the kubebuilder version that
[checks.yml](.github/workflows/checks.yml) names, because another version can write different files.

## Pull requests

- Keep each pull request to one change, and link its issue.
- Say what changes and why, and how you tested it.
- Add or update a test when behavior changes, and update the docs that describe it.
- Run `make test` and `make lint` first. Run `make test-e2e` too when you change how a Box starts or
  how a policy reaches it. GitHub runs all three on each pull request.
- Commit the generated files. The "Checks" workflow generates them again and fails on a difference.

## Where the code is

The project follows the [Kubebuilder](https://book.kubebuilder.io/) layout:

| Path | Content |
| --- | --- |
| `api/v1alpha1` | The `Box`, `BoxPolicy`, `BoxReport`, `BoxTest` and `BoxSet` types |
| `api/v1alpha2` | The stored version of `BoxPolicy` |
| `internal/controller` | The four reconcilers, the readiness check and the report collector |
| `internal/boxconfig` | Composes the policy file and renders `box.toml` |
| `internal/records` | Reads the control records of a box |
| `internal/gateway`, `cmd/gateway` | The console and its API |
| `internal/boxlet`, `cmd/boxlet` | The in-pod helper: install, passwd, and the commands of a test pod |
| `internal/boxtest` | A test pod: the attempts, the fake sites, the evidence and the result rules |
| `internal/attacks` | The attacks of boxtester, and the rule for their result |
| `launcher` | The Rust launcher: starts Box through its library and reloads its policy |
| `Dockerfile.runtime` | The runtime image: the launcher and the Box helpers from one pinned Box commit |
| `dist/chart` | The Helm chart |
| `site` | The website. It repeats the features, the quick start and the GIF (in dark colors) of the README, so change both |
| `test/e2e` | The acceptance test |
| `test/ui` | The tests of the console scripts |

GitHub runs these on each push and pull request:

| Workflow | What it checks |
| --- | --- |
| Tests, Lint | Unit and controller tests, the linter |
| E2E Tests | The acceptance test in both workload modes, with an attack test |
| Test Chart | The chart installs on a cluster |
| Checks | Generated files are up to date, the console scripts, known vulnerabilities in the Go code, secrets in the history |
| Release | A dry run of the release: both images on amd64 and arm64, an image scan, the chart package |

The Website workflow publishes `site` when a change reaches `main`.

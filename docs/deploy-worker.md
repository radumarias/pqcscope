# Running pqcscope as a worker

This page covers the container image and a generic example for running pqcscope as a batch worker: something hands it a directory of code, it scans it, writes reports and exits. It does not assume a particular agent harness. If your harness can run a container image with environment variables and mounted volumes, this is enough to start with.

## Build the image

```bash
docker build -t pqcscope-worker .
```

The build is two-stage. The first stage compiles the CLI with `CGO_ENABLED=1` on the `golang` image, because the tree-sitter detectors are C code. The second stage is `debian:bookworm-slim` with only the binary and the worker script, running as the numeric user `10001`. Pass `--build-arg GO_VERSION=<version>` to build with another Go release; `go.mod` needs 1.24 or later.

## Run a scan

```bash
mkdir -p out && chmod 0777 out    # the container user is not you
docker run --rm --read-only \
  -v "$PWD:/work:ro" -v "$PWD/out:/out" \
  pqcscope-worker
echo "exit: $?"
```

The worker scans `/work`, writes the reports to `/out` and exits with the scan's status.

| Exit | Meaning |
| --- | --- |
| 0 | The scan finished and no finding trips the gate |
| 2 | Findings at or above `PQCSCOPE_FAIL_ON` in product paths |
| 1 | Anything else: unreadable path, bad setting, scanner error |

Files in `/out`: `pqcscope.sarif` and `cbom.json` (one per requested format, and `pqcscope.txt` for `text`), plus `result.json` with the exit code, the path, the gate and the report names. The reports are written even when the exit code is 2.

### Settings

Environment variables, with the same meaning as the GitHub Action inputs:

| Variable | Default | Meaning |
| --- | --- | --- |
| `PQCSCOPE_PATH` | `/work` | Directory to scan |
| `PQCSCOPE_OUT_DIR` | `/out` | Directory for the reports |
| `PQCSCOPE_FORMATS` | `sarif cbom` | Space-separated list of `sarif`, `cbom`, `text` |
| `PQCSCOPE_FAIL_ON` | `high` | `low`, `medium`, `high`, or `none` to never exit 2 |
| `PQCSCOPE_FAIL_ON_INCLUDE_NONPRODUCT` | `false` | `true` lets test, vendor and docs paths trip the gate |
| `PQCSCOPE_RULES_DIR` | _(none)_ | Directory of extra YAML rule packs, mounted into the container |

Arguments after the image name go to `pqcscope scan` as they are, for example `pqcscope-worker --lang go --path-class 'integration/**=test'`.

To run the plain CLI instead of the worker, override the entrypoint: `docker run --rm --entrypoint pqcscope pqcscope-worker --help`.

## Test the image

```bash
deploy/smoke-test.sh pqcscope-worker
```

From the repository root, it checks that the container runs as a non-root user, that a fixture scan exits 2 and writes the reports, that `PQCSCOPE_FAIL_ON=none` and a clean fixture exit 0, and that a missing path exits 1. Set `CONTAINER_CLI=podman` to use Podman. The `Docker image` workflow runs the same script on every pull request.

## Run it on Kubernetes

[`deploy/kubernetes/job.yaml`](../deploy/kubernetes/job.yaml) is an example Job. An init container clones the repository into an `emptyDir`, and the scan container mounts it read-only. The pod has a non-root user, a read-only root filesystem, dropped capabilities and no service account token. The reports go to a second `emptyDir`, and the example prints `result.json` to the Job log. A real deployment needs a step that moves the reports out of the pod, such as an upload to object storage, a sidecar, or whatever the harness collects results with. The manifest has not been applied to a cluster yet.

## Not done yet

- The image is not published to a registry, and there is no release tag. Until there is one, build from a commit and pin that commit.
- The worker takes a directory. Fetching the code, queueing jobs and collecting the reports belong to the harness.
- Nothing is specific to a harness yet. Once one is chosen, its worker definition goes next to the Kubernetes example.

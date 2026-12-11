# Running pqcscope as a worker

This page covers the container image and a generic example for running pqcscope as a batch worker: something hands it a directory of code, it scans it, writes reports and exits. It does not assume a particular agent harness. If your harness can run a container image with environment variables and mounted volumes, this is enough to start with.

## Get the image

Published images are on GitHub Container Registry, for linux/amd64 and linux/arm64:

| Tag | Points at |
| --- | --- |
| `ghcr.io/radumarias/pqcscope:<version>` (e.g. `0.1.0`) and `:<major>.<minor>` | A release tag `v<version>` |
| `ghcr.io/radumarias/pqcscope:latest` | The newest release tag (never an untagged commit) |
| `ghcr.io/radumarias/pqcscope:main` | The tip of `main` |
| `ghcr.io/radumarias/pqcscope:sha-<short>` | One commit of `main` |

```bash
docker pull ghcr.io/radumarias/pqcscope:latest
```

The `Docker image` workflow publishes them: on every push to `main` and every `v*` tag, after the smoke test passes, it builds both platforms with Buildx (arm64 under QEMU, because the cgo build is native per platform) and pushes with the workflow's `GITHUB_TOKEN` (`packages: write`). Pull requests only build and smoke-test; they never push. For production, pin a release tag or a digest. A newly created GHCR package is private until its visibility is set to public in the package settings.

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

[`deploy/kubernetes/job.yaml`](../deploy/kubernetes/job.yaml) is an example Job in three steps:

1. **fetch** (init container) clones the repository into an `emptyDir`.
2. **scan** (init container) runs the worker from `ghcr.io/radumarias/pqcscope` with the code mounted read-only and writes the reports to a second `emptyDir`. It saves the worker's exit code in `/out/exit_code` and exits 0 itself, because a failed init container would stop the pod before the reports leave it.
3. **export** (main container) prints `result.json` to the log, gets the reports out, and exits with the scan's code. So the Job succeeds on 0 and fails on 2 (findings) or 1 (error), and `backoffLimit: 0` keeps a finding from being retried.

Two ways to get the reports out:

- **Upload to S3-compatible storage.** Set `S3_BUCKET` (and `S3_ENDPOINT` for MinIO, Cloudflare R2, Ceph and others) in the export container, and create the `pqcscope-s3` Secret with `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. The reports go to `s3://$S3_BUCKET/$S3_PREFIX/<pod name>/`. A failed upload fails the Job.
- **Copy them by hand.** With `S3_BUCKET` empty, the export container holds for `HOLD_SECONDS` (default 600) so the files can be read:

  ```bash
  pod=$(kubectl get pods -l job-name=pqcscope-scan -o name | head -n1)
  for f in result.json pqcscope.sarif cbom.json pqcscope.txt; do
    kubectl exec "$pod" -c export -- cat "/out/$f" > "$f"
  done
  ```

  `kubectl exec ... cat` needs no `tar` in the image, which `kubectl cp` would.

Every container runs as user 10001 with a read-only root filesystem, dropped capabilities and no privilege escalation, and the pod has no service account token. The scan itself makes no network calls; only the clone and the upload do. The manifest has not been applied to a real cluster yet. Pin the `alpine/git` and `amazon/aws-cli` images before using it.

## Agent harness contract

The harness is not chosen yet. [`deploy/harness/pqcscope-worker.yaml`](../deploy/harness/pqcscope-worker.yaml) is a generic definition to translate into the harness's own format once it is. It gives:

- **Runtime:** the image and platforms, the non-root user, a read-only root filesystem, no network, resources and a timeout.
- **Inputs:** the `/work` mount (required, read-only), an optional `/rules` mount, the environment variables in the table above with their defaults and allowed values, and extra arguments passed to `pqcscope scan`.
- **Outputs:** the `/out` mount and its files: `result.json` (always written), `pqcscope.sarif`, `cbom.json` and `pqcscope.txt`, with media types.
- **Exit codes:** 0 success, 2 findings (not an error; do not retry), 1 error (retrying the same input does not help). The harness should collect `/out` on every exit code.

## Not done yet

- The worker takes a directory. Fetching the code, queueing jobs and storing the reports belong to the harness.
- Nothing is specific to a harness yet. Once one is chosen, translate `deploy/harness/pqcscope-worker.yaml` into its worker definition and put it next to that file.

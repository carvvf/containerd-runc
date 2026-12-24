# containerd and runc custom builds

> [!NOTE]
> **Written with AI assistance.** This document was generated with the help of an AI
> assistant and may contain inaccuracies. Verify anything critical against the source code.

This repository rebuilds the official containerd and runc releases for
`linux/amd64` from their verified tagged sources. Each rebuild uses the newest
Go patch of the toolchain upstream builds with and the smallest module upgrades
that remove fixable vulnerabilities, then qualifies the binaries and publishes
them as GitHub Release assets. Upstream code is never modified.

Official releases embed the Go standard library and modules of their build day.
A fix in either reaches them only with the next upstream release. On 2026-11-12
the newest official containerd 2.3.7 and runc 1.5.3 binaries showed 23 fixable
HIGH/CRITICAL Trivy findings (20 and 3), all in Go 1.26.9 or in Go modules.
Rebuilt with Go 1.26.11 and four targeted module upgrades, they showed none.

The binaries are the external container runtime of `ragtime-rag-orch`, which
selects the published releases through their attestation; see
[Consumption](#consumption).

> [!IMPORTANT]
> **Status: prototype.** The publication workflows run on `master`. The first
> releases, `containerd-2.3.7-custom.1` and `runc-1.5.3-custom.1`, were
> published on 2026-11-12, followed the same day by `custom.2` of both from a
> manual dispatch. A `ragtime-rag-orch` three-node lab setup and an identical
> suite update passed with the `custom.2` pair on 2026-11-12 and 2026-11-13.
> Replacing the runtime of an installed suite with a newer pair has not been
> exercised yet.

## Release lines

| Component | Automatic selection | Floor | Go toolchain | Build base |
| --- | --- | --- | --- | --- |
| containerd | Stable releases of `CONTAINERD_SERIES` | `2.3.7` | Newest patch of the Go minor in upstream's release Dockerfile | `ubuntu:22.04` by digest |
| runc | Stable releases of `RUNC_SERIES` | `1.5.2` | Newest patch of the Go minor in upstream's Dockerfile | `debian:trixie` by digest |
| libseccomp, libpathrs | Versions and checksums declared by the runc release | — | — | built by runc's scripts |
| Trivy | Stable `0.76.x` container | `0.76.1` | — | — |

The containerd floor keeps the ExecSync drain fix first released in 2.3.5,
which is why the suite runs an external runtime. A new release line, floor or
Go minor is a reviewed change, not an automatic one. `CONTAINERD_SERIES` and
`RUNC_SERIES` in `tools/build_inputs.py` are the only copies of the lines; a
floor below a new line is still satisfied, so a line change needs no floor
change, only a floor review.

The lines follow the K3s release that `ragtime-rag-orch` qualifies, not
upstream's newest release: the suite ignores a line it has not adopted, and only
the configured line receives rebuilds. They are reviewed when the suite
qualifies another K3s release, against the containerd line that K3s embeds, the
Kubernetes versions and end of life in containerd's
[RELEASES.md](https://github.com/containerd/containerd/blob/main/RELEASES.md),
and the runc version that containerd release is tested with
(`script/setup/runc-version`). Nothing announces a new line. On 2026-12-24
containerd 2.3 is an LTS line, supported until 2028-04-30 and for Kubernetes
1.35 to 1.37, and K3s `v1.36.8+k3s1` and `v1.37.4+k3s1` embed 2.3.8; containerd
2.3.9 is tested with runc 1.5.3.

## Build policy

1. **Source.** The official tag, verified against the commit it names.
2. **Toolchain.** The newest stable patch of the Go minor that upstream's own
   release build uses, from go.dev's release index, verified by SHA-256. The
   `go` directive in `go.mod` is not used for this: runc 1.5.3 declares
   `go 1.25.0` but is officially built with Go 1.26.
3. **Modules.** Only modules with fixable HIGH/CRITICAL findings are raised,
   each to the smallest fixed version in its major. The first set comes from a
   scan of the official binaries; each candidate scan can add more, up to three
   rounds. Blanket upgrades are rejected: in the 2026-11-12 trial,
   `go get -u=patch` broke containerd's `TestOpenUserFileCapsReads`
   (`moby/sys/user` 0.4.1) and raised unrelated minor versions (`bbolt` 1.5,
   `grpc` 1.84). When an upgrade raises the `go` directive (runc: 1.25 to 1.26
   for `golang.org/x/net` 0.62.0), `godebug default=go<original>` keeps
   upstream's runtime defaults. `go mod vendor` and `go mod verify` follow.
4. **Build method.** As upstream: containerd `make release` (dynamic
   `containerd`, `ctr` and `containerd-stress`, static
   `containerd-shim-runc-v2`); runc `make static` with libseccomp and libpathrs
   built by upstream's `script/build-seccomp.sh` and `script/build-libpathrs.sh`,
   statically linked (`static-pie`), with the same build tags.
5. **Version.** `<version>-custom.<N>`, reported by `containerd --version`, the
   CRI `RuntimeVersion` (`v2.3.7-custom.1`) and `runc --version`
   (`1.5.3-custom.1`). Local checks use `<version>-check`.

## Qualification

A candidate is published only after all of these pass on the exact files:

1. **Trivy.** Go binary analysis of every published executable, blocking on
   fixable HIGH/CRITICAL findings; findings without a released fix are reported
   and do not block. They emit explicit GitHub warning annotations with the CVE,
   package, installed version and target, also when the active release needs no
   rebuild. Their details remain in the job summary and retained evidence. A clean
   rebuild succeeds without a vulnerability warning or notification failure.
   The report must list every expected binary, because Trivy
   skips Go binaries that are not executable. libpathrs's `Cargo.lock` is scanned
   separately: the Rust code linked into runc is invisible to the Go analysis.
   libseccomp (C) is not covered by the scanner.
2. **Upstream unit tests.** containerd `make test` as a non-root user; runc
   `make localunittest` as root in a privileged container, as upstream's
   `make unittest` does, with `-vet=off` because the raised `go` directive makes
   vet reject upstream test code. runc's test helpers link libpathrs
   dynamically, so its library directory is registered with the loader, as
   upstream CI does by installing libpathrs into `/usr`. Checkpoint, systemd and
   cgroup v1 tests skip in this environment.
3. **CRI smoke test.** containerd and runc together in a privileged container:
   versions, image pulls, pod and container lifecycle, non-root `ExecSync` with
   all capabilities dropped, bounded `ExecSync` timeout and I/O drain, cleanup and
   a clean shutdown.

## Releases and assets

Each component is an independent line with immutable releases:

1. `containerd-<version>-custom.<N>`: the `make release` tarball
   `containerd-<version>-custom.<N>-linux-amd64.tar.gz`.
2. `runc-<version>-custom.<N>`: `runc.amd64` and the libseccomp and libpathrs
   source archives with their signatures, as upstream ships them.

Every release also carries `SHA256SUMS`, `inputs.json` (source commit, Go
release and checksum, base digest, module upgrades, scanner version),
`build.json` (reported version, Go toolchain, this repository's commit and the
SHA-256 of every binary), `go.mod.diff`, the Trivy reports and a build
provenance attestation:

```bash
gh attestation verify runc.amd64 --repo carvvf/containerd-runc
```

Publication has two steps. The pipeline creates a draft release with every
asset and checks each uploaded size and digest; the workflow then attests the
staged files and publishes the draft, verifying the result again. A failed run
can leave a draft behind: its tag number is never reused. Releases are not
marked as the repository's latest, because the two lines are independent.

Releases are never modified or deleted, because consumers pin their assets by
URL and hash.

## Local build and checks

Requirements: system Python 3 with its standard library, Bash, Git, Docker with
Buildx and a running Linux daemon, and outbound HTTPS. GitHub API calls use
`GH_TOKEN`, then `GITHUB_TOKEN`, then an existing `gh` login, then anonymous
access. No virtual environment is needed.

```bash
/usr/bin/python3 -m unittest discover -s tests -p 'test_*.py'
/usr/bin/python3 -m tools.pipeline check --component all
```

`check` resolves the inputs, builds, scans and tests both components, runs the
CRI smoke test with the two candidates together, and never publishes. Binaries
use the version `<version>-check`. Reports, logs and binaries stay in the
ignored `build/<component>/` directories (`inputs.json`, `build.json`,
`trivy-*.json`, `upstream-tests.log`, `out/`). The smoke test needs a privileged
container. Builds use no shared remote cache.

```bash
/usr/bin/python3 -m tools.build_inputs --component runc   # print resolved inputs only
/usr/bin/python3 -m tools.scan                             # rescan the existing build/
```

The VS Code tasks follow the sibling repositories: `Build: build and qualify
local binaries` (default build), `Trivy: scan CVE`, `Test: CRI smoke` and
`Test: all` (default test: offline tests, lints and the smoke test on the
existing build).

## CI lifecycle

1. Pull requests run offline checks and the full `check` qualification without
   publishing.
2. A push to `master`, the daily scheduled scan and manual dispatch run the
   publication pipeline per component, containerd first. It rebuilds when the
   resolved inputs (module upgrades excluded, since each build derives them)
   differ from the active release, or a file the build reads changed since its
   commit (anything but documentation, agent instructions, editor settings and
   the Renovate configuration), when a rescan of the active release finds
   fixable findings, when no release exists, or on `force_rebuild`. A current,
   clean release completes without rebuilding. The smoke test pairs the
   candidate with the other component's active release, or with its official
   binaries before the first release.
3. The weekly retention job deletes completed workflow runs older than 60 days.
   It never touches releases.
4. `renovate.yml` runs Renovate weekly (Monday night, Europe/Rome) and on demand
   as the `ragtime-renovate` GitHub App, whose client ID is the repository
   variable `RENOVATE_APP_CLIENT_ID` and private key the secret
   `RENOVATE_APP_PRIVATE_KEY`. It never proposes a containerd or runc release
   line, which follows the suite ([release lines](#release-lines)). Ticking a box
   on the Dependency Dashboard issue (a retry) starts a run at once instead of at
   the weekly one; Renovate's own edits of the issue start none. Merging one of
   Renovate's pull requests also starts a run, so the dashboard and the next cumulative
   pull request follow the merge instead of the weekly run. New GitHub Actions
   versions and a new Trivy line go in one cumulative pull request. Renovate
   leaves alone the Go minor and the build bases, which follow upstream's
   release builds, and the module upgrades, which follow the findings. Nothing
   is merged automatically. Pull requests validate `renovate.json5` with the
   Renovate release `renovate.yml` runs.
5. Both Dockerfiles run the package index update, the upgrade and the install
   through `docker/retry.sh`, mounted for the command only: up to five attempts
   with pauses of 30, 60, 90 and 120 seconds, with `--error-on=any` so that an
   unreachable source fails the update too (apt only warns about one and exits 0).
   A mirror that is mid-sync or an archive unreachable for a few minutes no longer
   fails a build at once; a failure that outlasts every attempt still fails it.
   apt downloads every package before it unpacks any, so a repeated upgrade or
   install starts from a clean state.
6. GitHub API reads, the release publication (`PATCH`), the downloads of build
   inputs and release assets, and the base-image digest reads are retried the
   same way while the service fails transiently (a 408, 425, 429, 5xx answer, a
   broken connection or a timeout), as during the GHCR outage of 2026-12-02.
   `RETRY_ATTEMPTS` and `RETRY_DELAY` change the attempts and the first pause.
   The draft creation and the asset uploads (`POST`) and the deletion of
   workflow runs (`DELETE`) are not retried: repeating them after a lost answer
   could duplicate a release or asset, or fail on a run already deleted. A rate
   limit with its reset time, a refusal or a missing resource fails at once, and
   downloaded content is verified against its checksum after every attempt.

## Consumption

`ragtime-rag-orch` runs these builds as the external runtime of its three-node
suite:

1. **Setup** takes, for each line, the newest published, non-draft,
   non-prerelease release at or above the floor, ordered by upstream patch and
   then by build number. Before any node changes it verifies `SHA256SUMS` with
   `gh attestation verify`, accepting only `.github/workflows/ci.yml` on
   `refs/heads/master` and GitHub-hosted runners as the signer, checks that
   `build.json` and `inputs.json` match their attested checksums and describe
   the release, and records the pair. Nodes download the assets from
   `https://github.com/` without credentials and verify sizes, archive checksums
   and binary hashes before staging.
2. **Suite update** replaces the runtime one server at a time when a newer pair
   is published.

The tag and version scheme, the asset names, `SHA256SUMS`, `build.json`,
`inputs.json` and the signer workflow are therefore a contract with that suite:
changing any of them breaks its release selection (see
[Release and compatibility policy](AGENTS.md#release-and-compatibility-policy)).
See `docs/k3s_containerd_runtime.md` in `ragtime-rag-orch` for its side.

## License

The repository's own files are licensed under the Apache License 2.0. The
rebuilt components keep their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Trivy catalog request resilience

The resolver fetches Docker Hub's Trivy tag catalog through
`scripts/trivy/fetch-tags.sh`. Each page gets at most four HTTP attempts with 2, 4 and
8 second backoff, a 5 second connection timeout, at most 30 seconds per transfer, and
a 150 second budget including waits. A valid `Retry-After` delay is respected; a hint
that would exhaust the budget stops resolution instead of retrying early.

Retries cover catalog 404 responses, transient HTTP statuses, DNS/connection failures,
timeouts and interrupted transfers. The 404 exception applies only to the allowlisted
Trivy catalog URLs, never to missing image manifests or other services. Authentication,
certificate validation and local configuration errors fail immediately. HTTPS verification
stays enabled and each failed attempt's body and headers are discarded. Successful
recovery emits informational stderr messages, not GitHub warning annotations.

The Python/jq resolver validates every page and the complete tag count before selecting
a stable patch of the reviewed line at or above its floor. Malformed or incomplete JSON,
invalid pagination and persistent failures remain errors. No cached/older scanner or
`latest` fallback is introduced. Existing versions, schedules and publication gates stay
unchanged. Scanner reuse between workflow phases is a separate change.

The offline regression tests replace curl and sleep with local fixtures; they never
contact a registry, download an image or wait through real retry delays. From the
repository root, use system Python's standard library after the required test approval:

```bash
/usr/bin/python3 -m unittest discover -s scripts/trivy -p test_resolver.py
```

No application virtual environment or dependency update is required for these tests.

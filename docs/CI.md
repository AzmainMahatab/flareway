# Build and integration automation

The phase-8 workflow files are implemented locally. They have not been linted, executed on GitHub or used to
build release artifacts yet. The completed phase-7 checks remain the latest executed verification of the application.

## Workflows

| File | Trigger | Work |
|---|---|---|
| [`ci.yml`](../.github/workflows/ci.yml) | Branch push, pull request, manual dispatch, reusable call | Rust formatting, Clippy and workspace tests on Ubuntu 24.04, Windows 2025 and macOS 15; Bun/workerd tests; Ruff and actionlint |
| [`upstream-drift.yml`](../.github/workflows/upstream-drift.yml) | Monday 04:23 UTC or manual dispatch | Compare current cloudflared source against the reviewed revision |
| [`live-edge.yml`](../.github/workflows/live-edge.yml) | Monday 04:41 UTC or manual dispatch | Real HTTP/2 and QUIC registration/reuse/unregister, followed by incompatible-ALPN fallback |
| [`release-builds.yml`](../.github/workflows/release-builds.yml) | `v*` tag push or manual dispatch | Run CI gates, build native release binaries, smoke test, package and upload archives/checksums |

Rust 1.98.1 is pinned in `rust-toolchain.toml`; Cargo builds/tests use `--locked`. Bun 1.4.2 installs the existing
lockfile with `--frozen-lockfile`. GitHub Actions are pinned to reviewed full commit hashes, with release versions
beside the references. Ordinary CI has no Cloudflare account or inbox credentials. Rust CLI tests require OpenSSH.

## Upstream drift

The baseline is cloudflared `059f86a8ddde4f0d71fc97e85dc58522d8baa43a`, the revision reviewed for ADR 010.
Watched sources cover registration/control, HTTP/2 headers, QUIC selection/framing/half-close, feature flags,
discovery, embedded Cloudflare roots, Cap'n Proto schemas, configuration RPC and quick-tunnel broker authentication.
Entire protocol/broker directories are included where new files could affect the contract.

A source difference exits nonzero and leaves its diff in the workflow log. Fetch failures also fail the job.
This is a conservative review signal: even comment or test changes can require inspection. It neither establishes
semantic incompatibility nor automatically updates the baseline. Review the diff, change the implementation or
tests if needed, then advance the baseline with supporting evidence. Broker service changes can occur without
client source changes; source drift alone does not verify the hosted login service.

## Live edge checks

The scheduled fixture uses account-free quick tunnels and creates no relay Workers. It requires real Cloudflare
DNS/API access and outbound TCP/UDP 7844; a failing QUIC path fails the forced-QUIC test. The fallback experiment
uses a rejected ALPN, rather than pretending to reproduce dropped UDP packets.

The test commands run serially and the pipeline uses explicit Bash `pipefail`, preserving failures through `tee`.
Logs are uploaded even after a failed test step; artifact names include the run attempt so reruns keep earlier
diagnostics. Workflow concurrency avoids cancelling an existing edge run. Account-level recovery/auth tests remain
available through `tools/live_relay.py`; these workflows do not consume a token or send OTP mail.

## Release artifacts

| Runner | Target | Archive |
|---|---|---|
| Ubuntu 24.04 x64 | `x86_64-unknown-linux-musl` | `.tar.gz` |
| Ubuntu 24.04 ARM64 | `aarch64-unknown-linux-musl` | `.tar.gz` |
| Windows 2025 x64 | `x86_64-pc-windows-msvc` | `.zip` |
| macOS 15 ARM64 | `aarch64-apple-darwin` | `.tar.gz` |

Linux runners install their native `musl-tools` compiler and select it explicitly for the corresponding target.
Each binary is built with the committed release profile, then executed with `--version` on its native runner.
PowerShell packaging reads structured `cargo metadata`, requires exactly one `flareway` package and rejects
any tag other than `v<Cargo version>`. A manual dispatch packages the checked-out Cargo version without creating a tag.

Archives are named `flareway-<version>-<target>` and contain the executable, README/features/spec/architecture,
the documentation directory and `proto/NOTICE`. Each archive has a `.sha256` companion containing its SHA-256
digest and filename. Work files stay in ignored `scratch/release/`; only final archives/checksums are uploaded.
Artifacts include the run attempt in their upload name; reruns do not overwrite earlier uploads.

The workflow does not publish a GitHub Release, create a tag, choose a project license or publish a crate.
The project license remains undecided; `proto/NOTICE` describes vendored material rather than licensing the project.
No Git remote or secrets were configured while writing these workflows.

## Remaining verification

Run actionlint and the local gates, then execute the CI and release matrices on hosted runners. Inspect native
musl linkage, archive contents/checksums and the binary smoke-test results. Exercise the drift workflow with both
an unchanged reviewed revision and a deliberate source difference, and confirm live test failures propagate to
the job result. These checks were deferred, so no cross-platform build or workflow success is claimed yet.

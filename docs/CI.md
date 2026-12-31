# Build and integration automation

The repository follows the `trusted-repo` baseline ([R28](roadmap/R28.md#r28-adopt-trusted-repo-baseline)) with MPL-2.0 licensing ([R1](roadmap/R1.md#r1-choose-a-project-license)), repository-wide LF line endings (`.gitattributes` and `.editorconfig`), `cargo-deny` supply-chain enforcement (`deny.toml`), grouped daily Dependabot updates (`.github/dependabot.yml`), GitHub immutable releases, and attested release packaging (`release.yml`, published for `v0.1.0` in [R5](roadmap/R5.md#r5-publish-v010)).

## Workflows

| File | Trigger | Work |
|---|---|---|
| [`ci.yml`](../.github/workflows/ci.yml) | Owner branch pushes, PRs into `main`, manual dispatch | Rustfmt, `cargo-deny` (`deny.toml`), Clippy/tests on Ubuntu 24.04, Windows x64, Windows 11 ARM64 and macOS 15; Clippy for Android; TypeScript checks and Bun/workerd tests; Ruff and actionlint |
| [`release.yml`](../.github/workflows/release.yml) | `v*` tag push or manual dispatch (`draft`, `prerelease`) | Read version from `Cargo.toml`, tag/changelog (`github-tag-action@v7`), build 5 native release targets, smoke test per architecture, Sigstore build provenance + `gh attestation verify`, LF `SHA256SUMS.txt` + `sha256sum -c`, publish GitHub Release |
| [`upstream-drift.yml`](../.github/workflows/upstream-drift.yml) | Monday 04:23 UTC or manual dispatch | Compare current cloudflared source against the reviewed revision |
| [`live-edge.yml`](../.github/workflows/live-edge.yml) | Monday 04:41 UTC or manual dispatch (`include_relay`, `protocol`) | Ubuntu 24.04 & macOS 15 real HTTP/2 and QUIC reuse/fallback + live `quick`/`proxy`/SSH-alias checks; optional manual `relay` job runs account-backed `serve`/cleanup checks |

Rust `1.100.1` is pinned in `rust-toolchain.toml`; Cargo checks and release builds use `--locked`. Bun `1.5.0` installs the existing lockfile with `--frozen-lockfile`. GitHub Actions sit on their latest major release tags (`@vN`) verified by the `trusted-repo` checks and kept current by daily grouped Dependabot PRs. Ordinary CI has no Cloudflare account or inbox credentials. Rust CLI and smoke tests require OpenSSH.

## Upstream drift

The baseline is cloudflared `00b084f2a66c8035b0028b416c57b784f5a5bd08` (Release `2026.12.2`).
Watched sources cover registration/control, HTTP/2 headers, QUIC selection/framing/half-close, feature flags,
discovery, embedded Cloudflare roots, Cap'n Proto schemas, configuration RPC and quick-tunnel broker authentication.
Entire protocol/broker directories are included where new files could affect the contract.

A source difference exits nonzero and leaves its diff in the workflow log. Fetch failures also fail the job.
This is a conservative review signal: even comment or test changes can require inspection. It neither establishes
semantic incompatibility nor automatically updates the baseline. Review the diff, change the implementation or
tests if needed, then advance the baseline with supporting evidence. Broker service changes can occur without
client source changes; source drift alone does not verify the hosted login service.

## Live edge checks

The scheduled fixture runs on both Ubuntu 24.04 and macOS 15 using account-free quick tunnels and creates no relay Workers. It requires real Cloudflare DNS/API access and outbound TCP/UDP 7844; a failing QUIC path fails the forced-QUIC test. It runs HTTP/2 and QUIC registration/reuse/unregister checks, incompatible-ALPN and silent UDP packet-drop fallback checks, and a full `flareway quick` + `proxy` + SSH/SFTP + managed OpenSSH alias check via `tools/live_relay.py --quick`.

The test commands run serially and the pipeline uses explicit Bash `pipefail`, preserving failures through `tee`.
Logs are uploaded even after a failed test step; artifact names include the runner OS and run attempt so reruns keep earlier diagnostics. Workflow concurrency avoids cancelling an existing edge run. Manual `workflow_dispatch` accepts `include_relay=true` to also run the account-backed `tools/live_relay.py --from-env` `serve`/recovery/cleanup suite on Ubuntu 24.04 and macOS 15 when `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` repository secrets are configured; scheduled runs never touch secrets or send OTP mail.

## Release artifacts

| Runner | Target | Archive |
|---|---|---|
| Ubuntu 24.04 x64 | `x86_64-unknown-linux-musl` | `.tar.gz` |
| Ubuntu 24.04 ARM64 | `aarch64-unknown-linux-musl` | `.tar.gz` |
| Windows 2025 x64 | `x86_64-pc-windows-msvc` | `.zip` |
| Windows 11 ARM64 | `aarch64-pc-windows-msvc` | `.zip` |
| macOS 15 ARM64 | `aarch64-apple-darwin` | `.tar.gz` |

Linux runners install `musl-tools` and select `musl-gcc` explicitly. The `version` stage reads the workspace manifest with `.github/scripts/cargo-version.py`, rejects mismatched tags or already-released versions, and skips creating a tag on draft runs (`dry_run: true`). Each archive is named `flareway-v<version>-<target>` and contains the executable, `LICENSE` (MPL-2.0), `README.md`, `FEATURES.md`, `SPEC.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/`, `proto/NOTICE`, shell completions and the `flareway.1` manual page. Each build job signs a Sigstore build-provenance attestation (`actions/attest-build-provenance@v4`).

The `smoke` stage unpacks every archive on a runner matching its own OS and CPU architecture via `.github/scripts/smoke-release.ps1`, verifies static musl linkage (`readelf -l -d`, refusing `PT_INTERP` and `DT_NEEDED`), confirms `--version` matches the tag, and runs `.github/scripts/smoke-scenario.ps1` (`status`, `ssh add`/`ssh -G`/`ssh remove`, `completions bash`, `man`). The `publish` stage verifies every archive's provenance (`gh attestation verify --signer-workflow`), consolidates a pure-LF `SHA256SUMS.txt`, checks it with `sha256sum -c`, and publishes via `softprops/action-gh-release@v3` with categories from `.github/release.yml`.

## Verification status

- **R49 (v0.2.0):** Draft run `51877525375` built and smoke-tested all 5 targets. The draft's archives passed the checksum, provenance and live checks, and that same draft was published as immutable [`v0.2.0`](https://github.com/AzmainMahatab/flareway/releases/tag/v0.2.0) ([R49](roadmap/R49.md#r49-publish-v020)).
- **R2 & R3 (`review/status-roadmap`):** Earlier hosted `release-builds.yml` run `45063538097` verified Linux/Windows/macOS CI and all 4 initial release archives (`pt_interp=False`, `dt_needed=0`, SHA-256 checksums, `flareway.exe --version`); `Live Cloudflare edge` (`39714637828`, `43873069305`) and `Cloudflared drift` (`45065801612` passing; `41445976626`/`42621602663`/`43870621972` failing on drift) are also proven.
- **R28 (`trusted-repo` baseline on `main`):** Local `normalize_eol.py`, `trusted-repo` `verify.ts --release-ready`, `cargo deny --locked check`, Rust `1.100.0` workspace gates (`146 passed; 0 failed; 5 ignored`), Bun tests (`7 pass`), Ruff, actionlint and local Windows `--release` `smoke-release.ps1` passed; hosted CI run `45068099147` (`aaa8ad9`) passed all 8 jobs including `Formatting`, `Advisories, Licences & Sources`, `Python and workflow lint`, `Worker runtime`, `ubuntu-24.04`, `macos-15`, `windows-11-arm`, and `windows-latest` ([R28](roadmap/R28.md#r28-adopt-trusted-repo-baseline)).
- **R10 (Linux & macOS live runtime verification):** Hosted `Live Cloudflare edge` run `46243554631` (`include_relay=true`, `protocol=quic`, commit `dc826a9`) passed all 4/4 jobs across `ubuntu-24.04` and `macos-15` (`Live Edge & Quick` and `Live Relay Serve`), proving live `serve`, `quick`, `proxy`, SSH/SFTP, managed OpenSSH aliases, QUIC/HTTP/2 fallback, and `cleanup` on both platforms ([R10](roadmap/R10.md#r10-linux-and-macos-runtime-verification)).
- **R5 (Release publication):** Enabled GitHub immutable releases and public visibility on `AzmainMahatab/flareway`, verified draft release run `46245176043` (12/12 green) locally, deleted the draft, and published immutable [`v0.1.0`](https://github.com/AzmainMahatab/flareway/releases/tag/v0.1.0) via run `46246588058` (12/12 green across all 5 native targets, smoke tests, Sigstore `gh attestation verify`, and `sha256sum -c SHA256SUMS.txt`) ([R5](roadmap/R5.md#r5-publish-v010)).

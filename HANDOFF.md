# Handoff

> Updated: 2026-10-04 21:28 UTC · Agent: Codex · Branch: main @ 3ae79a9

## 1) Goal

flareway is a native Rust Cloudflare tunnel connector plus a small relay Worker giving SSH and development HTTP
a fixed, free workers.dev URL without an owned domain or cloudflared. Phases 0–7 are complete and live verified.
Phase 8's CI/drift/live/release workflow definitions are written locally. The user explicitly deferred verification,
including WSL/Docker checks, and requested local YAML files without GitHub upload. No question, OTP or process is pending.
Scoped account-test authorization persists, but this phase used no account credentials or inbox access.

## 2) Current state

- Phase-8 implementation: `3ae79a9 chore: add build and integration workflows` (11 files, 467 insertions/7 deletions).
  Prior QUIC implementation/handoff: `f1d7d6f` / `f54c0ca`; auth implementation/handoff: `f1db3cb` / `862b8cd`.
- Four `.github/workflows/*.yml` files are written. **They have not been linted or executed. No new tests/builds ran.**
  No Git remote, secrets, tag or GitHub Release was configured or uploaded. User preference overrides ordinary gate execution.
- `ci.yml`: branch pushes, PRs, manual dispatch and reusable calls; Rust fmt/Clippy/tests on Ubuntu 24.04,
  Windows 2025 and macOS 15; locked Bun/workerd tests; Ruff and actionlint 1.7.12 via the runner's Go toolchain.
- `upstream-drift.yml`: weekly Monday 04:23 UTC/manual; compare current cloudflared against reviewed commit
  `059f86a8ddde4f0d71fc97e85dc58522d8baa43a`. Watch control/headers/H2/QUIC, discovery, roots, features, schemas,
  configuration and quicktunnelauth. Differences and fetch errors fail; there is no automatic baseline update.
- `live-edge.yml`: weekly Monday 04:41 UTC/manual; serial account-free HTTP/2 and QUIC reuse/shutdown plus
  rejected-ALPN fallback. Explicit Bash pipefail preserves test failures through tee. Logs retain separate run attempts.
- `release-builds.yml`: matching `v<Cargo version>` tag/manual; calls CI first, then native builds/smoke tests for
  Linux musl x64/ARM64, Windows x64 and macOS ARM64. Explicit musl compilers, structured Cargo metadata, archives,
  SHA-256 companions and attempt-specific artifacts. It uploads workflow artifacts, not a published GitHub Release.
- `rust-toolchain.toml` pins 1.98.1 with rustfmt/Clippy. Cargo/Bun lockfiles are consumed; Bun 1.4.2 and uv 0.11.29
  match installed tools. Actions use full release commit pins verified through public GitHub release/ref metadata.
- **Latest executed application gates remain phase 7, before the new configuration:** `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` → **136 Rust tests passed**
  (42 binary unit, 3 CLI, 13 auth, 68 edge, 10 relay); `bun test` → **5 passed**; Ruff lint/format passed.
  Five real-network tests are ignored ordinarily. Bun uses real workerd through Miniflare/current workerd override.
- QUIC defaults through `auto`, with independent sticky HTTP/2 fallback per HA keeper; explicit protocol overrides exist.
  Typed transport failures retry the same edge over H2. Registration refusals never switch; edge retry flag/delay win.
  Client UUID, credentials and ingress are shared. Native QUIC adds `support_quic_eof`, not datagram/WARP features.
- Quinn 0.11.12: existing trusted roots, TLS 1.3, SNI `quic.cftunnel.com`, ALPN `argotunnel`, 1 s keepalive/5 s idle;
  default 1200-byte initial MTU, 1024 bidi streams, 1 MiB/stream and 4 MiB/connection credit. Uni/datagrams disabled.
  Registration uses the first outgoing bidi stream; incoming data/RPC signatures and version `01` precede bounded
  unpacked metadata/body. Metadata is capped at 1 MiB/512 segments. 101, duplicate headers/cookies and obs-text survive.
- Typed origin/auth adapters share H2 and QUIC without H2 inside QUIC. Request FIN/cancellation leaves responses writable;
  incomplete writers reset. Normal control close code 0 becomes EOF, abnormal/partial frames fail. Authoritative
  registration results survive simultaneous control completion. Unregister/handlers drain up to 30 s. Config RPC
  exports capability 0, acknowledges versions and keeps ingress local; private-network TCP receives a native error.
- Phase-7 real evidence: QUIC four-connection reuse/shutdown **7.31 s**, real rejected-ALPN H2 fallback **9.39 s**;
  account recovery QUIC **222.11 s**, H2 **218.01 s**; QUIC public → SSH-secret → OTP → public **175.76 s**.
  HTTP fixed/chunked 2 MiB roundtrips, HEAD, app WebSockets, SSH, managed aliases and 64 KiB SFTP passed;
  reuse/replacement at the same fixed URL, four unregisters, binding removal and cleanup were verified.
  Every disposable Worker, including failed runs, was confirmed deleted. No personal SSH config changed.
- HTTP is public by default. Email rules are exact addresses/exact-domain wildcards; the Cloudflare broker sends mail.
  SSH secret files contain 32–256 visible ASCII bytes with optional LF/CRLF; profiles persist only canonical paths.
  Protection requires a persisted random relay proof and fixed host; readiness and signed callback have explicit gates.
  Origins never receive owned auth headers/cookies. Public/OTP changes replace quick credentials, retaining the fixed URL.
- Auth enforces ES256, issuer/audience/key/state/host/email/time. Assertions ≤2 min; pending login 10 min;
  browser-bound single-use tickets 60 s; sessions ≤4 h or remaining identity. Bounded state spans all HA connections;
  restart clears it. JWKS: 5 s/1 MiB fetch, 24 h cache, 1 min unknown-key cooldown. See ADR 009 for full boundaries.
- Private state checkpoints mode/proof/target and script/date/secret fingerprint. Existing owned Workers use version
  uploads, empty binding retention and 100% deployment; private files use Unix 0600 or Windows owner/SYSTEM/Admin ACLs.
- Phase-6 actual email/browser OTP passed in **304.63 s** with authorized Gmail, returned to `/.test/otp-success`;
  isolated tab closed, no code saved, no connected messages read. `projects@micronetbd.org` is explicitly NOT authorized.
  Unattended actual OTP requires an authorized inbox reader. `--auth` sends no mail; `--browser-email` adds real login.
- Rust relay migration findings remain in `docs/research/rust-relay.md` (`f1b2dd5`): Rust/Wasm needs generated JS,
  adds build/maintenance costs, performance unmeasured. ADR 004 retains the small JavaScript Worker; no migration occurred.
- Existing limits: QUIC HTTP trailers require forced H2; no throughput/CPU comparison, UDP packet-drop firewall test,
  Linux/macOS QUIC runtime or cross-Go config RPC test. Startup upstream 530 convergence can last about a minute;
  readiness bounds are unchanged. Natural expiry/key rotation, live DNS changes and dependency-bound deletion remain untested live.

## 3) Active files

- `.github/workflows/ci.yml`, `upstream-drift.yml`, `live-edge.yml`, `release-builds.yml`: new local definitions.
- `rust-toolchain.toml`: shared Rust compiler/component pin; no dependency lockfile upgrades were made this phase.
- `docs/CI.md`, `docs/adr/011-build-and-integration-automation.md`: triggers, contracts, packaging and pending checks.
- `README.md`, `FEATURES.md`, `ARCHITECTURE.md`, `docs/ROADMAP.md`: automation descriptions explicitly mark execution pending.
- `crates/flareway-edge/src/`: native transport/RPC/metadata/ingress; ADR 010 documents the completed QUIC design.
- `crates/flareway-auth/src/`, `crates/flareway-relay/src/`, `crates/flareway/src/`: auth, publishing, CLI/state/client kernels.
- `crates/flareway-edge/tests/live_edge.rs`, `crates/flareway/src/serve_cmd/live_tests.rs`, `tools/live_relay.py`:
  existing ignored fixtures; account driver takes `--protocol auto|quic|http2`, optional auth/browser modes.
- `scratch/phase7/cloudflared`: source at the reviewed `059f86a` revision. Final real logs: `scratch/phase7/auth-quic/`,
  `recovery-quic-final/`, `recovery-http2/`; failed logs: `scratch/phase7/recovery-quic/`. Phase-6 browser logs remain ignored.
- `scratch/phase8/research_tools.ps1`: public action/tool release metadata retrieval; all scratch data is ignored.

## 4) Changes made

- Wrote phase-8 workflow definitions with minimal read permissions, pinned actions/tools and separate ordinary/network gates.
- Added native release version validation, smoke-test commands, documentation/notices, checksums and artifact uploads.
- Static lifecycle/error review (§3/§4/§8) set explicit Bash pipefail and attempt-specific artifact names. No execution
  checks were performed after deferral; workflow correctness and platform support are unverified.
- Updated README/features/architecture/roadmap and ADR 011 without calling the unexecuted phase complete.
- Implementation is committed with Codex attribution. Uncommitted: no implementation files; this handoff update follows.
  No credentials, codes, scratch files, node_modules or build artifacts are committed. No remote exists.

## 5) Failed attempts

- Initial inventory found actionlint/Zig absent, Docker's daemon unavailable and no WSL Rust commands. This did not
  block authoring YAML. The user clarified remote/upload are unnecessary and deferred verification; no installs/builds followed.
- First QUIC unregister saw ConnectionLost(ApplicationClosed(0)); normal-control EOF mapping and waiting during drain fixed it.
- First QUIC recovery failed after **272.14 s**: control sent a terminal refusal and completed in one poll; its result
  was lost as generic EdgeClosed. Consuming the authoritative oneshot fixed it; real QUIC/H2 recovery reruns passed.
- Quinn implicitly FINs dropped writers. RAII reset fixed false successful EOF on truncated responses; preserve the UDP regression.
- Concurrent build/live testing hit Windows LNK1104 because a fixture held the executable; serialized runs then passed.
- Earlier script uploads retained encrypted bindings; version deployment plus unconditional auth filtering fixed the reverse transition.
  Stable Miniflare needed a current workerd override. OpenSSH Include rejects percent expansion; proxy/identity/secret paths support it.
- Preserve email parsing, auth leakage, path, carrier flush/close and state regressions. Missing UUID refusals initially retry for
  about 31 s; honor the wire hint. UUID.cfargotunnel.com forwarding failed, VPC was beta-free rejected, capnp-rpc was non-Send.
  Retain the quick relay and cancellation-safe handwritten RPC. Do not copy the unlicensed libcfd reference.

## 6) Next steps

1. When the user resumes verification, lint the four workflows and run local gates; do not start checks under the current deferral.
2. Later execute hosted CI/live/drift/release matrices, test intentional drift/failure cases and inspect binary linkage,
   archive/checksum contents and smoke results. See `docs/CI.md`; retain "verification pending" until there is evidence.
3. GitHub upload, remote setup, license selection and release publication remain separate user decisions; no approval is pending.

Constraints / open questions:
- Token source: `../pyflared/scratch/token.txt`, dashboard-format Account ID / Your API Token labels plus unrelated R2 keys.
  Never print/copy it into this repository; plain CLI token-file input is a separate format.
- Account contains unrelated resources: only disposable `flareway-test-` fixtures, only exact-name deletion; no bulk cleanup.
  No connected-inbox permission. Current workflows need no Cloudflare token or inbox.
- Native Rust core and permanently free hosting remain requirements; the embedded JS relay is intentional.
- No project LICENSE or remote yet. External Worker edits/deletion need that name's JSON reset while stopped; local locks
  do not serialize external editors. Files are synced, containing directories are not synced for power-loss durability.

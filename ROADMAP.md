# Roadmap

Phases 0–7 are built and live verified against the real Cloudflare edge; phase 8 (automation) is written but has
never run. Their history is under [Completed phases](#completed-phases). Open work is tracked below as one line per
item: `[ ]` open, `[~]` in progress, `[x]` done, `[-]` dropped.

Review baseline (2026-10-21, branch `review/status-roadmap`): rustfmt and Clippy clean; 136 Rust tests and 7 Bun
tests pass. The OpenSSH CLI test needs Windows OpenSSH first on `PATH` (see S2).

## Release readiness

- [ ] R1 Choose a project license — a `LICENSE` file exists, README states it, and release archives include it.
- [x] R2 Lint and dry-run the workflows locally — actionlint passes on all four workflow files and the local gates pass. Verified 2026-10-22: actionlint 1.7.12 with shellcheck 0.11.0 clean on all four workflows; Ruff and local gates pass.
- [ ] R3 Execute hosted CI, drift, live-edge and release matrices — CI is green on Linux/Windows/macOS. Release archives build, musl binaries are static and checksums verify. The drift job fails on a deliberate source difference.
- [~] R4 Install documentation — README has an Install section (release archive, `cargo install --git`) and upgrade/uninstall notes. Source install documented and checked 2026-10-22; release-archive steps wait for R5.
- [ ] R5 Publish v0.1.0 — remote configured, tag pushed, GitHub Release carries the archives and checksums produced by R3.

## Reliability

- [x] R6 Retry initial edge discovery — a transient DNS/network failure at startup retries with backoff instead of exiting. Verified 2026-10-21: undiscovered-cycle unit test, live QUIC reuse/shutdown test, workspace gates.
- [x] R7 Retry transient provisioning and API failures — quick-tunnel provisioning and Cloudflare API 5xx/transport errors retry with bounded backoff; 4xx refusals stay fatal. Verified 2026-10-21: retry-policy and error-classification unit tests, live quick-tunnel smoke run, workspace gates.
- [ ] R8 Resolve the relay 502 colo anomaly — reproduce with `x-flareway-offline-reason` (open since phase 3), then fix or document the cause.
- [x] R9 Reconnect jitter — `tunnel::retry_delay` is deterministic, while cloudflared's `BackoffTimer` draws its delay from `github.com/cloudflare/backoff`. Confirm that package's distribution and match it so HA connections and many connectors do not reconnect in lockstep. Verified 2026-10-21 against cloudflare/backoff's source: full jitter below the same 1-32 s ceilings; unit tests and workspace gates.
- [ ] R10 Linux and macOS runtime verification — live `serve`/`quick`/`proxy`, SSH aliases and QUIC run on both platforms.
- [ ] R11 Measure QUIC against HTTP/2 — throughput/CPU numbers and a UDP packet-drop fallback test recorded in ADR 010.

## Security and platform

- [ ] R12 Native Windows ACLs — replace the `whoami.exe`/`icacls.exe` subprocesses (resolved through `PATH`, run on every state save) with the Win32 security API through a maintained crate. The resulting ACL is verified identical.
- [x] R13 Security document — `SECURITY.md` states the threat model (relay proof, quick-host bypass, token scope, OTP limits) and how to report issues. Done 2026-10-22: SECURITY.md; private vulnerability reporting must be enabled on the GitHub repository.
- [ ] R14 Git for Windows OpenSSH — `ssh add` produces Include paths that MSYS OpenSSH (Git Bash's `ssh`) also reads, or refuses with a clear message.

## Features

- [ ] R15 Background service — `flareway service install|uninstall` for a systemd user unit, a launchd agent and Windows, with restart on failure.
- [x] R16 Status command — `flareway status` lists saved tunnels per account and name, the deployed host and whether a connector holds the lock, without network access. Done 2026-10-22: listing test with a held lock, a stopped tunnel and an unreadable file; render test; gates.
- [ ] R17 Generic TCP forwarding — `serve --tcp NAME=ADDR` routes `/.flareway/tcp/NAME`, and a client `flareway forward` binds a local port to it (databases, RDP, VNC).
- [ ] R18 Multiple HTTP routes — path-prefix routes to several local HTTP origins on one tunnel.
- [ ] R19 Configuration file — an optional profile file reproduces `serve` options for services and long command lines.
- [x] R20 Shell completions and man page — generated from the clap definitions. Verified 2026-10-22: generation test against the real CLI, five shells and the manual page generated locally with byte-exact LF output, gates.
- [x] R21 IPv6 edge option — `--edge-ip-version auto|4|6`; edge discovery is fixed to IPv4 today. Done 2026-10-22 for 4|6 (auto split out as R25): parser test, IPv6 smoke run reached IPv6 edges (this host has no IPv6 route), gates.
- [ ] R25 Automatic edge IP family — `--edge-ip-version auto` uses both families with a defined order and fallback, so dual-stack and IPv6-only hosts need no flag.
- [ ] R22 Health reporting — a local status endpoint or status file exposes connection count, protocol and readiness for monitoring.

## Documentation

- [x] R23 Separate user and contributor docs — README keeps install, usage and troubleshooting; verification and live-test detail moves to `docs/TESTING.md`; add `CONTRIBUTING.md` and `CHANGELOG.md`. Done 2026-10-22: docs/TESTING.md, CONTRIBUTING.md, CHANGELOG.md; README keeps install and usage; links checked.
- [x] R24 Troubleshooting guide — missing `workers.dev` subdomain, token permissions, blocked UDP 7844, held state lock, startup 530s and offline-page reasons. Done 2026-10-22: docs/TROUBLESHOOTING.md quotes the actual error and log texts.

## Side quests

- [x] S1 Duplicate CI runs — `ci.yml` triggers on pushes to every branch and on `pull_request`, so a PR branch runs the matrix twice. Fixed 2026-10-22: pushes run CI only on main; pull requests cover branches.
- [ ] S2 CLI test depends on which `ssh` is first on `PATH` — `managed_profiles_work_with_real_openssh_and_restore_personal_config` fails under Git Bash (MSYS OpenSSH 10.5p1 ignores the Windows-path Include) and passes with Windows OpenSSH 10.0p2.
- [x] S3 Long lines inside `tokio::select!` — rustfmt skips macro bodies; `connection.rs:136-138` and `quic_connection.rs:152,167` exceed 120 columns. Fixed 2026-10-22: the three registration blocks share Dial::announce; remaining long lines are strings and comments rustfmt leaves alone.
- [x] S4 Token maps keyed by raw secrets — `flow.rs` stores pending/ticket/session entries in `BTreeMap<Secret, _>`, so lookups compare attacker-supplied cookies byte by byte; keying by a SHA-256 digest removes the ordering side channel and lets `Secret` drop `PartialOrd`/`Ord`. Fixed 2026-10-22: maps keyed by SecretKey digests, constant-time Secret equality; cargo-mutants on secret.rs/flow.rs 51 caught, 1 equivalent (Debug output emptied still discloses nothing).
- [x] S5 Readiness probe rebuilds its HTTP client — `ready.rs` builds a new `reqwest::Client` (TLS roots included) every 2 s probe. Fixed 2026-10-22: one client per readiness wait with a Cloudflare DNS resolver, pooling off; live quick-tunnel announcement.

## Library candidates

None yet.

## Completed phases

Each phase ended with a live test against the real Cloudflare edge.

| Phase | Scope | Status |
|---|---|---|
| 0 | Workspace, vendored schemas and CA roots, generated bindings, docs and ADRs | done |
| 1 | Native HTTP/2 connector: discovery, TLS, registration RPC, 4 HA connections with backoff, HTTP and WebSocket proxy, TCP-over-WebSocket, `flareway quick` | done: live HTTP served; 50 MiB byte-identical at 3.4 MiB/s |
| 2 | `flareway proxy` SSH client (stdin/stdout ⇄ WebSocket); live SSH and SFTP through `quick` | done: OpenSSH login and exec in 1.7 s; SFTP 100 MiB both ways byte-identical at about 3 MiB/s; a 150 s idle session reused |
| 3 | Relay Worker deploy: Cloudflare REST client, token config, `workers.dev` enablement, readiness polling, re-pointing, fixed URL (`flareway serve`) | done: the fixed URL was announced 13–25 s after start; HTTP, redirect rewrite, SSH, and SFTP 100 MiB both ways (3.0 / 3.3 MiB/s, byte-identical) through `workers.dev`; the offline page appears when the connector is down; a restart re-points the same URL. **Open:** in 2 of 6 runs some relay requests via one colo got 502 for up to about 2 min (about 4% in one sample), while direct quick-host requests never failed. It didn't reproduce in 380 later requests. The Worker now reports `x-flareway-offline-reason` to diagnose the next occurrence. |
| 4 | Resilience: persist and reuse quick credentials, re-provision on "Tunnel not found", edge rediscovery, graceful-shutdown test | done: real account-level test reused persisted credentials without another Worker deployment, replaced credentials after an injected unused UUID caused an actual terminal edge refusal, and re-pointed the same fixed URL. HTTP, an SSH command and byte-identical 64 KiB SFTP roundtrips passed on all three starts; all 4 connections unregistered each time; exact test Worker deletion verified. The edge initially requested retries for 31 s before making the refusal terminal. The account-free reuse/shutdown test also passed. DNS-change recovery remains unit-tested; natural 30 min expiry was not repeated. |
| 5 | Client UX: `~/.ssh/config` upsert with safe permissions, cleanup of our own resources | done: real OpenSSH used generated aliases through the fixed relay on initial/reused/recovered sessions, including a proxy executable with spaces and a percent sign. Repeated add/remove preserved personal config. Native Windows ACL inspection confirmed owner/SYSTEM/Administrators grants without inheritance. Cleanup refused the active connector and an intentionally untagged test Worker, then authenticated from a token file, removed Worker/state and succeeded on repeat; exact absence verified. 96 Rust tests and 2 Bun tests pass; fmt, Clippy and Ruff pass. Linux/macOS runtime and dependency-bound deletion were not exercised live. |
| 6 | Email-OTP protected HTTP through the relay; optional relay shared secret for SSH | done: real broker email OTP returned automatically to the original fixed-host path in an isolated Chrome context. Public → SSH-secret → OTP → public passed HTTP, real SSH commands, generated aliases and byte-identical 64 KiB SFTP in all modes. Direct quick-host access and absent/wrong SSH keys were refused; no auth data reached HTTP origins. Version deployments removed encrypted bindings when protection was disabled; four deployments and exact Worker deletion were verified. Auth state, claims, browser binding, replay and expiry have automated tests. Fully unattended real OTP additionally needs an authorized inbox reader. See ADR 009 for verification and limits. |
| 7 | QUIC transport (quinn), with `support_quic_eof` | done: QUIC-first auto mode with independent HTTP/2 fallback; explicit protocol overrides. Real QUIC registered/unregistered all four connections and reused credentials. A rejected QUIC ALPN fell back to real HTTP/2. Forced-QUIC and forced-HTTP/2 fixed URL tests passed saved-credential reuse, terminal-refusal replacement, HTTP fixed/chunked 2 MiB roundtrips, HEAD, application WebSockets, SSH, managed aliases and byte-identical 64 KiB SFTP; QUIC public → SSH-secret → OTP → public also passed and encrypted bindings disappeared. Disposable Workers were deleted. Request FIN, read cancellation, response resets and control-close semantics have loopback QUIC regressions. Gates: 136 Rust tests, 5 Bun tests, rustfmt, Clippy and Ruff pass. HTTP trailers require HTTP/2; comparative throughput, firewall packet-drop fallback and Linux/macOS QUIC runtime remain unmeasured. See ADR 010. |
| 8 | CI: fmt, clippy, tests; cloudflared drift check; scheduled live edge test; release builds (musl, arm64, Windows) | implemented, verification deferred: four workflow files define native Rust gates on Linux/Windows/macOS, real Worker runtime tests, Ruff/actionlint, weekly source drift and account-free edge checks, plus version-checked release archives and SHA-256 checksums for Linux musl x64/ARM64, Windows x64 and macOS ARM64. Rust and action revisions are pinned. The user requested local files only and deferred workflow/build execution, including WSL/Docker checks; no GitHub upload, hosted run or release publication occurred. See ADR 011 and docs/CI.md. |

# Handoff

> Updated: 2026-10-02 18:05 UTC · Agent: Codex · Branch: main @ b2ec16c

## 1) Goal

flareway is a native Rust Cloudflare tunnel connector plus a relay Worker giving SSH and development HTTP a
fixed, free `workers.dev` URL without an owned domain or `cloudflared`. Phases 0–4 are implemented and verified
against the real edge. The user explicitly confirmed the account-level test, which passed and was cleaned up.
Phase 4 is complete; next is phase 5, SSH configuration management and resource cleanup.

## 2) Current state

- Implementation commits: `9508ab5` fixes the carrier assertion lint; `a7e6438` implements resilience and logging.
- `b2ec16c` adds real account verification and fixes relay URL forwarding and SSH announcements.
- `serve` reuses saved quick credentials, replaces permanently refused credentials, and keeps the same relay URL.
  A freshly provisioned tunnel refused before registration stops rather than repeatedly provisioning.
- Successful relay deployment is recorded separately from provisioned credentials. Only a changed or previously
  undeployed hostname uploads the Worker; unfinished deployment remains pending across restart.
- State is isolated per account and Worker name, atomically replaced, validated on load, and protected by an OS
  ownership lock. Malformed/unreadable state is an error; missing state provisions a tunnel.
- Each HA keeper rediscovers addresses after every address in its assigned region fails registration. Healthy
  connections continue serving. Discovery errors are reported and retried with backoff.
- One command-owned Ctrl-C listener spans tunnel replacements. Setup and publishing futures are cancelled on
  shutdown; fatal refusal stops publishing immediately while registered sibling connections drain.
- Independently filtered console and daily rotating file logging is implemented. URL announcements and proxy
  bytes are documented stdout data output; runtime failures log diagnostics and exit nonzero.
- Latest checks on Windows, Rust 1.99.0: `cargo fmt --all --check` passes;
  `cargo clippy --workspace --all-targets -- -D warnings` passes without warnings;
  `cargo test --workspace` passes **84 tests** (29 binary unit, 1 CLI integration, 46 edge unit, 8 relay unit).
  Two opt-in real-network tests are ignored by the ordinary suite. Both Bun URL tests also pass; Worker JS type
  checking against current Cloudflare declarations and Ruff lint/format checks on the live driver pass.
- **Verified live this session:**
  `cargo test -p flareway-edge --test live_edge -- --ignored --exact live_graceful_shutdown_and_credential_reuse`
  passed. All four connections registered and unregistered successfully, then repeated with the same credentials.
  This exercises the cancellation path used by Ctrl-C, without injecting a Windows console signal. That earlier
  account-free test required no token; the later authorized account-level test is described below.
- **Regression evidence:** 13 targeted disabled-fix mutations produced explicit failing regression tests. The TLS
  cancellation mutation was rechecked after strengthening the test to observe handshake bytes before cancelling.
  Sources were restored, then final gates passed. Logs and the script are in `scratch/resilience/` (ignored).
- **Account-level test passed:** `uv run tools/live_relay.py --token-file ../pyflared/scratch/token.txt` uses
  temporary state and real ephemeral HTTP/SSH/SFTP origins. Initial deploy, saved restart, and recovery after an
  unused UUID injected into saved state passed HTTP, readiness, an SSH command through the actual proxy executable,
  and byte-identical 64 KiB SFTP roundtrips. All four connections unregistered each time. Cloudflare deployment
  IDs/versions stayed identical on reuse; recovery created exactly one new deployment and its TARGET matched state.
  The fixed URL stayed the same. The edge requested retries for about 31 s before making the refusal terminal.
  Both generated test Workers (failed first attempt and successful rerun) were deleted and verified absent.
  The token was valid during testing, passed only through child environment, and never printed or copied here.
  Controller and connector logs are in `scratch/resilience/live/` (ignored).
- **Limits:** natural 30 min expiry was not repeated; DNS-change recovery remains unit-tested, not live-forced.
  No Windows console Ctrl-C signal was injected and no Linux/macOS build ran. Account cleanup is complete.

## 3) Active files

- `crates/flareway/src/serve_cmd.rs`: pure recovery policy over the application-owned runtime boundary;
  conditional deployment and readiness composition. Tests distinguish policy evidence from real API behavior.
- `crates/flareway/src/serve_cmd/live_tests.rs`, `tools/live_relay.py`: opt-in real account/protocol fixture,
  deployment inspection and exact Worker cleanup. `crates/flareway-relay/tests/relay.test.js`: pure URL tests.
- `crates/flareway/src/session.rs`: command interrupt ownership, cancellable setup and session publishing.
- `crates/flareway/src/state.rs`: persisted quick credentials and deployment hostname; atomic replacement and lock.
- `crates/flareway/src/platform.rs`: platform state paths and Unix directory permissions.
- `crates/flareway/src/logging.rs`: console/file filters, daily rotation, configurable retention.
- `crates/flareway/src/main.rs`: CLI logging options and logged runtime failures with nonzero status.
- `crates/flareway/src/quick_cmd.rs`, `proxy_cmd.rs`: cancellation and stdout data-output contracts.
- `crates/flareway/tests/cli.rs`: real local TCP failure checks CLI exit status, both log sinks and empty stdout.
- `crates/flareway-edge/src/tunnel.rs`: address-cycle rediscovery, backoff, stopping/unregister events.
- `crates/flareway-edge/src/connection.rs`: cancellable TCP/TLS/HTTP2 setup and unregister event reporting.
- `crates/flareway-edge/src/discovery.rs`, `quick.rs`, `error.rs`: address counts, validated quick data, typed errors.
- `crates/flareway-edge/tests/live_edge.rs`: account-free opt-in graceful shutdown and credential reuse.
- `README.md`, `FEATURES.md`, `SPEC.md`, `ARCHITECTURE.md`, `docs/ROADMAP.md`: updated behavior and verification.
- `docs/adr/007-credential-lifecycle.md`: persistence/recovery boundaries and durability assumptions.
- `docs/research/feasibility.md`: protocol reference (§4), historical live results (§8), credential reuse (§8.1), OTP (§8.2).
- `scratch/resilience/previous-handoff.md`: complete prior handoff, preserved locally for historical details.

## 4) Changes made

- Replaced detached session tasks with command/session-owned futures so replacement and cancellation release work.
- Persisted validated `QuickTunnel` data plus a deployment checkpoint, with same-directory synced temporary files
  and atomic replacement. Unix credential files use tempfile's `0600`; account directories use `0700`.
- Scoped state to `<state-root>/tunnels/<account-id>/<name>.json`, with a separate lifetime-held `<name>.lock`.
  Default root: local application data plus `flareway` on Windows/macOS; XDG state plus `flareway` on Linux.
  `FLAREWAY_STATE_DIR` overrides the root. Windows ACL hardening remains optional future work.
- Added typed recovery on permanent registration refusal and bounded fresh-tunnel refusal behavior.
- Added failure-cycle rediscovery without sharing mutable address snapshots or restarting healthy connections.
- Added `TunnelEvent::Stopping` and `Unregistered`; live testing observed all four unregister events twice.
- Added `--log` / `FLAREWAY_LOG`, `--file-log` / `FLAREWAY_FILE_LOG`, `--log-dir` / `FLAREWAY_LOG_DIR`, and
  `--log-retain` / `FLAREWAY_LOG_RETAIN`. File filter defaults to `info`, retention to 7 daily files per command.
  Logs default to `<state-root>/logs`; there is no per-file byte limit. Invalid configuration fails explicitly.
- Added ADR 007, tests, updated documentation, and descriptive commits with Codex co-author attribution.
- Fixed //-prefixed paths escaping the relay TARGET by assigning URL components separately. Real requests with
  leading slashes reached the intended origin. Announcements now accept parsed HTTPS URIs and print SSH hostnames
  without a trailing slash. Both regressions were observed failing before their fixes, then passing afterward.
- Adversarial review found the relay origin escape and malformed SSH destination (§4 boundary validation,
  §9 structured URLs); both are fixed. Cleanup stayed scoped to generated test Workers; no other findings.
This handoff is committed separately from the implementation; no source changes remain uncommitted. No remote exists.

## 5) Failed attempts

- **Tried:** first live driver appended the readiness path to a base URL ending in `/` → **Result:** double slash
  and 502 → **Lesson:** typed URL composition. This exposed the relay origin escape; fixed both harness and relay.
  The failed attempt's Worker was deleted and verified absent.
- **Initially inferred:** repeated missing-tunnel responses required overriding the retry hint → **Result:** the
  ongoing run became terminal after 31 s and recovered with existing code → **Lesson:** preserve the wire hint;
  cause text alone is not authoritative. No classifier override was introduced.
- **Tried:** initial test scaffolding used nonexistent `Ingress::new` and an async test closure borrowed its owned
  URI → **Result:** compiler errors → **Lesson:** use the existing fallback builder and an owned/ready callback.
  Corrected; final gates pass. Clippy also required explicit panic docs and ready futures for synchronous doubles.
- **Tried previously:** Worker fetch to `<uuid>.cfargotunnel.com` → **Result:** live errors 1102/1016/1042/1003 →
  **Lesson:** keep the quick-tunnel relay design. Workers VPC was rejected because it was only free during beta.
- **Tried previously:** `capnp-rpc` → **Result:** futures are not Send → **Lesson:** keep the sequential handwritten
  RPC client. Its receive framing must remain buffer-based to survive cancellation during partial reads.
- **Tried previously:** carrier without per-message flush or explicit transport shutdown → **Result:** SSH hangs
  or queued Close frames are lost to h2 reset → **Lesson:** preserve flushes, two independent directions, peer-close
  handling and transport shutdown. Do not replace the carrier with a single full-duplex loop.
- **Observed previously:** resolving a new quick hostname through Windows DNS early caches NXDOMAIN →
  **Lesson:** quick readiness uses Cloudflare DNS. Manual requests should use DNS-over-HTTPS before OS convergence.
- Do not copy from the unlicensed libcfd reference. Do not introduce compatibility shims; the project is pre-release.

## 6) Next steps

1. Phase 5: SSH configuration upsert with safe permissions, plus cleanup of flareway-owned relay resources.
   Account-level test authorization was explicitly received; the test passed and no confirmation remains pending.
   API-token file configuration is also planned; argv tokens are visible in process listings.
2. Investigate the historical intermittent relay 502 if it recurs: inspect `x-flareway-offline-reason`. Direct quick
   requests previously stayed healthy; one colo sometimes flapped for up to 2 minutes after re-pointing. The 15 s
   readiness stability window is a heuristic and cannot prove convergence in every colo.
3. Later phases are OTP protection, QUIC, CI/drift checks and releases. This run had initial routing 404/530
   responses before readiness; the known post-readiness colo flapping was not established.

Open questions / constraints:
- The original token is referenced at `../pyflared/scratch/token.txt` in a dashboard copy-paste format with labels
  "Account ID" and "Your API Token", plus unrelated R2 keys. Never print it or copy it into this repository.
  The prior handoff says its revocation was advised; it was valid during the completed live test.
- Account has unrelated user resources. Use only test Worker names with `flareway-test-`; delete them afterward
  by their exact generated names through the relay API. Never clean up other resources.
- Free and permanent services only; beta-free services are unacceptable. HTTP is public by default; OTP is optional.
  SSH authenticates with SSH keys. The JS relay is intentionally embedded; keep core connector logic in Rust.
- No LICENSE, CI, or git remote yet. LICENSE choice and remote destination need user decisions.
- Deployment state assumes the Worker remains controlled by flareway. External edits/deletion require resetting the
  name's JSON while stopped. File contents are synced, but the directory is not separately synced for power loss.
- No Windows console Ctrl-C injection was tested, and no Linux/macOS build was run in this session.

# Handoff

> Updated: 2026-10-04 21:03 UTC · Agent: Codex · Branch: main · Implementation: f1d7d6f

## 1) Goal

flareway is a native Rust Cloudflare tunnel connector plus a small relay Worker giving SSH and development HTTP
a fixed, free workers.dev URL without an owned domain or cloudflared. Phases 0–7 are complete and live verified.
The user fully authorized scoped account testing and specifically requested QUIC as the default after checking
cloudflared. No confirmation, OTP or test process is pending. The next roadmap phase is 8, CI/drift/releases.

## 2) Current state

- Implementation: `f1d7d6f feat: add native QUIC with HTTP/2 fallback`.
  Prior auth implementation: `f1db3cb`; prior verified handoff: `862b8cd`.
- `quick`, `serve` and `TunnelConfig::new` default to `auto`: QUIC first, independent HTTP/2 fallback per HA keeper.
  `--protocol quic` and `--protocol http2` force a transport. Auto switches once after a typed transport failure,
  retries the same edge and remains on HTTP/2 until that tunnel lifetime ends. Registration refusals never switch;
  the edge's retry flag/delay remain authoritative. Client UUID, credentials and ingress are shared across fallback.
- Quinn 0.11.12 uses rustls/AWS-LC, existing trusted roots, TLS 1.3, SNI `quic.cftunnel.com`, ALPN `argotunnel`.
  Vendor keepalive/idle intervals are 1 s/5 s; initial MTU is Quinn's conservative 1200 bytes. Inbound bidi streams
  are bounded at 1024, receive credit at 1 MiB/stream and 4 MiB/connection. Uni streams and datagrams are disabled.
- Registration is plain RPC on the first outbound bidi stream. Incoming streams carry six-byte data/RPC signatures;
  data adds version `01`, bounded unpacked Cap'n Proto metadata, then raw body to FIN. `support_quic_eof` is QUIC-only.
  Native metadata preserves 101, repeated headers, cookies and HTTP obs-text. Unknown/private-network TCP gets an
  explicit ConnectResponse error. Metadata allocation/traversal is bounded to 1 MiB and segment count to 512.
- Origin/auth services share typed transport adapters; there is no H2 session inside QUIC. Request FIN/cancellation
  leaves responses writable. Incomplete response writers reset on drop; explicit shutdown sends FIN. Normal control
  application close code 0 becomes EOF; abnormal closes and partial RPC frames fail. Registration oneshot results
  stay authoritative even if the control future finishes in the same poll. Unregister and handlers drain up to 30 s.
- Configuration RPC exports capability 0, acknowledges versions and refuses unsupported interfaces; ingress is local.
  Its fixed bootstrap layout is pure schema-based wire encoding, avoiding non-Send capnp-rpc runtime ClientHooks.
- Final gates: rustfmt check, Clippy with warnings denied, **136 passing Rust tests**
  (42 binary unit, 3 CLI integration, 13 auth, 68 edge, 10 relay), **5 passing Bun tests**, Ruff lint/format pass.
  Five real-network tests are ignored in ordinary runs. Bun runs real workerd through stable Miniflare with a current
  stable workerd override. CLI tests require OpenSSH. Local Rust toolchain is 1.98.1; dependencies remain locked.
- Account-free forced-QUIC registration/reuse/shutdown passed in **7.31 s**, all four connections twice.
  Real-edge incompatible-ALPN injection fell back to HTTP/2 and unregistered in **9.39 s**; no account Worker needed.
  Loopback Quinn tests use generated trusted certificates and real UDP, covering FIN, cancellation, resets and closes.
- Forced-QUIC account recovery passed in **222.11 s**, Worker `flareway-test-784633472646432ebd9fe8ae15fee39c`.
  Forced-HTTP/2 regression passed in **218.01 s**, Worker `flareway-test-e08d4b9c9be24787b3a62b0c37943b42`.
  Both verified persisted reuse without redeployment, actual unused-UUID terminal refusal/replacement at the same URL,
  fixed/chunked 2 MiB HTTP roundtrips, HEAD, application WebSockets, SSH commands, managed OpenSSH aliases and byte-identical
  64 KiB SFTP. Active/untagged cleanup refusals, token-file cleanup, repeated deletion and all four unregisters passed.
- Forced-QUIC auth passed in **175.76 s**, Worker `flareway-test-93373a029e504937abe7dc1c375314ad`.
  Public → SSH-secret → OTP → public verified four deployments, direct-host/SSH-key refusals and auth-data isolation;
  encrypted bindings disappeared after disabling protection. This sends no mail and does not repeat browser login.
  **All disposable Workers, including failed runs, were confirmed deleted. No personal SSH config was changed.**
- HTTP is public by default. `--allow-email` accepts exact addresses or exact-domain wildcards; Cloudflare's broker
  sends mail. `--ssh-secret-file` stores only a canonical file path in profiles; SSH key auth remains unchanged.
  Protection persists a random proof and requires the fixed host before dispatch; readiness is public, signed broker
  callbacks use their own gate. HTTP/WebSocket origins never receive owned auth headers/cookies, even in public mode.
- Auth claims enforce ES256, issuer/audience/key/state/host/email/time; assertion TTL ≤2 min, login state 10 min,
  single-use browser-bound ticket 60 s, session ≤4 h or remaining identity. State is bounded/shared across HA connections;
  restart clears sessions. JWKS fetch is 5 s/1 MiB, cache 24 h, unknown-key refresh cooldown 1 min. See ADR 009.
- Private tunnel state checkpoints target/proof/broker mode and script/date/secret fingerprint. Public/OTP changes
  replace quick credentials. Existing owned Workers use version uploads, empty binding retention and 100% deployment.
  Private files use Unix 0600 or Windows owner/SYSTEM/Administrators ACLs before writing. See SPEC.md and ADRs 007–009.
- Phase-6 actual broker email/browser OTP passed with the user's authorized Gmail in **304.63 s**; Chrome returned
  to `/.test/otp-success`. Its isolated tab was closed; no OTP was saved and no connected-inbox messages were read.
  The connected inbox `projects@micronetbd.org` is explicitly NOT authorized for testing or inbox access.
  Unattended real OTP requires a separately authorized inbox reader; a disposable address alone is insufficient.
- Rust relay research is saved at `docs/research/rust-relay.md` (`f1b2dd5`). Rust/Wasm needs generated JavaScript and
  adds build/maintenance costs; performance is unmeasured. ADR 004 retains the JavaScript Worker. No migration was done.
- Limits: QUIC cannot forward HTTP trailers; force HTTP/2 when needed. No comparative throughput/CPU benchmark,
  packet-drop firewall fallback, Linux/macOS QUIC run or cross-Go-runtime configuration RPC test was performed.
  Startup upstream 530 convergence sometimes lasts about a minute (62 s this phase); existing readiness bounds remain.
  Natural expiry/key rotation, live DNS changes, console Ctrl-C injection and dependency-bound deletion remain untested live.

## 3) Active files

- `crates/flareway-edge/src/quic_connection.rs`: native endpoint/control/stream lifecycle and cancellation.
- `crates/flareway-edge/src/quic_wire.rs`, `quic_wire_tests.rs`: signatures, metadata boundaries and responses.
- `crates/flareway-edge/src/transport.rs`, `transport_tests.rs`: origin adapters and real UDP half-close/reset tests.
- `crates/flareway-edge/src/tunnel.rs`, `connection.rs`, `tls.rs`, `registration.rs`, `rpc.rs`: protocol selection,
  keepers, H2/native control sharing, actual protocol events, TLS, feature selection and configuration RPC.
- `crates/flareway-edge/src/service/`: HTTP/WebSocket/TCP origins and shared authentication dispatch.
- `crates/flareway/src/transport.rs`, `quick_cmd.rs`, `serve_cmd.rs`, `session.rs`: CLI options and runtime composition.
- `crates/flareway-edge/tests/live_edge.rs`, `crates/flareway/src/serve_cmd/live_tests.rs`, `tools/live_relay.py`:
  account-free edge checks and isolated account/auth/recovery fixtures; driver accepts `--protocol auto|quic|http2`.
- `crates/flareway-auth/src/`, `crates/flareway-relay/src/`: existing auth kernel, broker validation and owned Worker APIs.
- `README.md`, `FEATURES.md`, `SPEC.md`, `ARCHITECTURE.md`, `docs/ROADMAP.md`, `docs/adr/010-quic-first-transport.md`.
- `scratch/phase7/cloudflared`: shallow vendor source at `059f86a8ddde4f0d71fc97e85dc58522d8baa43a`.
  Read `connection/protocol.go`, `quic_connection.go`, `control.go`, `tunnelrpc/quic/` and `quic/constants.go`.
- `scratch/phase7/auth-quic/`, `recovery-quic-final/`, `recovery-http2/`: final logs and exact deletion evidence.
  Earlier failed recovery logs are in `scratch/phase7/recovery-quic/`; phase-6 browser/research logs remain ignored.

## 4) Changes made

- Implemented phase 7, QUIC-first auto selection, explicit overrides and native `support_quic_eof` semantics.
- Kept pure bounded metadata parsing/encoding separate from socket and origin adapters; retained existing H2 and auth contracts.
- Added bounded configuration RPC and native private-network refusal instead of falsely reporting a successful TCP connection.
- Expanded disposable live tests with protocol choice, 2 MiB fixed/chunked HTTP, HEAD and text/binary application WebSockets.
- Adversarial review (§4 lifecycle/boundaries, §8 regressions, §9 structured input) fixed normal-control closure handling,
  lost terminal registration results, implicit FIN on aborted responses, invalid decimal Content-Length and binary header loss.
  No additional unresolved executable findings were identified. Configuration RPC's untested Go interoperability is documented.
- Superseded ADR 005 with ADR 010 and updated product docs/roadmap. Implementation includes Codex attribution.
  No remote exists. Credentials, codes, scratch files, node_modules and build artifacts are not committed.

## 5) Failed attempts

- First live QUIC reuse/shutdown registered all four connections but unregister saw ConnectionLost(ApplicationClosed(0)).
  Mapping that normal close to control EOF and waiting for the control result during drain fixed the real rerun.
- First QUIC account recovery failed after **272.14 s**: control sent a terminal refusal and completed in the same poll,
  while the outer loop observed completion as generic EdgeClosed and retried indefinitely. Consuming the authoritative
  oneshot fixed recovery; the final real QUIC and H2 runs passed. The failed Worker was confirmed deleted.
- Quinn implicitly FINs dropped send streams. An RAII reset wrapper fixed truncated unknown-length responses; the real
  UDP regression now observes an error instead of successful EOF. Preserve this behavior, not just metadata encoding.
- A concurrent full-suite build hit Windows LNK1104 because a live fixture held the test executable. Serializing live
  Rust fixtures and rebuilds resolved it; the final full workspace run passed. Do not rebuild during a live fixture.
- Earlier auth reverse transition retained encrypted bindings with script uploads; version uploads/deployments plus
  unconditional origin auth filtering fixed it. Stable Miniflare needed a current workerd override for the compatibility date.
- Earlier OpenSSH Include cannot expand percent tokens; Include paths reject them, while proxy/identity/secret paths
  support literal percent signs/spaces. Preserve auth leakage, email parser, path, carrier flush/close and state regressions.
- The edge still requests retries for a missing UUID for about 31 s before terminal refusal; never classify cause text.
  UUID.cfargotunnel.com forwarding failed, VPC was rejected as beta-free, capnp-rpc futures were not Send. Preserve the
  quick relay, cancellation-safe handwritten RPC and bidirectional carrier. Do not copy the unlicensed libcfd reference.

## 6) Next steps

1. Phase 8: CI fmt/Clippy/tests, cloudflared drift checks (wire/features/configuration and broker claims/callback semantics),
   scheduled isolated edge tests, release builds for musl/arm64/Windows. License and remote destination remain user decisions.
2. Automating real browser OTP needs separate authorization and an accessible inbox reader; no inbox setup is pending.
3. If post-ready 502 recurs, inspect `x-flareway-offline-reason` and direct quick traffic; distinguish startup convergence.

Constraints:
- Token source: `../pyflared/scratch/token.txt`, dashboard-format Account ID / Your API Token labels, plus unrelated R2 keys.
  Never print it or copy it into this repository. Plain CLI token-file input is a separate format.
- Account has unrelated resources. Create only disposable `flareway-test-` names and delete only exact fixture names.
  Scoped authorization persists. Never bulk-clean the account or access the denied connected inbox.
- Native Rust core and permanently free hosting remain requirements; the small embedded JS Worker is intentional.
- No LICENSE, CI or remote yet. External Worker edits/deletion need the name's JSON reset while stopped; local locks
  do not serialize external editors. Files are synced, but containing directories are not synced for power-loss durability.

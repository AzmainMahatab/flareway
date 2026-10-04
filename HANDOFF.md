# Handoff

> Updated: 2026-10-04 20:02 UTC · Agent: Codex · Branch: main · Implementation: f1db3cb

## 1) Goal

flareway is a native Rust Cloudflare tunnel connector plus a small relay Worker giving SSH and development HTTP
a fixed, free workers.dev URL without an owned domain or cloudflared. Phases 0–6 are complete and live verified.
The user fully authorized scoped Cloudflare account testing with the existing token. No confirmation or OTP
is pending. The next roadmap phase is 7, QUIC transport; do not restart completed authentication tests.

## 2) Current state

- Implementation: `f1db3cb feat: add optional HTTP email OTP and SSH relay secrets`.
- Rust relay research: `f1b2dd5 docs: record Rust relay migration findings`; see `docs/research/rust-relay.md`.
  Rust/Wasm is feasible with generated JavaScript, but has build/maintenance costs and unmeasured performance.
  ADR 004 retains JavaScript. Startup and request CPU have separate budgets. No Rust Worker migration was done.
- HTTP remains public by default. `serve --allow-email RULE` requires HTTP and accepts up to 100 exact addresses
  or `*@domain` rules (exact domain, excluding subdomains). Switching public/OTP replaces quick credentials,
  preserving the fixed relay URL. The broker sends mail; no owned email domain or sending infrastructure is needed.
- `--ssh-secret-file PATH` on serve requires SSH; proxy and ssh add accept the matching client file.
  Contents: 32–256 visible ASCII bytes with optional LF/CRLF. Profiles store only the canonical file path.
  The relay checks the secret before fetching; SSH's own key authentication remains unchanged.
- Either protection option persists a random relay proof and requires proof plus the fixed host before origin
  dispatch. Readiness is public; the exact signed broker callback is separately authenticated. Direct quick-host
  origin access gets 403. Only actual TCP routes bypass email login; an unconfigured SSH-shaped path cannot.
- The connector verifies ES256, fixed issuer/audience/JWKS, type, state, host, email, iat/nbf/exp and identity_exp.
  Assertion TTL is at most two minutes; future skew is 30 s. Key resolution finishes before reading the claim clock.
  JWKS: five-second fetch, 1 MiB body bound, 24-hour cache, one-minute unknown-key refresh cooldown.
- Login state lasts ten minutes. A 200 callback landing page navigates to the fixed-host finish endpoint.
  A 60-second single-use ticket requires its independent Secure/HttpOnly browser cookie. Sessions last at most
  four hours or the remaining Access identity. Bounded process-local state is shared across all four connections;
  restarting clears sessions. HTTP and application WebSocket origins never receive owned auth headers/cookies,
  including stale cookies after protection is disabled. Ordinary application cookies remain.
- Private tunnel state stores broker mode, proof, target and a fingerprint of script/date/secret settings.
  Changed settings redeploy even with unchanged quick credentials. Prior persisted public state remains readable.
  Unix files use 0600; Windows grants only the owner, SYSTEM and Administrators before serialization/replacement.
- Publishing checks exact ownership. Missing Workers use their initial upload; existing owned Workers use version
  upload with an empty binding-retention list and a 100% deployment. This removes disabled encrypted secrets.
  A checkpoint is saved after deployment and route enablement; unfinished work can be retried.
- Final gates: rustfmt check, Clippy with warnings denied, **120 passing Rust tests**
  (41 binary unit, 3 CLI integration, 13 auth, 53 edge, 10 relay), **5 passing Bun tests**, Ruff lint/format pass.
  Three real-network suites are ignored in ordinary runs. Bun uses real workerd through stable Miniflare with a
  current stable workerd override. CLI tests require an installed OpenSSH client. ADR 009's source links returned 200.
- Live auth driver passed in **102.12 s**; actual browser OTP passed in **304.63 s** with the user's authorized Gmail.
  Chrome automatically returned to `/.test/otp-success` on the fixed URL. No auth data reached the origin.
  The isolated browser tab was closed. No connected-inbox messages were read and no OTP/code was saved in the repo.
- Final four-lifetime test passed in **154.40 s**, Worker `flareway-test-cc2c24aa4978498bacf99ed166df80ab`.
  Public → SSH-secret → OTP → public verified HTTP/readiness, SSH commands, generated OpenSSH aliases and byte-identical
  64 KiB SFTP. Paths included spaces and percent signs. Missing/wrong SSH keys and direct quick access were refused.
  The API verified exactly four deployments and no encrypted bindings after disabling protection.
  Active/untagged cleanup refusals, token-file cleanup and repeated deletion passed. All four connections unregistered
  each lifetime. **Every disposable Worker, including failed runs, was confirmed deleted; no personal SSH config changed.**
- The connected inbox `projects@micronetbd.org` is explicitly NOT authorized for OTP testing or inbox access.
  Its profile alone was inspected to identify the mismatch. Fully unattended real OTP needs an authorized inbox
  reader; a disposable address alone does not provide one. `--auth` sends no mail; `--browser-email` adds real login.
- Historical startup convergence produced upstream 530/offline responses, sometimes for about a minute.
  The 15 s readiness stability window is a heuristic. Natural four-hour expiry and broker key rotation were not
  waited out; deterministic tests cover expiry/key boundaries. Linux/macOS runtime, live DNS changes, console
  Ctrl-C injection and dependency-bound Worker deletion were not exercised in this phase.

## 3) Active files

- `crates/flareway-auth/src/`: flow, cookies, recipient/secret boundaries, broker resolution and claim validation.
- `crates/flareway-edge/src/service/guarded_ingress.rs`: proof gate, sign-in, signed callback, finish responses.
- `crates/flareway-edge/src/service/http_origin.rs`: HTTP/WebSocket origin auth-data isolation in every mode.
- `crates/flareway-edge/src/quick.rs`, `carrier.rs`: OTP provisioning mode and sensitive SSH handshake header.
- `crates/flareway/src/auth_options.rs`, `serve_cmd.rs`, `state.rs`: auth composition, mode recovery, private checkpoint.
- `crates/flareway/src/ssh_cmd.rs`, `ssh_config.rs`, `proxy_cmd.rs`: secret-file client options and managed profiles.
- `crates/flareway-relay/src/worker.rs`, `relay.js`: owned version publishing, encrypted bindings, relay/SSH gates.
- `crates/flareway-relay/tests/runtime.test.js`, `package.json`, `bun.lock`: vendor runtime verification.
- `crates/flareway/src/serve_cmd/live_tests.rs`, `tools/live_relay.py`: isolated account/protocol/browser fixtures.
- `README.md`, `FEATURES.md`, `SPEC.md`, `ARCHITECTURE.md`, `docs/ROADMAP.md`: commands, contracts and status.
- ADRs 007–009: lifecycle, client/resource boundaries, authentication decision and verification limits.
- `docs/research/feasibility.md` §4/§8; `docs/research/rust-relay.md`: wire, historical bridge and migration evidence.
- `scratch/phase6/`: research, live/browser/reverse/versioned logs and previous handoff. All are ignored by Git.

## 4) Changes made

- Implemented phase 6 with a pure flow kernel and small edge/broker adapters; existing native tunnel/SSH transport stays.
- Added explicit mail policy, secure cookies, strict signed assertions, replay protection and private relay provenance.
- Added file-based SSH secrets and literal path escaping to managed aliases and the SSH announcement.
- Added script/settings deployment fingerprints, broker-mode replacement and private tunnel-file permissions.
- Replaced existing-Worker publishing with version uploads/deployments after live binding-removal failures.
- Extended automatic tests and disposable live fixtures; real broker mail/browser behavior was verified with the user's code.
- Adversarial review (§4 lifecycle/boundaries, §8 regressions, §9 structured input): resolved display-name email acceptance,
  unconfigured SSH-path auth bypass, stale pre-IO claim clocks, retained secret bindings, and auth-data leakage in public
  mode. The public-origin leakage regression failed before its fix. No additional unresolved findings were identified.
- Recorded research separately; updated ADRs/spec/roadmap. Implementation and research commits include Codex attribution.
  No remote exists. No credentials, codes, scratch files, node_modules or build artifacts are committed.

## 5) Failed attempts

- Reverse transition with the script-upload endpoint retained encrypted bindings. The first run timed out with the
  origin rejecting leaked proof headers; explicitly setting an empty retention list still left SSH returning 403.
  Both Workers were deleted. Version uploads/deployments plus unconditional HTTP-origin filtering fixed the case;
  the final real four-lifetime regression passed and the API confirmed bindings were absent.
- Stable Miniflare's bundled workerd predates the deployment date and refused it. Pinning current stable workerd
  resolved that runtime constraint. Local dispatch uses the runtime's actual loopback host, not an invented public host.
- The email parser accepted display-name syntax by default; disabling display text/domain literals fixed its regression.
- Web source fetches sometimes returned cache misses; native HTTP requests confirmed the pinned links return 200.
- Earlier: OpenSSH 9.5 Include does not expand percent tokens, so config paths reject percent signs. Proxy/identity/secret
  paths support literal percents and spaces. Logger directory creation, relay // path handling and carrier flush/close
  defects were fixed in preceding phases; preserve their regressions.
- Earlier: a missing tunnel still carried shouldRetry=true for about 31 s; honor the wire hint, not cause-text heuristics.
  UUID.cfargotunnel.com forwarding failed, VPC was rejected as beta-free, capnp-rpc futures were not Send. Preserve the
  quick relay, handwritten cancellation-safe RPC and two-direction carrier. Do not copy the unlicensed libcfd reference.

## 6) Next steps

1. Phase 7: research and implement native QUIC (quinn), including `support_quic_eof`, against current Cloudflare sources.
   Keep HTTP/2 available as a deliberate transport choice and preserve the existing ingress/auth contracts.
2. Phase 8: CI, upstream drift checks (include broker claims/callback semantics), scheduled isolated edge tests and releases.
   Automating real OTP needs a separately authorized inbox reader; no inbox setup is pending for the completed phase.
3. If post-ready 502 recurs, inspect x-flareway-offline-reason and compare direct quick traffic; distinguish startup convergence.

Constraints:
- Token source: `../pyflared/scratch/token.txt`, dashboard-format Account ID / Your API Token labels, plus unrelated R2 keys.
  Never print it or copy it into this repository. Plain CLI token-file input is a separate format.
- Account contains unrelated resources. Create only disposable flareway-test- names; delete only exact fixture names.
  Scoped test authorization persists. Never bulk-clean the account or use the denied connected inbox.
- Native Rust core and permanently free hosting remain requirements. The embedded JS Worker is intentional.
- No LICENSE, CI or remote yet; license and remote destination remain user decisions.
- External Worker edits/deletion require resetting the name's JSON while stopped. Local locks do not serialize external
  editors/account changes. Files are synced; containing directories are not separately synced for power-loss durability.

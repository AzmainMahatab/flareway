# ADR 009: optional HTTP email OTP and SSH relay secret

Status: accepted (2026-10-05)

Amended 2026-11-23 (R17): the shared carrier secret standardized on client flag `--tcp-secret-file` and header `x-flareway-tcp-secret`, deployed via `TCP_SECRET` to gate both `/.flareway/ssh` and `/.flareway/tcp/*`, with optional `--ssh-secret-file` (`SSH_SECRET`) overriding `/.flareway/ssh` only.

Amended 2026-12-25 (S6): broker assertion lifetime checks apply `30 s` clock skew symmetrically to `exp` and `identity_exp` (matching `iat`/`nbf` and the Worker's `CLOCK_SKEW_SECS`), and once the single-use assertion is verified at callback, local HTTP sessions and ephemeral OTP carrier tokens last the full four hours (`SESSION_TTL`) rather than clamping to `identity_exp`. Cloudflare's quick-tunnel Access broker has been returning ~5–6 s `identity_exp` values since October 2026 (`cloudflare/cloudflared#1752`), making clamped sessions unusable; replay remains impossible because login `state` is single-use and browser-bound, and local sessions remain revocable via connector restart or `AccessPolicy`.

## Context

The fixed workers.dev URL should optionally protect development HTTP without requiring an owned domain or
mail-sending infrastructure. SSH should optionally reject unauthenticated carrier requests before fetching
the quick tunnel. Public mode remains the default. A quick hostname must not bypass configured protection.

The feasibility spike demonstrated Cloudflare's quick-tunnel email broker, but its current assertion contract
also requires Access identity expiry and a maximum two-minute assertion lifetime. The fixed and quick hosts
cannot share a host-only cookie. The broker's callback flow needs a 200 landing page before navigating back
to workers.dev; an immediate callback redirect did not work in the earlier spike.

## Decision

Use the broker's existing mail delivery and identity verification. The connector requests an OTP-enabled quick
tunnel and verifies the broker's ES256 assertion against its fixed JWKS endpoint. Verify the issuer, audience,
type, hostname, state, allowed recipient, assertion times and Access identity expiry. Read the clock after key
resolution, so network waits cannot extend assertion validity. Do not trust token-supplied key locations.

Put state, ticket and session transitions in `flareway-auth`, independent of the edge and origin runtimes.
Time, random values and parsed return paths enter explicitly. A short mutex shares bounded process-local
state across four HA connections; transitions do not await IO. Broker key resolution uses a separate async
cache with a five-second fetch timeout, bounded response body and unknown-key refresh cooldown.

Begin login on the relay, with an independent random browser binding in its Secure/HttpOnly pending cookie.
Receive the signed assertion at the exact quick-host callback. Return a 200 HTML landing page with a
short-lived ticket pointing to the fixed-host finish endpoint. Finish requires its corresponding browser
cookie, consumes the ticket once, creates a host-only session and restores the original local path/query.
Cap session life by both four hours and the remaining Access identity. Restart invalidates sessions.

Store a generated relay proof in private tunnel state and deploy it through a `secret_text` binding. The
Worker overwrites provenance headers, adds its host, and the connector requires them before origin dispatch.
Readiness and the signed callback have explicit exceptions. The HTTP origin adapter strips proof headers
and owned cookies in every mode, including after protection is disabled. Only actual TCP routes bypass email
login, rather than a path-shaped exemption that might
reach an HTTP fallback when SSH is absent.

Accept an SSH shared secret only through a file, on `serve`, `proxy` and `ssh add`. Deploy it as an encrypted
binding. The Worker checks fixed-length SHA-256 digests with its native constant-time comparison before
upstream fetch. The client handshake carries the key in a sensitive header; the relay removes it before
forwarding. Managed SSH metadata stores only the canonical file path. SSH's own authentication is unchanged.

Checkpoint the target hostname and a fingerprint of the relay script, compatibility date and secret settings.
Thus script or key changes redeploy even when quick credentials are reused. Older public state remains
readable; absent mode is the actual prior public behavior, and absent fingerprint requires a deployment.
Check exact ownership before publishing. Create a missing Worker with its initial script upload; update an
existing Worker through the version API, with `keep_bindings: []`, then deploy that version to 100% of traffic.
The initial script-upload endpoint retained encrypted secrets on update, even with an empty retention list,
so it cannot express disabling protection. Version uploads replace the declared binding set together.

## Verification

Final gates passed: rustfmt, Clippy with warnings denied, 120 ordinary Rust tests, five Bun tests, Ruff lint
and formatting. Three real-network suites remain opt-in. Document references were checked against live sources.

- Ordinary Rust tests use real ES256 signing/verifying operations with test-owned keys; they reject altered
  signatures, wrong issuer/audience/recipient/state/host, invalid headers, missing/expired/overlong assertions,
  and invalid JWKS. Controlled-time flow tests cover browser binding, replay, expiry and session caps.
- H2 tests exercise connector responses, direct-access denial, callback/form boundaries, finish-cookie binding
  and the unconfigured-SSH-path regression. Origin request tests reject authentication-data leakage in both
  HTTP and WebSocket requests after disabling protection. A carrier test checks sensitive-header redaction.
- Bun tests run relay gates in the vendor's `workerd` through Miniflare and a real loopback HTTP origin.
  Stable Miniflare's bundled binary predates the project's compatibility date; the test package pins a
  current stable `workerd` override. Loopback dispatch uses the runtime's actual local request host.
- The authorized live fixture changed one disposable Worker from public to SSH-secret to OTP mode. It
  rejected absent/wrong SSH keys and direct quick-host access. Actual SSH commands, generated OpenSSH aliases,
  and byte-identical 64 KiB SFTP roundtrips passed in every mode. Its three deployments and exact deletion
  were checked through Cloudflare's API (102.12 seconds).
- A second fixture completed real broker email OTP in an isolated Chrome context and returned automatically
  to the original fixed-host path. The origin rejected any leaked authentication headers/cookies; none
  arrived. All four connections unregistered and the exact Worker was deleted (304.63 seconds including
  startup convergence and human code entry). No personal SSH config was edited.
- The final fixture exercised public → SSH-secret → OTP → public using version deployments. HTTP, SSH/SFTP,
  aliases and origin-data isolation passed in all four lifetimes. The API confirmed encrypted bindings were
  absent after disabling protection and exactly four deployments existed. Cleanup verified exact Worker
  deletion (154.40 seconds). Two preceding reverse-transition runs exposed retained bindings; both deleted
  their exact Workers after reporting failure.

The unattended `--auth` fixture sends no email. `--browser-email` additionally verifies the real broker login
and waits for an authenticated origin request. Unattended real OTP requires an authorized inbox reader;
changing to a disposable address alone does not supply that reader. Synthetic assertions test our verifier
and state machine, not Cloudflare mail delivery or browser cookie behavior.

## Consequences

Protection adds connector memory and a broker/JWKS dependency. Sessions disappear on process restart rather
than requiring a database or persistent identity store. Authenticated HTTP and application WebSockets share
the browser session; API/POST/WebSocket requests must first obtain it through HTTP login. SSH retains its
separate relay key and native SSH authentication. Readiness remains intentionally public.

The broker is an upstream quick-tunnel contract and can change independently; phase 8's drift checks should
include these claims and callback semantics. Key refresh and capacity failures are explicit errors, never
authentication bypasses. Cloudflare deployment propagation and eventual quick-tunnel routing convergence
still apply. No natural four-hour live expiry or real key rotation was waited out; deterministic tests verify
the relevant expiry and key-set boundaries.

## Primary references

- [Cloudflared assertion profile](https://github.com/cloudflare/cloudflared/blob/059f86a8ddde4f0d71fc97e85dc58522d8baa43a/quicktunnelauth/assertion.go)
- [Claim validation](https://github.com/cloudflare/cloudflared/blob/059f86a8ddde4f0d71fc97e85dc58522d8baa43a/quicktunnelauth/validation.go)
- [JWKS cache](https://github.com/cloudflare/cloudflared/blob/059f86a8ddde4f0d71fc97e85dc58522d8baa43a/quicktunnelauth/jwks.go)
- [Session lifetime](https://github.com/cloudflare/cloudflared/blob/059f86a8ddde4f0d71fc97e85dc58522d8baa43a/quicktunnelauth/session.go)
- [Worker multipart binding metadata](https://developers.cloudflare.com/workers/configuration/multipart-upload-metadata/)
- [Upload API binding retention](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/methods/update/)
- [Version upload](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/versions/methods/create/)
- [Version deployment](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/deployments/methods/create/)
- [Miniflare test boundary](https://developers.cloudflare.com/workers/testing/miniflare/writing-tests/)
- [Earlier bridge evidence (§8.2)](../research/feasibility.md)

# ADR 012: Scoped carrier tokens, public-key PoP, revocation and audit logs

**Status:** accepted (2026-11-23, R29).

## Context

`R17` standardized generic TCP and SSH forwarding on `x-flareway-tcp-secret` with `TCP_SECRET` and optional
`SSH_SECRET`. Shared secrets cannot identify which user or client connected, cannot scope access per named route,
cannot be revoked for one user without rotating secrets for everyone else, and give no per-session audit trail.

At the same time, flareway runs within Cloudflare Workers' free plan and requires only the **Workers Scripts: Edit**
API permission (no KV, Durable Objects, D1, Access paid seats, or R2 log storage).

## Decision

### 1. Single Ed25519 primitive in both Rust and Workers WebCrypto
Use Ed25519 (via `aws-lc-rs` / `jsonwebtoken` in `flareway-auth`, `#![forbid(unsafe_code)]`, and standard W3C
WebCrypto `{ name: "Ed25519" }` in `crates/flareway-relay/src/relay.js`) for both carrier authentication flows:

- **Signed capability tokens (`x-flareway-carrier-token`):** compact `EdDSA` JWS (`typ: "flareway-cap+jwt"`,
  `iss: "flareway"`, `aud` = normalized `host[:port]`, `sub`, `jti`, `scopes`, `iat`, `exp` with `<= 365d` TTL and
  `±30 s` clock skew). Minted offline by `flareway token mint`; only issuer **public** keys ever touch Cloudflare.
- **Client public-key proof-of-possession (`x-flareway-carrier-pop`):** client signs
  `flareway-pop-v1\nGET\n{host}\n{path}\n{ts}\n{nonce}` per WebSocket upgrade (`v1.<kid>.<ts>.<nonce>.<sig>`).
  Checked within `±30 s` against a bounded (`2048` entries, `60 s` retention) per-isolate `seenNonces` replay cache
  populated only after valid signature verification, preventing unauthenticated cache eviction.

Key IDs (`kid`) are the first 8 bytes of `SHA-256(raw_pubkey)` in unpadded URL-safe base64. Both Worker and connector
reject non-canonical base64url trailing bits so Ed25519 signatures remain non-malleable.

### 2. Explicit declarative policy file (`--access-policy PATH`)
Choose a portable `--access-policy PATH` JSON file (containing only public verification keys, authorized client keys
with `ssh`, `tcp:<name>`, `tcp:*` or `*` scopes, `revoked_subs`, `revoked_jtis` and `sub_not_before`) separated from
PKCS#8 PEM private keys (`flareway keygen`, saved with `0600` / Win32 owner DACL). Managed mutations via
`flareway policy` validate schema invariants and enforce Cloudflare's `5000`-byte `secret_text` binding budget before
atomic replacement. `--tcp-secret-file` / `--ssh-secret-file` continue to work standalone or alongside `--access-policy`
for staged migrations. Client flags (`--tcp-secret-file`, `--token-file`, `--key-file`) are mutually exclusive; SSH
profiles record only canonical file paths.

### 3. Defense-in-depth revocation, live-session cancellation and local audit logs
The Worker strips all client-supplied `x-flareway-relay-*`, `x-flareway-tcp-secret`, `x-flareway-carrier-*` and
`x-flareway-client-*` headers, verifies credentials before forwarding upstream, and injects trusted
`x-flareway-client-{sub,auth,jti,kid,iat}` headers alongside `RELAY_SECRET` provenance.

`serve` polls `--access-policy` once per second after publishing, calls `SessionRegistry::update_policy` immediately in
memory (blocking new requests in `GuardedIngress` before Worker rollout converges and cancelling open matching
`TcpOrigin` sessions via `pipe_cancellable`), and redeploys the Worker's `ACCESS_POLICY` encrypted binding (retaining
the prior deployment checkpoint until remote upload succeeds, while keeping active enforcement on the connector across
transient API failures). Invalid edits warn and retain the last valid policy.

`serve` and `quick` route `flareway::audit` tracing events (`carrier_connect`, `carrier_disconnect` with duration, byte
counts and `closed`/`revoked`/`error` outcome, and `carrier_denied`), each with the tunnel's public hostname, into
daily rotating JSONL `audit.log.<UTC-date>` files under `--log-dir`, bound by `--log-retain`.

## Consequences and limits

- **Free-tier budget:** Compact Worker serialization (`{"v":1,"i":...,"k":...,"rs":...,"rj":...,"nb":...}`) caps
  policy size at `5000` bytes (~30–40 combined issuer/key entries).
- **PoP replay scope:** Nonce replay tracking is per Workers isolate (sufficient within `±30 s` because normal routing
  hits the nearest edge colo; strict global single-use across colos would require Durable Objects or KV).
- **Audit destination:** Audit trails live on the connector host in local rotating JSONL files rather than paid Worker
  Logpush/KV.
- **No private keys in Workers:** Compromising a Cloudflare account cannot mint forged capability tokens.

## References

- [Optional authentication and relay proof](009-optional-authentication.md)
- [Carrier authentication and policy specification](../../SPEC.md#http-authentication-carrier-secrets-and-scoped-carrier-access-policies)
- [Security threat model](../../SECURITY.md)

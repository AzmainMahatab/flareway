# ADR 013: CLI Email OTP login for TCP and SSH

**Status:** accepted (2026-11-23, R30). Amended 2026-12-25 (S6): ephemeral OTP carrier tokens use the full `4 h` `SESSION_TTL` rather than clamping to the broker's `identity_exp` (see [ADR 009](009-optional-authentication.md) and `cloudflare/cloudflared#1752`).

## Context

`R29` introduced stateless Ed25519 capability tokens (`x-flareway-carrier-token`) and client public-key
proof-of-possession (`x-flareway-carrier-pop`) verified inside Cloudflare Workers' free tier, requiring
admins to mint and distribute token or secret files out of band. Interactive developers accessing SSH or
`--tcp` services also need browser-based Cloudflare Email OTP login (already available for `--http` via the
`login.trycloudflare.com` broker in [ADR 009](009-optional-authentication.md)) without pre-shared secrets or
Cloudflare Access paid seats.

## Decision

### 1. Ephemeral connector OTP issuer merged into `ACCESS_POLICY` (zero Worker changes)
When TCP/SSH Email OTP is active on `flareway serve`, the connector generates an in-memory Ed25519
`CarrierSigningKey` for that connector process lifetime and merges its public key into `ACCESS_POLICY.i`
alongside any declarative `--access-policy` issuers, keys and revocations (`effective_policy`, bounded by
Cloudflare Workers' `5000`-byte binding limit).

- No new Worker verification primitive or binding type is required: `relay.js` verifies short-lived CLI OTP
  tokens identically to manually minted `R29` tokens.
- Connector restart rotates the ephemeral issuer and invalidates active OTP capability tokens, matching
  HTTP Email OTP session lifetimes.
- When `--access-policy` reloads on disk (`1 s` poll in `serve_cmd`), `watch_access_policy` re-merges the
  ephemeral OTP issuer public key so revoking an OTP user's email subject in `access.json` immediately cancels
  active carrier streams and blocks new exchanges.

### 2. RFC 7636 `S256` PKCE loopback flow over `/.flareway/auth/cli/*`
Client CLI logins bind an ephemeral `127.0.0.1:<port>` HTTP listener (`port >= 1024`) with a random
32-byte PKCE `code_verifier` (`S256` challenge) and `state`:

1. Browser opens `GET https://<relay>/.flareway/auth/cli/start?port=...&challenge=...&state=...&scope=...`.
2. `GuardedIngress` validates non-privileged port `>= 1024`, registers `PendingTarget::Cli` on the shared
   `flareway-auth::flow::Flow`, sets a browser-binding `__Secure-flareway-pending-*` cookie, and redirects to
   `login.trycloudflare.com/authorize`.
3. `POST /.cloudflared/qt-auth/callback` selects either HTTP rules or carrier OTP rules according to the
   pending login kind (`LoginKind::Http` vs `LoginKind::Cli`) and validates the normalized lowercase email
   against `--allow-email` / `--allow-tcp-email`.
4. `GET /.flareway/auth/finish` verifies the pending browser cookie and redirects to
   `http://127.0.0.1:<port>/callback?code=...&state=...` with a single-use `60 s` code without setting any
   `__Host-flareway-session` HTTP cookie.
5. Client posts `(code, code_verifier)` to `POST /.flareway/auth/cli/exchange`. `GuardedIngress` consumes the
   code atomically on first lookup, verifies `S256(code_verifier) == challenge` in constant time, checks
   `SessionRegistry::is_sub_revoked(&sub)`, mints a short-lived Ed25519 capability token (`sub = <email>`,
   `exp = now + 4h`), and emits a structured `carrier_token_issued` JSONL audit event.

`Subject` and Worker `SUBJECT_RE` caps increase from `128` to `320` ASCII bytes to match `MailRule`.

### 3. Server and client flag ergonomics
- **Server (`serve`):** `--allow-email RULE` protects all exposed services (`--http`, `--ssh`, `--tcp`).
  Optional `--allow-tcp-email RULE` overrides SSH and `--tcp` allowlists or enables carrier OTP while leaving
  `--http` public.
- **Client (`login`, `logout`, `forward`, `proxy`, `ssh add`):** Tokens returned by `flareway login` or
  `--login` are saved privately (`0600` / Win32 owner DACL) under `<state-root>/tokens/<sha256(host)>.json`
  with default scope `*` (avoiding SSH vs `--tcp` overwrite churn per relay host), while explicit `--scope`
  is supported on `flareway login`. Omitting auth flags reuses a valid non-expired cached token without ever
  launching a browser; `--no-auth` explicitly bypasses the cache; `--login` runs single-flight browser login
  (and eagerly before `forward` binds its local port) and retries once on HTTP `401`/`403` rejection.

## Consequences and limits

- **Free-tier budget:** Reuses `ACCESS_POLICY` (`<= 5000` bytes); the ephemeral OTP issuer consumes one issuer
  entry (~60 bytes).
- **Non-interactive clients:** Headless scripts/CI continue using `--no-auth`, `--tcp-secret-file`,
  `--token-file`, or `--key-file`; omitting `--login` never blocks on a browser.
- **Browser launch isolation:** Interactive prompts go to `stderr` (`--no-browser` skips launching), and
  `open::that_detached` redirects stdio to null so `flareway proxy` stdout stays clean for SSH framing.

## References

- [Optional authentication and relay proof](009-optional-authentication.md)
- [Scoped carrier tokens and access policy](012-carrier-access-policy.md)
- [Specification: authentication and CLI Email OTP](../../SPEC.md#http-authentication-carrier-secrets-and-scoped-carrier-access-policies)
- [Security threat model](../../SECURITY.md)

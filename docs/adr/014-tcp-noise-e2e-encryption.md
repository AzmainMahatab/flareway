# ADR 014: Optional Noise NK end-to-end encryption for generic TCP forwarding

**Status:** accepted (2026-11-23, R31).

## Context

`R17` added generic TCP port forwarding (`--tcp NAME=ADDR` on `serve`/`quick` and `flareway forward`), carrying
raw TCP byte streams inside WebSocket binary messages over HTTPS through the relay Worker and Cloudflare quick tunnel.
Unlike SSH (`/.flareway/ssh`), which encrypts its own payload end to end, unauthenticated or unencrypted TCP
protocols (Redis, Memcached, VNC, plaintext dev databases) rely solely on outer TLS, leaving plaintext TCP bytes
visible at Cloudflare TLS termination.

## Decision

### 1. `Noise_NK_25519_ChaChaPoly_SHA256` inside existing WebSocket binary frames
When E2E is enabled for `--tcp` routes, `flareway forward` (initiator) and `TcpOrigin` (responder) execute a 1-RTT
`Noise_NK_25519_ChaChaPoly_SHA256` handshake using `snow` (`default-resolver`, `use-curve25519`,
`use-chacha20poly1305`, `use-sha2`, `use-getrandom`, without `std`/`ring`) before piping any TCP bytes:

- **Prologue binding:** Both peers bind the handshake prologue to `b"flareway-e2e-v1\0" || route.label()`
  (for example `flareway-e2e-v1\0tcp:pg`), preventing cross-route redirection between `--tcp` routes that share
  one connector static keypair.
- **Low-order point rejection:** `NoisePublicKey::from_raw_bytes` checks each static and peer ephemeral X25519 key
  against a non-zero test scalar before calling into `snow`, rejecting small-subgroup keys that yield an all-zero
  shared secret.
- **Post-handshake framing:** Each plaintext read chunk (up to `32 KiB`, well within Noise's `65,519`-byte limit)
  is encrypted as one binary WebSocket message (`payload + 16`-byte Poly1305 tag) with monotonic Noise nonces. Text
  WebSocket frames are rejected once encrypted mode is active.
- **No relay Worker changes:** Cloudflare and `relay.js` forward the upgraded `101` WebSocket stream untouched. SSH
  (`/.flareway/ssh`) remains unencrypted by flareway because SSH provides its own end-to-end cryptography.

### 2. Fail-closed `Sec-WebSocket-Protocol` negotiation
Both ends advertise `Sec-WebSocket-Protocol: flareway-e2e-noise-nk-v1`:

- **Server (`TcpOrigin`):** When configured with E2E, refuses WebSocket upgrades omitting `flareway-e2e-noise-nk-v1`
  with `400 Bad Request` (`audit_denied` reason `e2e_required`) before dialing the local TCP origin, and echoes the
  subprotocol token on `101 Switching Protocols`. Failed Noise handshakes emit `e2e_handshake_failed` (or
  `revoked_during_e2e_handshake`) and close before reading or writing origin TCP data.
- **Client (`forward`):** When `--e2e-pubkey` or `--e2e-pubkey-file` is set, sends `Sec-WebSocket-Protocol`, requires
  the server's `101` response to echo it, and refuses custom non-`/.flareway/tcp/<name>` URLs up front before binding
  a local listener or opening interactive login.

### 3. Keypair persistence and CLI surface
- **Key formats:** Standard RFC 8410 X25519 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`, OID `1.3.101.110`, v1 and v2
  supported) for private keys (`flareway keygen --type x25519 --out PATH` and auto-detected by `keygen --public-key PATH`);
  `x25519:<43-char canonical base64url>` for public keys.
- **Server (`--e2e` vs `--e2e-key-file`):** Both require `--tcp` and conflict with each other. With `--e2e`, `serve`
  generates an X25519 keypair once, stores it privately in `ServeState.e2e_key` (`0600` / Win32 owner DACL), and reuses
  the same `x25519:...` public key across restarts (`quick` generates an ephemeral key per run). When active,
  announcements append `--e2e-pubkey x25519:...` to every `TCP (<name>): flareway forward ...` command.
- **Auth separation:** Client authentication (`--login`, `--tcp-secret-file`, `--token-file`, `--key-file`) and live
  policy revocation remain handled by the outer `R17`/`R29`/`R30` layer; Noise `NK` authenticates the server and keeps
  payloading opaque to intermediaries.

## Consequences and limits

- **Compatibility:** Only `flareway forward` clients passing matching `--e2e-pubkey` / `--e2e-pubkey-file` can connect
  to E2E-enabled `--tcp` routes; arbitrary WebSocket clients cannot inject unencrypted frames.
- **Key pinning:** Clients pin the server's `x25519:...` public key explicitly, so compromising Cloudflare Worker state
  or TLS termination cannot MITM `--tcp` payloads without also stealing the connector's private X25519 key.

## References

- [Generic TCP carrier and E2E framing](../../SPEC.md#flareway-forward)
- [Optional authentication and relay proof](009-optional-authentication.md)
- [Scoped carrier tokens and access policy](012-carrier-access-policy.md)
- [Security threat model](../../SECURITY.md)

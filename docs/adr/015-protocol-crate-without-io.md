# ADR 015: The edge protocol is a crate without IO

**Status:** accepted (2026-12-23)

## Context

- `flareway-edge` mixed the protocol (registration RPC, stream kinds, header encoding, quick tunnel answers) with what
  runs it: Tokio sockets, rustls, quinn, DNS and timers.
- Programs that aren't native Rust can use the protocol but not those: a JavaScript runtime has its own TLS sockets.

## Decision

- `flareway-protocol` holds the protocol. The host supplies sockets, TLS, DNS, tasks, timeouts, the clock and random
  identifiers. `flareway-edge` is one such host.
- Streams are Tokio's `AsyncRead`/`AsyncWrite` traits, because the `h2` crate is built on them. Only the traits are
  used; no Tokio runtime, timer or network feature is enabled.
- The HTTP/2 session yields streams instead of calling handlers, so the host decides how to run them.
- Bindings (wasm, FFI) belong to the consumer that needs them, not to this repository.

## Consequences

- One implementation serves every host, and the weekly `cloudflared` drift check covers them all.
- A host must keep polling `Http2Connection::accept` while it serves streams, since that also moves their bytes.
- Protocol failures reach native callers as `EdgeError::Protocol`.
- A build for a target without an operating system still accepts calls that fail at run time there, such as reading the
  clock, so the crate's `clippy.toml` refuses them by name. Clippy does not see into dependencies: `h2` reads the
  clock for streams it has reset, which the session turns off (`max_concurrent_reset_streams(0)`).

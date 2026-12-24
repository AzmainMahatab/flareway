# ADR 016: The crypto backend is a Cargo feature

**Status:** accepted (2026-12-24)

## Context

- flareway used AWS-LC for TLS, QUIC, carrier signatures and login assertions.
- Hosts that embed the library on Android already ship `ring`. AWS-LC adds a C toolchain to their cross builds and a
  second crypto library to their binary.
- `jsonwebtoken` offers AWS-LC and RustCrypto backends, none for `ring`. RustCrypto brings the `rsa` crate, which was
  removed from the dependency graph for its advisories.
- `reqwest` picks AWS-LC or panics when no provider is installed.

## Decision

- `aws-lc-rs` (default) and `ring` are features of `flareway`, `flareway-auth`, `flareway-edge` and `flareway-relay`.
  A build with neither fails to compile. With both, which feature unification can cause, AWS-LC is used.
- `flareway-auth`'s `backend` module is the only place that knows the backend. It provides Ed25519 keys, the rustls
  provider (`tls_provider`) and the HTTP client builder (`http_client_builder`); the other crates ask it.
- On `ring`, `flareway-auth` gives `jsonwebtoken` a small provider for the two algorithms flareway uses, `EdDSA` and
  `ES256`. It installs it only when the process has none.
- Ed25519 public keys are checked with `curve25519-dalek` (already present through `snow`) on both backends, because
  each accepts any 32 bytes and fails only when verifying with them.
- The `flareway` binary always uses AWS-LC.

## Consequences

- The post-quantum key exchange (`X25519MLKEM768`) needs `aws-lc-rs`. On `ring` the edge connection uses standard
  TLS 1.3 or 1.2 key exchange.
- A host on `ring` that also uses `jsonwebtoken` with other algorithms must install its own provider before its first
  flareway call, since the provider is process-wide.
- `flareway` never installs a rustls provider process-wide; every configuration names its own.

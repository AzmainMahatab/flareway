# ADR 002: Rust

**Status:** accepted (2026-09-30)

## Context

The client helper runs as the SSH `ProxyCommand` on every `ssh`, `scp` and `git` over SSH, so startup cost matters.
Both ends must be trivial to install. The connector is a long-running daemon.

## Decision

- Rust, on the current stable toolchain.
- tokio, rustls (aws-lc-rs, post-quantum key exchange preferred) and h2.
- hyper for the origin client.
- tokio-tungstenite for WebSockets.
- The generated `capnp` codec.

## Consequences

- Millisecond-scale startup, one static artifact per target, and clean stdin/stdout piping on Windows.
- QUIC is available through quinn.
- The cost is a full rewrite of pyflared. That was accepted because feasibility is already proven.

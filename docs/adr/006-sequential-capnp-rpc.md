# ADR 006: Generated Cap'n Proto codec with a hand-written sequential RPC client

**Status:** accepted (2026-09-30)

## Context

- The control stream needs a handful of RPC calls: bootstrap, `registerConnection`, `unregisterConnection`, and
  `finish` after each return.
- The `capnp-rpc` crate is a general, single-threaded (`!Send`) RPC system.

## Decision

- Generate the struct codec with `capnpc` from the vendored schemas (`proto/`) and commit the output
  (`flareway-proto`).
- Implement the RPC as a small sequential state machine (`flareway-edge::rpc`). It:
  - buffers inbound frames, so it stays cancel-safe;
  - finishes every answered question;
  - answers any edge-initiated bootstrap or call with an `unimplemented` exception;
  - echoes messages it doesn't understand as `unimplemented`.

## Consequences

- The RPC futures are `Send` and use no RPC runtime.
- Schema drift is caught by regenerating the codec and diffing it.
- Pipelining and capability passing are unsupported, and nothing needs them.

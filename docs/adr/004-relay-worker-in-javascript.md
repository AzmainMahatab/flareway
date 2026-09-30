# ADR 004: The relay Worker is a small embedded JavaScript module

**Status:** accepted (2026-09-30)

## Decision

- The relay Worker is about ten lines of JavaScript, embedded in the binary with `include_str!` and uploaded
  through the Workers REST API.
- `workers-rs` was rejected for this job. It ships generated JS glue plus a wasm module, adds a second toolchain,
  and risks cold-start CPU against the 10 ms Free-plan limit.

## Revisit when

The Worker gains real logic, such as authentication or multiplexing.

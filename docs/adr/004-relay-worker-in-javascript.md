# ADR 004: The relay Worker is a small embedded JavaScript module

**Status:** accepted (2026-09-30). Amended by [ADR 023](023-typescript-with-committed-bundles.md): the source is TypeScript, and
a bundle of it is embedded.

## Decision

- The relay Worker is a small JavaScript module, embedded in the binary with `include_str!` and uploaded
  through the Workers REST API.
- Keep the relay in JavaScript for its current forwarding role. `workers-rs` adds a Wasm build and generated
  JavaScript assets to package and upload; no runtime benefit has been measured for this relay.
- Startup and request CPU are separate budgets: the reviewed limits are one second for startup and 10 ms per
  request on Workers Free. Rust does not inherently require buffering bodies or handling each WebSocket frame.
  A migration still needs behavior and resource-use verification.
  See the [Rust relay findings](../research/rust-relay.md) for evidence, sources and remaining measurements.

## Revisit when

The Worker gains substantial reusable logic, such as authentication or multiplexing, or Rust source consistency
becomes a project requirement. Follow the experiment outlined in the [research note](../research/rust-relay.md)
before replacing this decision.

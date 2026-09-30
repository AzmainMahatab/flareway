# ADR 001: Implement the Cloudflare Tunnel connector natively

**Status:** accepted (2026-09-30)

## Context

pyflared bundled or downloaded a 40+ MB `cloudflared` binary for each platform, ran it as a subprocess, and scraped
its log output for URLs and status. The feasibility study (docs/research/feasibility.md §4, §8) reverse-engineered
the HTTP/2 transport and the registration RPC, and served live traffic from a pure-Python connector.

## Decision

Implement the connector in `flareway-edge`, using cloudflared (Apache-2.0) as the specification.

- The code is our own implementation. libcfd has no license, so it is a reference only.
- Compiling Go to WASM is rejected: mainline Go has no `wasip2`, and `wasip1` can't open sockets.

## Consequences

- One small static binary.
- Typed events instead of log scraping.
- We own protocol drift. That burden is measured as low: zero schema changes and a 3-line HTTP/2 change across the
  26 releases of the last year. It is mitigated by a CI drift check on the vendored cloudflared paths and a
  scheduled live edge test (roadmap phase 8).

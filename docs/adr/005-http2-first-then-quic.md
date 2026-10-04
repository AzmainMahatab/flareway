# ADR 005: HTTP/2 transport first, QUIC later

**Status:** completed; superseded by [ADR 010](010-quic-first-transport.md) (2026-10-05)

## Decision

- Ship the HTTP/2 transport first. It is proven and simpler: TCP, then TLS with SNI `h2.cftunnel.com`, with the
  connector in the HTTP/2 server role.
- Add QUIC (quinn, ALPN `argotunnel`) as phase 7.
- Advertise only the features that are implemented.

## Consequences

- No UDP or ICMP datagrams. These are out of scope anyway.
- Networks that block UDP 7844 work from day one.

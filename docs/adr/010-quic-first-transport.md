# ADR 010: Native QUIC with automatic HTTP/2 fallback

**Status:** accepted (2026-10-05); supersedes ADR 005's HTTP/2-only shipping state.

Amended 2026-11-23 (R25): `--edge-ip-version auto` resolves both AAAA and A records with IPv6 first per region and switches to the alternate IP family on a pre-registration transport failure before downgrading a connection from QUIC to HTTP/2; once registered, reconnections keep the working family until a fresh dial fails.

## Decision

`serve`, `quick` and `TunnelConfig::new` default to auto: native QUIC through quinn 0.11.12, with HTTP/2 fallback.
Users can force either protocol. This follows cloudflared's QUIC-first auto selection, while switching sooner:
each HA keeper falls back after its first QUIC transport error and stays on HTTP/2 for that tunnel lifetime.
It retries the same address, preserves tunnel credentials and client identity, and never falls back for a
registration refusal. The edge's retry flag and delay remain authoritative.

QUIC uses TLS 1.3 with the existing trusted roots, `quic.cftunnel.com` SNI and `argotunnel` ALPN. Keepalive is 1 s;
idle timeout is 5 s, matching cloudflared. Quinn's default 1200-byte initial MTU remains conservative. Incoming
bidirectional streams are capped at 1024, stream receive credit at 1 MiB and connection credit at 4 MiB.
Datagrams and incoming unidirectional streams are disabled; UDP/ICMP and WARP routing remain outside scope.

The first connector-initiated bidirectional stream carries registration RPC without a data preamble. Each
edge-initiated stream has a six-byte data or RPC signature. Data streams add version `01`, bounded standard
Cap'n Proto metadata, then body bytes. `support_quic_eof` is advertised only over QUIC. Response metadata
preserves status 101, repeated headers, cookies, the connector marker and opaque HTTP header bytes.

Origin and authentication services use typed transport body/responder/writer variants. No HTTP/2 session is
constructed inside QUIC. Metadata transformations stay independent of sockets and origin runtimes. Configuration
RPC exports one numeric capability, acknowledges versions and refuses unsupported interfaces; ingress stays local.
Its fixed bootstrap frame is encoded from the vendored RPC schema because capnp's capability builder requires
runtime ClientHooks, while this server owns and dispatches export 0 directly. Decoder tests pin that wire layout.

## Lifecycle and consequences

- Request FIN and read cancellation leave the response direction usable. Body EOF/error is retained as terminal state.
- Explicit writer shutdown sends FIN. Dropping an incomplete response resets it; quinn's implicit FIN-on-drop would
  otherwise report an aborted unknown-length body as success.
- The control adapter maps only QUIC application close code 0 to EOF. Partial RPC messages and abnormal closes
  still fail. Normal close after unregister yields an unregister event, matching the observed HTTP/2 contract.
- The connection loop consumes the authoritative registration result even when sending its oneshot and finishing
  the control future happen in one poll. Losing that result hid permanent refusals and prevented credential recovery.
- Endpoint and request-task ownership make cancellation release all resources. Shutdown waits for unregister and
  admitted handlers, with the existing 30 s maximum grace period.
- QUIC recovers loss independently per stream. Throughput and CPU advantages have not been benchmarked.
- Cloudflare's QUIC metadata protocol does not support HTTP trailers. Select HTTP/2 when trailers are required.
- Automatic fallback handles a failing QUIC path; a silent path waits for the bounded handshake/idle timeout.
  The CLI's 120 s readiness deadline is unchanged. A process/tunnel restart tries QUIC again.

## Sources and validation

Reference source is Cloudflare's [cloudflared commit 059f86a](https://github.com/cloudflare/cloudflared/tree/059f86a8ddde4f0d71fc97e85dc58522d8baa43a),
especially `connection/protocol.go`, `connection/quic_connection.go`, `tunnelrpc/quic/` and `quic/constants.go`.
Quinn's [transport documentation](https://docs.rs/quinn/0.11.12/quinn/struct.TransportConfig.html) supplies the
selected API and bounded buffering model.

Loopback QUIC tests use quinn with generated, trusted test certificates and real UDP streams. They verify FIN,
read cancellation, abnormal/normal control closure and response resets. Pure wire tests cover bounds, invalid
metadata, duplicate fields, repeated headers, binary header values and configuration acknowledgements.

Real-edge verification and remaining limits are recorded in [docs/roadmap/phases.md](../roadmap/phases.md) (phase 7). The fallback experiment
offers an incompatible ALPN to the real edge; it does not claim to reproduce a firewall dropping UDP packets.
The phase-6 real browser OTP login is retained as prior evidence; this phase's auth-mode test sends no mail.

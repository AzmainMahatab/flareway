# ADR 010: Native QUIC with automatic HTTP/2 fallback

**Status:** accepted (2026-10-05); supersedes ADR 005's HTTP/2-only shipping state.

Amended 2026-11-23 (R25): `--edge-ip-version auto` resolves both AAAA and A records with IPv6 first per region and switches to the alternate IP family on a pre-registration transport failure before downgrading a connection from QUIC to HTTP/2; once registered, reconnections keep the working family until a fresh dial fails.

Amended 2026-11-29 (R11): recorded comparative QUIC vs HTTP/2 throughput and connector CPU measurements (`tools/bench_transport.py`) and verified real-edge automatic fallback under silent UDP packet drop (`live_auto_fallback_after_udp_packet_drop`).

Amended 2026-11-29 (R33): switched `QuicBody` to 64 KiB `BytesMut` coalescing via `tokio_util::io::poll_read_buf` and `QuicWriter::send_bytes` to zero-copy `quinn::SendStream::write_chunk`, aligned initial QUIC MTU to `1232` (IPv4) / `1252` (IPv6), added per-keeper UDP ephemeral port reuse across reconnects, and guarded single-connection HTTP/2 downgrade while sibling HA connections are active on QUIC.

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
- QUIC recovers loss independently per stream at higher per-MiB connector CPU (~2.2–3.6× HTTP/2 in user space, still ~2.5–3.2% of one logical core at ~3 MiB/s) and ~2 MiB higher RSS; see the R11 measurements below. Use `--protocol http2` when lowest connector CPU, HTTP trailers, or tighter WAN variance on UDP-shaped networks is preferred.
- Cloudflare's QUIC metadata protocol does not support HTTP trailers. Select HTTP/2 when trailers are required.
- Automatic fallback handles a failing QUIC path; a silent UDP packet-drop path waits for Quinn's 5 s idle timeout and falls back to HTTP/2 in ~5.7 s total, well inside the CLI's 120 s readiness deadline. A process/tunnel restart tries QUIC again.

## Sources and validation

Reference source is Cloudflare's [cloudflared commit 059f86a](https://github.com/cloudflare/cloudflared/tree/059f86a8ddde4f0d71fc97e85dc58522d8baa43a),
especially `connection/protocol.go`, `connection/quic_connection.go`, `tunnelrpc/quic/` and `quic/constants.go`.
Quinn's [transport documentation](https://docs.rs/quinn/0.11.12/quinn/struct.TransportConfig.html) supplies the
selected API and bounded buffering model.

Loopback QUIC tests use quinn with generated, trusted test certificates and real UDP streams. They verify FIN,
read cancellation, abnormal/normal control closure and response resets. Pure wire tests cover bounds, invalid
metadata, duplicate fields, repeated headers, binary header values and configuration acknowledgements.

Real-edge verification history is recorded in [docs/roadmap/phases.md](../roadmap/phases.md) (phase 7). The phase-6
real browser OTP login is retained as prior evidence; phase-7's auth-mode test sends no mail.

### R11 measurements (2026-11-29)

**Silent UDP packet-drop fallback:** `flareway_edge::tunnel::tests::live_auto_fallback_after_udp_packet_drop` binds a
loopback UDP blackhole and a transparent TCP relay to a discovered real Cloudflare edge on the same address, then runs
`ProtocolMode::Auto` without altering ALPN. Against `198.41.192.7:7844` (`dac02`), the UDP blackhole received and
silently dropped **6** QUIC Initial packets (≥ 1200 bytes each, no ICMP or TLS alert); Quinn timed out after its 5 s
idle timeout and `Keeper` automatically registered over HTTP/2 in **5.70 s** total wall time, then unregistered
cleanly on shutdown. Both ALPN-rejection (`live_auto_fallback_after_quic_handshake_rejection`) and silent UDP-drop
(`live_auto_fallback_after_udp_packet_drop`) fallback checks run in `.github/workflows/live-edge.yml`.

**Comparative throughput and connector CPU:** measured with `uv run tools/bench_transport.py --rounds 3 --download-mib 16 --upload-mib 8 --concurrent-streams 8 --concurrent-mib 2` using the optimized release binary (`flareway` release profile) on Windows 11 x64 (`Windows-11-10.0.26100-SP0`, 20 logical CPUs) over real account-free Cloudflare quick tunnels (4/4 HA connections each; QUIC colos `dac02, sin07, sin11`, HTTP/2 colos `dac02, sin14, sin22`). Both tunnels warmed up in parallel and ran 3 interleaved rounds (`Q→H, H→Q, Q→H`) strictly one protocol at a time, with SHA-256 verification on every transfer (240 MiB total across 18 transfers; process user+system CPU and RSS sampled via `psutil` on the `flareway quick` connector process):

| Workload (per round, SHA-256 verified) | QUIC median (min–max) | HTTP/2 median (min–max) | QUIC CPU ms/MiB (median, % core) | HTTP/2 CPU ms/MiB (median, % core) | Peak RSS (QUIC / H2) |
|---|---:|---:|---:|---:|---:|
| Single-stream download (16 MiB) | 2.99 MiB/s (2.39–3.29) | 3.19 MiB/s (3.19–3.28) | 10.74 ms/MiB (3.2%) | 4.88 ms/MiB (1.6%) | 24.1 / 21.8 MiB |
| Single-stream upload (8 MiB) | 2.59 MiB/s (1.16–2.79) | 1.83 MiB/s (1.80–2.63) | 11.72 ms/MiB (2.5%) | 3.91 ms/MiB (0.7%) | 24.2 / 22.2 MiB |
| Concurrent download (8 × 2 MiB = 16 MiB) | 1.59 MiB/s (1.49–1.75) | 2.04 MiB/s (1.94–2.04) | 17.58 ms/MiB (2.6%) | 4.88 ms/MiB (1.0%) | 24.0 / 21.8 MiB |

Observations:

- Over this WAN path (~3.2 MiB/s ceiling), single-stream download throughput is comparable (2.99 vs 3.19 MiB/s median; both peaked near 3.29 MiB/s), QUIC achieved higher median single-stream upload throughput (2.59 vs 1.83 MiB/s, with wider variance), and HTTP/2 achieved tighter variance and higher aggregate throughput on 8-way concurrent 2 MiB downloads (2.04 vs 1.59 MiB/s).
- QUIC uses ~2.2–3.6× more connector CPU per MiB (10.7–17.6 vs 3.9–4.9 ms/MiB) and ~2 MiB higher RSS (24.2 vs 22.2 MiB) because `quinn` handles packetization, congestion control, loss recovery, and UDP datagram I/O in user space rather than offloading TCP segmentation and congestion control to the OS kernel. Absolute connector CPU remains small (2.5–3.2% of one logical core).
- Keeping `auto` (QUIC first with ~5.7 s silent-UDP-drop fallback to HTTP/2) remains sound; `--protocol http2` stays available when minimizing connector CPU or avoiding UDP-shaped WAN paths matters most.

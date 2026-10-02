# Roadmap

Each phase ends with a live test against the real Cloudflare edge.

| Phase | Scope | Status |
|---|---|---|
| 0 | Workspace, vendored schemas and CA roots, generated bindings, docs and ADRs | done |
| 1 | Native HTTP/2 connector: discovery, TLS, registration RPC, 4 HA connections with backoff, HTTP and WebSocket proxy, TCP-over-WebSocket, `flareway quick` | done: live HTTP served; 50 MiB byte-identical at 3.4 MiB/s |
| 2 | `flareway proxy` SSH client (stdin/stdout ⇄ WebSocket); live SSH and SFTP through `quick` | done: OpenSSH login and exec in 1.7 s; SFTP 100 MiB both ways byte-identical at about 3 MiB/s; a 150 s idle session reused |
| 3 | Relay Worker deploy: Cloudflare REST client, token config, `workers.dev` enablement, readiness polling, re-pointing, fixed URL (`flareway serve`) | done: the fixed URL was announced 13–25 s after start; HTTP, redirect rewrite, SSH, and SFTP 100 MiB both ways (3.0 / 3.3 MiB/s, byte-identical) through `workers.dev`; the offline page appears when the connector is down; a restart re-points the same URL. **Open:** in 2 of 6 runs some relay requests via one colo got 502 for up to about 2 min (about 4% in one sample), while direct quick-host requests never failed. It didn't reproduce in 380 later requests. The Worker now reports `x-flareway-offline-reason` to diagnose the next occurrence. |
| 4 | Resilience: persist and reuse quick credentials, re-provision on "Tunnel not found", edge rediscovery, graceful-shutdown test | done: real account-level test reused persisted credentials without another Worker deployment, replaced credentials after an injected unused UUID caused an actual terminal edge refusal, and re-pointed the same fixed URL. HTTP, an SSH command and byte-identical 64 KiB SFTP roundtrips passed on all three starts; all 4 connections unregistered each time; exact test Worker deletion verified. The edge initially requested retries for 31 s before making the refusal terminal. The account-free reuse/shutdown test also passed. DNS-change recovery remains unit-tested; natural 30 min expiry was not repeated. |
| 5 | Client UX: `~/.ssh/config` upsert with safe permissions, cleanup of our own resources | |
| 6 | Email-OTP protected HTTP through the relay (bridge proven in feasibility §8.2); optional relay shared secret for SSH | |
| 7 | QUIC transport (quinn), with `support_quic_eof` | |
| 8 | CI: fmt, clippy, tests; cloudflared drift check; scheduled live edge test; release builds (musl, arm64, Windows) | |

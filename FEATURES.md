# Features

## Available

- **Native Cloudflare Tunnel connector.** There is no `cloudflared` binary, subprocess or log scraping.
- **Quick tunnels:** `flareway quick --http <addr> --ssh <addr>` gives a random `*.trycloudflare.com` URL.
- **One hostname for SSH and HTTP.** `/.flareway/ssh` carries SSH as TCP-over-WebSocket, and every other path goes
  to the HTTP origin.
- **SSH client:** `flareway proxy <host>` is an SSH `ProxyCommand` that bridges stdin/stdout to the carrier
  WebSocket. It flushes every message, answers pings and closes, and pings every 54 s so idle sessions stay open.
- **HTTP reverse proxy:**
  - streaming bodies both ways, and trailers;
  - WebSocket upgrades passed through to the origin;
  - the origin sees the public `Host`.
- **High availability:** 4 edge connections spread across both regions, with the edge address rotating on each retry
  and exponential backoff capped at 32 s, or the edge's own retry hint when it gives one.
- **Graceful stop:** Ctrl-C unregisters every connection and drains in-flight requests for up to 30 s.
- **Post-quantum TLS** to the edge (X25519MLKEM768 is preferred).

## Planned

See [docs/ROADMAP.md](docs/ROADMAP.md):
- the fixed `*.workers.dev` URL;
- SSH config management;
- email-OTP protection;
- the QUIC transport.

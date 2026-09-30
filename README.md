# flareway

SSH and dev HTTP over a fixed, free HTTPS URL on Cloudflare. It needs no domain and no `cloudflared` binary.

flareway is a single Rust binary:

- On the machine you want to reach, it **is** the tunnel connector. It speaks Cloudflare's edge protocol natively.
- On the machine you connect from, it is the SSH `ProxyCommand` that carries SSH over HTTPS WebSockets.

> Status: pre-release, built in phases (see [docs/ROADMAP.md](docs/ROADMAP.md)).

## Fixed URL (free Cloudflare account, no domain)

You need a free Cloudflare account and an account API token with the **Workers Scripts: Edit** permission.

```sh
export CLOUDFLARE_ACCOUNT_ID=...   # dashboard → Workers & Pages → Account ID
export CLOUDFLARE_API_TOKEN=...
flareway serve --name mybox --http 8080 --ssh 22
```

- The first run deploys a tiny relay Worker at `https://mybox.<your-subdomain>.workers.dev`.
- Every later run re-points that same URL at the new tunnel.
- The URL is printed once it reliably reaches the connector.
- While the connector is stopped, the URL shows a "Tunnel offline" page.

## Temporary URL (no account)

```sh
flareway quick --http 8080 --ssh 22    # random https://<words>.trycloudflare.com
```

Stop either command with Ctrl-C, which unregisters the tunnel from the edge.

## Connecting over SSH

On the machine you connect from, use flareway as the SSH `ProxyCommand`:

```sh
ssh -o ProxyCommand="flareway proxy %h" user@mybox.<your-subdomain>.workers.dev
```

This works the same way for `scp`, `sftp`, and `git` over SSH.
- A bare hostname implies the `/.flareway/ssh` path.
- SSH keys authenticate as usual; the tunnel carries the encrypted SSH stream unchanged.

Set the `FLAREWAY_LOG` environment variable to choose the log verbosity. It takes `tracing` directives, for example
`flareway_edge=debug`.

## How it works

See [ARCHITECTURE.md](ARCHITECTURE.md). In short:
- The connector dials the Cloudflare edge over TLS and registers with the same Cap'n Proto RPC that `cloudflared`
  uses.
- It then serves the edge's HTTP/2 streams: HTTP goes to your dev server, and WebSockets on `/.flareway/ssh` go to
  your sshd.

## Building

```sh
cargo build --release
```

The Cap'n Proto bindings are generated from the vendored schemas in `proto/` and committed to the repo, so
ordinary builds need no extra tools. `scripts/gen-proto.sh` regenerates them.

## Predecessor

This project succeeds [pyflared](https://github.com/AzmainMahatab/pyflared). pyflared wrapped a bundled `cloudflared`
binary; flareway replaces it with a native connector.

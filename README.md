# flareway

SSH and dev HTTP over a fixed, free HTTPS URL on Cloudflare. It needs no domain and no `cloudflared` binary.

flareway is a single Rust binary:

- On the machine you want to reach, it **is** the tunnel connector. It speaks Cloudflare's edge protocol natively.
- On the machine you connect from, it is the SSH `ProxyCommand` that carries SSH over HTTPS WebSockets.

> Status: pre-release, built in phases (see [docs/ROADMAP.md](docs/ROADMAP.md)).
> Today:
> - `flareway quick` exposes a local HTTP and/or SSH server on a random `*.trycloudflare.com` URL.
> - `flareway proxy` connects `ssh`, `scp` and `sftp` to that URL.
>
> The fixed `*.workers.dev` URL is the next phase.

## Quick start

```sh
# Expose a local dev server and sshd on a temporary trycloudflare.com URL
flareway quick --http 8080 --ssh 22
```

The command prints:
- `HTTP: https://<random>.trycloudflare.com`
- `SSH:  https://<random>.trycloudflare.com/.flareway/ssh`

Stop it with Ctrl-C, which unregisters the tunnel from the edge.

On the machine you connect from, use flareway as the SSH `ProxyCommand` and point `ssh` at the hostname:

```sh
ssh -o ProxyCommand="flareway proxy %h" user@<random>.trycloudflare.com
```

This works the same way for `scp`, `sftp`, and `git` over SSH. A bare hostname implies the `/.flareway/ssh` path.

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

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
- Later runs reuse saved tunnel credentials and the existing relay target while Cloudflare still accepts them.
- If the edge has expired the tunnel, flareway provisions a replacement and re-points the same URL automatically.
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
`flareway_edge=debug`. Logs also go to daily rotating files with an independent `FLAREWAY_FILE_LOG` filter
(default `info`). `--log-dir` / `FLAREWAY_LOG_DIR` selects the directory, and `--log-retain` /
`FLAREWAY_LOG_RETAIN` sets the maximum files retained per command (default 7).

State lives under `%LOCALAPPDATA%/flareway` on Windows, `~/Library/Application Support/flareway` on macOS,
and `$XDG_STATE_HOME/flareway` (default `~/.local/state/flareway`) on Linux. `FLAREWAY_STATE_DIR` overrides that
root. Credentials are stored per account and Worker name; logs default to its `logs` directory. A second `serve`
process using the same account and name exits with a lock error.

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

## Verification

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
bun test ./crates/flareway-relay/tests/relay.test.js
```

An opt-in test provisions an account-free quick tunnel, waits for all four registrations, gracefully unregisters
all four connections, then repeats with the same credentials:

```sh
cargo test -p flareway-edge --test live_edge -- --ignored --exact live_graceful_shutdown_and_credential_reuse
```

The live test uses Cloudflare's real edge. The ordinary test suite leaves it ignored.

An account-level recovery test starts isolated HTTP and SSH servers, creates one uniquely named
`flareway-test-` Worker, checks saved-credential reuse without another deployment, injects an unused tunnel UUID
to obtain a real permanent edge refusal, and checks replacement at the same fixed URL. Each session verifies
HTTP, an SSH command and a byte-identical 64 KiB SFTP roundtrip through the actual `flareway proxy` binary.

```sh
uv run tools/live_relay.py --token-file ./scratch/token.txt
```

The token file must contain `Account ID` and `Your API Token` labels, each followed by its value. Credentials
are passed in the test process's environment. The test uses temporary state and origins, deletes its exact
Worker after success or a reported test failure, and verifies deletion. Logs default to
`scratch/resilience/live`; an abrupt process termination can leave the Worker named in those logs for manual
cleanup. This test requires explicit account authorization and remains ignored by the ordinary suite.

## Predecessor

This project succeeds [pyflared](https://github.com/AzmainMahatab/pyflared). pyflared wrapped a bundled `cloudflared`
binary; flareway replaces it with a native connector.

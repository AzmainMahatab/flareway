# flareway

SSH and dev HTTP over a fixed, free HTTPS URL on Cloudflare. It needs no domain and no `cloudflared` binary.

flareway is a single Rust binary:

- On the machine you want to reach, it **is** the tunnel connector. It speaks Cloudflare's edge protocol natively.
- On the machine you connect from, it is the SSH `ProxyCommand` that carries SSH over HTTPS WebSockets.

> Status: pre-release, built in phases (see [ROADMAP.md](ROADMAP.md)).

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

Instead of the token environment variable, `--api-token-file PATH` reads a file containing only the token and an
optional final newline. Use exactly one token source; the dashboard-format file used by the live test is separate.

## Optional protection

HTTP is public by default. To require Cloudflare email OTP at the fixed URL:

```sh
flareway serve --name mybox --http 8080 --allow-email dev@example.com
flareway serve --name team --http 8080 --allow-email '*@example.com' --allow-email guest@other.example
```

Cloudflare sends the code; no mail domain or sending service is needed. Rules match exact addresses or an exact
domain (a domain rule excludes its subdomains). Login returns to the original path on the fixed URL. Sessions
last at most four hours, end earlier when the Cloudflare identity expires, and disappear when the connector restarts.
Sign in with an ordinary HTTP GET before making API requests or opening an application WebSocket.

To add a shared secret before SSH's normal key authentication, put a random secret of 32–256 visible ASCII
characters in a private file. Give the client the same file through a secure channel:

```sh
flareway serve --name mybox --ssh 22 --ssh-secret-file ./secrets/ssh-secret
flareway proxy mybox.example.workers.dev --ssh-secret-file ./secrets/ssh-secret
flareway ssh add mybox mybox.example.workers.dev --user user --ssh-secret-file ./secrets/ssh-secret
```

The SSH profile stores the file's absolute path, never its contents. Either protection option also blocks origin
traffic sent directly to the random quick hostname; readiness and the signed broker callback remain reachable.
Changing HTTP between public and OTP mode provisions a matching quick tunnel and keeps the same relay URL.

## Temporary URL (no account)

```sh
flareway quick --http 8080 --ssh 22    # random https://<words>.trycloudflare.com
```

Stop either command with Ctrl-C, which unregisters the tunnel from the edge.

## Edge transport

`serve` and `quick` default to `--protocol auto`: QUIC over UDP 7844 first, with HTTP/2 over TCP 7844 as a fallback.
Each HA connection switches independently after a QUIC transport failure and keeps HTTP/2 for that tunnel lifetime.
Registration refusals retain the edge's retry decision and never trigger a protocol switch.

```sh
flareway serve --name mybox --http 8080 --ssh 22 --protocol quic  # require QUIC
flareway quick --http 8080 --protocol http2                    # require HTTP/2
```

QUIC lets streams recover from packet loss independently. Performance still depends on the network; no throughput
advantage is claimed. Cloudflare's QUIC protocol does not carry HTTP trailers; select `http2` when they are required.
The client-to-Worker connection remains HTTPS/WebSocket regardless of this edge transport choice.
On an IPv6-only network, add `--edge-ip-version 6`; the default dials the edge over IPv4.

## Connecting over SSH

On the machine you connect from, use flareway as the SSH `ProxyCommand`:

```sh
ssh -o ProxyCommand="flareway proxy %h" user@mybox.<your-subdomain>.workers.dev
```

This works the same way for `scp`, `sftp`, and `git` over SSH.
- A bare hostname implies the `/.flareway/ssh` path.
- SSH keys authenticate as usual; the tunnel carries the encrypted SSH stream unchanged.

To save an alias in your SSH config:

```sh
flareway ssh add mybox mybox.<your-subdomain>.workers.dev --user user --identity-file ~/.ssh/id_ed25519
ssh mybox
sftp mybox
flareway ssh remove mybox
```

`ssh add` also accepts a full HTTPS carrier URL. It upserts the alias in a managed file next to your config and
prepends an Include directive. `--config PATH` selects an isolated config; `--program PATH` selects the proxy
executable, otherwise its current absolute path is saved. Removing the last alias restores the original config.
Existing unmanaged text is preserved. Edited managed files and symlink config files are refused. Unix files use
`0600`; Windows files grant access to the current user, SYSTEM and Administrators. Config paths cannot contain
glob characters, percent characters or `${...}` expansions; executable and identity paths can contain spaces and
literal percent signs. The ordinary test suite requires an installed OpenSSH client for its configuration checks.

After stopping a connector, remove its relay and saved tunnel credentials:

```sh
flareway cleanup --name mybox
```

Cleanup uses the same account/token options as `serve`. It requires the exact Worker name and its `flareway` tag,
refuses while a local connector holds the state lock, and lets Cloudflare refuse deletion when other Workers
reference it. Repeated cleanup succeeds. SSH aliases are managed separately on the client machine.

Set the `FLAREWAY_LOG` environment variable to choose the log verbosity. It takes `tracing` directives, for example
`flareway_edge=debug`. Logs also go to daily rotating files with an independent `FLAREWAY_FILE_LOG` filter
(default `info`). `--log-dir` / `FLAREWAY_LOG_DIR` selects the directory, and `--log-retain` /
`FLAREWAY_LOG_RETAIN` sets the maximum files retained per command (default 7).

State lives under `%LOCALAPPDATA%/flareway` on Windows, `~/Library/Application Support/flareway` on macOS,
and `$XDG_STATE_HOME/flareway` (default `~/.local/state/flareway`) on Linux. `FLAREWAY_STATE_DIR` overrides that
root. Credentials are stored per account and Worker name; logs default to its `logs` directory. A second `serve`
process using the same account and name exits with a lock error.

## Shell completions and manual page

`flareway completions SHELL` prints a completion script for `bash`, `zsh`, `fish`, `powershell` or `elvish`,
and `flareway man` prints the manual page in roff. Release archives include both, generated by the packaged binary.

```sh
flareway completions bash > ~/.local/share/bash-completion/completions/flareway
flareway man > ~/.local/share/man/man1/flareway.1
```

## How it works

See [ARCHITECTURE.md](ARCHITECTURE.md). In short:
- The connector dials the Cloudflare edge over TLS and registers with the same Cap'n Proto RPC that `cloudflared`
  uses.
- It then serves the edge's QUIC or HTTP/2 streams: HTTP goes to your dev server, and WebSockets on `/.flareway/ssh` go to
  your sshd.

## Building

```sh
cargo build --locked --release
```

The Cap'n Proto bindings are generated from the vendored schemas in `proto/` and committed to the repo, so
ordinary builds need no extra tools. `scripts/gen-proto.sh` regenerates them. `rust-toolchain.toml` pins Rust 1.98.1
with rustfmt and Clippy for local builds and automation.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
bun install --cwd ./crates/flareway-relay --frozen-lockfile
bun test --cwd ./crates/flareway-relay
```

An opt-in test provisions an account-free quick tunnel, waits for all four registrations, gracefully unregisters
all four connections, then repeats with the same credentials:

```sh
cargo test -p flareway-edge --test live_edge -- --ignored --exact live_graceful_shutdown_and_credential_reuse
cargo test -p flareway-edge --test live_edge -- --ignored --exact live_quic_graceful_shutdown_and_credential_reuse
cargo test -p flareway-edge --lib -- --ignored --exact tunnel::tests::live_auto_fallback_after_quic_handshake_rejection
```

These tests use Cloudflare's real edge. The fallback test deliberately offers an incompatible QUIC ALPN, then
requires a real HTTP/2 registration and unregister. They remain ignored by the ordinary suite.

An account-level recovery test starts isolated HTTP and SSH servers, creates one uniquely named
`flareway-test-` Worker, checks saved-credential reuse without another deployment, injects an unused tunnel UUID
to obtain a real permanent edge refusal, and checks replacement at the same fixed URL. Each session verifies
HTTP, an SSH command and a byte-identical 64 KiB SFTP roundtrip through the actual `flareway proxy` binary.
It also invokes OpenSSH through a generated alias using a proxy executable with spaces and a percent sign in
its path, then verifies alias removal restores the original config. Cleanup checks cover an active state lock,
an intentionally untagged disposable Worker, token-file authentication, deletion and repeated deletion.

```sh
uv run tools/live_relay.py --token-file ./scratch/token.txt
uv run tools/live_relay.py --token-file ./scratch/token.txt --protocol quic
```

The token file must contain `Account ID` and `Your API Token` labels, each followed by its value. Credentials
are passed in the test process's environment. The test uses temporary state and origins, deletes its exact
Worker after success or a reported test failure, and verifies deletion. Logs default to
`scratch/resilience/live`; an abrupt process termination can leave the Worker named in those logs for manual
cleanup. This test requires explicit account authorization and remains ignored by the ordinary suite.

The authentication variant verifies public → SSH-secret → OTP → public mode on the same URL, rejects
missing/wrong SSH secrets and direct quick-host access, and checks real SSH/SFTP and generated OpenSSH aliases
in each mode. Cloudflare's settings API must confirm the encrypted bindings disappear when protection is disabled:

```sh
uv run tools/live_relay.py --token-file ./scratch/token.txt --auth
```

It sends no email. Signature, claim, cookie, browser-binding, replay and expiry tests run automatically in the
ordinary Rust suite; relay gates also run in the vendor's `workerd` runtime through Miniflare. The test package
pins a current stable `workerd` because stable Miniflare bundles a binary older than the deployment compatibility date.

The controller accepts `--protocol auto|quic|http2`. In public HTTP modes it also checks byte-identical 2 MiB
fixed-length and chunked uploads/responses, HEAD semantics, and text/binary application WebSockets.

For the real broker login, add `--browser-email YOUR_AUTHORIZED_EMAIL`. Once the fixture is ready,
`browser-login.json` in its log directory contains the test URL. Open it in a browser, enter the email code, and
leave the browser at the returned test page. The fixture waits up to eight minutes for that authenticated origin
request, then unregisters and deletes its Worker. Fully unattended broker testing additionally requires an
authorized inbox reader; a disposable address by itself does not remove that requirement.

## Automation

The workflows in `.github/workflows/` define Rust CI on Linux, Windows and macOS, Worker runtime and tooling gates,
weekly cloudflared source drift checks, weekly account-free live edge tests, and release archives with SHA-256 checksums.
Release builds cover Linux musl x64/ARM64, Windows x64 and macOS ARM64; tags must match the Cargo version.
They upload workflow artifacts without publishing a GitHub Release. No Cloudflare token or inbox access is required.

These new workflows have not been executed yet. See [docs/CI.md](docs/CI.md) for triggers, packaging and remaining checks.

## Predecessor

This project succeeds [pyflared](https://github.com/AzmainMahatab/pyflared). pyflared wrapped a bundled `cloudflared`
binary; flareway replaces it with a native connector.

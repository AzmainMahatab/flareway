# flareway

SSH, TCP ports and dev HTTP over a fixed, free HTTPS URL on Cloudflare. It needs no domain and no `cloudflared` binary.

flareway is a single Rust binary:

- On the machine you want to reach, it **is** the tunnel connector. It speaks Cloudflare's edge protocol natively.
- On the machine you connect from, it acts as the SSH `ProxyCommand` (`proxy`) and local TCP port forwarder (`forward`)
  over HTTPS WebSockets.

## Install

Install the same binary on both machines (the host running `serve`/`quick` and any client running `proxy`/`forward`).

### Release archives

Download the archive for your platform and `SHA256SUMS.txt` from the [GitHub Releases](https://github.com/AzmainMahatab/flareway/releases) page:

| Platform | Archive |
|---|---|
| Linux x64 (static musl) | `flareway-v<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64 (static musl) | `flareway-v<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple Silicon | `flareway-v<version>-aarch64-apple-darwin.tar.gz` |
| Windows x64 | `flareway-v<version>-x86_64-pc-windows-msvc.zip` |
| Windows ARM64 | `flareway-v<version>-aarch64-pc-windows-msvc.zip` |

Verify the checksum and Sigstore build provenance before unpacking:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify flareway-v<version>-<target>.<ext> \
  --repo AzmainMahatab/flareway \
  --signer-workflow AzmainMahatab/flareway/.github/workflows/release.yml
```

Unpack the archive and place `flareway` (or `flareway.exe`) on your `PATH`. Each archive also includes `LICENSE`, documentation, shell completions (`completions/`), and the manual page (`flareway.1`).

### Build from source

With the pinned Rust toolchain (`rustup` installs it from `rust-toolchain.toml`):

```sh
cargo install --locked --git https://github.com/AzmainMahatab/flareway flareway-cli
```

Or from a local checkout:

```sh
git clone https://github.com/AzmainMahatab/flareway
cargo install --locked --path flareway/crates/flareway-cli
```

This puts `flareway` in `~/.cargo/bin`.

### Upgrade and uninstall

- **Upgrade:** replace the unpacked binary with the newer release archive, or re-run `cargo install --locked --git https://github.com/AzmainMahatab/flareway flareway-cli`.
- **Uninstall:** remove the unpacked binary (or run `cargo uninstall flareway-cli`). Saved tunnel state and logs remain in the state directory described under [Connecting over SSH](#connecting-over-ssh); run `flareway cleanup --name NAME` to delete a relay Worker and its saved credentials, and `flareway service uninstall` if you installed a background service.

### Embedding as a Rust library

Add the CLI-free `flareway` facade crate (`#![forbid(unsafe_code)]`, typed `flareway::Error`, `tracing`-only diagnostics, `CancellationToken` lifecycle):

```toml
[dependencies]
flareway = { git = "https://github.com/AzmainMahatab/flareway" }
# Or omit the fixed workers.dev relay client (`flareway-relay`):
# flareway = { git = "https://github.com/AzmainMahatab/flareway", default-features = false, features = ["aws-lc-rs"] }
# Or use `ring` instead of AWS-LC, for hosts that already ship it (Android, for example):
# flareway = { git = "https://github.com/AzmainMahatab/flareway", default-features = false, features = ["ring", "relay"] }
```

```rust
let shutdown = tokio_util::sync::CancellationToken::new();
let tunnel = flareway::quick()
    .http("/", "127.0.0.1:8080")?
    .tcp("pg", "127.0.0.1:5432")?
    .e2e_ephemeral()
    .start(shutdown.clone())
    .await?;
println!("live at {}", tunnel.url());
tunnel.shutdown().await?;
```

A carrier session can also feed an SSH or HTTP client in the same process, without a local port. Hosts with their own
trust store (Android, private CAs) pass a `rustls::ClientConfig`:

```rust
let stream = flareway::carrier("mybox.example.workers.dev")?
    .tls_config(tls) // optional; the public web roots are used without it
    .connect(shutdown.clone())
    .await?
    .into_io(shutdown); // AsyncRead + AsyncWrite
```

On Android the library needs no `Context`: it trusts the public web roots compiled into it and finds the edge through
Cloudflare's resolvers ([ADR 017](docs/adr/017-android-without-a-context.md)).

To test your own server without Cloudflare, pass `CloudflareEndpoints` to a tunnel builder's `endpoints`: the quick
tunnel API, the account API and the edge can each be a server on loopback
([example](crates/flareway/tests/loopback_tunnel.rs)).

Post-quantum key exchange with the edge needs the default `aws-lc-rs` backend; `ring` uses standard TLS 1.3 and 1.2
([ADR 016](docs/adr/016-selectable-crypto-backend.md)).

If something does not work, see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Fixed URL (free Cloudflare account, no domain)

You need a free Cloudflare account and an account API token with the **Workers Scripts: Edit** permission. Add
**Cloudflare Tunnel: Edit** and **Connectivity Directory: Admin** for the faster `vpc` backend: a permanent tunnel that
reconnects in seconds and streams server-sent events as they are sent. Without them, `serve` says so and uses a quick
tunnel. `--backend vpc` or `--backend relay` chooses one yourself.

```sh
export CLOUDFLARE_ACCOUNT_ID=...   # dashboard → Workers & Pages → Account ID
export CLOUDFLARE_API_TOKEN=...
flareway serve --name mybox --http 8080 --ssh 22 --tcp pg=5432

# Or expose several HTTP/HTTPS origins on one hostname (`--http-strip` removes PREFIX and sets X-Forwarded-Prefix)
flareway serve --name app --http 3000 --http /api=https://127.0.0.1:8443 --http-no-tls-verify --http-strip /docs=4000

# Override the Host header for dev servers enforcing Host allowlists (Vite, Django, Rails)
flareway quick --http 5173 --http-host-header localhost:5173

# Expose a Unix domain socket HTTP service directly on Linux/macOS (also supports `unix+tls:/path`)
flareway serve --name app --http unix:/run/gunicorn.sock
```

- The first run deploys a tiny relay Worker at `https://mybox.<your-subdomain>.workers.dev`.
- Later runs reuse saved tunnel credentials and the existing relay target while Cloudflare still accepts them.
- If the edge has expired the tunnel, flareway provisions a replacement and re-points the same URL automatically.
- The URL is printed once it reliably reaches the connector.
- While the connector is stopped, the URL shows a "Tunnel offline" page.

### In your own domain

If you have a domain on Cloudflare DNS, `--hostname` serves there directly, without a Worker and its limit of 100,000
requests per day:

```sh
flareway serve --name mybox --hostname app.example.com --http 8080 --ssh 22
```

The token needs **Cloudflare Tunnel: Edit** for the account, and **Zone: Read** and **DNS: Edit** for the domain. flareway
creates the DNS record and changes no record that it did not create. Email login does not work here; use a password or
passkeys. Cloudflare's free certificate covers `app.example.com`, but not `a.b.example.com`. While the connector is
stopped, visitors see Cloudflare's error page. Details are in [ADR 021](docs/adr/021-own-domain-without-a-worker.md).

### Behind a firewall that allows only HTTPS

The other backends connect to Cloudflare on port 7844. If your network blocks it, `serve` notices at the start, says so and
carries everything over port 443 at the same address. `--backend do-relay` always does that:

```sh
flareway serve --name mybox --backend do-relay --http 3000 --ssh 22 --tcp pg=5432 --tcp-secret-file ./secret
```

The token needs only **Workers Scripts: Edit**. A Durable Object of the relay Worker passes the data on. SSH and TCP
transfers have no size limit: when a connection drops, both ends dial again and the session goes on where it stopped. Their
clients must use `flareway proxy` or `flareway forward`. Web pages work in every browser; a page that loads while the connection
drops may need a reload. Password and passkey login work, email login does not. Cloudflare's free plan bounds the messages per day
([measurements](docs/research/durable-object-relay.md)). Details are in [ADR 022](docs/adr/022-durable-object-relay.md).

Instead of the token environment variable, `--api-token-file PATH` reads a file containing only the token and an
optional final newline. Use exactly one token source; the dashboard-format file used by the live test is separate.

## Configuration file

For services or multi-route setups, pass a TOML profile explicitly via `flareway serve --config ./flareway.toml` (`-c`):

```toml
name = "mybox"
account_id = "0123456789abcdef0123456789abcdef"
api_token_file = "./secrets/cf-token"
ssh = 22
e2e = true

[[http]]
origin = 3000
host_header = "localhost:3000"

[[http]]
prefix = "/api"
origin = "https://127.0.0.1:8443"
ca_file = "./certs/dev-ca.pem"
origin_server_name = "api.local"
# Or `no_tls_verify = true` for self-signed dev servers without a CA bundle

[[http]]
prefix = "/docs"
origin = 4000
strip_prefix = true

[tcp]
pg = 5432

[auth]
password_file = "./secrets/accounts"   # or passkey_file, basic = true, login_lifetime = "12h"
allow_email = ["*@example.com"]
allow_tcp_email = ["ops@example.com"]

[health]
addr = "127.0.0.1:20241"
file = "./run/health.json"
```

Relative file paths inside the config (`api_token_file`, `e2e_key_file`, `[auth]` files, `logging.log_dir`, `health.file`) resolve
against the config file's parent directory. Inline plaintext secrets are rejected, and any CLI flag or environment
variable (`CLOUDFLARE_*`, `FLAREWAY_*`) overrides the config file cleanly.

For service monitoring, `--health-addr ADDR` serves local JSON `GET`/`HEAD` endpoints (`/ready` returning `200` when
ready else `503`, plus `/health` and `/` returning `200` with connection count, protocol and phase), and `--health-file PATH`
writes atomic JSON snapshots (flushing `phase: "stopped"` on exit).

## Background service

Install a `serve` TOML profile (requiring `api_token_file`) to run automatically in the background with restart on failure:

```sh
# Linux (systemd --user), macOS (launchd LaunchAgent), Windows (native SCM service — elevated terminal)
flareway service install --config ./flareway.toml
flareway service uninstall --name mybox   # or --config ./flareway.toml

# Windows without Administrator privileges (Task Scheduler logon task)
flareway service install --user --config ./flareway.toml
flareway service uninstall --user --name mybox
```

Pass `--no-start` to register and enable without starting immediately, or `--name NAME` to override the service instance name. Use `flareway status [--json]` to inspect running service health.

## Optional protection

Both HTTP and carrier routes (`--ssh`, `--tcp`) are public by default.

### Password

A password works on every backend and on `flareway quick`. Create an account line, which holds only a hash, and pass the
file:

```sh
flareway auth hash-password alice >> ./secrets/accounts
flareway serve --name mybox --http 8080 --ssh 22 --auth-password-file ./secrets/accounts
flareway quick --http 8080 --auth-password-file ./secrets/accounts --login-lifetime 12h
```

Browsers get a login page on the tunnel's own address, which password managers can fill in. For SSH and `--tcp` routes,
sign in with `flareway login` as [below](#email). Open `/.flareway/auth/logout` to sign out.

For WebDAV and other clients without a browser, add `--auth-basic` to accept the same accounts through HTTP Basic
authentication. Leave it off if your own service uses HTTP Basic, because flareway removes those credentials.

### Passkeys

A passkey signs in with a fingerprint, face or PIN, and cannot be phished. It belongs to one address, so it works with
`flareway serve` and not with `flareway quick`:

```sh
flareway serve --name mybox --http 8080 --ssh 22 --auth-passkey-file ./secrets/passkeys.json
flareway auth passkey invite alice mybox.example.workers.dev --file ./secrets/passkeys.json
```

The second command prints a link. Whoever uses it first adds a passkey as `alice`, so send it privately. It works once,
for an hour. `flareway auth passkey list` shows the stored passkeys, and `flareway auth passkey revoke ID` removes one; a
running tunnel ends its logins within seconds. Passkeys, a password and email can be used together.

### Email

To require Cloudflare email OTP at the fixed URL (not on the `vpc` and `zone` backends):

```sh
# Protect everything exposed on this tunnel (HTTP, SSH and --tcp)
flareway serve --name mybox --http 8080 --ssh 22 --tcp pg=5432 --allow-email dev@example.com
flareway serve --name team --http 8080 --ssh 22 --allow-email '*@example.com' --allow-email guest@other.example

# Optional: override the email allowlist for SSH/--tcp, or leave HTTP public
flareway serve --name ops --http 8080 --ssh 22 --tcp pg=5432 --allow-email '*@example.com' --allow-tcp-email ops@example.com
flareway serve --name split --http 8080 --ssh 22 --allow-tcp-email ops@example.com
```

Cloudflare sends the code; no mail domain or sending service is needed. Rules match exact addresses or an exact
domain (a domain rule excludes its subdomains). HTTP login returns to the original path on the fixed URL and lasts
four hours unless `--login-lifetime` says otherwise, ending earlier when the connector restarts. Sign in with
an ordinary HTTP GET before making API requests or opening an application WebSocket.

For SSH and `--tcp` routes protected by a password, passkeys, `--allow-email` or `--allow-tcp-email`, sign in through the browser
and cache a short-lived signed capability token (`<state-root>/tokens/`):

```sh
# Sign in once (caches the token until the login ends; plain forward/proxy reuse it automatically)
flareway login mybox.example.workers.dev
flareway forward mybox.example.workers.dev/pg --listen 5432

# Or integrate interactive login directly (opens browser only if cache is missing/expired)
flareway ssh add mybox mybox.example.workers.dev --user user --login
flareway forward mybox.example.workers.dev/pg --listen 5432 --login --no-browser   # headless URL-only prompt

# Force anonymous for one command, or clear cached logins
flareway forward mybox.example.workers.dev/pg --listen 5432 --no-auth
flareway logout mybox.example.workers.dev
```

### Shared secrets and access policies

To add a shared secret before SSH or `--tcp` connections, put a random secret of 32–256 visible ASCII bytes in a
private file and distribute it to clients through a secure channel:

```sh
flareway serve --name mybox --ssh 22 --tcp pg=5432 --tcp-secret-file ./secrets/tcp-secret
flareway proxy mybox.example.workers.dev --tcp-secret-file ./secrets/tcp-secret
flareway ssh add mybox mybox.example.workers.dev --user user --tcp-secret-file ./secrets/tcp-secret
flareway forward mybox.example.workers.dev/pg --listen 5432 --tcp-secret-file ./secrets/tcp-secret
```

On `serve`, `--ssh-secret-file` can also override the secret for `/.flareway/ssh` while `--tcp-secret-file` continues
to gate `--tcp` routes. The SSH profile stores the file's absolute path, never its contents. Either protection option
also blocks origin traffic sent directly to the random quick hostname; readiness and the signed broker callback remain
reachable. Changing HTTP between public and OTP mode provisions a matching quick tunnel and keeps the same relay URL.

For per-user scoped access, client public keys, instant revocation and local JSONL audit logs without extra Cloudflare
services, use Ed25519 capability tokens or proof-of-possession keys with `--access-policy PATH`:

```sh
# 1. Create an issuer keypair (never uploaded to Cloudflare) and policy file
flareway keygen --out ./issuer.key                        # prints ed25519:AAAA...
flareway policy init ./access.json --issuer ed25519:AAAA...

# 2. Optional: authorize a client's public key for SSH and Postgres only
flareway keygen --out ~/.config/flareway/bob.key          # on client; prints ed25519:BBBB...
flareway policy key add ./access.json --sub bob --pubkey ed25519:BBBB... --scope ssh --scope tcp:pg

# 3. Serve with live policy reload + daily rotating JSONL audit logs (audit.log.YYYY-MM-DD)
flareway serve --name mybox --ssh 22 --tcp pg=5432 --access-policy ./access.json

# 4. Mint a scoped token (offline) or connect with a client key
flareway token mint --key-file ./issuer.key --host mybox.<your-subdomain>.workers.dev --sub alice --scope tcp:pg --ttl 4h --out ./alice.token
flareway forward mybox.<your-subdomain>.workers.dev/pg --listen 5432 --token-file ./alice.token
flareway ssh add mybox mybox.<your-subdomain>.workers.dev --user user --key-file ~/.config/flareway/bob.key

# 5. Revoke live (blocks new connections at connector + cancels active streams + redeploys Worker)
flareway policy revoke ./access.json --sub alice
```

## Temporary URL (no account)

```sh
flareway quick --http 8080 --ssh 22    # random https://<words>.trycloudflare.com
```

`quick` accepts the same repeatable `--http [PREFIX=]ADDR`, `--http-strip PREFIX=ADDR`, `--ssh`, and `--tcp` flags as `serve`.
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
`--edge-ip-version` defaults to `auto`, discovering IPv6 (first) and IPv4 edge addresses and falling back between
families automatically on dual-stack, IPv4-only and IPv6-only hosts; pass `--edge-ip-version 4` or `6` to force one family.

## Connecting over SSH

On the machine you connect from, use flareway as the SSH `ProxyCommand`:

```sh
ssh -o ProxyCommand="flareway proxy %h" user@mybox.<your-subdomain>.workers.dev
```

This works the same way for `scp`, `sftp`, and `git` over SSH.
- A bare hostname implies the `/.flareway/ssh` path.
- SSH keys authenticate as usual; the tunnel carries the encrypted SSH stream unchanged.

## Forwarding TCP services

Expose local databases, RDP, VNC or other TCP ports with repeatable `--tcp NAME=ADDR` flags on `serve` or `quick`, and
bind a local port on the client with `flareway forward`:

```sh
flareway serve --name mybox --tcp pg=5432 --tcp vnc=5900
flareway forward mybox.<your-subdomain>.workers.dev/pg --listen 5432
```

- `--listen` (`-l`) accepts a bare port (bound to `127.0.0.1`) or `host:port`.
- `HOST/NAME` expands to `https://HOST/.flareway/tcp/NAME`; full `https://` URLs are also accepted.
- Add `--tcp-secret-file PATH`, `--allow-tcp-email RULE` or `--access-policy PATH` on server and client when exposing internal services.
- For unencrypted TCP protocols (Redis, VNC, plaintext dev databases), add `--e2e` (or `--e2e-key-file PATH` generated with `flareway keygen --type x25519 --out PATH`) on `serve`/`quick` and pass the announced `--e2e-pubkey x25519:...` (or `--e2e-pubkey-file PATH`) on `forward` to encrypt payloads end to end with Noise NK inside the WebSocket.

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
`0600`; Windows files grant access to the current user, SYSTEM and Administrators. Both Windows OpenSSH and Git for
Windows (Git Bash MSYS OpenSSH) are supported. Config paths cannot contain glob characters, percent characters or
`${...}` expansions; executable and identity paths can contain spaces and literal percent signs (on Windows, proxy
command arguments cannot contain `$`, `` ` `` or `"`). The ordinary test suite requires an installed OpenSSH client
for its configuration checks.

`flareway status [--json]` lists the tunnels saved on this machine, whether a connector is running for each, and live runtime health (phase, connected HA count, and active protocol) when active.

After stopping a connector, remove its relay and saved tunnel credentials:

```sh
flareway cleanup --name mybox
```

Cleanup uses the same account/token options as `serve`. It requires the exact Worker name and its `flareway` tag,
refuses while a local connector holds the state lock, and lets Cloudflare refuse deletion when other Workers
reference it. It also deletes the tunnel and, for `--hostname`, the DNS record that flareway created; if the saved state
is lost, name the record with `--hostname`. Repeated cleanup succeeds. SSH aliases are managed separately on the client machine.

`flareway forward` and `ssh add` also accept `--token-file PATH`, `--key-file PATH`, `--login` and `--no-auth`, matching `proxy`.

Set the `FLAREWAY_LOG` environment variable to choose the log verbosity. It takes `tracing` directives, for example
`flareway_edge=debug`. Logs also go to daily rotating files with an independent `FLAREWAY_FILE_LOG` filter
(default `info`), and `serve`/`quick` additionally write structured JSONL carrier session records to
`audit.log.<UTC-date>`. `--log-dir` / `FLAREWAY_LOG_DIR` selects the directory, and `--log-retain` /
`FLAREWAY_LOG_RETAIN` sets the maximum files retained per command (default 7).

State lives under `%LOCALAPPDATA%/flareway` on Windows, `~/Library/Application Support/flareway` on macOS,
and `$XDG_STATE_HOME/flareway` (default `~/.local/state/flareway`) on Linux. `FLAREWAY_STATE_DIR` overrides that
root. Credentials are stored per account and Worker name, cached `--login` tokens live in `tokens/`, and logs default to its `logs` directory. A second `serve`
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
ordinary builds need no extra tools. `scripts/gen-proto.sh` regenerates them. `rust-toolchain.toml` pins Rust 1.100.0
with rustfmt and Clippy for local builds and automation.

## Verification

```sh
cargo test --locked --workspace
```

See [docs/TESTING.md](docs/TESTING.md) for the full local gates, the Windows OpenSSH requirement and the opt-in
real-network and account-level tests, and [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow.

## Automation

The workflows in `.github/workflows/` define Rust formatting, `cargo-deny` supply-chain checks, Clippy and tests on
Linux x64, Windows x64, Windows ARM64 and macOS ARM64, Worker runtime tests, Ruff/actionlint tooling checks, daily
grouped Dependabot updates, weekly cloudflared source drift checks and weekly account-free live edge tests.
Release runs build Linux musl x64/ARM64, Windows x64/ARM64 and macOS ARM64 binaries, verify static musl linkage and
first-use behavior on native architecture runners, sign Sigstore build-provenance attestations and consolidate an LF
`SHA256SUMS.txt`. See [docs/CI.md](docs/CI.md) for triggers, packaging and release prerequisites.

## Predecessor

This project succeeds [pyflared](https://github.com/AzmainMahatab/pyflared). pyflared wrapped a bundled `cloudflared`
binary; flareway replaces it with a native connector.

## License

Licensed under the [Mozilla Public License Version 2.0](LICENSE) (`MPL-2.0`). Third-party vendored schemas and root
certificates retain their upstream notices in [proto/NOTICE](proto/NOTICE).

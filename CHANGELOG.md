# Changelog

User-visible changes, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-26

### Added

- `flareway serve --backend do-relay` carries web pages, SSH and TCP over port 443 through a Durable Object, for networks that block port 7844. `--backend auto` picks it at the start on such a network. SSH and TCP sessions survive dropped connections. In the library: `RelayBackend::DurableObject`. SSH and TCP clients need this version of flareway.
- `flareway serve --hostname app.example.com` (`--backend zone`, `[relay] hostname`) serves at a name in your own Cloudflare zone through a permanent tunnel and a DNS record, without a Worker. `flareway cleanup` deletes both. In the library: `RelayBackend::Zone`, `ZoneHostname` and `cleanup_zone`.
- Passkey login on `flareway serve`: `--auth-passkey-file` (`[auth] passkey_file`) and `flareway auth passkey invite|list|revoke`. In the library: `RelayTunnelBuilder::passkeys`, `PasskeyStore`, `PasskeyBook` and `passkey_invitation_url`.
- Password login on every backend and on `flareway quick`: `--auth-password-file`, `--auth-basic` for WebDAV clients, `[auth] password_file` and `basic`, and `flareway auth hash-password`. In the library: `password` on both tunnel builders, `PasswordOptions`, `PasswordAccounts` and `PasswordHash`.
- `--login-lifetime` (`[auth] login_lifetime`, `login_lifetime` in the library) sets how long logins last.
- `/.flareway/auth/logout` signs a browser out.
- `flareway serve --backend auto|vpc|relay` (`[relay] backend` in the configuration file, `RelayTunnelBuilder::backend` in the library). `vpc` puts a permanent tunnel of the account behind the relay Worker through Workers VPC: no `trycloudflare.com` hostname, no Worker upload on restart, and server-sent events without buffering. `auto` is the default.
- Connectors answer the account's private-network streams, which is how a Workers VPC binding reaches them, from their configured routes.
- `flareway` facade library crate (`crates/flareway`) for embedding quick tunnels, relay-backed tunnels (optional default-on `relay` feature), carrier clients, TCP forwarders, origin routing, and health tracking without CLI dependencies, process-signal handlers, or global logging sinks.
- `flareway-protocol` crate: the edge protocol without IO, for hosts that bring their own sockets and tasks (it builds for wasm).
- `CarrierConnection::into_io` turns a carrier connection, plain or Noise-encrypted, into an in-process `AsyncRead + AsyncWrite` stream without a local listener.
- `CarrierDialer::tls_config` and `TcpForwarderBuilder::tls_config` accept a caller-supplied `rustls::ClientConfig`; without one, the public web roots are used.
- `TunnelHandle::update_access_policy` replaces the access policy of a running relay tunnel: revoked streams end at once, and the Worker is redeployed only if its settings changed.
- `RelayTunnelBuilder::allow_email`, `allow_tcp_email` and `auth` require email OTP on a relay tunnel, and `flareway::login` signs in through the browser (PKCE) with the caller's own launcher and token storage.
- `flareway::list_workers` and `flareway::cleanup_worker` list an account's flareway-tagged relay Workers and delete one by exact name, refusing untagged Workers unless `OwnershipCheck::IgnoreTag` is passed.
- Tunnels, email login and HTTPS origins work inside Android apps without an Android `Context`: there the library trusts the public web roots compiled into it and discovers the edge through Cloudflare's resolvers.
- `CloudflareEndpoints`, set with `endpoints` on both tunnel builders, replaces the quick tunnel API, the account API or the edge, so an app can test its server on loopback.
- `QuickTunnelBuilder::health_handle` reports a quick tunnel's phases before it is live, as on a relay tunnel.
- Carrier audit events carry the public hostname of their tunnel in `tunnel`.
- `ring` feature on the library crates: replaces AWS-LC (`aws-lc-rs`, still the default) for hosts that cannot build it or already ship `ring`.

### Changed

- `TunnelEvent::Connected` carries a `ConnectionProtocol`, `ActiveProtocol` and `ProtocolSummary` have `WebSocket`, `BackendTunnel` has `DurableObject` and no longer `credentials`, and `CarrierSocket` runs over a `CarrierTransport`.
- `RelayBackend` is no longer `Copy`, `RelayCheckpoint` has the field `zone_hostname`, and `CarrierGuardConfig` holds the shared secrets themselves. `verify_pop_header` takes a `SeenProofs` log.
- `RelayCheckpoint` holds a `BackendTunnel`, quick or permanent, in place of `quick` and `deployed_hostname`. Saved state from earlier versions still loads.
- `flareway status` has the columns `BACKEND` and `TUNNEL` in place of `QUICK HOSTNAME`; the JSON fields are `backend` and `tunnel`.
- `flareway cleanup` and `cleanup_worker` also delete the Worker's permanent tunnel.
- Relay deployment, listing, and cleanup now read Workers through `GET /accounts/{account_id}/workers/workers` (paginated) and `GET /accounts/{account_id}/workers/workers/{name}` instead of Cloudflare's deprecated `GET /accounts/{account_id}/workers/scripts` listing.
- Access policies refuse an Ed25519 public key that encodes no curve point; such a key was accepted before and never verified anything.
- `flareway serve` runs on the library's relay supervisor. Its validation messages name settings (`allow_tcp_email requires ...`) instead of flags, and its warnings about gaps in the protection appear when the tunnel starts, not at `service install`.
- A login refused because of its lifetime names the bound it broke and the times relative to the connector's clock, in the debug log.
- `TunnelConfig::new` takes the tunnel's public hostname, `session::run` a `TunnelConfig`, and `quick::provision` the API's address.
- Library builds with `default-features = false` must now name a crypto backend, `aws-lc-rs` or `ring`.
- `flareway_edge::EdgeError` carries protocol failures as `EdgeError::Protocol(ProtocolError)`.
- Moved the standalone `flareway` CLI binary into `crates/flareway-cli` (`package.name = "flareway-cli"`, `[[bin]] name = "flareway"`), delegating shared runtime logic to the `flareway` library crate.

### Fixed

- Email OTP logins (HTTP sessions and CLI/embedded carrier tokens) now last the full four hours instead of expiring after ~5 seconds when Cloudflare's broker returns a near-immediate `identity_exp` (`cloudflare/cloudflared#1752`), and broker callback verification now allows symmetric 30-second clock skew on `exp` and `identity_exp` (matching `iat`/`nbf` and the relay Worker).
- A revoked carrier session ends within two seconds even when the local origin or the remote client has stopped reading; it stayed open before.
- `flareway proxy` exits when its session ends, also while `ssh` keeps its input open. Before, `ssh` hung after the server had gone.
- An upload ends at the local server when its browser is known to have left, also while the server does not read it. Its connection stayed open before.
- Browser login errors no longer quote an invalid token response, which could contain the token.

## [0.1.0] - 2026-11-29

Initial release.

### Added

- Native Cloudflare Tunnel connector (QUIC first with HTTP/2 fallback, per-connection UDP port reuse, `1232`/`1252` initial MTU, zero-copy QUIC response writes, and active-QUIC sibling fallback guard) without `cloudflared`.
- Repeatable HTTP/HTTPS/Unix-socket path-prefix routing on `serve` and `quick`: `--http [PREFIX=]ADDR` (preserving request paths) and
  `--http-strip PREFIX=ADDR` (stripping `PREFIX`, setting `X-Forwarded-Prefix` and rejecting dot-segments with `400`),
  supporting `https://`, `unix:/path`, and `unix+tls:/path` local origins (Unix domain sockets on Linux/macOS, explicit
  error on Windows; TLS verified against OS trust roots by default, plus `--http-ca-file`, `--http-origin-server-name`,
  `--http-no-tls-verify`, and per-route `[[http]]` equivalents), optional `Host` header override (`--http-host-header`
  / `host_header`), longest-prefix matching, reserved `/.flareway`/`/.cloudflared` isolation, and `404` when no `/`
  route is configured.
- TOML configuration file support on `flareway serve --config PATH` (`-c PATH`) reproducing all `serve` routes, auth,
  transport, logging and health options with config-parent path resolution, strict rejection of inline secrets, and CLI/env precedence.
- Local health reporting (`--health-addr ADDR` serving `/ready`, `/health`, `/` and `--health-file PATH` atomic JSON snapshots, plus `[health]` in `serve --config`) and live runtime health snapshots integrated into `flareway status [--json]`.
- Background service management (`flareway service install|uninstall`) for Linux `systemd --user`, macOS `launchd` user LaunchAgents, and Windows (native SCM service by default with 5 s restart and graceful stop, plus `--user` non-admin Task Scheduler logon task), along with `SIGTERM` graceful tunnel shutdown.
- `flareway serve`: a fixed `https://NAME.<account>.workers.dev` URL through a relay Worker, with saved-credential
  reuse, automatic replacement of expired tunnels and an offline page.
- `flareway quick`: an account-free temporary `trycloudflare.com` URL.
- `flareway proxy` and `flareway ssh add|remove`: SSH, SFTP and Git over the HTTPS carrier, with managed aliases.
- `flareway serve` and `flareway quick`: `--tcp NAME=ADDR` to expose arbitrary local TCP origins over `/.flareway/tcp/NAME`, and `flareway forward TARGET --listen ADDR` (`-l`) to bind local ports to them.
- Unified `--tcp-secret-file` (`TCP_SECRET`) across `serve`, `proxy`, `ssh add` and `forward` to gate `/.flareway/ssh` and `/.flareway/tcp/*`, with optional `--ssh-secret-file` (`SSH_SECRET`) override on `serve` for SSH.
- Scoped Ed25519 carrier access control (`--access-policy`, `keygen`, `token mint`, `policy` subcommands) with capability tokens (`--token-file`), client proof-of-possession (`--key-file`), live revocation with active session cancellation, and daily rotating JSONL carrier audit logs (`audit.log.<UTC-date>`).
- CLI Email OTP login (`flareway login`, `flareway logout`, `--allow-email` covering HTTP/SSH/`--tcp`, optional `--allow-tcp-email`, plus `--login`, `--no-browser` and `--no-auth` across `forward`, `proxy` and `ssh add`).
- Optional `Noise_NK_25519_ChaChaPoly_SHA256` end-to-end encryption for `--tcp` carrier streams (`--e2e` / `--e2e-key-file` on `serve`/`quick`, `--e2e-pubkey` / `--e2e-pubkey-file` on `forward`, and `flareway keygen --type x25519`).
- `--protocol auto|quic|http2` and `--edge-ip-version auto|4|6`.
- `flareway completions SHELL`, `flareway man` and `flareway status`.
- Retries for edge discovery at startup (with automatic DNS-over-TLS `1.1.1.1:853` fallback when the system resolver fails SRV lookup) and for transient Cloudflare API and provisioning failures; reconnect
  delays use full jitter.

# Features

## Available

- **Native Cloudflare Tunnel connector.** There is no `cloudflared` binary, subprocess or log scraping.
- **QUIC first:** `--protocol auto` defaults to native QUIC with independent HTTP/2 fallback per HA connection.
  `--protocol quic` and `--protocol http2` force a transport; `--edge-ip-version auto|4|6` (default `auto`) tries IPv6 first per region and falls back across IP families before switching QUIC to HTTP/2 or backing off. Registration refusals never switch protocols.
- **Fixed free URL:** `flareway serve --name N` gives `https://N.<account>.workers.dev`:
  - A relay Worker is deployed through the REST API. Saved quick-tunnel credentials are reused on restart;
    permanent registration refusal provisions a replacement and re-points the same Worker. An unchanged,
    successfully deployed target and settings need no upload. It needs a free account and a token with Workers Scripts: Edit.
  - The Worker forwards `X-Forwarded-Host` and `X-Forwarded-Proto`, and the client IP as `X-Flareway-Client-IP`.
  - It rewrites redirects that point at the tunnel hostname onto the fixed host.
  - WebSockets (and so SSH) pass through untouched.
  - When no connector answers, it serves a "Tunnel offline" page, with the cause in `X-Flareway-Offline-Reason`.
  - The URL is announced only after 15 s of uninterrupted successful probes of `/.flareway/ready`.
- **Two ways behind the fixed URL:** `--backend vpc` uses a permanent tunnel of your account through Workers VPC:
  restarts reconnect in seconds without touching the Worker, and server-sent events arrive as they are sent. `--backend
  relay` uses a quick tunnel and needs only Workers Scripts: Edit. `auto`, the default, takes `vpc` when the token allows
  it and no email login is configured.
- **Your own domain:** `--hostname app.example.com` serves at a name in your Cloudflare zone without a Worker, so its daily
  request limit does not apply. flareway manages the DNS record and never changes one it did not create.
- **Where only HTTPS gets out:** `--backend do-relay` carries web pages, SSH and TCP over port 443 through a Durable Object,
  without a tunnel. SSH and TCP sessions outlive dropped connections, and their transfers have no size limit. `auto` picks it
  by itself where the network blocks port 7844.
- **Quick tunnels:** `flareway quick --http <addr> --ssh <addr>` gives a random `*.trycloudflare.com` URL. Its
  readiness probes resolve through Cloudflare DNS, so Windows' negative DNS cache can't poison the new name.
- **One hostname for SSH, TCP and multiple HTTP origins.** `/.flareway/ssh` carries SSH, `/.flareway/tcp/NAME` carries named TCP
  services as TCP-over-WebSocket, and repeatable `--http [PREFIX=]ADDR` / `--http-strip PREFIX=ADDR` flags route
  whole-segment path prefixes (longest prefix wins) to distinct local HTTP servers.
- **SSH client:** `flareway proxy <host>` is an SSH `ProxyCommand` that bridges stdin/stdout to the carrier
  WebSocket. It flushes every message, answers pings and closes, and pings every 54 s so idle sessions stay open.
- **Generic TCP forwarding and Noise E2E encryption:** `serve` and `quick` accept repeatable `--tcp NAME=ADDR` routes (`/.flareway/tcp/NAME`,
  with unconfigured names isolated on `404`) plus optional `--e2e` (persisted `ServeState` X25519 key on `serve`, ephemeral on `quick`) or `--e2e-key-file PATH` (PKCS#8 X25519 PEM generated via `flareway keygen --type x25519`), and `flareway forward TARGET --listen ADDR [--e2e-pubkey PUBKEY | --e2e-pubkey-file PATH]` binds a local TCP listener bridging concurrent connections over shared-TLS or Noise NK (`Noise_NK_25519_ChaChaPoly_SHA256`) end-to-end encrypted WebSockets.
- **SSH aliases:** `flareway ssh add ALIAS TARGET` upserts a profile in a separate managed Include file;
  `ssh remove ALIAS` removes it. Optional user, identity, config and proxy executable paths are supported.
  Original config text is preserved, concurrent edits are locked, and new files have private permissions.
- **Cleanup:** `flareway cleanup --name NAME` deletes only an exactly named, flareway-tagged Worker and then
  removes its saved credentials. Active local connectors and references from other Workers prevent deletion.
- **Status:** `flareway status [--account-id ID] [--json]` lists saved tunnels, whether a connector holds each one's lock, live runtime health (`phase`, connected/expected HA count, and active protocol) while running,
  the auth mode, backend, tunnel and whether the relay points at it, from local state alone.
- **Health reporting:** `serve` and `quick` accept `--health-addr ADDR` (serving `GET`/`HEAD` `/ready`, `/health`, `/`) and `--health-file PATH` (atomic JSON snapshots flushing `phase: "stopped"` on shutdown, also configurable under `[health]` in `serve --config`) exposing phase, readiness, connection counts, per-connection state, and active protocol (`quic`, `http2`, `mixed`) without credentials.
- **Email login and live policies from code:** library users can require email OTP on a relay tunnel (`allow_email`,
  `allow_tcp_email`), sign in through the browser with their own launcher and token storage (`flareway::login`), and
  replace the access policy while the tunnel runs (`TunnelHandle::update_access_policy`).
- **Workers from code:** the library offers the same as `flareway::cleanup_worker`, and `flareway::list_workers` lists the
  account's flareway-tagged Workers.
- **Token files:** `serve` and `cleanup` accept `--api-token-file` as an alternative to argv/environment tokens.
- **Configuration file:** `flareway serve --config PATH` (`-c PATH`) loads a TOML service profile (Worker name, account/token file, multi-HTTP/SSH/TCP routes, E2E, auth policies, transport, logging and health reporting), rejecting unknown keys and inline secrets, resolving relative paths from the config directory, and letting CLI flags or environment variables override config fields cleanly.
- **Background service:** `flareway service install --config PATH [--name NAME] [--program PATH] [--user] [--no-start]` and `flareway service uninstall (--name NAME | --config PATH) [--user]` manage `systemd --user` units on Linux, `launchd` user agents on macOS, and Windows SCM services (default, boot-before-logon, headless, 5 s restart, graceful stop) or non-admin `--user` Task Scheduler logon tasks on Windows.
- **HTTP reverse proxy:**
  - multiple path-prefix origins via `--http [PREFIX=]ADDR` (preserving request paths) and `--http-strip PREFIX=ADDR`
    (stripping prefixes, setting `X-Forwarded-Prefix`, and rejecting dot-segments with `400`);
  - `http://`, `https://`, `unix:/path`, and `unix+tls:/path` local origins (Unix domain sockets on Linux/macOS with
    explicit unsupported-platform errors on Windows; TLS verified against OS trust roots by default, with opt-in
    `--http-no-tls-verify`, `--http-ca-file PATH`, and `--http-origin-server-name NAME`, or per-route equivalents in
    `[[http]]`);
  - streaming bodies both ways; HTTP trailers with `--protocol http2`;
  - WebSocket upgrades passed through to the origin (over HTTP or HTTPS);
  - the origin sees the public `Host` by default, or an explicit `--http-host-header` / per-route `host_header` override.
- **High availability:** 4 edge connections spread across both regions, with the edge address rotating on each retry
  and randomized (full-jitter) exponential backoff below 32 s as in cloudflared, or the edge's own retry hint when it gives one. After every address in a
  connection's assigned region fails registration, it resolves the edge addresses again. Healthy connections stay up.
  Startup discovery failures are retried with the same backoff, so a connector can start before the network.
  Quick-tunnel provisioning and Cloudflare API calls retry brief outages (no answer, HTTP 429/5xx) a few times.
- **Graceful stop:** Ctrl-C unregisters every connection and drains in-flight requests for up to 30 s.
- **Persistent state:** atomic credential and deployment-state replacement, isolated per account and Worker name,
  with an OS lock preventing simultaneous owners. Missing state provisions a tunnel; malformed state is an error.
- **Password login:** `--auth-password-file` on `serve` and `quick` puts every route behind accounts with Argon2id hashes,
  on every backend, without an outside login service. The login form is on the tunnel's own address, so password
  managers can fill it in; `flareway login` works for SSH and TCP routes. Guessing is slowed per client address.
  `--auth-basic` admits WebDAV clients, `--login-lifetime` sets how long a login lasts, and `flareway auth hash-password`
  creates the accounts. In the library: `password` and `login_lifetime` on both tunnel builders.
- **Passkeys:** `serve --auth-passkey-file` lets invited people sign in with a passkey, in the browser and with
  `flareway login`. `flareway auth passkey` creates one-time invitation links and lists or revokes passkeys; revoking ends
  sessions, tokens and open streams within seconds. In the library: `passkeys` with a `PasskeyStore`.
- **Email OTP:** `serve --allow-email RULE` protects HTTP and carrier routes (`--ssh`, `--tcp`) through
  Cloudflare's quick-tunnel broker; optional `--allow-tcp-email RULE` overrides SSH/`--tcp` rules or leaves HTTP
  public. Exact addresses and exact-domain wildcards are supported. Web login tickets are browser-bound and single-use;
  CLI `flareway login`, `flareway logout`, `forward --login`, `proxy --login` and `ssh add --login` run an RFC 7636 `S256`
  PKCE loopback exchange to mint and privately cache short-lived Ed25519 capability tokens (`4h`), reused cleanly
  by no-flag runs and bypassable with `--no-auth` or `--no-browser`. Sessions and OTP tokens last four hours by default;
  connector restart rotates the ephemeral OTP issuer key and invalidates issued OTP tokens.
  Authentication headers and cookies are removed before forwarding to HTTP.
- **TCP and SSH shared secrets and scoped access policies:** `--tcp-secret-file` (`TCP_SECRET`) gates both
  `/.flareway/ssh` and `/.flareway/tcp/*` at the relay before requests reach the tunnel, with optional
  `--ssh-secret-file` (`SSH_SECRET`) override on `serve` for SSH. `--access-policy PATH` adds stateless Ed25519
  capability tokens (`flareway token mint`), client proof-of-possession keys (`flareway keygen`, `flareway policy key add`),
  per-subject/token revocation with live reload and active stream cancellation, and daily rotating JSONL audit logs
  (`audit.log.<UTC-date>`). `proxy`, `ssh add` and `forward` accept `--tcp-secret-file`, `--token-file`, `--key-file`,
  `--login` or `--no-auth`, storing only canonical file paths or auth flags in SSH profiles.
- **Protected origins:** optional protection requires a relay proof before any origin service, blocking direct
  quick-host bypass. Readiness and the signed broker callback have explicit exceptions. Tunnel state files have
  private permissions on both Unix and Windows.
- **Diagnostics:** independently filtered stderr and daily rotating file logs (plus structured `audit.log.*` JSONL
  streams on `serve` and `quick`), with configurable location and retention.
- **Shell completions and manual page:** `flareway completions SHELL` and `flareway man`, generated from the CLI.
- **Post-quantum TLS** to the edge (X25519MLKEM768 is preferred), with the default `aws-lc-rs` backend. Library users can choose `ring` instead, which
  has no post-quantum key exchange.
- **Android apps:** the library serves tunnels and signs in by email inside an app without an Android `Context`
  ([ADR 017](docs/adr/017-android-without-a-context.md)).
- **Automation definitions:** CI, weekly upstream drift/live-edge checks, and release archives/checksums are supplied
  in `.github/workflows/`, with Linux, macOS and Windows CI plus Linux and macOS live runtime verification proven; see [docs/CI.md](docs/CI.md).

## Planned

See [ROADMAP.md](ROADMAP.md) for the full list. Everything planned for v0.2.0 is built. Two items stay open: a check of password login with a real password manager (R45), and a relay error that could not be reproduced (R8).

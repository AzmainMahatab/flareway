# Specification

## Scope

Reach SSH and development HTTP servers through a fixed, free HTTPS URL. The only requirement is a free Cloudflare
account, and only for the fixed URL. Quick tunnels need no account at all.

**Not in scope:**
- UDP and ICMP routing;
- WARP private networks;
- named tunnels on a user's own zone (possibly later, behind a common interface).

## Commands

### `flareway serve`

`flareway serve --name NAME [--http ADDR] [--ssh ADDR]` needs at least one of `--http` and `--ssh`.

- **`NAME`** is 1–63 characters: lowercase letters, digits and inner hyphens.
- **Credentials:** `--account-id` / `CLOUDFLARE_ACCOUNT_ID`, plus exactly one of `--api-token` /
  `CLOUDFLARE_API_TOKEN` or `--api-token-file PATH`. The file contains only a nonempty ASCII token without
  whitespace, optionally followed by CR/LF. The token needs Workers Scripts: Edit.
- **Steps:**
  1. Read the account's `workers.dev` subdomain. This fails fast on a bad token.
  2. Load saved quick-tunnel credentials for this account and `NAME`, or provision and save a tunnel when no state
     exists. Run 4 HA connections.
  3. After the first registration, upload the Worker `NAME` only when its hostname differs from the last successful
     deployment (including an initial deployment). Set `TARGET` to the quick tunnel URL, tag it `flareway`, and
     enable its `workers.dev` route. Save the deployed hostname after both API operations succeed.
  4. Wait until `/.flareway/ready` on the fixed URL has answered `204` for 15 s with no failure (deadline 120 s).
  5. Print `HTTP: https://NAME.SUB.workers.dev` and/or the `ssh` command line.
- **Recovery:** a permanent registration refusal of saved credentials or a tunnel that already registered
  provisions and saves a replacement, then repeats registration, deployment and readiness on the same fixed URL.
  A freshly provisioned tunnel refused before any registration exits non-zero, preventing a provisioning loop.
  Transient connection failures reuse credentials with backoff. Provisioning, state, deployment and readiness
  failures are reported rather than triggering credential replacement.
- **State:** `<state-root>/tunnels/<account-id>/<NAME>.json` stores the quick hostname and credentials plus the last
  deployed hostname. Replacement is atomic. The command holds a nonblocking OS lock on `<NAME>.lock` for its
  lifetime. Missing files are expected; malformed or unreadable files are errors. Unix account directories use
  mode `0700`, and the temporary credential file uses `0600`; Windows inherits the user's directory ACL.
  Deployment state assumes the Worker remains under flareway's control. If it is edited or deleted externally,
  remove this name's state file while flareway is stopped to force provisioning and deployment on the next run.
- **Exit:** Ctrl-C cancels setup and publishing, unregisters the tunnel, and exits 0. Deploy and readiness failures
  stop the tunnel and exit non-zero. The Worker stays deployed after exit
  and serves the offline page.

**Relay Worker contract (`crates/flareway-relay/src/relay.js`):**
- It forwards the method, path, query, headers and body to `TARGET` with `redirect: "manual"`.
- Forwarding keeps `TARGET`'s origin even when the incoming path begins with `//`; path and query are assigned
  separately rather than resolved as a relative URL.
- **Headers it adds:** `x-forwarded-host`, `x-forwarded-proto: https`, and `x-flareway-client-ip`.
- **101 responses** are returned untouched.
- **Responses without `x-flareway-connector`** get the 502 offline page, with `x-flareway-offline-reason`.
  Otherwise the marker is stripped, and a `Location` header on the tunnel host is rewritten to the fixed host.

### `flareway quick`

`flareway quick [--http ADDR] [--ssh ADDR]` needs at least one of the two flags.

- **`ADDR`** is either a bare port, meaning `127.0.0.1:PORT`, or `host:port`. A `user@` prefix is dropped. A missing
  port is an error.
- **Provisioning:** it provisions a quick tunnel and runs 4 HA connections.
- **Output:** once `/.flareway/ready` has answered `204` for 15 s with no failure, it prints to stdout:
  - `HTTP: https://<host>` when `--http` is given;
  - the `ssh` command line when `--ssh` is given.

  The readiness probes resolve the hostname through Cloudflare's resolvers.
- **Routing:**
  - `/.flareway/ready` always answers `204` from the connector itself.
  - WebSocket requests on `/.flareway/ssh` (and paths below it) go to the SSH origin as TCP-over-WebSocket.
  - Plain HTTP requests on that path get `426`.
  - All other paths go to the HTTP origin, or get `404` when there's no `--http`.
- **Exit:**
  - On Ctrl-C: status 0 after a graceful unregister.
  - When the edge permanently refuses the credentials: a non-zero status with the edge's cause.
- **Logging:** see the common logging configuration below.

### `flareway proxy`

`flareway proxy TARGET` bridges stdin and stdout to a carrier WebSocket.

- **`TARGET`** is either a hostname, meaning `https://HOST/.flareway/ssh`, or an `https://` URL. A URL with no path,
  or with just `/`, gets the SSH path; a URL with any other path is used as given. Any other scheme is an error.
- **Carrier:** each chunk of stdin becomes one binary WebSocket message, and each received message is written to
  stdout and flushed.
- **Keepalive:** it sends a ping every 54 s and answers the peer's pings.
- **Exit:**
  - 0 once the session ends cleanly, whichever side closes first.
  - Non-zero if the connection fails, is reset, or hits a protocol error.
- **Logging:** the console defaults to `warn`; see the common logging configuration below.

### SSH profile commands

`flareway ssh add ALIAS TARGET [--user USER] [--identity-file PATH] [--config PATH] [--program PATH]` upserts an
alias; `flareway ssh remove ALIAS [--config PATH]` removes it. `TARGET` follows the proxy command's contract.
Aliases start with a lowercase letter or digit and contain lowercase letters, digits, dots, hyphens or underscores.
Executable and identity paths are resolved to existing absolute paths. The executable defaults to the current binary.

The default config is `~/.ssh/config`. `<config>.flareway` contains deterministic profiles and their JSON metadata
in a comment; `<config>.flareway.lock` carries an OS lock. The original config is kept byte for byte after a
two-line owned Include prefix. Specific managed hosts take precedence over original defaults; the Include restores
the global Host scope before the original text. Removing the last profile removes the prefix and managed file.
Repeated add/remove succeeds, and an interrupted two-file update can be repeated safely. Lock files remain to
prevent different processes acquiring different lock inodes. External editors do not participate in this lock.

Control characters, Host patterns, malformed metadata, modified managed content, moved/duplicated Include markers,
symlink files and nonregular files fail explicitly. Include paths reject glob/percent characters and `${...}`;
identity paths reject `${...}`. Proxy arguments use the platform's command grammar and literal percents are
escaped for OpenSSH. Config/Include files are atomically replaced from synced, protected temporary files. Unix
files use `0600`; Windows ACL inheritance is removed, with full access for the current user, SYSTEM and
Administrators. Newly created Unix config directories use `0700`; existing parent directory permissions are preserved.

### Relay cleanup

`flareway cleanup --name NAME` uses the same account/token options as `serve`. It acquires the same account/name
state lock, lists Worker scripts, and checks the exact script's `flareway` tag. Missing Worker is a successful
cleanup; missing/different tags are a refusal. Deletion omits `force`, preserving Cloudflare's dependency checks.
Only after successful remote deletion (or confirmed absence) is the local JSON removed. Unlink failure is reported
and retryable; `.lock` remains. API refusal leaves saved credentials intact. There is no bulk cleanup command.
Ownership must remain under flareway's control between inspection and deletion; external account mutations are
not serialized by the local lock. Cleanup does not remove SSH aliases or unrelated account resources.

## Local state and logging configuration

- **State root:** `%LOCALAPPDATA%/flareway` on Windows, `~/Library/Application Support/flareway` on macOS,
  `$XDG_STATE_HOME/flareway` on Linux (default `~/.local/state/flareway`). `FLAREWAY_STATE_DIR` overrides the root.
- **Console filter:** `--log` / `FLAREWAY_LOG`, default `info` for `serve` and `quick`, `warn` for `proxy`.
- **File filter:** `--file-log` / `FLAREWAY_FILE_LOG`, default `info`, independently applied.
- **File directory:** `--log-dir` / `FLAREWAY_LOG_DIR`, default `<state-root>/logs`.
- **Rotation:** daily files named `<command>.log.<UTC-date>`. `--log-retain` / `FLAREWAY_LOG_RETAIN` retains at most
  that many matching files per command (default 7, minimum 1). There is no per-file byte limit.
- Invalid configuration or file IO errors fail explicitly. URL announcements and the proxy's carrier bytes are
  stdout data output; runtime diagnostics use the logger and runtime failures exit non-zero.

## Edge reconnect and shutdown

Each connection rotates through its assigned region's addresses. After one full cycle of failed registrations,
it re-runs SRV and address discovery before its next dial. A successful registration resets this failure cycle.
Discovery errors retain the need to refresh and are reported with reconnect backoff; they do not silently dial an
old address. Healthy connections own their snapshots and continue serving during another connection's refresh.

Cancellation stops discovery and TCP/TLS/HTTP2 setup promptly. Registered connections call `unregisterConnection`
and continue driving HTTP/2 for up to the 30 s grace period. `TunnelEvent::Unregistered` records a successful RPC
return or the edge closing the stream after unregister. `TunnelEvent::Stopping` cancels a session's publisher
as soon as the supervisor sees a permanent refusal, while other registered connections drain.

The account-free ignored integration test in `crates/flareway-edge/tests/live_edge.rs` checks all four registration
and unregister events, then reconnects with the same credentials. See README.md for its command. It exercises
the cancellation path used by Ctrl-C; it does not inject a Windows console signal into a separate CLI process.

## Wire contract with the edge

The connector follows `cloudflared` 2026.9.3 behaviour for the HTTP/2 transport, with the exceptions listed below.
See ARCHITECTURE.md and docs/research/feasibility.md §4.

**Deviations, all deliberate:**
- Only the features `allow_remote_config` and `serialized_headers` are advertised.
- The client version is flareway's own semver; the edge doesn't enforce it.
- Remote configuration pushes are acknowledged, not applied.
- Origin responses drop the `transfer-encoding` and `keep-alive` headers, which the Go client never exposes.
- Every response carries `x-flareway-connector: 1` in its serialized headers. A value sent by the origin is
  replaced. This is the relay's definitive signal that the connector answered.

## Error responses generated by the connector

These responses carry `cf-cloudflared-response-meta: {"src":"cloudflared"}`.

| Situation | Status |
|---|---|
| HTTP origin unreachable | 502 |
| TCP origin refused the connection | 502 |
| TCP origin connect timed out (10 s) | 504 |
| Non-WebSocket request to a TCP service | 426 |
| WebSocket request without `Sec-WebSocket-Key` | 400 |
| WARP TCP flow | 502 |

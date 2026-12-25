# Specification

## Scope

Reach SSH and development HTTP servers through a fixed, free HTTPS URL. The only requirement is a free Cloudflare
account, and only for the fixed URL. Quick tunnels need no account at all.

**Not in scope:**
- UDP and ICMP routing;
- WARP private networks.

## Commands

`serve` and `quick` accept `--protocol auto|quic|http2` (default `auto`). Auto starts QUIC, then switches each
connection independently to HTTP/2 after its first transport IO, handshake, timeout or connection-close failure.
It retries the same edge over TCP and stays on HTTP/2 until that tunnel lifetime ends. Explicit modes never
fall back. Registration refusals, including retryable refusals, preserve the edge's retry hint and protocol.
QUIC requires outbound UDP 7844; HTTP/2 requires outbound TCP 7844. HTTP trailers require explicit HTTP/2.
`--edge-ip-version auto|4|6` (default `auto`) controls edge IP discovery: `auto` resolves both AAAA and A records
with IPv6 first per region, tries the alternate IP family on a pre-registration transport failure before downgrading
QUIC to HTTP/2 or backing off, and keeps a working family on reconnect after registration until a fresh dial fails.
Explicit `4` or `6` restricts discovery to one family.

### `flareway serve`

`flareway serve [--config PATH | -c PATH] [--name NAME] [--backend auto|vpc|relay|zone|do-relay] [--hostname FQDN] [--http [PREFIX=]ADDR]... [--http-strip PREFIX=ADDR]... [--http-host-header HOST] [--http-no-tls-verify] [--http-ca-file PATH] [--http-origin-server-name NAME] [--ssh ADDR] [--tcp NAME=ADDR]... [--e2e | --e2e-key-file PATH] [--health-addr ADDR] [--health-file PATH]` needs `name`, `account_id`, a token source, and at least one of `--http`, `--http-strip`, `--ssh` or `--tcp` supplied via CLI/env or `--config`. `--http` maps `[PREFIX=]ADDR` (bare `ADDR` mounts `/` while preserving paths; `PREFIX=ADDR` mounts a normalized ASCII path prefix with no trailing `/`, empty/dot segments, `?`, `#`, `\`, `%` or control characters). `--http-strip PREFIX=ADDR` requires a non-root prefix, strips `PREFIX` on whole-segment boundaries before forwarding, sets `X-Forwarded-Prefix: PREFIX`, and rejects dot-segments (`.` / `..` / `%2e` variants) with `400 Bad Request`. Both reject `/.flareway`, `/.cloudflared`, and duplicate prefixes across `--http` and `--http-strip`. HTTP route targets accept bare `PORT`, `host:port`, `http://host[:port]`, `https://host[:port]`, `unix:/path` (or `unix:///path`), and `unix+tls:/path` (defaulting TCP ports to 80/443 for explicit schemes; rejecting paths/queries/userinfo on TCP URLs, `unix://host/...` authority forms, empty paths, control characters, or unknown schemes). Unix domain socket origins are supported on Linux and macOS (relative paths in TOML `[[http]]` resolve against the config file's parent directory) and fail fast with an explicit unsupported-platform error on Windows. `https://` and `unix+tls:` origins verify TLS against OS/platform trust roots by default (with `unix+tls:` defaulting SNI to `"localhost"` unless overridden); `--http-ca-file PATH` trusts a PEM CA bundle (max `1 MiB`), `--http-origin-server-name NAME` overrides TLS SNI, and `--http-no-tls-verify` opts out of certificate verification (mutually exclusive with `--http-ca-file`; TLS flags require at least one `https://` or `unix+tls:` route). `--http-host-header HOST` overrides the `Host` header forwarded to HTTP/HTTPS/Unix origins (otherwise the public `Host` is forwarded). Longest matching prefix wins; unmatched paths return `404` when no `/` route is configured. Each `--tcp` route names a 1–63 lowercase alphanumeric/inner-hyphen route with no duplicates. With `--tcp`, optional `--e2e` generates and persists an X25519 keypair in `ServeState` (reused across restarts), or `--e2e-key-file PATH` loads an RFC 8410 PKCS#8 X25519 PEM file without modifying saved state; neither affects `--ssh`.

- **Configuration file (`--config PATH` / `-c PATH`):** never auto-discovered; loads a UTF-8 TOML file (max `128 KiB`) with `deny_unknown_fields` supporting `name`, `account_id` (32 hex digits), `api_token_file` (never inline secrets), repeated `[[http]]` (`origin`, optional `prefix` defaulting to `"/"`, optional `strip_prefix`, optional `host_header`, optional `no_tls_verify`, `ca_file`, `origin_server_name` on `https://` routes), `ssh`, `[tcp]` (`<name> = <port|"host:port">`), `e2e` / `e2e_key_file`, `[auth]` (`password_file`, `passkey_file`, `basic`, `login_lifetime`, `allow_email`, `allow_tcp_email`, `tcp_secret_file`, `ssh_secret_file`, `access_policy`), `[relay]` (`backend`, `hostname`), `[transport]` (`protocol`, `edge_ip_version`), `[logging]` (`log`, `file_log`, `log_dir`, `log_retain`), and `[health]` (`addr`, `file`). Relative paths in the config resolve against the config file's parent directory. Precedence is `CLI flag / env var > config file > default` for scalars, while supplied CLI collections (`--http`/`--http-strip`, `--tcp`, `--allow-email`, `--allow-tcp-email`) replace the corresponding config collection cleanly. Config resolution runs once before logging initialization so `[logging]` takes effect immediately.

- **`NAME`** is 1–63 characters: lowercase letters, digits and inner hyphens.
- **Credentials:** `--account-id` / `CLOUDFLARE_ACCOUNT_ID`, plus exactly one of `--api-token` /
  `CLOUDFLARE_API_TOKEN` or `--api-token-file PATH`. The file contains only a nonempty ASCII token without
  whitespace, optionally followed by CR/LF. The token needs Workers Scripts: Edit; the `vpc` backend also needs
  Cloudflare Tunnel: Edit and Connectivity Directory: Admin. The `zone` backend needs Cloudflare Tunnel: Edit, and
  Zone: Read and DNS: Edit for the hostname's zone, but not Workers Scripts.
- **Backends** ([ADR 018](docs/adr/018-workers-vpc-backend.md),
  [ADR 021](docs/adr/021-own-domain-without-a-worker.md), [ADR 022](docs/adr/022-durable-object-relay.md)):
  - `vpc`: a permanent tunnel of the account named `flareway-<NAME>`, bound to the Worker through Workers VPC. A missing
    permission is an error that names the permissions. Email login is refused.
  - `relay`: a quick tunnel, whose URL is the Worker's `TARGET`.
  - `auto` (default): `relay` when email login is configured. Otherwise `vpc`; if Cloudflare refuses access to Workers
    VPC, the tunnel or the Worker's first binding to it, a warning gives the reason, an unused tunnel is deleted, and
    `relay` is used, with a saved quick tunnel if there is one.
    At each start, after the account API answered, `auto` first tries a handshake with Cloudflare's edge over every protocol and
    address family that `--protocol` and `--edge-ip-version` allow. If none succeeds within 5 s, it warns and uses `do-relay` until
    the next start; with email login it exits with an error instead. It never changes while it serves.
  - `zone`: the permanent tunnel of `vpc` at `--hostname FQDN`, a name in an active zone of the account, without a Worker.
    `--hostname` implies it unless `--backend` names another, which is an error. The command line's hostname replaces a
    `backend` from the configuration file. Email login is refused.
    - After the first registration, the hostname gets a proxied `CNAME` record to `<tunnel>.cfargotunnel.com` with the
      comment `Managed by flareway (<NAME>)`. Any other `A`, `AAAA` or `CNAME` record there is an error, and nothing is
      changed. An unchanged tunnel and hostname need no DNS request at the next start.
    - A run with another hostname or backend first deletes the record of the earlier run.
    - The connector checks carrier credentials as the Worker does on the other backends, and refuses a request with more
      than one. A signed proof is accepted once.
    - The fixed URL is `https://FQDN/`. The steps on subdomain, Worker and offline page below do not apply.
  - `do-relay`: no tunnel. The Worker has a Durable Object that joins clients and the connector, which both dial out over port
    443. The token needs only Workers Scripts: Edit.
    - It carries everything except email login, which is refused before anything is deployed.
    - The Worker is deployed before the connector connects. The connector proves itself with the relay secret, which this
      backend always has.
    - Each SSH or TCP connection resumes after a lost connection of either end, for up to 10 minutes.
    - The connector checks carrier credentials itself, as with `zone`, after the Worker did.
    - `--protocol` and `--edge-ip-version` have no effect. Health reports one expected connection and the protocol `websocket`.
    - A second connector for the same name takes over, and the first stops with an error: at once while it is connected,
      otherwise when it dials again and its secret was refused for two minutes.
    - A connector notices that its Worker was deleted only when it dials again. After two minutes of `404` it deploys the
      Worker again.
    - A client whose connector does not answer gives up after 30 seconds. The connector serves up to 1000 sessions at once.
    - All web requests share one connection. When it breaks, the requests in progress fail with the offline page or a cut
      answer, and WebSockets close with code `1012`. More than 500 requests at once get `503`.
    - When a browser leaves, its request ends at the origin too. A WebSocket message can have up to 32 MiB less 9 bytes. A
      larger one from the origin closes that WebSocket with code `1009`.
- **Steps:**
  1. Read the account's `workers.dev` subdomain. This fails fast on a bad token.
  2. Load the saved tunnel for this account and `NAME`, or provision and save one when there is none or it does not
     fit the backend or the broker mode. An account tunnel named `flareway-<NAME>` whose secret is not saved is deleted
     and created again. Run 4 HA connections.
  3. After the first registration, upload the Worker `NAME` when the deployment fingerprint differs from the last
     successful deployment for this tunnel. The fingerprint includes the embedded script, compatibility date, tunnel
     and secret bindings. Require the exact Worker's `flareway` tag if it exists. An initial upload creates a new
     Worker; updates upload and deploy a complete version without inherited bindings. Set `TARGET` (and `TUNNEL` on
     the `vpc` backend), tag it `flareway`, enable `workers.dev`, then save the checkpoint.
  4. Wait until `/.flareway/ready` on the fixed URL has answered `204` for 15 s with no failure (deadline 120 s).
  5. Print `HTTP: https://NAME.SUB.workers.dev/` (for a single unstripped `/` route) or `HTTP (<prefix>): https://NAME.SUB.workers.dev<prefix> -> <origin>[ (strip prefix)]` per HTTP route, plus `SSH: ...` and/or `TCP (ROUTE): ...` lines.
- **Recovery:** a permanent registration refusal of saved credentials or a tunnel that already registered
  provisions and saves a replacement, then repeats registration, deployment and readiness on the same fixed URL.
  A freshly provisioned tunnel refused before any registration exits non-zero, preventing a provisioning loop.
  If the account by then has another tunnel named `flareway-<NAME>`, another connector took the name over, and this one
  exits non-zero without touching that tunnel.
  Transient connection failures reuse credentials with backoff. Provisioning, state, deployment and readiness
  failures are reported rather than triggering credential replacement.
- **Transient API failures:** tunnel provisioning, the subdomain lookup, relay deployment, Worker listing and cleanup are
  each retried as a whole operation when the request gets no answer or the service answers HTTP 429 or 5xx:
  at most five attempts with jittered exponential delays of 1–8 s. Other refusals are reported at once.
  Deployment and cleanup re-read the Worker list on every attempt, so a retry after an unanswered request converges.
- **State:** `<state-root>/tunnels/<account-id>/<NAME>.json` stores the tunnel (`quick` with its hostname,
  credentials and broker mode, `named` with its credentials, or `durable_object`), relay proof and deployment fingerprint. Replacement is atomic. The command holds a nonblocking OS lock on `<NAME>.lock` for its
  lifetime. Missing files are expected; malformed or unreadable files are errors. Unix account directories use
  mode `0700`, and credential files use `0600`; Windows files grant only the owner, SYSTEM and Administrators.
  Deployment state assumes the Worker remains under flareway's control. If it is edited or deleted externally,
  remove this name's state file while flareway is stopped to force provisioning and deployment on the next run.
- **Exit:** Ctrl-C (and `SIGTERM` on Unix, or `CTRL_BREAK`/`CTRL_CLOSE`/`CTRL_SHUTDOWN` on Windows console runs) cancels setup and publishing, unregisters the tunnel, and exits 0. Deploy and readiness failures
  stop the tunnel and exit non-zero. The Worker stays deployed after exit
  and serves the offline page.

**Relay Worker contract (`crates/flareway-relay/src/relay.js`):**
- It forwards the method, path, query, headers and body to `TARGET` with `redirect: "manual"`, through the `TUNNEL`
  binding when it has one.
- Forwarding keeps `TARGET`'s origin even when the incoming path begins with `//`; path and query are assigned
  separately rather than resolved as a relative URL.
- **Headers it adds:** `x-forwarded-host`, `x-forwarded-proto: https`, and `x-flareway-client-ip`.
- **101 responses** are returned untouched.
- **Responses without `x-flareway-connector`** get the 502 offline page, with `x-flareway-offline-reason`.
  Otherwise the marker is stripped, and a `Location` header on the tunnel host or the fixed host is rewritten to
  `https://` on the fixed host. A forwarding failure also gets the offline page.

### Password login

`--auth-password-file PATH` on `serve` and `quick` protects every route ([ADR 019](docs/adr/019-password-login.md)):

- **Accounts file:** UTF-8, at most 512 KiB and 1000 accounts, one `NAME:HASH` per line; blank lines and lines starting
  with `#` are ignored. `HASH` is an Argon2id PHC string using at most 256 MiB, 16 passes and 16 lanes. A malformed or
  empty file fails at start. The file is read once, at start.
- **`flareway auth hash-password NAME`** prints such a line. It asks for the password twice without echoing it, or reads
  one line from stdin when that is not a terminal. A password has at least 15 characters and at most 1024 bytes.
- **Browser login:** a GET or HEAD without a session redirects to `/.flareway/auth/login`, a form on the tunnel's own
  host with `autocomplete` values `username` and `current-password`. The right password sets the session cookie and
  redirects to the original local path and query. A wrong one gets the form again with `401`. The form is bound to the
  browser that requested it. Other requests without a session get `401`.
- **With mail rules too:** the form also offers the login by email, and either one signs in.
- **SSH and TCP routes** admit tokens from the command-line login below, with the account name as `sub`. On `quick`,
  where there is no Worker, the connector verifies them.
- **Guessing:** after five failures a client address (an IPv6 `/64` counts as one) waits 1 s, doubling per failure up to
  15 minutes. Attempts during the wait get `429` with `Retry-After` and are not checked.
- **`--auth-basic`** (requires the accounts file) also accepts the account as HTTP Basic credentials on HTTP routes and
  challenges clients that do not look like browsers with `WWW-Authenticate: Basic`. The connector removes accepted
  credentials before forwarding.
- **`--login-lifetime DURATION`** (`1m` to `30d`, default `4h`) sets how long password, passkey and email logins last, for
  sessions and tokens.
- **Sign-out:** GET `/.flareway/auth/logout` shows a button; POST ends the session.
- Logins, refusals and sign-outs are audit events.

### Passkey login

`--auth-passkey-file PATH` on `serve` protects every route with passkeys ([ADR 020](docs/adr/020-passkeys.md)). `quick` does
not have the option, and the library refuses passkeys at an address under `trycloudflare.com`.

- **Passkey file:** JSON, at most 8 MiB, 1000 passkeys and 100 open invitations. A missing file holds none and is created by
  the first change; a malformed one fails at start. Changes take an OS lock on `PATH.lock` and replace the file at once.
- **`flareway auth passkey invite NAME RELAY --file PATH [--expires DURATION]`** prints a link that adds one passkey for
  `NAME`, once, within `1h` by default. `list --file PATH` shows passkeys with ID, name, label and times, and open
  invitations. `revoke ID --file PATH` removes a passkey and fails for an unknown ID.
- **Adding one:** the link opens `/.flareway/auth/passkey/add`. The passkey must be discoverable and verify its user. The
  page is open for 10 minutes; reloading it starts again. A used, expired or unknown invitation gets `403`.
- **Login:** `/.flareway/auth/login` offers "Use a passkey" above the other configured methods. A refused passkey gets the
  page again with `401` and a new challenge. A challenge accepts one answer, in the browser it was made for.
- **SSH and TCP routes** admit tokens from the command-line login, with `NAME` as `sub`.
- **Revocation:** `serve` rereads the file every second and ends the sessions, unused codes, tokens and open streams of
  passkeys that are gone. While the file cannot be read, passkey logins fail and open ones continue.
- Additions, logins and refusals are audit events.

### HTTP authentication, carrier secrets and scoped carrier access policies

`serve --allow-email RULE` protects all exposed services (`--http`, `--ssh`, `--tcp`); repeat it for up to 100
rules. Optional `--allow-tcp-email RULE` requires `--ssh` or `--tcp` (up to 100 rules), overriding SSH and
`--tcp` rules or protecting carriers alone while leaving `--http` public. A rule is a normalized bare ASCII
email address or `*@domain`; domain rules match that exact DNS domain, excluding subdomains. With no rules,
HTTP and carriers remain unauthenticated unless shared secrets or `--access-policy` are set. OTP tunnels are
provisioned with `auth_mode: "otp"`; switching broker mode replaces the quick tunnel before registration. The
fixed relay name remains unchanged.

`--tcp-secret-file PATH` on `serve` requires `--ssh` or `--tcp` and deploys `TCP_SECRET` to gate both
`/.flareway/ssh` and `/.flareway/tcp/*`. Optional `--ssh-secret-file PATH` on `serve` requires `--ssh` and deploys
`SSH_SECRET`, overriding `/.flareway/ssh` while leaving `/.flareway/tcp/*` on `TCP_SECRET` (warning if used with
`--tcp` and no `--tcp-secret-file`). On `proxy`, `forward` and `ssh add`, at most one of `--tcp-secret-file`,
`--token-file`, `--key-file`, `--login` or `--no-auth` may be supplied (`--no-browser` requires `--login` on `proxy` and `forward`).
Secret files contain 32–256 visible ASCII bytes plus an optional LF or CRLF. Secrets and keys are absent from argv,
diagnostics and managed SSH metadata; profiles store a canonical absolute file path or login/no-auth flag. The Worker keeps secrets
in encrypted `secret_text` bindings and compares SHA-256 digests using the native constant-time comparison.
Gates match `/.flareway/ssh` or `/.flareway/tcp` on whole path segments and refuse incorrect keys with `403`.

`--access-policy PATH` on `serve` requires `--ssh` or `--tcp` and may coexist with shared secrets and Email OTP.
The policy JSON file stores version `1`, trusted Ed25519 issuer public keys (`ed25519:...`), authorized client public
keys with route scopes (`ssh`, `tcp:<name>`, `tcp:*`, `*`), `revoked_subs`, `revoked_jtis`, and `sub_not_before`
cutoffs, compactly serialized into the encrypted `ACCESS_POLICY` binding (max `5000` bytes). Private keys remain local
in RFC 7468 PKCS#8 PEM files (`flareway keygen`). When carrier Email OTP is enabled, `serve` generates an ephemeral
Ed25519 issuer keypair for the connector's lifetime and merges its public key into `ACCESS_POLICY` cleanly across
startup and `1 s` policy reloads.

- **Capability tokens (`x-flareway-carrier-token`):** compact `EdDSA` JWS (`typ: flareway-cap+jwt`, `iss: flareway`,
  `aud`: normalized `host[:port]`, `sub` (1–320 visible ASCII bytes), `jti`, `scopes`, `iat`, `exp` with TTL `1s..=365d` and `±30 s` skew) minted offline by
  `flareway token mint` (for `--token-file`) or online via CLI Email OTP PKCE exchange.
- **Proof-of-possession (`x-flareway-carrier-pop`):** clients using `--key-file` sign
  `flareway-pop-v1\nGET\n{host}\n{path}\n{ts}\n{nonce}` per WebSocket upgrade (`v1.<kid>.<ts>.<nonce>.<sig>`) within
  `±30 s`, tracked against a bounded per-isolate nonce replay cache (`2048` entries, `60 s` window) populated only after
  signature verification. Both tokens and PoP reject non-canonical base64url encodings.
- **Revocation and live reload:** `flareway policy init|issuer|key|revoke|unrevoke|show` edits `--access-policy`
  atomically. A running `serve` polls the file every `1 s`, merges any runtime OTP issuer public key, immediately updates its in-memory `SessionRegistry`
  (blocking revoked requests in `GuardedIngress` before Worker deployment propagation finishes, blocking new OTP
  exchanges for revoked subjects, and cancelling open matching `TcpOrigin` streams), and redeploys `ACCESS_POLICY` on
  the Worker (retaining the previous valid policy if a file edit is malformed, and retrying failed uploads while
  enforcing connector revocation).
- **CLI PKCE login (password, passkey or email, `/.flareway/auth/cli/start` and `/.flareway/auth/cli/exchange`):** `flareway login`,
  `proxy --login` and `forward --login` bind an ephemeral `127.0.0.1:<port>` callback (`port >= 1024`) with an RFC
  7636 `S256` PKCE challenge, direct the browser to the login page or through the Cloudflare broker using `tcp` mail rules, receive a
  single-use `60 s` authorization code on finish without minting an HTTP session cookie, and exchange
  `(code, code_verifier)` for a short-lived Ed25519 capability token (`sub` = email or account name, `exp` within the login lifetime). Tokens are cached
  privately under `<state-root>/tokens/` (`0600` / Win32 owner DACL). Without auth flags, `proxy` and `forward` reuse
  a matching unexpired cached token without opening a browser; `--no-auth` skips the cache; `--login` runs
  single-flight interactive login and retries once on `401`/`403` rejection.

When any protection option (`--auth-password-file`, `--auth-passkey-file`, `--allow-email`, `--allow-tcp-email`, `--tcp-secret-file`, `--ssh-secret-file`, or `--access-policy`) is
enabled, origin traffic requires a connector-generated relay proof and the relay host. The Worker overwrites those
headers, forwards verified `x-flareway-client-{sub,auth,jti,kid,iat}` headers to the connector, and strips client
credentials before forwarding; the HTTP origin adapter removes all authentication headers and owned cookies in every
mode. Direct quick-host access receives `403`. Readiness remains public; the broker callback is separately
authenticated by its assertion.

For an unauthenticated HTTP GET/HEAD (when `--allow-email` applies to HTTP), the connector creates a ten-minute state and independent random browser
binding, then redirects to the Cloudflare broker. Other HTTP methods and application WebSockets receive `401`
until the browser signs in. Only configured carrier TCP/SSH routes and `/.flareway/auth/cli/*` bypass HTTP login.

The callback is exactly `POST /.cloudflared/qt-auth/callback` on the quick host, without a query, with a form body
at most 4 KiB containing exactly `state` and `assertion`. Its ES256 JWT must have the broker issuer and audience,
the matching state/host/type, an allowed email, a valid Access identity expiry, and an assertion lifetime at most
120 seconds. Assertion and Access identity times allow symmetric 30-second clock skew (`iat`/`nbf <= now + 30s`,
`exp`/`identity_exp > now - 30s`). The fixed broker JWKS endpoint has a five-second timeout, 1 MiB body bound,
24-hour cache and one-minute unknown-key refresh cooldown.

A valid callback returns a `200` HTML landing page navigating to the fixed host's `/.flareway/auth/finish`.
The ticket lasts 60 seconds, requires its corresponding browser cookie, and is consumed once. Finish sets a
Secure, HttpOnly, SameSite=Lax, host-only session cookie and redirects to the original local path/query.
Sessions and login tokens last `--login-lifetime`, four hours by default (decoupled from the broker's `identity_exp`, which
Cloudflare's Access broker currently issues for ~5 seconds; see `cloudflare/cloudflared#1752`). Pending
states, tickets and sessions live in bounded process-local stores shared by all HA connections; restart ends
them. Authentication responses use `no-store` and `no-referrer`.

### `flareway quick`

`flareway quick [--http [PREFIX=]ADDR]... [--http-strip PREFIX=ADDR]... [--ssh ADDR] [--tcp NAME=ADDR]... [--e2e | --e2e-key-file PATH] [--auth-password-file PATH [--auth-basic]] [--login-lifetime DURATION] [--health-addr ADDR] [--health-file PATH]` needs at least one exposed origin.

- **`ADDR`** is either a bare port, meaning `127.0.0.1:PORT`, or `host:port`. A `user@` prefix is dropped. A missing
  port is an error. HTTP `--http [PREFIX=]ADDR` and `--http-strip PREFIX=ADDR` follow the same normalization,
  reserved-namespace isolation, and prefix-stripping contract as `serve`.
- **Provisioning:** it provisions a quick tunnel, retrying transient API failures as `serve` does, and runs 4 HA
  connections. With `--e2e`, it generates a fresh ephemeral X25519 keypair per run (`--e2e-key-file PATH` loads a persistent PEM file).
- **Output:** once `/.flareway/ready` has answered `204` for 15 s with no failure, it prints to stdout:
  - `HTTP: https://<host>/` when a single unstripped `/` HTTP route is given, or `HTTP (<prefix>): https://<host><prefix> -> <origin>[ (strip prefix)]` sorted `/` first when prefix or multiple HTTP routes are given;
  - the `ssh` command line when `--ssh` is given;
  - `TCP (NAME): flareway forward <host>/NAME --listen PORT` (appending `--e2e-pubkey x25519:...` when E2E is active) for each `--tcp` route.

  The readiness probes resolve the hostname through Cloudflare's resolvers.
- **Routing:**
  - `/.flareway/ready` always answers `204` from the connector itself.
  - `/.flareway/tcp` answers `404` when no more specific `--tcp` route matches, so unknown TCP names never reach
    HTTP routes or bypass HTTP authentication.
  - WebSocket requests on `/.flareway/ssh` (and paths below it) and `/.flareway/tcp/NAME` go to their configured TCP
    origin as TCP-over-WebSocket.
  - Plain HTTP requests on configured TCP/SSH paths get `426`.
  - All other paths match configured HTTP path-prefix routes (longest whole-segment prefix wins), or get `404` when
    no `/` route matches or no HTTP routes are configured.
- **Exit:**
  - On Ctrl-C: status 0 after a graceful unregister.
  - When the edge permanently refuses the credentials: a non-zero status with the edge's cause.
- **Logging:** see the common logging configuration below.

### `flareway proxy`

`flareway proxy TARGET [--tcp-secret-file PATH | --token-file PATH | --key-file PATH | --login | --no-auth] [--no-browser]` bridges stdin and stdout to a carrier WebSocket.

- **`TARGET`** is either a hostname, meaning `https://HOST/.flareway/ssh`, or an `https://` URL. A URL with no path,
  or with just `/`, gets the SSH path; a URL with any other path is used as given. Any other scheme is an error.
- **Carrier:** each chunk of stdin becomes one binary WebSocket message, and each received message is written to
  stdout and flushed.
- **Keepalive:** it sends a ping every 54 s and answers the peer's pings.
- **Exit:**
  - 0 once the session ends cleanly, whichever side closes first.
  - Non-zero if the connection fails, is reset, or hits a protocol error.
- **Logging:** the console defaults to `warn`; see the common logging configuration below.

### `flareway forward`

`flareway forward TARGET --listen ADDR [-l ADDR] [--tcp-secret-file PATH | --token-file PATH | --key-file PATH | --login | --no-auth] [--no-browser] [--e2e-pubkey PUBKEY | --e2e-pubkey-file PATH]` binds a local TCP listener and bridges each
accepted TCP connection over its own carrier WebSocket. With `--login`, interactive browser login completes eagerly before binding `--listen`.

- **`TARGET`** is either `HOST/NAME` (expanding to `https://HOST/.flareway/tcp/NAME`, where `NAME` follows `--tcp` route
  naming) or an explicit `https://` URL with a non-root route path.
- **`--listen` / `-l`** parses an origin address (`PORT` binds `127.0.0.1:PORT`, or `host:port`).
- **Noise E2E encryption (`--e2e-pubkey` / `--e2e-pubkey-file`):** requires a standard `/.flareway/tcp/<name>` target route (validated before binding), requests and requires `Sec-WebSocket-Protocol: flareway-e2e-noise-nk-v1`, completes a 1-RTT `Noise_NK_25519_ChaChaPoly_SHA256` handshake with prologue `flareway-e2e-v1\0tcp:<name>` (rejecting low-order X25519 points), and encrypts each TCP read chunk (up to `32 KiB`, within `65,519`-byte Noise frame limits) inside binary WebSocket messages. Plain clients hitting an E2E-enabled `TcpOrigin` fail before origin dial with `400 Bad Request` (`e2e_required`).
- **Key generation:** `flareway keygen [--type ed25519|x25519] --out PATH` writes Ed25519 or RFC 8410 X25519 PKCS#8 PEM private keys; `flareway keygen --public-key PATH` auto-detects both key types and prints `ed25519:...` or `x25519:...`.
- **Concurrency and lifecycle:** multiple local TCP clients run concurrently over independent WebSocket sessions sharing
  TLS configuration; a failed upstream dial closes only that client socket without stopping the listener.
- **Output and exit:** prints `Listening on LOCAL_ADDR -> URL` on stdout once bound; Ctrl-C drains/cancels active
  sessions and exits 0. Bind or configuration failures exit non-zero.

### In-process carrier stream (library)

`CarrierConnection::into_io` has no half-close: `shutdown` sends the remaining bytes and a WebSocket close, which ends
both directions. End of file means the peer closed the WebSocket; a lost connection, a decryption failure or a
cancellation is an I/O error whose source is the `CarrierError`. Dropping or cancelling the stream ends its background
task within two seconds.

### Live access policy (library)

`TunnelHandle::update_access_policy` enforces the policy in the connector first, ending revoked streams, and then
redeploys the Worker if its settings changed.

- **Failed redeploy:** `PolicyRedeploy`. The connector keeps the new policy; calling again retries.
- **Concurrent updates:** each deployment carries the newest policy, so superseded ones may never be deployed.
- **Refused:** an invalid or oversized policy, and any policy on a tunnel started without an access policy or email
  rules for SSH and TCP (`AccessPolicyNotEnabled`). Nothing changes.
- **Stopping tunnel:** enforced on streams that are still draining, then `TunnelStopped`.

### `flareway login` and `flareway logout`

- `flareway login TARGET [--scope SCOPE] [--no-browser]` (`TARGET` is `HOST[:PORT]` or `https://...`; `--scope`
  defaults to `*`, accepts `ssh`, `tcp:<name>`, `tcp:*`, `*`) runs the browser PKCE S256 loopback login and stores the
  issued token under `<state-root>/tokens/`.
- `flareway logout [TARGET]` removes one host's cached token (or all cached tokens if omitted) idempotently.

### SSH profile commands

`flareway ssh add ALIAS TARGET [--user USER] [--identity-file PATH] [--tcp-secret-file PATH | --token-file PATH | --key-file PATH | --login | --no-auth] [--config PATH]
[--program PATH]` upserts an alias; `flareway ssh remove ALIAS [--config PATH]` removes it. `TARGET` follows
the proxy command's contract.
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
identity and secret-file paths reject `${...}`. On Windows, managed SSH paths use forward slashes (`X:/...`,
`//server/share/...`), drive-letter `Include` directives list both `"X:/..."` and `"/x/..."` so Windows OpenSSH and
Git for Windows (MSYS) OpenSSH both load the managed file once, and Windows proxy arguments refuse `$`, `` ` ``, `\`,
and `"` (preventing MSYS `/bin/sh -c` expansion while preserving `CreateProcessW` double-quoting). On Unix, proxy arguments use POSIX single quoting. Literal percents are escaped for OpenSSH. Config/Include files are atomically replaced from synced, protected temporary files. Unix
files use `0600`; Windows ACL inheritance is removed, with full access for the current user, SYSTEM and
Administrators. Newly created Unix config directories use `0700`; existing parent directory permissions are preserved.

### Relay cleanup

With a saved hostname, or `--hostname FQDN` when the saved state is lost, cleanup first deletes that hostname's DNS record
if it carries this tunnel's comment, leaves any other record alone, and deletes the tunnel. A token that may not see
Workers then only gets a warning about the Worker. The library's `cleanup_zone` does the part before the Worker.

`flareway cleanup --name NAME` uses the same account/token options as `serve`. It acquires the same account/name
state lock, looks up the Worker directly (`GET /workers/workers/{name}`), and checks its `flareway` tag. Missing Worker is a successful
cleanup; missing/different tags are a refusal. Deletion omits `force`, preserving Cloudflare's dependency checks.
Only after successful remote deletion (or confirmed absence) is the local JSON removed. Unlink failure is reported
and retryable; `.lock` remains. API refusal leaves saved credentials intact. There is no bulk cleanup command.
Ownership must remain under flareway's control between inspection and deletion; external account mutations are
not serialized by the local lock. Cleanup does not remove SSH aliases or unrelated account resources.

After the Worker, cleanup deletes the account's tunnel named exactly `flareway-<NAME>`, also when the Worker is already
gone. A token that may not see tunnels is refused, before anything is deleted, only if the Worker has a `TUNNEL` binding.

The CLI always requires the tag. The library's `OwnershipCheck::IgnoreTag` skips only that check and never sends
Cloudflare's `force`. The library reports `Deleted` or `AlreadyAbsent`; a deletion whose answer was lost and whose
Worker is gone on retry counts as `Deleted`, and so does a deletion of only the tunnel.

### `flareway status` and health reporting

`flareway status [--account-id ID] [--json]` reads `<state-root>/tunnels/*/*.json` without network access and prints a
tab-separated table to stdout (or a JSON array with `--json`): account, name, connector (`running` when another process holds the name's lock,
otherwise `stopped`), live health (`phase (connected/expected [protocol])` when `.health.json` exists for a locked process, `unknown` when running without a snapshot, `-` when stopped), auth mode (`public` or `email-otp`), backend (`vpc`, `relay`, `zone` or `do-relay`), tunnel (the ID of a permanent tunnel, the hostname of a quick one, or `durable object`), and relay target (`deployed` when the
Worker was deployed for that tunnel, otherwise `pending`). Unreadable state files are listed with
their errors instead of hiding the others; `.health.json` files without a held `.lock` are ignored so crash leftovers never spoof live status. Credentials and secrets are never printed or exposed. Probing takes each lock
non-blockingly and releases it at once.

`serve` and `quick` accept `--health-addr ADDR` (port binds `127.0.0.1:PORT`, or `host:port`; warns on non-loopback addresses and fails fast if in use) and `--health-file PATH` (also configurable via `[health]` `addr` and `file` in `serve --config`). When `--health-addr` is set, the local HTTP/1.1 server answers `GET` and `HEAD` (both with `Cache-Control: no-store`, `Content-Type: application/json`, and `Content-Length`): `/ready` returns `200` once published with at least one connected HA connection and `503` otherwise, `/health` and `/` return `200`, unknown paths return `404`, and unsupported methods return `405` (`Allow: GET, HEAD`). The JSON snapshot (`version: 1`) carries `pid`, `mode`, `name`, `public_url`, `ready`, `phase` (`starting`, `connecting`, `publishing`, `ready`, `degraded`, `stopping`, `stopped`), `configured_protocol`, `protocol` (`quic`, `http2`, `websocket`, or `mixed` when active), `configured_ip_version`, `expected_connections`, `connected_connections`, per-connection state (`connections`), `started_at_unix`, and `updated_at_unix`. `--health-file` replaces atomically on updates and flushes `phase: "stopped"` before exit; `serve` also writes `<state-root>/tunnels/<account-id>/<NAME>.health.json` with owner-only permissions and removes it on clean exit.

### `flareway service`

`flareway service install --config PATH [-c PATH] [--name NAME] [--program PATH] [--user] [--no-start]` and `flareway service uninstall (--name NAME | --config PATH) [--user]` register and remove background `serve` services with restart on failure:

- **Validation:** `install` canonicalizes `--config` and `--program` (defaulting to the current executable), validates the full TOML profile, and requires `api_token_file` in the config (verified readable before touching the OS service manager) so services never rely on ephemeral shell environment tokens. Service instance names follow `WorkerName` rules and default to the config's `name`.
- **Linux (`systemd --user`):** atomically writes `$XDG_CONFIG_HOME/systemd/user/flareway-<NAME>.service` (`Restart=on-failure`, `RestartSec=5`, `TimeoutStopSec=35`, `KillSignal=SIGTERM`, escaping `\`, `"` and `%`), runs `systemctl --user daemon-reload`, enables, and starts/restarts (unless `--no-start`). `uninstall` disables/stops, removes the unit, and reloads idempotently.
- **macOS (`launchd`):** writes `~/Library/LaunchAgents/io.flareway.<NAME>.plist` (`0600`, `KeepAlive` on `SuccessfulExit=false`, `ThrottleInterval=5`, `ExitTimeOut=35`, `RunAtLoad=true`) and loads it via `launchctl bootstrap gui/<uid>` (unless `--no-start`). `uninstall` runs `launchctl bootout` and removes the plist idempotently.
- **Windows (default SCM service):** registers Windows Service `flareway-<NAME>` via `windows-service` (`StartType::AutoStart`, 5 s `SC_ACTION_RESTART` recovery including non-crash failures, graceful `SERVICE_CONTROL_STOP`/`SHUTDOWN`) invoking hidden `flareway service run --service-name flareway-<NAME> --config PATH --state-dir STATE_DIR` under `LocalSystem` (sharing the installing user's state directory via `R12`'s `SYSTEM`-inclusive ACL so unprivileged `flareway status` reports live health). Requires an elevated Administrator terminal for `install`/`uninstall`.
- **Windows (`--user` Scheduled Task):** renders a Task Scheduler 2.0 XML (`LogonTrigger`, `InteractiveToken`, `LeastPrivilege`, `RestartOnFailure` `PT1M` / 999, `ExecutionTimeLimit=PT0S`) and registers `\flareway\flareway-<NAME>` via `schtasks.exe` without Administrator elevation. Runs only while logged on, shows a console window for the console binary, and stops via `schtasks /End`. On Linux and macOS, `--user` is accepted as the default user-level behavior.

## Local state and logging configuration

- **State root:** `%LOCALAPPDATA%/flareway` on Windows, `~/Library/Application Support/flareway` on macOS,
  `$XDG_STATE_HOME/flareway` on Linux (default `~/.local/state/flareway`). `FLAREWAY_STATE_DIR` overrides the root.
- **Console filter:** `--log` / `FLAREWAY_LOG`, default `info` for `serve`, `quick` and `forward`, `warn` for `proxy`.
- **File filter:** `--file-log` / `FLAREWAY_FILE_LOG`, default `info`, independently applied.
- **File directory:** `--log-dir` / `FLAREWAY_LOG_DIR`, default `<state-root>/logs`.
- **Rotation:** daily files named `<command>.log.<UTC-date>`. `serve` and `quick` also write daily JSONL files named
  `audit.log.<UTC-date>` capturing structured `flareway::audit` events (`carrier_connect`, `carrier_disconnect`,
  `carrier_denied`, `carrier_token_issued`), each naming its tunnel's public hostname in `tunnel`. `--log-retain` / `FLAREWAY_LOG_RETAIN` retains at most that many matching files per stream
  (default 7, minimum 1). There is no per-file byte limit.
- Invalid configuration or file IO errors fail explicitly. Announcements (`serve`/`quick`/`forward`) and `proxy`'s
  carrier bytes are stdout data output; runtime diagnostics use the logger and runtime failures exit non-zero.

## Edge reconnect and shutdown

Each connection resolves the edge addresses before its first dial, querying `_v2-origintunneld._tcp.argotunnel.com`
through the system resolver and automatically falling back to Cloudflare DNS-over-TLS (`cloudflare-dns.com:853`, 15 s
timeout) if system DNS fails. On Android, whose system resolvers need a Java `Context`, it asks DNS-over-TLS first (5 s
timeout) and falls back to plain DNS on the same resolvers. A discovery failure at startup is retried with
reconnect backoff exactly like later rediscovery, so a connector started before the network is up waits for it
instead of exiting. Each connection rotates through its assigned region's addresses. After one full cycle of failed registrations,
it re-runs SRV and address discovery before its next dial. A successful registration resets this failure cycle.
Discovery errors retain the need to refresh and are reported with reconnect backoff; they do not silently dial an
old address. Healthy connections own their snapshots and continue serving during another connection's refresh.

Cancellation stops discovery and TCP/TLS/HTTP2/QUIC setup promptly. Registered connections call `unregisterConnection`
and drain in-flight streams for up to 30 s. `TunnelEvent::Unregistered` records a successful RPC return or normal
control-stream closure after unregister (QUIC application close code 0, HTTP/2 EOF/GOAWAY). Abnormal QUIC closes
remain errors. QUIC closes once unregister completes and all admitted handlers finish. `TunnelEvent::Connected`
includes the actual protocol. `TunnelEvent::Stopping` cancels a session's publisher
as soon as the supervisor sees a permanent refusal, while other registered connections drain.

The account-free ignored integration test in `crates/flareway-edge/tests/live_edge.rs` checks all four registration
and unregister events, then reconnects with the same credentials. See README.md for its command. It exercises
the cancellation path used by Ctrl-C; it does not inject a Windows console signal into a separate CLI process.

## Wire contract with the edge

The connector follows `cloudflared` 2026.11.2 (commit `ead8b814f22d9014581c8de40be8b175426d5e86`).
See ARCHITECTURE.md, ADR 010 and docs/research/feasibility.md §4.

**Deviations, all deliberate:**
- Registration advertises no legacy or datagram features (matching `cloudflared` 2026.11.1 `TUN-10904`; the edge
  universally enables serialized headers, remote config acknowledgements and QUIC EOF).
- The client version is flareway's own semver; the edge doesn't enforce it.
- Remote configuration pushes are acknowledged, not applied.
- Origin responses drop the `transfer-encoding` and `keep-alive` headers, which the Go client never exposes.
- Every response carries `x-flareway-connector: 1` in its transport's header encoding. A value sent by the origin is
  replaced. This is the relay's definitive signal that the connector answered.

## Error responses generated by the connector

HTTP/2 responses carry `cf-cloudflared-response-meta: {"src":"cloudflared"}`. QUIC responses carry `HttpStatus`
and ordinary connector-marker header metadata. QUIC writes the native signatures/version and standard Cap'n Proto
stream framing, never HTTP/3 or an embedded HTTP/2 session. Header values preserve raw HTTP obs-text. QUIC has
no trailer frame; origin trailers finish its response without forwarding trailers, matching cloudflared.

| Situation | Status |
|---|---|
| HTTP origin unreachable or connect timed out (10 s) | 502 |
| TCP origin refused the connection | 502 |
| TCP origin connect timed out (10 s) | 504 |
| Non-WebSocket request to a TCP service | 426 |
| WebSocket request without `Sec-WebSocket-Key` | 400 |
| WARP TCP flow | 502 over HTTP/2; explicit ConnectResponse error over QUIC |

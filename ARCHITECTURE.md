# Architecture

```
 client machine                       Cloudflare                                   server machine
┌──────────────────┐  wss (HTTPS)  ┌────────────────────────┐   QUIC or HTTP/2      ┌──────────────────────────┐
│ ssh ─stdin/out─► │ ───────────►  │ relay Worker           │                        │ flareway connector       │
│ flareway proxy   │               │ <name>.<sub>.workers   │  fetch(TARGET)         │  flareway-edge           │
│ flareway forward │               │ .dev ─────────────────►│ quick tunnel ────────► │  /.flareway/ssh ─► sshd  │
│  (local port)    │               └────────────────────────┘ <x>.trycloudflare.com  │  /.flareway/tcp/* ─► TCP │
└──────────────────┘                                                                 │  /*, /prefix* ─► HTTP    │
                                                                                     └──────────────────────────┘
```

The diagram shows the `relay` backend. With the `vpc` backend the Worker calls `env.TUNNEL.fetch`, a Workers VPC binding
to a permanent tunnel of the account, and no `trycloudflare.com` hostname exists
([ADR 018](docs/adr/018-workers-vpc-backend.md)). With the `zone` backend there is no Worker: a DNS record in the user's
zone leads from Cloudflare's edge to that permanent tunnel, and `GuardedIngress` checks carrier credentials itself
([ADR 021](docs/adr/021-own-domain-without-a-worker.md)). With the `do-relay` backend there is no tunnel: the connector and each
client dial the Worker's Durable Object over port 443, which passes on the messages of a resumable byte stream. That stream
carries the same HTTP/1.1 connection as a Workers VPC stream, so everything behind it is shared. Web requests share one more
WebSocket, and the connector replays them into the same code
([ADR 022](docs/adr/022-durable-object-relay.md)).

## Crates

| Crate | Role |
|---|---|
| `flareway-proto` | Code generated from `proto/*.capnp` (the `cloudflared` tunnel RPC and Cap'n Proto `rpc.capnp`). Committed; regenerate with `scripts/gen-proto.sh`. |
| `flareway-protocol` | The edge protocol without IO: what every edge stream means and how to answer it. The host supplies sockets, TLS, DNS, tasks, timeouts, the clock and random identifiers, so it runs in a native daemon and in wasm alike. See [ADR 015](docs/adr/015-protocol-crate-without-io.md). |
| `flareway-edge` | The native connector on top of `flareway-protocol`. It has no CLI, config files or global state, so it runs the same in a daemon, a test or another program. |
| `flareway-link` | One end of a resumable byte stream over WebSockets (`LinkStream`): numbers and keeps sent bytes until they are confirmed, dials again after a lost connection and goes on. It knows neither Cloudflare nor credentials; the caller supplies the dialing. See [ADR 022](docs/adr/022-durable-object-relay.md). |
| `flareway-auth` | Pure browser and CLI PKCE login transitions (`flow`, `pkce`), typed email policy, secure cookies and secrets; Ed25519 capability tokens, PoP signing/verification, `AccessPolicy` and `Noise_NK_25519_ChaChaPoly_SHA256` X25519 E2E key/handshake primitives (`#![forbid(unsafe_code)]`); an explicit broker key-resolution adapter and signature/claim validator. Its `backend` module is the only code that knows whether the build uses AWS-LC or `ring`; it hands the other crates the rustls provider ([ADR 016](docs/adr/016-selectable-crypto-backend.md)). Its `tls` module decides which servers clients trust by default and builds the HTTP clients ([ADR 017](docs/adr/017-android-without-a-context.md)). No edge transport, CLI, origin or filesystem dependency. |
| `flareway-relay` | The Cloudflare v4 REST client, scoped to one account, and the relay Worker (`relay.ts`, `hub.ts` with `web.ts`, and their helpers in `shared.ts` and `rewrite.ts`, embedded as the bundle `dist/relay.js`): subdomain lookup, upload with `TARGET` and, for a permanent tunnel, its `TUNNEL` binding, optional encrypted secret/policy bindings and the `flareway` tag, `workers.dev` enablement, list and ownership-checked delete. `hub.ts` is the Durable Object of the `do-relay` backend. Its `named_tunnel` module finds, creates and deletes the account's permanent tunnels, and its `zone` module the DNS record that leads to one. |
| `flareway` | The embeddable facade library (`#![forbid(unsafe_code)]`, typed `Error`, `tracing`-only, no CLI or global state; optional default-on `relay` feature): high-level `QuickTunnelBuilder`, `RelayTunnelBuilder` with `RelayBackend`, `RelayAuth` and pluggable `CredentialStore`, `TunnelHandle` with live `update_access_policy`, `login` (`BrowserLogin`, `TokenSource` with a pluggable `TokenStore`), `list_workers` / `cleanup_worker` / `cleanup_zone`, `CarrierDialer` (piped, or an in-process `CarrierStream`), `TcpForwarderBuilder` / `serve_listener`, `RouteSet` / `OriginAddr` / `HttpOriginTarget`, `HealthTracker` / `HealthHandle`, `session` driver, `ready` DNS-bypass readiness probe, and `retry` backoff, plus re-exports of `flareway-auth`, `flareway-edge` and `flareway-relay`. |
| `flareway-cli` | The standalone binary (`[[bin]] name = "flareway"`): `serve`, `quick`, `proxy`, `forward`, `login`, `logout`, `ssh`, `keygen`, `token`, `policy`, `cleanup`, `status` and `service`. Wraps `flareway` with `clap` parsing, `config` TOML profiles, `health` HTTP/file sinks, `service`/`service_cmd` (systemd, launchd, Windows SCM, Task Scheduler), `state` disk locks, `cli_login`/`token_cache`, `ssh_config`, `platform` (`windows_acl.rs`), OS signal `until_interrupt`, and `logging` (`tracing-subscriber` console/file/JSONL audit sinks). |

## `flareway-protocol` modules

| Module | Responsibility | cloudflared counterpart |
|---|---|---|
| `endpoint` | Where the edge is (SRV name), its SNI and ALPN names and the Cloudflare Origin CA roots | `edgediscovery/`, `connection/protocol.go`, `tlsconfig/` |
| `quick` | The quick tunnel request body and its answer: hostname and credentials, validated | `cmd/cloudflared/tunnel/quick_tunnel.go` |
| `http2` | One HTTP/2 session in the **server** role over any byte stream: yields the control stream, configuration pushes and eyeball requests, and refuses what the connector does not offer | `connection/http2.go` |
| `registration` | `Registrar`: `registerConnection`, serving the control stream, `unregisterConnection` | `tunnelrpc/registration_client.go` |
| `rpc` | Sequential registration RPC and a bounded-lifetime QUIC configuration RPC server exporting capability 0; unsupported interfaces are refused. Frame decoding is cancel-safe. | go-capnp `rpc`, `tunnelrpc/quic/cloudflared_server.go` |
| `quic_wire` | Pure request parsing/response encoding plus bounded stream framing for signatures, version and metadata | `tunnelrpc/quic/`, `connection/quic_connection.go` |
| `request` | Classifies each edge stream (control, configuration push, WebSocket, TCP, HTTP) from its internal headers | `determineHTTP2Type` |
| `headers` | Serialized response headers (`cf-cloudflared-response-headers`) and the response meta header | `connection/header.go` |
| `h2io` | `AsyncRead`/`AsyncWrite` and `http_body` adapters over h2 streams, with flow control at the boundary | `http2RespWriter` |

## `flareway-edge` modules

| Module | Responsibility | cloudflared counterpart |
|---|---|---|
| `quick` | Sends the quick tunnel request over HTTPS | `cmd/cloudflared/tunnel/quick_tunnel.go` |
| `discovery` | SRV `_v2-origintunneld._tcp.argotunnel.com` via system DNS with automatic DNS-over-TLS (`1.1.1.1:853` / `cloudflare-dns.com`) fallback on failure (on Android DNS-over-TLS, then plain DNS to the same resolvers, [ADR 017](docs/adr/017-android-without-a-context.md)), then region addresses (IPv6 first, then IPv4 per RFC 6724/8305); picks one address per HA connection and family and rotates on retry | `edgediscovery/` |
| `tls` | Cloudflare Origin CA plus Mozilla roots; HTTP/2 SNI `h2.cftunnel.com`; QUIC TLS 1.3, SNI `quic.cftunnel.com`, ALPN `argotunnel` | `tlsconfig/`, `connection/protocol.go` |
| `connection` | One edge connection: dial, TLS, dispatch of the session's streams to tasks, registration deadline and graceful drain | `connection/http2.go`, `connection/control.go` |
| `quic_connection` | UDP endpoint ownership (with per-keeper ephemeral port reuse and `1232`/`1252` initial MTU), registration on the first outbound stream, edge stream admission, RAII active-QUIC tracking and graceful drain | `connection/quic_connection.go` |
| `reach` | One round of handshakes that tells whether the network lets a connector through to the edge; decides `--backend auto` | none |
| `transport` | Typed body/reader/writer/responder variants shared by origin services; QUIC abort resets and independent half-close | `httpResponseAdapter`, `quic/safe_stream.go` |
| `private_http` | Answers a private-network TCP stream as an HTTP/1.1 server from the same ingress, including WebSocket upgrades; the address the stream names is never dialed | `proxy/` (which dials it) |
| `object_relay` | The connector of the `do-relay` backend: a control WebSocket that announces sessions, and one link per session, served by `private_http` | none |
| `object_web` | Web requests of the `do-relay` backend: numbered exchanges on one WebSocket, each with its own flow control, replayed into `private_http` over an in-memory HTTP connection | none |
| `ingress` | Validates normalized ASCII path prefixes and routes on whole segments; the longest prefix wins; with a fallback service | `ingress/` |
| `carrier` | TCP-over-WebSocket, shared by TCP/SSH origins, `flareway proxy` and `flareway forward`: independent inbound and outbound halves, optional `flareway-e2e-noise-nk-v1` Noise NK handshake and encrypted binary frame codec, reusable TLS client config, a flush after every message, close replies, pings every 54 s, and an explicit transport shutdown so the final frames aren't lost to an HTTP/2 reset | `carrier/`, `websocket/` |
| `service` | Origin services: the HTTP/HTTPS/Unix-socket reverse proxy (multi-origin routing, TCP and Linux/macOS Unix domain sockets, platform-verified/custom-CA/opt-in-insecure TLS, custom SNI and `Host` override, optional `--http-strip` prefix rewriting with `X-Forwarded-Prefix` and dot-segment rejection, plus WebSocket upgrade), cancellable audited TCP-over-WebSocket (`TcpOrigin` + `SessionRegistry` + optional E2E key), fixed status, and `GuardedIngress` | `proxy/`, `ingress/origin_service.go` |
| `tunnel` | The supervisor: N HA connections (default 4) with backoff, per-keeper address-cycle rediscovery, a typed `TunnelEvent` stream, and graceful drain on cancellation or fatal refusal | `supervisor/` |

## Key protocol facts (verified live)

- **Role inversion:** the connector dials TLS out but plays the HTTP/2 server. The edge opens the control stream
  first. The connector answers it with `200`, then runs Cap'n Proto RPC in the stream body.
- **Stream types:** the `cf-cloudflared-proxy-connection-upgrade` header marks the control stream, WebSockets and
  configuration pushes. A `cf-cloudflared-proxy-src` header marks a TCP flow of the account's private
  network, from a Workers VPC binding or WARP. It is accepted with a 101 (sent as 200) and carries plain HTTP/1.1.
- **Response headers:** all origin headers travel base64-encoded (no padding) in one header,
  `cf-cloudflared-response-headers`. `content-length` is also sent as a real header. A 101 status is sent as 200.
- **Configuration pushes** are acknowledged with `{"lastAppliedVersion":v,"err":null}` and otherwise ignored:
  ingress is always local.
- **QUIC streams:** the connector opens the first bidirectional stream for registration RPC. Incoming streams
  start with a six-byte data or RPC signature. Data streams then carry version `01`, a Cap'n Proto ConnectRequest,
  and body bytes terminated by FIN. ConnectResponse metadata carries status and repeated headers; 101 stays 101.
  Metadata frames are capped at 1 MiB. QUIC configuration RPC acknowledges versions while keeping ingress local.
- **Advertised features:** none at registration (matching `cloudflared` 2026.11.1 `TUN-10904`; the edge universally
  enables serialized headers, remote config acknowledgements and QUIC EOF). No datagram features are
  advertised; inbound unidirectional streams and datagrams are disabled.

For the full reverse-engineered reference (Cap'n Proto layouts, quick-tunnel limits, the relay design, the OTP
bridge), see [docs/research/feasibility.md](docs/research/feasibility.md).

## Concurrency model

- Each HA connection owns its HTTP/2 connection driver or QUIC endpoint/connection. QUIC's Tokio driver handles
  packet IO while the application accepts bidirectional streams. An auto-mode keeper tries the alternate IP family on a
  pre-registration transport failure before switching to HTTP/2, preserves credentials, ingress and client identity, and
  keeps its working family on reconnect until a fresh dial fails.
- Stream handlers run in a `JoinSet` owned by that task, so dropping the connection aborts them.
- The control stream runs as its own handler. It reports the registration result over a `oneshot` channel, then
  waits for the shared `CancellationToken` and unregisters.
- QUIC control reads map only application close code 0 to EOF. The outer loop waits for the control outcome
  before leaving on edge closure during drain. Registration results remain authoritative even when the control
  future and its oneshot complete in one poll. Unfinished response writers reset on drop instead of implying FIN.
- Credentials and ingress configuration sit behind `Arc` and are immutable. Optional authentication shares a
  bounded login/session state machine under one short-lived mutex across all HA connections. No transition
  awaits IO. Broker key refresh has its own async mutex so concurrent callbacks share one bounded fetch.
- Each keeper owns its discovered address snapshot and retry state. A full unsuccessful address cycle triggers
  explicit rediscovery; no lock or refresh disrupts another keeper's healthy connection.
- The CLI owns one interrupt future for the whole command. A session polls its tunnel and publisher together;
  publishers are dropped on shutdown or fatal refusal, and no signal or publishing task survives a replacement. Tunnel events update `HealthTracker` via a short synchronous mutex before publishing snapshots through `tokio::sync::watch` to the bounded (`32` concurrent connections, `5 s` timeout) HTTP/1.1 server and coalescing `spawn_blocking` atomic file writer; clean shutdown cancels both tasks and writes a final `stopped` file before removing internal state snapshots.
- The relay supervisor in `flareway::tunnel` owns every Worker deployment of a running tunnel, so concurrent policy
  updates and tunnel replacements cannot put an older policy back. `serve` adds only policy-file polling, announcements
  and its state store. Unit tests drive recovery, deployment and policy updates through the public builder and handle,
  with a scripted edge and a loopback Cloudflare API; real network behavior is checked by the opt-in live tests.

## Credential and relay lifecycle

`StateStore` locks a per-account, per-name lock file for the command lifetime. It loads validated `QuickTunnel`
data, broker mode, relay proof and a deployment fingerprint. Saving protects, writes and syncs a same-directory temporary file,
then atomically replaces the JSON file. This keeps partial writes from corrupting existing state.

Saved credentials are tried before provisioning. A permanent refusal closes the old session before a replacement
is provisioned and saved. Its first successful registration starts publishing: deployment happens only for a
changed hostname, relay script or secret bindings, and successful deployment is saved before readiness polling. Thus a
restart after an interrupted deployment repeats an idempotent upload, while a restart after a completed deployment
can skip it. A freshly provisioned tunnel refused before registration exits instead of repeatedly provisioning.

See [ADR 007](docs/adr/007-credential-lifecycle.md) for the state and recovery boundaries.

## Optional authentication

`GuardedIngress` composes an inner ingress with what stands in front of it (`Front`) and an optional `SignIn`:

- `Front::Relay`: a Worker checks carrier credentials and proves itself with the relay secret.
- `Front::Edge`: a quick tunnel, where nothing but Cloudflare's edge is in front, so the guard verifies carrier tokens.

`SignIn` owns the login paths and combines password (`password_login`), passkeys (`passkey_login`) and email OTP; all end in
the same session or CLI code. `flareway-auth::password` holds the hashes, accounts and the guessing limit without IO. Hashing runs on blocking
threads. See [ADR 019](docs/adr/019-password-login.md).

`flareway-auth::passkey` holds the stored passkeys, invitations and both `WebAuthn` ceremonies without IO. The connector
reaches them through a `PasskeyStore`; the command line's is a locked JSON file. A task rereads the store and ends what
revoked passkeys opened. `SessionRegistry` remembers the tokens issued to passkeys, because it outlives a rebuilt
`SignIn`. See [ADR 020](docs/adr/020-passkeys.md).

Behind a relay, readiness is public;
only the exact broker callback accepts direct requests without the relay proof. HTTP sign-in and finish are
connector services; actual TCP routes bypass email login while retaining the Worker SSH gate.

The Worker owns `RELAY_SECRET`, `TCP_SECRET`, `SSH_SECRET` and `ACCESS_POLICY` as encrypted bindings. It overwrites
provenance headers, verifies shared secrets (`TCP_SECRET` / `SSH_SECRET`) or Ed25519 tokens (`x-flareway-carrier-token`)
and proof-of-possession signatures (`x-flareway-carrier-pop` with per-isolate nonce replay protection) before an
upstream fetch, strips client credentials, and forwards verified `x-flareway-client-*` claims. The guard validates its
proof, relay host and active `SessionRegistry` policy before dispatch. `serve` polls `--access-policy` every 1 s,
updates `SessionRegistry` to cancel revoked active sessions at once, and redeploys `ACCESS_POLICY`. The HTTP origin
adapter removes all `STRIPPED_ORIGIN_HEADERS` and owned cookies in every mode, so stale bindings never reach HTTP or
application WebSocket origins. Unconfigured `/.flareway/tcp/*` paths resolve to a connector `404`, never falling
through to HTTP. See [ADR 009](docs/adr/009-optional-authentication.md) and
[ADR 012](docs/adr/012-carrier-access-policy.md).

The browser receives a pending cookie on the fixed host. The broker posts an assertion to the quick hostname;
signature and policy verification produce a short-lived ticket and a 200 landing page. Navigation to the
fixed host's finish endpoint requires both that ticket and the independent browser binding, consumes them, and
either sets an opaque HTTP session cookie (`LoginKind::Http`) or redirects to the CLI's loopback callback with a
single-use `60 s` code that `POST /.flareway/auth/cli/exchange` swaps via `S256` PKCE for a short-lived Ed25519
capability token signed by the connector's ephemeral OTP issuer (`LoginKind::Cli`). A quick host cannot set the fixed
host's session cookie. Domain transitions stay in this small adapter; the flow kernel receives explicit time,
random values and parsed targets and can run headlessly. See [ADR 009](docs/adr/009-optional-authentication.md) and
[ADR 013](docs/adr/013-cli-email-otp-login.md).

## Client configuration and cleanup

SSH profile metadata and rendering are pure transformations over ordered data and an explicit command grammar.
The filesystem adapter owns a persistent lock file, validates existing managed content, and atomically replaces
protected files. It installs the managed Include target before its reference; removing the final profile removes
the reference before the target. Retrying either interrupted sequence repairs it without changing original text.
The platform adapter resolves paths, selects POSIX or Windows argument quoting and applies file permissions.

Cleanup holds the same tunnel-state lock as `serve` and leaves the remote part, retries included, to
`flareway::cleanup_worker`. The relay API checks the exact remote script's ownership tag
before a non-forced delete. Local credentials are removed only after remote success or confirmed absence, and the
lock file remains. See [ADR 008](docs/adr/008-client-configuration-and-cleanup.md) for boundaries and limitations.

## Build and integration automation

`rust-toolchain.toml` pins the compiler and components; Cargo and Bun consume their committed lockfiles.
`.github/workflows/ci.yml` separates native Rust platform gates, the real workerd runtime tests and tooling lint.
The release workflow calls those gates before compiling and packaging native binaries on matching runners.
Release metadata comes from `cargo metadata`, and version tags are checked against the parsed package version.

Scheduled checks stay separate from ordinary CI: the drift workflow compares selected cloudflared protocol,
configuration, certificate and broker sources against the reviewed revision; the live workflow runs the existing
account-free HTTP/2, QUIC and fallback fixtures. Neither consumes account credentials or sends email.
Workflow execution is pending. See [ADR 011](docs/adr/011-build-and-integration-automation.md) and [docs/CI.md](docs/CI.md).

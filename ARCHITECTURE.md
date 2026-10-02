# Architecture

```
 client machine                       Cloudflare                                   server machine
┌──────────────────┐  wss (HTTPS)  ┌────────────────────────┐   HTTP/2 (QUIC later)  ┌──────────────────────────┐
│ ssh ─stdin/out─► │ ───────────►  │ relay Worker (phase 3) │                        │ flareway connector       │
│ flareway proxy   │               │ <name>.<sub>.workers   │  fetch(TARGET)         │  flareway-edge           │
│                  │               │ .dev ─────────────────►│ quick tunnel ────────► │  /.flareway/ssh ─► sshd  │
└──────────────────┘               └────────────────────────┘ <x>.trycloudflare.com  │  /*  ─► localhost:HTTP   │
                                                                                     └──────────────────────────┘
```

## Crates

| Crate | Role |
|---|---|
| `flareway-proto` | Code generated from `proto/*.capnp` (the `cloudflared` tunnel RPC and Cap'n Proto `rpc.capnp`). Committed; regenerate with `scripts/gen-proto.sh`. |
| `flareway-edge` | The connector library. It has no CLI, config files or global state, so it runs the same in a daemon, a test or another program. |
| `flareway-relay` | The Cloudflare v4 REST client, scoped to one account, and the relay Worker (`relay.js`, embedded with `include_str!`): subdomain lookup, upload with the `TARGET` binding and the `flareway` tag, `workers.dev` enablement, delete. |
| `flareway` | The binary: `serve`, `quick`, `proxy`, `ssh` and `cleanup`. `expose` holds origins and routes. `serve_cmd` composes recovery, storage and deployment; `session` owns cancellation. `ssh_config` renders profiles and owns their file transaction; `account` loads credentials; `target` parses carrier endpoints. `ready` probes readiness; `state` stores tunnel checkpoints and locks; `platform` supplies paths, command grammar and permissions; `logging` configures console/file sinks. |

## `flareway-edge` modules

| Module | Responsibility | cloudflared counterpart |
|---|---|---|
| `quick` | `POST api.trycloudflare.com/tunnel` returns a hostname and credentials | `cmd/cloudflared/tunnel/quick_tunnel.go` |
| `discovery` | SRV `_v2-origintunneld._tcp.argotunnel.com`, then the region addresses; picks one address per HA connection and rotates it on retry | `edgediscovery/` |
| `tls` | rustls config with the Cloudflare Origin CA roots plus the Mozilla roots, SNI `h2.cftunnel.com` | `tlsconfig/` |
| `connection` | One edge connection: dial, TLS, HTTP/2 **server** handshake, stream dispatch, registration and graceful drain | `connection/http2.go`, `connection/control.go` |
| `rpc` | A sequential Cap'n Proto RPC client (bootstrap, call, return, finish). It refuses the edge's own calls. Frame decoding is cancel-safe. | go-capnp `rpc` |
| `registration` | `RegistrationServer.registerConnection` and `unregisterConnection` | `tunnelrpc/registration_client.go` |
| `request` | Classifies each edge stream (control, configuration push, WebSocket, TCP, HTTP) from its internal headers | `determineHTTP2Type` |
| `headers` | Serialized response headers (`cf-cloudflared-response-headers`) and the response meta header | `connection/header.go` |
| `h2io` | `AsyncRead`/`AsyncWrite` and `http_body` adapters over h2 streams, with flow control at the boundary | `http2RespWriter` |
| `ingress` | Routes by path prefix on whole segments; the longest prefix wins; with a fallback service | `ingress/` |
| `carrier` | TCP-over-WebSocket, shared by the TCP origin and `flareway proxy`: independent inbound and outbound halves, a flush after every message, close replies, pings every 54 s, and an explicit transport shutdown so the final frames aren't lost to an HTTP/2 reset | `carrier/`, `websocket/` |
| `service` | Origin services: the HTTP reverse proxy (with WebSocket upgrade), TCP-over-WebSocket (SSH), and a fixed status | `proxy/`, `ingress/origin_service.go` |
| `tunnel` | The supervisor: N HA connections (default 4) with backoff, per-keeper address-cycle rediscovery, a typed `TunnelEvent` stream, and graceful drain on cancellation or fatal refusal | `supervisor/` |

## Key protocol facts (verified live)

- **Role inversion:** the connector dials TLS out but plays the HTTP/2 server. The edge opens the control stream
  first. The connector answers it with `200`, then runs Cap'n Proto RPC in the stream body.
- **Stream types:** the `cf-cloudflared-proxy-connection-upgrade` header marks the control stream, WebSockets and
  configuration pushes. A `cf-cloudflared-proxy-src` header marks WARP TCP flows, which get a 502 because private
  routing isn't offered.
- **Response headers:** all origin headers travel base64-encoded (no padding) in one header,
  `cf-cloudflared-response-headers`. `content-length` is also sent as a real header. A 101 status is sent as 200.
- **Configuration pushes** are acknowledged with `{"lastAppliedVersion":v,"err":null}` and otherwise ignored:
  ingress is always local.
- **Advertised features:** `allow_remote_config` and `serialized_headers` only. The datagram and QUIC features stay
  off until those transports exist.

For the full reverse-engineered reference (Cap'n Proto layouts, quick-tunnel limits, the relay design, the OTP
bridge), see [docs/research/feasibility.md](docs/research/feasibility.md).

## Concurrency model

- Each HA connection is one task that owns its h2 `Connection`. The `accept()` loop drives all I/O.
- Stream handlers run in a `JoinSet` owned by that task, so dropping the connection aborts them.
- The control stream runs as its own handler. It reports the registration result over a `oneshot` channel, then
  waits for the shared `CancellationToken` and unregisters.
- There is no shared mutable state. The credentials, identity and ingress sit behind `Arc` and are immutable.
- Each keeper owns its discovered address snapshot and retry state. A full unsuccessful address cycle triggers
  explicit rediscovery; no lock or refresh disrupts another keeper's healthy connection.
- The CLI owns one interrupt future for the whole command. A session polls its tunnel and publisher together;
  publishers are dropped on shutdown or fatal refusal, and no signal or publishing task survives a replacement.
- `serve_cmd`'s recovery policy runs against an application-owned setup/session contract. Unit tests exercise that
  policy without constructing a substitute Cloudflare edge or REST service. Real network behavior is checked by
  the opt-in edge integration test.

## Credential and relay lifecycle

`StateStore` locks a per-account, per-name lock file for the command lifetime. It loads validated `QuickTunnel`
data and a separately recorded deployed hostname. Saving writes and syncs a same-directory temporary file,
then atomically replaces the JSON file. This keeps partial writes from corrupting existing state.

Saved credentials are tried before provisioning. A permanent refusal closes the old session before a replacement
is provisioned and saved. Its first successful registration starts publishing: deployment happens only for a
changed or previously undeployed hostname, and successful deployment is saved before readiness polling. Thus a
restart after an interrupted deployment repeats an idempotent upload, while a restart after a completed deployment
can skip it. A freshly provisioned tunnel refused before registration exits instead of repeatedly provisioning.

See [ADR 007](docs/adr/007-credential-lifecycle.md) for the state and recovery boundaries.

## Client configuration and cleanup

SSH profile metadata and rendering are pure transformations over ordered data and an explicit command grammar.
The filesystem adapter owns a persistent lock file, validates existing managed content, and atomically replaces
protected files. It installs the managed Include target before its reference; removing the final profile removes
the reference before the target. Retrying either interrupted sequence repairs it without changing original text.
The platform adapter resolves paths, selects POSIX or Windows argument quoting and applies file permissions.

Cleanup holds the same tunnel-state lock as `serve`. The relay API checks the exact remote script's ownership tag
before a non-forced delete. Local credentials are removed only after remote success or confirmed absence, and the
lock file remains. See [ADR 008](docs/adr/008-client-configuration-and-cleanup.md) for boundaries and limitations.

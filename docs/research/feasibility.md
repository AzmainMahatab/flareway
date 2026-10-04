# Handoff: SSH over a fixed, free HTTPS URL (successor to pyflared)

> Research and feasibility handoff, written 2026-09-23 at the end of a research-only session.
> The project name and repo aren't chosen yet. Read this whole file before writing code: it records the decisions, the
> reasons for them, the reverse-engineered protocol, and live test results you would otherwise have to redo.

> Rust relay review, 2026-10-05: see [Rust relay migration findings](rust-relay.md) for the current source scope,
> generated JavaScript/Wasm distinction, free-plan budgets, tradeoffs and measurements needed before migration.

---

## 1. What we're building

**The product is SSH (and dev HTTP) over a fixed, free HTTPS URL, with no domain and no bundled `cloudflared`.**

- **Server side:** a single binary runs on the machine you want to reach. It connects to Cloudflare's edge as its own
  tunnel connector, implementing the protocol natively, and exposes local SSH or HTTP.
- **Public URL:** a fixed `https://<name>.<account-subdomain>.workers.dev`, which is free and needs no domain, served by
  a tiny relay Worker. The tool deploys that Worker into the user's own free Cloudflare account.
- **Client side:** the same binary acts as an SSH `ProxyCommand`. It speaks SSH-over-WebSocket to the HTTPS URL.
  **This is the core feature, not a workaround.**

The user was explicit that the client helper, readiness polling, relay deployment and header forwarding are features.
The only real limitations are the Cloudflare free-tier limits in §9, and those are generous for this task.

### Previous version, for ideas only

- **Repo:** https://github.com/AzmainMahatab/pyflared (Python, MPL-2.0).
- **The user wants a better implementation, not a copy.** See §11 for what it did and what to improve.

---

## 2. Decisions made (and why)

| # | Decision | Why |
|---|---|---|
| D1 | **Stop bundling or downloading the `cloudflared` binary.** Implement the edge protocol natively. | Proven feasible live (§8). Avoids a 40+ MB Go binary per platform, subprocess management and log scraping. |
| D2 | **Language: Rust.** | See §2.1. |
| D3 | **Write our own port of the protocol, using `cloudflared` as the spec.** Don't depend on libcfd. | libcfd works (verified live), but it has **no LICENSE file**, one maintainer, and is pre-1.0. Use it as a *reference* only, unless its author adds a license. |
| D4 | **Get the fixed URL from a relay Worker in front of a quick tunnel** ("option A"). | Every piece is generally available and permanently free. Live-tested with HTTP, WebSocket, SSH and SFTP (§8). |
| D5 | **Rejected: Workers VPC.** | It is "free during open beta" (beta since 2025-09-25) with no post-beta pricing published. Precedent: Hyperdrive was beta-free, then **paid-only at GA**, and only gained a Free allowance a year later (April 2025). The user will not build on something whose free status may expire. |
| D6 | **Rejected: Worker → `<tunnel-uuid>.cfargotunnel.com` directly** ("option B"). | Live test: the edge returns `403 "error code: 1102"` over both http and https. The hostname resolves only to the private ULA address `fd10:aec2:5dae::`. It's a dead end. |
| D7 | **Rejected: compiling Go cloudflared to WASM.** | Mainline Go has no `wasip2` port (golang/go#65333, Backlog), and `wasip1` can't dial sockets. `wasmtime-py` itself ships a 22 MB native DLL. It gains nothing. |
| D8 | **Keep the relay Worker as a small JS module embedded in the Rust binary** (`include_str!`). | Rust/Wasm is feasible but adds build and packaging work without a measured runtime benefit. Startup and request CPU have separate limits; native pass-through appears possible through the SDK. See the [2026-10-05 review](rust-relay.md) before revisiting for substantial shared logic or Rust source consistency. |
| D9 | **Start with the HTTP/2 transport and add QUIC (quinn) next.** | HTTP/2 was proven by the pure-Python spike and is simpler. QUIC is cloudflared's default, and libcfd shows it works in Rust with quinn and rustls. UDP and ICMP routing would need QUIC datagrams, but they're out of scope. |

### 2.1 Why Rust

1. The SSH `ProxyCommand` runs **on every `ssh`, `scp` and `git` over SSH**. Its startup time is millisecond-scale in
   Rust, versus 100–300 ms or more for Python startup and imports.
2. **The helper must be installed on every client machine, and the connector on every server:** one static binary
   (musl, arm64, armv7, x86_64, Windows). "Install Python first" is a bad install experience for an SSH tool.
3. **stdin/stdout ⇄ WebSocket piping is awkward in Python on Windows,** because the Proactor event loop handles stdin
   pipes poorly. tokio handles it cleanly.
4. **QUIC is available** (quinn), which pure Python can't do.
5. **It's a long-running daemon:** small memory use, no GC, one artifact.
6. **The official Cloudflare Python SDK no longer matters.** The new design needs about 3 REST calls, and quick
   tunnels need none.

The cost is slower iteration and a full rewrite. That was accepted because feasibility risk is already retired.
`maturin` can still put the binary on PyPI later if wanted.

---

## 3. Architecture sketch

```
 client machine                         Cloudflare                                server machine
┌──────────────────┐   wss (HTTPS)   ┌───────────────────────┐   HTTP/2 or QUIC  ┌────────────────────────┐
│ ssh ──stdin/out──►│ ─────────────► │ relay Worker          │                   │ <tool> connector       │
│ <tool> proxy     │                 │ <name>.<sub>.workers  │  fetch(TARGET)    │  (native edge protocol)│
│ (ProxyCommand)   │                 │  .dev  ──────────────►│ quick tunnel ───► │  TCP-over-WS ─► sshd   │
└──────────────────┘                 │ TARGET=<x>.trycloud-  │ <x>.trycloudflare │  HTTP ─► localhost:N   │
                                     │   flare.com (binding) │      .com         └────────────────────────┘
                                     └───────────────────────┘
```

**Connector startup** (on every run, because the quick-tunnel hostname changes):
1. `POST https://api.trycloudflare.com/tunnel` returns the tunnel ID, secret, account tag and hostname.
2. Discover edge IPs, then connect and register over HTTP/2 or QUIC (§4).
3. **Wait until the quick hostname actually routes.** This took about 15–30 s in tests. Before that the relay
   answers the WebSocket upgrade with `bad handshake`, so poll a real request through; don't sleep a fixed time.
4. Re-upload the relay Worker with the new `TARGET` binding (§6). The public URL was serving the new target
   **3.5 s** after the re-upload.
5. Print the fixed URL.

**Client:** `ssh -o ProxyCommand="<tool> proxy %h" user@<name>.<sub>.workers.dev`. Writing the `~/.ssh/config`
entries for this is a good feature to carry over from pyflared.

---

## 4. Cloudflare Tunnel edge protocol: reverse-engineered reference

Source of truth: https://github.com/cloudflare/cloudflared (Apache-2.0), read at commit `4518a7e` (2026-09-22).
Our spike matched release 2026.9.1. The key files:

- `connection/protocol.go`, `connection/http2.go`, `connection/header.go`, `connection/control.go`
- `tunnelrpc/proto/tunnelrpc.capnp`, `tunnelrpc/proto/quic_metadata_protocol.capnp`
- `tunnelrpc/registration_client.go`, `tunnelrpc/pogs/*`
- `edgediscovery/allregions/discovery.go`, `edgediscovery/dial.go`
- `tlsconfig/cloudflare_ca.go`, `tlsconfig/origin_ca.go`
- `features/features.go`, `supervisor/tunnel.go`
- `ingress/origin_service.go`, `ingress/origin_proxy.go`, `carrier/`, `websocket/`
- `cmd/cloudflared/tunnel/quick_tunnel.go`

### 4.1 Edge discovery

- **SRV lookup:** `_v2-origintunneld._tcp.argotunnel.com` returns `region1.v2.argotunnel.com:7844` and
  `region2.v2.argotunnel.com:7844`, about 20 IPs in total (for example `198.41.192.x`).
- **Fallback when system DNS fails:** DNS-over-TLS to `1.1.1.1:853` (server name `cloudflare-dns.com`).
- **cloudflared's HA model:** it keeps **4 connections spread across the 2 regions** (connIndex 0–3) and rotates IPs
  on failure. libcfd only opens one, so do better.

### 4.2 TLS

- **Server name:** `h2.cftunnel.com` for HTTP/2, with no ALPN. For QUIC it's `quic.cftunnel.com` with ALPN
  `argotunnel`. Pre-flight probes use `probe.cftunnel.com`.
- **Root CAs:** the system pool **plus** the Cloudflare Origin CA roots embedded in `tlsconfig/cloudflare_ca.go`.
  The edge certificate is issued by "CloudFlare Origin SSL ECC Certificate Authority", with SAN `*.cftunnel.com`, so
  the embedded roots are required. There are 3 PEMs. A copy is at `scratch/spike/cloudflare_roots.pem` in the old
  pyflared checkout.
- **Observed:** TLS 1.3, `TLS_AES_128_GCM_SHA256`.
- **Post-quantum:** cloudflared prefers `X25519MLKEM768` for QUIC and HTTP/2 (TUN-10413). rustls supports it. The
  `postquantum` feature flag is optional.
- **QUIC sizing:** cloudflared uses an initial packet size of 1232 bytes (IPv4) or 1252 (IPv6), for WARP's 1280 MTU.

### 4.3 HTTP/2 transport: role inversion

- **The connector dials TLS out, but then acts as the HTTP/2 *server*.** The edge sends the client preface and opens
  the streams. `MaxConcurrentStreams` = `math.MaxUint32`.
- **Stream types** are chosen by request headers (`determineHTTP2Type`):

| Condition | Type |
|---|---|
| `Cf-Cloudflared-Proxy-Connection-Upgrade: update-configuration` | config push: JSON `{version, config}`, reply with JSON |
| `Cf-Cloudflared-Proxy-Connection-Upgrade: websocket` | WebSocket (also used for TCP-over-WS, see §7) |
| `Cf-Cloudflared-Proxy-Src` present | raw TCP stream (private-network/WARP routing); dest = `:authority`/Host |
| `Cf-Cloudflared-Proxy-Connection-Upgrade: control-stream` | **control stream** (Cap'n Proto RPC) |
| otherwise | plain HTTP request |

- **Response headers:** the `serialized_headers` feature requires all user headers to go in **one** header,
  `cf-cloudflared-response-headers`. The format is base64 **RawStd** (no padding) `name:value` pairs joined by `;`.
  - Exception: `content-length` is also sent as a real HTTP/2 header.
  - Control headers are filtered out of the serialized set: names starting with `:`, `cf-int-`, `cf-cloudflared-`
    or `cf-proxy-`. For WebSockets, `sec-websocket-accept`, `connection` and `upgrade` are kept.
  - Also send `cf-cloudflared-response-meta: {"src":"origin"}`. Errors produced by the connector itself use
    `{"src":"cloudflared"}` with status 502.
  - A status of 101 is sent as 200, because HTTP/2 has no 101.
- **Request headers** arrive as ordinary HTTP/2 headers.
- **The spike's serialized headers passed through to the public client intact** (`x-served-by` was verified).

### 4.4 Control stream and Cap'n Proto RPC

- On the control stream, reply with a `:status 200` header, then run a **Cap'n Proto RPC client** over the stream body,
  using the standard stream framing.
- **Sequence:**
  1. `Bootstrap(qid 0)`. The Return has `results.content`, a capability pointer, and a `capTable` entry of kind
     `senderHosted` (the spike got export id 0).
  2. `Call(qid 1)` targeting `importedCap = <export id>`, with interface
     **`RegistrationServer` = `0xf71695ec7fe85497`**, method `0 registerConnection`.
  3. Parameters: `(auth :TunnelAuth, tunnelId :Data[16], connIndex :UInt8, options :ConnectionOptions)`.
  4. The result is a `ConnectionResponse` union: either `error {cause, retryAfter ns, shouldRetry}` or
     `connectionDetails {uuid, locationName, tunnelIsRemotelyManaged}`.
  5. After each Return, send `Finish(qid)`.
  6. Method `1 unregisterConnection()` shuts down gracefully. Method `2 updateLocalConfiguration(config)` is only
     used for locally managed config on connIndex 0.
- **`ConnectionOptions`:**
  - `client: ClientInfo{clientId Data(16 random), features List(Text), version Text, arch Text}`
  - `originLocalIp Data`, `replaceExisting Bool`, `compressionQuality UInt8`, `numPreviousAttempts UInt8`
- **Default features:** `allow_remote_config`, `serialized_headers`, `support_datagram_v2`, `support_quic_eof`,
  `management_logs`. **Don't advertise datagram support unless it's implemented.** libcfd advertises it anyway.
- **The version string is not enforced as a cloudflared version.** Ours said `2026.9.1` and libcfd sends `0.2.0`;
  both registered fine.
- **Observed register reply** for a quick tunnel: `location dac02`, `remotely_managed: true`.

**Struct layouts** as offsets (byte offsets for data fields, bit offsets for bools), taken from the Go generated code
(`tunnelrpc.capnp.go` and go-capnproto2 `std/capnp/rpc/rpc.capnp.go` v2.18.x):

```
tunnelrpc:
  registerConnection_Params  data=1w ptr=3 : auth@p0, tunnelId@p1, connIndex u8@0, options@p2
  TunnelAuth                 data=0 ptr=2  : accountTag Text@p0, tunnelSecret Data@p1
  ConnectionOptions          data=1w ptr=2 : client@p0, originLocalIp@p1, replaceExisting bit0, compressionQuality u8@1, numPreviousAttempts u8@2
  ClientInfo                 data=0 ptr=4  : clientId@p0, features List(Text)@p1, version@p2, arch@p3
  registerConnection_Results data=0 ptr=1  : result@p0
  ConnectionResponse         data=1w ptr=1 : union tag u16@0 (0=error,1=connectionDetails), value@p0
  ConnectionError            data=2w ptr=1 : cause@p0, retryAfter i64@0, shouldRetry bit64
  ConnectionDetails          data=1w ptr=2 : uuid@p0, locationName@p1, tunnelIsRemotelyManaged bit0
rpc.capnp:
  Message    data=1w ptr=1 : tag u16@0 (call=2, return=3, finish=4, release=6, bootstrap=8, abort=1), body@p0
  Bootstrap  data=1w ptr=1 : questionId u32@0
  Call       data=3w ptr=3 : questionId u32@0, methodId u16@4, interfaceId u64@8, target@p0, params(Payload)@p1, sendResultsTo@p2
  MessageTarget data=1w ptr=1 : tag u16@4 (0=importedCap u32@0, 1=promisedAnswer@p0)
  Payload    data=0 ptr=2  : content@p0, capTable List(CapDescriptor)@p1
  CapDescriptor data=1w ptr=1: tag u16@0 (1=senderHosted id u32@4 ...)
  Return     data=2w ptr=1 : answerId u32@0, tag u16@6 (0=results,1=exception,...), body@p0
  Finish     data=1w ptr=0 : questionId u32@0
  Exception  data=1w ptr=1 : reason Text@p0, type u16@4
```

- **Recommendation:** in Rust, use the `capnp` crate to generate code from the vendored `.capnp` schemas.
  - **Don't use `capnp-rpc`:** libcfd notes its futures aren't `Send`.
  - Hand-roll the tiny RPC state machine (bootstrap, call, return, finish), the way libcfd's `rpc/` crate does.
  - Or hand-roll the whole codec: the Python spike did it in about 250 lines (`scratch/spike/capnp_mini.py`).

### 4.5 Gotchas found

- **GOAWAY after unregister:** after `unregisterConnection`, the edge sent GOAWAY code 0. Python's `h2` then treated
  the connection as CLOSED and rejected the in-flight Return frames. Make sure the Rust `h2` handling lets you finish
  reading streams that are still open after a GOAWAY, or treat GOAWAY as completing the unregister.
- **Negative DNS caching:** Windows caches failed lookups, so resolving a quick hostname too early sticks as NXDOMAIN.
  Resolve test and probe traffic via `1.1.1.1`, and don't touch the hostname until it's ready.

### 4.6 QUIC transport (for later)

- **Per-request streams** start with a Cap'n Proto `ConnectRequest` (see `quic_metadata_protocol.capnp`):
  `ConnectionType {http, websocket, tcp}`, destination, and metadata.
- **The control stream** is the first stream.
- **Datagrams** (v2 and v3) carry UDP and ICMP: out of scope.
- **libcfd has a working quinn implementation** to read (`src/edge/quic/quinn.rs`).

### 4.7 How often the protocol changes (measured)

- **Last year:** 26 releases between 2025.9.1 and 2026.9.1. Over that span there were **zero** Cap'n Proto schema
  changes, and the HTTP/2 wire code changed by 3 lines (`header.go`, the `cf-proxy-*` filter).
- **The registration RPC is unchanged since 2020** (TUN-3015, TUN-3085, TUN-3221).
- **Cloudflare supports only versions within one year of the latest release.**
  - It retired h2mux around 2023 (TUN-7252) and deprecated the legacy registration interfaces in 2024 (TUN-8423).
  - Expect roughly one meaningful protocol change every few years, plus ordinary dependency updates.
- **The 2027 deprecation of 32-bit Windows and Intel macOS builds is irrelevant to us.** It covers official
  binaries only; the edge doesn't care about client architecture.

---

## 5. Quick Tunnel API

- **Request:** `POST https://api.trycloudflare.com/tunnel` with `Content-Type: application/json` and an empty body.
  A body of `{"auth_mode":"otp"}` asks for the protected OTP mode, which is newer and optional (`quicktunnelauth/`).
- **Response:** `{success, errors[], result:{id, name, hostname, account_tag, secret(base64)}}`.
- **These credentials feed straight into `TunnelAuth`** (`accountTag`, `tunnelSecret` = base64-decoded `secret`), with
  `tunnelId` = `id` as 16 UUID bytes.
- **Documented limits:**
  - 200 requests in flight;
  - **no SSE**: responses are buffered, verified even without a Worker in the path;
  - no uptime guarantee; intended for testing and development;
  - not supported when a `config.yaml` exists in `~/.cloudflared`. That's cloudflared-only and doesn't apply to us.
- **In the spike, the edge also sent an `update-configuration` stream,** because quick tunnels report
  `remotely_managed: true`. Handle it: reply with JSON `{"lastAppliedVersion":…}`, or check what cloudflared returns.

---

## 6. Relay Worker (fixed URL): implementation

**Worker source (tested):**

```js
export default {
  async fetch(request, env) {
    const inbound = new URL(request.url);
    return fetch(new Request(new URL(inbound.pathname + inbound.search, env.TARGET), request));
  },
};
```

This passes WebSocket upgrades through, which SSH needs, and streams bodies natively (no measurable CPU).

**Still to add:**
- `X-Forwarded-Host`, and the real client IP from `cf-connecting-ip`. The origin currently sees the trycloudflare
  `Host` and the Worker's egress IP (`2a06:98c0:3600::103`).
- Rewriting `Location` headers.
- A friendly "tunnel offline" page when the upstream fetch fails.

**REST calls** (account token needs Workers Scripts:Edit):

- **Upload:** `PUT /accounts/{acct}/workers/scripts/{name}` as multipart.
  - Part `metadata`: `{"main_module":"worker.js","compatibility_date":"2026-09-01","bindings":[{"type":"plain_text","name":"TARGET","text":"https://x.trycloudflare.com"}]}`
  - Part `worker.js`, type `application/javascript+module`.
- **Enable the workers.dev route:** `POST /accounts/{acct}/workers/scripts/{name}/subdomain` with `{"enabled":true,"previews_enabled":false}`.
- **Account subdomain:** `GET /accounts/{acct}/workers/subdomain` returns `{"subdomain":"..."}`. The URL is `https://{name}.{subdomain}.workers.dev`.
- **Repointing** is just a re-upload with a new binding. The URL was serving the new target 3.5 s later.
- **Delete:** `DELETE /accounts/{acct}/workers/scripts/{name}?force=true`.
- **Token verify:** for account-owned (`cfat_…`) tokens, use `GET /accounts/{acct}/tokens/verify`.

Named tunnel REST calls, used only in the rejected option B test: `POST /accounts/{acct}/cfd_tunnel`
`{name, config_src:"cloudflare"}`, `PUT …/cfd_tunnel/{id}/configurations`, `GET …/{id}/token`,
`GET …/{id}/connections`, `DELETE …/{id}/connections`, `DELETE …/{id}`.

---

## 7. SSH over HTTPS mechanics

- **cloudflared's client side** (`cloudflared access ssh|tcp`, `carrier/`) opens a **WebSocket** to
  `https://<hostname>`. Each TCP chunk travels as a **WebSocket binary message**.
  - `Cf-Access-Token` is added only for Access-protected apps; we don't need it.
  - `Cf-Access-Jump-Destination` selects the target in bastion mode.
- **Connector side** (`ingress/origin_service.go` `tcpOverWSService`, `ingress/origin_proxy.go`,
  `websocket/connection.go`): a `tcp://`/`ssh://` ingress receives the edge's WebSocket stream. The connector completes
  the WebSocket handshake (`Sec-Websocket-Accept`) and **decodes the WebSocket frames itself**, piping the payload to
  the TCP origin.
  - So WebSocket framing runs end to end, from our client helper to our connector.
  - Since we write both ends, it may be possible to skip the framing after the upgrade. **That's unverified**, so
    keep the frames until tested.
- **Our client helper** is a WebSocket client (tokio-tungstenite or similar) bridging stdin/stdout ⇄ binary frames.
  It's used as `ProxyCommand`.
- **In tests, the connector was real cloudflared** with `tunnel --url tcp://127.0.0.1:PORT`, and the client was real
  `cloudflared access tcp`. The new tool replaces both.

---

## 8. Live test results (2026-09-23, from Bangladesh, Cloudflare location `dac02`/DAC)

| Test | Result |
|---|---|
| Pure-Python connector (stdlib ssl + h2 + hand-written capnp) → trycloudflare quick tunnel | **Registered first try**; a public GET was served by Python, and serialized headers passed through |
| libcfd (Rust, QUIC via quinn) quick-tunnel example | **Works**; release binary 4.97 MB |
| B: Worker → `<uuid>.cfargotunnel.com` | **403 error 1102**, a dead end |
| B2 (2026-09-24): every bypass variant (`test_b2_bypass.py`), with the origin recording hits | **0 origin hits.** fetch over https or http → 530 **1016**. `resolveOverride` via our own workers.dev host → 404 **1042**. Private v6 IP + `Host` → 403 **1003**. `connect()` TLS socket → cancelled (sockets to Cloudflare IPs are blocked by design). Conclusion: the edge only routes to a tunnel for hostnames proxied from a zone in the same account; Workers VPC is the only route without a zone. |
| A: relay → quick tunnel, HTTP | Works |
| A: WebSocket | Works (`echo:ping`) |
| A: SSE | Buffered (all events arrive at the end), **caused by the quick tunnel itself** (control run without a Worker gave the same result) |
| A: re-point to a new quick tunnel | Same URL served the new target **3.5 s** after re-upload |
| A: raw one-way TCP bulk | 300 MiB upload at about 2 MiB/s and 150 MiB download at about 3 MiB/s, no cutoff |
| A: raw **full-duplex saturating** echo | **Stalls through the Worker** (19 MiB up, 0 back), while direct through the quick tunnel it's fine (150 MiB each way). SSH is unaffected. |
| A: **real SSH + SFTP** (asyncssh server) | SSH login OK; **SFTP put 100 MiB at 3.3 MiB/s, get at 3.0 MiB/s, byte-identical** |
| Same SFTP test without the relay | 3.2 / 2.9 MiB/s, **so the relay costs nothing** |
| Idle SSH-like session through the relay | Survived a 130 s gap, then a 230 s gap (6 min total) |
| Workers Free 10 ms CPU limit | Never hit after 400+ MiB moved (the pass-through Worker runs almost no JavaScript) |
| New quick hostname readiness | About 15–30 s after "Registered tunnel connection" before it routes |

---

## 9. The real limitations (Cloudflare free tier and platform)

| Limit | Impact on SSH |
|---|---|
| Workers Free: 100k requests/day | Negligible: 1 SSH session = 1 request (SFTP inside it is free). For HTTP dev, each asset is a request. |
| Workers Free: 10 ms CPU per request | Not hit in testing (pass-through) |
| Quick tunnel: 200 requests in flight | About 200 concurrent sessions |
| Quick tunnel: no uptime guarantee, "testing and development" | Reconnect if a session drops |
| workers.dev subdomains can be renamed by Cloudflare "for any or no reason" | Rare |
| SSE buffered (quick tunnel) | HTTP dev servers that stream updates only |
| A saturating full-duplex raw TCP protocol stalls through the Worker | Not SSH or SFTP |

**Needs:** a free Cloudflare account and an API token with Workers Scripts:Edit, for the relay only. No domain.

---

### 8.1 Reusing quick-tunnel credentials (`test_c_quick_reuse.py`, 2026-09-24)

- The `{id, secret, account_tag}` returned by `POST api.trycloudflare.com/tunnel` can be saved and used to reconnect
  (`cloudflared tunnel run --credentials-file …`, or our own connector) under the **same hostname**.
- **Verified** after 60 s offline and after 10 min offline: serving again within about 2–7 s of reconnecting.
- **After 30 min offline the tunnel is gone:** register fails with `Unauthorized: Tunnel not found`, and DNS is NXDOMAIN.
  The garbage-collection cutoff is somewhere between 10 and 30 min, exact value unknown.
- **Implication:** the connector should persist its quick credentials and reuse them on restart or reconnect
  (a network blip or reboot keeps the same backend, with no Worker re-upload). If registration fails with
  "Tunnel not found", provision a new quick tunnel and re-point the Worker.

### 8.2 OTP-protected quick tunnels (`test_d_otp_probe.py`, 2026-09-24)

- **Shipped** in cloudflared 2026.9.3 as `--allowed-mail a@b.com,*@corp.com`; provisioning uses the body
  `{"auth_mode":"otp"}`.
- **Flow:**
  1. The connector 302-redirects to `https://login.trycloudflare.com/authorize?hostname=<quick>&state=<43 chars>`
     and sets the state cookie `__Secure-cloudflared-qt-auth-state-<state>` (Path=/.cloudflared/qt-auth/callback,
     SameSite=None, 600 s).
  2. The broker is **Cloudflare Access email one-time PIN** (redirects to
     `cf-cloudflare-quicktunnels.cloudflareaccess.com`).
  3. The broker POSTs a JWT back to `https://<quick>/.cloudflared/qt-auth/callback`.
  4. The **connector** verifies it: JWKS at `login.trycloudflare.com/.well-known/jwks.json`, iss
     `https://login.trycloudflare.com`, aud `cloudflared-quick-tunnel`, type `quick_tunnel_auth`, a
     callback_hostname that matches, state, and email against the allowlist. Then it sets a session cookie. The
     edge enforces nothing here.
- **Through the relay with stock cloudflared this will almost certainly break:** the state cookie lands on
  workers.dev while the callback goes to the trycloudflare host.
- **With our own connector it's likely fixable:** keep state server-side, accept the callback on the quick host,
  then redirect to workers.dev with a one-time ticket that the Worker turns into a cookie.
- **Unverified:** broker behaviour after a real login, and whether it serves any trycloudflare hostname. A full
  test needs a real email and the user entering the code.
- **Live login results** (2026-09-24, `test_d_otp_live.py`, real email, user entering the code):
  - **Direct link, normal window: works.** `callback_authorized` → `session_valid` → the origin was reached. The
    connector strips its auth cookies before forwarding, so the origin saw `cookies=[]`.
  - **Direct link, incognito window: fails.** `callback_rejected`, "0 authentication-state cookies": the
    `SameSite=None` state cookie isn't sent on the cross-site POST callback in the private window.
  - **Relay link (workers.dev), normal window: fails as predicted.** The state cookie was set on workers.dev, the
    callback went to the trycloudflare host with 0 state cookies, `callback_rejected`, and the connector
    redirected to login again.
  - **Conclusion:** stock OTP can't sit behind the relay. If we want email-OTP on the fixed URL, our connector must
    keep login state server-side and bridge back to workers.dev (see above), or the Worker must own authentication.
    Either way, also design for private-window cookie blocking.
- **Option A proven** (2026-09-25, `scratch/live/test_e_otp_bridge.py`, pure-Python connector, incognito window):
  email-OTP on the fixed workers.dev URL, through the relay, with no cloudflared involved.
  - The trace in order: `BEGIN` (302 to the broker, plus a `wp_pending_<state>` cookie on workers.dev) →
    `CALLBACK verified` (ES256 JWT via JWKS `broker-key-2026-08`; iss, aud, type, `callback_host`, state and email all
    checked) → `FINISH ok` (session cookie on workers.dev) → `AUTHENTICATED GET /bridge-test`.
  - **Three things are required:**
    1. **Keep login state server-side, in the connector.** The callback arrives on the trycloudflare host, which has
       no workers.dev cookies. This is also what makes it work in incognito.
    2. **Answer the callback with a 200 HTML page on the quick host** (meta-refresh or link to
       `https://<relay>/.auth/finish?ticket=…`), **not** a cross-site 302. With a 302 the browser sat on the broker's
       "Completing authentication…" page and never reached `/finish`. The likely cause is the broker's CSP
       `form-action` covering redirects (not confirmed).
    3. **Use one pending cookie per login attempt** (`wp_pending_<state>`), so reloads or parallel tabs don't clobber
       each other.
  - **Gotcha:** the JWKS endpoint returns **403 for `Python-urllib`'s default User-Agent**, so send a real UA.
  - **For production:** the relay must prove requests came through it. The spike uses an `x-relay-secret` header
    set from a Worker `secret_text` binding, and direct hits on the quick host (except the broker callback) get 403.
- **Product modes:** HTTP should be `public` by default and `email-otp` as an option. SSH is always reachable,
  since keys authenticate; an optional relay shared secret would keep scanners away.

### 9.1 Will trycloudflare stay free? (assessed 2026-09-24)

- **Why it probably will:**
  - It has run since 2021 (TUN-4521, "zoneless-tunnels-worker").
  - Cloudflare is still investing in it: an OTP-protected Quick Tunnel mode landed in cloudflared on
    2026-09-16/22 (TUN-10800 to TUN-10805).
  - It's their free on-ramp to paid Zero Trust.
- **Risk:** heavy abuse by malware campaigns, widely reported. The more likely future is *more restrictions*
  rather than removal: rate limits, required protection or OTP, interstitials, or tighter per-tunnel limits.
- **One benefit of the relay:** clients only talk to workers.dev, so networks that block `trycloudflare.com`
  don't affect them.
- **Mitigation:** keep the "Worker → backend" hop pluggable (quick tunnel today; Workers VPC if it gets a
  permanent Free tier).

## 10. Maintenance strategy

- **Vendor cloudflared's protocol files and generate code from the `.capnp` schemas.**
- **Watch for drift in CI:** track cloudflared releases (Renovate already did this in pyflared) and diff these paths
  between tags:
  - `tunnelrpc/proto/*.capnp`
  - `connection/{http2,header,protocol,quic_*}.go`
  - `features/features.go`
  - `edgediscovery/`
  - `tlsconfig/cloudflare_ca.go`

  Flag the release if anything changed; auto-accept if not (nearly every release last year).
- **Run a scheduled live edge test:** quick tunnel → relay → public request → SSH echo. This catches edge-side changes
  that never appear in cloudflared's source.
- **Watch the Cloudflare Tunnel changelog** for deprecations:
  https://developers.cloudflare.com/cloudflare-one/changelog/tunnel/

---

## 11. The previous version (pyflared) and what to improve

**Repo:** https://github.com/AzmainMahatab/pyflared.

**What it did** (Python ≥3.12, typer, rich, loguru, pydantic, sqlmodel+aiosqlite, tldextract, and the official
`cloudflare` SDK):

- `tunnel quick <port>` ran `cloudflared tunnel --no-autoupdate --url …` and **scraped cloudflared's log output** to
  find the URL and status (`binary/`, `log/intercept.py`).
- `tunnel mapped a.example.com=localhost:8000 …` created a named tunnel and DNS records through the SDK (needs your
  own domain), and ran `cloudflared tunnel run --token`.
- `tunnel cleanup` removed orphaned tunnels and stale DNS records.
- `ssh serve <host>` / `ssh connect user@host` / `ssh add|remove`:
  - wrapped `cloudflared access ssh --hostname %h` as the ProxyCommand;
  - upserted `~/.ssh/config`, including hardening Windows ACLs on the config file (`cli/ssh.py`).
- `token list|add|remove|nuke` stored Cloudflare API tokens locally in SQLite.
- Bundled `cloudflared` per platform through a hatch build hook (`hatch_build.py`, `cloudflared.version`), plus a
  Docker image.

**Plan for pyflared:** the user will archive it and point its README to the new project once that ships.
There's no migration or compatibility work.

**Do better:**
- No bundled binary, no subprocess, no log scraping. Use typed events from our own connector.
- Replace the DB and SDK weight with a few REST calls and a small config file.
- **The fixed free URL (relay) is the headline feature.** Named tunnels on your own domain are optional or later.
- Keep the good ideas: SSH config upsert with safe permissions, tag-based cleanup of our own resources, and
  token management (now a single account token).

---

## 12. Open questions and next steps

1. **Choose the project name and repo.** Move this file there.
2. Decide whether to carry over pyflared's **named-tunnel on your own domain** mode later, as a second
   public-URL option behind a common interface: `relay` (default), `quick` (raw trycloudflare), `zone`.
3. **Verify** how our connector should answer the `update-configuration` stream for quick tunnels.
4. **Verify** whether WebSocket framing can be skipped end to end, or must stay (§7).
5. **Implement a proper readiness check** instead of fixed sleeps (§3, step 3).
6. **Relay polish:** forward `X-Forwarded-Host` and the client IP, rewrite `Location`, add the offline page, and
   optionally a shared-secret check so only our client can use the SSH path.
7. **Rust implementation plan:**
   - edge discovery → TLS (rustls, with the Cloudflare roots) → HTTP/2 server role (`h2` crate) → capnp registration
     → HTTP and TCP-over-WS stream handling → 4 HA connections with backoff;
   - then QUIC (quinn);
   - then the client `proxy` subcommand;
   - then relay deploy.
8. **Licensing:** cloudflared is Apache-2.0, fine to read and port with attribution. libcfd has **no license**: read
   only, don't copy, unless its author adds one (https://github.com/apersomany/libcfd).

---

## 13. Artifacts and credentials

- **All test code lives in the old pyflared checkout, under `scratch/`.** That directory is git-ignored and local only.
  Copy it along if you want it.
  - `scratch/spike/`: pure-Python connector spike.
    - `quick_tunnel.py`: end-to-end quick tunnel.
    - `capnp_mini.py`: hand-written Cap'n Proto codec.
    - `probe_edge.py`: SRV lookup and TLS probe.
    - `cloudflare_roots.pem`.
  - `scratch/live/`: live Cloudflare tests.
    - `cf.py`: REST helper.
    - `harness.py`: origin, cloudflared runner, probes.
    - `test_b_cfargotunnel.py`, `test_a_relay.py`, `test_a_sse_control.py`, `test_a_ssh_like.py`, `test_a_bulk.py`,
      `test_a_duplex.py`, `test_a_duplex_direct.py`, `test_a_sftp.py`.
    - `99_list_leftovers.py [--delete]`: removes any `pyflared-test-*` resources.
    - `logs/`.
- **`scratch/token.txt` holds a live account API token plus R2 S3 credentials. Never copy it into a repo.** The user
  was advised to revoke the `claude` token after testing. Note that this token got a **403 on the Workers VPC
  directory API**.
- **All test resources were deleted** from the Cloudflare account. Verified with `99_list_leftovers.py`.

---

## 14. How the user likes to work (observed)

- Deep research before building. During feasibility spikes, code quality doesn't matter; the language and even the
  project name may change.
- Perpetual pre-release mindset: breaking changes are welcome, and there are no compatibility shims.
- Wants free and permanent solutions only. A beta that is "free for now" is a non-starter.
- Treats SSH over HTTPS as the product, not as a workaround.

---

## 15. Key external links

- **cloudflared:** https://github.com/cloudflare/cloudflared
- **libcfd:** https://github.com/apersomany/libcfd (reference only, no license)
- **Previous version:** https://github.com/AzmainMahatab/pyflared
- **Workers pricing:** https://developers.cloudflare.com/workers/platform/pricing/
- **Quick tunnel limits:** https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/trycloudflare/
- **Worker multipart upload metadata:** https://developers.cloudflare.com/workers/configuration/multipart-upload-metadata/
- **Workers VPC (rejected), with pricing:** https://developers.cloudflare.com/workers-vpc/ and https://developers.cloudflare.com/workers-vpc/platform/pricing/
- **Hyperdrive pricing (the beta-then-paid precedent):** https://developers.cloudflare.com/hyperdrive/platform/pricing/
- **Developer Platform terms (workers.dev renaming clause):** https://www.cloudflare.com/service-specific-terms-developer-platform/
- **Go `wasip2` status:** https://github.com/golang/go/issues/65333
- **workers-rs:** https://github.com/cloudflare/workers-rs

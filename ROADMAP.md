# Roadmap

## Goals

- Reach SSH, TCP and dev HTTP services over a fixed, free HTTPS URL on Cloudflare, without a domain or the `cloudflared` binary.
- Offer the same abilities as a library, so apps can embed them without running the CLI.

Pre-itemized build history (phases 0–8) lives in [completed phases](docs/roadmap/phases.md).

## Release readiness

- [x] R2 Lint and dry-run the workflows locally — actionlint passes on all four workflow files and the local gates pass [details](docs/roadmap/R2.md#r2-lint-and-dry-run-the-workflows-locally)
- [x] R3 Execute hosted CI, drift, live-edge and release matrices — CI is green on Linux/Windows/macOS, release archives build (static musl, verified checksums) and drift fails on a deliberate source difference [details](docs/roadmap/R3.md#r3-execute-hosted-ci-drift-live-edge-and-release-matrices)
- [x] R26 Review cloudflared upstream drift and advance baseline — inspect the upstream `cloudflared` changes since `059f86a`, adapt code or tests if needed, and update `CLOUDFLARED_BASELINE` so the weekly drift job passes [details](docs/roadmap/R26.md#r26-review-cloudflared-upstream-drift-and-advance-baseline)
- [x] R1 Choose a project license — a `LICENSE` file exists, README states it, and release archives include it [details](docs/roadmap/R1.md#r1-choose-a-project-license)
- [x] R28 Adopt trusted-repo baseline — MPL-2.0, LF line endings, cargo-deny with clean lockfile, Dependabot, release.yml with provenance/smoke scripts, and green hosted CI [details](docs/roadmap/R28.md#r28-adopt-trusted-repo-baseline)
- [x] R5 Publish v0.1.0 — remote configured, tag pushed, GitHub Release carries the archives and checksums produced by R3 [details](docs/roadmap/R5.md#r5-publish-v010)
- [x] R49 Publish v0.2.0 — the GitHub Release carries tested archives and checksums of everything since v0.1.0 [details](docs/roadmap/R49.md#r49-publish-v020)
- [x] R4 Install documentation — README has an Install section (release archive, `cargo install --git`) and upgrade/uninstall notes [details](docs/roadmap/R4.md#r4-install-documentation)

## Security and platform

- [x] R13 Security document — `SECURITY.md` states the threat model (relay proof, quick-host bypass, token scope, OTP limits) and how to report issues [details](docs/roadmap/R13.md#r13-security-document)
- [x] R14 Git for Windows OpenSSH — `ssh add` produces Include paths that MSYS OpenSSH (Git Bash's `ssh`) also reads, or refuses with a clear message [details](docs/roadmap/R14.md#r14-git-for-windows-openssh)
- [x] R12 Native Windows ACLs — replace the `whoami.exe`/`icacls.exe` subprocesses (resolved through `PATH`, run on every state save) with the Win32 security API through a maintained crate, with an identical resulting ACL [details](docs/roadmap/R12.md#r12-native-windows-acls)

## Features

- [x] R16 Status command — `flareway status` lists saved tunnels per account and name, the deployed host and whether a connector holds the lock, without network access [details](docs/roadmap/R16.md#r16-status-command)
- [x] R20 Shell completions and man page — generated from the clap definitions [details](docs/roadmap/R20.md#r20-shell-completions-and-man-page)
- [x] R21 IPv6 edge option — `--edge-ip-version 4|6` selects the edge IP family (`auto` split out as R25) [details](docs/roadmap/R21.md#r21-ipv6-edge-option)
- [x] R25 Automatic edge IP family — `--edge-ip-version auto` uses both families with a defined order and fallback, so dual-stack and IPv6-only hosts need no flag [details](docs/roadmap/R25.md#r25-automatic-edge-ip-family)
- [x] R17 Generic TCP forwarding — `serve --tcp NAME=ADDR` routes `/.flareway/tcp/NAME`, and a client `flareway forward` binds a local port to it (databases, RDP, VNC) [details](docs/roadmap/R17.md#r17-generic-tcp-forwarding)
- [x] R29 Scoped carrier tokens, public-key auth, revocation and audit logs — stateless signed capability tokens and client public-key proof-of-possession verified at the Worker, per-user revocation with live-session cancellation, and structured connector audit logs [details](docs/roadmap/R29.md#r29-scoped-carrier-tokens-public-key-auth-revocation-and-audit-logs)
- [x] R30 CLI Email OTP login for TCP and SSH — browser PKCE loopback login in `flareway forward` and `flareway proxy` reusing the Cloudflare Email OTP broker to mint short-lived signed carrier tokens [details](docs/roadmap/R30.md#r30-cli-email-otp-login-for-tcp-and-ssh)
- [x] R31 End-to-end encryption for generic TCP forwarding — optional Noise encryption inside the WebSocket stream between `flareway forward` and `flareway serve`, hiding plaintext TCP payloads from Cloudflare TLS termination [details](docs/roadmap/R31.md#r31-end-to-end-encryption-for-generic-tcp-forwarding)
- [x] R18 Multiple HTTP routes — path-prefix routes to several local HTTP origins on one tunnel [details](docs/roadmap/R18.md#r18-multiple-http-routes)
- [x] R19 Configuration file — an optional profile file reproduces `serve` options for services and long command lines [details](docs/roadmap/R19.md#r19-configuration-file)
- [x] R22 Health reporting — a local status endpoint or status file exposes connection count, protocol and readiness for monitoring [details](docs/roadmap/R22.md#r22-health-reporting)
- [x] R15 Background service — `flareway service install|uninstall` for a systemd user unit, a launchd agent and Windows, with restart on failure [details](docs/roadmap/R15.md#r15-background-service)
- [x] R34 HTTPS local origins and Host header override — `--http` / `--http-strip` and `[[http]]` accept `https://` origins (verified TLS by default, opt-in `no_tls_verify`, custom CA and SNI) and optional `Host` header override [details](docs/roadmap/R34.md#r34-https-local-origins-and-host-header-override)
- [x] R35 Unix domain socket HTTP origins — `--http` / `--http-strip` and `[[http]]` accept `unix:/path` (and `unix+tls:/path`) origins on Linux and macOS, with an explicit error on Windows [details](docs/roadmap/R35.md#r35-unix-domain-socket-http-origins)
- [x] R36 Protocol crate without IO — `flareway-protocol` holds the edge protocol for any host, builds for a target without an operating system in CI, and the native connector runs on it unchanged [details](docs/roadmap/R36.md#r36-protocol-crate-without-io)
- [x] R37 Selectable `ring` crypto backend feature — `flareway` and `flareway-edge` build and test with an opt-in `ring` feature (keeping `aws-lc-rs` default) for Android and embedded consumers [details](docs/roadmap/R37.md#r37-selectable-ring-crypto-backend-feature)
- [x] R38 In-process `AsyncRead + AsyncWrite` carrier stream — `CarrierConnection::into_io()` exposes plain and Noise NK encrypted carrier WebSockets in-process without binding a local TCP port [details](docs/roadmap/R38.md#r38-in-process-asyncread--asyncwrite-carrier-stream)
- [x] R39 Live `AccessPolicy` reload and Email OTP on the `flareway` facade — `TunnelHandle::update_access_policy` revokes active streams and redeploys the Worker, and `RelayTunnelBuilder` exposes Email OTP and PKCE login outside `flareway-cli` [details](docs/roadmap/R39.md#r39-live-accesspolicy-reload-and-email-otp-on-the-flareway-facade)
- [x] R40 Facade-level Worker cleanup and listing — `flareway` exposes ownership-checked Worker deletion and listing of `flareway`-tagged Workers directly on the library API [details](docs/roadmap/R40.md#r40-facade-level-worker-cleanup-and-listing)
- [x] R41 Injectable TLS client config for carrier and edge verification — `CarrierDialer` and `TcpForwarderBuilder` accept a caller-supplied `Arc<rustls::ClientConfig>` for Android and custom-CA hosts [details](docs/roadmap/R41.md#r41-injectable-tls-client-config-for-carrier-and-edge-verification)
- [x] R42 Leave Cloudflare's deprecated script listing — deployment, listing and cleanup find Workers and their tags without a deprecated API operation [details](docs/roadmap/R42.md#r42-leave-cloudflares-deprecated-script-listing)
- [x] R43 Servers and Email OTP login inside Android apps — edge discovery and certificate checks work without an Android `Context`, so an embedding app can serve tunnels and sign in by mail [details](docs/roadmap/R43.md#r43-servers-and-email-otp-login-inside-android-apps)
- [x] R44 Workers VPC Named Tunnel backend (`vpc`) & default `serve` backend — `serve` routes `workers.dev` through a permanent Cloudflare Named Tunnel via Workers VPC with zero `trycloudflare.com`, unbuffered SSE, instant reconnects, and becomes the default backend once verified while keeping `relay` selectable and as fallback [details](docs/roadmap/R44.md#r44-workers-vpc-named-tunnel-backend-vpc--default-serve-backend)
  - [x] R44a Live feasibility probe for Workers VPC + Named Tunnel — prove HTTP, unbuffered SSE, and WebSocket `101` SSH/TCP upgrades end to end through a Workers VPC binding to `flareway-edge` on a free Cloudflare account and record the exact API/permission contract [details](docs/roadmap/R44.md#r44a-live-feasibility-probe-for-workers-vpc--named-tunnel)
  - [x] R44b Workers VPC Named Tunnel backend & default `serve` selection — add `--backend auto|vpc|relay` with Named Tunnel deploy/cleanup and promote `vpc` to default when scopes allow, keeping `relay` as explicit choice and fallback [details](docs/roadmap/R44.md#r44b-workers-vpc-named-tunnel-backend--default-serve-selection)
- [~] R45 Built-in Password authentication for HTTP and CLI login — single-origin password-manager autofill form (plus optional HTTP Basic Auth for WebDAV) and CLI PKCE login working across `vpc`, `relay`, `zone`, and `quick` with zero external broker dependency, coexisting with Passkey and Email OTP [details](docs/roadmap/R45.md#r45-built-in-password-authentication-for-http-and-cli-login) ⏸ since 2026-12-26: a person confirms that a password manager saves and fills the login form
- [x] R46 Built-in Passkey (WebAuthn) authentication for fixed-origin tunnels — WebAuthn Passkey enrollment, revocation, and 1-tap biometric/password-manager browser & CLI login on fixed origins (`*.workers.dev` and custom domains), coexisting with Password and Email OTP [details](docs/roadmap/R46.md#r46-built-in-passkey-webauthn-authentication-for-fixed-origin-tunnels)
- [x] R47 Custom-domain Named Tunnel backend (`zone`) — route a user-owned Cloudflare DNS hostname directly to the connector via `R44`'s Named Tunnel and managed CNAME with no Worker hop or 100k/day Worker cap [details](docs/roadmap/R47.md#r47-custom-domain-named-tunnel-backend-zone)
- [x] R48 Durable Object WebSocket relay backend (`do-relay`) — outbound `wss://:443` relay on `*.workers.dev` for port-7844 firewalls and independent free-tier fallback needing neither `trycloudflare.com` nor Workers VPC [details](docs/roadmap/R48.md#r48-durable-object-websocket-relay-backend-do-relay)
  - [x] R48a SSH and TCP — `ssh`, `scp` and TCP forwards work through `serve --backend do-relay` with the same credentials and encryption as elsewhere, and copies of any size survive dropped connections [details](docs/roadmap/R48.md#r48a-ssh-and-tcp)
  - [x] R48b HTTP and sign-in — HTTP routes, WebSockets, server-sent events and password and passkey login work through `do-relay` [details](docs/roadmap/R48.md#r48b-http-and-sign-in)
  - [x] R48c Automatic choice — `--backend auto` serves over port 443 when port 7844 cannot be reached, and says so [details](docs/roadmap/R48.md#r48c-automatic-choice)
- [ ] R50 Gaps an embedding app meets — endpoints for the Worker and zone cleanup calls, a list of `zone` tunnels and records, `tunnel` in every audit event, withdrawing a passkey invitation, telling which backend `auto` chose, a grace period that can be set, and ending a connection when its token ends [details](docs/roadmap/R50.md#r50-gaps-an-embedding-app-meets)
- [x] R51 Scripts in TypeScript — the relay Worker, the passkey page's script, their tests and the probe Workers are type-checked TypeScript, and Rust builds still need no Bun [details](docs/roadmap/R51.md#r51-scripts-in-typescript)

## Reliability

- [x] R6 Retry initial edge discovery — a transient DNS/network failure at startup retries with backoff instead of exiting [details](docs/roadmap/R6.md#r6-retry-initial-edge-discovery)
- [x] R7 Retry transient provisioning and API failures — quick-tunnel provisioning and Cloudflare API 5xx/transport errors retry with bounded backoff; 4xx refusals stay fatal [details](docs/roadmap/R7.md#r7-retry-transient-provisioning-and-api-failures)
- [x] R9 Reconnect jitter — match `github.com/cloudflare/backoff`'s jitter distribution in `tunnel::retry_delay` so HA connections and connectors do not reconnect in lockstep [details](docs/roadmap/R9.md#r9-reconnect-jitter)
- [x] R27 Rotate edge address on EDUPCONN registration refusal — treat the edge's `EDUPCONN` response as a retryable address-rotation error rather than a terminal refusal [details](docs/roadmap/R27.md#r27-rotate-edge-address-on-edupconn-registration-refusal)
- [x] R11 Measure QUIC against HTTP/2 — throughput/CPU numbers and a UDP packet-drop fallback test recorded in ADR 010 [details](docs/roadmap/R11.md#r11-measure-quic-against-http2)
- [x] R32 DNS-over-TLS SRV fallback — `flareway-edge::discovery` falls back to DNS-over-TLS (`1.1.1.1:853`, `cloudflare-dns.com`) when the OS resolver fails to resolve `_v2-origintunneld._tcp.argotunnel.com` [details](docs/roadmap/R32.md#r32-dns-over-tls-srv-fallback)
- [x] R33 QUIC zero-copy streaming, UDP port reuse and fallback guard — zero-copy `RecvStream::read_chunk` in `QuicBody`, per-`conn_index` UDP port reuse across reconnects, `1232`/`1252` initial MTU, and an active-QUIC guard so one transient dial error does not downgrade a healthy QUIC tunnel [details](docs/roadmap/R33.md#r33-quic-zero-copy-streaming-udp-port-reuse-and-fallback-guard)
- [x] R10 Linux and macOS runtime verification — live `serve`/`quick`/`proxy`, SSH aliases and QUIC run on both platforms [details](docs/roadmap/R10.md#r10-linux-and-macos-runtime-verification)
- [?] R8 Resolve the relay 502 colo anomaly — reproduce with `x-flareway-offline-reason`, then fix or document the cause [details](docs/roadmap/R8.md#r8-resolve-the-relay-502-colo-anomaly)

## Documentation

- [x] R23 Separate user and contributor docs — README keeps install and usage; verification moves to `docs/TESTING.md`, plus `CONTRIBUTING.md` and `CHANGELOG.md` [details](docs/roadmap/R23.md#r23-separate-user-and-contributor-docs)
- [x] R24 Troubleshooting guide — `docs/TROUBLESHOOTING.md` covers missing `workers.dev` subdomain, token permissions, blocked UDP 7844, held state lock, startup 530s and offline-page reasons [details](docs/roadmap/R24.md#r24-troubleshooting-guide)

## Side quests

- [x] S1 Duplicate CI runs — `ci.yml` triggers on pushes to every branch and on `pull_request`, running PR branch matrices twice [details](docs/roadmap/S1.md#s1-duplicate-ci-runs)
- [x] S2 CLI test depends on which `ssh` is first on `PATH` — `managed_profiles_work_with_real_openssh_and_restore_personal_config` fails under Git Bash MSYS OpenSSH and passes with Windows OpenSSH [details](docs/roadmap/S2.md#s2-cli-test-depends-on-which-ssh-is-first-on-path)
- [x] S3 Long lines inside `tokio::select!` — rustfmt skips macro bodies; `connection.rs:136-138` and `quic_connection.rs:152,167` exceed 120 columns [details](docs/roadmap/S3.md#s3-long-lines-inside-tokioselect)
- [x] S4 Token maps keyed by raw secrets — `flow.rs` keys pending, ticket and session maps by a SHA-256 digest with constant-time `Secret` equality instead of `BTreeMap<Secret, _>` [details](docs/roadmap/S4.md#s4-token-maps-keyed-by-raw-secrets)
- [x] S5 Readiness probe rebuilds its HTTP client — `ready.rs` builds a new `reqwest::Client` (TLS roots included) every 2 s probe [details](docs/roadmap/S5.md#s5-readiness-probe-rebuilds-its-http-client)
- [x] S6 Cloudflare's login identity expires within seconds — symmetric 30 s broker clock skew and full 4 h local sessions/tokens decouple Email OTP from Cloudflare's ~5 s `identity_exp` (`cloudflare/cloudflared#1752`) [details](docs/roadmap/S6.md#s6-cloudflares-login-identity-expires-within-seconds)
- [x] S7 Relay test timed out once on Windows ARM — `a_fresh_tunnel_refused_after_connecting_is_replaced` reached its 20 s limit in one CI run [details](docs/roadmap/S7.md#s7-relay-test-timed-out-once-on-windows-arm)

## Library candidates

None yet.

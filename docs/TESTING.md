# Testing

The ordinary suite needs no network or account. Run it before every commit:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p flareway --no-default-features --features aws-lc-rs --all-targets -- -D warnings
cargo clippy --locked -p flareway-auth -p flareway-edge -p flareway-relay -p flareway --no-default-features --features flareway/ring,flareway/relay --all-targets -- -D warnings
cargo test --locked --workspace
cargo test --locked -p flareway --no-default-features --features aws-lc-rs
cargo test --locked -p flareway-auth -p flareway-edge -p flareway-relay -p flareway --no-default-features --features flareway/ring,flareway/relay
cargo build --locked -p flareway-protocol --target wasm32-unknown-unknown
bun install --frozen-lockfile
bun run verify
```

`bun run verify` lints, checks the format and the types, and tests the Worker. After a change to an embedded script, run
`bun run bundle` first; the Rust crates and the tests use the bundle ([ADR 023](adr/023-typescript-with-committed-bundles.md)).

On Windows, the Rust CLI suite works from both PowerShell (Windows OpenSSH) and Git Bash (MSYS OpenSSH); `tests/cli.rs`
discovers and verifies every installed Windows OpenSSH and Git for Windows MSYS OpenSSH client alongside `ssh` on `PATH`.

## Real-network tests

These tests are ignored by the ordinary suite and use Cloudflare's real edge.

An opt-in test provisions an account-free quick tunnel, waits for all four registrations, gracefully unregisters
all four connections, then repeats with the same credentials:

```sh
cargo test -p flareway-edge --test live_edge -- --ignored --exact live_graceful_shutdown_and_credential_reuse
cargo test -p flareway-edge --test live_edge -- --ignored --exact live_quic_graceful_shutdown_and_credential_reuse
cargo test -p flareway-edge --lib -- --ignored --exact tunnel::tests::live_auto_fallback_after_quic_handshake_rejection
cargo test -p flareway-edge --lib -- --ignored --exact tunnel::tests::live_auto_fallback_after_udp_packet_drop
```

These tests use Cloudflare's real edge. The ALPN fallback test deliberately offers an incompatible QUIC ALPN; the UDP
packet-drop test silently discards all QUIC Initial UDP datagrams locally while forwarding TCP on the same address to
the real edge, requiring an automatic HTTP/2 registration and unregister after the QUIC timeout. They remain ignored by
the ordinary suite.

To reproduce the QUIC vs HTTP/2 comparative throughput and connector CPU benchmark recorded in
[ADR 010](adr/010-quic-first-transport.md) against account-free quick tunnels, build a release binary and run:

```sh
cargo build --release --locked --bin flareway
uv run tools/bench_transport.py --rounds 3
```

An account-level recovery test starts isolated HTTP and SSH servers, creates one uniquely named
`flareway-test-` Worker, checks saved-credential reuse without another deployment, injects an unused tunnel UUID
to obtain a real permanent edge refusal, and checks replacement at the same fixed URL. Each session verifies
HTTP, an SSH command and a byte-identical 64 KiB SFTP roundtrip through the actual `flareway proxy` binary.
It also invokes OpenSSH through a generated alias using a proxy executable with spaces and a percent sign in
its path, then verifies alias removal restores the original config. Cleanup checks cover an active state lock,
an intentionally untagged disposable Worker, token-file authentication, deletion and repeated deletion.

```sh
uv run tools/live_relay.py --quick --protocol quic
uv run tools/live_relay.py --token-file PATH_TO_TOKEN_FILE
uv run tools/live_relay.py --token-file PATH_TO_TOKEN_FILE --protocol quic
uv run tools/live_relay.py --from-env --protocol quic
```

The token file is kept locally outside version control and must contain `Account ID` and `Your API Token` labels,
each followed by its value. Credentials
are passed in the test process's environment. The test uses temporary state and origins, deletes its exact
Worker after success or a reported test failure, and verifies deletion. Logs default to a
`flareway-live-relay` directory under the system temp directory (override with `--log-dir`); an abrupt process
termination can leave the Worker named in those logs for manual
cleanup. This test requires explicit account authorization and remains ignored by the ordinary suite.

The authentication variant verifies public → SSH-secret → OTP → public mode on the same URL, rejects
missing/wrong SSH secrets and direct quick-host access, and checks real SSH/SFTP and generated OpenSSH aliases
in each mode. Cloudflare's settings API must confirm the encrypted bindings disappear when protection is disabled:

```sh
uv run tools/live_relay.py --token-file PATH_TO_TOKEN_FILE --auth
```

It sends no email. Signature, claim, cookie, browser-binding, replay and expiry tests run automatically in the
ordinary Rust suite; relay gates also run in the vendor's `workerd` runtime through Miniflare. The test package
pins a current stable `workerd` because stable Miniflare bundles a binary older than the deployment compatibility date.

The controller accepts `--protocol auto|quic|http2` and `--backend auto|vpc|relay`. In public HTTP modes it also checks byte-identical 2 MiB
fixed-length and chunked uploads/responses, HEAD semantics, and text/binary application WebSockets.

### Workers VPC

`tools/probes/vpc` measures the `vpc` backend's parts. Each script creates its own `flareway-test-` resources and deletes
them:

```sh
cargo build --example serve_token -p flareway-edge
uv run tools/probes/vpc/feasibility.py --token-file PATH_TO_TOKEN_FILE --serve-token target/debug/examples/serve_token
uv run tools/probes/vpc/noise_forward.py --token-file PATH_TO_TOKEN_FILE --flareway target/debug/flareway
```

The first checks what a binding carries (`--cloudflared PATH` instead of `--serve-token` compares with `cloudflared`), the
second sends 32 MiB both ways through an encrypted TCP route.

### Password login

`tools/live_password.py` signs in on `quick`, `vpc` and `relay`: the browser form, HTTP Basic, `flareway login` with a TCP
route, and signing out. It creates its own `flareway-test-` Workers and deletes them:

```sh
uv run tools/live_password.py --token-file PATH_TO_TOKEN_FILE --flareway target/debug/flareway
```

### Passkey login

`tools/live_passkey.py` needs an installed Chrome, which it runs headless with a virtual authenticator. On `vpc` and
`relay` it opens an invitation, adds a passkey, signs in from the browser and with `flareway login`, then revokes the passkey
during an open TCP stream. `--screenshots DIRECTORY` keeps pictures of the pages:

```sh
uv run tools/live_passkey.py --token-file PATH_TO_TOKEN_FILE --flareway target/debug/flareway
```

### Your own domain

The `zone` backend needs a domain on Cloudflare DNS and a token with Cloudflare Tunnel: Edit, Zone: Read and DNS: Edit.
`tools/live_zone.py` checks the DNS record, server-sent events, the shared secret, a restart, a changed hostname, a record that
it must not touch, and cleanup. It uses random `flareway-test-` names only, and fails if the zone's records are not the same
afterwards. The two login checks above take `--domain` as well:

```sh
uv run tools/live_zone.py --token-file PATH_TO_TOKEN_FILE --flareway target/debug/flareway --domain example.com
uv run tools/live_password.py --token-file PATH_TO_TOKEN_FILE --flareway target/debug/flareway --domain example.com
uv run tools/live_passkey.py --token-file PATH_TO_TOKEN_FILE --flareway target/debug/flareway --domain example.com
```

### Over port 443

`tools/live_do_relay.py` loads a page of 300 files, large transfers, events, a WebSocket and uploads that the app
never reads through the `do-relay` backend, and then copies a file each way with `scp`. Meanwhile it kills
the Durable Object, as an eviction does, which closes the connections of both ends. It also checks keys, a restart and
cleanup. `--mib` sets the size of a copy, which counts against the account's daily limits:

```sh
uv run tools/live_do_relay.py --token-file PATH_TO_TOKEN_FILE --flareway target/debug/flareway
```

`tools/live_blocked_port.py` checks what `--backend auto` does on a network that drops everything sent to Cloudflare's tunnel edge. It
runs on Linux as root and changes routes for the whole machine meanwhile, so use a virtual machine or WSL:

```sh
sudo python3 tools/live_blocked_port.py --token-file PATH_TO_TOKEN_FILE --flareway target/debug/flareway
```

### Android

`tools/probes/android` is an app without Java code, so nothing in it can give the library a `Context`. It serves a quick
and a fixed tunnel, proxies an HTTPS origin, signs in and deletes its own `flareway-test-` Worker, while the script checks
the public URLs from this machine. It needs the Android SDK and NDK, `cargo-ndk`, `JAVA_HOME` and a running x86_64
emulator:

```sh
uv run tools/probes/android/run.py --token-file PATH_TO_TOKEN_FILE
```

It sends no email: it answers the login with an invented code, which the relay must refuse. To sign in for real, add
`--email YOUR_AUTHORIZED_EMAIL`, open the printed address on the same machine and enter the emailed code.

### Broker login

For the real broker login, add `--browser-email YOUR_AUTHORIZED_EMAIL`. Once the fixture is ready,
`browser-login.json` in its log directory contains the test URL. Open it in a browser, enter the email code, and
leave the browser at the returned test page. The fixture waits up to eight minutes for that authenticated origin
request, then unregisters and deletes its Worker. Fully unattended broker testing additionally requires an
authorized inbox reader; a disposable address by itself does not remove that requirement.

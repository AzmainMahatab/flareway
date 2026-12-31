# Contributing

## Setup

- Rust: `rust-toolchain.toml` pins the compiler, rustfmt and Clippy; rustup installs them on first use.
- Bun bundles, checks and tests the TypeScript: the relay Worker (`crates/flareway-relay/src/*.ts`), the passkey page's script
  (`crates/flareway-edge/src/service/passkey.ts`) and the probe Workers. The bundles are committed, so Rust builds do not need
  Bun ([ADR 023](docs/adr/023-typescript-with-committed-bundles.md)).
- OpenSSH is needed by the SSH alias tests (on Windows, the CLI suite exercises `ssh` on `PATH` alongside built-in Windows OpenSSH and Git for Windows MSYS OpenSSH; see [docs/TESTING.md](docs/TESTING.md)).
- `uv` runs the Python live-test driver in `tools/`.

## Before committing

Run the ordinary gates in [docs/TESTING.md](docs/TESTING.md): rustfmt, Clippy with warnings denied, the Rust
workspace tests and `bun run verify`. Real-network and account-level tests are opt-in; run the ones a change can
affect (for example the live edge tests after touching `flareway-edge`) and say which ones ran.

## Conventions

- Workspace lints deny `unsafe` (`#![forbid(unsafe_code)]` on `flareway`, `flareway-auth`, `flareway-edge`, `flareway-protocol` and `flareway-relay`, with `#[allow(unsafe_code)]` isolated to Windows ACL FFI in `crates/flareway-cli/src/platform/windows_acl.rs`) and deny `unwrap`; `expect` states the invariant it relies on.
- `flareway-protocol` does no IO and reads no clock, random source or environment; its `clippy.toml` and the wasm build
  in CI hold it to that ([ADR 015](docs/adr/015-protocol-crate-without-io.md)).
- Errors are typed in libraries (`thiserror`) and carry context in the binary (`anyhow`).
- Diagnostics go through `tracing`; stdout carries only data output (URL announcements, the proxy's SSH stream,
  generated completions and manual page).
- Comments explain non-obvious decisions with `Why:`, `Intention:` or `Ex:`; thresholds are named constants with
  the evidence behind them.
- One logical change per commit, with a message that describes the change.

## Documentation

Update the documents a change affects in the same commit:

| Document | Holds |
|---|---|
| [README.md](README.md) | Install and usage |
| [FEATURES.md](FEATURES.md) | What works today |
| [SPEC.md](SPEC.md) | Exact command, wire and state contracts |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Crates, modules and concurrency model |
| [docs/adr/](docs/adr/) | Architectural decisions and their evidence |
| [ROADMAP.md](ROADMAP.md) & [docs/roadmap/](docs/roadmap/) | One-line work items and their detailed notes and verification |
| [CHANGELOG.md](CHANGELOG.md) | User-visible changes per release |

## Protocol changes

The edge contract follows a reviewed cloudflared revision (SPEC, "Wire contract with the edge"). The weekly drift
workflow fails when the watched cloudflared sources change; review the diff, adapt code and tests if needed, then
advance the baseline in `.github/workflows/upstream-drift.yml` with the evidence in the commit message.

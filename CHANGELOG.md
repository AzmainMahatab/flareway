# Changelog

User-visible changes, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

First release candidate (0.1.0).

### Added

- Native Cloudflare Tunnel connector (QUIC first with HTTP/2 fallback) without `cloudflared`.
- `flareway serve`: a fixed `https://NAME.<account>.workers.dev` URL through a relay Worker, with saved-credential
  reuse, automatic replacement of expired tunnels and an offline page.
- `flareway quick`: an account-free temporary `trycloudflare.com` URL.
- `flareway proxy` and `flareway ssh add|remove`: SSH, SFTP and Git over the HTTPS carrier, with managed aliases.
- Optional email OTP for HTTP and an SSH shared secret at the relay.
- `flareway cleanup`: removes an owned relay Worker and its saved state.
- `--protocol auto|quic|http2` and `--edge-ip-version 4|6`.
- `flareway completions SHELL`, `flareway man` and `flareway status`.
- Retries for edge discovery at startup and for transient Cloudflare API and provisioning failures; reconnect
  delays use full jitter.

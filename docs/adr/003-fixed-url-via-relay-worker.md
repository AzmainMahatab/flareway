# ADR 003: A fixed URL from a workers.dev relay in front of a quick tunnel

**Status:** accepted (2026-09-30). Amended by [ADR 018](018-workers-vpc-backend.md), which adds Workers VPC as a second
backend; this one remains.

## Context

- The goal is a stable URL with no owned domain, using only permanently free services.
- Quick tunnel hostnames change on every provisioning.
- The alternatives were tested live (feasibility §8, §9.1):
  - **Workers VPC** is "free during beta" and has no published post-beta pricing. Rejected.
  - **A Worker calling `<uuid>.cfargotunnel.com`** fails every way it was tried: errors 1102, 1016, 1042 and 1003,
    and sockets to Cloudflare IPs are blocked.

## Decision

- A pass-through Worker on `<name>.<account-subdomain>.workers.dev` forwards everything to the current quick-tunnel
  hostname, which it gets from a `TARGET` binding.
- The connector re-uploads the Worker whenever the hostname changes. In testing, the new target was live 3.5 s after
  the upload.
- The "Worker → backend" hop stays pluggable, so a permanently free successor can replace quick tunnels.

## Consequences

- **Verified live:** HTTP, WebSocket, SSH, and 100 MiB SFTP at the same speed as with no relay.
- **Limits:**
  - SSE is buffered, because the quick tunnel itself buffers it.
  - A saturating full-duplex raw TCP stream stalls through the Worker. SSH isn't affected.
  - Workers Free allows 100k requests a day.

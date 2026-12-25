# ADR 021: A hostname in the user's own domain, without a Worker

**Status:** accepted (2026-12-26). Adds a third backend to the two of [ADR 018](018-workers-vpc-backend.md).

## Context

- The `vpc` and `relay` backends need a relay Worker, because a `workers.dev` address can lead only to a Worker. The free
  plan allows 100,000 Worker requests per day.
- Someone whose domain is on Cloudflare DNS needs no Worker: a proxied `CNAME` record to `<tunnel>.cfargotunnel.com` sends
  requests from Cloudflare's edge straight to a permanent tunnel.
- The Worker also checks shared secrets, tokens and signed proofs on SSH and TCP routes. Without it, nothing in front of
  the connector does.

## Decision

- `--backend zone --hostname app.example.com` serves at that name. The hostname alone implies the backend. `auto` never
  chooses it, since it cannot guess a name.
- The tunnel is the same `flareway-<name>` that the `vpc` backend uses, so switching between the two keeps it.
- flareway finds the zone by asking for the hostname and then each parent domain, and creates one proxied `CNAME` record.
- The record's comment, `Managed by flareway (<name>)`, marks it as flareway's. Any other `A`, `AAAA` or `CNAME` record at
  the hostname stops `serve` with an error, and `cleanup` leaves it alone. Comments are used because record tags need a
  paid plan.
- The hostname is saved before its record is made. A new hostname, or another backend, deletes the former record first.
- The connector makes the checks of the Worker itself: exactly one credential, the shared secret of the route, a token, or
  a signed proof that is accepted once.
- Email login is refused, for the reason given in ADR 018. Passwords and passkeys work.
- Ingress rules stay local. The tunnel has none at Cloudflare.

Rejected: a Worker route on the user's domain. It would keep the daily request limit and the extra hop.

## Consequences

- The token needs `Cloudflare Tunnel: Edit`, and `Zone: Read` and `DNS: Edit` for the domain, but no access to Workers.
- While the connector is stopped, visitors see Cloudflare's own error page instead of flareway's offline page.
- The log of used proofs belongs to the running connector. A restart empties it, so a captured proof could be used again
  until its 30-second window ends.
- Cloudflare's free certificate covers `example.com` and `*.example.com`, but not `a.b.example.com`.
- Passkeys belong to a hostname. Moving to another one means adding them again.
- A Worker that an earlier run deployed under the same name stays until `cleanup`.

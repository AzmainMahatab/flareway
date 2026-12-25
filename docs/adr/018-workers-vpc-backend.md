# ADR 018: A permanent tunnel behind the relay Worker, through Workers VPC

**Status:** accepted (2026-12-25). Amends [ADR 003](003-fixed-url-via-relay-worker.md), whose quick-tunnel relay stays
as the `relay` backend.

## Context

- The relay forwards to a quick tunnel. Its hostname is random, takes 15–30 s to resolve and expires, each new one needs
  a Worker upload, and the quick tunnel service buffers server-sent events.
- ADR 003 rejected Workers VPC because it is free only during its beta and has no published price for afterwards. That
  reason holds only while Workers VPC would be the sole way to serve a fixed URL.
- [The live measurements](../research/workers-vpc.md) show that a `workers.dev` Worker on a free account reaches a
  permanent tunnel through a Workers VPC binding, with unbuffered events and with data flowing both ways at once.
- Workers VPC traffic arrives at a connector as TCP streams of the account's private network that carry plain HTTP/1.1,
  not as the requests that a public hostname produces.

## Decision

- `serve` has two backends, chosen with `--backend auto|vpc|relay`:
  - `vpc` binds the Worker to a permanent tunnel of the account.
  - `relay` forwards to a quick tunnel, as before.
  - `auto`, the default, is `vpc` where the token allows it, and otherwise `relay` with a warning that says why.
- The Worker is bound to the tunnel itself (`vpc_network` with a `tunnel_id`), not to a VPC Service. A VPC Service adds a
  second resource to create, find and delete, and all it adds is a fixed address, which this connector ignores.
- The connector answers every private-network stream from its own ingress, whatever address the stream names. It never
  dials that address, so a binding or a WARP client can reach only what the user exposed.
- The tunnel is named `flareway-<worker>`. The name marks it as flareway's and lets `cleanup` find it without saved
  state. A tunnel of that name whose secret is not saved is deleted and created again.
- When the edge refuses a saved permanent tunnel, the connector creates a new one, unless another tunnel of that name
  exists by then. That one belongs to another connector, so this one stops with an error instead of taking it back.
- Email login uses the `relay` backend. The login broker sends browsers back to a `trycloudflare.com` host, which a
  permanent tunnel does not have. `auto` chooses `relay` then, and an explicit `vpc` is refused.

Rejected: dropping the quick-tunnel relay. It needs only `Workers Scripts: Edit`, it depends on no beta, and email login
needs it.

## Consequences

- A restart reconnects the same tunnel without a Worker upload.
- The `vpc` backend needs two more token permissions: `Cloudflare Tunnel: Edit` and `Connectivity Directory: Admin`.
- If Cloudflare starts charging for Workers VPC, `--backend relay` is the free way back, and `auto` has to change.
- While the connector is stopped, the first request can wait about 5 s before the Worker shows its offline page.
- An origin sees the fixed host in `Host`. On the `relay` backend it sees the quick tunnel's.
- Starting the same name from a second machine takes the URL over, and the first machine's connector stops.

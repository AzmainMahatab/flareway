# Workers VPC in front of a permanent tunnel

> Measured on 2026-12-25 on a free Cloudflare account, from one client, one run for each connector and transport.
> Reproduce with `tools/probes/vpc/feasibility.py`. The decision is [ADR 018](../adr/018-workers-vpc-backend.md).

A Worker on `workers.dev` reaches a permanent (named) tunnel through a Workers VPC binding, with everything that flareway
sends: HTTP, server-sent events, WebSockets and bulk data both ways. No owned domain and no `trycloudflare.com` hostname
are involved.

## Measurements

| # | Measurement | cloudflared 2026.9.3, QUIC | cloudflared 2026.9.3, HTTP/2 | flareway, QUIC | flareway, HTTP/2 |
|---|---|---|---|---|---|
| 1 | First answer after the connector starts, new Worker | 2.0 s | 2.2 s | 12.8 s | 17.6 s |
| 2 | First answer after a connector restart, same Worker | 2.3 s | 2.3 s | 2.3 s | 1.2 s |
| 3 | Six events sent 1 s apart arrive | 1.0 s apart | 1.0 s apart | 1.0 s apart | 1.0 s apart |
| 4 | 32 MiB `POST` echoed, identical | 3.5–3.6 MiB/s | 3.8 MiB/s | 2.9–3.2 MiB/s | 3.8 MiB/s |
| 5 | 32 MiB each way at once over one WebSocket | 2.3–2.4 MiB/s | 2.3 MiB/s | 2.1–2.4 MiB/s | 2.3–2.4 MiB/s |

- Ranges cover the two binding types below, which behaved alike.
- The finished `vpc` backend sent 32 MiB each way at once through a Noise-encrypted TCP route at 2.0–2.2 MiB/s
  (`tools/probes/vpc/noise_forward.py`).
- The first start (row 1) was slower in both flareway runs. One run each does not separate the connector from the time
  Cloudflare takes to publish a new Worker and tunnel. The restarts (row 2) show no difference between connectors.
- In the cloudflared HTTP/2 run, the first plain request got an answer that was not the origin's JSON. The run did not
  keep that answer's body, so its cause is unknown. The flareway runs did not show it.

## Bindings

Both bindings give the Worker an object with `fetch`:

| # | Binding | Payload in the Worker's metadata | Address |
|---|---|---|---|
| 6 | VPC Service | `{"type": "vpc_service", "name": …, "service_id": …}` | fixed in the service |
| 7 | VPC Network | `{"type": "vpc_network", "name": …, "tunnel_id": …}` | taken from the URL given to `fetch` |

flareway uses the network binding, which needs no resource besides the tunnel.

## What the connector receives

- Each connection from the Worker is a TCP flow of the account's private network, as from a WARP client: connection type
  `tcp` over QUIC, and a stream with `cf-cloudflared-proxy-src` over HTTP/2. The destination is the address in the URL.
- The connector acknowledges the flow (an empty `ConnectResponse` over QUIC, a `101` over HTTP/2), and then the flow
  carries plain HTTP/1.1. A WebSocket is an ordinary HTTP/1.1 upgrade in that flow.
- `cloudflared` dials the destination. flareway answers from its own ingress and never dials it.
- Registration is the same as for a quick tunnel: account tag, tunnel ID and secret.

## API

All paths are below `/accounts/{account_id}`.

| # | Operation | Request |
|---|---|---|
| 8 | Create a tunnel | `POST cfd_tunnel` with `name`, `tunnel_secret` (Base64 of 32 bytes) and `"config_src": "local"` |
| 9 | Find a tunnel by name | `GET cfd_tunnel?name={name}&is_deleted=false` |
| 10 | Delete a tunnel | `DELETE cfd_tunnel/{id}?cascade=true` |
| 11 | Create a VPC Service | `POST connectivity/directory/services` |
| 12 | Bind | `bindings` in the metadata of a Worker upload |

The token used for the runs may edit Workers Scripts, Cloudflare Tunnel and Connectivity Directory. A token without the
last two was not available, so the refusal it gets was not observed live.

## While the connector is stopped

`fetch` on the binding throws; it does not return a response.

- Right after the stop, it can take 5.1 s to throw `HandshakeTimeoutError: handshake timeout`.
- Later requests throw `ProxyError: destination_not_found` within 0.1–0.8 s.

## After a tunnel is deleted

The edge refuses its connector with `Unauthorized: Tunnel not found`: at first as a refusal that may be retried, and
after about 30 s as a permanent one. A quick tunnel's connector with an unknown tunnel ID gets the same sequence.
flareway replaces the tunnel at the permanent refusal, so recovery takes about that long.

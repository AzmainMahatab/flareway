# ADR 022: A Durable Object relay over port 443

- Status: accepted, being built ([R48](../roadmap/R48.md))
- Date: 2026-12-26

## Context

Every other backend needs the connector to reach Cloudflare on port 7844. Some networks block that port and leave only
HTTPS. [Measurements](../research/durable-object-relay.md) showed that a Durable Object can join two ends that both dial out
over port 443: as fast as the client's line, with typing delays near 135 ms, and without breaking the session when a socket
or the object itself goes away. They ruled out streamed request bodies, which Cloudflare holds back for seconds.

## Decision

The `do-relay` backend deploys the relay Worker with a Durable Object class, `Hub`, and no tunnel.

- The connector keeps one **control** WebSocket to the hub. It hears of new sessions there.
- Each SSH or TCP connection is one **link**: a resumable byte stream between client and connector. Each end has its own
  WebSocket to the hub, which passes messages on unread.
- A link carries one plain HTTP/1.1 connection, the same as a Workers VPC stream does ([ADR 018](018-workers-vpc-backend.md)).
  The client opens its usual carrier WebSocket inside it. Sign-in, access policies, Noise encryption, auditing and
  revocation therefore stay in the code that other backends use, and the connector checks the client's credential itself, as
  with a zone ([ADR 021](021-own-domain-without-a-worker.md)).
- All web requests share a third kind of socket, the **web** socket, as numbered exchanges. The connector replays each one as
  HTTP/1.1 over an in-memory connection into the code that serves Workers VPC streams, so routes, sign-in pages and
  WebSockets need no code of their own.
- The Worker checks the same credential before it opens a link, so that strangers cannot spend the account's daily limit.

### Addresses

| Request (all are WebSocket upgrades) | Headers | Meaning |
|---|---|---|
| `/.flareway/connector` | `x-flareway-relay-secret`, `x-flareway-connector-id` | The connector's control socket |
| `/.flareway/connector/web` | `x-flareway-relay-secret`, `x-flareway-connector-id` | The connector's web socket |
| `/.flareway/connector/{session}` | `x-flareway-relay-secret`, `x-flareway-connector-id` | The connector's end of a link, first dial or again |
| `/.flareway/ssh`, `/.flareway/tcp/{name}` | `x-flareway-link: new`, and the usual carrier credential | A client opens a link |
| `/.flareway/link` | `x-flareway-link: {ticket}` | A client dials its link again |

- `{session}` is 32 lowercase hexadecimal digits (128 random bits), chosen by the Worker.
- The `101` answer to `x-flareway-link: new` carries `x-flareway-link: {ticket}`. Its presence tells the client to speak the link
  protocol. Clients always send `x-flareway-link: new`; the other backends ignore it, and the client then uses the socket as
  before.
- If a client's request offers `Sec-WebSocket-Protocol`, the `101` answer repeats the first name offered, because clients refuse an
  answer without one. It has no meaning for the link: the client asks again inside it, and there the connector decides.
- A ticket is `{session}.{proof}`. The proof is the unpadded base64url HMAC-SHA256 of `flareway-link-v1:{session}`, keyed with the
  relay secret's text. The Worker needs no storage to check it.
- A carrier path without `x-flareway-link` answers `426`. A client dial while no control socket is open answers the offline page
  (`502`).
- A wrong credential, relay secret or ticket answers `403`.
- Every other path is a web request, also `/.flareway/ready`, which the connector answers. Without a control and a web socket
  it gets the offline page.

### Control messages

JSON text from the hub to the connector: `{"open": "{session}", "client_ip": "203.0.113.7"}`; `client_ip` may be missing. The hub sends
it whenever a client dials, first or again, while the connector has no socket for that session, and to every new control
socket for each client that still waits: an announcement sent into a dead control socket is lost, and the client has no
reason to dial again. The connector ignores it for a session that it already serves. For a session it no longer knows, it
starts a new link, whose offsets cannot match the client's, so the client gets a `RESET` instead of waiting.

Every request of a connector carries `x-flareway-connector-id`, 32 hexadecimal digits that are new for each run. A new control
socket replaces the old one:

- With the same ID, the hub closes the old one with `4000`. This happens when a dial that the connector had given up on
  arrives late.
- With another ID, the hub closes the old one with `4001`, and its links with `4000`. A connector that receives `4001` on its
  current control socket stops. The hub refuses further link dials with the old ID (`409`). When a machine dies, its sockets
  look open for a while, and this is how its clients learn at once that their sessions are over.

### Link messages

Binary WebSocket messages: one kind byte, then an unsigned 64-bit big-endian number.

| Kind | Name | Number | Rest |
|---|---|---|---|
| 0 | `DATA` | Offset of the first byte | The bytes, at least one |
| 1 | `HELLO` | Bytes received so far | |
| 2 | `WELCOME` | Bytes received so far | |
| 3 | `CONFIRM` | Bytes received so far | |
| 4 | `FIN` | Offset after the last byte | |
| 5 | `RESET` | 0 | Reason, UTF-8, at most 100 bytes |

- Each direction counts its own bytes from 0. `FIN` ends a direction and takes up one offset, so it is confirmed like a byte.
- After every dial an end sends `HELLO`. The receiver of a `HELLO` answers `WELCOME`. Both numbers confirm data, and both make their
  receiver send again from that offset. An end sends `DATA` on a socket only after it received a `HELLO` or `WELCOME` there.
- A number below what the receiver already discarded, or above what it ever sent, means that the peer is not the same one.
  The link ends with `RESET`.
- A receiver drops bytes it already has, and ignores `DATA` or `FIN` beyond the next offset it expects.
- An end keeps at most 4 MiB unconfirmed, and a receiver confirms at least every 1 MiB and every `FIN` at once. `DATA` carries at
  most 256 KiB.
- `CONFIRM` counts only the bytes that the application took, which holds a sender back to the speed of a slow reader. `HELLO` and
  `WELCOME` give the full count of bytes received, because a restarted peer could not be recognised otherwise. When a full
  buffer therefore turns bytes away, the receiver sends another `HELLO` on the same socket once it has room again.
- An end sends a WebSocket ping every 20 s and dials again when it heard nothing for 45 s. Cloudflare answers pings without
  waking the hub or charging for them.
- An end that hears nothing from the other end itself for 10 minutes gives up. The relay's pongs do not count, so after
  4 minutes of silence an end sends another `HELLO` to ask.
- When both directions have ended and are confirmed, or after a `RESET`, an end closes its socket with code `1000`. An end that
  cannot tell whether its last confirmation arrived first stays until the other end was silent for 65 s. The hub then
  closes the other end's socket with `1000`. After any other close the hub keeps the other socket open and waits. A new
  socket for the same end of a session replaces the old one, which the hub closes with `4000`. The hub drops messages that
  still arrive on a replaced socket: an old byte count after the new `HELLO` would look like a different peer.

### Web messages

Binary WebSocket messages: one kind byte, the exchange's number (64 random bits, chosen by the hub), then the payload.

| Kind | Name | From | Payload |
|---|---|---|---|
| 1 | `HEAD` | hub | JSON `{"method", "path", "headers": [[name, value]], "body": bool, "websocket": bool}` |
| 1 | `HEAD` | connector | JSON `{"status", "headers"}` |
| 2 | `DATA` | both | Body bytes, at most 64 KiB |
| 3 | `END` | both | The body's last bytes, possibly none |
| 4 | `RESET` | both | Usually none. The sender gives the exchange up. The connector returns one that has a payload unchanged |
| 5 | `CREDIT` | both | Unsigned 32-bit big-endian: body bytes taken since the last `CREDIT` |
| 6, 7 | `TEXT`, `BINARY` | both | One WebSocket message |
| 8 | `CLOSE` | both | The WebSocket close code (16 bits, big-endian; 1005 for none, 1006 or 1015 for a lost connection), then the reason |

- Each direction of an exchange has at most 1 MiB that was not yet confirmed by `CREDIT`. The hub confirms what the browser's side has
  taken, so one slow browser holds up nobody else. It confirms at a quarter of that, and as soon as nothing more waits, because
  messages from the hub are free. The connector's messages are billed, so it confirms at a quarter or after a quiet second.
- The hub keeps unconfirmed bytes in its 128 MiB. All answers together have at most 32 MiB of them, and all uploads together at most
  16 MiB. Besides that, each answer has room for 64 KiB and each upload for one chunk of 32 KiB, so stalled ones cannot stop the others.
- The connector gives an exchange up when it needs a confirmation and gets none for 2 minutes.
- When a browser leaves, the hub sends `RESET`, and the request ends at the origin too. The Worker has the compatibility flag
  `enable_request_signal` for this. Live, the hub heard it within a second, also during a quiet answer
  (`tools/probes/do-relay/leaving.py`).
- Bytes of an upload that ended early still take up the hub's memory. Its `RESET` then has a payload, and the bytes count against the
  limit until the connector has returned it.
- A WebSocket message can have 32 MiB less 9 bytes, because the Workers runtime closes a connection that brings a larger message.
  If the origin sends more, only that WebSocket closes, with `1009`. The connector ends a WebSocket whose origin leaves 64 MiB
  unread.
- Header values are text with one character for each byte, as the Workers runtime shows them.
- `Sec-WebSocket-Extensions` is not passed on: both the hub and the connector end the WebSocket and pass on whole messages.
- When the web socket ends, every exchange on it ends too: a waiting request gets the offline page, a partial answer breaks off,
  and WebSockets close with `1012`. A stopping connector closes its control socket first, and then finishes the exchanges that it has.
- The hub takes at most 500 exchanges at once and answers `503` beyond that.

### Deployment

Cloudflare creates a Durable Object class only in an unversioned upload with a migration, and refuses a version that binds
a missing class (code `10061`). A deployment therefore uploads a version first and creates the class only on that refusal.
Every backend's script exports the class, because Cloudflare refuses a script without it once a Worker has the class.

### Automatic choice

`auto` uses `do-relay` where the account API answers over port 443 but no edge address completes a handshake on port 7844 within
5 s. It decides once at each start: a change while serving would cut every open session, and its clients would need another
protocol. The address stays the same, because every backend with a Worker uses the same Worker.

## Alternatives

- **HTTP/2 or yamux over one WebSocket.** All sessions would share one connection and break with it, and neither resumes.
- **Streamed `POST` bodies.** Measured: single bytes arrived 3 to 7 seconds late.
- **A link that carries the raw TCP bytes.** Route, credentials, encryption and auditing would need a second protocol.
- **A connection for each web request.** It would cost another Worker request, another object request and another connection
  setup each time.
- **One object for each session.** It would isolate sessions from each other, but every active object spends the free plan's
  daily active time, which one object can use around the clock and two cannot. One object passed on 350 MiB/s.

## Consequences

- No transfer limit: a link outlives its sockets, so an eviction or a change of network is a short pause. A deployment leaves
  open sockets alone: they stayed open for the 90 s they were watched.
- The free plan's daily requests bound the traffic. The research page has the numbers.
- A connector does not notice at once that its Worker was deleted. Clients got `404` within 5 s, while the open control socket
  stayed up. The connector finds out when it dials again.
- A new session is refused as offline while the connector dials again after an eviction, which takes a fraction of a second.
  Open sessions wait.
- An older flareway version cannot deploy over a Worker that has the class.
- A client that vanishes without closing its link keeps a session on the connector for 10 minutes, because it may come back.
  The connector limits this to 1000 sessions, and drops a link that brings no request within 30 s.
- Clients must be flareway. `cloudflared access` cannot speak the link protocol.
- A web request that runs while the web socket breaks fails. Browsers ask again for some requests by themselves, and not for all.
- WebSocket messages have no flow control in the hub, because the Workers runtime does not show how much is waiting. A browser
  that reads slowly while the origin sends a lot can use up the object's memory. The object then restarts, SSH and TCP sessions
  resume, and web requests in progress fail.
- Email login stays with the `relay` backend, for the reason in [ADR 018](018-workers-vpc-backend.md).

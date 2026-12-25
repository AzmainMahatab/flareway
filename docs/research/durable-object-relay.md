# A Durable Object as the meeting point for SSH

> Measured on 2026-12-25 (UTC) on a free Cloudflare account. Both ends ran on one machine, whose line reached 4.5 MiB/s
> up and 7.9 MiB/s down. One run for each row unless noted. Reproduce with `tools/probes/do-relay/`: `transport.py`,
> `ssh.py` and `quota.py`. The item is [R48](../roadmap/R48.md).

Both machines dial out over HTTPS on port 443 and meet in one Durable Object, which passes WebSocket messages on. Real
OpenSSH works through it, files arrive intact while connections are cut, and the client's line was the limit on speed.

## Ways to carry the bytes

| # | Way | Upload through the object | One-way delay | Result |
|---|---|---|---|---|
| 1 | WebSocket, 64 KiB messages | 4.70 MiB/s | 65 ms median, 94 ms worst | as fast as the line |
| 2 | WebSocket, 1 MiB messages | 4.25 MiB/s | | as fast as the line |
| 3 | Streamed `POST`, one body of 32 MiB | 2.89 MiB/s | 3.4 s median, 6.7 s worst | the body is held back on the way |
| 4 | Streamed `POST`, parts of 8 MiB | 3.08 MiB/s | first byte after 2.0 s | slower, and still held back |
| 5 | Streamed `POST`, one body of 128 MiB | failed | | timed out |

Row 3's delay is single bytes written 100 ms apart into an open upload. It rules out request bodies for anything
interactive. WebSockets win on speed, delay and simplicity.

## Limits of one object

Both ends inside Cloudflare, so that only the object in the middle limits the speed:

| # | Message size | Speed at the receiver |
|---|---|---|
| 6 | 64 KiB | 63 MiB/s |
| 7 | 1 MiB | 353 MiB/s |
| 8 | 4 MiB | 310 MiB/s |
| 9 | 16 MiB | 123 MiB/s |

- **Flow control is required.** A sender inside Cloudflare that ignored the receiver's pace ended with HTTP 500 and a closed
  socket before any data arrived. With at most 16 MiB unconfirmed, 256 MiB arrived at 6.45 MiB/s.
- Typing in one session kept a median delay of 63–70 ms while another session uploaded at full speed (worst 302 ms).

## OpenSSH

`scp` of a 32 MiB file, login included, over a byte stream with offsets: an end that loses its socket dials again and goes on
where the other end stopped receiving. Every copy had the right SHA-256.

| # | Run | Speed | Messages |
|---|---|---|---|
| 10 | Upload, three runs | 3.34–3.54 MiB/s | 657–738 |
| 10a | Download | 3.28 MiB/s | 848 |
| 11 | Upload, sockets cut 4 times, two runs | 2.67 and 2.75 MiB/s | 577–789 |
| 11a | Upload, object killed 4 times | 2.42 MiB/s | 619 |
| 12 | Upload, object killed 6 times, data gathered for up to 100 ms | 1.86 MiB/s | 200 |
| 13 | Upload, data gathered for up to 30 ms or 256 KiB | 2.76 MiB/s | 187 |
| 14 | Upload, data gathered for up to 100 ms or 256 KiB | 2.38 MiB/s | 178 |
| 15 | Two uploads at once, gathered as in row 14 | 3.13 MiB/s together | 350 |
| 16 | A key and its echo, idle connection | 133 ms median, 163 ms worst | 2 for each key |
| 17 | A key and its echo during an upload, two runs | 143 and 148 ms median, 405 ms worst | |

- Gathering data into larger messages saves messages and costs speed, because it also holds back OpenSSH's own
  confirmations. Its 2 MiB channel window makes the speed depend on the round trip.
- By calculation, that window caps one SSH channel at about 15 MiB/s at this delay. This line was too slow to show it.

## What it uses of the free plan

- An idle session costs no active time: after 30, 60, 180 and 290 s without traffic the object had gone to sleep, the sockets
  were still open, and the next key arrived in 62–73 ms. After 5 s it was still awake.
- Cloudflare [charges 20 incoming WebSocket messages as one request](https://developers.cloudflare.com/durable-objects/platform/pricing/)
  and outgoing messages as none. The page does not say outright that this also holds for the free daily limit.
- `quota.py` sent 300,000 small messages into objects in two minutes. About 150,000 arrived, because the unpaced sender
  overran the object. New connections went on working for the three minutes watched after that, so messages do not appear
  to count in full. A limit applied later than that would not have shown.
- If the ratio holds, an ungathered upload such as row 10 costs about 37 requests, so 100,000 requests carry about 80 GiB a day.
  If messages counted in full, it would be about 4 GiB.

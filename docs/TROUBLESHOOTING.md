# Troubleshooting

flareway logs to stderr and to daily files under `<state-root>/logs` (see README for the state root and the
`FLAREWAY_LOG`/`FLAREWAY_FILE_LOG` filters). `FLAREWAY_LOG=flareway_edge=debug` shows each edge connection attempt.

## `serve` fails before the tunnel starts

**`Cloudflare API read the workers.dev subdomain failed (HTTP 4xx): ...`**
- An authentication error means the token is wrong, expired or for another account. Check `CLOUDFLARE_ACCOUNT_ID`
  (32 hex digits from Workers & Pages) and that the token belongs to that account.
- Otherwise the account may have no `workers.dev` subdomain yet, which Cloudflare assigns the first time Workers
  is opened. Open **Workers & Pages** in the Cloudflare dashboard once, then retry.

**`Cloudflare API check relay ownership failed`**, or an upload/deploy step failing with HTTP 403: the token lacks
**Workers Scripts: Edit** on the account. The `vpc` backend also needs **Cloudflare Tunnel: Edit** and **Connectivity
Directory: Admin**; without them `--backend auto` warns and uses a quick tunnel.

**`no active zone of this account holds HOSTNAME, or the token lacks Zone: Read for it`**: the domain must be on
Cloudflare DNS in the account of `--account-id`, with its name servers already switched, and the token must include it.

**`HOSTNAME already has a DNS record that flareway did not create for this tunnel; refusing to change it`**: delete that
record in the dashboard, or choose another `--hostname`. A record of another `--name` counts too.

**A browser reports a certificate or TLS error at your own hostname**: Cloudflare's free certificate covers one level below
the domain. Use `app.example.com` instead of `a.b.example.com`. A new domain can also wait some time for its certificate.

**`Worker NAME is not tagged as owned by flareway; refusing to modify it`**: a Worker with that name already exists
and was not created by flareway. Choose another `--name`; flareway never overwrites or deletes unowned Workers.

**`locking the tunnel state; another serve process may own this account and name`**: another `serve` (or a
`cleanup`) for the same account and name is running. Stop it, or use a different `--name`.

Brief Cloudflare API outages (no answer, HTTP 429 or 5xx) are retried automatically; the log shows
`transient Cloudflare failure; retrying`. An error after that has persisted for about 15 s.

## The tunnel starts but no URL is printed

**`https://HOST did not reach this connector within 120s (last: ...)`**
- `last: HTTP 530` or `HTTP 502` right after the first start: Cloudflare had not routed the new hostname yet.
  Fresh quick hostnames took 15–30 s in live tests, and some starts converged after about a minute. Restart;
  `serve` reuses its saved tunnel, so later starts usually announce sooner.
- `last:` a DNS or connection error: the machine cannot reach the hostname itself. Check outbound HTTPS and DNS.
- Run `flareway status` (or configure `--health-addr` / `--health-file`) to inspect live phase, connected HA count, active protocol (`quic` vs `http2`), and per-connection retry errors.

**`tunnel connection unavailable`** repeating with a growing `retry_in`: the edge cannot be reached. Outbound
TCP and UDP port 7844 must be open; if your network blocks them, `--backend do-relay` uses port 443 instead.
`--backend auto` checks this once at each start, so restart `serve` after a change of network. A startup DNS failure is retried the same way, so `serve` can be started
before the network is up.

**`QUIC unavailable; switching this connection to HTTP/2`**: UDP 7844 is blocked or QUIC failed. This is
expected on such networks and needs no action; `--protocol http2` skips the QUIC attempt.

`--edge-ip-version auto` (default) tries IPv6 first and falls back to IPv4 automatically on dual-stack, IPv4-only and IPv6-only networks; pass `--edge-ip-version 4` or `--edge-ip-version 6` to skip a broken or blackholed family immediately.

## The fixed URL shows "Tunnel offline"

The relay answered, but no connector did. The `x-flareway-offline-reason` response header says why:

```sh
curl -sI https://NAME.SUBDOMAIN.workers.dev/ | grep -i x-flareway-offline-reason
```

- `upstream 530 without connector marker` or `upstream 502 without connector marker`: the connector is not
  running or not yet registered. Start `serve`, or wait for its URL announcement.
- `fetch failed: ProxyError: destination_not_found` or `HandshakeTimeoutError`: the same with the `vpc` backend.
- `fetch failed: ...` with another reason: the Worker could not reach the tunnel at all.
- `no connector is connected to the hub` (`do-relay`): the connector is not running or has lost its connection.
- `the connector gave no answer: ...` (`do-relay`): the connection broke while the request was running. Reload the page.
- `hub failed: ...` (`do-relay`): Cloudflare is restarting the Durable Object. Try again.
- The `cf-ray` value identifies the request if you report a problem.

## SSH problems

**`flareway proxy` or `flareway forward` fails with HTTP 403:** the relay or connector rejected carrier authentication:
- With shared secrets (`--tcp-secret-file` / `--ssh-secret-file`), pass the server's matching `--tcp-secret-file`.
- With a password, `--allow-email` or `--allow-tcp-email`, run `flareway login HOST` or pass `--login` (`--no-browser` if headless)
  to mint a fresh token (connector restarts rotate the login key, which ends older cached logins).
- With `--access-policy`, pass `--token-file` or `--key-file`, check that the token is unexpired and targets the exact
  relay hostname (`--host`), verify the route scope (`ssh`, `tcp:<name>`, `tcp:*`, `*`), confirm the client/issuer public
  key and subject are not revoked in `access.json`, and ensure client and connector clocks agree within 30 s.
  Check `audit.log.<UTC-date>` on the connector host for `carrier_denied` events and reasons.

**`flareway forward` fails with `400 Bad Request` or `E2E encryption failed`:**
- When `serve` / `quick` is started with `--e2e` or `--e2e-key-file`, all `--tcp` routes require `flareway forward` to pass matching `--e2e-pubkey x25519:...` (or `--e2e-pubkey-file PATH`). Plain clients fail before dialing the local origin (`e2e_required` in `audit.log.*`).
- If `forward --e2e-pubkey` fails after `101`, confirm the public key matches the running connector (`flareway keygen --public-key PATH` for `--e2e-key-file`) and that the target URL uses the matching `/.flareway/tcp/<name>` route.

**`ssh add` refuses a path on Windows or a pre-existing alias does not work in Git Bash:** Windows OpenSSH and Git
Bash's MSYS OpenSSH share the same `Include` file (`Include "X:/..." "/x/..."`); if an alias was created by an older
build, remove and re-add it so both path forms are written. Windows proxy arguments reject `$`, `` ` ``, `\` and `"`, and
SSH config paths reject `%`, globs and `${...}`.

**`ssh -v` shows the connection closing right after it starts:** run `FLAREWAY_LOG=debug ssh ...` to see the
proxy's own log on stderr, and check that the server's `--ssh` address is the local sshd.

## Stale state

If the relay Worker was edited or deleted outside flareway, stop `serve`, delete
`<state-root>/tunnels/<account-id>/<NAME>.json` and start again; flareway provisions and deploys afresh.
`flareway cleanup --name NAME` removes both the Worker and that file.

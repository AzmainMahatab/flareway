# /// script
# requires-python = ">=3.13"
# dependencies = ["aiohttp", "requests"]
# ///
"""Does an incoming WebSocket message count as one request of a free account's 100,000 a day, or as a twentieth?

Sends far more than 100,000 small messages into one Durable Object and checks after each batch whether new connections still
work. If messages count in full, this uses up the account's Durable Object requests until 00:00 UTC.

Usage: uv run tools/probes/do-relay/quota.py --token-file PATH_TO_TOKEN_FILE --ledger PATH [--batches 12] [--watch 180]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import secrets
import time
from pathlib import Path

import aiohttp
from transport import Account, Ledger, Probe, deploy, ready

LOGGER = logging.getLogger("flareway.probe.quota")
BATCH = 25_000
MESSAGE_BYTES = 64


async def still_works(probe: Probe) -> str:
    session = secrets.token_hex(6)
    try:
        async with (
            asyncio.timeout(20),
            probe.http.ws_connect(probe.url(f"ws/{session}/a")) as a,
            probe.http.ws_connect(probe.url(f"ws/{session}/b")) as b,
        ):
            await a.send_str("k")
            await b.receive_str()
            return "new connections work"
    except aiohttp.WSServerHandshakeError as err:
        async with probe.http.get(probe.url(f"stats/{session}")) as reply:
            return f"REFUSED {err.status}: {(await reply.text())[:300]}"
    except (aiohttp.ClientError, TimeoutError, TypeError) as err:
        return f"FAILED {err!r}"


async def batch(probe: Probe) -> str:
    session = secrets.token_hex(6)
    query = f"bytes={BATCH * MESSAGE_BYTES}&size={MESSAGE_BYTES}&window=0"

    async def end(role: str) -> str:
        async with probe.http.get(
            probe.url(f"load/{session}/{role}?{query}"),
            timeout=aiohttp.ClientTimeout(total=45),
        ) as reply:
            text = await reply.text()
            if reply.status != 200:
                return f"{role} HTTP {reply.status} {text[:120]}"
            answer = json.loads(text)
            count = answer["moved"] // MESSAGE_BYTES
            return f"{role} {count} in {answer['seconds']} s ({answer['outcome']})"

    receiving = asyncio.create_task(end("receive"))
    await asyncio.sleep(0.7)
    try:
        return f"{await end('send')}; {await receiving}"
    except (aiohttp.ClientError, TimeoutError) as err:
        receiving.cancel()
        return f"FAILED {err!r}"


async def run(args: argparse.Namespace) -> None:
    account = Account.from_token_file(args.token_file)
    ledger = Ledger(args.ledger)
    name = f"flareway-test-do-{secrets.token_hex(4)}"
    key = secrets.token_urlsafe(24)
    sent = ledger.days.get(ledger.day, 0)
    try:
        probe = Probe(await asyncio.to_thread(deploy, account, name, key), key, ledger)
        async with probe.http:
            await ready(probe)
            for _ in range(args.batches):
                outcome = await batch(probe)
                sent += BATCH
                state = await still_works(probe)
                LOGGER.info("about %d today: %s; %s", sent, outcome, state)
                if not state.startswith("new"):
                    break
            # The limit may be applied some minutes late.
            end = time.monotonic() + args.watch
            while time.monotonic() < end:
                await asyncio.sleep(20)
                state = await still_works(probe)
                LOGGER.info(
                    "%s UTC: %s", time.strftime("%H:%M:%S", time.gmtime()), state
                )
    finally:
        ledger.days[ledger.day] = sent
        ledger.save()
        reply = await asyncio.to_thread(
            account.call, "DELETE", f"workers/scripts/{name}?force=true"
        )
        LOGGER.info("deleted: %s %s", reply.ok, reply.errors)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--batches", type=int, default=12)
    parser.add_argument("--watch", type=int, default=180)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    asyncio.run(run(args))


if __name__ == "__main__":
    main()

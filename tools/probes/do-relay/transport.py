# /// script
# requires-python = ">=3.13"
# dependencies = ["aiohttp", "requests"]
# ///
"""Measure how a Durable Object can carry one byte stream between two clients that only dial out over HTTPS.

Creates one Worker named flareway-test-do-<random> and deletes it at the end, also after a failure. Both ends run on this
machine, so its upload and download are used at the same time.

A free account's daily request limit is shared by all its Workers, so every request and WebSocket message is counted in a
local ledger, and the run stops before the ledger passes DAILY_BUDGET.

Usage: uv run tools/probes/do-relay/transport.py --token-file PATH_TO_TOKEN_FILE --ledger PATH [--only NAME ...]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import json
import logging
import secrets
import statistics
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import aiohttp

sys.path.insert(0, str(Path(__file__).parents[1] / "vpc"))
from cf import Account, worker_script

LOGGER = logging.getLogger("flareway.probe.do")
MIB = 1024 * 1024
# Why: the free plan allows 100,000; the rest covers what the ledger cannot see, such as retries inside Cloudflare.
DAILY_BUDGET = 95_000
READY_DEADLINE = 90
CHUNK = 256 * 1024
BLOCK = secrets.token_bytes(CHUNK)


class Ledger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.day = dt.datetime.now(dt.UTC).date().isoformat()
        self.days: dict[str, int] = (
            json.loads(path.read_text()) if path.exists() else {}
        )

    def spend(self, units: int = 1) -> None:
        used = self.days.get(self.day, 0) + units
        if used > DAILY_BUDGET:
            raise RuntimeError(f"daily budget of {DAILY_BUDGET} reached")
        self.days[self.day] = used

    def save(self) -> None:
        self.path.write_text(json.dumps(self.days))


class Probe:
    def __init__(self, base: str, key: str, ledger: Ledger) -> None:
        self.base = base
        self.ledger = ledger
        self.http = aiohttp.ClientSession(
            headers={"x-probe-key": key},
            connector=aiohttp.TCPConnector(limit=0),
            timeout=aiohttp.ClientTimeout(total=None, sock_connect=30, sock_read=60),
            read_bufsize=4 * MIB,
        )

    def url(self, path: str) -> str:
        return f"{self.base}/{path}"

    async def post(self, path: str, body: AsyncIterator[bytes]) -> tuple[int, str]:
        self.ledger.spend(2)
        async with self.http.post(self.url(path), data=body) as reply:
            return reply.status, (await reply.text())[:200]

    @contextlib.asynccontextmanager
    async def sockets(
        self,
    ) -> AsyncIterator[
        tuple[aiohttp.ClientWebSocketResponse, aiohttp.ClientWebSocketResponse]
    ]:
        self.ledger.spend(4)
        session = secrets.token_hex(6)
        async with (
            self.http.ws_connect(self.url(f"ws/{session}/a"), max_msg_size=0) as a,
            self.http.ws_connect(self.url(f"ws/{session}/b"), max_msg_size=0) as b,
        ):
            yield a, b


async def blocks(total: int) -> AsyncIterator[bytes]:
    for _ in range(total // CHUNK):
        yield BLOCK


def speed(total: int, seconds: float) -> str:
    return (
        f"{total / MIB:.0f} MiB in {seconds:.1f} s = {total / MIB / seconds:.2f} MiB/s"
    )


async def sink_upload(probe: Probe) -> str:
    """The ceiling: an upload that a Worker only counts."""
    start = time.monotonic()
    status, _ = await probe.post("sink", blocks(32 * MIB))
    return f"HTTP {status}, {speed(32 * MIB, time.monotonic() - start)}"


async def pipe_bulk(probe: Probe, total: int, part_size: int) -> str:
    session = secrets.token_hex(6)
    parts = total // part_size
    received = 0
    first = None
    start = time.monotonic()

    async def download() -> None:
        nonlocal received, first
        probe.ledger.spend(2)
        async with probe.http.get(probe.url(f"pipe/{session}/down")) as reply:
            async for chunk in reply.content.iter_any():
                first = first or time.monotonic() - start
                received += len(chunk)

    async def upload() -> list[tuple[int, str]]:
        return [
            await probe.post(
                f"pipe/{session}/down?part={part}{'&last' if part == parts - 1 else ''}",
                blocks(part_size),
            )
            for part in range(parts)
        ]

    downloading = asyncio.create_task(download())
    try:
        replies = await upload()
        async with asyncio.timeout(30):
            await downloading
    finally:
        downloading.cancel()
    refused = [reply for reply in replies if reply[0] != 200]
    return f"{speed(received, time.monotonic() - start)}, first byte {first:.2f} s, refused {refused}"


async def ws_bulk(probe: Probe, total: int, size: int) -> str:
    message = secrets.token_bytes(size)
    count = total // size
    received = 0
    async with probe.sockets() as (a, b):
        start = time.monotonic()

        async def download() -> None:
            nonlocal received
            while received < total:
                reply = await b.receive(timeout=30)
                if reply.type is not aiohttp.WSMsgType.BINARY:
                    raise RuntimeError(f"socket ended: {reply.type} {b.close_code}")
                received += len(reply.data)

        downloading = asyncio.create_task(download())
        for _ in range(count):
            probe.ledger.spend()
            await a.send_bytes(message)
        await downloading
        return speed(received, time.monotonic() - start)


def spread(delays: list[float]) -> str:
    ordered = sorted(delays)
    return (
        f"median {statistics.median(ordered) * 1000:.0f} ms, "
        f"90% {ordered[int(len(ordered) * 0.9)] * 1000:.0f} ms, worst {ordered[-1] * 1000:.0f} ms"
    )


async def ws_delay(probe: Probe) -> str:
    """One way, both clocks being this machine's."""
    delays = []
    async with probe.sockets() as (a, b):
        for _ in range(60):
            probe.ledger.spend()
            start = time.monotonic()
            await a.send_bytes(b"k")
            await b.receive(timeout=20)
            delays.append(time.monotonic() - start)
            await asyncio.sleep(0.05)
    return spread(delays)


async def idle(probe: Probe, seconds: int) -> str:
    """The first key after a pause, over sockets that carried nothing meanwhile."""
    session = secrets.token_hex(6)

    async def life() -> str:
        probe.ledger.spend(2)
        async with probe.http.get(probe.url(f"stats/{session}")) as reply:
            return (await reply.json())["life"]

    probe.ledger.spend(6)
    async with (
        probe.http.ws_connect(probe.url(f"ws/{session}/a")) as a,
        probe.http.ws_connect(probe.url(f"ws/{session}/b")) as b,
    ):
        before = await life()
        await asyncio.sleep(seconds)
        start = time.monotonic()
        await a.send_str("k")
        await b.receive_str(timeout=20)
        took = time.monotonic() - start
        slept = await life() != before
        return f"after {seconds} s: key arrived in {took * 1000:.0f} ms, object slept: {slept}"


async def idle_all(probe: Probe) -> str:
    return "; ".join(
        await asyncio.gather(*(idle(probe, s) for s in (5, 30, 60, 180, 290)))
    )


async def pipe_delay(probe: Probe) -> str:
    """Single bytes written into an open upload, 100 ms apart; a buffer on the way shows as delay."""
    session = secrets.token_hex(6)
    sent: list[float] = []
    delays: list[float] = []

    async def keys() -> AsyncIterator[bytes]:
        for _ in range(60):
            sent.append(time.monotonic())
            yield b"k"
            await asyncio.sleep(0.1)

    async def download() -> None:
        nonlocal delays
        probe.ledger.spend(2)
        async with probe.http.get(probe.url(f"pipe/{session}/down")) as reply:
            async for chunk in reply.content.iter_any():
                now = time.monotonic()
                seen = len(delays)
                delays += [now - at for at in sent[seen : seen + len(chunk)]]

    downloading = asyncio.create_task(download())
    await asyncio.sleep(0.5)
    status, text = await probe.post(f"pipe/{session}/down?part=0&last", keys())
    async with asyncio.timeout(20):
        await downloading
    return f"HTTP {status} {text}, {spread(delays)}"


async def load(probe: Probe, session: str, role: str, **options: int) -> str:
    probe.ledger.spend(3)
    query = "&".join(f"{key}={value}" for key, value in options.items())
    url = probe.url(f"load/{session}/{role}?{query}")
    async with probe.http.get(url, timeout=aiohttp.ClientTimeout(total=100)) as reply:
        text = await reply.text()
        if reply.status != 200:
            return f"HTTP {reply.status} {text[:160]}"
        answer = json.loads(text)
        return f"{role} {answer['outcome']}: {speed(answer['moved'], max(answer['seconds'], 0.001))}"


async def ceiling(probe: Probe, total: int, size: int) -> str:
    """Both ends inside Cloudflare, so that only the Durable Object in the middle limits the speed."""
    session = secrets.token_hex(6)
    probe.ledger.spend(2 * total // size)
    options = {"bytes": total, "size": size, "window": 32 * MIB}
    receiving = asyncio.create_task(load(probe, session, "receive", **options))
    await asyncio.sleep(1)
    sent = await load(probe, session, "send", **options)
    return f"{sent}; {await receiving}"


async def slow_receiver(probe: Probe, total: int, window: int) -> str:
    """A sender at data-centre speed and a receiver on this machine's line."""
    session = secrets.token_hex(6)
    size = MIB
    probe.ledger.spend(2 * total // size + 2)
    received = 0
    async with probe.http.ws_connect(
        probe.url(f"ws/{session}/b"), max_msg_size=0
    ) as socket:
        start = time.monotonic()
        sending = asyncio.create_task(
            load(probe, session, "send", bytes=total, size=size, window=window)
        )
        ended = "all received"
        while received < total:
            reply = await socket.receive(timeout=30)
            if reply.type is not aiohttp.WSMsgType.BINARY:
                ended = f"socket ended {reply.type.name} {socket.close_code}"
                break
            received += len(reply.data)
            if window:
                await socket.send_str(str(received))
        took = time.monotonic() - start
        return f"{ended}: {speed(received, took)}; {await sending}"


async def both_ways(probe: Probe, total: int, size: int) -> str:
    message = secrets.token_bytes(size)
    async with probe.sockets() as (a, b):

        async def send(socket: aiohttp.ClientWebSocketResponse) -> None:
            for _ in range(total // size):
                probe.ledger.spend()
                await socket.send_bytes(message)

        async def receive(socket: aiohttp.ClientWebSocketResponse) -> int:
            received = 0
            while received < total:
                reply = await socket.receive(timeout=30)
                if reply.type is not aiohttp.WSMsgType.BINARY:
                    raise RuntimeError(f"socket ended {socket.close_code}")
                received += len(reply.data)
            return received

        start = time.monotonic()
        _, _, one, two = await asyncio.gather(send(a), send(b), receive(a), receive(b))
        return speed(one + two, time.monotonic() - start) + " in total"


async def typing_during(probe: Probe, size: int) -> str:
    """Typing in one session while another one uploads as fast as this line allows."""
    bulk = asyncio.create_task(ws_bulk(probe, 48 * MIB, size))
    await asyncio.sleep(2)
    typing = await ws_delay(probe)
    return f"{typing}; meanwhile {await bulk}"


TESTS: dict[str, Callable[[Probe], Awaitable[str]]] = {
    "idle": idle_all,
    "ceiling-64k": lambda probe: ceiling(probe, 128 * MIB, 64 * 1024),
    "ceiling-1m": lambda probe: ceiling(probe, 1024 * MIB, MIB),
    "ceiling-4m": lambda probe: ceiling(probe, 2048 * MIB, 4 * MIB),
    "ceiling-16m": lambda probe: ceiling(probe, 2048 * MIB, 16 * MIB),
    "slow-window": lambda probe: slow_receiver(probe, 256 * MIB, 16 * MIB),
    "slow-free": lambda probe: slow_receiver(probe, 256 * MIB, 0),
    "both-ways": lambda probe: both_ways(probe, 24 * MIB, MIB),
    "typing-256k": lambda probe: typing_during(probe, 256 * 1024),
    "typing-4m": lambda probe: typing_during(probe, 4 * MIB),
    "ws-delay": ws_delay,
    "pipe-delay": pipe_delay,
    "sink": sink_upload,
    "pipe-32": lambda probe: pipe_bulk(probe, 32 * MIB, 32 * MIB),
    "pipe-parts": lambda probe: pipe_bulk(probe, 32 * MIB, 8 * MIB),
    "ws-64k": lambda probe: ws_bulk(probe, 32 * MIB, 64 * 1024),
    "ws-1m": lambda probe: ws_bulk(probe, 32 * MIB, MIB),
    # Over a free plan's 100 MB for one request body.
    "pipe-128": lambda probe: pipe_bulk(probe, 128 * MIB, 128 * MIB),
}
SLOW = {"pipe-128", "idle"}


def deploy(account: Account, name: str, key: str) -> str:
    metadata = {
        "main_module": "worker.js",
        "compatibility_date": "2026-09-01",
        "tags": ["flareway-test"],
        "bindings": [
            {"type": "secret_text", "name": "KEY", "text": key},
            {"type": "durable_object_namespace", "name": "HUB", "class_name": "Hub"},
            {"type": "durable_object_namespace", "name": "LOAD", "class_name": "Load"},
        ],
        "migrations": {"new_tag": "v1", "new_sqlite_classes": ["Hub", "Load"]},
    }
    script = worker_script(Path(__file__).with_name("worker.ts"))
    _ = account.call(
        "PUT",
        f"workers/scripts/{name}",
        files={
            "metadata": (None, json.dumps(metadata), "application/json"),
            "worker.js": ("worker.js", script, "application/javascript+module"),
        },
    ).result
    _ = account.call(
        "POST",
        f"workers/scripts/{name}/subdomain",
        json={"enabled": True, "previews_enabled": False},
    ).result
    subdomain = account.call("GET", "workers/subdomain").result["subdomain"]
    return f"https://{name}.{subdomain}.workers.dev"


async def ready(probe: Probe) -> None:
    async with asyncio.timeout(READY_DEADLINE):
        streak = 0
        while streak < 5:
            probe.ledger.spend()
            try:
                async with probe.http.get(probe.url("")) as reply:
                    streak = streak + 1 if reply.status == 200 else 0
            except aiohttp.ClientError:
                streak = 0
            await asyncio.sleep(1)


async def run(args: argparse.Namespace) -> None:
    account = Account.from_token_file(args.token_file)
    ledger = Ledger(args.ledger)
    name = f"flareway-test-do-{secrets.token_hex(4)}"
    key = secrets.token_urlsafe(24)
    try:
        probe = Probe(await asyncio.to_thread(deploy, account, name, key), key, ledger)
        async with probe.http:
            await ready(probe)
            for test in args.only or [test for test in TESTS if test not in SLOW]:
                before = ledger.days[ledger.day]
                try:
                    outcome = await TESTS[test](probe)
                except (
                    aiohttp.ClientError,
                    TimeoutError,
                    RuntimeError,
                    TypeError,
                ) as err:
                    outcome = f"FAILED {err!r}"
                LOGGER.info(
                    "%-11s %s (%d units)",
                    test,
                    outcome,
                    ledger.days[ledger.day] - before,
                )
    finally:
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
    parser.add_argument("--only", choices=TESTS, action="append")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    asyncio.run(run(args))


if __name__ == "__main__":
    main()

# /// script
# requires-python = ">=3.14"
# dependencies = ["httpx[http2]>=0.28", "requests>=2.32", "websockets>=15"]
# ///
"""Measure web requests that share one WebSocket between the hub and the connector.

The Worker is the relay's own script. A small connector in this file answers the requests, so the numbers show the hub and
the network and not flareway. One `flareway-test-do-` Worker is created and deleted again.

Usage: uv run tools/probes/do-relay/web.py --token-file PATH_TO_TOKEN_FILE [--mib 32]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import secrets
import statistics
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
from websockets.asyncio.client import ClientConnection, connect

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/probes/vpc"))
from cf import Account

HEAD, DATA, END, RESET, CREDIT, TEXT, BINARY, CLOSE = range(1, 9)
SCRIPTS = ROOT / "crates/flareway-relay/src"
MODULES = ("relay.js", "hub.js", "web.js", "shared.js")
KIB = 1024
MIB = KIB * KIB
CHUNK = 64 * KIB
WINDOW = MIB
CREDIT_AT = WINDOW // 4
SMALL = secrets.token_bytes(10 * KIB)
PAGE_FILES = 50
EVENTS = 20
READY_WITHIN = 60


@dataclass
class Exchange:
    window: int = WINDOW
    opened: asyncio.Event = field(default_factory=asyncio.Event)
    body: asyncio.Queue[bytes | None] = field(default_factory=asyncio.Queue)


class Connector:
    """Answers `/small`, `/big?mib=N`, `/events`, uploads to `/sink` and a WebSocket echo at `/echo`."""

    def __init__(self, socket: ClientConnection) -> None:
        self.socket = socket
        self.exchanges: dict[bytes, Exchange] = {}
        self.messages = 0

    async def send(self, kind: int, number: bytes, payload: bytes = b"") -> None:
        self.messages += 1
        await self.socket.send(bytes([kind]) + number + payload)

    async def run(self) -> None:
        async with asyncio.TaskGroup() as tasks:
            async for message in self.socket:
                assert isinstance(message, bytes)
                kind, number, payload = message[0], message[1:9], message[9:]
                if kind == HEAD:
                    self.exchanges[number] = Exchange()
                    tasks.create_task(self.answer(number, json.loads(payload)))
                    continue
                exchange = self.exchanges.get(number)
                if exchange is None:
                    continue
                if kind == CREDIT:
                    exchange.window += struct.unpack(">I", payload)[0]
                    exchange.opened.set()
                elif kind == DATA:
                    exchange.body.put_nowait(payload)
                elif kind == END:
                    exchange.body.put_nowait(None)
                elif kind in (TEXT, BINARY):
                    await self.send(kind, number, payload)

    async def head(self, number: bytes, status: int, **headers: str) -> None:
        pairs = [[name.replace("_", "-"), value] for name, value in headers.items()]
        await self.send(
            HEAD, number, json.dumps({"status": status, "headers": pairs}).encode()
        )

    async def answer(self, number: bytes, asked: dict) -> None:
        url = urlsplit(asked["path"])
        if asked["websocket"]:
            return await self.head(number, 101)
        match url.path:
            case "/small":
                await self.head(number, 200, content_length=str(len(SMALL)))
                await self.send(END, number, SMALL)
            case "/big":
                await self.big(number, int(parse_qs(url.query)["mib"][0]) * MIB)
            case "/events":
                await self.head(number, 200, content_type="text/event-stream")
                for _ in range(EVENTS):
                    await self.send(
                        DATA, number, f"data: {time.monotonic()}\n\n".encode()
                    )
                    await asyncio.sleep(0.1)
                await self.send(END, number)
            case "/sink":
                got = confirmed = 0
                while (chunk := await self.exchanges[number].body.get()) is not None:
                    got += len(chunk)
                    if got - confirmed >= CREDIT_AT:
                        await self.send(
                            CREDIT, number, struct.pack(">I", got - confirmed)
                        )
                        confirmed = got
                await self.head(number, 200)
                await self.send(END, number, str(got).encode())
            case _:
                await self.head(number, 404)
                await self.send(END, number)
        self.exchanges.pop(number, None)

    async def big(self, number: bytes, size: int) -> None:
        exchange = self.exchanges[number]
        chunk = secrets.token_bytes(CHUNK)
        await self.head(number, 200, content_length=str(size))
        for _ in range(size // CHUNK):
            while exchange.window < CHUNK:
                exchange.opened.clear()
                await exchange.opened.wait()
            exchange.window -= CHUNK
            await self.send(DATA, number, chunk)
        await self.send(END, number)


def deploy(account: Account, name: str, secret: str) -> str:
    metadata = {
        "main_module": "relay.js",
        "compatibility_date": "2026-09-01",
        "bindings": [
            {"type": "durable_object_namespace", "name": "HUB", "class_name": "Hub"},
            {"type": "secret_text", "name": "RELAY_SECRET", "text": secret},
        ],
        "migrations": {"new_tag": "v1", "new_sqlite_classes": ["Hub"]},
    }
    files = {"metadata": (None, json.dumps(metadata), "application/json")}
    for module in MODULES:
        files[module] = (
            module,
            (SCRIPTS / module).read_bytes(),
            "application/javascript+module",
        )
    _ = account.call("PUT", f"workers/scripts/{name}", files=files).result
    _ = account.call(
        "POST", f"workers/scripts/{name}/subdomain", json={"enabled": True}
    ).result
    return f"{name}.{account.call('GET', 'workers/subdomain').result['subdomain']}.workers.dev"


async def dial(host: str, path: str, headers: dict[str, str]) -> ClientConnection:
    """A new Worker's address takes some seconds to work everywhere."""
    async with asyncio.timeout(READY_WITHIN):
        while True:
            try:
                return await connect(
                    f"wss://{host}{path}",
                    additional_headers=headers,
                    max_size=None,
                    compression=None,
                )
            except Exception as err:  # noqa: BLE001 - every refusal here means "not yet"; the timeout reports the last one
                print("not reachable yet:", err)
                await asyncio.sleep(2)


async def timed(client: httpx.AsyncClient, path: str) -> float:
    start = time.monotonic()
    reply = await client.get(path)
    if reply.status_code != 200:
        raise RuntimeError(
            f"{path}: {reply.status_code} {dict(reply.headers)} {reply.text[:200]}"
        )
    assert path != "/small" or reply.content == SMALL
    return time.monotonic() - start


async def measure(host: str, connector: Connector, mib: int) -> None:
    def used() -> int:
        count, connector.messages = connector.messages, 0
        return count

    async with httpx.AsyncClient(
        base_url=f"https://{host}", http2=True, timeout=120
    ) as client:
        await timed(client, "/small")
        used()
        single = [await timed(client, "/small") for _ in range(20)]
        print(
            f"one 10 KiB file: median {statistics.median(single) * 1000:.0f} ms, worst {max(single) * 1000:.0f} ms, {used() / 20} messages each"
        )
        for _ in range(3):
            start = time.monotonic()
            each = await asyncio.gather(
                *(timed(client, "/small") for _ in range(PAGE_FILES))
            )
            print(
                f"page of {PAGE_FILES} files: {(time.monotonic() - start) * 1000:.0f} ms, slowest {max(each) * 1000:.0f} ms, {used()} messages"
            )
        took = await timed(client, f"/big?mib={mib}")
        print(f"download {mib} MiB: {mib / took:.2f} MiB/s, {used()} messages")
        busy = asyncio.create_task(timed(client, f"/big?mib={mib}"))
        await asyncio.sleep(1)
        beside = [await timed(client, "/small") for _ in range(10)]
        print(
            f"a small file during a download: median {statistics.median(beside) * 1000:.0f} ms, worst {max(beside) * 1000:.0f} ms (still going: {not busy.done()})"
        )
        await busy
        used()
        # Why HTTP/1.1: the client's own HTTP/2 window limited uploads to 2 MiB/s.
        async with httpx.AsyncClient(
            base_url=f"https://{host}", timeout=120
        ) as uploader:
            start = time.monotonic()
            reply = await uploader.post("/sink", content=secrets.token_bytes(mib * MIB))
        print(
            f"upload {mib} MiB: {mib / (time.monotonic() - start):.2f} MiB/s, answered {reply.status_code}, complete: {reply.text == str(mib * MIB)}, {used()} messages"
        )
        late = []
        async with client.stream("GET", "/events") as events:
            async for line in events.aiter_lines():
                if line:
                    late.append(time.monotonic() - float(line.removeprefix("data: ")))
        print(
            f"server-sent events: {len(late)} of {EVENTS}, median {statistics.median(late) * 1000:.0f} ms late, worst {max(late) * 1000:.0f} ms"
        )
    async with connect(f"wss://{host}/echo") as echo:
        trips = []
        for _ in range(20):
            start = time.monotonic()
            await echo.send("k")
            assert await echo.recv() == "k"
            trips.append(time.monotonic() - start)
        await echo.send(b"\x00\xff")
        assert await echo.recv() == b"\x00\xff"
        print(
            f"WebSocket echo: median {statistics.median(trips) * 1000:.0f} ms, worst {max(trips) * 1000:.0f} ms"
        )


async def probe(host: str, secret: str, mib: int) -> None:
    proof = {
        "x-flareway-relay-secret": secret,
        "x-flareway-connector-id": secrets.token_hex(16),
    }
    async with (
        await dial(host, "/.flareway/connector", proof),
        await dial(host, "/.flareway/connector/web", proof) as web,
    ):
        connector = Connector(web)
        serving = asyncio.create_task(connector.run())
        try:
            await measure(host, connector, mib)
        finally:
            serving.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await serving


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--mib", type=int, default=32)
    args = parser.parse_args()
    account = Account.from_token_file(args.token_file)
    name, secret = f"flareway-test-do-{secrets.token_hex(4)}", secrets.token_urlsafe(32)
    try:
        host = deploy(account, name, secret)
        asyncio.run(probe(host, secret, args.mib))
    finally:
        print(
            "Worker deleted:",
            account.call("DELETE", f"workers/scripts/{name}?force=true").ok,
        )


if __name__ == "__main__":
    main()

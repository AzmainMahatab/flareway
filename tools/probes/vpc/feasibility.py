# /// script
# requires-python = ">=3.13"
# dependencies = ["aiohttp", "requests"]
# ///
"""Measure what a Workers VPC binding carries to a Named Tunnel: HTTP, SSE, WebSockets, bulk data, offline behavior.

Creates one tunnel, one VPC Service and one Worker named flareway-test-vpc-<random>, and deletes exactly those at the
end, also after a failure. The connector is cloudflared, or flareway's own through the serve_token example.

Usage:
  uv run tools/probes/vpc/feasibility.py --token-file PATH_TO_TOKEN_FILE \
      (--cloudflared PATH | --serve-token PATH) [--origin-ip 127.0.0.1] [--protocol quic|http2] [--out RESULTS.json]
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import json
import logging
import os
import secrets
import tempfile
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web
from cf import LOGGER, Account, worker_script

# Why: the edge accepts a fresh tunnel and a fresh workers.dev route within seconds; two minutes bounds a broken run.
READY_DEADLINE = 120
REQUEST_TIMEOUT = 90
SSE_EVENTS = 6
SSE_INTERVAL = 1.0
# Why: 32 MiB each way is long enough to leave the start-up of the flow window behind, short enough for a probe.
BULK_BYTES = 32 * 1024 * 1024
WS_CHUNK = 32 * 1024


async def echo(request: web.Request) -> web.Response:
    return web.Response(body=await request.read())


async def show_request(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "method": request.method,
            "path": request.path_qs,
            "version": f"{request.version.major}.{request.version.minor}",
            "headers": sorted(name.lower() for name in request.headers),
            "host": request.host,
        }
    )


async def events(request: web.Request) -> web.StreamResponse:
    response = web.StreamResponse(headers={"content-type": "text/event-stream"})
    await response.prepare(request)
    for index in range(SSE_EVENTS):
        await response.write(f"data: {index}\n\n".encode())
        await asyncio.sleep(SSE_INTERVAL)
    return response


async def websocket(request: web.Request) -> web.WebSocketResponse:
    socket = web.WebSocketResponse(max_msg_size=0)
    await socket.prepare(request)
    async for message in socket:
        if message.type == aiohttp.WSMsgType.BINARY:
            await socket.send_bytes(message.data)
        elif message.type == aiohttp.WSMsgType.TEXT:
            await socket.send_str(message.data)
    return socket


async def start_origin(ip: str) -> tuple[web.AppRunner, int]:
    app = web.Application(client_max_size=2 * BULK_BYTES)
    app.router.add_route("*", "/echo", echo)
    app.router.add_get("/events", events)
    app.router.add_get("/ws", websocket)
    app.router.add_route("*", "/{path:.*}", show_request)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, ip, 0)
    await site.start()
    return runner, runner.addresses[0][1]


class Resources:
    """What this run created, deleted newest first."""

    def __init__(self, account: Account) -> None:
        self._account = account
        self._created: list[str] = []

    def created(self, path: str) -> None:
        self._created.append(path)

    async def delete_all(self) -> list[str]:
        left = []
        while self._created:
            path = self._created.pop()
            reply = await asyncio.to_thread(self._account.call, "DELETE", path)
            LOGGER.info("deleted %s: HTTP %s", path, reply.status)
            if not reply.ok:
                left.append(f"{path}: {reply.errors}")
        return left


@contextlib.asynccontextmanager
async def connector(command: list[str], token: str, log: Path) -> AsyncIterator[None]:
    with log.open("ab") as sink:
        process = await asyncio.create_subprocess_exec(
            *command,
            env={**os.environ, "TUNNEL_TOKEN": token},
            stdout=sink,
            stderr=sink,
        )
        try:
            yield
        finally:
            process.terminate()
            await process.wait()


def connector_command(args: argparse.Namespace, port: int) -> list[str]:
    if args.serve_token:
        return [str(args.serve_token), args.protocol, f"{args.origin_ip}:{port}"]
    options = ["--no-autoupdate", "--protocol", args.protocol, "--loglevel", "debug"]
    return [str(args.cloudflared), "tunnel", *options, "run"]


def deploy(
    account: Account, resources: Resources, name: str, origin: tuple[str, int]
) -> dict[str, str]:
    ip, port = origin
    secret = base64.b64encode(secrets.token_bytes(32)).decode()
    tunnel = account.call(
        "POST",
        "cfd_tunnel",
        json={"name": name, "tunnel_secret": secret, "config_src": "local"},
    ).result
    resources.created(f"cfd_tunnel/{tunnel['id']}?cascade=true")
    LOGGER.info("tunnel fields: %s", sorted(tunnel))
    service = account.call(
        "POST",
        "connectivity/directory/services",
        json={
            "type": "http",
            "name": name,
            "http_port": port,
            "host": {"ipv4": ip, "network": {"tunnel_id": tunnel["id"]}},
        },
    ).result
    resources.created(f"connectivity/directory/services/{service['service_id']}")
    LOGGER.info("service fields: %s", sorted(service))
    metadata = {
        "main_module": "worker.js",
        "compatibility_date": "2026-09-01",
        "tags": ["flareway-test"],
        "bindings": [
            {"type": "plain_text", "name": "ORIGIN", "text": f"http://{ip}:{port}"},
            {
                "type": "vpc_service",
                "name": "SERVICE",
                "service_id": service["service_id"],
            },
            {"type": "vpc_network", "name": "NETWORK", "tunnel_id": tunnel["id"]},
        ],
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
    resources.created(f"workers/scripts/{name}")
    _ = account.call(
        "POST",
        f"workers/scripts/{name}/subdomain",
        json={"enabled": True, "previews_enabled": False},
    ).result
    subdomain = account.call("GET", "workers/subdomain").result["subdomain"]
    token = base64.b64encode(
        json.dumps({"a": account.id, "t": tunnel["id"], "s": secret}).encode()
    ).decode()
    return {"url": f"https://{name}.{subdomain}.workers.dev", "token": token}


async def wait_until(session: aiohttp.ClientSession, url: str, want_ok: bool) -> float:
    started = time.monotonic()
    last = "no answer"
    while time.monotonic() - started < READY_DEADLINE:
        try:
            async with session.get(url) as response:
                last = f"{response.status} {(await response.text())[:200]}"
                if (response.status == 200) == want_ok:
                    return round(time.monotonic() - started, 1)
        except aiohttp.ClientError as err:
            last = repr(err)
        await asyncio.sleep(1)
    raise TimeoutError(
        f"{url} did not become {'ready' if want_ok else 'offline'}: {last}"
    )


async def probe_http(session: aiohttp.ClientSession, base: str) -> dict[str, Any]:
    async with session.get(
        f"{base}/a%20b/c?x=1&y=%2F", headers={"x-probe": "1"}
    ) as response:
        if response.status != 200:
            return {"status": response.status, "body": (await response.text())[:300]}
        seen = await response.json()
        return {
            "status": response.status,
            "origin_saw": seen,
            "response_headers": sorted(response.headers),
        }


async def probe_body(session: aiohttp.ClientSession, base: str) -> dict[str, Any]:
    payload = os.urandom(BULK_BYTES)
    started = time.monotonic()
    async with session.post(f"{base}/echo", data=payload) as response:
        returned = await response.read()
    seconds = time.monotonic() - started
    return {
        "status": response.status,
        "identical": returned == payload,
        "round_trip_mib_per_s": round(2 * BULK_BYTES / seconds / 2**20, 2),
    }


async def probe_sse(session: aiohttp.ClientSession, base: str) -> dict[str, Any]:
    started = time.monotonic()
    arrivals = []
    async with session.get(f"{base}/events") as response:
        async for line in response.content:
            if line.startswith(b"data:"):
                arrivals.append(round(time.monotonic() - started, 2))
    return {"status": response.status, "arrival_seconds": arrivals}


async def probe_ws(session: aiohttp.ClientSession, base: str) -> dict[str, Any]:
    async with session.ws_connect(f"{base}/ws", max_msg_size=0) as socket:
        await socket.send_str("ping")
        return {"echo": (await socket.receive()).data}


async def probe_ws_duplex(session: aiohttp.ClientSession, base: str) -> dict[str, Any]:
    chunk = os.urandom(WS_CHUNK)
    count = BULK_BYTES // WS_CHUNK
    async with session.ws_connect(f"{base}/ws", max_msg_size=0) as socket:

        async def send() -> None:
            for _ in range(count):
                await socket.send_bytes(chunk)

        started = time.monotonic()
        sending = asyncio.create_task(send())
        received = 0
        try:
            while received < BULK_BYTES:
                message = await asyncio.wait_for(socket.receive(), REQUEST_TIMEOUT)
                if message.type != aiohttp.WSMsgType.BINARY:
                    break
                received += len(message.data)
        finally:
            sending.cancel()
        seconds = time.monotonic() - started
    return {
        "complete": received == BULK_BYTES,
        "each_way_mib_per_s": round(received / seconds / 2**20, 2),
    }


async def probe_offline(session: aiohttp.ClientSession, base: str) -> dict[str, Any]:
    started = time.monotonic()
    async with session.get(f"{base}/offline") as response:
        return {
            "status": response.status,
            "body": (await response.text())[:300],
            "seconds": round(time.monotonic() - started, 2),
        }


PROBES: dict[str, Callable[[aiohttp.ClientSession, str], Awaitable[dict[str, Any]]]] = {
    "http": probe_http,
    "sse": probe_sse,
    "websocket": probe_ws,
    "body_echo": probe_body,
    "websocket_duplex": probe_ws_duplex,
}


async def measured(probe: Awaitable[dict[str, Any]], label: str) -> dict[str, Any]:
    LOGGER.info("%s started", label)
    started = time.monotonic()
    try:
        outcome = await asyncio.wait_for(probe, REQUEST_TIMEOUT)
    except (aiohttp.ClientError, TimeoutError, ValueError) as err:
        outcome = {"failed": repr(err)[:300]}
    LOGGER.info(
        "%s ended in %.1fs: %s", label, time.monotonic() - started, json.dumps(outcome)
    )
    return outcome


async def run(args: argparse.Namespace) -> dict[str, Any]:
    account = Account.from_token_file(args.token_file)
    resources = Resources(account)
    name = f"flareway-test-vpc-{secrets.token_hex(4)}"
    log = Path(tempfile.gettempdir()) / f"{name}.log"
    LOGGER.info("connector log: %s", log)
    program = args.serve_token or args.cloudflared
    results: dict[str, Any] = {
        "connector": program.stem,
        "protocol": args.protocol,
        "origin_ip": args.origin_ip,
    }
    origin, port = await start_origin(args.origin_ip)
    try:
        deployed = await asyncio.to_thread(
            deploy, account, resources, name, (args.origin_ip, port)
        )
        command = connector_command(args, port)
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)
        ) as session:
            bases = {
                kind: f"{deployed['url']}/{kind}" for kind in ("service", "network")
            }
            for kind, base in bases.items():
                results[kind] = {}
            async with connector(command, deployed["token"], log):
                for kind, base in bases.items():
                    results[kind]["ready_after_s"] = await wait_until(
                        session, f"{base}/ready", want_ok=True
                    )
                    for label, probe in PROBES.items():
                        results[kind][label] = await measured(
                            probe(session, base), f"{kind} {label}"
                        )
            for kind, base in bases.items():
                results[kind]["offline"] = await measured(
                    probe_offline(session, base), f"{kind} offline"
                )
            async with connector(command, deployed["token"], log):
                for kind, base in bases.items():
                    results[kind]["back_after_s"] = await wait_until(
                        session, f"{base}/ready", want_ok=True
                    )
    finally:
        results["not_deleted"] = await resources.delete_all()
        await origin.cleanup()
    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--token-file", type=Path, required=True)
    program = parser.add_mutually_exclusive_group(required=True)
    program.add_argument("--cloudflared", type=Path)
    program.add_argument("--serve-token", type=Path)
    parser.add_argument("--origin-ip", default="127.0.0.1")
    parser.add_argument("--protocol", choices=["quic", "http2"], default="quic")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    LOGGER.setLevel(logging.DEBUG)
    results = asyncio.run(run(args))
    text = json.dumps(results, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8", newline="\n")
    # Why: the results are this program's data output.
    print(text)


if __name__ == "__main__":
    main()

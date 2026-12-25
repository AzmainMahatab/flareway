# /// script
# requires-python = ">=3.14"
# dependencies = ["httpx>=0.28"]
# ///
"""Serve at a name in a real zone: the DNS record, streaming, carrier credentials, a restart and cleanup.

Everything happens at random `flareway-test-` names. The script creates one DNS record itself, to see it refused, and
deletes it; the rest is deleted with `flareway cleanup`, also after a failure. At the end the zone's records have to be
the ones from the start.

Usage: uv run tools/live_zone.py --token-file PATH_TO_TOKEN_FILE --flareway PATH_TO_BINARY --domain ZONE
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
from live_password import (
    check,
    echo,
    reaches_echo,
    read_credentials,
    running,
    until_resolved,
)

LOGGER = logging.getLogger("flareway.live.zone")
EVENTS = 4
EVENT_INTERVAL = 0.5
REFUSAL_DEADLINE = 60
ANNOUNCED = re.compile(r"HTTP: (https://\S+)")


class Zone:
    """The DNS records of one zone, read and written past flareway."""

    def __init__(self, account: str, token: str, domain: str) -> None:
        self.api = httpx.Client(
            base_url="https://api.cloudflare.com/client/v4",
            headers={"Authorization": f"Bearer {token}"},
            timeout=30,
        )
        zones = self.call(
            "GET", "/zones", params={"name": domain, "account.id": account}
        )
        self.path = f"/zones/{zones[0]['id']}/dns_records"

    def call(self, method: str, path: str, **options: Any) -> Any:
        answer = self.api.request(method, path, **options).json()
        if not answer["success"]:
            raise RuntimeError(f"{method} {path} failed: {answer['errors']}")
        return answer["result"]

    def records(self, **query: str) -> dict[str, tuple[Any, ...]]:
        found = self.call("GET", self.path, params={**query, "per_page": "1000"})
        keys = ("type", "name", "content", "proxied", "comment", "modified_on")
        return {
            record["id"]: tuple(record.get(key) for key in keys) for record in found
        }


async def stream_events(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    """An HTTP origin that sends one event at a time."""
    await reader.readuntil(b"\r\n\r\n")
    writer.write(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/event-stream\r\n\r\n"
    )
    with contextlib.suppress(ConnectionError):
        for number in range(EVENTS):
            writer.write(b"data: %d\n\n" % number)
            await writer.drain()
            await asyncio.sleep(EVENT_INTERVAL)
    writer.close()


def read_events(base: str) -> None:
    until_resolved(lambda: httpx.get(base, timeout=30))
    arrivals = []
    with httpx.stream("GET", base, timeout=30) as answer:
        for line in answer.iter_lines():
            if line.startswith("data: "):
                arrivals.append(time.monotonic())
    spread = arrivals[-1] - arrivals[0]
    # Why half: a buffered answer arrives at once, and the network may squeeze an unbuffered one a little.
    check(
        len(arrivals) == EVENTS and spread > EVENT_INTERVAL * (EVENTS - 1) / 2,
        f"{len(arrivals)} events arrive one by one, over {spread:.1f} s",
    )


async def run(args: argparse.Namespace, state: Path) -> None:
    account, token = read_credentials(args.token_file)
    zone = Zone(account, token, args.domain)
    before = zone.records()
    env = {
        **os.environ,
        "FLAREWAY_STATE_DIR": str(state),
        "CLOUDFLARE_ACCOUNT_ID": account,
        "CLOUDFLARE_API_TOKEN": token,
    }
    binary = [str(args.flareway), "--log-dir", str(state / "logs")]
    name = f"flareway-test-{secrets.token_hex(8)}"
    first, second, taken = (f"{name}{tail}.{args.domain}" for tail in ("", "-b", "-c"))
    secret, wrong = state / "secret", state / "wrong"
    secret.write_text(secrets.token_urlsafe(32), encoding="ascii")
    wrong.write_text(secrets.token_urlsafe(32), encoding="ascii")
    web = await asyncio.start_server(stream_events, "127.0.0.1", 0)
    tcp = await asyncio.start_server(echo, "127.0.0.1", 0)
    ports = [server.sockets[0].getsockname()[1] for server in (web, tcp)]
    options = ["--http", str(ports[0]), "--tcp", f"echo={ports[1]}"]
    options += ["--tcp-secret-file", str(secret)]

    def serve(hostname: str) -> list[str]:
        return [*binary, "serve", "--name", name, "--hostname", hostname, *options]

    foreign = None
    try:
        async with running(serve(first), env, ANNOUNCED) as announced:
            base = announced[1]
            check(base == f"https://{first}/", "the address is the chosen hostname")
            made = zone.records(name=first)
            check(len(made) == 1, "it has one DNS record")
            await asyncio.to_thread(read_events, base)
            check(
                await reaches_echo(binary, env, base, "--tcp-secret-file", str(secret)),
                "the shared secret opens the TCP route",
            )
            check(
                not await reaches_echo(
                    binary, env, base, "--tcp-secret-file", str(wrong)
                ),
                "another secret does not",
            )
            check(
                not await reaches_echo(binary, env, base, "--no-auth"),
                "and neither does none",
            )
        async with running(serve(first), env, ANNOUNCED):
            check(zone.records(name=first) == made, "a restart leaves the record alone")
        async with running(serve(second), env, ANNOUNCED):
            check(len(zone.records(name=second)) == 1, "a new hostname gets a record")
            check(not zone.records(name=first), "and the former one is deleted")

        record = {"type": "A", "name": taken, "content": "192.0.2.1", "proxied": False}
        foreign = zone.call("POST", zone.path, json=record)["id"]
        held = zone.records(name=taken)
        refused = await asyncio.create_subprocess_exec(*serve(taken), env=env)
        async with asyncio.timeout(REFUSAL_DEADLINE):
            check(await refused.wait() != 0, "a record of someone else stops serve")
        check(zone.records(name=taken) == held, "and is not changed")
    finally:
        web.close()
        tcp.close()
        cleanup = await asyncio.create_subprocess_exec(
            *binary, "cleanup", "--name", name, env=env
        )
        cleaned = await cleanup.wait() == 0
        if foreign is not None:
            zone.call("DELETE", f"{zone.path}/{foreign}")
        if not cleaned:
            LOGGER.error("cleanup failed; delete the tunnel flareway-%s", name)
    check(cleaned, "cleanup succeeds")
    tunnels = zone.call(
        "GET",
        f"/accounts/{account}/cfd_tunnel",
        params={"name": f"flareway-{name}", "is_deleted": "false"},
    )
    check(not tunnels, "the tunnel is gone")
    check(zone.records() == before, "the zone has the records it had before")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--flareway", type=Path, required=True)
    parser.add_argument("--domain", required=True)
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    with tempfile.TemporaryDirectory(prefix="flareway-zone-") as state:
        asyncio.run(run(args, Path(state)))
    LOGGER.info("all checks passed")


if __name__ == "__main__":
    main()

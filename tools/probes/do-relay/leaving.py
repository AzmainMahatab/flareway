# /// script
# requires-python = ">=3.14"
# dependencies = ["httpx[http2]>=0.28", "requests>=2.32"]
# ///
"""Find out how a Durable Object behind a Worker hears that a browser has left.

A client asks for an answer that never comes, and for one that goes quiet after its first bytes. It also uploads: a little and a
lot that the object never reads, and a lot that the object reads. It leaves each after a few seconds. The object notes when each possible signal fires. This runs once for each set of compatibility flags, all at the same
time. Every `flareway-test-do-` Worker is deleted again.

Usage: uv run tools/probes/do-relay/leaving.py --token-file PATH_TO_TOKEN_FILE
"""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/probes/vpc"))
from cf import Account, worker_script

SIGNAL, PASSTHROUGH = "enable_request_signal", "request_signal_passthrough"
FLAGS = ([], [SIGNAL], [SIGNAL, PASSTHROUGH])
READY_WITHIN = 60
STAYS = 5
WATCHED = 25
KIB = 1024
UPLOADS = {"unread-little": 16 * KIB, "unread": 4096 * KIB, "read": 4096 * KIB}


def deploy(account: Account, name: str, flags: list[str]) -> str:
    metadata = {
        "main_module": "probe.js",
        "compatibility_date": "2026-09-01",
        "compatibility_flags": flags,
        "bindings": [
            {"type": "durable_object_namespace", "name": "HUB", "class_name": "Hub"}
        ],
        "migrations": {"new_tag": "v1", "new_sqlite_classes": ["Hub"]},
    }
    files = {
        "metadata": (None, json.dumps(metadata), "application/json"),
        "probe.js": (
            "probe.js",
            worker_script(Path(__file__).with_suffix(".ts")),
            "application/javascript+module",
        ),
    }
    _ = account.call("PUT", f"workers/scripts/{name}", files=files).result
    _ = account.call(
        "POST", f"workers/scripts/{name}/subdomain", json={"enabled": True}
    ).result
    return f"https://{name}.{account.call('GET', 'workers/subdomain').result['subdomain']}.workers.dev"


async def leave(base: str, path: str, http2: bool) -> None:
    """Asks for `path` and closes the connection after some seconds."""
    name = f"{path}-{'h2' if http2 else 'h1'}"
    method, body = ("PUT", bytes(UPLOADS[path])) if path in UPLOADS else ("GET", None)
    async with httpx.AsyncClient(base_url=base, http2=http2, timeout=30) as client:
        try:
            async with (
                asyncio.timeout(STAYS),
                client.stream(
                    method, f"/{path}", params={"id": name}, content=body
                ) as answer,
            ):
                async for _ in answer.aiter_raw():
                    pass
        except TimeoutError:
            return
    raise RuntimeError(f"{name}: the answer ended by itself")


async def probe(account: Account, flags: list[str]) -> str:
    name = f"flareway-test-do-{secrets.token_hex(4)}"
    base = await asyncio.to_thread(deploy, account, name, flags)
    try:
        async with httpx.AsyncClient(base_url=base, timeout=30) as client:
            async with asyncio.timeout(READY_WITHIN):
                while (await client.get("/log")).status_code != httpx.codes.OK:
                    await asyncio.sleep(1)
            paths = ("wait", "quiet", *UPLOADS)
            cases = [(path, http2) for path in paths for http2 in (0, 1)]
            await asyncio.gather(*(leave(base, path, bool(h2)) for path, h2 in cases))
            await asyncio.sleep(WATCHED)
            notes = (await client.get("/log")).json()
    finally:
        await asyncio.to_thread(
            account.call, "DELETE", f"workers/scripts/{name}?force=true"
        )
    asked = {who: at for who, what, at in notes if what == "asked"}
    lines = [f"flags {flags}:"]
    for who, start in sorted(asked.items()):
        heard = [
            f"{what} {at - start} ms"
            for id_, what, at in notes
            if id_ == who and what != "asked"
        ]
        lines.append(f"  {who}: {', '.join(heard) or 'nothing'}")
    return "\n".join(lines)


async def run(account: Account) -> None:
    for result in await asyncio.gather(
        *(probe(account, flags) for flags in FLAGS), return_exceptions=True
    ):
        print(result)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token-file", type=Path, required=True)
    asyncio.run(run(Account.from_token_file(parser.parse_args().token_file)))


if __name__ == "__main__":
    main()

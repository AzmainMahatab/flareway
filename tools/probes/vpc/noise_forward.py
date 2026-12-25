# /// script
# requires-python = ">=3.13"
# dependencies = []
# ///
"""Send bulk data both ways at once through `flareway forward` and a Noise-encrypted TCP route on the vpc backend.

Creates one Worker and one tunnel through `flareway serve`, and deletes both with `flareway cleanup`, also after a
failure.

Usage: uv run tools/probes/vpc/noise_forward.py --token-file PATH_TO_TOKEN_FILE --flareway PATH_TO_BINARY
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import logging
import os
import re
import secrets
import signal
import sys
import tempfile
import time
from collections.abc import AsyncIterator
from pathlib import Path

LOGGER = logging.getLogger("flareway.probe.noise")
# Why: long enough to leave the start of the flow window behind, short enough for a probe.
BULK_BYTES = 32 * 1024 * 1024
CHUNK = 64 * 1024
# Why: serve itself gives up after a two-minute readiness wait, which follows the deployment.
START_DEADLINE = 180
TRANSFER_DEADLINE = 180
STOP_DEADLINE = 45


def read_credentials(path: Path) -> tuple[str, str]:
    lines = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return lines[lines.index("Account ID") + 1], lines[
        lines.index("Your API Token") + 1
    ]


async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while chunk := await reader.read(CHUNK):
        writer.write(chunk)
        await writer.drain()
    writer.close()


@contextlib.asynccontextmanager
async def running(
    command: list[str], env: dict[str, str], ready: re.Pattern[str]
) -> AsyncIterator[re.Match[str]]:
    """Runs `command` until the block ends, once it printed a line that matches `ready`."""
    flags = (
        0x200 if sys.platform == "win32" else 0
    )  # CREATE_NEW_PROCESS_GROUP, which CTRL_BREAK needs
    process = await asyncio.create_subprocess_exec(
        *command, env=env, stdout=asyncio.subprocess.PIPE, creationflags=flags
    )
    assert process.stdout is not None
    try:
        async with asyncio.timeout(START_DEADLINE):
            while line := (await process.stdout.readline()).decode():
                if found := ready.search(line):
                    break
            else:
                raise RuntimeError(f"{command[1]} ended without the expected line")
        yield found
    finally:
        if process.returncode is None:
            process.send_signal(
                signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGTERM
            )
        async with asyncio.timeout(STOP_DEADLINE):
            await process.wait()


async def transfer(port: int) -> float:
    """Echoes random data and returns the rate in MiB/s each way."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    block = secrets.token_bytes(1024 * 1024)
    sent, received = hashlib.sha256(), hashlib.sha256()
    started = time.monotonic()

    async def send() -> None:
        for start in range(0, BULK_BYTES, len(block)):
            chunk = start.to_bytes(8, "big") + block[8:]
            sent.update(chunk)
            writer.write(chunk)
            await writer.drain()

    # Why it stops at the last byte: a carrier has no half-close, so ending the sending side would cut the echo short.
    async def receive() -> int:
        total = 0
        while total < BULK_BYTES and (chunk := await reader.read(CHUNK)):
            received.update(chunk)
            total += len(chunk)
        return total

    async with asyncio.timeout(TRANSFER_DEADLINE), asyncio.TaskGroup() as group:
        group.create_task(send())
        receiving = group.create_task(receive())
    seconds = time.monotonic() - started
    writer.close()
    if receiving.result() != BULK_BYTES or sent.digest() != received.digest():
        raise RuntimeError(
            f"the echo differs: {receiving.result()} of {BULK_BYTES} bytes came back"
        )
    return BULK_BYTES / seconds / 2**20


async def run(args: argparse.Namespace, state: Path) -> None:
    account, token = read_credentials(args.token_file)
    env = {
        **os.environ,
        "CLOUDFLARE_ACCOUNT_ID": account,
        "CLOUDFLARE_API_TOKEN": token,
        "FLAREWAY_STATE_DIR": str(state),
    }
    name = f"flareway-test-{secrets.token_hex(8)}"
    binary = [str(args.flareway), "--log-dir", str(state / "logs")]
    origin = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = origin.sockets[0].getsockname()[1]
    serve = [
        *binary,
        "serve",
        "--name",
        name,
        "--backend",
        "vpc",
        "--tcp",
        f"echo={port}",
        "--e2e",
    ]
    announced = re.compile(r"TCP \(echo\): flareway forward (\S+) .*--e2e-pubkey (\S+)")
    try:
        for start in ("first start", "restart"):
            started = time.monotonic()
            async with running(serve, env, announced) as tunnel:
                LOGGER.info("%s: live after %.1f s", start, time.monotonic() - started)
                target, pubkey = tunnel.groups()
                forward = [
                    *binary,
                    "forward",
                    target,
                    "--listen",
                    "0",
                    "--e2e-pubkey",
                    pubkey,
                ]
                async with running(
                    forward, env, re.compile(r"Listening on 127\.0\.0\.1:(\d+)")
                ) as listening:
                    rate = await transfer(int(listening[1]))
                LOGGER.info(
                    "%s: %d MiB identical each way at %.2f MiB/s",
                    start,
                    BULK_BYTES // 2**20,
                    rate,
                )
    finally:
        cleanup = await asyncio.create_subprocess_exec(
            *binary, "cleanup", "--name", name, env=env
        )
        if await cleanup.wait() != 0:
            LOGGER.error(
                "cleanup failed; delete the Worker %s and the tunnel flareway-%s",
                name,
                name,
            )
        origin.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--flareway", type=Path, required=True)
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    with tempfile.TemporaryDirectory(prefix="flareway-noise-") as state:
        asyncio.run(run(args, Path(state)))


if __name__ == "__main__":
    main()

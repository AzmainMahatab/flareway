# /// script
# requires-python = ">=3.13"
# dependencies = ["aiohttp", "asyncssh", "requests"]
# ///
"""Run the real OpenSSH client through a Durable Object, also while connections are cut and the object is killed.

Each SSH connection is one link: a byte stream with offsets, so that an end which lost its socket dials again and goes on
where the other end stopped receiving. SSH never sees the cut. Uses transport.py's Worker, ledger and clean-up.

Usage: uv run tools/probes/do-relay/ssh.py --token-file PATH_TO_TOKEN_FILE --ledger PATH [--only NAME ...]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import logging
import secrets
import tempfile
import time
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

import aiohttp
import asyncssh
from transport import MIB, Account, Ledger, Probe, deploy, ready, speed, spread

LOGGER = logging.getLogger("flareway.probe.ssh")
FILE_BYTES = 32 * MIB
# Why: larger messages spend fewer of the daily units; round two measured no loss of speed up to 4 MiB.
LARGEST_MESSAGE = MIB
# Why: several times what one round trip holds on this line, and far below the object's 128 MB.
WINDOW = 8 * MIB
CONFIRM_EVERY = 2 * MIB
# Why: an eighth of OpenSSH's 2 MiB channel window, so that gathering never empties the line.
ENOUGH = 256 * 1024


def ssh_options(folder: Path) -> list[str]:
    # Why: ssh must be able to write the host key somewhere; the folder is deleted with the run.
    known_hosts = (folder / "known_hosts").as_posix()
    options = {
        "StrictHostKeyChecking": "no",
        "UserKnownHostsFile": known_hosts,
        "LogLevel": "ERROR",
        "BatchMode": "yes",
    }
    return ["-F", "none"] + [f"-o{name}={value}" for name, value in options.items()]


@dataclass
class Stats:
    counts: Counter[str] = field(default_factory=Counter)

    def __str__(self) -> str:
        data = self.counts["data"] or 1
        return (
            f"{self.counts['data']} data messages of {self.counts['bytes'] // data // 1024} KiB on average, "
            f"{self.counts['confirm']} confirmations, {self.counts['dial']} dials, "
            f"{self.counts['resent'] / MIB:.1f} MiB sent again"
        )


class Link:
    """One end of a resumable byte stream between a local TCP connection and the Durable Object."""

    def __init__(
        self,
        probe: Probe,
        path: str,
        stats: Stats,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        gather: float,
    ) -> None:
        self.gather = gather
        self.probe, self.path, self.stats = probe, path, stats
        self.reader, self.writer = reader, writer
        self.unconfirmed = bytearray()
        self.base = 0
        self.next = 0
        self.received = 0
        self.confirmed = 0
        self.changed = asyncio.Event()
        self.socket: aiohttp.ClientWebSocketResponse | None = None

    async def run(self) -> None:
        tasks = [
            asyncio.create_task(step())
            for step in (self.read_local, self.send, self.receive)
        ]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            self.writer.close()
            if self.socket:
                await self.socket.close()

    async def read_local(self) -> None:
        while data := await self.reader.read(256 * 1024):
            self.unconfirmed += data
            self.changed.set()
            while len(self.unconfirmed) >= WINDOW:
                await asyncio.sleep(0.005)
        # Lets the last bytes leave before the link closes.
        async with asyncio.timeout(10):
            while self.next < self.base + len(self.unconfirmed):
                await asyncio.sleep(0.01)

    async def send(self) -> None:
        last = 0.0
        while True:
            await self.changed.wait()
            self.changed.clear()
            while self.socket and self.next < self.base + len(self.unconfirmed):
                # A key pressed after a pause leaves at once; data right behind other data is gathered first.
                since = time.monotonic() - last
                deadline = time.monotonic() + self.gather - since
                while (
                    self.base + len(self.unconfirmed) - self.next < ENOUGH
                    and time.monotonic() < deadline
                ):
                    await asyncio.sleep(0.005)
                if not self.socket:
                    break
                last = time.monotonic()
                start = self.next - self.base
                data = bytes(self.unconfirmed[start : start + LARGEST_MESSAGE])
                offset = self.next
                self.next += len(data)
                self.count("data")
                self.stats.counts["bytes"] += len(data)
                try:
                    await self.socket.send_bytes(offset.to_bytes(8) + data)
                except (aiohttp.ClientError, ConnectionError):
                    break

    def count(self, kind: str) -> None:
        self.probe.ledger.spend()
        self.stats.counts[kind] += 1

    async def tell(self, kind: str) -> None:
        self.count("confirm")
        self.confirmed = self.received
        if self.socket:
            with contextlib.suppress(aiohttp.ClientError, ConnectionError):
                await self.socket.send_str(
                    json.dumps({"kind": kind, "have": self.received})
                )

    async def receive(self) -> None:
        while True:
            self.count("dial")
            try:
                async with self.probe.http.ws_connect(
                    self.probe.url(self.path), max_msg_size=0
                ) as socket:
                    self.socket = socket
                    await self.tell("hello")
                    self.changed.set()
                    async for message in socket:
                        await self.take(message)
            except (aiohttp.ClientError, ConnectionError) as err:
                LOGGER.debug("dial failed: %r", err)
            self.socket = None
            await asyncio.sleep(0.1)

    async def take(self, message: aiohttp.WSMessage) -> None:
        if message.type is aiohttp.WSMsgType.BINARY:
            offset = int.from_bytes(message.data[:8])
            fresh = message.data[8 + self.received - offset :]
            if offset > self.received or not fresh:
                return
            self.received += len(fresh)
            self.writer.write(fresh)
            await self.writer.drain()
            if self.received - self.confirmed >= CONFIRM_EVERY:
                await self.tell("confirm")
            return
        said = json.loads(message.data)
        if said["have"] > self.base:
            del self.unconfirmed[: said["have"] - self.base]
            self.base = said["have"]
        self.next = max(self.next, self.base)
        if said["kind"] != "confirm":
            self.stats.counts["resent"] += max(0, self.next - said["have"])
            self.next = self.base
            if said["kind"] == "hello":
                await self.tell("welcome")
        self.changed.set()


class OpenServer(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        return False


async def echo_keys(process: asyncssh.SSHServerProcess[bytes]) -> None:
    while data := await process.stdin.read(1024):
        process.stdout.write(data)
    process.exit(0)


@dataclass
class Bench:
    probe: Probe
    folder: Path
    ssh_port: int
    gather: float = 0.0
    stats: Stats = field(default_factory=Stats)
    sessions: list[str] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)

    @contextlib.asynccontextmanager
    async def through_object(self) -> AsyncIterator[int]:
        """A local port whose connections reach the SSH server only through Durable Objects."""
        self.stats, self.sessions, self.links = Stats(), [], []
        tasks: set[asyncio.Task[None]] = set()

        async def connect(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            session = secrets.token_hex(6)
            self.sessions.append(session)
            far = await asyncio.open_connection("127.0.0.1", self.ssh_port)
            for side, ends in (("a", (reader, writer)), ("b", far)):
                link = Link(
                    self.probe, f"link/{session}/{side}", self.stats, *ends, self.gather
                )
                self.links.append(link)
                task = asyncio.create_task(link.run())
                tasks.add(task)

        server = await asyncio.start_server(connect, "127.0.0.1", 0)
        try:
            yield server.sockets[0].getsockname()[1]
        finally:
            server.close()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def copy(self, port: int, upload: bool) -> str:
        source = self.folder / "source.bin"
        target = self.folder / f"copy-{secrets.token_hex(4)}.bin"
        remote = "probe@127.0.0.1:"
        ends = (
            [str(source), f"{remote}/{target.name}"]
            if upload
            else [f"{remote}/{source.name}", str(target)]
        )
        start = time.monotonic()
        process = await asyncio.create_subprocess_exec(
            "scp",
            *ssh_options(self.folder),
            "-P",
            str(port),
            *ends,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            async with asyncio.timeout(75):
                _, complaint = await process.communicate()
        finally:
            if process.returncode is None:
                process.kill()
        took = time.monotonic() - start
        # Why: asyncssh ends an SFTP session without an exit status, so scp exits with 1 after a complete copy, also with
        # no relay in between. The checksum decides instead.
        if not target.exists():
            return f"scp copied nothing: {complaint.decode(errors='replace')[:200]}"
        same = await asyncio.to_thread(lambda: digest(source) == digest(target))
        target.unlink()
        return f"{speed(FILE_BYTES, took)}, {'identical' if same else 'DAMAGED'}"


def digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


async def local(bench: Bench) -> str:
    return await bench.copy(bench.ssh_port, True)


async def upload(bench: Bench) -> str:
    async with bench.through_object() as port:
        return f"{await bench.copy(port, True)}; {bench.stats}"


def gathering(
    seconds: float, test: Callable[[Bench], Awaitable[str]]
) -> Callable[[Bench], Awaitable[str]]:
    async def run_test(bench: Bench) -> str:
        bench.gather = seconds
        try:
            return await test(bench)
        finally:
            bench.gather = 0.0

    return run_test


async def download(bench: Bench) -> str:
    async with bench.through_object() as port:
        return f"{await bench.copy(port, False)}; {bench.stats}"


async def two_copies(bench: Bench) -> str:
    async with bench.through_object() as port:
        start = time.monotonic()
        one, two = await asyncio.gather(bench.copy(port, True), bench.copy(port, True))
        together = speed(2 * FILE_BYTES, time.monotonic() - start)
        return f"together {together}; {one}; {two}; {bench.stats}"


async def with_cuts(bench: Bench, cut: Callable[[int], Awaitable[None]]) -> str:
    async with bench.through_object() as port:
        copying = asyncio.create_task(bench.copy(port, True))
        cuts = 0
        while not (await asyncio.wait([copying], timeout=2.5))[0]:
            await cut(cuts)
            cuts += 1
        return f"{await copying}; {cuts} cuts; {bench.stats}"


async def cut_sockets(bench: Bench) -> str:
    async def cut(index: int) -> None:
        socket = bench.links[index % 2].socket
        if socket and socket._response.connection:
            socket._response.connection.transport.abort()

    return await with_cuts(bench, cut)


async def kill_object(bench: Bench) -> str:
    async def cut(_: int) -> None:
        bench.probe.ledger.spend(2)
        async with bench.probe.http.get(
            bench.probe.url(f"abort/{bench.sessions[0]}")
        ) as reply:
            await reply.read()

    return await with_cuts(bench, cut)


async def typing(bench: Bench, port: int) -> str:
    process = await asyncio.create_subprocess_exec(
        "ssh",
        *ssh_options(bench.folder),
        "-T",
        "-p",
        str(port),
        "probe@127.0.0.1",
        "echo",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    assert process.stdin and process.stdout
    delays = []
    try:
        async with asyncio.timeout(60):
            for index in range(41):
                start = time.monotonic()
                process.stdin.write(b"k")
                await process.stdin.drain()
                await process.stdout.readexactly(1)
                # The first one also waits for the login.
                if index:
                    delays.append(time.monotonic() - start)
                await asyncio.sleep(0.05)
    finally:
        process.kill()
        await process.wait()
    return f"key to echo {spread(delays)}"


async def keys(bench: Bench) -> str:
    async with bench.through_object() as port:
        return f"{await typing(bench, port)}; {bench.stats}"


async def keys_during_copy(bench: Bench) -> str:
    async with bench.through_object() as port:
        copying = asyncio.create_task(bench.copy(port, True))
        await asyncio.sleep(1.5)
        typed = await typing(bench, port)
        return f"{typed}; meanwhile {await copying}"


TESTS: dict[str, Callable[[Bench], Awaitable[str]]] = {
    "local": local,
    "keys": keys,
    "upload": upload,
    "download": download,
    "keys-copy": keys_during_copy,
    "cut-sockets": cut_sockets,
    "kill-object": kill_object,
    "upload-30": gathering(0.03, upload),
    "upload-100": gathering(0.1, upload),
    "upload-200": gathering(0.2, upload),
    "two-copies": gathering(0.1, two_copies),
    "keys-100": gathering(0.1, keys),
    "kill-100": gathering(0.1, kill_object),
}


async def run(args: argparse.Namespace) -> None:
    account = Account.from_token_file(args.token_file)
    ledger = Ledger(args.ledger)
    name = f"flareway-test-do-{secrets.token_hex(4)}"
    key = secrets.token_urlsafe(24)
    try:
        probe = Probe(await asyncio.to_thread(deploy, account, name, key), key, ledger)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            source = Path(folder) / "source.bin"
            source.write_bytes(secrets.token_bytes(FILE_BYTES))
            async with (
                probe.http,
                asyncssh.listen(
                    "127.0.0.1",
                    0,
                    server_factory=OpenServer,
                    server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
                    process_factory=echo_keys,
                    sftp_factory=lambda channel: asyncssh.SFTPServer(
                        channel, chroot=folder.encode()
                    ),
                    encoding=None,
                ) as server,
            ):
                await ready(probe)
                bench = Bench(probe, Path(folder), server.get_port())
                for test in args.only or TESTS:
                    before = ledger.days[ledger.day]
                    try:
                        outcome = await TESTS[test](bench)
                    except (
                        aiohttp.ClientError,
                        OSError,
                        RuntimeError,
                        asyncio.IncompleteReadError,
                    ) as err:
                        outcome = f"FAILED {err!r}; {bench.stats}"
                    ledger.save()
                    spent = ledger.days[ledger.day] - before
                    LOGGER.info("%-11s %s (%d units)", test, outcome, spent)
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
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    asyncio.run(run(args))


if __name__ == "__main__":
    main()

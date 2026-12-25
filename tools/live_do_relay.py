# /// script
# requires-python = ">=3.14"
# dependencies = ["asyncssh>=2.21", "httpx>=0.28"]
# ///
"""Copy files over real SSH through the do-relay backend while Cloudflare drops every connection.

`scp` runs through `flareway proxy` against an SSH server on loopback. The check deploys the relay's own script again with one
more path, whose random name is known only to it, that kills the Durable Object. This is what an eviction does, and it
drops the sockets of both ends. (A deployment alone leaves them open.) The connector's log shows whether connections were
lost; a run without any fails, because it proved nothing. A copy passes only if the file arrives with the same SHA-256.
One `flareway-test-` Worker is created, and deleted with `flareway cleanup`, also after a failure.

Usage: uv run tools/live_do_relay.py --token-file PATH_TO_TOKEN_FILE --flareway PATH_TO_BINARY [--mib 64] [--cuts 2]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import statistics
import tempfile
import time
from pathlib import Path

import asyncssh
import httpx
from live_password import check, echo, reaches_echo, read_credentials, running

LOGGER = logging.getLogger("flareway.live.do_relay")
ANNOUNCED = re.compile(r"^SSH: .*<user>@(\S+)")
MIB = 1024 * 1024
SCRIPTS = Path(__file__).resolve().parents[1] / "crates/flareway-relay/src"
MODULES = ("relay.js", "hub.js", "shared.js")
COMPATIBILITY_DATE = "2026-09-01"
# Why: the new version reached the test location within a few seconds; a minute covers a slow one.
KILL_DEADLINE = 60
KEYS_TYPED = 20
# What the connector logs when its control socket ends.
LOST = "the relay connection is gone"
# Why: below this a copy is stuck rather than slow; the slowest line tested carried 2.4 MiB/s.
SLOWEST_MIB_PER_SECOND = 0.5
COMMAND_DEADLINE = 60
# Why: one message tells the client; without it, the client would wait for ten minutes.
TOLD_WITHIN = 15


class OpenServer(asyncssh.SSHServer):
    """Lets everyone in; it listens on loopback only, behind the credential under test."""

    def begin_auth(self, username: str) -> bool:
        return False


async def echo_keys(process: asyncssh.SSHServerProcess[bytes]) -> None:
    while data := await process.stdin.read(1024):
        process.stdout.write(data)
    process.exit(0)


async def command(*words: str, env: dict[str, str]) -> str:
    process = await asyncio.create_subprocess_exec(
        *words, env=env, stdout=asyncio.subprocess.PIPE
    )
    async with asyncio.timeout(COMMAND_DEADLINE):
        output, _ = await process.communicate()
    if process.returncode:
        raise RuntimeError(f"{words[1:]} failed with exit code {process.returncode}")
    return output.decode().strip()


def write_random(path: Path, mib: int) -> str:
    digest = hashlib.sha256()
    with path.open("wb") as file:
        for _ in range(mib):
            chunk = secrets.token_bytes(MIB)
            digest.update(chunk)
            file.write(chunk)
    return digest.hexdigest()


def digest_of(path: Path) -> str | None:
    if not path.exists():
        return None
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


class Session:
    """What the checks share: the binary, its environment, and how OpenSSH reaches the server."""

    def __init__(
        self, binary: list[str], env: dict[str, str], folder: Path, key: Path, base: str
    ) -> None:
        self.env, self.folder, self.key = env, folder, key
        self.host = base.removeprefix("https://")
        proxy = [*binary, "proxy", "%h", "--key-file", str(key)]
        quoted = " ".join(f'"{word}"'.replace("\\", "/") for word in proxy)
        options = {
            "ProxyCommand": quoted,
            "StrictHostKeyChecking": "no",
            "UserKnownHostsFile": (folder / "known_hosts").as_posix(),
            "LogLevel": "ERROR",
            "BatchMode": "yes",
        }
        self.options = ["-F", "none"]
        self.options += [f"-o{name}={value}" for name, value in options.items()]

    async def copy(self, source: str, target: str, mib: int) -> float:
        started = time.monotonic()
        process = await asyncio.create_subprocess_exec(
            "scp", *self.options, source, target, env=self.env
        )
        try:
            async with asyncio.timeout(60 + mib / SLOWEST_MIB_PER_SECOND):
                # Why the exit code does not count: asyncssh ends SFTP without one. The caller compares the files.
                await process.wait()
        finally:
            if process.returncode is None:
                process.kill()
        return mib / (time.monotonic() - started)

    async def open_shell(self) -> asyncio.subprocess.Process:
        """An SSH session that has echoed one key."""
        process = await asyncio.create_subprocess_exec(
            "ssh",
            *self.options,
            f"live@{self.host}",
            env=self.env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
        )
        assert process.stdin is not None and process.stdout is not None
        process.stdin.write(b"k")
        async with asyncio.timeout(COMMAND_DEADLINE):
            await process.stdout.readexactly(1)
        return process

    async def typing_delay(self) -> float:
        """The median time in milliseconds from a key press to its echo."""
        process = await self.open_shell()
        assert process.stdin is not None and process.stdout is not None
        delays = []
        async with asyncio.timeout(COMMAND_DEADLINE):
            for _ in range(KEYS_TYPED):
                pressed = time.monotonic()
                process.stdin.write(b"k")
                await process.stdin.drain()
                await process.stdout.readexactly(1)
                delays.append(1000 * (time.monotonic() - pressed))
            process.stdin.close()
            await process.wait()
        return statistics.median(delays)


class Killer:
    """Kills the Worker's Durable Object on request."""

    def __init__(self, http: httpx.AsyncClient, base: str) -> None:
        self.http = http
        self.path = f"/.flareway/kill-{secrets.token_hex(16)}"
        self.url = base + self.path
        self.ready = f"{base}/.flareway/ready"

    def modules(self) -> dict[str, str]:
        """The relay's script with the path that kills the object."""
        modules = {
            name: (SCRIPTS / name).read_text(encoding="utf-8") for name in MODULES
        }
        additions = {
            "  if (path === READY_PATH)": f'  if (path === "{self.path}") return askHub(hub, "/kill", {{}});\n',
            "    if (pathname === HUB_READY)": '    if (pathname === "/kill") this.ctx.abort("live check");\n',
        }
        for before, addition in additions.items():
            if modules["hub.js"].count(before) != 1:
                raise RuntimeError(f"hub.js has changed: {before.strip()} not found")
            modules["hub.js"] = modules["hub.js"].replace(before, addition + before)
        return modules

    async def install(self, account: str, name: str) -> None:
        script = f"https://api.cloudflare.com/client/v4/accounts/{account}/workers/scripts/{name}"
        metadata = {
            "main_module": MODULES[0],
            "compatibility_date": COMPATIBILITY_DATE,
            "keep_bindings": ["secret_text", "durable_object_namespace"],
            "tags": ["flareway"],
        }
        files = {"metadata": (None, json.dumps(metadata), "application/json")}
        for module, source in self.modules().items():
            files[module] = (module, source, "application/javascript+module")
        uploaded = await self.http.post(f"{script}/versions", files=files)
        uploaded.raise_for_status()
        version = {
            "version_id": uploaded.json()["result"]["id"],
            "percentage": 100,
        }
        deployment = {"strategy": "percentage", "versions": [version]}
        deployed = await self.http.post(f"{script}/deployments", json=deployment)
        deployed.raise_for_status()
        async with asyncio.timeout(KILL_DEADLINE):
            while not await self.kill():
                await asyncio.sleep(1)
            # Why: an open session waits for the connector to dial again, but a new one is refused meanwhile.
            async with httpx.AsyncClient() as anonymous:
                while (
                    await anonymous.get(self.ready)
                ).status_code != httpx.codes.NO_CONTENT:
                    await asyncio.sleep(0.2)

    async def kill(self) -> bool:
        """Whether the object died: the Worker reports the failed call, with the reason, as an offline page."""
        async with httpx.AsyncClient() as anonymous:
            answer = await anonymous.get(self.url)
        return "live check" in answer.headers.get("x-flareway-offline-reason", "")

    async def kill_during(self, seconds: float, times: int) -> None:
        for _ in range(times):
            await asyncio.sleep(seconds / (times + 1))
            if not await self.kill():
                raise RuntimeError("the Durable Object was not killed")
            LOGGER.info("killed the Durable Object")


def lost_connections(logs: Path) -> int:
    texts = (
        path.read_text(encoding="utf-8") for path in logs.rglob("*") if path.is_file()
    )
    return sum(text.count(LOST) for text in texts)


async def exercise(
    session: Session,
    killer: Killer,
    files: Path,
    args: argparse.Namespace,
) -> None:
    LOGGER.info("typing delay: %.0f ms", await session.typing_delay())
    expected = await asyncio.to_thread(write_random, files / "source.bin", args.mib)
    local = session.folder / "down.bin"
    remote = f"live@{session.host}"
    copies = {
        "up": (
            (files / "source.bin").as_posix(),
            f"{remote}:/up.bin",
            files / "up.bin",
        ),
        "down": (f"{remote}:/source.bin", local.as_posix(), local),
    }
    logs = session.folder / "logs"
    for direction, (source, target, arrived) in copies.items():
        lost_before = lost_connections(logs)
        # Why 5 MiB/s: spreads the cuts over the shortest time that a tested line needed.
        cutting = asyncio.create_task(killer.kill_during(args.mib / 5, args.cuts))
        speed = await session.copy(source, target, args.mib)
        in_time = cutting.done()
        await cutting
        same = await asyncio.to_thread(digest_of, arrived) == expected
        check(same, f"{args.mib} MiB {direction} arrive intact at {speed:.2f} MiB/s")
        LOGGER.info("all cuts fell into the copy: %s", in_time)
        lost = lost_connections(logs) - lost_before
        check(lost > 0 or not args.cuts, f"the relay connection was lost {lost} times")
    LOGGER.info("typing delay afterwards: %.0f ms", await session.typing_delay())


async def run(args: argparse.Namespace, folder: Path) -> None:
    account, token = read_credentials(args.token_file)
    env = {
        **os.environ,
        "FLAREWAY_STATE_DIR": str(folder / "state"),
        "CLOUDFLARE_ACCOUNT_ID": account,
        "CLOUDFLARE_API_TOKEN": token,
    }
    binary = [str(args.flareway.resolve()), "--log-dir", str(folder / "logs")]
    name = f"flareway-test-{secrets.token_hex(8)}"
    key, stranger, policy = (
        folder / part for part in ("key.pem", "stranger.pem", "policy.json")
    )
    for path in (key, stranger):
        await command(*binary, "keygen", "--out", str(path), env=env)
    public = await command(*binary, "keygen", "--public-key", str(key), env=env)
    await command(*binary, "policy", "init", str(policy), env=env)
    grant = ["--sub", "live", "--pubkey", public, "--scope", "ssh", "--scope", "tcp:*"]
    await command(*binary, "policy", "key", "add", str(policy), *grant, env=env)

    files = folder / "files"
    files.mkdir()
    tcp = await asyncio.start_server(echo, "127.0.0.1", 0)
    ssh = await asyncssh.listen(
        "127.0.0.1",
        0,
        server_factory=OpenServer,
        server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
        process_factory=echo_keys,
        sftp_factory=lambda channel: asyncssh.SFTPServer(
            channel, chroot=os.fsencode(files)
        ),
        encoding=None,
    )
    serve = [*binary, "serve", "--name", name, "--backend", "do-relay"]
    serve += ["--ssh", str(ssh.get_port())]
    serve += ["--tcp", f"echo={tcp.sockets[0].getsockname()[1]}"]
    serve += ["--access-policy", str(policy)]
    try:
        async with running(serve, env, ANNOUNCED) as announced:
            base = f"https://{announced[1]}"
            LOGGER.info("serving")
            check(
                await reaches_echo(binary, env, base, "--key-file", str(key)),
                "an authorized key opens the TCP route",
            )
            check(
                not await reaches_echo(binary, env, base, "--key-file", str(stranger)),
                "another key does not",
            )
            check(
                not await reaches_echo(binary, env, base, "--no-auth"),
                "and neither does none",
            )
            session = Session(binary, env, folder, key, base)
            authorization = {"Authorization": f"Bearer {token}"}
            async with httpx.AsyncClient(headers=authorization, timeout=30) as http:
                killer = Killer(http, base)
                await killer.install(account, name)
                await exercise(session, killer, files, args)
            open_session = await session.open_shell()
            stopping = time.monotonic()
        LOGGER.info("serve stopped in %.1f s", time.monotonic() - stopping)
        async with asyncio.timeout(TOLD_WITHIN):
            await open_session.wait()
        LOGGER.info("ok: a session that was open when serve stopped ends too")
        async with running(serve, env, ANNOUNCED):
            check(
                await reaches_echo(binary, env, base, "--key-file", str(key)),
                "it serves again after a restart",
            )
    finally:
        tcp.close()
        ssh.close()
        cleaned = False
        with contextlib.suppress(RuntimeError, TimeoutError):
            await command(*binary, "cleanup", "--name", name, env=env)
            cleaned = True
        if not cleaned:
            LOGGER.error("cleanup failed; delete the Worker %s", name)
    check(cleaned, "cleanup succeeds")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--flareway", type=Path, required=True)
    parser.add_argument("--mib", type=int, default=64, help="size of each copy")
    parser.add_argument(
        "--cuts", type=int, default=2, help="how often the object dies per copy"
    )
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    with tempfile.TemporaryDirectory(
        prefix="flareway-do-relay-", ignore_cleanup_errors=True
    ) as folder:
        asyncio.run(run(args, Path(folder)))
    LOGGER.info("all checks passed")


if __name__ == "__main__":
    main()

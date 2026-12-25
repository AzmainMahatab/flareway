# /// script
# requires-python = ">=3.14"
# dependencies = ["aiohttp>=3.13", "asyncssh>=2.21", "httpx>=0.28"]
# ///
"""Copy files over real SSH, and load web pages, through the do-relay backend while Cloudflare drops every connection.

`scp` runs through `flareway proxy` against an SSH server on loopback. The check deploys the relay's own script again with one
more path, whose random name is known only to it, that kills the Durable Object. This is what an eviction does, and it
drops the sockets of both ends. (A deployment alone leaves them open.) The connector's log shows whether connections were
lost; a run without any fails, because it proved nothing. A copy passes only if the file arrives with the same SHA-256.
Web requests go to a small server on loopback: a page of many files, large transfers, events and a WebSocket.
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
from aiohttp import ClientSession, ClientTimeout, web
from live_password import check, echo, reaches_echo, read_credentials, running

LOGGER = logging.getLogger("flareway.live.do_relay")
ANNOUNCED = re.compile(r"^SSH: .*<user>@(\S+)")
MIB = 1024 * 1024
SCRIPTS = Path(__file__).resolve().parents[1] / "crates/flareway-relay/src"
MODULES = ("relay.js", "hub.js", "web.js", "shared.js")
COMPATIBILITY_DATE = "2026-09-01"
# Why: the new version reached the test location within a few seconds; a minute covers a slow one.
KILL_DEADLINE = 60
KEYS_TYPED = 20
# What the connector logs when its control socket ends.
LOST = "the relay connection is gone"
# Why: below this a copy is stuck rather than slow; the slowest line tested carried 2.4 MiB/s.
SLOWEST_MIB_PER_SECOND = 0.5
COMMAND_DEADLINE = 60
# Why: browsers open up to 100 requests to one address at a time, and development servers split a page into hundreds of files.
PAGE_FILES = 300
AT_ONCE = 100
WEB_MIB = 32
# Why: together more than the 16 MiB that the hub keeps for uploads, but little enough for a slow line, because Cloudflare
# takes in the start of an upload before it passes the request on.
STUCK_UPLOADS = 20
STUCK_MIB = 2
# Why: above 16 MiB, where a WebSocket library's default limit for one frame lies.
LARGE_MESSAGE = 17 * MIB
EVENTS = 10
# Why: the connector dials again within a second; a web page only has to work again soon.
RECOVERED_WITHIN = 15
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


class Site:
    """The web server behind the HTTP route, and the checks of what arrives from it."""

    def __init__(self) -> None:
        self.data = secrets.token_bytes(WEB_MIB * MIB)
        self.waiting = 0

    async def file(self, request: web.Request) -> web.Response:
        return web.Response(body=request.match_info["number"].encode() * 1000)

    async def big(self, request: web.Request) -> web.Response:
        if request.method == "PUT":
            return web.Response(text=hashlib.sha256(await request.read()).hexdigest())
        return web.Response(body=self.data)

    async def events(self, request: web.Request) -> web.StreamResponse:
        response = web.StreamResponse(headers={"content-type": "text/event-stream"})
        await response.prepare(request)
        for _ in range(EVENTS):
            await response.write(f"data: {time.monotonic()}\n\n".encode())
            await asyncio.sleep(0.2)
        return response

    async def stuck(self, request: web.Request) -> web.StreamResponse:
        """Starts an answer, reads nothing, and ends only when the client has left.

        Why it writes: aiohttp stops watching a connection while an upload on it waits to be read.
        """
        response = web.StreamResponse()
        await response.prepare(request)
        self.waiting += 1
        try:
            while True:
                await response.write(b".")
                await asyncio.sleep(0.2)
        except ConnectionError:
            LOGGER.debug("a client of the stuck upload left")
        finally:
            self.waiting -= 1
        return response

    async def live(self, request: web.Request) -> web.WebSocketResponse:
        socket = web.WebSocketResponse(protocols=["live"], max_msg_size=0)
        await socket.prepare(request)
        async for message in socket:
            await socket.send_str(message.data)
        return socket

    async def start(self) -> tuple[web.AppRunner, int]:
        app = web.Application(client_max_size=2 * WEB_MIB * MIB)
        app.router.add_get("/file/{number}", self.file)
        app.router.add_route("*", "/big", self.big)
        app.router.add_get("/events", self.events)
        app.router.add_get("/live", self.live)
        app.router.add_route("*", "/stuck", self.stuck)
        runner = web.AppRunner(app, shutdown_timeout=1)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        return runner, runner.addresses[0][1]

    async def check(self, base: str, killer: Killer) -> None:
        limits = httpx.Limits(max_connections=AT_ONCE)
        async with httpx.AsyncClient(base_url=base, limits=limits, timeout=60) as http:

            async def load(number: int) -> bool:
                answer = await http.get(f"/file/{number}")
                return answer.content == str(number).encode() * 1000

            await load(0)
            started = time.monotonic()
            loaded = await asyncio.gather(*(load(n) for n in range(PAGE_FILES)))
            took = time.monotonic() - started
            check(all(loaded), f"a page of {PAGE_FILES} files loads in {took:.1f} s")
            started = time.monotonic()
            got = (await http.get("/big")).content
            speed = WEB_MIB / (time.monotonic() - started)
            check(
                got == self.data,
                f"{WEB_MIB} MiB download over HTTPS at {speed:.2f} MiB/s",
            )
            started = time.monotonic()
            digest = (await http.put("/big", content=self.data)).text
            speed = WEB_MIB / (time.monotonic() - started)
            check(
                digest == hashlib.sha256(self.data).hexdigest(),
                f"and upload at {speed:.2f} MiB/s",
            )
            late = []
            async with http.stream("GET", "/events") as events:
                async for line in events.aiter_lines():
                    if line:
                        late.append(
                            time.monotonic() - float(line.removeprefix("data: "))
                        )
            check(
                len(late) == EVENTS and max(late) < 1,
                f"server-sent events are at most {1000 * max(late):.0f} ms late",
            )
            await self.check_socket(base)
            await self.check_leaving(http)
            check(await killer.kill(), "the Durable Object dies again")
            started = time.monotonic()
            async with asyncio.timeout(RECOVERED_WITHIN):
                while (await http.get("/file/1")).status_code != httpx.codes.OK:
                    await asyncio.sleep(0.1)
            LOGGER.info("ok: pages load again after %.1f s", time.monotonic() - started)

    async def check_leaving(self, http: httpx.AsyncClient) -> None:
        """Uploads that the app never reads stop nobody else, and end at the app when their browsers leave."""

        body = self.data[: STUCK_MIB * MIB]

        async def upload() -> None:
            async with http.stream("PUT", "/stuck", content=body):
                await asyncio.Event().wait()

        async def until_waiting(number: int) -> None:
            try:
                async with asyncio.timeout(COMMAND_DEADLINE):
                    while self.waiting != number:
                        await asyncio.sleep(0.05)
            except TimeoutError as err:
                raise RuntimeError(
                    f"{self.waiting} requests wait at the app, not {number}"
                ) from err

        browsers = [asyncio.create_task(upload()) for _ in range(STUCK_UPLOADS)]
        await until_waiting(STUCK_UPLOADS)
        started = time.monotonic()
        stored = await http.put("/big", content=b"small")
        took = time.monotonic() - started
        check(
            stored.text == hashlib.sha256(b"small").hexdigest(),
            f"an upload beside {STUCK_UPLOADS} stuck ones takes {took:.1f} s",
        )
        for browser in browsers:
            browser.cancel()
        await asyncio.gather(*browsers, return_exceptions=True)
        started = time.monotonic()
        await until_waiting(0)
        LOGGER.info(
            "ok: the app hears within %.1f s that they left",
            time.monotonic() - started,
        )

    async def check_socket(self, base: str) -> None:
        async with (
            ClientSession(timeout=ClientTimeout(total=COMMAND_DEADLINE)) as http,
            http.ws_connect(
                f"{base}/live", protocols=["live"], max_msg_size=0
            ) as socket,
        ):
            delays = []
            for number in range(KEYS_TYPED):
                started = time.monotonic()
                await socket.send_str(str(number))
                if await socket.receive_str() != str(number):
                    raise RuntimeError("the WebSocket returned another message")
                delays.append(1000 * (time.monotonic() - started))
            check(
                socket.protocol == "live",
                f"a WebSocket echoes in {statistics.median(delays):.0f} ms",
            )
            large = "x" * LARGE_MESSAGE
            await socket.send_str(large)
            check(
                await socket.receive_str() == large,
                f"and a message of {LARGE_MESSAGE // MIB} MiB",
            )


class Killer:
    """Kills the Worker's Durable Object on request."""

    def __init__(self, http: httpx.AsyncClient, base: str) -> None:
        self.http = http
        self.path = f"/.flareway/connector/kill-{secrets.token_hex(16)}"
        self.url = base + self.path
        self.ready = f"{base}/.flareway/ready"

    def modules(self) -> dict[str, str]:
        """The relay's script with the path that kills the object."""
        modules = {
            name: (SCRIPTS / name).read_text(encoding="utf-8") for name in MODULES
        }
        additions = {
            "  if (isCarrier) return openLink": f'  if (path === "{self.path}") return askHub(hub, "/kill", {{}});\n',
            "    if (pathname === HUB_WEB)": '    if (pathname === "/kill") this.ctx.abort("live check");\n',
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
            "compatibility_flags": ["enable_request_signal"],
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
    site = Site()
    runner, web_port = await site.start()
    serve += ["--http", str(web_port)]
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
                await site.check(base, killer)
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
        await runner.cleanup()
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

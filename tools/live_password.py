# /// script
# requires-python = ">=3.14"
# dependencies = ["httpx>=0.28"]
# ///
"""Sign in with a password through real tunnels: the login page, HTTP Basic, `flareway login`, and signing out.

Runs once per backend. `vpc`, `relay` and `do-relay` create one `flareway-test-` Worker each (and `vpc` one tunnel) and delete them
with `flareway cleanup`, also after a failure; `quick` needs no account. With `--domain`, only `zone` runs: it creates one
tunnel and one DNS record at a random `flareway-test-` name in that domain, and deletes both.

Usage: uv run tools/live_password.py --token-file PATH_TO_TOKEN_FILE --flareway PATH_TO_BINARY [--backend NAME ...]
    [--domain ZONE]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path

import httpx

LOGGER = logging.getLogger("flareway.live.password")
BACKENDS = ("quick", "vpc", "relay", "do-relay")
# Why: serve itself gives up after a two-minute readiness wait, which follows the deployment.
START_DEADLINE = 180
STOP_DEADLINE = 45
# Why: this machine's resolver may have cached that a new hostname does not exist, for up to a minute.
RESOLVE_DEADLINE = 90
FRONT_PAGE = "/files?sort=name"


def read_credentials(path: Path) -> tuple[str, str]:
    lines = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return lines[lines.index("Account ID") + 1], lines[
        lines.index("Your API Token") + 1
    ]


def address_options(backend: str, worker: str, domain: str | None) -> list[str]:
    if backend != "zone":
        return ["--backend", backend]
    if domain is None:
        raise SystemExit("the zone backend needs --domain")
    return ["--hostname", f"{worker}.{domain}"]


def check(holds: bool, claim: str) -> None:
    if not holds:
        raise RuntimeError(f"failed: {claim}")
    LOGGER.info("ok: %s", claim)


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
                raise RuntimeError(f"{command[-1]} ended without the expected line")
        yield found
    finally:
        if process.returncode is None:
            process.send_signal(
                signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGTERM
            )
        async with asyncio.timeout(STOP_DEADLINE):
            await process.wait()


async def answer_with_head(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    """An HTTP origin that shows which request it received."""
    head = await reader.readuntil(b"\r\n\r\n")
    writer.write(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n"
        % len(head)
        + head
    )
    await writer.drain()
    writer.close()


async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while chunk := await reader.read(1024):
        writer.write(chunk)
        await writer.drain()
    writer.close()


def until_resolved(request: Callable[[], httpx.Response]) -> httpx.Response:
    deadline = time.monotonic() + RESOLVE_DEADLINE
    while True:
        try:
            return request()
        except httpx.ConnectError as err:
            if time.monotonic() > deadline:
                raise
            LOGGER.info("not reachable from here yet: %s", err)
            time.sleep(3)


def submit(
    browser: httpx.Client, page: httpx.Response, name: str, password: str
) -> httpx.Response:
    """Fills in the login form of `page` as a browser would, without following the answer's redirect."""
    state = re.search(r'name=state value="([^"]+)"', page.text)
    if state is None:
        raise RuntimeError(f"no login form in the answer {page.status_code}")
    form = {"state": state[1], "username": name, "password": password}
    return browser.post(page.url.copy_with(query=None), data=form)


def sign_in_by_browser(base: str, name: str, password: str) -> None:
    with httpx.Client(
        base_url=base, headers={"accept": "text/html"}, timeout=30
    ) as browser:
        page = until_resolved(lambda: browser.get(FRONT_PAGE, follow_redirects=True))
        check(
            page.status_code == 200 and "current-password" in page.text,
            "a visitor gets the login page",
        )
        check(
            submit(browser, page, name, "wrong").status_code == 401,
            "a wrong password is refused",
        )
        signed_in = submit(browser, page, name, password)
        location = httpx.URL(signed_in.headers["location"])
        check(
            location.raw_path.decode() == FRONT_PAGE,
            "signing in returns to the requested page",
        )
        check(location.host in ("", httpx.URL(base).host), "and stays on this host")
        seen = browser.get(FRONT_PAGE).text.lower()
        check(seen.startswith(f"get {FRONT_PAGE}"), "the session reaches the app")
        check(
            "cookie:" not in seen and "x-flareway-relay-secret" not in seen,
            "which sees no credentials of the tunnel",
        )
        check(
            browser.post("/.flareway/auth/logout").status_code == 200,
            "signing out works",
        )
        check(
            "current-password" in browser.get(FRONT_PAGE, follow_redirects=True).text,
            "and ends the session",
        )


def sign_in_by_basic(base: str, name: str, password: str) -> None:
    with httpx.Client(base_url=base, timeout=30) as client:
        challenge = client.request("PROPFIND", "/dav")
        check(
            challenge.status_code == 401
            and challenge.headers["www-authenticate"].startswith("Basic "),
            "a WebDAV client is asked for Basic credentials",
        )
        answer = client.get("/dav", auth=(name, password))
        check(
            answer.status_code == 200 and "authorization" not in answer.text.lower(),
            "which stop at the connector",
        )


async def sign_in_by_command(
    binary: list[str], env: dict[str, str], base: str, name: str, password: str
) -> None:
    host = httpx.URL(base).host
    login = await asyncio.create_subprocess_exec(
        *binary,
        "login",
        host,
        "--no-browser",
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert login.stderr is not None
    url = None
    while url is None:
        line = (await login.stderr.readline()).decode()
        if not line:
            raise RuntimeError("flareway login ended without a URL")
        url = re.search(r"https://\S+/cli/start\S+", line)
    with httpx.Client(headers={"accept": "text/html"}, timeout=30) as browser:
        page = browser.get(url[0], follow_redirects=True)
        callback = submit(browser, page, name, password).headers["location"]
        check(
            callback.startswith("http://127.0.0.1:"),
            "a command's login leads back to the command",
        )
        await asyncio.to_thread(browser.get, callback)
    output, _ = await login.communicate()
    check(
        login.returncode == 0 and f"as {name}".encode() in output,
        "which then holds a token",
    )


async def reaches_echo(
    binary: list[str], env: dict[str, str], base: str, *options: str
) -> bool:
    forward = [
        *binary,
        "forward",
        f"{httpx.URL(base).host}/echo",
        "--listen",
        "0",
        *options,
    ]
    async with running(
        forward, env, re.compile(r"Listening on 127\.0\.0\.1:(\d+)")
    ) as listening:
        reader, writer = await asyncio.open_connection("127.0.0.1", int(listening[1]))
        try:
            writer.write(b"ping")
            await writer.drain()
            async with asyncio.timeout(30):
                return await reader.readexactly(4) == b"ping"
        except asyncio.IncompleteReadError, ConnectionError:
            return False
        finally:
            writer.close()


async def run(backend: str, args: argparse.Namespace, state: Path) -> None:
    env = {**os.environ, "FLAREWAY_STATE_DIR": str(state)}
    binary = [str(args.flareway), "--log-dir", str(state / "logs")]
    name, password = "alice", secrets.token_urlsafe(24)
    account = await asyncio.to_thread(
        subprocess.run,
        [*binary, "auth", "hash-password", name],
        input=password,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    accounts = state / "accounts"
    accounts.write_text(account.stdout, encoding="utf-8")
    web = await asyncio.start_server(answer_with_head, "127.0.0.1", 0)
    tcp = await asyncio.start_server(echo, "127.0.0.1", 0)
    ports = [server.sockets[0].getsockname()[1] for server in (web, tcp)]
    options = [
        "--http",
        str(ports[0]),
        "--tcp",
        f"echo={ports[1]}",
        "--auth-password-file",
        str(accounts),
        "--auth-basic",
    ]
    worker = f"flareway-test-{secrets.token_hex(8)}"
    if backend == "quick":
        command = [*binary, "quick", *options]
    else:
        account_id, token = read_credentials(args.token_file)
        env |= {"CLOUDFLARE_ACCOUNT_ID": account_id, "CLOUDFLARE_API_TOKEN": token}
        address = address_options(backend, worker, args.domain)
        command = [*binary, "serve", "--name", worker, *address, *options]
    try:
        async with running(
            command, env, re.compile(r"HTTP: (https://\S+)")
        ) as announced:
            base = announced[1]
            # Why in threads: this loop also serves the origins that the requests end at.
            await asyncio.to_thread(sign_in_by_browser, base, name, password)
            await asyncio.to_thread(sign_in_by_basic, base, name, password)
            check(
                not await reaches_echo(binary, env, base, "--no-auth"),
                "a TCP route refuses strangers",
            )
            await sign_in_by_command(binary, env, base, name, password)
            check(
                await reaches_echo(binary, env, base), "and admits the signed-in user"
            )
    finally:
        if backend != "quick":
            cleanup = await asyncio.create_subprocess_exec(
                *binary, "cleanup", "--name", worker, env=env
            )
            if await cleanup.wait() != 0:
                LOGGER.error(
                    "cleanup failed; delete the Worker %s and the tunnel flareway-%s",
                    worker,
                    worker,
                )
        web.close()
        tcp.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--flareway", type=Path, required=True)
    parser.add_argument("--backend", choices=(*BACKENDS, "zone"), action="append")
    parser.add_argument("--domain", help="a zone of the account, for the zone backend")
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    for backend in args.backend or (("zone",) if args.domain else BACKENDS):
        LOGGER.info("backend %s", backend)
        with tempfile.TemporaryDirectory(prefix="flareway-password-") as state:
            asyncio.run(run(backend, args, Path(state)))
    LOGGER.info("all checks passed")


if __name__ == "__main__":
    main()

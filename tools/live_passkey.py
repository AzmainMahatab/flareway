# /// script
# requires-python = ">=3.14"
# dependencies = ["httpx>=0.28", "playwright>=1.55"]
# ///
"""Add a passkey, sign in with it and revoke it through real tunnels, in the installed Chrome.

Chrome's own `WebAuthn` code runs, with a virtual authenticator in place of a fingerprint reader. Chrome is started
headless with an empty profile. Each backend creates one `flareway-test-` Worker (and `vpc` one tunnel) and deletes them with
`flareway cleanup`, also after a failure. With `--domain`, only `zone` runs: it creates one tunnel and one DNS record at a
random `flareway-test-` name in that domain, and deletes both.

Usage: uv run tools/live_passkey.py --token-file PATH_TO_TOKEN_FILE --flareway PATH_TO_BINARY [--backend NAME ...]
    [--domain ZONE] [--screenshots DIRECTORY]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import re
import secrets
import subprocess
import tempfile
import time
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
from live_password import (
    FRONT_PAGE,
    RESOLVE_DEADLINE,
    address_options,
    answer_with_head,
    check,
    echo,
    reaches_echo,
    read_credentials,
    running,
)
from playwright.async_api import Error as BrowserError
from playwright.async_api import Page, async_playwright

LOGGER = logging.getLogger("flareway.live.passkey")
BACKENDS = ("vpc", "relay", "do-relay")
# Why: serve rereads its passkeys every second; the rest is headroom for the request that notices.
REVOKE_DEADLINE = 15


class Command:
    """The flareway binary with one passkey file."""

    def __init__(self, binary: list[str], env: dict[str, str], passkeys: Path) -> None:
        self.binary = binary
        self.env = env
        self.passkeys = passkeys

    async def passkey(self, *arguments: str) -> str:
        command = [
            *self.binary,
            "auth",
            "passkey",
            *arguments,
            "--file",
            str(self.passkeys),
        ]
        process = await asyncio.create_subprocess_exec(
            *command, env=self.env, stdout=subprocess.PIPE
        )
        output, _ = await process.communicate()
        if process.returncode != 0:
            raise RuntimeError(f"flareway auth passkey {arguments[0]} failed")
        return output.decode().strip()


@contextlib.asynccontextmanager
async def chrome() -> AsyncIterator[Page]:
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(channel="chrome")
        page = await browser.new_page(viewport={"width": 390, "height": 760})
        page.on(
            "console", lambda message: LOGGER.info("browser console: %s", message.text)
        )
        page.on(
            "pageerror", lambda error: LOGGER.error("page script failed: %s", error)
        )
        devtools = await page.context.new_cdp_session(page)
        await devtools.send("WebAuthn.enable")
        options = {
            "protocol": "ctap2",
            "transport": "internal",
            "hasResidentKey": True,
            "hasUserVerification": True,
            "isUserVerified": True,
            "automaticPresenceSimulation": True,
        }
        await devtools.send("WebAuthn.addVirtualAuthenticator", {"options": options})
        try:
            yield page
        finally:
            await browser.close()


async def check_width(page: Page) -> None:
    """The test Worker's long address has to wrap on a phone's screen."""
    fits = await page.evaluate(
        "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
    )
    check(fits, "the page fits a phone's width")


async def open_when_resolved(page: Page, url: str) -> None:
    deadline = time.monotonic() + RESOLVE_DEADLINE
    while True:
        try:
            await page.goto(url)
            return
        except BrowserError as err:
            if (
                "ERR_NAME_NOT_RESOLVED" not in err.message
                or time.monotonic() > deadline
            ):
                raise
            LOGGER.info("not reachable from here yet")
            await asyncio.sleep(3)


async def add_passkey(
    page: Page, command: Command, base: str, shots: Path | None
) -> str:
    link = await command.passkey("invite", "alice", base)
    await open_when_resolved(page, link)
    await page.get_by_label("Name of this passkey").fill("Test laptop")
    if shots:
        await page.screenshot(path=shots / "add.png")
    await check_width(page)
    await page.get_by_role("button", name="Add passkey").click()
    await page.get_by_role("heading", name="Passkey added").wait_for()
    LOGGER.info("ok: an invited person adds a passkey")
    listing = await command.passkey("list")
    check("alice" in listing and '"Test laptop"' in listing, "which the command lists")
    await page.goto(link)
    check(
        "Invitation not valid" in await page.content(), "and the invitation is used up"
    )
    return listing.split()[0]


async def sign_in_by_browser(page: Page, base: str, shots: Path | None) -> None:
    await page.goto(base.rstrip("/") + FRONT_PAGE)
    check("/.flareway/auth/login" in page.url, "a visitor gets the login page")
    if shots:
        await page.screenshot(path=shots / "login.png")
    await check_width(page)
    await page.get_by_role("button", name="Use a passkey").click()
    await page.wait_for_url(base.rstrip("/") + FRONT_PAGE)
    seen = (await page.locator("body").inner_text()).lower()
    check(seen.startswith(f"get {FRONT_PAGE}"), "the passkey opens the requested page")
    check(
        "__host-flareway" not in seen and "x-flareway-relay-secret" not in seen,
        "which sees no credentials of the tunnel",
    )


async def sign_in_by_command(page: Page, command: Command, base: str) -> None:
    host = httpx.URL(base).host
    login = await asyncio.create_subprocess_exec(
        *command.binary,
        "login",
        host,
        "--no-browser",
        env=command.env,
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
    await page.goto(url[0])
    await page.get_by_role("button", name="Use a passkey").click()
    async with asyncio.timeout(60):
        output, _ = await login.communicate()
    check(
        login.returncode == 0 and b"as alice" in output, "a passkey signs a command in"
    )


async def revoke_during_a_stream(
    page: Page, command: Command, base: str, passkey: str
) -> None:
    host = httpx.URL(base).host
    forward = [*command.binary, "forward", f"{host}/echo", "--listen", "0"]
    async with running(
        forward, command.env, re.compile(r"Listening on 127\.0\.0\.1:(\d+)")
    ) as listening:
        reader, writer = await asyncio.open_connection("127.0.0.1", int(listening[1]))
        writer.write(b"ping")
        await writer.drain()
        async with asyncio.timeout(30):
            check(
                await reader.readexactly(4) == b"ping", "its token opens a TCP stream"
            )
        await command.passkey("revoke", passkey)
        with contextlib.suppress(ConnectionError):
            async with asyncio.timeout(REVOKE_DEADLINE):
                check(
                    await reader.read(1) == b"",
                    "revoking the passkey ends the open stream",
                )
        writer.close()
    check(
        not await reaches_echo(command.binary, command.env, base),
        "and its token is refused",
    )
    await page.goto(base.rstrip("/") + FRONT_PAGE)
    check("/.flareway/auth/login" in page.url, "the browser is signed out")


async def sign_in_when_revoked(page: Page, shots: Path | None) -> None:
    await page.get_by_role("button", name="Use a passkey").click()
    await page.get_by_text("This passkey does not work here.").wait_for()
    LOGGER.info("ok: the revoked passkey is refused")
    if shots:
        await page.screenshot(path=shots / "refused.png")


async def run(backend: str, args: argparse.Namespace, state: Path) -> None:
    account_id, token = read_credentials(args.token_file)
    env = {
        **os.environ,
        "FLAREWAY_STATE_DIR": str(state),
        "CLOUDFLARE_ACCOUNT_ID": account_id,
        "CLOUDFLARE_API_TOKEN": token,
    }
    command = Command(
        [str(args.flareway), "--log-dir", str(state / "logs")],
        env,
        state / "passkeys.json",
    )
    web = await asyncio.start_server(answer_with_head, "127.0.0.1", 0)
    tcp = await asyncio.start_server(echo, "127.0.0.1", 0)
    ports = [server.sockets[0].getsockname()[1] for server in (web, tcp)]
    worker = f"flareway-test-{secrets.token_hex(8)}"
    options = [
        "--http",
        str(ports[0]),
        "--tcp",
        f"echo={ports[1]}",
        "--auth-passkey-file",
        str(command.passkeys),
    ]
    address = address_options(backend, worker, args.domain)
    serve = [*command.binary, "serve", "--name", worker, *address, *options]
    try:
        async with (
            running(serve, env, re.compile(r"HTTP: (https://\S+)")) as announced,
            chrome() as page,
        ):
            base = announced[1]
            passkey = await add_passkey(page, command, base, args.screenshots)
            await sign_in_by_browser(page, base, args.screenshots)
            check(
                not await reaches_echo(command.binary, env, base, "--no-auth"),
                "a TCP route refuses strangers",
            )
            await sign_in_by_command(page, command, base)
            await revoke_during_a_stream(page, command, base, passkey)
            await sign_in_when_revoked(page, args.screenshots)
    finally:
        cleanup = await asyncio.create_subprocess_exec(
            *command.binary, "cleanup", "--name", worker, env=env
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
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    for backend in args.backend or (("zone",) if args.domain else BACKENDS):
        LOGGER.info("backend %s", backend)
        with tempfile.TemporaryDirectory(prefix="flareway-passkey-") as state:
            asyncio.run(run(backend, args, Path(state)))
    LOGGER.info("all checks passed")


if __name__ == "__main__":
    main()

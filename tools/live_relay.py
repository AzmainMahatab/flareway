# /// script
# requires-python = ">=3.13"
# dependencies = ["aiohttp", "asyncssh"]
# ///
"""Run opt-in live relay (`serve`) and quick-tunnel (`quick`) verification with disposable HTTP/SSH/SFTP origins.

Usage:
  uv run tools/live_relay.py --token-file PATH_TO_TOKEN_FILE [--protocol auto|quic|http2] [--backend auto|vpc|relay]
  uv run tools/live_relay.py --from-env [--protocol auto|quic|http2] [--backend auto|vpc|relay]
  uv run tools/live_relay.py --quick [--protocol auto|quic|http2]
Account credentials reach cargo's environment only. The Rust test deletes its exact test Worker.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import secrets
import shutil
import signal
import tempfile
from collections.abc import AsyncIterator
from http.cookies import SimpleCookie
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import aiohttp
import asyncssh
from aiohttp import web

LOGGER = logging.getLogger("flareway.live_relay")
HTTP_MARKER = "flareway-recovery-http"
# Why: a short SSH command and a 64 KiB SFTP roundtrip should fit the production 120 s readiness deadline.
PROTOCOL_DEADLINE = 60
# Why: matches serve_cmd::live_tests STARTUP_DEADLINE for quick-tunnel provisioning and 15 s readiness stability.
QUICK_STARTUP_DEADLINE = 180
# Why: unregister and drain take up to 30 s; allow scheduling headroom.
QUICK_SHUTDOWN_DEADLINE = 45
# Why: exercises multiple SSH/SFTP packets without spending on a throughput benchmark.
TRANSFER_BYTES = bytes(range(256)) * 256
# Why: exceeds the connector's 1 MiB stream window to exercise flow control and EOF in both directions.
HTTP_TRANSFER_BYTES = TRANSFER_BYTES * 32
# Why: retain two historical runs with a 2 MiB limit per file for repeated live diagnostics.
LOG_BYTES = 2 * 1024 * 1024
LOG_BACKUPS = 2
# Why: lets a human provide the code while staying below the connector's ten-minute pending-login lifetime.
BROWSER_DEADLINE = 8 * 60
BROWSER_DONE = web.AppKey("browser_done", asyncio.Event)


class NoAuthServer(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        return False


async def handle_ssh(process: asyncssh.SSHServerProcess[str]) -> None:
    # Why: stdout is the SSH command's result, carried to the remote test client.
    process.stdout.write(f"flareway-ssh-ok cmd={process.command!r}\n")
    process.exit(0)


async def http_origin(request: web.Request) -> web.StreamResponse:
    if any(
        name in request.headers
        for name in (
            "x-flareway-relay-secret",
            "x-flareway-relay-host",
            "x-flareway-tcp-secret",
        )
    ):
        raise web.HTTPInternalServerError(
            text="Authentication headers reached the origin"
        )
    cookies = SimpleCookie()
    cookies.load(request.headers.get("cookie", ""))
    if any(
        name == "__Host-flareway-session"
        or name.startswith("__Secure-flareway-pending-")
        for name in cookies
    ):
        raise web.HTTPInternalServerError(
            text="Authentication cookies reached the origin"
        )
    if request.path == "/.test/otp-success":
        request.app[BROWSER_DONE].set()
    if request.path == "/.test/echo":
        return web.Response(body=await request.read())
    if request.path == "/.test/websocket":
        socket = web.WebSocketResponse()
        await socket.prepare(request)
        async for message in socket:
            if message.type == aiohttp.WSMsgType.BINARY:
                await socket.send_bytes(message.data)
            elif message.type == aiohttp.WSMsgType.TEXT:
                await socket.send_str(message.data)
            elif message.type == aiohttp.WSMsgType.ERROR:
                raise RuntimeError("Origin WebSocket failed") from socket.exception()
        return socket
    return web.Response(text=HTTP_MARKER)


def read_credentials(path: Path) -> tuple[str, str]:
    lines = path.read_text().splitlines()

    def value_after(label: str) -> str:
        matches = [index for index, line in enumerate(lines) if line.strip() == label]
        if len(matches) != 1:
            raise ValueError(f"Expected one {label!r} label in the credential file")
        for line in lines[matches[0] + 1 :]:
            if line.strip():
                return line.strip()
        raise ValueError(f"Missing value after {label!r}")

    return value_after("Account ID"), value_after("Your API Token")


def read_credentials_from_env() -> tuple[str, str]:
    account = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
    if not account or not token:
        raise ValueError(
            "CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN must be set when using --from-env"
        )
    return account, token


def configure_logging(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    file = RotatingFileHandler(
        directory / "controller.log", maxBytes=LOG_BYTES, backupCount=LOG_BACKUPS
    )
    file.setLevel(logging.DEBUG)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    console.setFormatter(formatter)
    file.setFormatter(formatter)
    logging.basicConfig(level=logging.INFO, handlers=[console, file])


async def verify_protocols(
    url: str, phase: str, binary: Path, logs: Path, secret_file: Path | None = None
) -> None:
    parsed = urlsplit(url)
    is_quick = phase == "quick"
    valid_host = (
        parsed.hostname is not None and parsed.hostname.endswith(".trycloudflare.com")
        if is_quick
        else parsed.hostname is not None
        and parsed.hostname.startswith("flareway-test-")
        and parsed.hostname.endswith(".workers.dev")
    )
    if (
        parsed.scheme != "https"
        or not valid_host
        or parsed.username is not None
        or parsed.port is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "Protocol checks require a disposable flareway-test- workers.dev or trycloudflare.com URL"
        )
    if phase not in (
        "initial",
        "reuse",
        "recovery",
        "secret",
        "otp",
        "public-again",
        "quick",
    ):
        raise ValueError("Unknown live-test phase")
    async with asyncio.timeout(PROTOCOL_DEADLINE):
        async with aiohttp.ClientSession() as client:
            async with client.get(url, allow_redirects=False) as response:
                body = await response.text()
                if phase == "otp":
                    location = urlsplit(response.headers.get("location", ""))
                    if (
                        response.status != 302
                        or location.scheme != "https"
                        or location.hostname != "login.trycloudflare.com"
                    ):
                        raise RuntimeError(
                            "Protected HTTP did not redirect to the real OTP broker"
                        )
                elif response.status != 200 or body != HTTP_MARKER:
                    raise RuntimeError(
                        f"HTTP origin failed: {response.status}, {body!r}"
                    )
            async with client.get(urljoin(url, "/.flareway/ready")) as response:
                if response.status != 204:
                    raise RuntimeError(f"Connector readiness failed: {response.status}")
            double_path = parsed._replace(path="//unrelated.invalid/example").geturl()
            if phase != "otp":
                await verify_http_streams(client, url)
                if not is_quick:
                    async with client.get(
                        double_path, allow_redirects=False
                    ) as response:
                        if (
                            response.status != 200
                            or await response.text() != HTTP_MARKER
                        ):
                            raise RuntimeError(
                                "Double-slash path escaped the tunnel origin"
                            )
                async with client.get(
                    url,
                    headers={
                        "x-flareway-relay-secret": "old-relay-proof",
                        "x-flareway-relay-host": "other.invalid",
                        "cookie": "theme=dark; __Host-flareway-session=old-session; __Secure-flareway-pending-old=old-binding",
                    },
                    allow_redirects=False,
                ) as response:
                    if response.status != 200 or await response.text() != HTTP_MARKER:
                        raise RuntimeError("Origin received stale authentication data")
            if secret_file is not None:
                for headers in [{}, {"x-flareway-tcp-secret": "wrong"}]:
                    async with client.get(
                        urljoin(url, "/.flareway/ssh"), headers=headers
                    ) as response:
                        if response.status != 403:
                            raise RuntimeError(
                                "SSH gate accepted an absent or incorrect secret"
                            )
                        await response.read()
        command = [str(binary), "--log-dir", str(logs), "proxy", url]
        if secret_file is not None:
            command.extend(["--tcp-secret-file", str(secret_file)])
        # Why: this isolated no-auth server has an ephemeral key and cannot share the user's SSH configuration.
        async with asyncssh.connect(
            parsed.hostname,
            username="live-test",
            known_hosts=None,
            config=None,
            proxy_command=command,
        ) as connection:
            output = await connection.run("flareway-live-ssh", check=True)
            if output.stdout != "flareway-ssh-ok cmd='flareway-live-ssh'\n":
                raise RuntimeError(
                    f"SSH command returned unexpected data: {output.stdout!r}"
                )
            async with connection.start_sftp_client() as sftp:
                path = f"/{phase}.bin"
                async with sftp.open(path, "wb") as remote:
                    await remote.write(TRANSFER_BYTES)
                async with sftp.open(path, "rb") as remote:
                    received = await remote.read()
                if received != TRANSFER_BYTES:
                    raise RuntimeError("SFTP roundtrip changed file content")
                await sftp.remove(path)
        await verify_ssh_config(url, binary, logs, secret_file)
        LOGGER.info(
            "%s: HTTP, readiness, SSH command, managed OpenSSH alias and %d-byte SFTP roundtrip passed",
            phase,
            len(TRANSFER_BYTES),
        )


async def upload_chunks() -> AsyncIterator[bytes]:
    for start in range(0, len(HTTP_TRANSFER_BYTES), len(TRANSFER_BYTES)):
        yield HTTP_TRANSFER_BYTES[start : start + len(TRANSFER_BYTES)]


async def verify_http_streams(client: aiohttp.ClientSession, url: str) -> None:
    for body in (HTTP_TRANSFER_BYTES, upload_chunks()):
        async with client.post(urljoin(url, "/.test/echo"), data=body) as response:
            if response.status != 200 or await response.read() != HTTP_TRANSFER_BYTES:
                raise RuntimeError("HTTP upload/response roundtrip changed content")
    async with client.head(url) as response:
        if response.status != 200 or await response.read() != b"":
            raise RuntimeError("HEAD response carried a body")
    async with client.ws_connect(urljoin(url, "/.test/websocket")) as socket:
        await socket.send_bytes(TRANSFER_BYTES)
        if await socket.receive_bytes() != TRANSFER_BYTES:
            raise RuntimeError("Application WebSocket binary roundtrip changed content")
        await socket.send_str("flareway-websocket")
        if await socket.receive_str() != "flareway-websocket":
            raise RuntimeError("Application WebSocket text roundtrip changed content")
    LOGGER.info(
        "HTTP fixed/chunked 2 MiB uploads, HEAD and application WebSocket passed"
    )


async def checked_command(*args: str | Path, env: dict[str, str]) -> str:
    process = await asyncio.create_subprocess_exec(
        *args, env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        stdout, stderr = await process.communicate()
        if process.returncode != 0:
            raise RuntimeError(
                f"{args[0]} failed ({process.returncode}): {stderr.decode()}"
            )
        return stdout.decode()
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


async def verify_ssh_config(
    url: str, binary: Path, logs: Path, secret_file: Path | None = None
) -> None:
    env = dict(os.environ, FLAREWAY_LOG_DIR=str(logs))
    with tempfile.TemporaryDirectory(prefix="flareway-live-client-") as directory:
        root = Path(directory)
        config = root / "config with spaces"
        original = b"# isolated personal config\r\nHost personal\r\n  HostName personal.example\r\n"
        config.write_bytes(original)
        if os.name != "nt":
            # Why: OpenSSH refuses `-F` config files writable by group or others (e.g. runners with umask 0002).
            config.chmod(0o600)
        program = root / f"proxy with spaces %{binary.suffix}"
        shutil.copy2(binary, program)
        for _ in range(2):
            await checked_command(
                binary,
                "ssh",
                "add",
                "live-box",
                url,
                "--config",
                config,
                "--user",
                "live-test",
                "--program",
                program,
                *(
                    ["--tcp-secret-file", secret_file]
                    if secret_file is not None
                    else []
                ),
                env=env,
            )
        output = await checked_command(
            "ssh",
            "-F",
            config,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            f"UserKnownHostsFile={root / 'known_hosts'}",
            "live-box",
            "flareway-live-ssh",
            env=env,
        )
        if output != "flareway-ssh-ok cmd='flareway-live-ssh'\n":
            raise RuntimeError(
                f"Managed OpenSSH alias returned unexpected data: {output!r}"
            )
        for _ in range(2):
            await checked_command(
                binary, "ssh", "remove", "live-box", "--config", config, env=env
            )
        if config.read_bytes() != original:
            raise RuntimeError("Removing the managed alias changed personal SSH config")


async def build_binary(project: Path) -> Path:
    build = await asyncio.create_subprocess_exec(
        "cargo", "build", "--locked", "-p", "flareway-cli", cwd=project
    )
    build_status = await build.wait()
    if build_status != 0:
        raise RuntimeError(f"cargo build failed with status {build_status}")
    executable = "flareway.exe" if os.name == "nt" else "flareway"
    return project / "target" / "debug" / executable


async def run_quick(logs: Path, protocol: str) -> int:
    project = Path(__file__).resolve().parent.parent
    binary = await build_binary(project)
    with tempfile.TemporaryDirectory(prefix="flareway-live-quick-") as directory:
        key = asyncssh.generate_private_key("ssh-ed25519")
        async with asyncssh.listen(
            "127.0.0.1",
            0,
            server_host_keys=[key],
            server_factory=NoAuthServer,
            process_factory=handle_ssh,
            sftp_factory=lambda channel: asyncssh.SFTPServer(
                channel, chroot=directory.encode()
            ),
        ) as ssh:
            application = web.Application(client_max_size=4 * 1024 * 1024)
            application[BROWSER_DONE] = asyncio.Event()
            application.router.add_route("*", "/.test/echo", http_origin)
            application.router.add_get("/{path:.*}", http_origin)
            runner = web.AppRunner(application)
            await runner.setup()
            try:
                server = web.TCPSite(runner, "127.0.0.1", 0)
                await server.start()
                addresses = runner.addresses
                assert len(addresses) == 1, "one local HTTP listener is configured"
                http_port = addresses[0][1]
                stderr_path = logs / "quick-stderr.log"
                with stderr_path.open("wb") as stderr_file:
                    proc = await asyncio.create_subprocess_exec(
                        str(binary),
                        "--log-dir",
                        str(logs),
                        "quick",
                        "--http",
                        f"127.0.0.1:{http_port}",
                        "--ssh",
                        f"127.0.0.1:{ssh.get_port()}",
                        "--protocol",
                        protocol,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=stderr_file,
                    )
                    try:
                        assert proc.stdout is not None
                        url: str | None = None
                        async with asyncio.timeout(QUICK_STARTUP_DEADLINE):
                            while True:
                                line = await proc.stdout.readline()
                                if not line:
                                    break
                                text = line.decode("utf-8", errors="replace").strip()
                                LOGGER.info("quick stdout: %s", text)
                                if text.startswith("HTTP: https://"):
                                    url = text.removeprefix("HTTP: ").strip()
                                    break
                        if url is None:
                            raise RuntimeError(
                                f"flareway quick exited before announcing HTTP URL (see {stderr_path})"
                            )
                        await verify_protocols(url, "quick", binary, logs, None)
                        if os.name == "nt":
                            proc.terminate()
                        else:
                            proc.send_signal(signal.SIGINT)
                        async with asyncio.timeout(QUICK_SHUTDOWN_DEADLINE):
                            code = await proc.wait()
                        if os.name != "nt" and code != 0:
                            raise RuntimeError(
                                f"flareway quick exited with status {code} after SIGINT"
                            )
                        LOGGER.info(
                            "quick (%s): HTTP, 2 MiB streams, WebSocket, SSH, SFTP, managed OpenSSH alias and graceful SIGINT exit verified",
                            protocol,
                        )
                        return 0
                    finally:
                        if proc.returncode is None:
                            proc.kill()
                            await proc.wait()
            finally:
                await runner.cleanup()


async def run(
    token_file: Path | None,
    logs: Path,
    authentication: bool,
    browser_email: str | None,
    protocol: str,
    backend: str,
) -> int:
    project = Path(__file__).resolve().parent.parent
    binary = await build_binary(project)
    account, token = (
        read_credentials(token_file)
        if token_file is not None
        else read_credentials_from_env()
    )
    env = dict(os.environ)
    env.update(
        CLOUDFLARE_ACCOUNT_ID=account,
        CLOUDFLARE_API_TOKEN=token,
        FLAREWAY_LOG_DIR=str(logs),
        FLAREWAY_LIVE_BINARY=str(binary),
        FLAREWAY_LIVE_PROTOCOL=protocol,
        FLAREWAY_LIVE_BACKEND=backend,
    )
    with tempfile.TemporaryDirectory(prefix="flareway-live-origins-") as directory:
        secret_file = Path(directory) / "SSH secret with spaces %"
        secret_file.write_text(secrets.token_urlsafe(32), encoding="ascii")
        secret_file.chmod(0o600)
        if authentication:
            env.update(
                FLAREWAY_LIVE_SECRET_FILE=str(secret_file),
                FLAREWAY_LIVE_EMAIL=browser_email
                if browser_email is not None
                else "auth-test@example.com",
            )
        if browser_email is not None:
            env["FLAREWAY_LIVE_BROWSER"] = "1"
        key = asyncssh.generate_private_key("ssh-ed25519")
        async with asyncssh.listen(
            "127.0.0.1",
            0,
            server_host_keys=[key],
            server_factory=NoAuthServer,
            process_factory=handle_ssh,
            sftp_factory=lambda channel: asyncssh.SFTPServer(
                channel, chroot=directory.encode()
            ),
        ) as ssh:

            async def check(request: web.Request) -> web.Response:
                payload = await request.json()
                if not isinstance(payload, dict) or set(payload) != {"url", "phase"}:
                    raise web.HTTPBadRequest(text="Expected url and phase")
                if not all(isinstance(value, str) for value in payload.values()):
                    raise web.HTTPBadRequest(text="url and phase must be strings")
                try:
                    await verify_protocols(
                        payload["url"],
                        payload["phase"],
                        binary,
                        logs,
                        secret_file if payload["phase"] in ("secret", "otp") else None,
                    )
                    if payload["phase"] == "otp" and browser_email is not None:
                        (logs / "browser-login.json").write_text(
                            json.dumps(
                                {"url": urljoin(payload["url"], "/.test/otp-success")}
                            ),
                            encoding="utf-8",
                        )
                        LOGGER.info(
                            "Browser login fixture ready; waiting for an authenticated origin request"
                        )
                        async with asyncio.timeout(BROWSER_DEADLINE):
                            await request.app[BROWSER_DONE].wait()
                        LOGGER.info(
                            "Real broker login reached the origin without authentication headers or cookies"
                        )
                except (
                    ValueError,
                    RuntimeError,
                    TimeoutError,
                    OSError,
                    asyncssh.Error,
                ) as error:
                    LOGGER.exception("Live protocol check failed")
                    raise web.HTTPInternalServerError(text=str(error)) from error
                return web.Response(text="ok")

            # Why: accepts the 2 MiB test body with headroom while keeping this isolated origin bounded.
            application = web.Application(client_max_size=4 * 1024 * 1024)
            application[BROWSER_DONE] = asyncio.Event()
            application.router.add_route("*", "/.test/echo", http_origin)
            application.router.add_get("/{path:.*}", http_origin)
            application.router.add_post("/check", check)
            runner = web.AppRunner(application)
            await runner.setup()
            try:
                server = web.TCPSite(runner, "127.0.0.1", 0)
                await server.start()
                addresses = runner.addresses
                assert len(addresses) == 1, "one local HTTP listener is configured"
                port = addresses[0][1]
                env.update(
                    FLAREWAY_LIVE_HTTP=f"127.0.0.1:{port}",
                    FLAREWAY_LIVE_SSH=f"127.0.0.1:{ssh.get_port()}",
                    FLAREWAY_LIVE_CONTROLLER=f"http://127.0.0.1:{port}/check",
                )
                test = await asyncio.create_subprocess_exec(
                    "cargo",
                    "test",
                    "-p",
                    "flareway-cli",
                    "--bin",
                    "flareway",
                    "serve_cmd::live_tests::live_relay_authentication"
                    if authentication
                    else "serve_cmd::live_tests::live_relay_reuses_state_and_recovers",
                    "--",
                    "--ignored",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                    cwd=project,
                    env=env,
                )
                return await test.wait()
            finally:
                await runner.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--token-file", type=Path)
    mode.add_argument(
        "--from-env",
        action="store_true",
        help="Read CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN from the environment",
    )
    mode.add_argument(
        "--quick",
        action="store_true",
        help="Run account-free live `flareway quick` + `proxy` + OpenSSH alias verification",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=Path(tempfile.gettempdir()) / "flareway-live-relay",
    )
    parser.add_argument(
        "--auth",
        action="store_true",
        help="Test public, SSH-secret, OTP and restored public access; sends no email",
    )
    parser.add_argument(
        "--browser-email",
        help="With --auth, wait for a real browser OTP login for this authorized address",
    )
    parser.add_argument("--protocol", choices=("auto", "quic", "http2"), default="auto")
    parser.add_argument("--backend", choices=("auto", "vpc", "relay"), default="auto")
    args = parser.parse_args()
    if args.browser_email is not None and not args.auth:
        parser.error("--browser-email requires --auth")
    if args.quick and args.auth:
        parser.error("--auth is not supported with --quick")
    configure_logging(args.log_dir)
    try:
        if args.quick:
            return asyncio.run(run_quick(args.log_dir.resolve(), args.protocol))
        return asyncio.run(
            run(
                args.token_file,
                args.log_dir.resolve(),
                args.auth,
                args.browser_email,
                args.protocol,
                args.backend,
            )
        )
    except (ValueError, RuntimeError, OSError, asyncssh.Error):
        LOGGER.exception("Live test setup failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

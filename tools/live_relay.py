# /// script
# requires-python = ">=3.13"
# dependencies = ["aiohttp", "asyncssh"]
# ///
"""Run the opt-in relay recovery test with disposable HTTP/SSH/SFTP origins.

Usage: uv run tools/live_relay.py --token-file ./scratch/token.txt
Account credentials reach cargo's environment only. The Rust test deletes its exact test Worker.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import shutil
import tempfile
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
# Why: exercises multiple SSH/SFTP packets without spending on a throughput benchmark.
TRANSFER_BYTES = bytes(range(256)) * 256
# Why: retain two historical runs with a 2 MiB limit per file for repeated live diagnostics.
LOG_BYTES = 2 * 1024 * 1024
LOG_BACKUPS = 2


class NoAuthServer(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        return False


async def handle_ssh(process: asyncssh.SSHServerProcess[str]) -> None:
    # Why: stdout is the SSH command's result, carried to the remote test client.
    process.stdout.write(f"flareway-ssh-ok cmd={process.command!r}\n")
    process.exit(0)


async def http_origin(request: web.Request) -> web.Response:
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


async def verify_protocols(url: str, phase: str, binary: Path, logs: Path) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname is None
        or not parsed.hostname.startswith("flareway-test-")
        or not parsed.hostname.endswith(".workers.dev")
        or parsed.username is not None
        or parsed.port is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "Protocol checks require a disposable flareway-test- workers.dev URL"
        )
    if phase not in ("initial", "reuse", "recovery"):
        raise ValueError("Unknown live-test phase")
    async with asyncio.timeout(PROTOCOL_DEADLINE):
        async with aiohttp.ClientSession() as client:
            async with client.get(url) as response:
                body = await response.text()
                if response.status != 200 or body != HTTP_MARKER:
                    raise RuntimeError(
                        f"HTTP origin failed: {response.status}, {body!r}"
                    )
            async with client.get(urljoin(url, "/.flareway/ready")) as response:
                if response.status != 204:
                    raise RuntimeError(f"Connector readiness failed: {response.status}")
            double_path = parsed._replace(path="//unrelated.invalid/example").geturl()
            async with client.get(double_path, allow_redirects=False) as response:
                if response.status != 200 or await response.text() != HTTP_MARKER:
                    raise RuntimeError("Double-slash path escaped the tunnel origin")
        command = [str(binary), "--log-dir", str(logs), "proxy", url]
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
        await verify_ssh_config(url, binary, logs)
        LOGGER.info(
            "%s: HTTP, readiness, SSH command, managed OpenSSH alias and %d-byte SFTP roundtrip passed",
            phase,
            len(TRANSFER_BYTES),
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


async def verify_ssh_config(url: str, binary: Path, logs: Path) -> None:
    env = dict(os.environ, FLAREWAY_LOG_DIR=str(logs))
    with tempfile.TemporaryDirectory(prefix="flareway-live-client-") as directory:
        root = Path(directory)
        config = root / "config with spaces"
        original = b"# isolated personal config\r\nHost personal\r\n  HostName personal.example\r\n"
        config.write_bytes(original)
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


async def run(token_file: Path, logs: Path) -> int:
    project = Path(__file__).resolve().parent.parent
    build = await asyncio.create_subprocess_exec(
        "cargo", "build", "-p", "flareway", cwd=project
    )
    build_status = await build.wait()
    if build_status != 0:
        return build_status
    executable = "flareway.exe" if os.name == "nt" else "flareway"
    binary = project / "target" / "debug" / executable
    account, token = read_credentials(token_file)
    env = dict(os.environ)
    env.update(
        CLOUDFLARE_ACCOUNT_ID=account,
        CLOUDFLARE_API_TOKEN=token,
        FLAREWAY_LOG_DIR=str(logs),
        FLAREWAY_LIVE_BINARY=str(binary),
    )
    with tempfile.TemporaryDirectory(prefix="flareway-live-origins-") as directory:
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
                        payload["url"], payload["phase"], binary, logs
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

            application = web.Application()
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
                    "flareway",
                    "--bin",
                    "flareway",
                    "serve_cmd::live_tests::live_relay_reuses_state_and_recovers",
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
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--log-dir", type=Path, default=Path("scratch/resilience/live"))
    args = parser.parse_args()
    configure_logging(args.log_dir)
    try:
        return asyncio.run(run(args.token_file, args.log_dir.resolve()))
    except (ValueError, RuntimeError, OSError, asyncssh.Error):
        LOGGER.exception("Live test setup failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Serve with `--backend auto` on Linux while the network swallows everything that is sent to Cloudflare's tunnel edge.

The edge's addresses are routed to a dummy network interface, which drops packets without an answer, as a strict firewall does.
This needs root and changes routes for the whole machine while it runs, so use a virtual machine or WSL. It needs only
Python's standard library. One `flareway-test-` Worker, and its tunnel, are created and deleted again.

Usage: python3 tools/live_blocked_port.py --token-file PATH_TO_TOKEN_FILE --flareway PATH_TO_BINARY
"""

from __future__ import annotations

import argparse
import contextlib
import http.server
import logging
import os
import re
import secrets
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

LOGGER = logging.getLogger("flareway.live.blocked_port")
EDGE = ("region1.v2.argotunnel.com", "region2.v2.argotunnel.com")
EDGE_PORT = 7844
SINK = "flareway-drop"
MOVED = "using the do-relay backend over port 443"
ANSWER = secrets.token_hex(16).encode()
# Why: a new Worker's address can take up to a minute to work everywhere.
READY_WITHIN = 90
COMMAND_DEADLINE = 60


class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("content-length", str(len(ANSWER)))
        self.end_headers()
        self.wfile.write(ANSWER)

    def log_message(self, format: str, *args: object) -> None:
        LOGGER.debug(format, *args)


def check(passed: bool, what: str) -> None:
    if not passed:
        raise RuntimeError(f"failed: {what}")
    LOGGER.info("ok: %s", what)


def read_credentials(path: Path) -> tuple[str, str]:
    lines = [line.strip() for line in path.read_text().splitlines() if line.strip()]
    account, token = (
        lines[lines.index(label) + 1] for label in ("Account ID", "Your API Token")
    )
    return account, token


def ip(*words: str) -> None:
    subprocess.run(["ip", *words], check=True)


@contextlib.contextmanager
def blocked_edge() -> Iterator[None]:
    addresses = {
        (family, address[0])
        for host in EDGE
        for family, _, _, _, address in socket.getaddrinfo(
            host, EDGE_PORT, type=socket.SOCK_STREAM
        )
    }
    ip("link", "add", SINK, "type", "dummy")
    try:
        ip("link", "set", SINK, "up")
        for family, address in addresses:
            version = "-6" if family == socket.AF_INET6 else "-4"
            ip(version, "route", "add", address, "dev", SINK)
        LOGGER.info("%d edge addresses are blocked", len(addresses))
        yield
    finally:
        # The routes go with the interface.
        ip("link", "delete", SINK)


def fetch(url: str) -> bytes | None:
    try:
        # Why: Cloudflare refuses the default agent of Python's HTTP client.
        request = urllib.request.Request(url, headers={"user-agent": "live-check"})
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return None


def serve(command: list[str], env: dict[str, str], name: str, log: Path) -> str:
    """Serves until the app answers at its address, and returns the output."""
    started = time.monotonic()
    with log.open("wb") as output:
        process = subprocess.Popen(
            command, env=env, stdout=output, stderr=subprocess.STDOUT
        )
        try:
            answered = False
            while not answered:
                text = log.read_text(errors="replace")
                if process.poll() is not None:
                    raise RuntimeError(f"serve ended: {text}")
                if time.monotonic() - started > READY_WITHIN:
                    raise RuntimeError(f"no answer in time: {text}")
                address = re.search(rf"https://{name}\.[\w.-]+\.workers\.dev", text)
                answered = address is not None and fetch(address[0]) == ANSWER
                time.sleep(0.5)
            LOGGER.info(
                "the app answers after %.1f s at the Worker's address",
                time.monotonic() - started,
            )
        finally:
            process.send_signal(signal.SIGINT)
            process.wait(COMMAND_DEADLINE)
    return log.read_text(errors="replace")


def run(args: argparse.Namespace, folder: Path) -> None:
    account, token = read_credentials(args.token_file)
    env = {
        **os.environ,
        "FLAREWAY_STATE_DIR": str(folder / "state"),
        "CLOUDFLARE_ACCOUNT_ID": account,
        "CLOUDFLARE_API_TOKEN": token,
        "NO_COLOR": "1",
    }
    app = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    binary = [str(args.flareway.resolve()), "--log-dir", str(folder / "logs")]
    name = f"flareway-test-{secrets.token_hex(8)}"
    command = [*binary, "serve", "--name", name, "--backend", "auto"]
    command += ["--http", str(app.server_port)]
    try:
        check(
            MOVED not in serve(command, env, name, folder / "open.log"),
            "an open network keeps the usual backend",
        )
        with blocked_edge():
            check(
                MOVED in serve(command, env, name, folder / "blocked.log"),
                "a blocked port moves serve to port 443, and it says so",
            )
            login = [*command, "--allow-email", "someone@example.com"]
            refused = subprocess.run(
                login,
                env=env,
                capture_output=True,
                text=True,
                timeout=COMMAND_DEADLINE,
                check=False,
            )
            check(
                refused.returncode != 0 and str(EDGE_PORT) in refused.stderr,
                "email login is refused there, and the error names the port",
            )
        check(
            MOVED not in serve(command, env, name, folder / "again.log"),
            "the next start on an open network goes back",
        )
    finally:
        cleanup = [*binary, "cleanup", "--name", name]
        cleaned = subprocess.run(
            cleanup, env=env, timeout=COMMAND_DEADLINE, check=False
        )
        if cleaned.returncode != 0:
            LOGGER.error("cleanup failed; delete the Worker and tunnel %s", name)
    check(cleaned.returncode == 0, "cleanup succeeds")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--flareway", type=Path, required=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    with tempfile.TemporaryDirectory(prefix="flareway-blocked-port-") as folder:
        run(parser.parse_args(), Path(folder))
    LOGGER.info("all checks passed")


if __name__ == "__main__":
    main()

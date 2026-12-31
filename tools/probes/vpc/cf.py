"""Cloudflare REST access for the Workers VPC probes: one account, one token, every request logged with its duration."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

LOGGER = logging.getLogger("flareway.probe.vpc")
API = "https://api.cloudflare.com/client/v4"
# Why: the slowest healthy account call seen is a few seconds; a stuck call must fail as that call.
CALL_TIMEOUT_SECONDS = 30


def worker_script(source: Path) -> bytes:
    """The JavaScript of a probe's Worker, which is written in TypeScript."""
    bun = shutil.which("bun")
    if not bun:
        raise RuntimeError("Bun is needed to bundle the probe's Worker")
    command = [bun, "build", str(source), "--external", "cloudflare:*"]
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout


@dataclass(frozen=True)
class Reply:
    status: int
    body: dict[str, Any]

    @property
    def ok(self) -> bool:
        return self.body.get("success") is True

    @property
    def result(self) -> Any:
        if not self.ok:
            raise RuntimeError(
                f"Cloudflare refused the call: HTTP {self.status} {self.errors}"
            )
        return self.body.get("result")

    @property
    def errors(self) -> str:
        return json.dumps(self.body.get("errors"))


class Account:
    """Account-scoped calls. The token never reaches a log line or an exception message."""

    def __init__(self, account_id: str, token: str) -> None:
        self.id = account_id
        self._session = requests.Session()
        self._session.headers["Authorization"] = f"Bearer {token}"

    @classmethod
    def from_token_file(cls, path: Path) -> Account:
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

        def value_after(label: str) -> str:
            return lines[lines.index(label) + 1]

        return cls(value_after("Account ID"), value_after("Your API Token"))

    def call(self, method: str, path: str, **kwargs: Any) -> Reply:
        started = time.monotonic()
        response = self._session.request(
            method,
            f"{API}/accounts/{self.id}/{path}",
            timeout=CALL_TIMEOUT_SECONDS,
            **kwargs,
        )
        reply = Reply(response.status_code, response.json())
        LOGGER.debug(
            "%s %s -> %s in %.2fs",
            method,
            path.split("?")[0],
            reply.status,
            time.monotonic() - started,
        )
        return reply

# /// script
# requires-python = ">=3.13"
# dependencies = ["requests"]
# ///
"""Report which APIs of the Workers VPC backend an account token may read. Changes nothing.

Usage: uv run tools/probes/vpc/permissions.py --token-file PATH_TO_TOKEN_FILE
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

from cf import LOGGER, Account

READS = {
    "Workers Scripts": "workers/workers?per_page=1",
    "Cloudflare Tunnel": "cfd_tunnel?is_deleted=false&per_page=1",
    "Connectivity Directory": "connectivity/directory/services",
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token-file", type=Path, required=True)
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    account = Account.from_token_file(args.token_file)
    for permission, path in READS.items():
        reply = account.call("GET", path)
        LOGGER.info(
            "%s: %s",
            permission,
            "readable" if reply.ok else f"HTTP {reply.status} {reply.errors}",
        )


if __name__ == "__main__":
    main()

# /// script
# requires-python = ">=3.13"
# dependencies = []
# ///
"""Check on an Android emulator that an app can serve tunnels and sign in without giving the library a `Context`.

Usage:
  uv run tools/probes/android/run.py --token-file PATH [--serial emulator-5554] [--email YOUR_AUTHORIZED_EMAIL]

Needs the Android SDK and NDK (ANDROID_HOME or ANDROID_SDK_ROOT), `cargo-ndk`, a JDK (JAVA_HOME) and a running
x86_64 emulator. The token file has the format `tools/live_relay.py` documents. The app deletes its own
`flareway-test-` Worker, also when a check fails.

Without --email no mail is sent: the browser's part is answered with an invented code, which the relay must refuse.
With it, open the printed address and enter the emailed code.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

LOGGER = logging.getLogger("flareway.android_probe")
HERE = Path(__file__).parent
PACKAGE = "dev.flareway.probe"
FILES = f"/data/data/{PACKAGE}/files"
ABI = "x86_64"
BODY = "served from Android"
# Why: readiness alone may take the library's two-minute deadline, after provisioning and a Worker deployment.
EVENT_DEADLINE = 240
LOGIN_DEADLINE = 9 * 60


def read_credentials(path: Path) -> tuple[str, str]:
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]

    def value_after(label: str) -> str:
        if lines.count(label) != 1:
            raise ValueError(f"Expected one {label!r} label in the credential file")
        return next(line for line in lines[lines.index(label) + 1 :] if line)

    return value_after("Account ID"), value_after("Your API Token")


def newest(folder: Path) -> Path:
    def version(path: Path) -> list[int]:
        return [int(part) for part in re.findall(r"\d+", path.name)]

    return max(folder.iterdir(), key=version)


def run(*command: str | Path, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(
        [str(part) for part in command],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )
    if done.returncode != 0:
        raise RuntimeError(
            f"{Path(str(command[0])).name} failed ({done.returncode}):\n{done.stdout}{done.stderr}"
        )
    return done.stdout


def build_apk(sdk: Path, out: Path) -> Path:
    env = {**os.environ, "ANDROID_NDK_HOME": str(newest(sdk / "ndk"))}
    subprocess.run(
        ["cargo", "ndk", "-t", ABI, "-P", "28", "-o", str(out / "lib"), "build"],
        cwd=HERE,
        env=env,
        check=True,
    )
    tools = newest(sdk / "build-tools")
    unsigned, aligned, apk = (
        out / name for name in ("unsigned.apk", "aligned.apk", "probe.apk")
    )
    run(
        tools / "aapt2",
        "link",
        "-I",
        newest(sdk / "platforms") / "android.jar",
        "--manifest",
        HERE / "AndroidManifest.xml",
        "-o",
        unsigned,
    )
    library = f"lib/{ABI}/libflareway_probe.so"
    with zipfile.ZipFile(unsigned, "a", zipfile.ZIP_DEFLATED) as archive:
        archive.write(out / library, library)
    run(tools / "zipalign", "-f", "4", unsigned, aligned)
    java = (
        Path(os.environ["JAVA_HOME"])
        / "bin"
        / ("java.exe" if os.name == "nt" else "java")
    )
    run(
        java,
        "-jar",
        tools / "lib" / "apksigner.jar",
        "sign",
        "--ks",
        Path.home() / ".android" / "debug.keystore",
        "--ks-pass",
        "pass:android",
        "--out",
        apk,
        aligned,
    )
    return apk


class Device:
    def __init__(self, sdk: Path, serial: str) -> None:
        self.adb = [
            str(sdk / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb")),
            "-s",
            serial,
        ]

    def call(self, *arguments: str, stdin: str | None = None) -> str:
        done = subprocess.run(
            [*self.adb, *arguments],
            input=stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        if done.returncode != 0:
            raise RuntimeError(
                f"adb {arguments[0]} failed ({done.returncode}): {done.stdout}{done.stderr}"
            )
        return done.stdout

    def in_app(self, script: str, stdin: str | None = None) -> str:
        """Runs `script` as the app's own user."""
        return self.call(
            "shell", f"run-as {PACKAGE} sh -c '{script}'", stdin=stdin or ""
        )

    def start(self, apk: Path, config: dict[str, str]) -> None:
        self.call("install", "-r", str(apk))
        self.call("shell", "pm", "clear", PACKAGE)
        # Why through stdin: arguments are visible to every process on both sides.
        self.in_app(
            f"mkdir -p {FILES} && cat > {FILES}/config.json", json.dumps(config)
        )
        self.call(
            "shell", "am", "start", "-W", "-n", f"{PACKAGE}/android.app.NativeActivity"
        )

    def events(self) -> list[dict[str, str]]:
        text = self.in_app(
            f"if [ -f {FILES}/events.jsonl ]; then cat {FILES}/events.jsonl; fi"
        )
        return [json.loads(line) for line in text.splitlines()]

    def trace(self) -> str:
        """The end of the app's log, which is missing when the app failed before it logged anything."""
        return self.in_app(
            f"if [ -f {FILES}/trace.log ]; then tail -n 60 {FILES}/trace.log; fi"
        )

    def wait_for(self, *names: str, deadline: float = EVENT_DEADLINE) -> dict[str, str]:
        give_up = time.monotonic() + deadline
        while time.monotonic() < give_up:
            for event in self.events():
                if event["event"] in names:
                    LOGGER.info("app: %s", event)
                    return event
                if event["event"] in ("failed", "panic"):
                    raise RuntimeError(f"The app reported {event}")
            if not self.is_running():
                raise RuntimeError(
                    f"The app died before {names}; events: {self.events()}"
                )
            time.sleep(1)
        raise TimeoutError(f"No {names} within {deadline:.0f} s")

    def is_running(self) -> bool:
        listing = self.call("shell", "ps", "-A", "-o", "NAME")
        return PACKAGE in listing.split()

    def release(self, signal: str) -> None:
        self.in_app(f"touch {FILES}/{signal}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_arguments: object) -> None:
        return None


def fetch(url: str) -> tuple[int, str, str | None]:
    """The status, body and redirect target of a GET that follows no redirect."""
    request = urllib.request.Request(
        url, headers={"User-Agent": "flareway-android-probe"}
    )
    try:
        with urllib.request.build_opener(NoRedirect).open(
            request, timeout=30
        ) as answer:
            return answer.status, answer.read().decode(), None
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode(), err.headers.get("location")


def check(condition: bool, what: str) -> None:
    if not condition:
        raise AssertionError(what)
    LOGGER.info("ok: %s", what)


def answer_login(device: Device, address: str) -> None:
    """Plays the browser: starts the login at the relay, then returns to the app with an invented code."""
    status, _, location = fetch(address)
    check(
        status == 302 and location is not None and "cloudflare" in location,
        "the relay sends the browser to Cloudflare's email login",
    )
    query = parse_qs(urlsplit(address).query)
    port = query["port"][0]
    callback = urlencode(
        {"code": secrets.token_urlsafe(32), "state": query["state"][0]}
    )
    local = device.call("forward", "tcp:0", f"tcp:{port}").strip()
    try:
        status, _, _ = fetch(f"http://127.0.0.1:{local}/callback?{callback}")
        check(status == 200, "the app accepts the browser's callback")
    finally:
        device.call("forward", "--remove", f"tcp:{local}")


def sign_in_by_hand(device: Device, address: str) -> None:
    port = parse_qs(urlsplit(address).query)["port"][0]
    # Why the same port: the login ends in a redirect to it on the machine whose browser is used.
    device.call("forward", f"tcp:{port}", f"tcp:{port}")
    LOGGER.warning(
        "Open this address in a browser on this PC and enter the emailed code: %s",
        address,
    )


def verify_quick(device: Device) -> None:
    quick = device.wait_for("quick_ready")["url"]
    status, body, _ = fetch(quick)
    check(status == 200 and body == BODY, "the quick tunnel serves the app")
    status, body, _ = fetch(f"{quick}https/")
    check(
        status == 200 and "Example Domain" in body,
        "an HTTPS origin is verified and served",
    )
    device.release("quick-checked")


def verify_relay(device: Device, email: str | None) -> None:
    permanent = device.wait_for("vpc_ready")["url"]
    status, body, _ = fetch(permanent)
    check(
        status == 200 and body == BODY,
        "the fixed URL serves the app through a permanent tunnel",
    )
    device.release("vpc-checked")
    relay = device.wait_for("relay_ready")["url"]
    status, body, _ = fetch(relay)
    check(status == 200 and body == BODY, "the fixed URL serves the app")
    address = device.wait_for("login_url")["url"]
    if email:
        sign_in_by_hand(device, address)
        used = device.wait_for("login_used", "login_refused", deadline=LOGIN_DEADLINE)
        check(
            used["event"] == "login_used",
            "the emailed code signs in and its token opens a TCP route",
        )
    else:
        answer_login(device, address)
        refused = device.wait_for("login_refused", "login_used")
        check(
            refused["event"] == "login_refused",
            "the app reached the relay's token exchange, which refused the invented code",
        )
    device.release("relay-checked")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--serial", default="emulator-5554")
    parser.add_argument(
        "--email", help="sign in for real; sends one code to this address"
    )
    arguments = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
    account_id, api_token = read_credentials(arguments.token_file)

    out = HERE / "target" / "apk"
    out.mkdir(parents=True, exist_ok=True)
    apk = build_apk(sdk, out)
    device = Device(sdk, arguments.serial)
    worker = f"flareway-test-{secrets.token_hex(4)}"
    LOGGER.info("Worker for this run: %s", worker)
    device.start(
        apk,
        {
            "account_id": account_id,
            "api_token": api_token,
            "worker": worker,
            "mail_rule": arguments.email or "*@example.com",
        },
    )
    try:
        with ThreadPoolExecutor() as checks:
            running = [
                checks.submit(verify_quick, device),
                checks.submit(verify_relay, device, arguments.email),
            ]
        for check_run in running:
            check_run.result()
        device.wait_for("cleaned")
        device.wait_for("finished")
    except Exception:
        # Released tunnels end early, so that the app still deletes its Worker.
        for signal in ("quick-checked", "relay-checked"):
            device.release(signal)
        LOGGER.error("The app's log:\n%s", device.trace())
        LOGGER.error(
            "Events: %s; delete Worker %s if it was not cleaned",
            device.events(),
            worker,
        )
        raise
    device.call("uninstall", PACKAGE)
    LOGGER.info("All checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

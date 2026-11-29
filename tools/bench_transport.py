# /// script
# requires-python = ">=3.13"
# dependencies = ["aiohttp", "psutil"]
# ///
"""Benchmark flareway QUIC vs HTTP/2 throughput and connector CPU over real Cloudflare quick tunnels.

Usage: uv run tools/bench_transport.py --rounds 3 --output scratch/bench_r11.json
Requires a release binary (`cargo build --release --locked --bin flareway`) or `--binary PATH`.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import platform
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import AsyncIterator
from dataclasses import asdict, dataclass
from logging.handlers import RotatingFileHandler
from pathlib import Path

import aiohttp
import psutil
from aiohttp import web

LOGGER = logging.getLogger("flareway.bench_transport")
MIB = 1024 * 1024
# Why: 64 KiB chunks keep Python origin/client loop overhead well below the network and connector path.
CHUNK_SIZE = 64 * 1024
PATTERN_BLOCK = bytes(range(256)) * (CHUNK_SIZE // 256)
# Why: matches flareway's 120 s readiness deadline plus headroom for system DNS resolver convergence.
READY_DEADLINE_S = 150.0
# Why: generous per-workload bound for slow links without masking a wedged stream.
WORKLOAD_TIMEOUT_S = 180.0
# Why: matches flareway-edge's 30 s drain grace plus headroom for clean process exit.
SHUTDOWN_GRACE_S = 40.0
LOG_BYTES = 2 * MIB
LOG_BACKUPS = 2


@dataclass(frozen=True)
class WorkloadSpec:
    name: str
    direction: str
    streams: int
    bytes_per_stream: int

    @property
    def total_bytes(self) -> int:
        return self.streams * self.bytes_per_stream

    @property
    def total_mib(self) -> float:
        return self.total_bytes / MIB


@dataclass(frozen=True)
class WorkloadMeasurement:
    workload: str
    total_bytes: int
    wall_s: float
    throughput_mib_s: float
    cpu_user_s: float
    cpu_system_s: float
    cpu_total_s: float
    cpu_ms_per_mib: float
    cpu_pct: float
    rss_mib: float


@dataclass(frozen=True)
class RoundResult:
    round_index: int
    protocol: str
    public_url: str
    connected_connections: int
    locations: list[str]
    workloads: list[WorkloadMeasurement]


@dataclass
class ActiveTunnel:
    protocol: str
    proc: subprocess.Popen[bytes]
    ps_proc: psutil.Process
    public_url: str
    connected_connections: int
    locations: list[str]
    health_ready_s: float
    http_ready_s: float


def expected_sha256(total_bytes: int) -> str:
    digest = hashlib.sha256()
    full_chunks, remainder = divmod(total_bytes, len(PATTERN_BLOCK))
    for _ in range(full_chunks):
        digest.update(PATTERN_BLOCK)
    if remainder:
        digest.update(PATTERN_BLOCK[:remainder])
    return digest.hexdigest()


async def handle_health(_request: web.Request) -> web.Response:
    return web.Response(text="ok")


async def handle_download(request: web.Request) -> web.StreamResponse:
    raw_bytes = request.query.get("bytes")
    if raw_bytes is None or not raw_bytes.isdigit():
        raise web.HTTPBadRequest(text="missing numeric bytes parameter")
    total_bytes = int(raw_bytes)
    response = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "application/octet-stream",
            "Content-Length": str(total_bytes),
            "Cache-Control": "no-store",
        },
    )
    await response.prepare(request)
    full_chunks, remainder = divmod(total_bytes, len(PATTERN_BLOCK))
    for _ in range(full_chunks):
        await response.write(PATTERN_BLOCK)
    if remainder:
        await response.write(PATTERN_BLOCK[:remainder])
    await response.write_eof()
    return response


async def handle_upload(request: web.Request) -> web.Response:
    digest = hashlib.sha256()
    received = 0
    async for chunk in request.content.iter_chunked(CHUNK_SIZE):
        received += len(chunk)
        digest.update(chunk)
    return web.json_response({"bytes": received, "sha256": digest.hexdigest()})


async def start_origin_server() -> tuple[web.AppRunner, int]:
    app = web.Application()
    app.router.add_get("/health", handle_health)
    app.router.add_get("/download", handle_download)
    app.router.add_post("/upload", handle_upload)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    sockets = site._server.sockets  # type: ignore[union-attr]
    if not sockets:
        raise RuntimeError("origin server bound no sockets")
    port = int(sockets[0].getsockname()[1])
    return runner, port


def default_release_binary() -> Path:
    repo_root = Path(__file__).resolve().parent.parent
    exe_name = "flareway.exe" if os.name == "nt" else "flareway"
    return repo_root / "target" / "release" / exe_name


def launch_connector(
    binary: Path,
    origin_port: int,
    protocol: str,
    health_file: Path,
    log_dir: Path,
    state_dir: Path,
) -> subprocess.Popen[bytes]:
    log_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["FLAREWAY_STATE_DIR"] = str(state_dir)
    cmd = [
        str(binary),
        "quick",
        "--http",
        f"127.0.0.1:{origin_port}",
        "--protocol",
        protocol,
        "--health-file",
        str(health_file),
        "--log-dir",
        str(log_dir),
        "--log",
        "warn",
        "--file-log",
        "warn",
    ]
    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    with (log_dir / "stderr.log").open("wb") as stderr_file:
        return subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=stderr_file,
            env=env,
            creationflags=creationflags,
        )


async def start_and_ready_tunnel(
    binary: Path,
    origin_port: int,
    protocol: str,
    root: Path,
    session: aiohttp.ClientSession,
) -> ActiveTunnel:
    health_file = root / f"{protocol}-health.json"
    log_dir = root / f"{protocol}-logs"
    state_dir = root / f"{protocol}-state"
    stderr_log = log_dir / "stderr.log"

    t_start = time.perf_counter()
    proc = launch_connector(
        binary, origin_port, protocol, health_file, log_dir, state_dir
    )
    deadline = time.monotonic() + READY_DEADLINE_S
    snapshot: dict[str, object] | None = None
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                stderr = (
                    stderr_log.read_text(encoding="utf-8", errors="replace")
                    if stderr_log.exists()
                    else ""
                )
                raise RuntimeError(
                    f"flareway quick ({protocol}) exited early ({proc.returncode}): {stderr.strip()}"
                )
            if health_file.exists():
                try:
                    data = json.loads(health_file.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    data = None
                if (
                    isinstance(data, dict)
                    and data.get("ready") is True
                    and data.get("phase") == "ready"
                    and data.get("public_url")
                    and data.get("connected_connections")
                    == data.get("expected_connections")
                ):
                    snapshot = data
                    break
            await asyncio.sleep(0.25)

        if snapshot is None:
            raise TimeoutError(
                f"{protocol} tunnel did not reach ready with 4/4 connections within {READY_DEADLINE_S}s"
            )
        health_ready_s = time.perf_counter() - t_start

        actual_protocol = snapshot.get("protocol")
        if actual_protocol != protocol:
            raise RuntimeError(
                f"expected protocol {protocol!r}, health reported {actual_protocol!r}"
            )

        public_url = str(snapshot["public_url"]).rstrip("/")
        connections = snapshot.get("connections", [])
        locations = sorted(
            {
                str(conn["location"])
                for conn in connections
                if isinstance(conn, dict) and conn.get("location")
            }
        )
        connected = int(snapshot["connected_connections"])  # type: ignore[arg-type]

        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(
                    f"flareway quick ({protocol}) exited during DNS warmup ({proc.returncode})"
                )
            try:
                async with session.get(
                    f"{public_url}/health", timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    if resp.status == 200 and (await resp.text()) == "ok":
                        http_ready_s = time.perf_counter() - t_start
                        LOGGER.info(
                            "protocol=%s ready health=%.2fs http=%.2fs url=%s conns=%d locations=%s",
                            protocol,
                            health_ready_s,
                            http_ready_s,
                            public_url,
                            connected,
                            ",".join(locations),
                        )
                        return ActiveTunnel(
                            protocol=protocol,
                            proc=proc,
                            ps_proc=psutil.Process(proc.pid),
                            public_url=public_url,
                            connected_connections=connected,
                            locations=locations,
                            health_ready_s=round(health_ready_s, 3),
                            http_ready_s=round(http_ready_s, 3),
                        )
            except (aiohttp.ClientError, TimeoutError):
                pass
            await asyncio.sleep(0.5)

        raise TimeoutError(
            f"public URL {public_url}/health did not answer 200 within {READY_DEADLINE_S}s"
        )
    except BaseException:
        await stop_connector(proc)
        raise


async def stop_connector(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        proc.send_signal(signal.CTRL_BREAK_EVENT)
    else:
        proc.terminate()
    try:
        await asyncio.to_thread(proc.wait, SHUTDOWN_GRACE_S)
    except subprocess.TimeoutExpired:
        LOGGER.warning(
            "connector pid=%d did not exit within %.0fs; killing",
            proc.pid,
            SHUTDOWN_GRACE_S,
        )
        proc.kill()
        await asyncio.to_thread(proc.wait, 10)


async def upload_body(total_bytes: int) -> AsyncIterator[bytes]:
    full_chunks, remainder = divmod(total_bytes, len(PATTERN_BLOCK))
    for _ in range(full_chunks):
        yield PATTERN_BLOCK
    if remainder:
        yield PATTERN_BLOCK[:remainder]


async def run_download_stream(
    session: aiohttp.ClientSession,
    url: str,
    total_bytes: int,
    expected_digest: str,
) -> None:
    digest = hashlib.sha256()
    received = 0
    async with session.get(f"{url}/download?bytes={total_bytes}") as resp:
        if resp.status != 200:
            raise RuntimeError(f"download failed with HTTP {resp.status}")
        async for chunk in resp.content.iter_chunked(CHUNK_SIZE):
            received += len(chunk)
            digest.update(chunk)
    if received != total_bytes:
        raise RuntimeError(
            f"download byte mismatch: got {received}, expected {total_bytes}"
        )
    if digest.hexdigest() != expected_digest:
        raise RuntimeError("download SHA-256 mismatch")


async def run_upload_stream(
    session: aiohttp.ClientSession,
    url: str,
    total_bytes: int,
    expected_digest: str,
) -> None:
    headers = {
        "Content-Length": str(total_bytes),
        "Content-Type": "application/octet-stream",
    }
    async with session.post(
        f"{url}/upload", data=upload_body(total_bytes), headers=headers
    ) as resp:
        if resp.status != 200:
            raise RuntimeError(f"upload failed with HTTP {resp.status}")
        body = await resp.json()
    if body.get("bytes") != total_bytes:
        raise RuntimeError(
            f"upload byte mismatch: got {body.get('bytes')}, expected {total_bytes}"
        )
    if body.get("sha256") != expected_digest:
        raise RuntimeError("upload SHA-256 mismatch")


async def measure_workload(
    session: aiohttp.ClientSession,
    tunnel: ActiveTunnel,
    spec: WorkloadSpec,
    expected_digest: str,
) -> WorkloadMeasurement:
    cpu_before = tunnel.ps_proc.cpu_times()
    t0 = time.perf_counter()
    if spec.direction == "download":
        if spec.streams == 1:
            await run_download_stream(
                session, tunnel.public_url, spec.bytes_per_stream, expected_digest
            )
        else:
            await asyncio.gather(
                *(
                    run_download_stream(
                        session,
                        tunnel.public_url,
                        spec.bytes_per_stream,
                        expected_digest,
                    )
                    for _ in range(spec.streams)
                )
            )
    elif spec.direction == "upload":
        await run_upload_stream(
            session, tunnel.public_url, spec.bytes_per_stream, expected_digest
        )
    else:
        raise ValueError(f"unsupported workload direction: {spec.direction!r}")
    wall_s = time.perf_counter() - t0
    cpu_after = tunnel.ps_proc.cpu_times()
    rss_mib = tunnel.ps_proc.memory_info().rss / MIB

    cpu_user_s = max(0.0, cpu_after.user - cpu_before.user)
    cpu_system_s = max(0.0, cpu_after.system - cpu_before.system)
    cpu_total_s = cpu_user_s + cpu_system_s
    throughput = spec.total_mib / wall_s
    cpu_ms_per_mib = (cpu_total_s * 1000.0) / spec.total_mib
    cpu_pct = (cpu_total_s / wall_s) * 100.0

    return WorkloadMeasurement(
        workload=spec.name,
        total_bytes=spec.total_bytes,
        wall_s=round(wall_s, 4),
        throughput_mib_s=round(throughput, 3),
        cpu_user_s=round(cpu_user_s, 4),
        cpu_system_s=round(cpu_system_s, 4),
        cpu_total_s=round(cpu_total_s, 4),
        cpu_ms_per_mib=round(cpu_ms_per_mib, 3),
        cpu_pct=round(cpu_pct, 2),
        rss_mib=round(rss_mib, 2),
    )


def summarize(
    rounds: list[RoundResult], specs: list[WorkloadSpec]
) -> dict[str, object]:
    summary: dict[str, object] = {}
    for spec in specs:
        by_proto: dict[str, dict[str, object]] = {}
        for proto in ("quic", "http2"):
            samples = [
                m
                for r in rounds
                if r.protocol == proto
                for m in r.workloads
                if m.workload == spec.name
            ]
            if not samples:
                continue
            throughputs = [s.throughput_mib_s for s in samples]
            cpu_per_mib = [s.cpu_ms_per_mib for s in samples]
            cpu_pcts = [s.cpu_pct for s in samples]
            rss_vals = [s.rss_mib for s in samples]
            by_proto[proto] = {
                "samples": len(samples),
                "throughput_mib_s_median": round(statistics.median(throughputs), 3),
                "throughput_mib_s_min": round(min(throughputs), 3),
                "throughput_mib_s_max": round(max(throughputs), 3),
                "cpu_ms_per_mib_median": round(statistics.median(cpu_per_mib), 3),
                "cpu_ms_per_mib_min": round(min(cpu_per_mib), 3),
                "cpu_ms_per_mib_max": round(max(cpu_per_mib), 3),
                "cpu_pct_median": round(statistics.median(cpu_pcts), 2),
                "rss_mib_max": round(max(rss_vals), 2),
            }
        summary[spec.name] = by_proto
    return summary


def configure_logging(log_dir: Path) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    file_handler = RotatingFileHandler(
        log_dir / "bench_transport.log",
        maxBytes=LOG_BYTES,
        backupCount=LOG_BACKUPS,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    console.setFormatter(fmt)
    file_handler.setFormatter(fmt)
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    root.addHandler(console)
    root.addHandler(file_handler)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark flareway QUIC vs HTTP/2 over Cloudflare quick tunnels."
    )
    parser.add_argument(
        "--binary",
        type=Path,
        default=default_release_binary(),
        help="Path to release flareway binary",
    )
    parser.add_argument(
        "--rounds",
        type=int,
        default=3,
        help="Interleaved QUIC/HTTP2 rounds (default: 3)",
    )
    parser.add_argument(
        "--download-mib",
        type=int,
        default=16,
        help="Single-stream download size in MiB (default: 16)",
    )
    parser.add_argument(
        "--upload-mib",
        type=int,
        default=8,
        help="Single-stream upload size in MiB (default: 8)",
    )
    parser.add_argument(
        "--concurrent-streams",
        type=int,
        default=8,
        help="Concurrent download stream count (default: 8)",
    )
    parser.add_argument(
        "--concurrent-mib",
        type=int,
        default=2,
        help="Per-stream download size in MiB for concurrent test (default: 2)",
    )
    parser.add_argument(
        "--output", type=Path, default=None, help="Write JSON report to this path"
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=Path(tempfile.gettempdir()) / "flareway-bench-transport",
        help="Directory for rotating benchmark logs",
    )
    return parser.parse_args()


async def run_benchmark(args: argparse.Namespace) -> dict[str, object]:
    if not args.binary.is_file():
        raise FileNotFoundError(
            f"flareway binary not found at {args.binary}; run `cargo build --release --locked --bin flareway` first"
        )
    if args.rounds < 1:
        raise ValueError("--rounds must be at least 1")

    specs = [
        WorkloadSpec("download_single", "download", 1, args.download_mib * MIB),
        WorkloadSpec("upload_single", "upload", 1, args.upload_mib * MIB),
        WorkloadSpec(
            "download_concurrent",
            "download",
            args.concurrent_streams,
            args.concurrent_mib * MIB,
        ),
    ]
    digests = {
        size: expected_sha256(size)
        for size in {spec.bytes_per_stream for spec in specs}
    }

    runner, origin_port = await start_origin_server()
    rounds: list[RoundResult] = []
    tunnels: dict[str, ActiveTunnel] = {}
    with tempfile.TemporaryDirectory(prefix="flareway-bench-transport-") as tmp:
        root = Path(tmp)
        connector = aiohttp.TCPConnector(limit=32)
        timeout = aiohttp.ClientTimeout(total=WORKLOAD_TIMEOUT_S)
        try:
            async with aiohttp.ClientSession(
                connector=connector, timeout=timeout
            ) as session:
                # Why: start both quick tunnels in parallel so trycloudflare.com DNS convergence
                # overlaps into one wait while workloads still execute strictly one protocol at a time.
                started = await asyncio.gather(
                    start_and_ready_tunnel(
                        args.binary, origin_port, "quic", root, session
                    ),
                    start_and_ready_tunnel(
                        args.binary, origin_port, "http2", root, session
                    ),
                )
                tunnels = {t.protocol: t for t in started}

                for round_index in range(1, args.rounds + 1):
                    order = (
                        ("quic", "http2") if round_index % 2 == 1 else ("http2", "quic")
                    )
                    for protocol in order:
                        tunnel = tunnels[protocol]
                        measurements: list[WorkloadMeasurement] = []
                        for spec in specs:
                            result = await measure_workload(
                                session, tunnel, spec, digests[spec.bytes_per_stream]
                            )
                            LOGGER.info(
                                "round=%d protocol=%s workload=%s wall=%.2fs throughput=%.2f MiB/s cpu=%.2f ms/MiB (%.1f%%) rss=%.1f MiB",
                                round_index,
                                protocol,
                                spec.name,
                                result.wall_s,
                                result.throughput_mib_s,
                                result.cpu_ms_per_mib,
                                result.cpu_pct,
                                result.rss_mib,
                            )
                            measurements.append(result)
                        rounds.append(
                            RoundResult(
                                round_index=round_index,
                                protocol=protocol,
                                public_url=tunnel.public_url,
                                connected_connections=tunnel.connected_connections,
                                locations=tunnel.locations,
                                workloads=measurements,
                            )
                        )
        finally:
            if tunnels:
                await asyncio.gather(
                    *(stop_connector(t.proc) for t in tunnels.values())
                )
            await runner.cleanup()

    return {
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count_logical": os.cpu_count(),
            "python": sys.version.split()[0],
            "binary": str(args.binary),
        },
        "parameters": {
            "rounds": args.rounds,
            "download_mib": args.download_mib,
            "upload_mib": args.upload_mib,
            "concurrent_streams": args.concurrent_streams,
            "concurrent_mib": args.concurrent_mib,
        },
        "tunnels": {
            proto: {
                "public_url": t.public_url,
                "connected_connections": t.connected_connections,
                "locations": t.locations,
                "health_ready_s": t.health_ready_s,
                "http_ready_s": t.http_ready_s,
            }
            for proto, t in tunnels.items()
        },
        "summary": summarize(rounds, specs),
        "rounds": [asdict(r) for r in rounds],
    }


def main() -> None:
    args = parse_args()
    configure_logging(args.log_dir)
    t0 = time.perf_counter()
    report = asyncio.run(run_benchmark(args))
    elapsed = time.perf_counter() - t0
    LOGGER.info("benchmark completed in %.1fs", elapsed)
    LOGGER.info("summary: %s", json.dumps(report["summary"], indent=2))
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        LOGGER.info("wrote report to %s", args.output)


if __name__ == "__main__":
    main()

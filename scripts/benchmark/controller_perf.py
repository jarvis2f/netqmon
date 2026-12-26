#!/usr/bin/env python3
"""Run the controller replay performance benchmark and emit summary.json.

This reproduces the 200k-session replay used for controller performance
comparisons (ingest + idle query sampling, cgroup CPU/memory/storage
telemetry) on a Linux host. It deliberately uses only the Python standard
library and the repository's built binaries.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ENDPOINTS = [
    "/internal/applications?limit=50",
    "/internal/clients?limit=50",
    "/internal/flows?limit=20",
    "/internal/insights",
    "/internal/overview?summary=true",
    "/internal/traffic",
]


def build_endpoint_requests(from_ms: int | None, to_ms: int | None) -> list[tuple[str, str]]:
    if from_ms is None or to_ms is None or from_ms >= to_ms:
        return [(endpoint, endpoint) for endpoint in ENDPOINTS]
    window = f"from={from_ms}&to={to_ms}"
    return [
        ("/internal/applications?limit=50", f"/internal/applications?limit=50&{window}"),
        ("/internal/clients?limit=50", f"/internal/clients?limit=50&{window}"),
        ("/internal/flows?limit=20", "/internal/flows?limit=20"),
        ("/internal/insights", f"/internal/insights?{window}"),
        ("/internal/overview?summary=true", "/internal/overview?summary=true"),
        ("/internal/traffic", f"/internal/traffic?{window}"),
    ]


def csv_time_range(path: Path) -> tuple[int | None, int | None]:
    try:
        with path.open(newline="") as f:
            reader = csv.reader(f)
            header = next(reader)
            first_idx = header.index("first_ms")
            last_idx = header.index("last_ms")
            lows: list[int] = []
            highs: list[int] = []
            for row in reader:
                if len(row) <= max(first_idx, last_idx):
                    continue
                lows.append(int(row[first_idx]))
                highs.append(int(row[last_idx]))
    except (OSError, ValueError, StopIteration):
        return None, None
    if not lows or not highs:
        return None, None
    return min(lows), max(highs)


TOKEN = "benchmark-token-20261218"
DEFAULT_HOT_SESSION_MAX_BYTES = 256 * 1024 * 1024


def parse_args() -> argparse.Namespace:
    repo_root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output-dir", type=Path, required=True)
    ap.add_argument("--collector-bin", default=str(repo_root / "target/release/netqmon-collector"))
    ap.add_argument("--loadgen-bin", default=str(repo_root / "target/release/netqmon-loadgen"))
    ap.add_argument(
        "--mock-classifier-bin",
        default=str(repo_root / "target/release/examples/mock-classifierd"),
    )
    ap.add_argument("--input", type=Path, help="Existing replay CSV; otherwise generate one")
    ap.add_argument("--sessions", type=int, default=200_000)
    ap.add_argument("--devices", type=int, default=200)
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--span-hours", type=float, default=20.0)
    ap.add_argument(
        "--dataset-age-hours",
        type=float,
        default=38.0,
        help="Age of the newest session; keeps events beyond the minute tier and inside 7-day detail retention",
    )
    ap.add_argument("--session-duration-ms", type=int, default=1000)
    ap.add_argument("--flow-batch", type=int, default=128)
    ap.add_argument("--concurrency", type=int, default=2)
    ap.add_argument("--idle-seconds", type=int, default=120)
    ap.add_argument("--idle-query-interval", type=float, default=0.2)
    ap.add_argument("--settle-seconds", type=int, default=5)
    ap.add_argument("--sample-interval", type=float, default=0.2)
    ap.add_argument("--memory-limit-mb", type=int, default=2048)
    ap.add_argument("--cpu-quota-percent", type=int, default=200)
    ap.add_argument("--hot-session-max-bytes", type=int, default=DEFAULT_HOT_SESSION_MAX_BYTES)
    ap.add_argument("--no-cgroup-limit", action="store_true", help="Disable systemd-run scoping")
    return ap.parse_args()


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    k = (len(ordered) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    value = value.strip()
    if not value or value == "max":
        return None
    try:
        return int(value)
    except ValueError:
        return None


def read_kv_file(path: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        text = path.read_text()
    except OSError:
        return out
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            parsed = parse_int(parts[1])
            if parsed is not None:
                out[parts[0]] = parsed
    return out


def read_cgroup(cgroup_dir: Path | None) -> dict[str, int | None]:
    snap: dict[str, int | None] = {
        "current": None,
        "peak": None,
        "anon": None,
        "file": None,
        "usage_usec": None,
        "max_events": None,
        "high_events": None,
        "oom_kill_events": None,
    }
    if cgroup_dir is None or not cgroup_dir.exists():
        return snap
    snap["current"] = parse_int(
        (cgroup_dir / "memory.current").read_text() if (cgroup_dir / "memory.current").exists() else None
    )
    snap["peak"] = parse_int(
        (cgroup_dir / "memory.peak").read_text() if (cgroup_dir / "memory.peak").exists() else None
    )
    stat = read_kv_file(cgroup_dir / "memory.stat")
    snap["anon"] = stat.get("anon")
    snap["file"] = stat.get("file")
    events = read_kv_file(cgroup_dir / "memory.events")
    snap["max_events"] = events.get("max")
    snap["high_events"] = events.get("high")
    snap["oom_kill_events"] = events.get("oom_kill")
    cpu_stat = read_kv_file(cgroup_dir / "cpu.stat")
    snap["usage_usec"] = cpu_stat.get("usage_usec")
    return snap


def read_proc(pid: int | None) -> dict[str, int | None]:
    snap: dict[str, int | None] = {
        "current": None,
        "peak": None,
        "anon": None,
        "file": None,
        "usage_usec": None,
        "max_events": None,
        "high_events": None,
        "oom_kill_events": None,
    }
    if not pid:
        return snap
    base = Path(f"/proc/{pid}")
    try:
        status = (base / "status").read_text()
        for line in status.splitlines():
            if line.startswith("VmRSS:"):
                snap["current"] = parse_int(line.split()[1]) * 1024 if len(line.split()) > 1 else None
            elif line.startswith("VmHWM:"):
                snap["peak"] = parse_int(line.split()[1]) * 1024 if len(line.split()) > 1 else None
        ticks = os.sysconf("SC_CLK_TCK")
        stat_fields = (base / "stat").read_text().split()
        utime = int(stat_fields[13])
        stime = int(stat_fields[14])
        snap["usage_usec"] = int((utime + stime) / ticks * 1_000_000)
    except (OSError, ValueError, IndexError):
        pass
    return snap


def wait_http(url: str, deadline: float, proc: subprocess.Popen[bytes] | None = None) -> bool:
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if 200 <= resp.status < 300:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(0.2)
    return False


def probe_scope(memory_limit_mb: int, cpu_quota_percent: int, use_limit: bool) -> tuple[str, list[str], int | None]:
    if not use_limit or not shutil.which("systemd-run"):
        return "none", [], None
    tries: list[tuple[str, list[str], int | None]] = []
    props = ["-p", f"MemoryMax={memory_limit_mb}M", "-p", "MemorySwapMax=0"]
    if cpu_quota_percent > 0:
        tries.append(
            (
                "systemd-run-user-scope+cpu",
                ["-p", f"CPUQuota={cpu_quota_percent}%"],
                cpu_quota_percent,
            )
        )
    tries.append(("systemd-run-user-scope", [], None))
    for name, extra, cpu in tries:
        cmd = ["systemd-run", "--user", "--scope", "--quiet", *props, *extra, "--", "true"]
        try:
            result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0:
            base = ["systemd-run", "--user", "--scope", "--quiet", *props, *extra, "--"]
            return name, base, cpu
    return "none", [], None


def query_once(base: str, endpoint: str, path: str, phase: str, timeout: float) -> dict[str, object]:
    start = time.monotonic()
    status: int | None = None
    error: str | None = None
    attempts = 0
    for attempt in range(2):
        attempts = attempt + 1
        status = None
        error = None
        try:
            with urllib.request.urlopen(base + path, timeout=timeout) as resp:
                resp.read()
                status = resp.status
            break
        except urllib.error.HTTPError as exc:
            status = exc.code
            error = str(exc)
            if exc.code >= 500 and attempt == 0:
                time.sleep(0.05)
                continue
            break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            error = f"{type(exc).__name__}: {exc}"
            if attempt == 0:
                time.sleep(0.05)
                continue
            break
    elapsed_ms = (time.monotonic() - start) * 1000.0
    return {
        "ts": time.time(),
        "phase": phase,
        "endpoint": endpoint,
        "path": path,
        "ms": round(elapsed_ms, 3),
        "status": status,
        "attempts": attempts,
        "ok": status is not None and 200 <= status < 300,
        "error": error,
    }


def phase_query_summary(records: list[dict[str, object]]) -> tuple[dict[str, dict[str, float | int | None]], dict[str, object]]:
    by_path: dict[str, dict[str, float | int | None]] = {}
    latencies: list[float] = []
    for path in ENDPOINTS:
        rows = [r for r in records if r.get("endpoint") == path]
        values = [float(r["ms"]) for r in rows if r["ok"]]
        latencies.extend(values)
        by_path[path] = {
            "n": len(rows),
            "errors": sum(1 for r in rows if not r["ok"]),
            "p50": round(percentile(values, 50), 2) if values else None,
            "p95": round(percentile(values, 95), 2) if values else None,
            "p99": round(percentile(values, 99), 2) if values else None,
            "max": round(max(values), 2) if values else None,
        }
    worst = max(
        (p for p in ENDPOINTS if by_path[p]["p95"] is not None),
        key=lambda p: float(by_path[p]["p95"]),
        default=None,
    )
    summary = {
        "n": len(records),
        "ok": sum(1 for r in records if r["ok"]),
        "errors": sum(1 for r in records if not r["ok"]),
        "p50": round(percentile(latencies, 50), 2) if latencies else None,
        "p95": round(percentile(latencies, 95), 2) if latencies else None,
        "p99": round(percentile(latencies, 99), 2) if latencies else None,
        "max": round(max(latencies), 2) if latencies else None,
        "worst_p95_path": worst,
        "worst_p95": by_path[worst]["p95"] if worst else None,
    }
    return by_path, summary


def phase_memory(samples: list[dict[str, object]]) -> dict[str, int | None]:
    def values(key: str) -> list[int]:
        return [int(s[key]) for s in samples if isinstance(s.get(key), int)]

    def max_or_none(key: str) -> int | None:
        vals = values(key)
        return max(vals) if vals else None

    def last_or_none(key: str) -> int | None:
        vals = values(key)
        return vals[-1] if vals else None

    return {
        "first_current_bytes": values("current")[0] if values("current") else None,
        "last_current_bytes": last_or_none("current"),
        "max_current_bytes": max_or_none("current"),
        "last_anon_bytes": last_or_none("anon"),
        "max_anon_bytes": max_or_none("anon"),
        "last_file_bytes": last_or_none("file"),
        "max_file_bytes": max_or_none("file"),
    }


def phase_cpu(samples: list[dict[str, object]]) -> tuple[float | None, float | None]:
    rows = [s for s in samples if isinstance(s.get("usage_usec"), int) and isinstance(s.get("mono"), float)]
    if len(rows) < 2:
        return None, None
    first, last = rows[0], rows[-1]
    dt = float(last["mono"]) - float(first["mono"])
    if dt <= 0:
        return None, None
    core_seconds = (int(last["usage_usec"]) - int(first["usage_usec"])) / 1_000_000.0
    return core_seconds, core_seconds / dt * 100.0


def count_csv_rows(path: Path) -> int:
    with path.open("rb") as f:
        total = sum(1 for line in f if line.strip())
    return max(0, total - 1)


def parse_collector_log(path: Path) -> dict[str, object]:
    raw = path.read_text(errors="replace") if path.exists() else ""
    text = re.sub(r"\x1b\[[0-9;]*m", "", raw)
    slow = [int(m.group(1)) for m in re.finditer(r"slow telemetry batch processing elapsed_ms=(\d+)", text)]
    maintenance = [
        int(m.group(1)) for m in re.finditer(r"storage maintenance completed.*elapsed_ms=(\d+)", text)
    ]
    dns = [int(m.group(1)) for m in re.finditer(r"DNS expiry round completed deleted=(\d+)", text)]
    return {
        "slow_telemetry_batch_count": len(slow),
        "slow_telemetry_max_ms": max(slow) if slow else 0,
        "maintenance_completed_count": len(maintenance),
        "maintenance_max_ms": max(maintenance) if maintenance else 0,
        "dns_deleted_total": sum(dns),
        "warn_count": len(re.findall(r"\bWARN\b", text)),
        "error_count": len(re.findall(r"\bERROR\b", text)),
        "panic_count": len(re.findall(r"\bpanicked at\b", text)),
    }


def storage_metrics(data_dir: Path) -> dict[str, object]:
    db = data_dir / "netqmon.db"
    wal = data_dir / "netqmon.db-wal"
    traffic = data_dir / "netqmon.db.traffic"

    def file_size(p: Path) -> int:
        return p.stat().st_size if p.exists() else 0

    def dir_bytes(p: Path) -> int:
        if not p.exists():
            return 0
        return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())

    def count_entries(p: Path) -> int:
        if not p.is_dir():
            return 0
        return sum(1 for f in p.iterdir() if f.is_file() and not f.name.startswith("."))

    db_bytes = file_size(db)
    wal_bytes = file_size(wal)
    traffic_bytes = dir_bytes(traffic)
    return {
        "db_bytes": db_bytes,
        "db_wal_bytes": wal_bytes,
        "traffic_archive_bytes": traffic_bytes,
        "total_bytes": db_bytes + wal_bytes + traffic_bytes,
        "archive_files": {
            "sessions": count_entries(traffic / "sessions-archive"),
            "contrib": count_entries(traffic / "contrib-archive"),
            "traffic": count_entries(traffic / "traffic-archive"),
        },
    }


def run(args: argparse.Namespace) -> int:
    output_dir: Path = args.output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise SystemExit(f"output directory is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    data_dir = output_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    run_dir = output_dir

    collector_bin = Path(args.collector_bin).resolve()
    loadgen_bin = Path(args.loadgen_bin).resolve()
    classifier_bin = Path(args.mock_classifier_bin).resolve()
    for name, binary in (
        ("collector", collector_bin),
        ("loadgen", loadgen_bin),
        ("mock-classifierd", classifier_bin),
    ):
        if not binary.exists():
            raise SystemExit(f"{name} binary not found: {binary}")

    started_at = datetime.now(timezone.utc).isoformat()
    dataset_path = args.input.resolve() if args.input else output_dir / "dataset.csv"
    dataset_info: dict[str, object] = {}
    if args.input is None:
        now_ms = int(time.time() * 1000)
        span_ms = max(1, int(args.span_hours * 3600 * 1000))
        base_ts = now_ms - int(args.dataset_age_hours * 3600 * 1000) - span_ms
        gen = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).with_name("synthetic_dataset.py")),
                "--sessions",
                str(args.sessions),
                "--devices",
                str(args.devices),
                "--seed",
                str(args.seed),
                "--with-domains",
                "--output",
                str(dataset_path),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        with dataset_path.open(newline="") as f:
            rows = list(csv.reader(f))
        header = rows[0]
        first_idx = header.index("first_ms")
        last_idx = header.index("last_ms")
        total = max(1, len(rows) - 1)
        for index, row in enumerate(rows[1:]):
            first = base_ts + (index * span_ms) // total
            row[first_idx] = str(first)
            row[last_idx] = str(first + args.session_duration_ms)
        with dataset_path.open("w", newline="") as f:
            writer = csv.writer(f, lineterminator="\n")
            writer.writerows(rows)
        digest = hashlib.sha256(dataset_path.read_bytes()).hexdigest()
        dataset_info = json.loads(gen.stdout)
        dataset_info.update(
            {
                "dataset_path": str(dataset_path),
                "dataset_sha256": digest,
                "dataset_bytes": dataset_path.stat().st_size,
                "sessions": len(rows) - 1,
                "base_ts": base_ts,
                "span_ms": span_ms,
                "session_duration_ms": args.session_duration_ms,
                "dataset_age_hours": args.dataset_age_hours,
                "with_domains": True,
            }
        )
        (output_dir / "dataset.json").write_text(json.dumps(dataset_info, sort_keys=True, indent=2) + "\n")
        dataset_from_ms = base_ts
        dataset_to_ms = base_ts + span_ms + args.session_duration_ms
    elif not dataset_path.exists():
        raise SystemExit(f"input CSV not found: {dataset_path}")
    else:
        dataset_from_ms, dataset_to_ms = csv_time_range(dataset_path)
        (output_dir / "dataset.json").write_text(
            json.dumps(
                {
                    "path": str(dataset_path),
                    "sessions": count_csv_rows(dataset_path),
                    "from_ms": dataset_from_ms,
                    "to_ms": dataset_to_ms,
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
        dataset_info = json.loads((output_dir / "dataset.json").read_text())

    expected_sessions = count_csv_rows(dataset_path)
    endpoint_requests = build_endpoint_requests(dataset_from_ms, dataset_to_ms)
    classifier_socket = run_dir / "classifierd.sock"
    classifier_log = run_dir / "classifier.log"
    classifier = subprocess.Popen(
        [str(classifier_bin), "--socket", str(classifier_socket)],
        stdout=classifier_log.open("wb"),
        stderr=subprocess.STDOUT,
    )
    for _ in range(100):
        if classifier_socket.exists():
            break
        if classifier.poll() is not None:
            raise SystemExit(f"mock-classifierd exited early; see {classifier_log}")
        time.sleep(0.1)
    if not classifier_socket.exists():
        classifier.kill()
        raise SystemExit(f"mock-classifierd socket was not created; see {classifier_log}")

    public_port = free_port()
    internal_port = free_port()
    public_addr = f"127.0.0.1:{public_port}"
    internal_addr = f"127.0.0.1:{internal_port}"
    collector_log = run_dir / "collector.log"
    cgroup_file = run_dir / "cgroup.path"
    collector_pid_file = run_dir / "collector.pid"

    collector_env = {
        "NETQMON_STORAGE_BACKEND": "local",
        "NETQMON_TRAFFIC_DATA_DIR": str(data_dir / "netqmon.db.traffic"),
        "NETQMON_COLLECTOR_DATABASE_PATH": str(data_dir / "netqmon.db"),
        "NETQMON_COLLECTOR_POLICY_DB_PATH": str(data_dir / "netqmon-policies.db"),
        "NETQMON_LICENSE_STATE_PATH": str(data_dir / "license.json"),
        "NETQMON_COLLECTOR_PUBLIC_ADDR": public_addr,
        "NETQMON_COLLECTOR_INTERNAL_ADDR": internal_addr,
        "NETQMON_COLLECTOR_ENROLLMENT_TOKEN": TOKEN,
        "NETQMON_CLASSIFIER_SOCKET": str(classifier_socket),
        "NETQMON_SESSION_SECRET": "0123456789abcdef0123456789abcdef",
        "NETQMON_UI_ADDR": "off",
        "NETQMON_DPI_ENABLED": "false",
        "NETQMON_CLOUD_API_URL": "http://127.0.0.1:1",
        "NETQMON_COMPONENT_API_URL": "http://127.0.0.1:1",
        "NETQMON_GEO_CITY_URL": "http://127.0.0.1:1",
        "NETQMON_GEO_ASN_URL": "http://127.0.0.1:1",
        "NETQMON_COLLECTOR_MAC_DATASET_SOURCE_URL": "http://127.0.0.1:1",
        "NETQMON_HOT_SESSION_MAX_BYTES": str(args.hot_session_max_bytes),
        "RUST_LOG": "info",
    }
    wrapper = run_dir / "run-collector.sh"
    wrapper_lines = ["#!/usr/bin/env bash", "set -euo pipefail"]
    for key, value in collector_env.items():
        wrapper_lines.append(f"export {key}={shlex.quote(value)}")
    wrapper_lines.extend(
        [
            "rel=\"$(awk -F: '$1 == \"0\" { print $3; exit }' /proc/self/cgroup)\"",
            f"printf '/sys/fs/cgroup%s\\n' \"$rel\" > {shlex.quote(str(cgroup_file))}",
            f"printf '%s\\n' \"$$\" > {shlex.quote(str(collector_pid_file))}",
            f"exec {shlex.quote(str(collector_bin))} > {shlex.quote(str(collector_log))} 2>&1",
        ]
    )
    wrapper.write_text("\n".join(wrapper_lines) + "\n")
    wrapper.chmod(0o755)

    limit_method, scope_prefix, scope_cpu_quota = probe_scope(
        args.memory_limit_mb, args.cpu_quota_percent, not args.no_cgroup_limit
    )
    collector_cmd = [*scope_prefix, "bash", str(wrapper)] if scope_prefix else ["bash", str(wrapper)]
    collector = subprocess.Popen(collector_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    collector_pid: int | None = None
    try:
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if collector_pid_file.exists():
                try:
                    collector_pid = int(collector_pid_file.read_text().strip())
                    break
                except ValueError:
                    pass
            if collector.poll() is not None:
                break
            time.sleep(0.1)
        health_ok = wait_http(
            f"http://{public_addr}/health",
            time.monotonic() + 120,
            collector,
        ) and wait_http(
            f"http://{internal_addr}/internal/health",
            time.monotonic() + 15,
            collector,
        )
        if not health_ok:
            tail = collector_log.read_text(errors="replace")[-4000:] if collector_log.exists() else ""
            raise SystemExit(f"collector did not become healthy; log tail:\n{tail}")
        if collector_pid is None:
            pid_text = collector_pid_file.read_text().strip() if collector_pid_file.exists() else ""
            if pid_text.isdigit():
                collector_pid = int(pid_text)

        cgroup_dir: Path | None = None
        if scope_prefix and cgroup_file.exists():
            raw = cgroup_file.read_text().strip()
            if raw:
                cgroup_dir = Path(raw)
                if not cgroup_dir.exists():
                    cgroup_dir = None
        cgroup_available = bool(cgroup_dir and (cgroup_dir / "memory.current").exists())

        new_hot = args.hot_session_max_bytes
        config = {
            "sessions": expected_sessions,
            "devices": args.devices,
            "seed": args.seed,
            "span_hours": args.span_hours,
            "dataset_age_hours": args.dataset_age_hours,
            "session_duration_ms": args.session_duration_ms,
            "flow_batch": args.flow_batch,
            "concurrency": args.concurrency,
            "idle_seconds": args.idle_seconds,
            "idle_query_interval_seconds": args.idle_query_interval,
            "settle_seconds": args.settle_seconds,
            "sample_interval_seconds": args.sample_interval,
            "storage_backend": "local",
            "hot_session_max_bytes": new_hot,
            "memory_limit_mb": args.memory_limit_mb,
            "memory_limit_enforced": cgroup_available and limit_method != "none",
            "cpu_quota_percent": scope_cpu_quota,
            "limit_method": limit_method,
            "cgroup_path": str(cgroup_dir) if cgroup_dir else None,
            "cgroup_available": cgroup_available,
            "classifier": "mock-classifierd",
        }

        # Background sampler for cgroup (or process fallback) telemetry.
        phase = {"name": "ingest"}
        samples: list[dict[str, object]] = []
        samples_lock = threading.Lock()
        stop_sampler = threading.Event()

        def sample_once() -> None:
            snap = read_cgroup(cgroup_dir) if cgroup_available else read_proc(collector_pid)
            snap["mono"] = time.monotonic()
            snap["ts"] = time.time()
            snap["phase"] = phase["name"]
            with samples_lock:
                samples.append(snap)

        def sampler_loop() -> None:
            while not stop_sampler.is_set():
                sample_once()
                stop_sampler.wait(args.sample_interval)

        sampler = threading.Thread(target=sampler_loop, daemon=True)
        sampler.start()

        collector_is_alive = lambda: collector.poll() is None
        collector_exited_during_run = False
        query_records: list[dict[str, object]] = []
        loadgen_json = output_dir / "loadgen.json"
        loadgen_log = output_dir / "loadgen.log"
        loadgen_cmd = [
            str(loadgen_bin),
            public_addr,
            TOKEN,
            "--scenario",
            "replay",
            "--input",
            str(dataset_path),
            "--flow-batch",
            str(args.flow_batch),
            "--concurrency",
            str(args.concurrency),
            "--saturate",
            "--out",
            str(loadgen_json),
        ]
        query_base = f"http://{internal_addr}"
        loadgen_start = time.monotonic()
        with loadgen_log.open("wb") as lg_file:
            loadgen = subprocess.Popen(loadgen_cmd, stdout=lg_file, stderr=subprocess.STDOUT)
            idx = 0
            while loadgen.poll() is None:
                if not collector_is_alive():
                    collector_exited_during_run = True
                    loadgen.terminate()
                    break
                endpoint, path = endpoint_requests[idx % len(endpoint_requests)]
                query_records.append(query_once(query_base, endpoint, path, "ingest", 10.0))
                idx += 1
            try:
                loadgen_rc = loadgen.wait(timeout=15)
            except subprocess.TimeoutExpired:
                loadgen.kill()
                loadgen_rc = loadgen.wait(timeout=5)
        ingest_wall = time.monotonic() - loadgen_start
        phase["name"] = "settle"
        time.sleep(max(0, args.settle_seconds))
        phase["name"] = "idle"
        idle_start = time.monotonic()
        if args.idle_seconds > 0 and collector_is_alive():
            idx = 0
            while time.monotonic() - idle_start < args.idle_seconds:
                if not collector_is_alive():
                    collector_exited_during_run = True
                    break
                endpoint, path = endpoint_requests[idx % len(endpoint_requests)]
                query_records.append(query_once(query_base, endpoint, path, "idle", 10.0))
                idx += 1
                if args.idle_query_interval > 0:
                    time.sleep(args.idle_query_interval)
        if not collector_is_alive():
            collector_exited_during_run = True
        idle_wall = time.monotonic() - idle_start
        stop_sampler.set()
        sampler.join(timeout=5)
        final_cgroup = read_cgroup(cgroup_dir) if cgroup_available else read_proc(collector_pid)
    finally:
        if collector_pid:
            try:
                os.kill(collector_pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        try:
            collector.wait(timeout=20)
        except subprocess.TimeoutExpired:
            if collector_pid:
                try:
                    os.kill(collector_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            collector.kill()
            collector.wait(timeout=10)
        try:
            classifier.terminate()
            classifier.wait(timeout=10)
        except subprocess.TimeoutExpired:
            classifier.kill()
            classifier.wait(timeout=5)

    # Persist raw samples and queries for artifacts.
    with (output_dir / "queries.jsonl").open("w") as f:
        for rec in query_records:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
    with (output_dir / "cgroup.csv").open("w") as f:
        f.write("ts,phase,current,anon,file,usage_usec,peak,max_events,high_events,oom_kill_events,mono\n")
        for s in samples:
            f.write(
                ",".join(
                    [
                        str(s.get("ts", "")),
                        str(s.get("phase", "")),
                        str(s.get("current") if s.get("current") is not None else ""),
                        str(s.get("anon") if s.get("anon") is not None else ""),
                        str(s.get("file") if s.get("file") is not None else ""),
                        str(s.get("usage_usec") if s.get("usage_usec") is not None else ""),
                        str(s.get("peak") if s.get("peak") is not None else ""),
                        str(s.get("max_events") if s.get("max_events") is not None else ""),
                        str(s.get("high_events") if s.get("high_events") is not None else ""),
                        str(s.get("oom_kill_events") if s.get("oom_kill_events") is not None else ""),
                        str(s.get("mono", "")),
                    ]
                )
                + "\n"
            )

    validation_errors: list[str] = []
    loadgen_result: dict[str, object] = {}
    if loadgen_json.exists():
        try:
            loadgen_result = json.loads(loadgen_json.read_text())
        except ValueError as exc:
            validation_errors.append(f"loadgen JSON unreadable: {exc}")
    else:
        validation_errors.append("loadgen did not write output JSON")
    errors = int(loadgen_result.get("errors") or 0)
    rejected_rows = int(loadgen_result.get("rejected_rows") or 0)
    status_counts = loadgen_result.get("status_counts") or {}
    bad_statuses = {str(k): int(v) for k, v in status_counts.items() if str(k) != "204"}
    sessions_sent = int(loadgen_result.get("sessions_sent") or 0)
    if loadgen_rc != 0:
        validation_errors.append(f"loadgen exit code {loadgen_rc}")
    if errors:
        validation_errors.append(f"loadgen reported {errors} errors")
    if rejected_rows:
        validation_errors.append(f"loadgen rejected {rejected_rows} rows")
    if bad_statuses:
        validation_errors.append(f"non-204 loadgen statuses: {bad_statuses}")
    if sessions_sent != expected_sessions:
        validation_errors.append(f"accepted sessions {sessions_sent} != expected {expected_sessions}")
    query_errors = sum(1 for r in query_records if not r["ok"])
    if query_errors:
        validation_errors.append(f"{query_errors} query failures")
    if collector_exited_during_run:
        validation_errors.append(f"collector exited unexpectedly (code {collector.poll()})")

    ingest_samples = [s for s in samples if s.get("phase") == "ingest"]
    idle_samples = [s for s in samples if s.get("phase") == "idle"]
    ingest_queries = [r for r in query_records if r["phase"] == "ingest"]
    idle_queries = [r for r in query_records if r["phase"] == "idle"]
    ingest_queries_by_path, ingest_query_summary = phase_query_summary(ingest_queries)
    idle_queries_by_path, idle_query_summary = phase_query_summary(idle_queries)
    ingest_cpu_seconds, ingest_cpu_pct = phase_cpu(ingest_samples)
    idle_cpu_seconds, idle_cpu_pct = phase_cpu(idle_samples)
    elapsed_sec = float(loadgen_result.get("elapsed_sec") or ingest_wall)
    throughput = expected_sessions / elapsed_sec if elapsed_sec > 0 else None
    peak_bytes = final_cgroup.get("peak")
    if peak_bytes is None:
        values = [int(s["peak"]) for s in samples if isinstance(s.get("peak"), int)]
        peak_bytes = max(values) if values else None
    if peak_bytes is None:
        values = [int(s["current"]) for s in samples if isinstance(s.get("current"), int)]
        peak_bytes = max(values) if values else None
    event_max = final_cgroup.get("max_events")
    event_high = final_cgroup.get("high_events")
    event_oom = final_cgroup.get("oom_kill_events")
    if event_max is None:
        values = [int(s["max_events"]) for s in samples if isinstance(s.get("max_events"), int)]
        event_max = max(values) if values else None
    if event_high is None:
        values = [int(s["high_events"]) for s in samples if isinstance(s.get("high_events"), int)]
        event_high = max(values) if values else None
    if event_oom is None:
        values = [int(s["oom_kill_events"]) for s in samples if isinstance(s.get("oom_kill_events"), int)]
        event_oom = max(values) if values else None

    summary: dict[str, object] = {
        "schema_version": 1,
        "tool": "scripts/benchmark/controller_perf.py",
        "started_at_utc": started_at,
        "finished_at_utc": datetime.now(timezone.utc).isoformat(),
        "git": {
            "sha": os.environ.get("GITHUB_SHA")
            or subprocess.run(
                ["git", "-C", str(Path(__file__).resolve().parents[2]), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
            ).stdout.strip(),
            "ref_name": os.environ.get("GITHUB_REF_NAME"),
            "event_name": os.environ.get("GITHUB_EVENT_NAME"),
        },
        "run": {
            "id": os.environ.get("GITHUB_RUN_ID"),
            "number": os.environ.get("GITHUB_RUN_NUMBER"),
            "repository": os.environ.get("GITHUB_REPOSITORY"),
            "url": (
                f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                f"{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ.get('GITHUB_RUN_ID')}"
                if os.environ.get("GITHUB_RUN_ID")
                else None
            ),
        },
        "runner": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "name": os.environ.get("RUNNER_NAME"),
            "os": os.environ.get("RUNNER_OS"),
            "arch": os.environ.get("RUNNER_ARCH"),
        },
        "config": config,
        "dataset": dataset_info,
        "ingest": {
            "elapsed_sec": round(elapsed_sec, 3),
            "wall_sec": round(ingest_wall, 3),
            "throughput_sessions_per_sec": round(throughput, 3) if throughput else None,
            "sessions_sent": sessions_sent,
            "expected_sessions": expected_sessions,
            "deltas_sent": loadgen_result.get("deltas_sent"),
            "errors": errors,
            "rejected_rows": rejected_rows,
            "status_counts": status_counts,
            "ack_latency_ms": {
                "p50": loadgen_result.get("latency_p50_ms"),
                "p95": loadgen_result.get("latency_p95_ms"),
                "p99": loadgen_result.get("latency_p99_ms"),
            },
            "cpu_pct_one_core": round(ingest_cpu_pct, 2) if ingest_cpu_pct is not None else None,
            "cpu_core_seconds": round(ingest_cpu_seconds, 3) if ingest_cpu_seconds is not None else None,
            "memory": phase_memory(ingest_samples),
            "queries": ingest_queries_by_path,
            "query_summary": ingest_query_summary,
        },
        "idle": {
            "duration_sec": round(idle_wall, 3),
            "cpu_pct_one_core": round(idle_cpu_pct, 2) if idle_cpu_pct is not None else None,
            "cpu_core_seconds": round(idle_cpu_seconds, 3) if idle_cpu_seconds is not None else None,
            "memory": phase_memory(idle_samples),
            "queries": idle_queries_by_path,
            "query_summary": idle_query_summary,
        },
        "memory": {
            "peak_bytes": peak_bytes,
            "peak_sampled_current_bytes": phase_memory(samples)["max_current_bytes"],
            "max_events": event_max,
            "high_events": event_high,
            "oom_kill_events": event_oom,
        },
        "storage": storage_metrics(data_dir),
        "maintenance": parse_collector_log(collector_log),
        "validation_errors": validation_errors,
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"summary": str(output_dir / "summary.json"), **{
        "throughput_sessions_per_sec": summary["ingest"]["throughput_sessions_per_sec"],
        "ingest_p95_ms": summary["ingest"]["query_summary"]["p95"],
        "idle_p95_ms": summary["idle"]["query_summary"]["p95"],
        "memory_peak_bytes": summary["memory"]["peak_bytes"],
        "storage_total_bytes": summary["storage"]["total_bytes"],
        "validation_errors": validation_errors,
    }}, sort_keys=True))
    return 1 if validation_errors else 0


def main() -> int:
    args = parse_args()
    return run(args)


if __name__ == "__main__":
    sys.exit(main())

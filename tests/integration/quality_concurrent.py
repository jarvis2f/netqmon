#!/usr/bin/env python3
"""Concurrent telemetry/traffic comparison against a v1.2.1 baseline Collector.

This script compares an existing v1.2.1 ``netqmon-collector`` binary with a
candidate Collector under an identical, fixed telemetry and traffic-dashboard
query workload.  Every run uses only loopback sockets, a fresh temporary
directory, synthetic credentials/identifiers and the public local
``mock-classifierd`` example.  No device, external service, existing database
or production credential is touched.

The baseline runs v1.2.1 with telemetry ingest and repeated GET
``/internal/traffic`` dashboard queries.  Candidate runs execute the same
baseline workload and additionally ingest passive quality observations while
concurrently polling ``/internal/quality/{overview,series,clients}`` across the
30 second quality maintenance interval.  Three paired rounds alternate the
two binaries.  The JSON report contains:

* per-round ingest and traffic-query p95/p99, pooled request p95/p99 across
  alternating rounds and their relative increases;
* independent expected upload/download byte and packet totals checked exactly
  against client-accepted telemetry and both traffic API points/breakdown;
* per-process peak RSS for every run;
* strict failure gates for pooled p95/p99 latency increases above 10 percent
  and peak RSS growth above 32 MiB.

The default profile is three alternating paired rounds of 45 seconds per role;
``--smoke`` uses one paired round of 35 seconds per role and still crosses the
30 second maintenance interval.  ``--self-test`` is binary-free.
"""

from __future__ import annotations

import argparse
import collections
import ctypes
import gc
import ipaddress
import json
import math
import os
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import quality_soak as soak  # noqa: E402
import quality_upgrade as upgrade  # noqa: E402

MIME = soak.MIME
VERSION = soak.VERSION
MIB = soak.MIB
REPORT_SCHEMA = "netqmon.quality.concurrent.v1"

LATENCY_INCREASE_LIMIT_PCT = 10.0
RSS_INCREASE_LIMIT_BYTES = 32 * MIB
MAINTENANCE_INTERVAL_S = 30.0

DEFAULT_ROUNDS = 3
SMOKE_ROUNDS = 1
DEFAULT_DURATION_S = 45.0
SMOKE_DURATION_S = 35.0
MIN_DURATION_S = 30.5

INGEST_INTERVAL_S = 0.2
FLOWS_PER_BATCH = 16
TRAFFIC_QUERY_WORKERS = 1
TRAFFIC_QUERY_INTERVAL_S = 0.05
QUALITY_INGEST_INTERVAL_S = 0.47
QUALITY_POLL_INTERVAL_S = 0.37
QUALITY_POLL_RESOURCES = ("overview", "series", "clients")
QUALITY_CLIENT_ID = "upgrade-client-0000"
QUALITY_CONFIG_SYNC_INTERVAL_S = 30.0

STORAGE_FAILURE_LOG_MARKERS = (
    "traffic rollup failed",
    "sqlite metadata query failed for traffic rollup",
    "traffic storage backend unavailable",
    "query worker failed",
    "database is locked",
    "database table is locked",
    "sqlite_busy",
    "disk i/o error",
    "storage_error",
)
STORAGE_FAILURE_LOG_MAX_LINES = 20
STORAGE_FAILURE_LOG_MAX_CHARS = 6000
STORAGE_FAILURE_LOG_LINE_MAX_CHARS = 512

BASELINE_ROLE = "old"
CANDIDATE_ROLE = "candidate"
ROLES = (BASELINE_ROLE, CANDIDATE_ROLE)


def parse_duration(value: object) -> float:
    text = str(value).strip().lower()
    if not text:
        raise argparse.ArgumentTypeError("empty duration")
    units = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
    for suffix in ("ms", "s", "m", "h", "d"):
        if text.endswith(suffix):
            number = text[: -len(suffix)]
            try:
                result = float(number) * units[suffix]
            except ValueError as exc:
                raise argparse.ArgumentTypeError(f"invalid duration {value!r}") from exc
            if not math.isfinite(result) or result < 0:
                raise argparse.ArgumentTypeError(f"invalid duration {value!r}")
            return result
    try:
        result = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid duration {value!r}") from exc
    if not math.isfinite(result) or result < 0:
        raise argparse.ArgumentTypeError(f"invalid duration {value!r}")
    return result


def unix_ms() -> int:
    return int(time.time() * 1000)


def rounded_count(duration_s: float, interval_s: float) -> int:
    return max(1, int(round(float(duration_s) / float(interval_s))))


def planned_periodic_renewals(duration_s: float, interval_s: float) -> int:
    """Return positive multiples of ``interval_s`` strictly before the duration."""

    duration = float(duration_s)
    interval = float(interval_s)
    if (
        not math.isfinite(duration)
        or not math.isfinite(interval)
        or duration < 0
        or interval <= 0
    ):
        raise ValueError("duration must be finite and >= 0, interval must be > 0")
    if duration <= interval:
        return 0
    return max(0, int(math.ceil(duration / interval)) - 1)


def relative_increase_pct(old_value: float | None, new_value: float | None) -> float | None:
    if old_value is None or new_value is None:
        return None
    if old_value <= 0:
        return 0.0 if new_value <= 0 else None
    return (float(new_value) - float(old_value)) / float(old_value) * 100.0


def latency_increase_within_limit(
    increase_pct: float | None,
    limit_pct: float = LATENCY_INCREASE_LIMIT_PCT,
) -> bool:
    return increase_pct is not None and increase_pct <= limit_pct + 1e-9


def format_mib(value: int | None) -> str:
    if value is None:
        return "unavailable"
    return f"{value / MIB:.2f} MiB"


def create_round_workdir() -> Path:
    """Create a private fresh directory whose classifier socket path fits SUN_LEN."""

    workdir = Path(tempfile.mkdtemp(prefix="nqc-")).resolve()
    if len(str(workdir / "classifierd.sock").encode("utf-8")) >= 100:
        shutil.rmtree(workdir, ignore_errors=True)
        workdir = Path(tempfile.mkdtemp(prefix="nqc-", dir="/tmp")).resolve()
    try:
        os.chmod(workdir, 0o700)
    except OSError:
        pass
    return workdir


def flow_traffic(batch_index: int, flow_index: int) -> tuple[int, int, int]:
    """Return deterministic (upload_bytes, download_bytes, packets) for a flow delta."""

    n = batch_index * FLOWS_PER_BATCH + flow_index + 1
    upload = 512 + (n * 37) % 2048
    download = 1024 + (n * 53) % 4096
    packets = 2 + (n * 7) % 32
    return upload, download, packets


def build_workload_plan(duration_s: float, rounds: int) -> dict:
    ingest_batches = rounded_count(duration_s, INGEST_INTERVAL_S)
    queries_per_worker = rounded_count(duration_s, TRAFFIC_QUERY_INTERVAL_S)
    quality_batches = rounded_count(duration_s, QUALITY_INGEST_INTERVAL_S)
    quality_polls = rounded_count(duration_s, QUALITY_POLL_INTERVAL_S)
    config_syncs = planned_periodic_renewals(
        duration_s, QUALITY_CONFIG_SYNC_INTERVAL_S
    )
    upload = download = packets = 0
    for batch_index in range(ingest_batches):
        for flow_index in range(FLOWS_PER_BATCH):
            up, down, pkt = flow_traffic(batch_index, flow_index)
            upload += up
            download += down
            packets += pkt
    return {
        "rounds": int(rounds),
        "duration_s": round(float(duration_s), 3),
        "maintenance_interval_s": MAINTENANCE_INTERVAL_S,
        "ingest": {
            "interval_s": INGEST_INTERVAL_S,
            "batches": ingest_batches,
            "flows_per_batch": FLOWS_PER_BATCH,
            "flows_total": ingest_batches * FLOWS_PER_BATCH,
        },
        "traffic_query": {
            "workers": TRAFFIC_QUERY_WORKERS,
            "interval_s": TRAFFIC_QUERY_INTERVAL_S,
            "queries_per_worker": queries_per_worker,
            "queries_total": queries_per_worker * TRAFFIC_QUERY_WORKERS,
            "path": "/internal/traffic",
            "parameters": {
                "scope": "all",
                "group_by": "none",
                "direction": "both",
                "limit": 50,
                "offset": 0,
            },
        },
        "quality_ingest": {
            "interval_s": QUALITY_INGEST_INTERVAL_S,
            "batches": quality_batches,
            "observations_per_batch": 4,
        },
        "quality_poll": {
            "workers": len(QUALITY_POLL_RESOURCES),
            "resources": list(QUALITY_POLL_RESOURCES),
            "interval_s": QUALITY_POLL_INTERVAL_S,
            "staggered_offsets": True,
            "requests_per_resource": quality_polls,
            "requests_total": quality_polls * len(QUALITY_POLL_RESOURCES),
        },
        "quality_config_sync": {
            "interval_s": QUALITY_CONFIG_SYNC_INTERVAL_S,
            "requests": config_syncs,
            "ack": "applied",
            "first_request_s": QUALITY_CONFIG_SYNC_INTERVAL_S,
        },
        "expected_totals": {
            "upload_bytes": upload,
            "download_bytes": download,
            "bytes": upload + download,
            "packets": packets,
            "flows": ingest_batches * FLOWS_PER_BATCH,
        },
    }


def build_flow_deltas(
    batch_index: int,
    start_ms: int,
    now_ms: int,
    *,
    flow_count: int = FLOWS_PER_BATCH,
    ended: bool = False,
) -> list[dict]:
    flows: list[dict] = []
    for flow_index in range(flow_count):
        client_index = flow_index % 8
        remote_index = flow_index // 8
        upload, download, packets = flow_traffic(batch_index, flow_index)
        flows.append(
            {
                "ip_version": 4,
                "protocol": 6,
                "client_ip": bytes([10, 42, 0, 10 + client_index]),
                "client_port": 40000 + flow_index,
                "remote_ip": bytes([198, 51, 100, 10 + flow_index]),
                "remote_port": 443 if remote_index == 0 else 80,
                "direction": 1 if remote_index == 0 else 2,
                "upload_bytes": upload,
                "download_bytes": download,
                "packets": packets,
                "first_seen_unix_ms": start_ms,
                "last_seen_unix_ms": now_ms,
                "tcp_flags": 0x10,
                "lifecycle": 3 if ended else 1,
                "client_mac": bytes([0x02, 0x42, 0x0A, 0x2A, 0x00, 10 + client_index]),
                "protocol_hint": "",
                "scope": 1,
                "path_type": 1,
                "nat": 1,
                "source_segment": "",
                "destination_segment": "",
                "policy_flow_id": "",
            }
        )
    return flows


def build_device_observations(now_ms: int) -> list[dict]:
    devices = []
    for client_index in range(8):
        devices.append(
            {
                "mac": bytes([0x02, 0x42, 0x0A, 0x2A, 0x00, 10 + client_index]),
                "ip": bytes([10, 42, 0, 10 + client_index]),
                "hostname": f"qc-client-{client_index:02d}",
                "last_seen_unix_ms": now_ms,
            }
        )
    return devices


def build_agent_health(
    now_ms: int,
    batch_index: int,
    batch_upload: int,
    batch_download: int,
    batch_packets: int,
) -> dict:
    return {
        "observed_at_unix_ms": now_ms,
        "uptime_seconds": batch_index + 1,
        "tracked_flows": FLOWS_PER_BATCH,
        "kernel_version": "synthetic",
        "openwrt_version": "synthetic",
        "hardware_flow_offload": 1,
        "capture_interface": "synthetic0",
        "interface_rx_bytes": 10_000_000 + batch_index * 1000,
        "interface_tx_bytes": 20_000_000 + batch_index * 1000,
        "interface_rx_packets": 100_000 + batch_index * 10,
        "interface_tx_packets": 200_000 + batch_index * 10,
        "interface_delta_bytes": batch_upload + batch_download,
        "interface_delta_packets": batch_packets,
        "flow_delta_bytes": batch_upload + batch_download,
        "flow_delta_packets": batch_packets,
        "interface_counter_sanity": 1,
    }


def _f_bytes_nonempty(field: int, value: bytes) -> bytes:
    if not value:
        return b""
    return soak._f_bytes(field, value)


def encode_flow_delta(flow: dict) -> bytes:
    parts = [
        soak._f_uint(1, flow["ip_version"]),
        soak._f_uint(2, flow["protocol"]),
        _f_bytes_nonempty(3, flow["client_ip"]),
        soak._f_uint(4, flow["client_port"]),
        _f_bytes_nonempty(5, flow["remote_ip"]),
        soak._f_uint(6, flow["remote_port"]),
        soak._f_uint(7, flow["direction"]),
        soak._f_uint(8, flow["upload_bytes"]),
        soak._f_uint(9, flow["download_bytes"]),
        soak._f_uint(10, flow["packets"]),
        soak._f_uint(11, flow["first_seen_unix_ms"]),
        soak._f_uint(12, flow["last_seen_unix_ms"]),
        soak._f_uint(13, flow.get("tcp_flags", 0)),
        soak._f_uint(14, flow["lifecycle"]),
        _f_bytes_nonempty(15, flow.get("client_mac", b"")),
        soak._f_str(16, flow.get("protocol_hint", "")),
        soak._f_uint(17, flow.get("scope", 0)),
        soak._f_uint(18, flow.get("path_type", 0)),
        soak._f_uint(19, flow.get("nat", 0)),
        soak._f_str(20, flow.get("source_segment", "")),
        soak._f_str(21, flow.get("destination_segment", "")),
        soak._f_str(22, flow.get("policy_flow_id", "")),
    ]
    return b"".join(parts)


def encode_device_observation(device: dict) -> bytes:
    return b"".join(
        [
            _f_bytes_nonempty(1, device["mac"]),
            _f_bytes_nonempty(2, device["ip"]),
            soak._f_str(3, device.get("hostname", "")),
            soak._f_uint(4, device.get("last_seen_unix_ms", 0)),
        ]
    )


def encode_agent_health(health: dict) -> bytes:
    return b"".join(
        [
            soak._f_uint(1, health.get("observed_at_unix_ms", 0)),
            soak._f_uint(2, health.get("uptime_seconds", 0)),
            soak._f_uint(5, health.get("tracked_flows", 0)),
            soak._f_str(6, health.get("kernel_version", "")),
            soak._f_str(7, health.get("openwrt_version", "")),
            soak._f_uint(8, health.get("hardware_flow_offload", 0)),
            soak._f_str(10, health.get("capture_interface", "")),
            soak._f_uint(11, health.get("interface_rx_bytes", 0)),
            soak._f_uint(12, health.get("interface_tx_bytes", 0)),
            soak._f_uint(13, health.get("interface_rx_packets", 0)),
            soak._f_uint(14, health.get("interface_tx_packets", 0)),
            soak._f_uint(15, health.get("interface_delta_bytes", 0)),
            soak._f_uint(16, health.get("interface_delta_packets", 0)),
            soak._f_uint(17, health.get("flow_delta_bytes", 0)),
            soak._f_uint(18, health.get("flow_delta_packets", 0)),
            soak._f_uint(19, health.get("interface_counter_sanity", 0)),
        ]
    )


def encode_telemetry_batch(
    gateway_id: str,
    boot_id: str,
    sequence: int,
    sent_at: int,
    flows: list[dict],
    *,
    agent_version: str = "quality-concurrent/1.0",
    devices: list[dict] | None = None,
    health: dict | None = None,
) -> bytes:
    parts = [
        soak._f_str(1, gateway_id),
        soak._f_str(2, boot_id),
        soak._f_uint(3, sequence),
        soak._f_uint(4, sent_at),
        soak._f_str(5, agent_version),
        soak._f_uint(6, VERSION),
    ]
    parts.extend(soak._f_msg(7, encode_flow_delta(flow)) for flow in flows)
    if devices:
        parts.extend(soak._f_msg(9, encode_device_observation(dev)) for dev in devices)
    if health is not None:
        parts.append(soak._f_msg(10, encode_agent_health(health)))
    return b"".join(parts)


def decode_telemetry_batch(data: bytes) -> dict:
    """Small decoder used only for self-tests; reads the fields encoded above."""

    m = soak._field_map(data)
    flows = []
    for wire, value in m.get(7, []):
        if wire != 2:
            continue
        fm = soak._field_map(bytes(value))
        flows.append(
            {
                "ip_version": soak._first_int(fm, 1),
                "protocol": soak._first_int(fm, 2),
                "client_ip": bytes(soak._first_msg(fm, 3) or b""),
                "client_port": soak._first_int(fm, 4),
                "remote_ip": bytes(soak._first_msg(fm, 5) or b""),
                "remote_port": soak._first_int(fm, 6),
                "direction": soak._first_int(fm, 7),
                "upload_bytes": soak._first_int(fm, 8),
                "download_bytes": soak._first_int(fm, 9),
                "packets": soak._first_int(fm, 10),
                "first_seen_unix_ms": soak._first_int(fm, 11),
                "last_seen_unix_ms": soak._first_int(fm, 12),
                "lifecycle": soak._first_int(fm, 14),
                "client_mac": bytes(soak._first_msg(fm, 15) or b""),
                "scope": soak._first_int(fm, 17),
            }
        )
    devices = []
    for wire, value in m.get(9, []):
        if wire != 2:
            continue
        dm = soak._field_map(bytes(value))
        devices.append(
            {
                "mac": bytes(soak._first_msg(dm, 1) or b""),
                "ip": bytes(soak._first_msg(dm, 2) or b""),
                "hostname": soak._first_str(dm, 3),
                "last_seen_unix_ms": soak._first_int(dm, 4),
            }
        )
    health_bytes = soak._first_msg(m, 10)
    health = None
    if health_bytes is not None:
        hm = soak._field_map(health_bytes)
        health = {
            "observed_at_unix_ms": soak._first_int(hm, 1),
            "uptime_seconds": soak._first_int(hm, 2),
            "tracked_flows": soak._first_int(hm, 5),
            "capture_interface": soak._first_str(hm, 10),
            "flow_delta_bytes": soak._first_int(hm, 17),
            "flow_delta_packets": soak._first_int(hm, 18),
        }
    return {
        "gateway_id": soak._first_str(m, 1),
        "boot_id": soak._first_str(m, 2),
        "sequence": soak._first_int(m, 3),
        "sent_at": soak._first_int(m, 4),
        "agent_version": soak._first_str(m, 5),
        "protocol_version": soak._first_int(m, 6),
        "flows": flows,
        "devices": devices,
        "health": health,
    }


def traffic_totals_from_payload(payload: dict) -> dict:
    if payload.get("schema_version") != 1:
        raise ValueError(f"unexpected traffic envelope: {payload!r}")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise ValueError("traffic response missing data object")
    points = data.get("points")
    breakdown = data.get("breakdown")
    if not isinstance(points, list):
        raise ValueError("traffic response missing points list")
    if not isinstance(breakdown, list) or not breakdown:
        raise ValueError("traffic response missing non-empty breakdown")

    def sum_rows(rows: list) -> dict:
        up = down = pkt = 0
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("traffic row is not an object")
            up += int(row.get("upload_bytes", 0))
            down += int(row.get("download_bytes", 0))
            pkt += int(row.get("packets", 0))
        return {
            "upload_bytes": up,
            "download_bytes": down,
            "bytes": up + down,
            "packets": pkt,
        }

    return {"points": sum_rows(points), "breakdown": sum_rows(breakdown)}


def traffic_sums_match(actual: dict, expected: dict) -> bool:
    keys = ("upload_bytes", "download_bytes", "bytes", "packets")
    return all(int(actual.get(key, -1)) == int(expected.get(key, -2)) for key in keys)


def traffic_query_path(from_ms: int, to_ms: int) -> str:
    query = urllib.parse.urlencode(
        {
            "from": int(from_ms),
            "to": int(to_ms),
            "scope": "all",
            "group_by": "none",
            "direction": "both",
            "limit": 50,
            "offset": 0,
        }
    )
    return f"/internal/traffic?{query}"


def quality_query_path(resource: str, from_ms: int, to_ms: int) -> str:
    params: dict[str, object] = {
        "from_ms": int(from_ms),
        "to_ms": int(to_ms),
    }
    if resource == "series":
        params["points"] = 60
    elif resource == "clients":
        params["limit"] = 50
        params["page"] = 1
    return f"/internal/quality/{resource}?{urllib.parse.urlencode(params)}"


def validate_quality_payload(resource: str, payload: dict) -> tuple[bool, bool, str]:
    if payload.get("schema_version") != 1:
        return False, False, "quality envelope schema_version != 1"
    data = payload.get("data")
    if not isinstance(data, dict):
        return False, False, "quality response data is not an object"
    if resource == "overview":
        attempts = data.get("attempts")
        nonempty = isinstance(attempts, (int, float)) and attempts > 0
        return True, nonempty, ""
    if resource == "series":
        points = data.get("points")
        if not isinstance(points, list):
            return False, False, "quality series response missing points list"
        return True, bool(points), ""
    if resource == "clients":
        items = data.get("items")
        if not isinstance(items, list):
            return False, False, "quality clients response missing items list"
        return True, bool(items), ""
    return False, False, f"unknown quality resource {resource!r}"


def quality_client_ids(payload: dict) -> set[str]:
    data = payload.get("data")
    if not isinstance(data, dict):
        return set()
    items = data.get("items")
    if not isinstance(items, list):
        return set()
    return {
        str(item.get("id"))
        for item in items
        if isinstance(item, dict) and item.get("id") is not None
    }


def quality_observation_summary(snapshot: dict) -> dict:
    return {
        "quick_check": snapshot.get("quick_check"),
        "schema_versions": snapshot.get("schema_versions"),
        "journal_mode": snapshot.get("journal_mode"),
        "auto_vacuum": snapshot.get("auto_vacuum"),
        "page_size": snapshot.get("page_size"),
        "tables": snapshot.get("tables"),
        "streams": len(snapshot.get("streams", [])),
        "receipts": len(snapshot.get("receipts", [])),
        "buckets": (snapshot.get("buckets") or {}).get("count"),
        "bucket_dimensions": (snapshot.get("buckets") or {}).get("dimensions"),
    }


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_PRIVACY_LOG_FIELDS = (
    "gateway_id",
    "stream_id",
    "boot_id",
    "config_epoch",
    "client_id",
    "device_id",
    "client_ip",
    "remote_ip",
    "source_ip",
    "destination_ip",
    "src_ip",
    "dst_ip",
    "ip",
    "ipv4",
    "ipv6",
    "client_mac",
    "mac",
    "hostname",
    "username",
    "user",
    "email",
    "ssid",
    "host",
    "url",
    "uri",
    "path",
    "directory",
    "file",
    "qname",
    "effective",
    "allowlist",
    "denylist",
    "targets",
    "label",
    "cookie",
    "authorization",
)
_PRIVACY_FIELD_RE = re.compile(
    r"(?i)\b("
    + "|".join(re.escape(name) for name in _PRIVACY_LOG_FIELDS)
    + r")\s*([=:])\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]]+)"
)
_URL_RE = re.compile(r"(?i)\b(?:https?|wss?|ftp)://[^\s,;]+")
_EMAIL_RE = re.compile(r"(?i)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
_MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")
_IPV4_RE = re.compile(r"(?<![\w:.])(?:\d{1,3}\.){3}\d{1,3}(?![\w:.])")
_IPV6_CANDIDATE_RE = re.compile(
    r"(?i)(?<![0-9a-z:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-z:])"
)
_ABS_PATH_RE = re.compile(
    r"(?<![\w<>])/(?:[A-Za-z0-9._~+-]+/)+[A-Za-z0-9._~+-]*"
)
_WINDOWS_PATH_RE = re.compile(
    r"(?i)\b[A-Za-z]:\\(?:[^\\\s]+\\)*[^\\\s]+"
)


def _redact_ipv6_match(match: re.Match[str]) -> str:
    token = match.group(0)
    try:
        ipaddress.ip_address(token)
    except ValueError:
        return token
    return "<ip>"


def redact_log_line(line: str, secrets: object = ()) -> str:
    """Return one log line with credentials and privacy fields removed."""

    cleaned = _ANSI_ESCAPE_RE.sub("", str(line))
    cleaned = "".join(
        character if character.isprintable() else " " for character in cleaned
    ).strip()
    redacted = soak.sanitize_text(cleaned, secrets)
    redacted = _PRIVACY_FIELD_RE.sub(r"\1\2<redacted>", redacted)
    redacted = _URL_RE.sub("<url>", redacted)
    redacted = _EMAIL_RE.sub("<email>", redacted)
    redacted = _UUID_RE.sub("<id>", redacted)
    redacted = _MAC_RE.sub("<mac>", redacted)
    redacted = _IPV4_RE.sub("<ip>", redacted)
    redacted = _IPV6_CANDIDATE_RE.sub(_redact_ipv6_match, redacted)
    redacted = _ABS_PATH_RE.sub("<path>", redacted)
    redacted = _WINDOWS_PATH_RE.sub("<path>", redacted)
    return redacted


def redact_log_text(text: str, secrets: object = ()) -> str:
    return "\n".join(
        redact_log_line(line, secrets) for line in str(text).splitlines()
    )


def traffic_response_error_code(data: bytes) -> str | None:
    try:
        payload = json.loads(data)
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    error = payload.get("error")
    if isinstance(error, dict):
        code = error.get("code")
        return code if isinstance(code, str) else None
    if isinstance(error, str):
        return error
    return None


def is_traffic_storage_error(status: int, data: bytes) -> bool:
    return int(status) == 500 and traffic_response_error_code(data) == "storage_error"


def traffic_storage_failure_log_evidence(
    log_path: Path,
    failure_count: int,
    failure_samples: list[dict],
    *,
    secrets: object = (),
) -> dict | None:
    """Collect matching collector storage-failure lines only when a failure occurred."""

    count = int(failure_count)
    samples = list(failure_samples or [])
    if count <= 0 and not samples:
        return None
    evidence: dict = {
        "failure_count": count if count > 0 else len(samples),
        "failures": samples[:STORAGE_FAILURE_LOG_MAX_LINES],
        "lines": [],
    }
    try:
        raw = Path(log_path).read_bytes()
    except OSError as exc:
        evidence["read_error"] = type(exc).__name__
        return evidence
    seen: set[str] = set()
    total_chars = 0
    truncated = False
    for raw_line in raw.decode("utf-8", "replace").splitlines():
        cleaned = _ANSI_ESCAPE_RE.sub("", raw_line)
        lowered = cleaned.lower()
        if not any(marker in lowered for marker in STORAGE_FAILURE_LOG_MARKERS):
            continue
        redacted = redact_log_line(cleaned, secrets)
        if not redacted or redacted in seen:
            continue
        if len(redacted) > STORAGE_FAILURE_LOG_LINE_MAX_CHARS:
            redacted = redacted[:STORAGE_FAILURE_LOG_LINE_MAX_CHARS] + "...<truncated>"
        if (
            len(evidence["lines"]) >= STORAGE_FAILURE_LOG_MAX_LINES
            or total_chars + len(redacted) > STORAGE_FAILURE_LOG_MAX_CHARS
        ):
            truncated = True
            break
        evidence["lines"].append(redacted)
        seen.add(redacted)
        total_chars += len(redacted) + 1
    if truncated:
        evidence["truncated"] = True
    return evidence


class _DarwinProcTaskInfo(ctypes.Structure):
    _fields_ = [
        ("pti_virtual_size", ctypes.c_uint64),
        ("pti_resident_size", ctypes.c_uint64),
        ("pti_total_user", ctypes.c_uint64),
        ("pti_total_system", ctypes.c_uint64),
        ("pti_threads_user", ctypes.c_uint64),
        ("pti_threads_system", ctypes.c_uint64),
        ("pti_policy", ctypes.c_int32),
        ("pti_faults", ctypes.c_int32),
        ("pti_pageins", ctypes.c_int32),
        ("pti_cow_faults", ctypes.c_int32),
        ("pti_messages_sent", ctypes.c_int32),
        ("pti_messages_received", ctypes.c_int32),
        ("pti_syscalls_mach", ctypes.c_int32),
        ("pti_syscalls_unix", ctypes.c_int32),
        ("pti_csw", ctypes.c_int32),
        ("pti_threadnum", ctypes.c_int32),
        ("pti_numrunning", ctypes.c_int32),
        ("pti_priority", ctypes.c_int32),
    ]


_DARWIN_LIBPROC = None
_DARWIN_LIBPROC_FAILED = False


def parse_proc_status_memory(text: str) -> tuple[int | None, int | None]:
    rss = hwm = None
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, raw = line.split(":", 1)
        tokens = raw.strip().split()
        if not tokens:
            continue
        try:
            value = int(tokens[0]) * 1024
        except ValueError:
            continue
        if key.strip() == "VmRSS":
            rss = value
        elif key.strip() == "VmHWM":
            hwm = value
    return rss, hwm


def _read_rss_darwin(pid: int) -> int | None:
    global _DARWIN_LIBPROC, _DARWIN_LIBPROC_FAILED
    if _DARWIN_LIBPROC_FAILED:
        return None
    if _DARWIN_LIBPROC is None:
        try:
            lib = ctypes.CDLL("/usr/lib/libproc.dylib")
            lib.proc_pidinfo.argtypes = [
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint64,
                ctypes.c_void_p,
                ctypes.c_int,
            ]
            lib.proc_pidinfo.restype = ctypes.c_int
            _DARWIN_LIBPROC = lib
        except OSError:
            _DARWIN_LIBPROC_FAILED = True
            return None
    info = _DarwinProcTaskInfo()
    try:
        returned = _DARWIN_LIBPROC.proc_pidinfo(
            int(pid), 4, 0, ctypes.byref(info), ctypes.sizeof(info)
        )
    except OSError:
        return None
    if returned != ctypes.sizeof(info) or info.pti_resident_size <= 0:
        return None
    return int(info.pti_resident_size)


class ProcessRssMonitor:
    def __init__(self, pid: int, interval_s: float = 0.05) -> None:
        self.pid = int(pid)
        self.interval_s = float(interval_s)
        self.samples = 0
        self.peak_bytes = 0
        self.first_sample_ms: int | None = None
        self.last_sample_ms: int | None = None
        self.method = (
            "/proc/<pid>/status VmRSS+VmHWM"
            if sys.platform.startswith("linux")
            else "macOS libproc proc_pidinfo resident_size sampling"
        )
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None

    def sample_now(self) -> None:
        rss = hwm = None
        if sys.platform.startswith("linux"):
            try:
                text = Path(f"/proc/{self.pid}/status").read_text(
                    encoding="utf-8", errors="replace"
                )
                rss, hwm = parse_proc_status_memory(text)
            except OSError:
                return
        elif sys.platform == "darwin":
            rss = _read_rss_darwin(self.pid)
        else:
            try:
                raw = subprocess.check_output(
                    ["ps", "-o", "rss=", "-p", str(self.pid)],
                    text=True,
                    timeout=1.0,
                ).strip()
                rss = int(raw.split()[0]) * 1024 if raw else None
            except (OSError, subprocess.SubprocessError, ValueError):
                return
        if rss is None and hwm is None:
            return
        self.samples += 1
        ms = unix_ms()
        if self.first_sample_ms is None:
            self.first_sample_ms = ms
        self.last_sample_ms = ms
        self.peak_bytes = max(self.peak_bytes, int(rss or 0), int(hwm or 0))

    def _loop(self) -> None:
        while not self.stop_event.wait(self.interval_s):
            self.sample_now()

    def start(self) -> None:
        self.sample_now()
        self.thread = threading.Thread(
            target=self._loop,
            name=f"rss-monitor-{self.pid}",
            daemon=True,
        )
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread is not None and self.thread is not threading.current_thread():
            self.thread.join(timeout=2.0)
        self.sample_now()

    def report(self) -> dict:
        return {
            "pid": self.pid,
            "peak_rss_bytes": self.peak_bytes,
            "peak_rss_mib": round(self.peak_bytes / MIB, 3),
            "sample_count": self.samples,
            "first_sample_unix_ms": self.first_sample_ms,
            "last_sample_unix_ms": self.last_sample_ms,
            "method": self.method,
        }


class MockClassifierManager:
    def __init__(self, binary: Path, workdir: Path, startup_timeout: float) -> None:
        self.binary = Path(binary).resolve()
        self.workdir = workdir
        self.socket_path = workdir / "classifierd.sock"
        self.log_path = workdir / "mock-classifierd.log"
        self.startup_timeout = startup_timeout
        self.process: subprocess.Popen | None = None
        self._log_handle = None

    def start(self) -> None:
        self._log_handle = open(self.log_path, "ab", buffering=0)
        self.process = subprocess.Popen(
            [str(self.binary), "--socket", str(self.socket_path)],
            cwd=str(self.workdir),
            stdin=subprocess.DEVNULL,
            stdout=self._log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.socket_path.exists():
                return
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"mock-classifierd exited during startup with code {self.process.returncode}\n"
                    + self.log_tail()
                )
            time.sleep(0.02)
        self.stop()
        raise RuntimeError("mock-classifierd socket did not appear\n" + self.log_tail())

    def stop(self) -> None:
        process = self.process
        if process is not None and process.poll() is None:
            try:
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
            except OSError:
                pass
        self.process = None
        if self._log_handle is not None:
            try:
                self._log_handle.close()
            except OSError:
                pass
            self._log_handle = None

    def log_tail(self, limit: int = 3000) -> str:
        try:
            text = self.log_path.read_bytes()[-limit:].decode("utf-8", "replace")
        except OSError:
            return "(mock-classifierd log unavailable)"
        return text.strip() or "(mock-classifierd log empty)"


class MonitoredCollectorManager(soak.CollectorManager):
    """CollectorManager with v1.2.1-compatible env and lifetime RSS sampling."""

    def __init__(
        self,
        binary: Path,
        workdir: Path,
        startup_timeout: float,
        shutdown_timeout: float,
    ) -> None:
        soak_args = argparse.Namespace(
            collector=str(binary),
            startup_timeout=startup_timeout,
            shutdown_timeout=shutdown_timeout,
        )
        super().__init__(soak_args, workdir)
        self.binary = Path(binary).resolve()
        self.rss_monitor: ProcessRssMonitor | None = None
        self.last_rss: dict | None = None
        self.process_started_monotonic: float | None = None

    def env(self) -> dict[str, str]:
        env = super().env()
        env.pop("NETQMON_QUALITY_DB_PATH", None)
        return env

    def start(self, reason: str, elapsed: float | None = None) -> None:
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError("collector already running")
        self._log_handle = open(self.log_path, "ab", buffering=0)
        started = time.monotonic()
        self.process_started_monotonic = started
        self.process = subprocess.Popen(
            [str(self.binary)],
            cwd=str(self.workdir),
            env=self.env(),
            stdin=subprocess.DEVNULL,
            stdout=self._log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.rss_monitor = ProcessRssMonitor(self.process.pid)
        self.rss_monitor.start()
        deadline = started + self.args.startup_timeout
        last_error = "listener did not answer /health"
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                code = self.process.returncode
                self.kill()
                raise RuntimeError(
                    f"collector exited during startup with code {code}\n" + self.log_tail()
                )
            try:
                status, _, _, _ = soak.loopback_request(
                    self.public_port, "GET", "/health", timeout=0.5
                )
                status2, _, _, _ = soak.loopback_request(
                    self.internal_port, "GET", "/internal/health", timeout=0.5
                )
                if status == 200 and status2 == 200:
                    self.starts.append(
                        {
                            "reason": reason,
                            "elapsed_s": round(elapsed, 3) if elapsed is not None else None,
                            "startup_seconds": round(time.monotonic() - started, 3),
                            "pid": self.process.pid,
                            "public_port": self.public_port,
                            "internal_port": self.internal_port,
                        }
                    )
                    return
                last_error = f"health status {status}/{status2}"
            except OSError as exc:
                last_error = str(exc)
            time.sleep(0.05)
        self.kill()
        raise RuntimeError(f"collector startup timed out ({last_error})\n" + self.log_tail())

    def _finalize_rss(self) -> None:
        if self.rss_monitor is not None:
            try:
                self.rss_monitor.sample_now()
                self.rss_monitor.stop()
                self.last_rss = self.rss_monitor.report()
            except Exception:
                pass
            self.rss_monitor = None

    def stop(self, reason: str, elapsed: float | None = None) -> dict:
        if self.rss_monitor is not None:
            self.rss_monitor.sample_now()
        record = super().stop(reason, elapsed)
        self._finalize_rss()
        if self.last_rss is not None:
            record["peak_rss_bytes"] = self.last_rss.get("peak_rss_bytes")
        return record

    def kill(self) -> None:
        if self.rss_monitor is not None:
            self.rss_monitor.sample_now()
        super().kill()
        self._finalize_rss()


def run_traffic_query_worker(
    index: int,
    count: int,
    interval_s: float,
    start_mono: float,
    port: int,
    token: str,
    round_start_ms: int,
    timeout: float,
    recorder: soak.LatencyRecorder,
    errors: list[str],
    attempts: list[int],
    storage_failures: dict | None = None,
) -> None:
    for request_index in range(count):
        target = start_mono + request_index * interval_s
        delay = target - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        now = unix_ms()
        from_ms = max(0, round_start_ms - 60_000)
        to_ms = max(round_start_ms + 1000, now + 60_000)
        path = traffic_query_path(from_ms, to_ms)
        attempts[0] += 1
        try:
            status, headers, data, ms = soak.loopback_request(
                port,
                "GET",
                path,
                headers={"Authorization": f"Bearer {token}"},
                timeout=timeout,
            )
        except Exception as exc:
            if len(errors) < 20:
                errors.append(
                    f"traffic query worker {index} request {request_index}: "
                    f"{type(exc).__name__}: {exc}"
                )
            continue
        if status != 200:
            if is_traffic_storage_error(status, data) and storage_failures is not None:
                storage_failures["count"] += 1
                if len(storage_failures["samples"]) < STORAGE_FAILURE_LOG_MAX_LINES:
                    storage_failures["samples"].append(
                        {
                            "worker": index,
                            "request_index": request_index,
                            "status": int(status),
                            "error_code": traffic_response_error_code(data),
                            "observed_unix_ms": unix_ms(),
                        }
                    )
            if len(errors) < 20:
                errors.append(
                    f"traffic query worker {index} request {request_index}: "
                    f"HTTP {status} {data[:200]!r}"
                )
            continue
        try:
            payload = json.loads(data)
            totals = traffic_totals_from_payload(payload)
            if "points" not in totals or "breakdown" not in totals:
                raise ValueError("missing traffic totals")
        except Exception as exc:
            if len(errors) < 20:
                errors.append(
                    f"traffic query worker {index} request {request_index} invalid response: "
                    f"{type(exc).__name__}: {exc}"
                )
            continue
        recorder.add(ms)


def run_quality_poll_worker(
    resource: str,
    count: int,
    interval_s: float,
    offset_s: float,
    start_mono: float,
    process_start_mono: float,
    port: int,
    token: str,
    round_start_ms: int,
    timeout: float,
    recorder: soak.LatencyRecorder,
    errors: list[str],
    state: dict,
) -> None:
    for request_index in range(count):
        target = start_mono + offset_s + request_index * interval_s
        delay = target - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        elapsed_since_process = time.monotonic() - process_start_mono
        if elapsed_since_process < MAINTENANCE_INTERVAL_S:
            state["before_30s"] += 1
        else:
            state["after_30s"] += 1
        now = unix_ms()
        from_ms = max(0, round_start_ms - 60_000)
        to_ms = now + 60_000
        path = quality_query_path(resource, from_ms, to_ms)
        state["attempts"] += 1
        try:
            status, headers, data, ms = soak.loopback_request(
                port,
                "GET",
                path,
                headers={"Authorization": f"Bearer {token}"},
                timeout=timeout,
            )
        except Exception as exc:
            if len(errors) < 20:
                errors.append(
                    f"quality {resource} poll {request_index}: {type(exc).__name__}: {exc}"
                )
            continue
        if status != 200:
            if len(errors) < 20:
                errors.append(
                    f"quality {resource} poll {request_index}: HTTP {status} {data[:200]!r}"
                )
            continue
        try:
            payload = json.loads(data)
            ok, nonempty, reason = validate_quality_payload(resource, payload)
        except Exception as exc:
            ok, nonempty, reason = False, False, f"{type(exc).__name__}: {exc}"
        if not ok:
            if len(errors) < 20:
                errors.append(f"quality {resource} poll {request_index}: {reason}")
            continue
        state["success"] += 1
        if nonempty:
            state["nonempty"] += 1
        state["max_attempts_field"] = max(
            state.get("max_attempts_field", 0),
            int(payload.get("data", {}).get("attempts", 0) or 0),
        )
        recorder.add(ms)


def run_quality_ingest_worker(
    count: int,
    interval_s: float,
    start_mono: float,
    gateway: upgrade.UpgradeGateway,
    revision: int,
    timeout: float,
    recorder: soak.LatencyRecorder,
    errors: list[str],
    state: dict,
) -> None:
    for tick in range(count):
        target = start_mono + tick * interval_s
        delay = target - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        now = unix_ms()
        observations = upgrade.build_quality_observations(
            tick,
            revision,
            interface_rx=1_000_000 + (tick % 97) * 10_000,
            interface_tx=200_000 + (tick % 53) * 5_000,
            now_ms=now,
        )
        state["attempts"] += 1
        try:
            result = gateway.send_batch(
                observations,
                health={"dropped_windows": 0, "reasons": []},
                timeout=timeout,
            )
        except Exception as exc:
            if len(errors) < 20:
                errors.append(
                    f"quality ingest sequence {gateway.sequence}: {type(exc).__name__}: {exc}"
                )
            continue
        status = result.get("status")
        headers = result.get("headers") or {}
        ack = result.get("ack")
        expected_sequence = result.get("sequence")
        ok = (
            status == 200
            and str(headers.get("content-type", "")).startswith(MIME)
            and headers.get("x-netqmon-quality-ack") == "1"
            and ack is not None
            and ack.get("gateway_id") == gateway.gateway_id
            and ack.get("stream_id") == gateway.stream_id
            and ack.get("sequence") == expected_sequence
            and ack.get("quality_protocol_version") == VERSION
            and ack.get("license_filtered") == 0
        )
        state["status_counts"][str(status)] += 1
        if not ok:
            if len(errors) < 20:
                errors.append(
                    f"quality ingest sequence {expected_sequence} invalid ACK/response: "
                    f"status={status} headers={headers!r} ack={ack!r} "
                    f"body={result.get('data', b'')[:200]!r}"
                )
            continue
        state["success"] += 1
        state["observations_accepted"] += len(observations)
        recorder.add(float(result.get("latency_ms", 0.0)))


def run_quality_config_sync_worker(
    count: int,
    interval_s: float,
    start_mono: float,
    gateway: upgrade.UpgradeGateway,
    expected_revision: int,
    timeout: float,
    errors: list[str],
    state: dict,
) -> None:
    """Periodically renew an applied quality ACK like the real Agent."""

    for tick in range(count):
        target = start_mono + (tick + 1) * interval_s
        delay = target - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        state["attempts"] += 1
        try:
            ack = gateway.ack_applied()
            response = gateway.config_sync(ack, timeout=timeout)
        except Exception as exc:
            if len(errors) < 20:
                errors.append(
                    f"quality config sync {tick + 1}: {type(exc).__name__}: {exc}"
                )
            continue
        snapshot = response.get("snapshot") or {}
        grant = response.get("grant")
        ok = (
            ack.get("status") == "applied"
            and snapshot.get("revision") == expected_revision
            and snapshot.get("config_epoch") == ack.get("config_epoch")
            and snapshot.get("hash") == ack.get("hash")
            and (grant is None or grant.get("revision") == expected_revision)
        )
        if not ok:
            if len(errors) < 20:
                errors.append(
                    f"quality config sync {tick + 1} unexpected response: "
                    f"revision={snapshot.get('revision')!r} "
                    f"expected_revision={expected_revision} grant={grant!r}"
                )
            continue
        state["success"] += 1
        state["last_success_unix_ms"] = unix_ms()


def _round_stat_median(round_summaries: list[dict], key: str) -> float | None:
    values = [
        float(item[key])
        for item in round_summaries
        if isinstance(item.get(key), (int, float))
    ]
    if not values:
        return None
    return float(statistics.median(values))


def latency_comparison(
    old_round_values: list[list[float]],
    candidate_round_values: list[list[float]],
) -> dict:
    old_round_summaries = [
        soak.latency_summary(values) for values in old_round_values if values
    ]
    candidate_round_summaries = [
        soak.latency_summary(values) for values in candidate_round_values if values
    ]
    old_pooled = soak.latency_summary(
        [value for values in old_round_values for value in values]
    )
    candidate_pooled = soak.latency_summary(
        [value for values in candidate_round_values for value in values]
    )
    old_median_p95 = _round_stat_median(old_round_summaries, "p95_ms")
    old_median_p99 = _round_stat_median(old_round_summaries, "p99_ms")
    candidate_median_p95 = _round_stat_median(candidate_round_summaries, "p95_ms")
    candidate_median_p99 = _round_stat_median(candidate_round_summaries, "p99_ms")
    return {
        "old": {
            "round_count": len(old_round_summaries),
            "sample_count": old_pooled.get("count"),
            "p95_ms": old_pooled.get("p95_ms"),
            "p99_ms": old_pooled.get("p99_ms"),
            "median_round_p95_ms": (
                round(old_median_p95, 3) if old_median_p95 is not None else None
            ),
            "median_round_p99_ms": (
                round(old_median_p99, 3) if old_median_p99 is not None else None
            ),
            "round_p95_ms": [s.get("p95_ms") for s in old_round_summaries],
            "round_p99_ms": [s.get("p99_ms") for s in old_round_summaries],
            "pooled": old_pooled,
        },
        "candidate": {
            "round_count": len(candidate_round_summaries),
            "sample_count": candidate_pooled.get("count"),
            "p95_ms": candidate_pooled.get("p95_ms"),
            "p99_ms": candidate_pooled.get("p99_ms"),
            "median_round_p95_ms": (
                round(candidate_median_p95, 3)
                if candidate_median_p95 is not None
                else None
            ),
            "median_round_p99_ms": (
                round(candidate_median_p99, 3)
                if candidate_median_p99 is not None
                else None
            ),
            "round_p95_ms": [s.get("p95_ms") for s in candidate_round_summaries],
            "round_p99_ms": [s.get("p99_ms") for s in candidate_round_summaries],
            "pooled": candidate_pooled,
        },
        "p95_relative_increase_pct": relative_increase_pct(
            old_pooled.get("p95_ms"), candidate_pooled.get("p95_ms")
        ),
        "p99_relative_increase_pct": relative_increase_pct(
            old_pooled.get("p99_ms"), candidate_pooled.get("p99_ms")
        ),
        "median_round_p95_relative_increase_pct": relative_increase_pct(
            old_median_p95, candidate_median_p95
        ),
        "median_round_p99_relative_increase_pct": relative_increase_pct(
            old_median_p99, candidate_median_p99
        ),
        "aggregation": "pooled requests across alternating rounds",
        "limit_pct": LATENCY_INCREASE_LIMIT_PCT,
    }


def evaluate_comparison(
    round_reports: list[dict],
    latency_values: dict[str, dict[str, list[float]]],
    plan: dict,
    expected_rounds: int,
) -> tuple[dict, dict, list[str]]:
    failures: list[str] = []
    verification: dict[str, bool] = {}

    roles_order = [report.get("role") for report in round_reports]
    expected_order = [BASELINE_ROLE, CANDIDATE_ROLE] * int(expected_rounds)
    verification["rounds_alternated"] = roles_order == expected_order
    if not verification["rounds_alternated"]:
        failures.append(
            f"round order {roles_order!r} is not alternating {expected_order!r}"
        )

    old_rounds = [r for r in round_reports if r.get("role") == BASELINE_ROLE]
    candidate_rounds = [r for r in round_reports if r.get("role") == CANDIDATE_ROLE]
    verification["round_counts_match"] = (
        len(old_rounds) == expected_rounds and len(candidate_rounds) == expected_rounds
    )
    if not verification["round_counts_match"]:
        failures.append(
            f"expected {expected_rounds} rounds per role, got "
            f"old={len(old_rounds)} candidate={len(candidate_rounds)}"
        )

    for report in round_reports:
        label = f"round {report.get('round')} {report.get('role')}"
        for failure in report.get("verification", {}).get("failures", []):
            failures.append(f"{label}: {failure}")

    all_rounds_passed = all(
        report.get("status") == "passed" for report in round_reports
    ) and len(round_reports) == int(expected_rounds) * len(ROLES)
    verification["all_rounds_passed"] = all_rounds_passed

    planned = plan["ingest"]["batches"]
    planned_queries = plan["traffic_query"]["queries_total"]
    planned_quality_batches = plan["quality_ingest"]["batches"]
    planned_quality_polls = plan["quality_poll"]["requests_per_resource"]
    planned_config_syncs = int(plan["quality_config_sync"]["requests"])
    same_load = bool(round_reports)
    for report in round_reports:
        actual = report.get("workload_actual", {})
        role = report.get("role")
        if int(actual.get("ingest_attempts", -1)) != planned:
            same_load = False
        if int(actual.get("traffic_query_attempts", -1)) != planned_queries:
            same_load = False
        if role == CANDIDATE_ROLE:
            if int(actual.get("quality_ingest_attempts", -1)) != planned_quality_batches:
                same_load = False
            for resource in QUALITY_POLL_RESOURCES:
                poll = (actual.get("quality_poll_attempts") or {}).get(resource, -1)
                if int(poll) != planned_quality_polls:
                    same_load = False
            if int(actual.get("quality_config_sync_attempts", -1)) != planned_config_syncs:
                same_load = False
        else:
            if int(actual.get("quality_ingest_attempts", 0)) != 0:
                same_load = False
            if int(actual.get("quality_poll_attempts_total", 0)) != 0:
                same_load = False
            if int(actual.get("quality_config_sync_attempts", 0)) != 0:
                same_load = False
    verification["same_fixed_load"] = same_load
    if not same_load:
        failures.append("one or more rounds did not execute the fixed planned load")

    def totals_exact(role: str) -> bool:
        reports = [r for r in round_reports if r.get("role") == role]
        return bool(reports) and all(
            bool((r.get("totals") or {}).get("expected_match")) for r in reports
        )

    verification["old_totals_exact"] = totals_exact(BASELINE_ROLE)
    verification["candidate_totals_exact"] = totals_exact(CANDIDATE_ROLE)
    verification["both_sides_totals_exact"] = (
        verification["old_totals_exact"] and verification["candidate_totals_exact"]
    )
    if not verification["old_totals_exact"]:
        failures.append("baseline traffic byte/packet totals did not match the independent expectation")
    if not verification["candidate_totals_exact"]:
        failures.append("candidate traffic byte/packet totals did not match the independent expectation")

    def candidate_quality_ok(key: str) -> bool:
        return bool(candidate_rounds) and all(
            bool((r.get("verification") or {}).get(key)) for r in candidate_rounds
        )

    verification["candidate_quality_workload_completed"] = candidate_quality_ok(
        "quality_workload_completed"
    )
    verification["candidate_crossed_30s_maintenance"] = candidate_quality_ok(
        "maintenance_window_crossed"
    )
    verification["candidate_config_sync_completed"] = candidate_quality_ok(
        "quality_config_sync_completed"
    )
    verification["old_quality_db_absent"] = bool(old_rounds) and all(
        bool((r.get("verification") or {}).get("old_quality_db_absent"))
        for r in old_rounds
    )
    if not verification["candidate_quality_workload_completed"]:
        failures.append("candidate quality ingest/poll workload did not complete cleanly")
    if not verification["candidate_crossed_30s_maintenance"]:
        failures.append("candidate concurrent quality polling did not cross the 30s maintenance interval")
    if not verification["candidate_config_sync_completed"]:
        failures.append("candidate periodic quality config sync did not complete cleanly")
    if not verification["old_quality_db_absent"]:
        failures.append("v1.2.1 baseline unexpectedly created quality.sqlite3")

    ingest_comp = latency_comparison(
        latency_values.get(BASELINE_ROLE, {}).get("ingest", []),
        latency_values.get(CANDIDATE_ROLE, {}).get("ingest", []),
    )
    traffic_comp = latency_comparison(
        latency_values.get(BASELINE_ROLE, {}).get("traffic_query", []),
        latency_values.get(CANDIDATE_ROLE, {}).get("traffic_query", []),
    )
    verification["ingest_p95_increase_within_10pct"] = latency_increase_within_limit(
        ingest_comp["p95_relative_increase_pct"]
    )
    verification["ingest_p99_increase_within_10pct"] = latency_increase_within_limit(
        ingest_comp["p99_relative_increase_pct"]
    )
    verification["traffic_query_p95_increase_within_10pct"] = latency_increase_within_limit(
        traffic_comp["p95_relative_increase_pct"]
    )
    verification["traffic_query_p99_increase_within_10pct"] = latency_increase_within_limit(
        traffic_comp["p99_relative_increase_pct"]
    )
    for name, comp, metric in (
        ("ingest", ingest_comp, "ingest"),
        ("traffic_query", traffic_comp, "traffic query"),
    ):
        for stat in ("p95", "p99"):
            key = f"{name}_{stat}_increase_within_10pct"
            increase = comp[f"{stat}_relative_increase_pct"]
            if not verification[key]:
                failures.append(
                    f"{metric} {stat} relative increase {increase!r}% exceeds "
                    f"{LATENCY_INCREASE_LIMIT_PCT:.1f}% or is unavailable"
                )

    old_peaks = [
        int((r.get("process") or {}).get("peak_rss_bytes") or 0) for r in old_rounds
    ]
    candidate_peaks = [
        int((r.get("process") or {}).get("peak_rss_bytes") or 0)
        for r in candidate_rounds
    ]
    old_peak = max(old_peaks) if old_peaks else None
    candidate_peak = max(candidate_peaks) if candidate_peaks else None
    rss_delta = (
        int(candidate_peak) - int(old_peak)
        if old_peak is not None and candidate_peak is not None
        else None
    )
    rss_ok = (
        old_peak is not None
        and candidate_peak is not None
        and old_peak > 0
        and candidate_peak > 0
        and rss_delta is not None
        and rss_delta <= RSS_INCREASE_LIMIT_BYTES
    )
    verification["rss_increase_within_32mib"] = rss_ok
    if not rss_ok:
        failures.append(
            f"peak RSS increase {rss_delta!r} bytes exceeds {RSS_INCREASE_LIMIT_BYTES} "
            "bytes or RSS was unavailable"
        )

    comparison = {
        "rounds": {
            BASELINE_ROLE: len(old_rounds),
            CANDIDATE_ROLE: len(candidate_rounds),
            "expected_per_role": int(expected_rounds),
        },
        "latency": {
            "ingest": ingest_comp,
            "traffic_query": traffic_comp,
        },
        "rss": {
            "old_peak_rss_bytes": old_peak,
            "old_peak_rss_mib": round(old_peak / MIB, 3) if old_peak is not None else None,
            "candidate_peak_rss_bytes": candidate_peak,
            "candidate_peak_rss_mib": (
                round(candidate_peak / MIB, 3) if candidate_peak is not None else None
            ),
            "delta_bytes": rss_delta,
            "delta_mib": round(rss_delta / MIB, 3) if rss_delta is not None else None,
            "limit_bytes": RSS_INCREASE_LIMIT_BYTES,
            "limit_mib": RSS_INCREASE_LIMIT_BYTES / MIB,
            "within_limit": rss_ok,
        },
        "latency_limit_pct": LATENCY_INCREASE_LIMIT_PCT,
    }
    verification["failures"] = failures
    verification["status"] = "passed" if not failures else "failed"
    return comparison, verification, failures


class ConcurrentRoundRunner:
    def __init__(
        self,
        args: argparse.Namespace,
        plan: dict,
        round_number: int,
        role: str,
        binary: Path,
        mock_classifierd: Path,
    ) -> None:
        self.args = args
        self.plan = plan
        self.round_number = round_number
        self.role = role
        self.binary = Path(binary).resolve()
        self.mock_classifierd = Path(mock_classifierd).resolve()
        self.workdir = create_round_workdir()
        self.quality_db = self.workdir / "quality.sqlite3"
        self.admin_username = f"concurrent_admin_{round_number}_{role}"
        self.admin_password = soak.random_hex(16)
        self.license_seed = upgrade.build_legacy_license()
        upgrade.write_legacy_license(self.workdir / "license.json", self.license_seed)
        self.mock = MockClassifierManager(
            self.mock_classifierd, self.workdir, self.args.startup_timeout
        )
        self.manager = MonitoredCollectorManager(
            self.binary,
            self.workdir,
            self.args.startup_timeout,
            self.args.shutdown_timeout,
        )
        self.api: soak.InternalApi | None = None
        self.gateway_id: str | None = None
        self.agent_token: str | None = None
        self.boot_id = f"qc-boot-{soak.random_hex(8)}"
        self.quality_gateway: upgrade.UpgradeGateway | None = None
        self.quality_revision = 0
        self.failures: list[str] = []
        self.events: list[dict] = []
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.verification: dict[str, bool] = {}
        self.stage_start_mono: float | None = None
        self.stage_start_ms: int | None = None
        self.workload_elapsed_s: float | None = None
        self.process_uptime_at_workload_end_s: float | None = None
        self.records: dict = {}

    def verify(self, name: str, condition: bool, message: str) -> bool:
        condition = bool(condition)
        self.verification[name] = self.verification.get(name, True) and condition
        if not condition:
            self.failures.append(message)
        return condition

    def event(self, name: str, **detail: object) -> None:
        entry = {"event": name}
        entry.update(detail)
        self.events.append(entry)

    def note(self, message: str) -> None:
        print(
            f"[quality-concurrent] round {self.round_number} {self.role}: {message}",
            file=sys.stderr,
            flush=True,
        )

    def wait_classifier_ready(self, timeout: float) -> dict:
        assert self.api is not None
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            try:
                payload = self.api.get_json("/internal/settings/diagnostics")
                classification = payload.get("data", {}).get("classification") or {}
                last = classification
                if classification.get("availability") == "ready":
                    return payload
            except Exception as exc:
                last = {"error": f"{type(exc).__name__}: {exc}"}
            time.sleep(0.05)
        raise RuntimeError(f"classifier did not become ready: {last!r}")

    def enroll(self) -> None:
        assert self.api is not None
        request = soak.encode_enroll_request(
            self.manager.enrollment_token,
            "quality-concurrent/1.0",
            self.boot_id,
            "quality-concurrent-gateway",
        )
        status, _, data, _ = soak.loopback_request(
            self.manager.public_port,
            "POST",
            "/v1/ingest/enroll",
            body=request,
            headers={"Content-Type": MIME},
            timeout=self.args.http_timeout,
        )
        if status != 200:
            raise RuntimeError(f"enrollment failed: HTTP {status} {data[:300]!r}")
        enrolled = soak.decode_enroll_response(data)
        if (
            not enrolled["gateway_id"]
            or not enrolled["agent_token"]
            or enrolled["protocol_version"] != VERSION
        ):
            raise RuntimeError(f"unexpected enrollment response: {enrolled!r}")
        self.gateway_id = enrolled["gateway_id"]
        self.agent_token = enrolled["agent_token"]

    def setup_quality(self) -> None:
        assert self.gateway_id is not None and self.agent_token is not None
        assert self.api is not None
        self.quality_gateway = upgrade.UpgradeGateway(
            self.manager.public_port, self.gateway_id, self.agent_token
        )
        first = self.quality_gateway.config_sync(
            self.quality_gateway.ack_pending(), timeout=self.args.http_timeout
        )
        snapshot = first["snapshot"]
        desired = soak.normalize_settings(snapshot["desired"])
        self.verify(
            "quality_default_config",
            snapshot["revision"] == 0
            and desired.get("enabled") is True
            and desired.get("passive_enabled") is True
            and desired.get("active_enabled") is False,
            f"unexpected candidate initial quality config: {first!r}",
        )
        second = self.quality_gateway.config_sync(
            self.quality_gateway.ack_applied(), timeout=self.args.http_timeout
        )
        self.quality_revision = int(second["snapshot"]["revision"])
        config = self.api.config()
        self.records["quality_config"] = {
            "revision": config.get("revision"),
            "ack_status": config.get("ack_status"),
            "reasons": config.get("reasons"),
            "epoch_present": bool(config.get("config_epoch")),
            "passive_enabled": (config.get("desired") or {}).get("passive_enabled"),
            "active_enabled": (config.get("desired") or {}).get("active_enabled"),
        }
        self.verify(
            "quality_config_applied",
            config.get("ack_status") == "applied"
            and int(config.get("revision", -1)) == self.quality_revision,
            f"candidate quality config not applied: {config!r}",
        )
        status = self.api.quality("status")
        self.records["quality_status_initial"] = {
            "status": status.get("status"),
            "pro": status.get("pro"),
            "reason_codes": status.get("reason_codes"),
        }
        self.verify(
            "quality_initial_status_healthy",
            status.get("status") == "healthy" and status.get("pro") is False,
            f"candidate quality initial status is not healthy/basic: {status!r}",
        )

    def log_redaction_secrets(self) -> set[str]:
        secrets = {
            self.admin_username,
            self.admin_password,
            self.boot_id,
            QUALITY_CLIENT_ID,
            self.manager.enrollment_token,
        }
        if self.api is not None and self.api.token:
            secrets.add(self.api.token)
        if self.gateway_id:
            secrets.add(self.gateway_id)
        if self.agent_token:
            secrets.add(self.agent_token)
        if self.quality_gateway is not None:
            secrets.add(self.quality_gateway.stream_id)
            secrets.add(self.quality_gateway.boot_id)
        for key in ("installation_id", "installation_credential"):
            value = self.license_seed.get(key)
            if value:
                secrets.add(str(value))
        for client_index in range(8):
            secrets.add(f"qc-client-{client_index:02d}")
        return {value for value in secrets if value and len(value) >= 4}

    def collect_storage_failure_logs(
        self, failure_count: int, failure_samples: list[dict]
    ) -> dict | None:
        evidence = traffic_storage_failure_log_evidence(
            self.manager.log_path,
            failure_count,
            failure_samples,
            secrets=self.log_redaction_secrets(),
        )
        if evidence is not None:
            self.records["traffic_storage_failure_logs"] = evidence
        return evidence

    def run_workload(self) -> None:
        assert self.api is not None and self.api.token is not None
        assert self.gateway_id is not None and self.agent_token is not None
        assert self.manager.process_started_monotonic is not None
        process_start_mono = self.manager.process_started_monotonic
        token = self.api.token
        stage_start_mono = time.monotonic()
        stage_start_ms = unix_ms()
        self.stage_start_mono = stage_start_mono
        self.stage_start_ms = stage_start_ms
        self.event("workload_start", role=self.role, duration_s=self.plan["duration_s"])

        ingest_count = int(self.plan["ingest"]["batches"])
        query_per_worker = int(self.plan["traffic_query"]["queries_per_worker"])
        quality_batches = int(self.plan["quality_ingest"]["batches"])
        quality_polls = int(self.plan["quality_poll"]["requests_per_resource"])

        traffic_recorders = [
            soak.LatencyRecorder() for _ in range(TRAFFIC_QUERY_WORKERS)
        ]
        traffic_errors: list[str] = []
        traffic_attempts = [0]
        traffic_storage_failures = {"count": 0, "samples": []}
        traffic_threads = []
        for index in range(TRAFFIC_QUERY_WORKERS):
            thread = threading.Thread(
                target=run_traffic_query_worker,
                args=(
                    index,
                    query_per_worker,
                    TRAFFIC_QUERY_INTERVAL_S,
                    stage_start_mono,
                    self.manager.internal_port,
                    token,
                    stage_start_ms,
                    self.args.http_timeout,
                    traffic_recorders[index],
                    traffic_errors,
                    traffic_attempts,
                    traffic_storage_failures,
                ),
                name=f"traffic-query-{index}",
                daemon=True,
            )
            thread.start()
            traffic_threads.append(thread)

        quality_poll_states: dict[str, dict] = {}
        quality_poll_recorders: dict[str, soak.LatencyRecorder] = {}
        quality_poll_errors: dict[str, list[str]] = {}
        quality_poll_threads = []
        if self.role == CANDIDATE_ROLE:
            for resource_index, resource in enumerate(QUALITY_POLL_RESOURCES):
                state = {
                    "attempts": 0,
                    "success": 0,
                    "nonempty": 0,
                    "before_30s": 0,
                    "after_30s": 0,
                    "max_attempts_field": 0,
                }
                recorder = soak.LatencyRecorder()
                errors: list[str] = []
                quality_poll_states[resource] = state
                quality_poll_recorders[resource] = recorder
                quality_poll_errors[resource] = errors
                offset_s = (
                    resource_index
                    * QUALITY_POLL_INTERVAL_S
                    / len(QUALITY_POLL_RESOURCES)
                )
                thread = threading.Thread(
                    target=run_quality_poll_worker,
                    args=(
                        resource,
                        quality_polls,
                        QUALITY_POLL_INTERVAL_S,
                        offset_s,
                        stage_start_mono,
                        process_start_mono,
                        self.manager.internal_port,
                        token,
                        stage_start_ms,
                        self.args.http_timeout,
                        recorder,
                        errors,
                        state,
                    ),
                    name=f"quality-poll-{resource}",
                    daemon=True,
                )
                thread.start()
                quality_poll_threads.append(thread)

        quality_state = {
            "attempts": 0,
            "success": 0,
            "observations_accepted": 0,
            "status_counts": collections.Counter(),
        }
        quality_recorder = soak.LatencyRecorder()
        quality_errors: list[str] = []
        quality_thread: threading.Thread | None = None
        if self.role == CANDIDATE_ROLE:
            assert self.quality_gateway is not None
            quality_thread = threading.Thread(
                target=run_quality_ingest_worker,
                args=(
                    quality_batches,
                    QUALITY_INGEST_INTERVAL_S,
                    stage_start_mono,
                    self.quality_gateway,
                    self.quality_revision,
                    self.args.http_timeout,
                    quality_recorder,
                    quality_errors,
                    quality_state,
                ),
                name="quality-ingest",
                daemon=True,
            )
            quality_thread.start()

        quality_config_state = {
            "attempts": 0,
            "success": 0,
            "last_success_unix_ms": None,
        }
        quality_config_errors: list[str] = []
        quality_config_thread: threading.Thread | None = None
        if self.role == CANDIDATE_ROLE:
            assert self.quality_gateway is not None
            quality_config_count = int(self.plan["quality_config_sync"]["requests"])
            quality_config_thread = threading.Thread(
                target=run_quality_config_sync_worker,
                args=(
                    quality_config_count,
                    QUALITY_CONFIG_SYNC_INTERVAL_S,
                    stage_start_mono,
                    self.quality_gateway,
                    self.quality_revision,
                    self.args.http_timeout,
                    quality_config_errors,
                    quality_config_state,
                ),
                name="quality-config-sync",
                daemon=True,
            )
            quality_config_thread.start()

        ingest_recorder = soak.LatencyRecorder()
        ingest_errors: list[str] = []
        status_counts: collections.Counter[str] = collections.Counter()
        ingest_attempts = 0
        ingest_accepted = 0
        accepted_flows = 0
        accepted_upload = accepted_download = accepted_packets = 0
        devices = build_device_observations(stage_start_ms)

        for batch_index in range(ingest_count):
            target = stage_start_mono + batch_index * INGEST_INTERVAL_S
            delay = target - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            now = unix_ms()
            flows = build_flow_deltas(
                batch_index,
                stage_start_ms,
                now,
                ended=batch_index == ingest_count - 1,
            )
            batch_upload = sum(flow["upload_bytes"] for flow in flows)
            batch_download = sum(flow["download_bytes"] for flow in flows)
            batch_packets = sum(flow["packets"] for flow in flows)
            body = encode_telemetry_batch(
                self.gateway_id,
                self.boot_id,
                batch_index + 1,
                now,
                flows,
                devices=devices,
                health=build_agent_health(
                    now, batch_index, batch_upload, batch_download, batch_packets
                ),
            )
            ingest_attempts += 1
            try:
                status, headers, data, ms = soak.loopback_request(
                    self.manager.public_port,
                    "POST",
                    "/v1/ingest/telemetry",
                    body=body,
                    headers={
                        "Authorization": f"Bearer {self.agent_token}",
                        "Content-Type": MIME,
                    },
                    timeout=self.args.http_timeout,
                )
            except Exception as exc:
                if len(ingest_errors) < 20:
                    ingest_errors.append(
                        f"telemetry batch {batch_index + 1}: {type(exc).__name__}: {exc}"
                    )
                continue
            status_counts[str(status)] += 1
            if status not in (200, 204):
                if len(ingest_errors) < 20:
                    ingest_errors.append(
                        f"telemetry batch {batch_index + 1}: HTTP {status} {data[:200]!r}"
                    )
                continue
            ingest_accepted += 1
            accepted_flows += len(flows)
            accepted_upload += batch_upload
            accepted_download += batch_download
            accepted_packets += batch_packets
            ingest_recorder.add(ms)

        remaining = (stage_start_mono + float(self.plan["duration_s"])) - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)

        for thread in traffic_threads:
            thread.join(timeout=max(30.0, self.args.http_timeout * 4))
        for thread in quality_poll_threads:
            thread.join(timeout=max(30.0, self.args.http_timeout * 4))
        if quality_thread is not None:
            quality_thread.join(timeout=max(30.0, self.args.http_timeout * 4))
        if quality_config_thread is not None:
            quality_config_thread.join(timeout=max(30.0, self.args.http_timeout * 4))

        stage_end_mono = time.monotonic()
        self.workload_elapsed_s = stage_end_mono - stage_start_mono
        self.process_uptime_at_workload_end_s = (
            stage_end_mono - process_start_mono
        )
        self.event(
            "workload_end",
            role=self.role,
            elapsed_s=round(self.workload_elapsed_s, 3),
            process_uptime_s=round(self.process_uptime_at_workload_end_s, 3),
        )

        traffic_values = [value for rec in traffic_recorders for value in rec.values]
        traffic_success = sum(rec.summary()["count"] for rec in traffic_recorders)
        traffic_query_errors = list(traffic_errors)

        quality_poll_summary: dict[str, dict] = {}
        for resource in QUALITY_POLL_RESOURCES:
            if self.role != CANDIDATE_ROLE:
                continue
            state = quality_poll_states[resource]
            recorder = quality_poll_recorders[resource]
            quality_poll_summary[resource] = {
                **state,
                "errors": quality_poll_errors[resource],
                "latency_ms": recorder.summary(),
            }

        quality_poll_attempts_total = sum(
            state["attempts"] for state in quality_poll_states.values()
        )
        self.collect_storage_failure_logs(
            traffic_storage_failures["count"], traffic_storage_failures["samples"]
        )
        if self.role == CANDIDATE_ROLE:
            self.records["quality_config_sync"] = {
                "interval_s": QUALITY_CONFIG_SYNC_INTERVAL_S,
                "planned": int(self.plan["quality_config_sync"]["requests"]),
                "attempts": quality_config_state["attempts"],
                "success": quality_config_state["success"],
                "last_success_unix_ms": quality_config_state["last_success_unix_ms"],
                "errors": quality_config_errors,
            }
        self.records.update(
            {
                "ingest_latency_values": ingest_recorder.values,
                "traffic_latency_values": traffic_values,
                "quality_latency_values": (
                    quality_recorder.values if self.role == CANDIDATE_ROLE else []
                ),
                "workload_actual": {
                    "ingest_attempts": ingest_attempts,
                    "ingest_accepted": ingest_accepted,
                    "ingest_flows_accepted": accepted_flows,
                    "ingest_upload_bytes_accepted": accepted_upload,
                    "ingest_download_bytes_accepted": accepted_download,
                    "ingest_packets_accepted": accepted_packets,
                    "ingest_status_counts": dict(status_counts),
                    "traffic_query_attempts": traffic_attempts[0],
                    "traffic_query_success": traffic_success,
                    "traffic_storage_failures": traffic_storage_failures["count"],
                    "quality_ingest_attempts": quality_state["attempts"],
                    "quality_ingest_success": quality_state["success"],
                    "quality_observations_accepted": quality_state["observations_accepted"],
                    "quality_ingest_status_counts": dict(quality_state["status_counts"]),
                    "quality_poll_attempts": {
                        resource: state["attempts"]
                        for resource, state in quality_poll_states.items()
                    },
                    "quality_poll_attempts_total": quality_poll_attempts_total,
                    "quality_config_sync_attempts": quality_config_state["attempts"],
                    "quality_config_sync_success": quality_config_state["success"],
                },
                "latency_ms": {
                    "ingest_success": ingest_recorder.summary(),
                    "traffic_query_success": soak.latency_summary(traffic_values),
                    "quality_ingest_success": (
                        quality_recorder.summary()
                        if self.role == CANDIDATE_ROLE
                        else None
                    ),
                    "quality_poll": {
                        resource: recorder.summary()
                        for resource, recorder in quality_poll_recorders.items()
                    }
                    or None,
                },
            }
        )

        self.verify(
            "ingest_all_accepted",
            ingest_accepted == ingest_count
            and ingest_attempts == ingest_count
            and not ingest_errors,
            f"telemetry ingest accepted {ingest_accepted}/{ingest_count}, "
            f"attempts={ingest_attempts}, errors={ingest_errors}",
        )
        self.verify(
            "traffic_queries_completed",
            traffic_success == int(self.plan["traffic_query"]["queries_total"])
            and traffic_attempts[0] == int(self.plan["traffic_query"]["queries_total"])
            and not traffic_query_errors,
            f"traffic queries success={traffic_success}/"
            f"{self.plan['traffic_query']['queries_total']}, "
            f"attempts={traffic_attempts[0]}, errors={traffic_query_errors}",
        )

        if self.role == CANDIDATE_ROLE:
            self.verify(
                "quality_ingest_accepted",
                quality_state["attempts"] == quality_batches
                and quality_state["success"] == quality_batches
                and not quality_errors,
                f"quality ingest success={quality_state['success']}/{quality_batches}, "
                f"errors={quality_errors}",
            )
            poll_ok = True
            for resource in QUALITY_POLL_RESOURCES:
                summary = quality_poll_summary[resource]
                if (
                    summary["attempts"] != quality_polls
                    or summary["success"] != quality_polls
                    or summary["errors"]
                ):
                    poll_ok = False
                self.verify(
                    f"quality_poll_{resource}_completed",
                    summary["attempts"] == quality_polls
                    and summary["success"] == quality_polls
                    and not summary["errors"],
                    f"quality {resource} poll success={summary['success']}/{quality_polls}, "
                    f"attempts={summary['attempts']}, errors={summary['errors']}",
                )
                self.verify(
                    f"quality_poll_{resource}_nonempty",
                    summary["nonempty"] > 0,
                    f"quality {resource} polling returned no observable data",
                )
            self.verify(
                "quality_workload_completed",
                poll_ok
                and not quality_errors
                and quality_state["success"] == quality_batches,
                "candidate quality ingest/poll workload did not complete cleanly",
            )
            maintenance_spans = all(
                quality_poll_states[resource]["before_30s"] > 0
                and quality_poll_states[resource]["after_30s"] > 0
                for resource in QUALITY_POLL_RESOURCES
            )
            uptime_ok = (
                self.process_uptime_at_workload_end_s is not None
                and self.process_uptime_at_workload_end_s >= MAINTENANCE_INTERVAL_S
            )
            self.verify(
                "maintenance_window_crossed",
                maintenance_spans and uptime_ok,
                "quality polling did not span the 30s maintenance boundary: "
                f"process_uptime={self.process_uptime_at_workload_end_s!r}s, "
                f"poll_state={quality_poll_states!r}",
            )
            planned_config_sync = int(self.plan["quality_config_sync"]["requests"])
            self.verify(
                "quality_config_sync_completed",
                planned_config_sync > 0
                and quality_config_state["attempts"] == planned_config_sync
                and quality_config_state["success"] == planned_config_sync
                and not quality_config_errors,
                f"quality config sync success={quality_config_state['success']}/"
                f"{planned_config_sync}, attempts={quality_config_state['attempts']}, "
                f"errors={quality_config_errors}",
            )
            self.records["quality_poll"] = quality_poll_summary

    def final_traffic_check(self) -> dict:
        assert self.api is not None and self.api.token is not None
        now = unix_ms()
        from_ms = max(0, (self.stage_start_ms or now) - 60_000)
        to_ms = max((self.stage_start_ms or now) + 1000, now + 120_000)
        path = traffic_query_path(from_ms, to_ms)
        status, _, data, ms = soak.loopback_request(
            self.manager.internal_port,
            "GET",
            path,
            headers={"Authorization": f"Bearer {self.api.token}"},
            timeout=self.args.http_timeout,
        )
        if status != 200:
            if is_traffic_storage_error(status, data):
                self.collect_storage_failure_logs(
                    1,
                    [
                        {
                            "phase": "final_traffic_check",
                            "status": int(status),
                            "error_code": traffic_response_error_code(data),
                            "observed_unix_ms": unix_ms(),
                        }
                    ],
                )
            raise RuntimeError(f"final traffic query failed: HTTP {status} {data[:300]!r}")
        payload = json.loads(data)
        result = traffic_totals_from_payload(payload)
        result["query_latency_ms"] = round(ms, 3)
        result["from_ms"] = from_ms
        result["to_ms"] = to_ms
        return result

    def final_quality_check(self) -> dict:
        assert self.api is not None and self.api.token is not None
        assert self.gateway_id is not None
        now = unix_ms()
        from_ms = max(0, (self.stage_start_ms or now) - 60_000)
        to_ms = now + 60_000
        data_by_resource: dict[str, dict] = {}
        checks: dict[str, bool] = {}
        errors: list[str] = []
        client_ids: set[str] = set()
        for resource in QUALITY_POLL_RESOURCES:
            path = quality_query_path(resource, from_ms, to_ms)
            status, _, data, ms = soak.loopback_request(
                self.manager.internal_port,
                "GET",
                path,
                headers={"Authorization": f"Bearer {self.api.token}"},
                timeout=self.args.http_timeout,
            )
            if status != 200:
                errors.append(f"final quality {resource}: HTTP {status} {data[:200]!r}")
                checks[resource] = False
                continue
            payload = json.loads(data)
            ok, nonempty, reason = validate_quality_payload(resource, payload)
            checks[resource] = ok and nonempty
            if not ok:
                errors.append(f"final quality {resource}: {reason}")
            response_data = payload.get("data") or {}
            summary: dict = {
                "ok": ok,
                "nonempty": nonempty,
                "latency_ms": round(ms, 3),
            }
            if resource == "overview":
                summary.update(
                    {
                        "attempts": response_data.get("attempts"),
                        "successes": response_data.get("successes"),
                        "timeouts": response_data.get("timeouts"),
                        "sample_count": response_data.get("sample_count"),
                    }
                )
            elif resource == "series":
                summary.update(
                    {
                        "step_ms": response_data.get("step_ms"),
                        "points": len(response_data.get("points") or []),
                    }
                )
            elif resource == "clients":
                client_ids = quality_client_ids(payload)
                summary.update(
                    {
                        "items": len(response_data.get("items") or []),
                        "client_ids": sorted(client_ids),
                    }
                )
            data_by_resource[resource] = summary
        client_present = QUALITY_CLIENT_ID in client_ids
        status_payload = self.api.quality("status")
        health_ok = (
            status_payload.get("status") == "healthy"
            and status_payload.get("pro") is False
        )
        checks["status_healthy"] = health_ok
        if not health_ok:
            errors.append(f"final quality status is not healthy/basic: {status_payload!r}")
        checks["client_present"] = client_present
        if not client_present:
            errors.append(f"quality client {QUALITY_CLIENT_ID!r} missing from clients query")
        result = {
            "resources": data_by_resource,
            "status": {
                "status": status_payload.get("status"),
                "pro": status_payload.get("pro"),
                "storage_bytes": status_payload.get("storage_bytes"),
                "last_seen_ms": status_payload.get("last_seen_ms"),
            },
            "checks": checks,
            "errors": errors,
        }
        return result

    def run(self) -> dict:
        self.note(f"starting binary={self.binary} workdir={self.workdir}")
        try:
            self.mock.start()
            self.manager.start(f"round-{self.round_number}-{self.role}")
            self.api = soak.InternalApi(
                self.manager.internal_port,
                soak.LatencyRecorder(),
                soak.LatencyRecorder(),
                self.admin_username,
                self.admin_password,
            )
            self.api.authenticate()
            diagnostics = self.wait_classifier_ready(self.args.startup_timeout)
            classification = diagnostics.get("data", {}).get("classification") or {}
            self.verify(
                "classifier_ready",
                classification.get("availability") == "ready",
                f"classifier was not ready: {classification!r}",
            )
            self.enroll()
            if self.role == CANDIDATE_ROLE:
                self.setup_quality()
            self.run_workload()

            expected = self.plan["expected_totals"]
            ingest_totals = {
                "upload_bytes": int(
                    self.records["workload_actual"]["ingest_upload_bytes_accepted"]
                ),
                "download_bytes": int(
                    self.records["workload_actual"]["ingest_download_bytes_accepted"]
                ),
                "bytes": int(
                    self.records["workload_actual"]["ingest_upload_bytes_accepted"]
                )
                + int(self.records["workload_actual"]["ingest_download_bytes_accepted"]),
                "packets": int(self.records["workload_actual"]["ingest_packets_accepted"]),
            }
            traffic_totals = self.final_traffic_check()
            points_match = traffic_sums_match(traffic_totals["points"], expected)
            breakdown_match = traffic_sums_match(traffic_totals["breakdown"], expected)
            ingest_match = traffic_sums_match(ingest_totals, expected)
            expected_match = ingest_match and points_match and breakdown_match
            self.records["totals"] = {
                "expected": expected,
                "ingest_accepted": ingest_totals,
                "traffic_api": {
                    "points": traffic_totals["points"],
                    "breakdown": traffic_totals["breakdown"],
                    "query_latency_ms": traffic_totals.get("query_latency_ms"),
                    "from_ms": traffic_totals.get("from_ms"),
                    "to_ms": traffic_totals.get("to_ms"),
                },
                "ingest_exact_match": ingest_match,
                "points_exact_match": points_match,
                "breakdown_exact_match": breakdown_match,
                "expected_match": expected_match,
            }
            self.verify(
                "traffic_totals_exact",
                expected_match,
                "cumulative bytes/packets did not exactly match independent expectation: "
                f"expected={expected!r} ingest={ingest_totals!r} "
                f"points={traffic_totals['points']!r} "
                f"breakdown={traffic_totals['breakdown']!r}",
            )

            if self.role == CANDIDATE_ROLE:
                quality_final = self.final_quality_check()
                self.records["quality_final"] = quality_final
                self.verify(
                    "quality_final_queries",
                    all(quality_final["checks"].values()) and not quality_final["errors"],
                    f"final quality checks failed: {quality_final!r}",
                )

            record = self.manager.stop("round-complete")
            self.records["collector_stop"] = {
                "graceful": record.get("graceful"),
                "forced": record.get("forced"),
                "exit_code": record.get("exit_code"),
                "shutdown_seconds": record.get("shutdown_seconds"),
            }
            panic = self.manager.log_contains_panic()
            self.verify(
                "collector_graceful_stop",
                not record.get("forced") and not panic,
                f"collector stop was not graceful or log contains panic: "
                f"{record!r} panic={panic}",
            )
        except Exception as exc:
            self.failures.append(f"fatal: {type(exc).__name__}: {exc}")
            self.events.append(
                {
                    "event": "fatal_error",
                    "detail": f"{type(exc).__name__}: {exc}",
                    "traceback_tail": traceback.format_exc().splitlines()[-8:],
                }
            )
            try:
                if self.manager.process is not None:
                    self.manager.stop("failure")
            except Exception:
                pass
        finally:
            try:
                self.manager.kill()
            except Exception:
                pass
            try:
                self.mock.stop()
            except Exception:
                pass
            rss_report = self.manager.last_rss or {
                "pid": None,
                "peak_rss_bytes": 0,
                "peak_rss_mib": 0.0,
                "sample_count": 0,
                "method": "unavailable",
            }
            self.records["process"] = rss_report
            if self.role == BASELINE_ROLE:
                quality_absent = not self.quality_db.exists() and not list(
                    self.workdir.glob("quality.sqlite3*")
                )
                self.verification["old_quality_db_absent"] = quality_absent
                if not quality_absent:
                    self.failures.append("v1.2.1 baseline created quality.sqlite3")
                self.records["quality"] = None
            else:
                try:
                    if self.quality_db.is_file():
                        snapshot = upgrade.quality_db_snapshot(self.quality_db)
                        summary = quality_observation_summary(snapshot)
                        self.records["quality_db"] = summary
                        quality_db_ok = (
                            summary.get("quick_check") == "ok"
                            and int(summary.get("streams") or 0) > 0
                            and int(summary.get("buckets") or 0) > 0
                        )
                    else:
                        self.records["quality_db"] = {"exists": False}
                        quality_db_ok = False
                except Exception as exc:
                    self.records["quality_db"] = {
                        "error": f"{type(exc).__name__}: {exc}"
                    }
                    quality_db_ok = False
                self.verify(
                    "quality_db_integrity",
                    quality_db_ok,
                    f"candidate quality.sqlite3 missing/invalid: {self.records.get('quality_db')!r}",
                )
                if self.records.get("quality_db"):
                    self.records["quality"] = {
                        "db": self.records["quality_db"],
                        "poll": self.records.get("quality_poll"),
                        "final": self.records.get("quality_final"),
                        "config": self.records.get("quality_config"),
                        "status_initial": self.records.get("quality_status_initial"),
                    }
            self.finished_at = time.time()

        self.verification["rss_peak_recorded"] = (
            int((self.records.get("process") or {}).get("peak_rss_bytes") or 0) > 0
        )
        if not self.verification["rss_peak_recorded"]:
            self.failures.append("process peak RSS was not recorded")
        self.verification["failures"] = list(self.failures)
        return self.report()

    def report(self) -> dict:
        status = "passed" if not self.failures else "failed"
        started_at = self.started_at
        finished_at = self.finished_at or time.time()
        workload_actual = self.records.get("workload_actual", {})
        report = {
            "round": self.round_number,
            "role": self.role,
            "binary": str(self.binary),
            "workdir": str(self.workdir),
            "status": status,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started_at)),
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(finished_at)),
            "wall_seconds": round(finished_at - started_at, 3),
            "workload_elapsed_s": (
                round(self.workload_elapsed_s, 3)
                if self.workload_elapsed_s is not None
                else None
            ),
            "process_uptime_at_workload_end_s": (
                round(self.process_uptime_at_workload_end_s, 3)
                if self.process_uptime_at_workload_end_s is not None
                else None
            ),
            "workload_actual": workload_actual,
            "latency_ms": self.records.get("latency_ms", {}),
            "totals": self.records.get("totals"),
            "process": self.records.get("process"),
            "quality": self.records.get("quality"),
            "quality_config_sync": self.records.get("quality_config_sync"),
            "collector_stop": self.records.get("collector_stop"),
            "events": self.events,
            "verification": {
                **self.verification,
                "failures": self.failures,
            },
        }
        if "traffic_storage_failure_logs" in self.records:
            report["traffic_storage_failure_logs"] = self.records[
                "traffic_storage_failure_logs"
            ]
        if self.failures:
            try:
                report["collector_log_tail"] = redact_log_text(
                    self.manager.log_tail(4000), self.log_redaction_secrets()
                )
            except Exception:
                pass
            try:
                report["mock_classifierd_log_tail"] = redact_log_text(
                    self.mock.log_tail(2000), self.log_redaction_secrets()
                )
            except Exception:
                pass
        return report

    def latency_samples(self) -> dict[str, list[float]]:
        return {
            "ingest": list(self.records.get("ingest_latency_values", [])),
            "traffic_query": list(self.records.get("traffic_latency_values", [])),
        }


class ConcurrentComparisonRunner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.plan = build_workload_plan(args.duration, args.rounds)
        self.old_binary = Path(args.old_collector).resolve()
        self.candidate_binary = Path(args.candidate_collector).resolve()
        self.mock_classifierd = Path(args.mock_classifierd).resolve()
        self.round_reports: list[dict] = []
        self.workdirs: list[Path] = []
        self.latency_values: dict[str, dict[str, list[list[float]]]] = {
            role: {"ingest": [], "traffic_query": []} for role in ROLES
        }
        self.failures: list[str] = []
        self.started_at = time.time()
        self.finished_at: float | None = None

    def note(self, message: str) -> None:
        print(f"[quality-concurrent] {message}", file=sys.stderr, flush=True)

    def preflight(self) -> None:
        for label, path in (
            ("old collector", self.old_binary),
            ("candidate collector", self.candidate_binary),
            ("mock-classifierd", self.mock_classifierd),
        ):
            if not path.is_file() or not os.access(path, os.X_OK):
                raise RuntimeError(f"{label} binary not found or not executable: {path}")
        if self.old_binary == self.candidate_binary:
            raise RuntimeError("old and candidate collector paths must be distinct binaries")
        if float(self.args.duration) < MIN_DURATION_S:
            raise RuntimeError(
                f"duration {self.args.duration}s is shorter than the minimum "
                f"{MIN_DURATION_S}s needed to cross the 30s maintenance interval"
            )

    def run(self) -> dict:
        # Keep the Python load generator from introducing synchronous GC or
        # long GIL quanta pauses into the Collector measurements.
        gc_was_enabled = gc.isenabled()
        previous_switch_interval = sys.getswitchinterval()
        if gc_was_enabled:
            gc.disable()
        sys.setswitchinterval(0.001)
        try:
            self.preflight()
            order = [BASELINE_ROLE, CANDIDATE_ROLE] * int(self.args.rounds)
            for round_index in range(1, int(self.args.rounds) + 1):
                for role in (BASELINE_ROLE, CANDIDATE_ROLE):
                    binary = self.old_binary if role == BASELINE_ROLE else self.candidate_binary
                    runner = ConcurrentRoundRunner(
                        self.args,
                        self.plan,
                        round_index,
                        role,
                        binary,
                        self.mock_classifierd,
                    )
                    self.workdirs.append(runner.workdir)
                    self.note(
                        f"round {round_index} {role}: "
                        f"duration={self.plan['duration_s']}s "
                        f"ingest_batches={self.plan['ingest']['batches']} "
                        f"traffic_queries={self.plan['traffic_query']['queries_total']}"
                    )
                    report = runner.run()
                    self.round_reports.append(report)
                    samples = runner.latency_samples()
                    for metric in ("ingest", "traffic_query"):
                        self.latency_values[role][metric].append(samples[metric])
            if [r["role"] for r in self.round_reports] != order:
                self.failures.append(
                    f"executed order {[r['role'] for r in self.round_reports]!r} "
                    f"!= planned {order!r}"
                )
        except Exception as exc:
            self.failures.append(f"fatal: {type(exc).__name__}: {exc}")
        finally:
            sys.setswitchinterval(previous_switch_interval)
            if gc_was_enabled:
                gc.enable()
            self.finished_at = time.time()
        return self.report()

    def report(self) -> dict:
        comparison, verification, evaluation_failures = evaluate_comparison(
            self.round_reports,
            self.latency_values,
            self.plan,
            int(self.args.rounds),
        )
        failures = list(self.failures) + list(evaluation_failures)
        verification["failures"] = failures
        verification["status"] = "passed" if not failures else "failed"
        status = "passed" if not failures else "failed"
        workload_signature = {
            "rounds": self.plan["rounds"],
            "duration_s": self.plan["duration_s"],
            "ingest_batches": self.plan["ingest"]["batches"],
            "flows_per_batch": self.plan["ingest"]["flows_per_batch"],
            "traffic_queries_total": self.plan["traffic_query"]["queries_total"],
            "quality_ingest_batches": self.plan["quality_ingest"]["batches"],
            "quality_poll_requests_total": self.plan["quality_poll"]["requests_total"],
            "quality_config_sync_requests": self.plan["quality_config_sync"]["requests"],
        }
        return {
            "schema": REPORT_SCHEMA,
            "status": status,
            "profile": "smoke" if self.args.smoke else "default",
            "started_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started_at)
            ),
            "finished_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.finished_at or time.time())
            ),
            "wall_seconds": round((self.finished_at or time.time()) - self.started_at, 3),
            "environment": {
                "old_collector": str(self.old_binary),
                "candidate_collector": str(self.candidate_binary),
                "mock_classifierd": str(self.mock_classifierd),
                "python": platform.python_version(),
                "platform": platform.platform(),
                "upstreams": "loopback-only",
                "kept_workdirs": bool(self.args.keep_workdir),
                "workdirs": [str(path) for path in self.workdirs]
                if self.args.keep_workdir
                else [],
            },
            "arguments": {
                "smoke": bool(self.args.smoke),
                "rounds": int(self.args.rounds),
                "duration_s": float(self.args.duration),
                "http_timeout_s": float(self.args.http_timeout),
                "startup_timeout_s": float(self.args.startup_timeout),
                "shutdown_timeout_s": float(self.args.shutdown_timeout),
            },
            "workload_plan": self.plan,
            "workload_signature": workload_signature,
            "rounds": self.round_reports,
            "comparison": comparison,
            "verification": verification,
        }


def human_report(report: dict) -> str:
    lines = [
        "NetQMon network-quality concurrent comparison",
        "=" * 48,
        f"status: {report['status']}  profile: {report['profile']}  "
        f"wall: {report['wall_seconds']}s",
        f"old collector: {report['environment']['old_collector']}",
        f"candidate collector: {report['environment']['candidate_collector']}",
        f"mock-classifierd: {report['environment']['mock_classifierd']}",
        "",
        "Rounds",
    ]
    for item in report.get("rounds", []):
        totals = item.get("totals") or {}
        process = item.get("process") or {}
        lines.append(
            f"  round {item.get('round')} {item.get('role')}: {item.get('status')} "
            f"binary={Path(item.get('binary', '')).name} "
            f"elapsed={item.get('workload_elapsed_s')}s "
            f"peak_rss={format_mib(process.get('peak_rss_bytes'))} "
            f"totals_exact={totals.get('expected_match')}")
        failures = (item.get("verification") or {}).get("failures") or []
        for failure in failures:
            lines.append(f"    - {failure}")
    comparison = report.get("comparison", {})
    lines.extend(["", "Latency (ms, pooled requests across alternating rounds)"])
    for metric in ("ingest", "traffic_query"):
        item = (comparison.get("latency") or {}).get(metric) or {}
        old = item.get("old") or {}
        candidate = item.get("candidate") or {}
        lines.append(
            f"  {metric}: old n={old.get('sample_count')} p95={old.get('p95_ms')} "
            f"p99={old.get('p99_ms')} | candidate n={candidate.get('sample_count')} "
            f"p95={candidate.get('p95_ms')} p99={candidate.get('p99_ms')} | increase "
            f"p95={item.get('p95_relative_increase_pct')}% "
            f"p99={item.get('p99_relative_increase_pct')}% (limit "
            f"{LATENCY_INCREASE_LIMIT_PCT}%)")
        lines.append(
            f"    per-round p95: old={old.get('round_p95_ms')} "
            f"candidate={candidate.get('round_p95_ms')}; per-round p99: "
            f"old={old.get('round_p99_ms')} candidate={candidate.get('round_p99_ms')}")
    rss = comparison.get("rss") or {}
    lines.append("")
    lines.append(
        f"Peak RSS: old={format_mib(rss.get('old_peak_rss_bytes'))} "
        f"candidate={format_mib(rss.get('candidate_peak_rss_bytes'))} "
        f"delta={format_mib(rss.get('delta_bytes'))} "
        f"(limit {RSS_INCREASE_LIMIT_BYTES / MIB:.0f} MiB)")
    verification = report.get("verification", {})
    lines.append("")
    lines.append("Verification")
    for key in sorted(verification):
        if key == "failures":
            continue
        lines.append(f"  {key}: {verification[key]}")
    failures = verification.get("failures") or []
    lines.append(f"  failures ({len(failures)}):")
    for failure in failures:
        lines.append(f"    - {failure}")
    return "\n".join(lines)


def self_test() -> int:
    parser = build_parser()
    default_args = parse_args(["--self-test"], parser)
    assert default_args.rounds == DEFAULT_ROUNDS == 3
    assert default_args.duration == DEFAULT_DURATION_S >= MIN_DURATION_S
    smoke_args = parse_args(["--smoke", "--self-test"], parser)
    assert smoke_args.rounds == SMOKE_ROUNDS == 1
    assert smoke_args.duration == SMOKE_DURATION_S >= MIN_DURATION_S
    assert smoke_args.smoke is True

    plan = build_workload_plan(SMOKE_DURATION_S, 1)
    assert plan == build_workload_plan(SMOKE_DURATION_S, 1)
    expected = plan["expected_totals"]
    recalculated = {
        "upload_bytes": 0,
        "download_bytes": 0,
        "bytes": 0,
        "packets": 0,
        "flows": 0,
    }
    for batch_index in range(plan["ingest"]["batches"]):
        for flow_index in range(FLOWS_PER_BATCH):
            up, down, pkt = flow_traffic(batch_index, flow_index)
            assert up > 0 and down > 0 and pkt > 0
            recalculated["upload_bytes"] += up
            recalculated["download_bytes"] += down
            recalculated["bytes"] += up + down
            recalculated["packets"] += pkt
            recalculated["flows"] += 1
    assert expected == recalculated
    old_plan = build_workload_plan(SMOKE_DURATION_S, 1)
    candidate_plan = build_workload_plan(SMOKE_DURATION_S, 1)
    assert old_plan["expected_totals"] == candidate_plan["expected_totals"]
    assert plan["duration_s"] > MAINTENANCE_INTERVAL_S == 30.0

    assert QUALITY_CONFIG_SYNC_INTERVAL_S == 30.0
    assert planned_periodic_renewals(30.0, 30.0) == 0
    assert planned_periodic_renewals(30.5, 30.0) == 1
    assert planned_periodic_renewals(35.0, 30.0) == 1
    assert planned_periodic_renewals(45.0, 30.0) == 1
    assert planned_periodic_renewals(180.0, 30.0) == 5
    long_plan = build_workload_plan(180.0, DEFAULT_ROUNDS)
    assert long_plan["rounds"] == DEFAULT_ROUNDS == 3
    assert long_plan["duration_s"] == 180.0
    assert long_plan["quality_config_sync"] == {
        "interval_s": 30.0,
        "requests": 5,
        "ack": "applied",
        "first_request_s": 30.0,
    }
    assert plan["quality_config_sync"]["requests"] == 1

    class FakeConfigGateway:
        def __init__(self, *, revision: int = 0, fail: bool = False) -> None:
            self.ack = {
                "config_epoch": "synthetic-epoch",
                "revision": revision,
                "hash": "synthetic-hash",
                "status": "applied",
                "reasons": [],
                "effective": {"enabled": True, "passive_enabled": True},
            }
            self.snapshot = {
                "config_epoch": "synthetic-epoch",
                "revision": revision,
                "hash": "synthetic-hash",
                "desired": {"enabled": True, "passive_enabled": True},
            }
            self.fail = fail
            self.received: list[tuple[dict, float]] = []

        def ack_applied(self) -> dict:
            return dict(self.ack)

        def config_sync(self, ack: dict, timeout: float = 5.0) -> dict:
            self.received.append((dict(ack), timeout))
            if self.fail:
                raise RuntimeError("synthetic config sync failure")
            return {
                "gateway_id": "synthetic-gateway",
                "stream_id": "0123456789abcdef0123456789abcdef",
                "quality_protocol_version": VERSION,
                "snapshot": dict(self.snapshot),
                "grant": None,
            }

    good_gateway = FakeConfigGateway()
    sync_state = {"attempts": 0, "success": 0, "last_success_unix_ms": None}
    sync_errors: list[str] = []
    run_quality_config_sync_worker(
        3, 0.0, time.monotonic(), good_gateway, 0, 2.5, sync_errors, sync_state
    )
    assert sync_state["attempts"] == 3 and sync_state["success"] == 3
    assert not sync_errors and sync_state["last_success_unix_ms"] is not None
    assert len(good_gateway.received) == 3
    for ack, timeout in good_gateway.received:
        assert ack["status"] == "applied"
        assert ack["effective"]["passive_enabled"] is True
        assert timeout == 2.5

    failed_gateway = FakeConfigGateway(fail=True)
    failed_state = {"attempts": 0, "success": 0, "last_success_unix_ms": None}
    failed_errors: list[str] = []
    run_quality_config_sync_worker(
        2, 0.0, time.monotonic(), failed_gateway, 0, 1.0, failed_errors, failed_state
    )
    assert failed_state["attempts"] == 2 and failed_state["success"] == 0
    assert len(failed_errors) == 2

    wrong_revision_gateway = FakeConfigGateway(revision=1)
    wrong_state = {"attempts": 0, "success": 0, "last_success_unix_ms": None}
    wrong_errors: list[str] = []
    run_quality_config_sync_worker(
        1,
        0.0,
        time.monotonic(),
        wrong_revision_gateway,
        0,
        1.0,
        wrong_errors,
        wrong_state,
    )
    assert wrong_state["attempts"] == 1 and wrong_state["success"] == 0
    assert wrong_errors

    start_ms = 1_700_000_000_000
    now_ms = start_ms + 500
    flows = build_flow_deltas(0, start_ms, now_ms)
    devices = build_device_observations(now_ms)
    flows_upload = sum(flow["upload_bytes"] for flow in flows)
    flows_download = sum(flow["download_bytes"] for flow in flows)
    flows_packets = sum(flow["packets"] for flow in flows)
    health = build_agent_health(now_ms, 0, flows_upload, flows_download, flows_packets)
    body = encode_telemetry_batch(
        "gateway-a",
        "boot-a",
        7,
        now_ms,
        flows,
        devices=devices,
        health=health,
    )
    decoded = decode_telemetry_batch(body)
    assert decoded["gateway_id"] == "gateway-a"
    assert decoded["boot_id"] == "boot-a"
    assert decoded["sequence"] == 7
    assert decoded["sent_at"] == now_ms
    assert decoded["protocol_version"] == VERSION == 1
    assert len(decoded["flows"]) == FLOWS_PER_BATCH == 16
    assert len(decoded["devices"]) == 8
    assert sum(f["upload_bytes"] for f in decoded["flows"]) == flows_upload
    assert sum(f["download_bytes"] for f in decoded["flows"]) == flows_download
    assert sum(f["packets"] for f in decoded["flows"]) == flows_packets
    assert decoded["flows"][0]["client_ip"] == bytes([10, 42, 0, 10])
    assert decoded["flows"][0]["client_port"] == 40000
    assert decoded["flows"][0]["remote_port"] == 443
    assert decoded["health"]["flow_delta_bytes"] == flows_upload + flows_download
    assert decoded["health"]["flow_delta_packets"] == flows_packets

    expected_totals = {
        "upload_bytes": flows_upload,
        "download_bytes": flows_download,
        "bytes": flows_upload + flows_download,
        "packets": flows_packets,
    }
    payload = {
        "schema_version": 1,
        "data": {
            "points": [
                {
                    "upload_bytes": flows_upload,
                    "download_bytes": flows_download,
                    "packets": flows_packets,
                }
            ],
            "breakdown": [
                {
                    "upload_bytes": flows_upload,
                    "download_bytes": flows_download,
                    "packets": flows_packets,
                }
            ],
        },
    }
    totals = traffic_totals_from_payload(payload)
    assert traffic_sums_match(totals["points"], expected_totals)
    assert traffic_sums_match(totals["breakdown"], expected_totals)
    payload["data"]["points"][0]["packets"] += 1
    bad_totals = traffic_totals_from_payload(payload)
    assert not traffic_sums_match(bad_totals["points"], expected_totals)

    storage_error_body = (
        b'{"schema_version":1,"error":{"code":"storage_error",'
        b'"message":"query could not be completed"}}'
    )
    assert traffic_response_error_code(storage_error_body) == "storage_error"
    assert is_traffic_storage_error(500, storage_error_body)
    assert not is_traffic_storage_error(503, storage_error_body)
    assert not is_traffic_storage_error(
        500, b'{"schema_version":1,"error":{"code":"invalid_query"}}'
    )
    assert not is_traffic_storage_error(500, b"not-json")
    assert traffic_response_error_code(b'{"error":"storage_error"}') == "storage_error"
    assert traffic_response_error_code(b"not-json") is None

    assert relative_increase_pct(10.0, 11.0) == 10.0
    comp_boundary = latency_comparison([[10.0] * 100], [[11.0] * 100])
    assert comp_boundary["old"]["p95_ms"] == 10.0
    assert latency_increase_within_limit(comp_boundary["p95_relative_increase_pct"])
    assert latency_increase_within_limit(comp_boundary["p99_relative_increase_pct"])
    comp_over = latency_comparison([[10.0] * 100], [[11.001] * 100])
    assert not latency_increase_within_limit(comp_over["p95_relative_increase_pct"])
    assert not latency_increase_within_limit(None)
    comp_median = latency_comparison(
        [[10.0] * 100, [10.0] * 100, [10.0] * 100],
        [[10.0] * 100, [40.0] * 100, [10.0] * 100],
    )
    assert comp_median["candidate"]["median_round_p95_ms"] == 10.0
    assert comp_median["median_round_p95_relative_increase_pct"] == 0.0
    assert comp_median["candidate"]["p95_ms"] == 40.0
    assert comp_median["p95_relative_increase_pct"] > 10.0

    def synthetic_report(
        role: str,
        peak: int,
        *,
        exact: bool = True,
        quality_complete: bool = True,
        maintenance: bool = True,
        config_sync_complete: bool = True,
    ) -> dict:
        return {
            "round": 1,
            "role": role,
            "status": "passed",
            "workload_actual": {
                "ingest_attempts": plan["ingest"]["batches"],
                "traffic_query_attempts": plan["traffic_query"]["queries_total"],
                "quality_ingest_attempts": (
                    plan["quality_ingest"]["batches"]
                    if role == CANDIDATE_ROLE
                    else 0
                ),
                "quality_poll_attempts": (
                    {
                        resource: plan["quality_poll"]["requests_per_resource"]
                        for resource in QUALITY_POLL_RESOURCES
                    }
                    if role == CANDIDATE_ROLE
                    else {}
                ),
                "quality_poll_attempts_total": (
                    plan["quality_poll"]["requests_total"]
                    if role == CANDIDATE_ROLE
                    else 0
                ),
                "quality_config_sync_attempts": (
                    plan["quality_config_sync"]["requests"]
                    if role == CANDIDATE_ROLE
                    else 0
                ),
            },
            "totals": {"expected_match": exact},
            "process": {"peak_rss_bytes": peak},
            "verification": {
                "quality_workload_completed": quality_complete,
                "maintenance_window_crossed": maintenance,
                "quality_config_sync_completed": config_sync_complete,
                "old_quality_db_absent": True,
                "failures": [],
            },
        }

    peak_old = 100 * MIB
    peak_boundary = peak_old + RSS_INCREASE_LIMIT_BYTES
    rounds = [
        synthetic_report(BASELINE_ROLE, peak_old),
        synthetic_report(CANDIDATE_ROLE, peak_boundary),
    ]
    synthetic_lat = {
        BASELINE_ROLE: {
            "ingest": [[10.0] * 100],
            "traffic_query": [[10.0] * 100],
        },
        CANDIDATE_ROLE: {
            "ingest": [[11.0] * 100],
            "traffic_query": [[11.0] * 100],
        },
    }
    comparison, verification, failures = evaluate_comparison(
        rounds, synthetic_lat, plan, 1
    )
    assert verification["status"] == "passed", failures
    assert verification["rss_increase_within_32mib"] is True
    assert verification["ingest_p95_increase_within_10pct"] is True
    assert comparison["rss"]["delta_bytes"] == RSS_INCREASE_LIMIT_BYTES
    assert verification["rounds_alternated"] is True
    assert verification["candidate_config_sync_completed"] is True

    rounds_over_rss = [
        synthetic_report(BASELINE_ROLE, peak_old),
        synthetic_report(CANDIDATE_ROLE, peak_old + RSS_INCREASE_LIMIT_BYTES + 1),
    ]
    _, verification_rss, failures_rss = evaluate_comparison(
        rounds_over_rss, synthetic_lat, plan, 1
    )
    assert verification_rss["rss_increase_within_32mib"] is False
    assert failures_rss
    rounds_bad = [
        synthetic_report(BASELINE_ROLE, peak_old, exact=False),
        synthetic_report(
            CANDIDATE_ROLE, peak_old, maintenance=False, quality_complete=False
        ),
    ]
    _, verification_bad, failures_bad = evaluate_comparison(
        rounds_bad, synthetic_lat, plan, 1
    )
    assert verification_bad["status"] == "failed" and failures_bad
    assert verification_bad["old_totals_exact"] is False
    assert verification_bad["candidate_crossed_30s_maintenance"] is False

    rounds_config_bad = [
        synthetic_report(BASELINE_ROLE, peak_old),
        synthetic_report(CANDIDATE_ROLE, peak_old, config_sync_complete=False),
    ]
    _, verification_config_bad, failures_config_bad = evaluate_comparison(
        rounds_config_bad, synthetic_lat, plan, 1
    )
    assert verification_config_bad["status"] == "failed" and failures_config_bad
    assert verification_config_bad["candidate_config_sync_completed"] is False
    config_load_report = synthetic_report(CANDIDATE_ROLE, peak_old)
    config_load_report["workload_actual"]["quality_config_sync_attempts"] = 0
    _, verification_config_load, failures_config_load = evaluate_comparison(
        [synthetic_report(BASELINE_ROLE, peak_old), config_load_report],
        synthetic_lat,
        plan,
        1,
    )
    assert verification_config_load["same_fixed_load"] is False
    assert failures_config_load

    with tempfile.TemporaryDirectory(prefix="nqc-selftest-") as temp_dir:
        log_path = Path(temp_dir) / "collector.log"
        log_path.write_text(
            "2026-12-19T00:00:00.000Z  INFO netqmon_collector: startup complete\n"
            "\x1b[33m2026-12-19T00:00:30.000Z  WARN "
            "netqmon_collector::query_api::store: traffic rollup failed "
            "error=query storage error: database is locked\x1b[0m\n"
            "2026-12-19T00:00:31.000Z  WARN "
            "netqmon_collector::query_api::store: SQLite metadata query failed "
            "for traffic rollup error=SQLITE_BUSY client_ip=10.42.0.10 "
            "mac=02:42:0a:2a:00:0a hostname=qc-client-00 gateway_id=gw-secret "
            "stream_id=stream-secret path=/tmp/nqc-secret/collector.log "
            "email=alice@example.test peer=2001:db8::1 "
            "Authorization: Bearer super-secret-token\n"
            "2026-12-19T00:00:32.000Z  WARN unrelated: storage_error "
            "Authorization: Bearer another-token\n",
            encoding="utf-8",
        )
        secrets = {
            "super-secret-token",
            "another-token",
            "gw-secret",
            "stream-secret",
            "alice@example.test",
        }
        assert (
            traffic_storage_failure_log_evidence(log_path, 0, [], secrets=secrets)
            is None
        )
        assert (
            traffic_storage_failure_log_evidence(
                Path(temp_dir) / "missing.log", 0, [], secrets=secrets
            )
            is None
        )
        evidence = traffic_storage_failure_log_evidence(
            log_path,
            1,
            [{"status": 500, "error_code": "storage_error"}],
            secrets=secrets,
        )
        assert evidence is not None
        assert evidence["failure_count"] == 1
        assert len(evidence["lines"]) == 3
        joined = "\n".join(evidence["lines"])
        assert "traffic rollup failed" in joined
        assert "database is locked" in joined
        assert "SQLite metadata query failed for traffic rollup" in joined
        assert "SQLITE_BUSY" in joined
        assert "startup complete" not in joined
        for forbidden in (
            "10.42.0.10",
            "02:42:0a:2a:00:0a",
            "qc-client-00",
            "gw-secret",
            "stream-secret",
            "/tmp/nqc-secret",
            "alice@example.test",
            "2001:db8::1",
            "another-token",
            "super-secret-token",
            "Bearer ",
        ):
            assert forbidden not in joined, forbidden
        missing_evidence = traffic_storage_failure_log_evidence(
            Path(temp_dir) / "missing.log",
            1,
            [{"status": 500, "error_code": "storage_error"}],
            secrets=secrets,
        )
        assert missing_evidence is not None
        assert missing_evidence["lines"] == []
        assert missing_evidence["read_error"] == "FileNotFoundError"

    rss, hwm = parse_proc_status_memory("VmHWM:\t  2048 kB\nVmRSS:\t  1024 kB\n")
    assert rss == 1024 * 1024 and hwm == 2048 * 1024
    assert validate_quality_payload(
        "overview", {"schema_version": 1, "data": {"attempts": 1}}
    ) == (True, True, "")
    assert validate_quality_payload(
        "series", {"schema_version": 1, "data": {"points": [{"at_ms": 1}]}}
    ) == (True, True, "")
    assert validate_quality_payload(
        "clients", {"schema_version": 1, "data": {"items": [{"id": QUALITY_CLIENT_ID}]}}
    ) == (True, True, "")
    assert quality_client_ids(
        {"schema_version": 1, "data": {"items": [{"id": QUALITY_CLIENT_ID}]}}
    ) == {QUALITY_CLIENT_ID}

    print("quality_concurrent self-test passed")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Compare real v1.2.1 and candidate Collectors under fixed telemetry "
            "ingest and traffic-dashboard query load, with concurrent quality "
            "ingest/polling on the candidate. Loopback and synthetic fixtures only."
        )
    )
    parser.add_argument(
        "--old-collector",
        default=os.environ.get("NETQMON_OLD_COLLECTOR_BIN"),
        help="path to the built v1.2.1 netqmon-collector binary",
    )
    parser.add_argument(
        "--candidate-collector",
        default=os.environ.get("NETQMON_CANDIDATE_COLLECTOR_BIN"),
        help="path to the built candidate netqmon-collector binary",
    )
    parser.add_argument(
        "--mock-classifierd",
        default=os.environ.get(
            "NETQMON_MOCK_CLASSIFIERD_BIN", "target/debug/examples/mock-classifierd"
        ),
        help="path to the public mock-classifierd example binary (default: %(default)s)",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help=(
            "short profile: 1 paired round of 35s per binary, still crossing "
            "the 30s maintenance interval"
        ),
    )
    parser.add_argument(
        "--rounds",
        type=int,
        default=None,
        help="paired rounds per role (default: 3; smoke: 1)",
    )
    parser.add_argument(
        "--duration",
        type=parse_duration,
        default=None,
        help="seconds per binary round (default: 45s; smoke: 35s)",
    )
    parser.add_argument("--http-timeout", type=float, default=5.0)
    parser.add_argument("--startup-timeout", type=float, default=20.0)
    parser.add_argument("--shutdown-timeout", type=float, default=10.0)
    parser.add_argument(
        "--report",
        default="target/quality-concurrent/report.json",
        help="write the JSON report to this path (default: %(default)s)",
    )
    parser.add_argument("--keep-workdir", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    return parser


def parse_args(argv: list[str] | None = None, parser: argparse.ArgumentParser | None = None) -> argparse.Namespace:
    parser = parser or build_parser()
    args = parser.parse_args(argv)
    if args.duration is None:
        args.duration = SMOKE_DURATION_S if args.smoke else DEFAULT_DURATION_S
    if args.rounds is None:
        args.rounds = SMOKE_ROUNDS if args.smoke else DEFAULT_ROUNDS
    if not args.self_test:
        if args.rounds < 1:
            parser.error("--rounds must be >= 1")
        if args.duration < MIN_DURATION_S:
            parser.error(
                f"--duration must be at least {MIN_DURATION_S}s to cross the "
                "30s quality maintenance interval"
            )
        if args.http_timeout <= 0 or args.startup_timeout <= 0 or args.shutdown_timeout <= 0:
            parser.error("timeouts must be positive")
        if not args.old_collector or not args.candidate_collector:
            parser.error("--old-collector and --candidate-collector are required")
    return args


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parse_args(raw, parser)
    if args.self_test:
        return self_test()
    runner = ConcurrentComparisonRunner(args)
    report = runner.run()
    print(human_report(report))
    report_path = Path(args.report).expanduser()
    if report_path:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"\nJSON report: {report_path.resolve()}")
    if args.keep_workdir:
        print("Workdirs kept:")
        for path in runner.workdirs:
            print(f"  {path}")
    else:
        for path in runner.workdirs:
            shutil.rmtree(path, ignore_errors=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Local, end-to-end network-quality soak test for NetQMon.

Runs a real local `netqmon-collector` in an isolated temporary directory and
loopback sockets, enrolls a synthetic Agent gateway, exchanges real protobuf
quality batches/config sync, and reports actual DB/WAL/SHM sizes, response
latencies, outage replay, Collector/Agent restarts, configuration updates and
retention maintenance.

The default profile is a 24 hour run. Use --smoke for a short smoke test or
override individual event times/durations. Only loopback networking, temporary
files and synthetic credentials are used. No external network, real Agent,
real device or real entitlement/credentials are touched. The Collector binary
must already be runnable in the current environment (including any loader
path needed for its shared libraries).
"""

from __future__ import annotations

import argparse
import collections
from collections.abc import Iterable
import dataclasses
import hashlib
import http.client
import json
import math
import os
import platform
import random
import re
import select
import shutil
import signal
import socket
import socketserver
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from pathlib import Path

VERSION = 1
MIME = "application/x-protobuf"
CONFIG_LIMIT = 32768
WIRE_LIMIT = 128 * 1024
MIB = 1024 * 1024
SOFT_LIMIT = 192 * MIB
DETAIL_LIMIT = 232 * MIB
GUARD_LIMIT = 248 * MIB
HARD_LIMIT = 256 * MIB
LATENCY_BOUNDS_US = [
    100,
    250,
    500,
    1000,
    2000,
    4000,
    8000,
    16000,
    32000,
    64000,
    128000,
    256000,
    512000,
    1000000,
    2000000,
    4000000,
    8000000,
    16000000,
    32000000,
]


def parse_duration(value: str) -> float:
    """Parse 5s / 10m / 24h / 1.5h / 500ms / bare seconds into seconds."""

    text = str(value).strip().lower()
    if not text:
        raise ValueError("empty duration")
    units = {
        "ms": 0.001,
        "s": 1.0,
        "m": 60.0,
        "h": 3600.0,
        "d": 86400.0,
    }
    for suffix in ("ms", "s", "m", "h", "d"):
        if text.endswith(suffix):
            number = text[: -len(suffix)]
            try:
                result = float(number) * units[suffix]
            except ValueError as exc:
                raise ValueError(f"invalid duration {value!r}") from exc
            if not math.isfinite(result) or result < 0:
                raise ValueError(f"invalid duration {value!r}")
            return result
    try:
        result = float(text)
    except ValueError as exc:
        raise ValueError(f"invalid duration {value!r}") from exc
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"invalid duration {value!r}")
    return result


def parse_duration_list(value: str) -> list[float]:
    if not value.strip():
        return []
    return [parse_duration(part) for part in value.split(",") if part.strip()]


def parse_size(value: str) -> int:
    text = str(value).strip().lower()
    units = {"": 1, "b": 1, "kib": 1024, "kb": 1000, "mib": MIB, "mb": 1000000, "gib": 1024 * MIB}
    for suffix in ("gib", "mib", "kib", "mb", "kb", "b", ""):
        if text.endswith(suffix):
            number = text[: len(text) - len(suffix)] if suffix else text
            try:
                result = float(number) * units[suffix]
            except ValueError as exc:
                raise ValueError(f"invalid size {value!r}") from exc
            if not math.isfinite(result) or result < 0:
                raise ValueError(f"invalid size {value!r}")
            return int(result)
    raise ValueError(f"invalid size {value!r}")


def sanitize_text(text: str, secrets: Iterable[str] = ()) -> str:
    """Redact synthetic credentials and secret-like fields from reported text."""

    sanitized = str(text)
    values = [secrets] if isinstance(secrets, str) else list(secrets or ())
    for secret in sorted(
        {value for value in values if value}, key=len, reverse=True
    ):
        if len(secret) >= 4:
            sanitized = sanitized.replace(secret, "<redacted>")
    sanitized = re.sub(
        r"(?i)((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]+",
        r"\1<redacted>",
        sanitized,
    )
    sanitized = re.sub(
        r"""(?i)(["']?(?:[a-z0-9_-]*(?:token|secret|password|passwd|credential)|"""
        r"""authorization|x-api-key|signed_entitlement|license_key|private_key)"""
        r"""["']?\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)""",
        r"\1<redacted>",
        sanitized,
    )
    return sanitized


def unix_ms() -> int:
    return int(time.time() * 1000)


def random_hex(nbytes: int) -> str:
    return os.urandom(nbytes).hex()


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def nearest_percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil(pct / 100.0 * len(ordered)) - 1))
    return ordered[rank]


def latency_summary(values: list[float]) -> dict:
    if not values:
        return {
            "count": 0,
            "min_ms": None,
            "mean_ms": None,
            "p50_ms": None,
            "p90_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "max_ms": None,
        }
    r = lambda x: round(x, 3)
    return {
        "count": len(values),
        "min_ms": r(min(values)),
        "mean_ms": r(statistics.fmean(values)),
        "p50_ms": r(nearest_percentile(values, 50)),
        "p90_ms": r(nearest_percentile(values, 90)),
        "p95_ms": r(nearest_percentile(values, 95)),
        "p99_ms": r(nearest_percentile(values, 99)),
        "max_ms": r(max(values)),
    }


def _varint(value: int) -> bytes:
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated varint")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
        if shift > 70:
            raise ValueError("varint overflow")


def _tag(field: int, wire: int) -> bytes:
    return _varint((field << 3) | wire)


def _f_uint(field: int, value: int | bool) -> bytes:
    value = int(value)
    return _tag(field, 0) + _varint(value) if value else b""


def _f_str(field: int, value: str) -> bytes:
    if not value:
        return b""
    encoded = value.encode("utf-8")
    return _tag(field, 2) + _varint(len(encoded)) + encoded


def _f_bytes(field: int, value: bytes) -> bytes:
    return _tag(field, 2) + _varint(len(value)) + value


def _f_msg(field: int, value: bytes) -> bytes:
    return _f_bytes(field, value)


def _f_packed_uints(field: int, values: list[int]) -> bytes:
    if not values:
        return b""
    payload = b"".join(_varint(v) for v in values)
    return _f_bytes(field, payload)


def decode_fields(data: bytes) -> list[tuple[int, int, object]]:
    fields: list[tuple[int, int, object]] = []
    offset = 0
    while offset < len(data):
        tag, offset = _read_varint(data, offset)
        field = tag >> 3
        wire = tag & 7
        if field == 0:
            raise ValueError("invalid field number 0")
        if wire == 0:
            value, offset = _read_varint(data, offset)
        elif wire == 1:
            if offset + 8 > len(data):
                raise ValueError("truncated fixed64")
            value = data[offset : offset + 8]
            offset += 8
        elif wire == 2:
            length, offset = _read_varint(data, offset)
            if offset + length > len(data):
                raise ValueError("truncated length-delimited field")
            value = data[offset : offset + length]
            offset += length
        elif wire == 5:
            if offset + 4 > len(data):
                raise ValueError("truncated fixed32")
            value = data[offset : offset + 4]
            offset += 4
        else:
            raise ValueError(f"unsupported wire type {wire}")
        fields.append((field, wire, value))
    return fields


def _field_map(data: bytes) -> dict[int, list[tuple[int, object]]]:
    result: dict[int, list[tuple[int, object]]] = {}
    for field, wire, value in decode_fields(data):
        result.setdefault(field, []).append((wire, value))
    return result


def _first_str(m: dict[int, list[tuple[int, object]]], field: int, default: str = "") -> str:
    for wire, value in m.get(field, []):
        if wire == 2:
            return bytes(value).decode("utf-8")
    return default


def _all_str(m: dict[int, list[tuple[int, object]]], field: int) -> list[str]:
    return [bytes(value).decode("utf-8") for wire, value in m.get(field, []) if wire == 2]


def _first_int(m: dict[int, list[tuple[int, object]]], field: int, default: int = 0) -> int:
    for wire, value in m.get(field, []):
        if wire == 0:
            return int(value)
    return default


def _first_bool(m: dict[int, list[tuple[int, object]]], field: int) -> bool:
    return bool(_first_int(m, field, 0))


def _first_msg(m: dict[int, list[tuple[int, object]]], field: int) -> bytes | None:
    for wire, value in m.get(field, []):
        if wire == 2:
            return bytes(value)
    return None


SETTINGS_FIELDS = [
    "enabled",
    "passive_enabled",
    "active_enabled",
    "deep_enabled",
    "retransmission_enabled",
    "congestion_enabled",
    "upload_bps",
    "download_bps",
    "targets",
]
SETTINGS_BOOL_FIELDS = {
    "enabled": 1,
    "passive_enabled": 2,
    "active_enabled": 3,
    "deep_enabled": 4,
    "retransmission_enabled": 5,
    "congestion_enabled": 6,
}
TARGET_DEFAULTS = {
    "id": "",
    "label": "",
    "host": "",
    "family": "",
    "method": "",
    "port": 0,
    "path": "",
    "interval_seconds": 0,
    "timeout_ms": 0,
    "enabled": False,
    "confirmed": False,
}


def default_settings() -> dict:
    return {
        "enabled": True,
        "passive_enabled": True,
        "active_enabled": False,
        "deep_enabled": False,
        "retransmission_enabled": False,
        "congestion_enabled": False,
        "upload_bps": 0,
        "download_bps": 0,
        "targets": [],
    }


def normalize_target(target: dict) -> dict:
    return {key: target.get(key, default) for key, default in TARGET_DEFAULTS.items()}


def normalize_settings(settings: dict | None) -> dict:
    source = settings or {}
    normalized = {}
    for key in SETTINGS_BOOL_FIELDS:
        normalized[key] = bool(source.get(key, False))
    normalized["upload_bps"] = int(source.get("upload_bps", 0) or 0)
    normalized["download_bps"] = int(source.get("download_bps", 0) or 0)
    normalized["targets"] = [normalize_target(t) for t in (source.get("targets") or [])]
    return normalized


def encode_target(target: dict) -> bytes:
    t = normalize_target(target)
    return b"".join(
        [
            _f_str(1, t["id"]),
            _f_str(2, t["label"]),
            _f_str(3, t["host"]),
            _f_str(4, t["family"]),
            _f_str(5, t["method"]),
            _f_uint(6, t["port"]),
            _f_str(7, t["path"]),
            _f_uint(8, t["interval_seconds"]),
            _f_uint(9, t["timeout_ms"]),
            _f_uint(10, 1 if t["enabled"] else 0),
            _f_uint(11, 1 if t["confirmed"] else 0),
        ]
    )


def encode_settings(settings: dict) -> bytes:
    s = normalize_settings(settings)
    parts = [_f_uint(field, 1 if s[name] else 0) for name, field in SETTINGS_BOOL_FIELDS.items()]
    parts.extend(
        [
            _f_uint(7, s["upload_bps"]),
            _f_uint(8, s["download_bps"]),
            b"".join(_f_msg(9, encode_target(t)) for t in s["targets"]),
        ]
    )
    return b"".join(parts)


def settings_hash(settings: dict) -> str:
    return hashlib.sha256(encode_settings(settings)).hexdigest()


def decode_settings(data: bytes) -> dict:
    m = _field_map(data)
    result = {name: _first_bool(m, field) for name, field in SETTINGS_BOOL_FIELDS.items()}
    result["upload_bps"] = _first_int(m, 7)
    result["download_bps"] = _first_int(m, 8)
    targets = []
    for wire, value in m.get(9, []):
        if wire != 2:
            continue
        tm = _field_map(bytes(value))
        targets.append(
            {
                "id": _first_str(tm, 1),
                "label": _first_str(tm, 2),
                "host": _first_str(tm, 3),
                "family": _first_str(tm, 4),
                "method": _first_str(tm, 5),
                "port": _first_int(tm, 6),
                "path": _first_str(tm, 7),
                "interval_seconds": _first_int(tm, 8),
                "timeout_ms": _first_int(tm, 9),
                "enabled": _first_bool(tm, 10),
                "confirmed": _first_bool(tm, 11),
            }
        )
    result["targets"] = targets
    return normalize_settings(result)


def encode_metrics(metrics: dict | None) -> bytes:
    m = metrics or {}
    histogram = list(m.get("histogram") or [])
    return b"".join(
        [
            _f_uint(1, m.get("attempts", 0)),
            _f_uint(2, m.get("successes", 0)),
            _f_uint(3, m.get("timeouts", 0)),
            _f_uint(4, m.get("latency_sum_us", 0)),
            _f_uint(5, m.get("latency_count", 0)),
            _f_uint(6, m.get("latency_min_us", 0)),
            _f_uint(7, m.get("latency_max_us", 0)),
            _f_uint(8, m.get("histogram_schema", 0)),
            _f_packed_uints(9, histogram),
            _f_uint(10, m.get("jitter_sum_us", 0)),
            _f_uint(11, m.get("jitter_count", 0)),
            _f_uint(12, m.get("eligible", 0)),
            _f_uint(13, m.get("observed", 0)),
            _f_uint(14, m.get("excluded", 0)),
            _f_uint(15, m.get("dropped", 0)),
        ]
    )


def encode_active(active: dict) -> bytes:
    parts = [
        _f_str(1, active.get("target_id", "")),
        _f_str(2, active.get("method", "")),
        _f_str(3, active.get("outcome", "")),
    ]
    for key, field in (
        ("dns_us", 4),
        ("connect_us", 5),
        ("tls_us", 6),
        ("ttfb_us", 7),
        ("total_us", 8),
        ("status_code", 9),
    ):
        value = active.get(key)
        if value is not None:
            parts.append(_f_uint(field, int(value)))
    parts.append(_f_str(10, active.get("address", "")))
    return b"".join(parts)


def encode_tcp(tcp: dict) -> bytes:
    return b"".join(
        [
            _f_uint(1, tcp.get("syn_retries", 0)),
            _f_uint(2, tcp.get("resets", 0)),
            _f_uint(3, tcp.get("zero_windows", 0)),
            _f_uint(4, tcp.get("ecn_ce", 0)),
            _f_uint(5, tcp.get("ece", 0)),
            _f_uint(6, tcp.get("cwr", 0)),
            _f_uint(7, tcp.get("retransmitted", 0)),
            _f_uint(8, tcp.get("segments", 0)),
            _f_str(9, tcp.get("direction", "")),
            _f_uint(10, tcp.get("incomplete", 0)),
            _f_uint(11, tcp.get("client_latency_us", 0)),
            _f_uint(12, tcp.get("client_latency_count", 0)),
            _f_uint(13, 1 if tcp.get("deep") else 0),
        ]
    )


def encode_dns(dns: dict) -> bytes:
    return b"".join(
        [
            _f_str(1, dns.get("scope", "")),
            _f_uint(2, dns.get("rcode", 0)),
        ]
    )


def encode_interface(interface: dict) -> bytes:
    parts = [
        _f_uint(1, interface.get("ifindex", 0)),
        _f_uint(2, interface.get("generation", 0)),
    ]
    for key, field in (
        ("rx_bps", 3),
        ("tx_bps", 4),
        ("drops", 5),
        ("errors", 6),
        ("backlog_bytes", 7),
        ("qlen", 8),
        ("qdisc_drops", 9),
    ):
        value = interface.get(key)
        if value is not None:
            parts.append(_f_uint(field, int(value)))
    parts.extend(
        [
            _f_str(10, interface.get("kind", "")),
            _f_uint(11, interface.get("handle", 0)),
            _f_uint(12, interface.get("parent", 0)),
        ]
    )
    return b"".join(parts)


def encode_coverage(coverage: dict) -> bytes:
    return b"".join(_f_str(1, reason) for reason in coverage.get("reasons", []))


def encode_observation(obs: dict) -> bytes:
    parts = [
        _f_uint(1, obs.get("observed_at_ms", 0)),
        _f_str(2, obs.get("path", "")),
        _f_str(3, obs.get("family", "")),
        _f_str(4, obs.get("client_id", "")),
        _f_str(5, obs.get("quality_flow_id", "")),
        _f_uint(6, obs.get("config_revision", 0)),
        _f_str(7, obs.get("grant_id", "")),
    ]
    if obs.get("metrics") is not None:
        parts.append(_f_msg(8, encode_metrics(obs["metrics"])))
    kind = obs["detail"]
    if kind == "active":
        parts.append(_f_msg(10, encode_active(obs["active"])))
    elif kind == "tcp":
        parts.append(_f_msg(11, encode_tcp(obs["tcp"])))
    elif kind == "dns":
        parts.append(_f_msg(12, encode_dns(obs["dns"])))
    elif kind == "interface":
        parts.append(_f_msg(13, encode_interface(obs["interface"])))
    elif kind == "coverage":
        parts.append(_f_msg(14, encode_coverage(obs["coverage"])))
    elif kind == "attribution":
        attribution = obs["attribution"]
        parts.append(
            _f_msg(
                15,
                b"".join(
                    [
                        _f_uint(1, attribution.get("first_seen_ns", 0)),
                        _f_bytes(2, attribution.get("flow_key", b"")),
                        _f_uint(3, attribution.get("generation", 0)),
                    ]
                ),
            )
        )
    else:
        raise ValueError(f"unknown observation detail {kind!r}")
    return b"".join(parts)


def encode_health(health: dict | None) -> bytes:
    h = health or {}
    return b"".join(
        [
            _f_uint(1, h.get("dropped_windows", 0)),
            b"".join(_f_str(2, reason) for reason in h.get("reasons", [])),
        ]
    )


def encode_quality_batch(
    gateway_id: str,
    boot_id: str,
    stream_id: str,
    sequence: int,
    sent_at_unix_ms: int,
    observations: list[dict],
    health: dict | None = None,
) -> bytes:
    parts = [
        _f_str(1, gateway_id),
        _f_str(2, boot_id),
        _f_str(3, stream_id),
        _f_uint(4, sequence),
        _f_uint(5, VERSION),
        _f_uint(6, sent_at_unix_ms),
        b"".join(_f_msg(7, encode_observation(o)) for o in observations),
    ]
    if health is not None:
        parts.append(_f_msg(8, encode_health(health)))
    body = b"".join(parts)
    if len(body) > WIRE_LIMIT:
        raise ValueError("quality batch exceeds WIRE_LIMIT")
    return body


def encode_enroll_request(token: str, agent_version: str, boot_id: str, name: str) -> bytes:
    return b"".join(
        [
            _f_str(1, token),
            _f_str(2, agent_version),
            _f_uint(3, VERSION),
            _f_str(4, boot_id),
            _f_str(5, name),
        ]
    )


def decode_enroll_response(data: bytes) -> dict:
    m = _field_map(data)
    return {
        "gateway_id": _first_str(m, 1),
        "agent_token": _first_str(m, 2),
        "protocol_version": _first_int(m, 3),
    }


def decode_quality_ack(data: bytes) -> dict:
    m = _field_map(data)
    return {
        "gateway_id": _first_str(m, 1),
        "stream_id": _first_str(m, 2),
        "sequence": _first_int(m, 3),
        "quality_protocol_version": _first_int(m, 4),
        "license_filtered": _first_int(m, 5),
    }


def encode_config_ack(ack: dict) -> bytes:
    parts = [
        _f_str(1, ack.get("config_epoch", "")),
        _f_uint(2, ack.get("revision", 0)),
        _f_str(3, ack.get("hash", "")),
        _f_str(4, ack.get("status", "")),
        b"".join(_f_str(5, reason) for reason in ack.get("reasons", [])),
    ]
    if ack.get("effective") is not None:
        parts.append(_f_msg(6, encode_settings(ack["effective"])))
    return b"".join(parts)


def encode_config_sync_request(
    gateway_id: str,
    stream_id: str,
    capabilities: list[str],
    ack: dict,
    locked_fields: list[str],
) -> bytes:
    body = b"".join(
        [
            _f_str(1, gateway_id),
            _f_str(2, stream_id),
            _f_uint(3, VERSION),
            b"".join(_f_str(4, cap) for cap in capabilities),
            _f_msg(5, encode_config_ack(ack)),
            b"".join(_f_str(6, field) for field in locked_fields),
        ]
    )
    if len(body) > CONFIG_LIMIT:
        raise ValueError("config sync request exceeds CONFIG_LIMIT")
    return body


def decode_config_sync_response(data: bytes) -> dict:
    m = _field_map(data)
    response = {
        "gateway_id": _first_str(m, 1),
        "stream_id": _first_str(m, 2),
        "quality_protocol_version": _first_int(m, 3),
        "snapshot": None,
        "grant": None,
    }
    snapshot = _first_msg(m, 4)
    if snapshot is not None:
        sm = _field_map(snapshot)
        desired = _first_msg(sm, 4)
        response["snapshot"] = {
            "config_epoch": _first_str(sm, 1),
            "revision": _first_int(sm, 2),
            "hash": _first_str(sm, 3),
            "desired": decode_settings(desired) if desired is not None else None,
        }
    grant = _first_msg(m, 5)
    if grant is not None:
        gm = _field_map(grant)
        response["grant"] = {
            "grant_id": _first_str(gm, 1),
            "generation": _first_int(gm, 2),
            "ttl_ms": _first_int(gm, 3),
            "allowed_features": _all_str(gm, 4),
            "revision": _first_int(gm, 5),
        }
    return response


def decode_observation(data: bytes) -> dict:
    m = _field_map(data)
    metrics_bytes = _first_msg(m, 8)
    metrics = None
    if metrics_bytes is not None:
        mm = _field_map(metrics_bytes)
        histogram = []
        for wire, value in mm.get(9, []):
            if wire == 2:
                raw = bytes(value)
                offset = 0
                while offset < len(raw):
                    parsed, offset = _read_varint(raw, offset)
                    histogram.append(parsed)
            elif wire == 0:
                histogram.append(int(value))
        metrics = {
            "attempts": _first_int(mm, 1),
            "successes": _first_int(mm, 2),
            "timeouts": _first_int(mm, 3),
            "latency_sum_us": _first_int(mm, 4),
            "latency_count": _first_int(mm, 5),
            "latency_min_us": _first_int(mm, 6),
            "latency_max_us": _first_int(mm, 7),
            "histogram_schema": _first_int(mm, 8),
            "histogram": histogram,
            "jitter_sum_us": _first_int(mm, 10),
            "jitter_count": _first_int(mm, 11),
            "eligible": _first_int(mm, 12),
            "observed": _first_int(mm, 13),
            "excluded": _first_int(mm, 14),
            "dropped": _first_int(mm, 15),
        }
    detail = None
    for field, kind in (
        (10, "active"),
        (11, "tcp"),
        (12, "dns"),
        (13, "interface"),
        (14, "coverage"),
        (15, "attribution"),
    ):
        payload = _first_msg(m, field)
        if payload is not None:
            detail = (kind, payload)
            break
    return {
        "observed_at_ms": _first_int(m, 1),
        "path": _first_str(m, 2),
        "family": _first_str(m, 3),
        "client_id": _first_str(m, 4),
        "quality_flow_id": _first_str(m, 5),
        "config_revision": _first_int(m, 6),
        "grant_id": _first_str(m, 7),
        "metrics": metrics,
        "detail": detail,
    }


def decode_quality_batch(data: bytes) -> dict:
    m = _field_map(data)
    health_bytes = _first_msg(m, 8)
    health = None
    if health_bytes is not None:
        hm = _field_map(health_bytes)
        health = {
            "dropped_windows": _first_int(hm, 1),
            "reasons": _all_str(hm, 2),
        }
    observations = [
        decode_observation(bytes(value))
        for wire, value in m.get(7, [])
        if wire == 2
    ]
    return {
        "gateway_id": _first_str(m, 1),
        "boot_id": _first_str(m, 2),
        "stream_id": _first_str(m, 3),
        "sequence": _first_int(m, 4),
        "quality_protocol_version": _first_int(m, 5),
        "sent_at_unix_ms": _first_int(m, 6),
        "observations": observations,
        "health": health,
    }


class LatencyRecorder:
    def __init__(self) -> None:
        self.values: list[float] = []

    def add(self, ms: float) -> None:
        self.values.append(ms)

    def summary(self) -> dict:
        return latency_summary(self.values)


def loopback_request(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes, float]:
    started = time.perf_counter()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        merged = {"Connection": "close"}
        if headers:
            merged.update(headers)
        conn.request(method, path, body=body, headers=merged)
        response = conn.getresponse()
        data = response.read()
        response_headers = {key.lower(): value for key, value in response.getheaders()}
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return response.status, response_headers, data, elapsed_ms
    finally:
        conn.close()


class _GateHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = self.server
        assert isinstance(server, _GateServer)
        gate = server.gate
        client = self.request
        if not gate.enter_connection(client):
            return
        upstream = None
        sockets: list[socket.socket] = []
        try:
            upstream = socket.create_connection(("127.0.0.1", gate.upstream_port), timeout=1.5)
            gate.register_socket(upstream)
            sockets = [client, upstream]
            while True:
                if gate.offline:
                    return
                readable, _, _ = select.select(sockets, [], [], 0.2)
                if not readable:
                    continue
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    target = upstream if source is client else client
                    target.sendall(data)
        except OSError:
            return
        finally:
            gate.leave_connection(client)
            if upstream is not None:
                gate.unregister_socket(upstream)
                try:
                    upstream.close()
                except OSError:
                    pass


class _GateServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    gate: "LoopbackGate"

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[_GateHandler],
        gate: "LoopbackGate",
    ) -> None:
        super().__init__(server_address, handler)
        self.gate = gate


class LoopbackGate:
    """Loopback TCP proxy whose listener stays up; offline access is reset."""

    def __init__(self, upstream_port: int) -> None:
        self.upstream_port = upstream_port
        self.offline = False
        self._lock = threading.Lock()
        self._sockets: set[socket.socket] = set()
        self._server = _GateServer(("127.0.0.1", 0), _GateHandler, self)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="quality-soak-gate",
            daemon=True,
        )
        self._thread.start()

    def enter_connection(self, client: socket.socket) -> bool:
        if self.offline:
            try:
                client.close()
            except OSError:
                pass
            return False
        self.register_socket(client)
        if self.offline:
            self.unregister_socket(client)
            try:
                client.close()
            except OSError:
                pass
            return False
        return True

    def register_socket(self, sock: socket.socket) -> None:
        with self._lock:
            self._sockets.add(sock)

    def unregister_socket(self, sock: socket.socket) -> None:
        with self._lock:
            self._sockets.discard(sock)

    def leave_connection(self, sock: socket.socket) -> None:
        self.unregister_socket(sock)
        try:
            sock.close()
        except OSError:
            pass

    def set_offline(self, offline: bool) -> None:
        self.offline = offline
        if offline:
            with self._lock:
                sockets = list(self._sockets)
                self._sockets.clear()
            for sock in sockets:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass

    def close(self) -> None:
        self.set_offline(True)
        try:
            self._server.shutdown()
            self._server.server_close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class CollectorManager:
    def __init__(self, args: argparse.Namespace, workdir: Path) -> None:
        self.args = args
        self.workdir = workdir
        self.binary = Path(args.collector).resolve()
        self.public_port = free_loopback_port()
        self.internal_port = free_loopback_port()
        self.enrollment_token = random_hex(16)
        self.db_path = workdir / "netqmon.db"
        self.quality_db = workdir / "quality.sqlite3"
        self.log_path = workdir / "collector.log"
        self.process: subprocess.Popen | None = None
        self._log_handle = None
        self.starts: list[dict] = []

    def env(self) -> dict[str, str]:
        env = os.environ.copy()
        for key in list(env):
            upper = key.upper()
            if upper.startswith("NETQMON_"):
                env.pop(key, None)
            if upper in {
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "NO_PROXY",
            }:
                env.pop(key, None)
        loopback_dead = "http://127.0.0.1:1"
        work = str(self.workdir)
        env.update(
            {
                "NETQMON_UI_ADDR": "off",
                "NETQMON_STORAGE_BACKEND": "local",
                "NETQMON_DPI_ENABLED": "false",
                "NETQMON_FLOW_SAMPLE_MATCHING_ENABLED": "false",
                "NETQMON_COLLECTOR_PUBLIC_ADDR": f"127.0.0.1:{self.public_port}",
                "NETQMON_COLLECTOR_INTERNAL_ADDR": f"127.0.0.1:{self.internal_port}",
                "NETQMON_COLLECTOR_ENROLLMENT_TOKEN": self.enrollment_token,
                "NETQMON_COLLECTOR_DATABASE_PATH": str(self.db_path),
                "NETQMON_COLLECTOR_POLICY_DB_PATH": str(self.workdir / "policies.db"),
                "NETQMON_QUALITY_DB_PATH": str(self.quality_db),
                "NETQMON_COLLECTOR_GEO_DIR": str(self.workdir / "geo"),
                "NETQMON_COLLECTOR_MAC_DATASET_PATH": str(self.workdir / "mac-prefixes.json"),
                "NETQMON_COLLECTOR_MAC_DATASET_SOURCE_URL": loopback_dead,
                "NETQMON_GEO_CITY_URL": loopback_dead + "/city",
                "NETQMON_GEO_ASN_URL": loopback_dead + "/asn",
                "NETQMON_CLOUD_API_URL": loopback_dead,
                "NETQMON_LICENSE_STATE_PATH": str(self.workdir / "license.json"),
                "NETQMON_CLASSIFIER_SOCKET": str(self.workdir / "classifierd.sock"),
                "NETQMON_ICON_CACHE_PATH": str(self.workdir / "icons.sqlite3"),
                "NO_PROXY": "127.0.0.1,localhost",
                "no_proxy": "127.0.0.1,localhost",
                "RUST_LOG": os.environ.get("NETQMON_SOAK_RUST_LOG", "info"),
            }
        )
        return env

    def start(self, reason: str, elapsed: float | None = None) -> None:
        if self.process is not None and self.process.poll() is None:
            raise RuntimeError("collector already running")
        self._log_handle = open(self.log_path, "ab", buffering=0)
        started = time.monotonic()
        self.process = subprocess.Popen(
            [str(self.binary)],
            cwd=str(self.workdir),
            env=self.env(),
            stdin=subprocess.DEVNULL,
            stdout=self._log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        deadline = started + self.args.startup_timeout
        last_error = "listener did not answer /health"
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"collector exited during startup with code {self.process.returncode}\n"
                    + self.log_tail()
                )
            try:
                status, _, _, _ = loopback_request(
                    self.public_port, "GET", "/health", timeout=0.5
                )
                status2, _, _, _ = loopback_request(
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

    def stop(self, reason: str, elapsed: float | None = None) -> dict:
        if self.process is None:
            return {"reason": reason, "stopped": True, "already_stopped": True}
        process = self.process
        started = time.monotonic()
        forced = False
        if process.poll() is None:
            try:
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=self.args.shutdown_timeout)
            except subprocess.TimeoutExpired:
                forced = True
                process.kill()
                process.wait(timeout=5.0)
        stopped = time.monotonic() - started
        code = process.returncode
        self.process = None
        if self._log_handle is not None:
            try:
                self._log_handle.close()
            except OSError:
                pass
            self._log_handle = None
        record = {
            "reason": reason,
            "elapsed_s": round(elapsed, 3) if elapsed is not None else None,
            "graceful": not forced and code in (0, None, -signal.SIGTERM),
            "forced": forced,
            "exit_code": code,
            "shutdown_seconds": round(stopped, 3),
        }
        return record

    def kill(self) -> None:
        if self.process is not None and self.process.poll() is None:
            try:
                self.process.kill()
                self.process.wait(timeout=5.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        self.process = None
        if self._log_handle is not None:
            try:
                self._log_handle.close()
            except OSError:
                pass
            self._log_handle = None

    def alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def log_tail(self, limit: int = 6000) -> str:
        try:
            data = self.log_path.read_bytes()
        except OSError:
            return "(collector log unavailable)"
        text = data[-limit:].decode("utf-8", "replace")
        return text.strip() or "(collector log empty)"

    def log_contains_panic(self) -> bool:
        try:
            return b"panicked at" in self.log_path.read_bytes()
        except OSError:
            return False


class InternalApi:
    def __init__(
        self,
        port: int,
        auth_recorder: LatencyRecorder,
        quality_recorder: LatencyRecorder,
        username: str,
        password: str,
    ) -> None:
        self.port = port
        self.auth_recorder = auth_recorder
        self.quality_recorder = quality_recorder
        self.username = username
        self.password = password
        self.token: str | None = None

    def authenticate(self) -> None:
        body = json.dumps({"username": self.username, "password": self.password}).encode()
        headers = {"Content-Type": "application/json"}
        status, _, data, ms = loopback_request(
            self.port, "POST", "/internal/auth/setup", body, headers, timeout=5.0
        )
        self.auth_recorder.add(ms)
        if status == 200:
            payload = json.loads(data)
            self.token = payload["data"]["session_token"]
            return
        if status == 409:
            self.login()
            return
        raise RuntimeError(f"internal auth setup failed: HTTP {status} {data[:300]!r}")

    def login(self) -> None:
        body = json.dumps({"username": self.username, "password": self.password}).encode()
        headers = {"Content-Type": "application/json"}
        status, _, data, ms = loopback_request(
            self.port, "POST", "/internal/auth/login", body, headers, timeout=5.0
        )
        self.auth_recorder.add(ms)
        if status != 200:
            raise RuntimeError(f"internal auth login failed: HTTP {status} {data[:300]!r}")
        self.token = json.loads(data)["data"]["session_token"]

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict | None = None,
        timeout: float = 8.0,
        retry_auth: bool = True,
    ) -> tuple[int, dict[str, str], bytes, float]:
        if self.token is None:
            self.authenticate()
        merged = {"Authorization": f"Bearer {self.token}"}
        if headers:
            merged.update(headers)
        status, response_headers, data, ms = loopback_request(
            self.port, method, path, body, merged, timeout=timeout
        )
        if path.startswith("/internal/quality/") and status == 200:
            self.quality_recorder.add(ms)
        if status == 401 and retry_auth:
            self.login()
            merged["Authorization"] = f"Bearer {self.token}"
            status, response_headers, data, ms = loopback_request(
                self.port, method, path, body, merged, timeout=timeout
            )
            if path.startswith("/internal/quality/") and status == 200:
                self.quality_recorder.add(ms)
        return status, response_headers, data, ms

    def get_json(self, path: str, expect_status: int = 200) -> dict:
        status, _, data, _ = self.request("GET", path)
        if status != expect_status:
            raise RuntimeError(f"GET {path} expected HTTP {expect_status}, got {status}: {data[:300]!r}")
        return json.loads(data) if data else {}

    def quality(self, resource: str, expect_status: int = 200, query: str = "") -> dict | None:
        path = f"/internal/quality/{resource}"
        if query:
            path += "?" + query
        status, _, data, _ = self.request("GET", path)
        if status != expect_status:
            raise RuntimeError(f"GET {path} expected HTTP {expect_status}, got {status}: {data[:300]!r}")
        if expect_status != 200:
            return None
        payload = json.loads(data)
        if payload.get("schema_version") != 1:
            raise RuntimeError(f"unexpected quality envelope for {path}: {payload!r}")
        return payload["data"]

    def config(self) -> dict:
        return self.quality("config")

    def put_config(self, desired: dict, revision: int) -> dict:
        body = json.dumps(desired).encode()
        status, _, data, _ = self.request(
            "PUT",
            "/internal/quality/config",
            body=body,
            headers={
                "Content-Type": "application/json",
                "If-Match": str(revision),
                "X-Expected-Quality-Revision": str(revision),
            },
            timeout=8.0,
        )
        if status != 200:
            raise RuntimeError(f"PUT quality config failed: HTTP {status} {data[:300]!r}")
        payload = json.loads(data)
        if payload.get("schema_version") != 1:
            raise RuntimeError(f"unexpected config PUT envelope: {payload!r}")
        return payload["data"]


def file_sizes(quality_db: Path) -> dict:
    sizes = {}
    for name, suffix in (("db_bytes", ""), ("wal_bytes", "-wal"), ("shm_bytes", "-shm")):
        try:
            sizes[name] = os.stat(str(quality_db) + suffix).st_size
        except FileNotFoundError:
            sizes[name] = 0
    sizes["total_bytes"] = sizes["db_bytes"] + sizes["wal_bytes"] + sizes["shm_bytes"]
    return sizes


class StorageMonitor:
    def __init__(self, quality_db: Path) -> None:
        self.quality_db = quality_db
        self.samples: list[dict] = []
        self.peak: dict | None = None
        self.thresholds_crossed: list[dict] = []

    def sample(self, elapsed: float) -> dict:
        sizes = file_sizes(self.quality_db)
        entry = {"elapsed_s": round(elapsed, 3), **sizes}
        self.samples.append(entry)
        if self.peak is None or entry["total_bytes"] > self.peak["total_bytes"]:
            self.peak = dict(entry)
        for name, threshold in (
            ("192MiB", SOFT_LIMIT),
            ("232MiB", DETAIL_LIMIT),
            ("248MiB", GUARD_LIMIT),
            ("256MiB", HARD_LIMIT),
        ):
            if sizes["total_bytes"] >= threshold and not any(
                item["threshold"] == name for item in self.thresholds_crossed
            ):
                self.thresholds_crossed.append(
                    {
                        "threshold": name,
                        "elapsed_s": round(elapsed, 3),
                        "total_bytes": sizes["total_bytes"],
                    }
                )
        return entry

    def report(self) -> dict:
        timeline = self.samples
        if len(timeline) > 400:
            stride = max(1, len(timeline) // 400)
            timeline = timeline[::stride]
            if timeline[-1] is not tuple(timeline[-1]):
                last = self.samples[-1]
                if timeline[-1]["elapsed_s"] != last["elapsed_s"]:
                    timeline.append(last)
        return {
            "initial": self.samples[0] if self.samples else None,
            "final": self.samples[-1] if self.samples else None,
            "peak": self.peak,
            "hard_limit_bytes": HARD_LIMIT,
            "peak_under_hard_limit": (self.peak or {}).get("total_bytes", 0) <= HARD_LIMIT,
            "thresholds_crossed": self.thresholds_crossed,
            "sample_count": len(self.samples),
            "timeline": timeline,
        }


def sqlite_connect(path: Path, timeout: float = 5.0) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=timeout)
    conn.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
    return conn


def seed_retention_rows(quality_db: Path) -> dict:
    now_ms = unix_ms()
    gateway = "soak-retention-gateway"
    old_at = (now_ms - 2 * 86400000) // 60000 * 60000
    live_at = now_ms // 60000 * 60000
    stats = json.dumps({"windows": 1, "attempts": 1, "successes": 1, "histogram": [0] * 20})
    conn = sqlite_connect(quality_db)
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        required = {
            "quality_schema_migrations",
            "quality_bucket",
            "quality_receipts",
            "quality_flow_links",
            "quality_attribution_pending",
            "quality_pending_budget",
        }
        missing = sorted(required - tables)
        if missing:
            raise RuntimeError(f"quality schema missing tables before retention seed: {missing}")
        bucket_rows = [
            (
                gateway,
                "gateway",
                0,
                10000,
                old_at // 10000 * 10000,
                "download",
                "passive_tcp",
                "ipv4",
                "wan",
                "999",
                stats,
                old_at,
                old_at,
            ),
            (
                gateway,
                "client",
                0,
                60000,
                old_at,
                "retention-expired-client",
                "passive_tcp",
                "ipv4",
                "wan",
                "999",
                stats,
                old_at,
                old_at,
            ),
            (
                gateway,
                "gateway",
                0,
                3600000,
                live_at // 3600000 * 3600000,
                "retention-live-gateway",
                "passive_tcp",
                "ipv4",
                "wan",
                "999",
                stats,
                now_ms,
                now_ms,
            ),
            (
                gateway,
                "client",
                0,
                60000,
                live_at,
                "retention-live-client",
                "passive_tcp",
                "ipv4",
                "wan",
                "999",
                stats,
                now_ms,
                now_ms,
            ),
        ]
        conn.executemany(
            "INSERT OR REPLACE INTO quality_bucket VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            bucket_rows,
        )
        old_ingested = now_ms - 2 * 86400000
        conn.execute(
            "INSERT OR REPLACE INTO quality_receipts VALUES(?,?,?,?,?,?)",
            (
                gateway,
                "e" * 32,
                (1).to_bytes(8, "big"),
                b"r" * 32,
                0,
                old_ingested,
            ),
        )
        conn.execute(
            "INSERT OR REPLACE INTO quality_flow_links VALUES(?,?,?,?,?,?,?)",
            (
                gateway,
                "f" * 32,
                "retention-expired-flow",
                b"k" * 32,
                (1).to_bytes(8, "big"),
                (1).to_bytes(8, "big"),
                old_ingested,
            ),
        )
        conn.execute(
            "INSERT OR REPLACE INTO quality_attribution_pending VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                gateway,
                "f" * 32,
                "retention-expired-flow",
                (1).to_bytes(8, "big"),
                0,
                old_ingested,
                (0).to_bytes(8, "big"),
                "retention-expired-client",
                "unattributed",
                "{}",
                128,
            ),
        )
        conn.commit()
        budget = conn.execute(
            "SELECT entries,bytes FROM quality_pending_budget WHERE singleton=1"
        ).fetchone()
    finally:
        conn.close()
    return {
        "gateway": gateway,
        "expired_bucket_ids": ["retention-expired-client"],
        "expired_gateway_bucket": {
            "dimension": "gateway",
            "width_ms": 10000,
            "at_ms": old_at // 10000 * 10000,
            "id": "download",
        },
        "live_bucket_ids": ["retention-live-gateway", "retention-live-client"],
        "expired_receipt_stream": "e" * 32,
        "expired_flow_id": "retention-expired-flow",
        "pending_budget_after_seed": {
            "entries": int(budget[0]) if budget else None,
            "bytes": int(budget[1]) if budget else None,
        },
        "seeded_at_ms": now_ms,
    }


def check_retention_state(quality_db: Path, seed: dict) -> dict:
    conn = sqlite_connect(quality_db, timeout=2.0)
    try:
        gateway = seed["gateway"]
        old = seed["expired_gateway_bucket"]
        expired = 0
        expired += conn.execute(
            "SELECT COUNT(*) FROM quality_bucket WHERE gateway_id=? AND id=? AND width_ms=60000",
            (gateway, "retention-expired-client"),
        ).fetchone()[0]
        expired += conn.execute(
            "SELECT COUNT(*) FROM quality_bucket WHERE gateway_id=? AND dimension=? AND width_ms=? AND at_ms=? AND id=?",
            (
                gateway,
                old["dimension"],
                old["width_ms"],
                old["at_ms"],
                old["id"],
            ),
        ).fetchone()[0]
        expired += conn.execute(
            "SELECT COUNT(*) FROM quality_receipts WHERE gateway_id=? AND stream_id=?",
            (gateway, seed["expired_receipt_stream"]),
        ).fetchone()[0]
        expired += conn.execute(
            "SELECT COUNT(*) FROM quality_flow_links WHERE gateway_id=? AND quality_flow_id=?",
            (gateway, seed["expired_flow_id"]),
        ).fetchone()[0]
        expired += conn.execute(
            "SELECT COUNT(*) FROM quality_attribution_pending WHERE gateway_id=? AND quality_flow_id=?",
            (gateway, seed["expired_flow_id"]),
        ).fetchone()[0]
        live_ids = [
            row[0]
            for row in conn.execute(
                "SELECT id FROM quality_bucket WHERE gateway_id=? AND id IN (?,?)",
                (gateway, *seed["live_bucket_ids"]),
            )
        ]
        budget = conn.execute(
            "SELECT entries,bytes FROM quality_pending_budget WHERE singleton=1"
        ).fetchone()
        return {
            "remaining_expired": int(expired),
            "live_ids_present": sorted(live_ids),
            "live_present": sorted(live_ids) == sorted(seed["live_bucket_ids"]),
            "pending_budget": {
                "entries": int(budget[0]) if budget else None,
                "bytes": int(budget[1]) if budget else None,
            },
        }
    finally:
        conn.close()


def inspect_quality_db(quality_db: Path, gateway_id: str) -> dict:
    conn = sqlite_connect(quality_db, timeout=5.0)
    try:
        quick = conn.execute("PRAGMA quick_check").fetchone()
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()
        auto_vacuum = conn.execute("PRAGMA auto_vacuum").fetchone()
        page_size = conn.execute("PRAGMA page_size").fetchone()
        page_count = conn.execute("PRAGMA page_count").fetchone()
        freelist = conn.execute("PRAGMA freelist_count").fetchone()
        tables = [
            "quality_streams",
            "quality_receipts",
            "quality_bucket",
            "quality_config_desired",
            "quality_config_ack",
            "quality_config_audit",
            "quality_flow_links",
            "quality_attribution_pending",
        ]
        counts = {}
        for table in tables:
            try:
                counts[table] = int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            except sqlite3.Error:
                counts[table] = None
        streams = []
        for row in conn.execute(
            "SELECT stream_id,highwater,ingested_at FROM quality_streams WHERE gateway_id=? ORDER BY stream_id",
            (gateway_id,),
        ):
            try:
                highwater = int.from_bytes(row[1], "big")
            except Exception:
                highwater = None
            streams.append(
                {
                    "stream_id": row[0],
                    "highwater": highwater,
                    "ingested_at_ms": int(row[2]),
                }
            )
        dimensions = {}
        for dimension, count in conn.execute(
            "SELECT dimension,COUNT(*) FROM quality_bucket WHERE gateway_id=? GROUP BY dimension ORDER BY dimension",
            (gateway_id,),
        ):
            dimensions[dimension] = int(count)
        desired = conn.execute(
            "SELECT epoch,revision FROM quality_config_desired WHERE gateway=?",
            (gateway_id,),
        ).fetchone()
        ack = conn.execute(
            "SELECT seen FROM quality_config_ack WHERE gateway=?",
            (gateway_id,),
        ).fetchone()
        return {
            "quick_check": quick[0] if quick else None,
            "journal_mode": journal_mode[0].lower() if journal_mode else None,
            "auto_vacuum": int(auto_vacuum[0]) if auto_vacuum else None,
            "page_size": int(page_size[0]) if page_size else None,
            "page_count": int(page_count[0]) if page_count else None,
            "freelist_count": int(freelist[0]) if freelist else None,
            "table_counts": counts,
            "streams": streams,
            "bucket_dimensions": dimensions,
            "config_desired": (
                {"epoch": desired[0], "revision": int(desired[1])} if desired else None
            ),
            "config_ack_seen_ms": int(ack[0]) if ack else None,
        }
    finally:
        conn.close()


@dataclasses.dataclass
class PendingBatch:
    sequence: int
    body: bytes
    observations: int
    created_elapsed: float
    generated_during_outage: bool = False
    replayed_duplicate: bool = False


class SyntheticAgent:
    def __init__(
        self,
        args: argparse.Namespace,
        collector: CollectorManager,
        gate: LoopbackGate,
        gateway_id: str,
        agent_token: str,
        ingest_success: LatencyRecorder,
        ingest_all: LatencyRecorder,
        config_success: LatencyRecorder,
        config_all: LatencyRecorder,
        events: list[dict],
        failures: list[str],
    ) -> None:
        self.args = args
        self.collector = collector
        self.gate = gate
        self.gateway_id = gateway_id
        self.agent_token = agent_token
        self.ingest_success = ingest_success
        self.ingest_all = ingest_all
        self.config_success = config_success
        self.config_all = config_all
        self.events = events
        self.failures = failures
        self.agent_version = "quality-soak/1.0"
        self.streams: list[dict] = []
        self.stream: dict | None = None
        self.pending: collections.deque[PendingBatch] = collections.deque()
        self.pending_bytes = 0
        self.max_pending_batches = 0
        self.max_pending_bytes = 0
        self.regenerate_stream(0.0)
        self.snapshot: dict | None = None
        self.grant: dict | None = None
        self.local_base = default_settings()
        self.local_locks: set[str] = set()
        self.applied = self._effective_config()
        self.applied_revision = 0
        self.applied_grant_id = ""
        self.config_ack_pending = False
        self.config_backoff = 0.0
        self.send_backoff = 0.0
        self.next_send_elapsed = 0.0
        self.last_send_time = 0.0
        self.status_counts: dict[str, int] = collections.Counter()
        self.network_errors = 0
        self.retryable_errors = 0
        self.rate_limited = 0
        self.storage_pressure = 0
        self.queue_drops = 0
        self.dropped_windows = 0
        self.batches_generated = 0
        self.observations_generated = 0
        self.batches_accepted = 0
        self.observations_accepted = 0
        self.duplicate_batches_sent = 0
        self.outage_batches_buffered = 0
        self.outage_observations_buffered = 0
        self.outage_failed_attempts = 0
        self.in_outage = False

    def regenerate_stream(self, elapsed: float) -> None:
        if self.stream is not None:
            self.stream["ended_elapsed_s"] = round(elapsed, 3)
        self.stream = {
            "stream_id": f"{random.getrandbits(128):032x}",
            "boot_id": f"soak-boot-{random_hex(12)}",
            "sequence": 0,
            "accepted_batches": 0,
            "accepted_observations": 0,
            "created_elapsed_s": round(elapsed, 3),
            "ended_elapsed_s": None,
        }
        self.streams.append(self.stream)

    def _effective_config(self) -> dict:
        desired = self.snapshot["desired"] if self.snapshot else None
        effective = normalize_settings(self.local_base)
        if desired is not None:
            for field in SETTINGS_FIELDS:
                if field not in self.local_locks:
                    effective[field] = (
                        [dict(t) for t in desired["targets"]]
                        if field == "targets"
                        else desired[field]
                    )
        effective = normalize_settings(effective)
        features = (self.grant or {}).get("allowed_features", [])
        effective["passive_enabled"] = effective["passive_enabled"] and effective["enabled"]
        effective["active_enabled"] = effective["active_enabled"] and effective["enabled"]
        effective["deep_enabled"] = (
            effective["deep_enabled"]
            and effective["passive_enabled"]
            and "deep" in features
        )
        effective["retransmission_enabled"] = (
            effective["retransmission_enabled"]
            and effective["deep_enabled"]
            and "retransmission" in features
        )
        effective["congestion_enabled"] = (
            effective["congestion_enabled"]
            and effective["active_enabled"]
            and any(t["enabled"] and t["confirmed"] for t in effective["targets"])
            and "congestion" in features
        )
        return normalize_settings(effective)

    def build_ack(self) -> dict:
        self.applied = self._effective_config()
        self.applied_revision = self.snapshot["revision"] if self.snapshot else 0
        self.applied_grant_id = (self.grant or {}).get("grant_id", "")
        desired = self.snapshot["desired"] if self.snapshot else None
        reasons: list[str] = []
        if self.snapshot is None:
            status = "pending"
        elif self.applied == normalize_settings(desired):
            status = "applied"
        else:
            if desired and (
                desired["deep_enabled"]
                or desired["retransmission_enabled"]
                or desired["congestion_enabled"]
            ) and not self.grant:
                reasons.append("license_expired")
            if not reasons:
                reasons.append("local_limit")
            status = "partial"
        return {
            "config_epoch": self.snapshot["config_epoch"] if self.snapshot else "",
            "revision": self.applied_revision,
            "hash": self.snapshot["hash"] if self.snapshot else "",
            "status": status,
            "reasons": reasons,
            "effective": self.applied,
        }

    def perform_config_sync(self, elapsed: float) -> bool:
        ack = self.build_ack()
        body = encode_config_sync_request(
            self.gateway_id,
            self.stream["stream_id"],
            ["icmp", "tcp", "dns", "https", "netlink"],
            ack,
            sorted(self.local_locks),
        )
        token = self.agent_token
        started = time.perf_counter()
        try:
            status, headers, data, ms = loopback_request(
                self.gate.port,
                "POST",
                "/v1/agent/quality/config/sync",
                body=body,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": MIME,
                },
                timeout=self.args.http_timeout,
            )
            self.config_all.add(ms)
        except OSError as exc:
            self.config_all.add((time.perf_counter() - started) * 1000.0)
            self.network_errors += 1
            self.events.append(
                {
                    "elapsed_s": round(elapsed, 3),
                    "event": "config_sync_network_error",
                    "detail": type(exc).__name__,
                }
            )
            self.config_backoff = min(5.0, max(0.3, self.config_backoff * 2 or 0.3))
            return False
        if status == 200:
            content_type = headers.get("content-type", "")
            if not content_type.startswith(MIME):
                self.failures.append(
                    f"config sync response content-type {content_type!r} is not {MIME}"
                )
                return False
            try:
                response = decode_config_sync_response(data)
            except Exception as exc:
                self.failures.append(f"config sync response decode failed: {exc}")
                return False
            if (
                response["gateway_id"] != self.gateway_id
                or response["stream_id"] != self.stream["stream_id"]
                or response["quality_protocol_version"] != VERSION
            ):
                self.failures.append(f"config sync response identity mismatch: {response!r}")
                return False
            snapshot = response["snapshot"]
            if snapshot is None or snapshot["desired"] is None:
                self.failures.append("config sync response missing snapshot.desired")
                return False
            if not snapshot["config_epoch"]:
                self.failures.append("config sync response missing config_epoch")
                return False
            computed = settings_hash(snapshot["desired"])
            if computed != snapshot["hash"]:
                self.failures.append(
                    f"config sync snapshot hash mismatch: computed {computed}, received {snapshot['hash']}"
                )
                return False
            previous = self.snapshot
            changed = (
                previous is None
                or previous["config_epoch"] != snapshot["config_epoch"]
                or previous["revision"] != snapshot["revision"]
                or previous["hash"] != snapshot["hash"]
            )
            if previous is not None and previous["config_epoch"] == snapshot["config_epoch"]:
                if snapshot["revision"] < previous["revision"]:
                    self.failures.append("config snapshot revision moved backwards")
                    return False
            grant = response["grant"]
            if grant is not None:
                if grant["revision"] != snapshot["revision"] or grant["ttl_ms"] > 300000:
                    self.failures.append(f"config sync response carried invalid grant: {grant!r}")
                    return False
            self.snapshot = snapshot
            self.grant = grant
            self.config_success.add(ms)
            self.config_backoff = 0.0
            self.config_ack_pending = changed
            if changed:
                self.build_ack()
                self.events.append(
                    {
                        "elapsed_s": round(elapsed, 3),
                        "event": "config_snapshot_received",
                        "revision": snapshot["revision"],
                        "desired_hash": snapshot["hash"],
                    }
                )
            return True
        self.config_all.add(0.0)
        self.status_counts[str(status)] += 1
        if status in (429, 503):
            self.retryable_errors += 1
            if status == 429:
                self.rate_limited += 1
            if status == 503:
                self.storage_pressure += 1
            self.config_backoff = min(5.0, max(0.3, self.config_backoff * 2 or 0.3))
            return False
        self.failures.append(
            f"config sync failed: HTTP {status} {data[:300]!r}"
        )
        return False

    @staticmethod
    def _latency_histogram(latency_us: int) -> list[int]:
        histogram = [0] * 20
        index = sum(1 for bound in LATENCY_BOUNDS_US if bound < latency_us)
        histogram[index] = 1
        return histogram

    @classmethod
    def _latency_metrics(cls, latency_us: int | None, eligible: int = 1, observed: int = 1) -> dict:
        if latency_us is None:
            return {
                "attempts": 1,
                "successes": 0,
                "timeouts": 1,
                "eligible": eligible,
                "observed": observed,
            }
        return {
            "attempts": 1,
            "successes": 1,
            "timeouts": 0,
            "latency_sum_us": latency_us,
            "latency_count": 1,
            "latency_min_us": latency_us,
            "latency_max_us": latency_us,
            "histogram_schema": 1,
            "histogram": cls._latency_histogram(latency_us),
            "eligible": eligible,
            "observed": observed,
        }

    def generate_tick_observations(self, now_ms: int, tick_index: int) -> list[dict]:
        settings = self.applied
        revision = self.applied_revision
        grant_id = self.applied_grant_id
        observations: list[dict] = []
        clients = self.args.clients
        kinds = ("ipv4", "ipv6")
        for index in range(clients):
            client_id = f"soak-client-{index:04d}"
            family = kinds[index % 2]
            direction = "download" if index % 2 == 0 else "upload"
            latency = 800 + ((tick_index * 7919 + index * 3571) % 14000)
            tcp_metrics = self._latency_metrics(latency)
            observations.append(
                {
                    "observed_at_ms": now_ms,
                    "path": "wan",
                    "family": family,
                    "client_id": client_id,
                    "quality_flow_id": "",
                    "config_revision": revision,
                    "grant_id": grant_id,
                    "metrics": tcp_metrics,
                    "detail": "tcp",
                    "tcp": {
                        "syn_retries": 1 if index % 11 == 0 else 0,
                        "resets": 1 if index % 17 == 0 else 0,
                        "incomplete": 1 if index % 23 == 0 else 0,
                        "direction": direction,
                        "deep": False,
                    },
                }
            )
            dns_latency = 300 + ((tick_index * 1237 + index * 577) % 2200)
            observations.append(
                {
                    "observed_at_ms": now_ms,
                    "path": "wan",
                    "family": family,
                    "client_id": client_id,
                    "quality_flow_id": "",
                    "config_revision": revision,
                    "grant_id": grant_id,
                    "metrics": self._latency_metrics(dns_latency),
                    "detail": "dns",
                    "dns": {
                        "scope": "client",
                        "rcode": 3 if index % 29 == 0 else 0,
                    },
                }
            )
        observations.append(
            {
                "observed_at_ms": now_ms,
                "path": "wan",
                "family": "",
                "client_id": "",
                "quality_flow_id": "",
                "config_revision": revision,
                "grant_id": grant_id,
                "metrics": {"observed": 1, "eligible": 1},
                "detail": "interface",
                "interface": {
                    "ifindex": 2,
                    "generation": 1,
                    "rx_bps": 1_000_000 + (tick_index % 97) * 10_000,
                    "tx_bps": 200_000 + (tick_index % 53) * 5_000,
                    "drops": 0,
                    "errors": 0,
                    "backlog_bytes": 1024,
                    "qlen": 2,
                    "qdisc_drops": 0,
                    "kind": "ether",
                    "handle": 1,
                    "parent": 0,
                },
            }
        )
        observations.append(
            {
                "observed_at_ms": now_ms,
                "path": "",
                "family": "",
                "client_id": "",
                "quality_flow_id": "",
                "config_revision": revision,
                "grant_id": grant_id,
                "metrics": {"observed": 1, "eligible": 1},
                "detail": "coverage",
                "coverage": {"reasons": ["soak_interval"]},
            }
        )
        if settings["enabled"] and settings["active_enabled"]:
            for target in settings["targets"]:
                if not (target["enabled"] and target["confirmed"]):
                    continue
                timeout = (tick_index % 47) == 46
                latency = 1500 + ((tick_index * 2143) % 18000)
                metrics = self._latency_metrics(None if timeout else latency)
                observations.append(
                    {
                        "observed_at_ms": now_ms,
                        "path": target["path"] or "wan",
                        "family": target["family"],
                        "client_id": "",
                        "quality_flow_id": "",
                        "config_revision": revision,
                        "grant_id": grant_id,
                        "metrics": metrics,
                        "detail": "active",
                        "active": {
                            "target_id": target["id"],
                            "method": target["method"],
                            "outcome": "timeout" if timeout else "success",
                            "connect_us": None if timeout else latency,
                            "total_us": None if timeout else latency,
                            "address": "127.0.0.1",
                        },
                    }
                )
        return observations

    def enqueue_observations(self, observations: list[dict], elapsed: float) -> None:
        if not observations:
            return
        now_ms = unix_ms()
        index = 0
        while index < len(observations):
            chunk = observations[index : index + 512]
            while True:
                self.stream["sequence"] += 1
                sequence = self.stream["sequence"]
                body = encode_quality_batch(
                    self.gateway_id,
                    self.stream["boot_id"],
                    self.stream["stream_id"],
                    sequence,
                    now_ms,
                    chunk,
                    health={"dropped_windows": self.dropped_windows, "reasons": []},
                )
                if len(body) <= WIRE_LIMIT:
                    break
                self.stream["sequence"] -= 1
                if len(chunk) == 1:
                    raise RuntimeError("single observation exceeds WIRE_LIMIT")
                chunk = chunk[: max(1, len(chunk) // 2)]
            if self.pending_bytes + len(body) > self.args.queue_max_bytes:
                self.stream["sequence"] -= 1
                self.dropped_windows += 1
                self.queue_drops += 1
                self.events.append(
                    {
                        "elapsed_s": round(elapsed, 3),
                        "event": "queue_drop",
                        "detail": f"pending bytes would exceed {self.args.queue_max_bytes}",
                    }
                )
                return
            batch = PendingBatch(
                sequence=sequence,
                body=body,
                observations=len(chunk),
                created_elapsed=elapsed,
                generated_during_outage=self.in_outage,
            )
            self.pending.append(batch)
            self.pending_bytes += len(body)
            self.batches_generated += 1
            self.observations_generated += len(chunk)
            self.max_pending_batches = max(self.max_pending_batches, len(self.pending))
            self.max_pending_bytes = max(self.max_pending_bytes, self.pending_bytes)
            if self.in_outage:
                self.outage_batches_buffered += 1
                self.outage_observations_buffered += len(chunk)
            index += len(chunk)

    def try_send_head(self, elapsed: float) -> bool:
        if not self.pending:
            return True
        batch = self.pending[0]
        started = time.perf_counter()
        try:
            status, headers, data, ms = loopback_request(
                self.gate.port,
                "POST",
                "/v1/ingest/quality",
                body=batch.body,
                headers={
                    "Authorization": f"Bearer {self.agent_token}",
                    "Content-Type": MIME,
                },
                timeout=self.args.http_timeout,
            )
            self.ingest_all.add(ms)
        except (OSError, http.client.HTTPException) as exc:
            self.ingest_all.add((time.perf_counter() - started) * 1000.0)
            self.network_errors += 1
            if self.in_outage:
                self.outage_failed_attempts += 1
            self.send_backoff = min(5.0, max(0.3, self.send_backoff * 2 or 0.3))
            self.next_send_elapsed = elapsed + self.send_backoff
            return False
        self.status_counts[str(status)] += 1
        if status == 200:
            content_type = headers.get("content-type", "")
            ack_header = headers.get("x-netqmon-quality-ack")
            if not content_type.startswith(MIME) or ack_header != "1":
                self.failures.append(
                    f"quality ingest response missing protobuf/ack headers: {content_type!r}/{ack_header!r}"
                )
                return False
            try:
                ack = decode_quality_ack(data)
            except Exception as exc:
                self.failures.append(f"quality ack decode failed: {exc}")
                return False
            if (
                ack["gateway_id"] != self.gateway_id
                or ack["stream_id"] != self.stream["stream_id"]
                or ack["sequence"] != batch.sequence
                or ack["quality_protocol_version"] != VERSION
            ):
                self.failures.append(f"quality ack mismatch for sequence {batch.sequence}: {ack!r}")
                return False
            self.ingest_success.add(ms)
            self.pending.popleft()
            self.pending_bytes -= len(batch.body)
            self.batches_accepted += 1
            self.observations_accepted += batch.observations
            self.stream["accepted_batches"] += 1
            self.stream["accepted_observations"] += batch.observations
            self.stream["last_accepted_sequence"] = batch.sequence
            self.send_backoff = 0.0
            self.last_send_time = time.monotonic()
            self.next_send_elapsed = elapsed + self.args.flush_interval
            return True
        if status == 409:
            self.failures.append(
                f"quality sequence conflict for sequence {batch.sequence}: {data[:300]!r}"
            )
            return False
        if status in (429, 503):
            self.retryable_errors += 1
            if status == 429:
                self.rate_limited += 1
            if status == 503:
                self.storage_pressure += 1
            delay = self.args.flush_interval * 2
            retry_after = headers.get("retry-after")
            if status == 503 and retry_after:
                try:
                    delay = min(float(retry_after), 2.0)
                except ValueError:
                    pass
            self.send_backoff = min(5.0, max(delay, self.send_backoff * 2 or delay))
            self.next_send_elapsed = elapsed + self.send_backoff
            return False
        self.failures.append(
            f"quality ingest failed for sequence {batch.sequence}: HTTP {status} {data[:300]!r}"
        )
        return False


PROFILE_DEFAULTS = {
    "long": {
        "duration": 24 * 3600.0,
        "sample_interval": 5.0,
        "storage_interval": 10.0,
        "progress_interval": 300.0,
        "config_interval": 30.0,
        "clients": 32,
        "outage_at": 2 * 3600.0,
        "outage_duration": 30 * 60.0,
        "config_updates": [4 * 3600.0, 8 * 3600.0, 16 * 3600.0],
        "collector_restarts": [6 * 3600.0, 18 * 3600.0],
        "agent_restarts": [12 * 3600.0],
        "retention_timeout": 30.0,
    },
    "smoke": {
        "duration": 60.0,
        "sample_interval": 1.0,
        "storage_interval": 1.0,
        "progress_interval": 5.0,
        "config_interval": 1.0,
        "clients": 6,
        "outage_at": 5.0,
        "outage_duration": 8.0,
        "config_updates": [2.0, 16.0, 28.0],
        "collector_restarts": [38.0],
        "agent_restarts": [22.0],
        "retention_timeout": 30.0,
    },
}


def resolve_timeline(args: argparse.Namespace) -> dict:
    if getattr(args, "smoke", False):
        args.profile = "smoke"
    profile = PROFILE_DEFAULTS[args.profile]
    args.duration = args.duration if args.duration is not None else profile["duration"]
    ratio = args.duration / profile["duration"] if profile["duration"] else 1.0
    args.sample_interval = (
        args.sample_interval if args.sample_interval is not None else profile["sample_interval"]
    )
    args.storage_interval = (
        args.storage_interval if args.storage_interval is not None else profile["storage_interval"]
    )
    args.progress_interval = (
        args.progress_interval if args.progress_interval is not None else profile["progress_interval"]
    )
    args.clients = args.clients if args.clients is not None else profile["clients"]
    args.config_interval = (
        args.config_interval if args.config_interval is not None else profile["config_interval"]
    )
    args.retention_timeout = (
        args.retention_timeout
        if args.retention_timeout is not None
        else profile["retention_timeout"]
    )
    args.outage = (
        args.outage if args.outage is not None else profile["outage_duration"] * ratio
    )
    args.outage_at = (
        args.outage_at if args.outage_at is not None else profile["outage_at"] * ratio
    )
    if args.config_update_at is not None:
        config_updates = parse_duration_list(args.config_update_at)
    else:
        config_updates = [value * ratio for value in profile["config_updates"]]
    if args.collector_restart_at is not None:
        collector_restarts = parse_duration_list(args.collector_restart_at)
    else:
        collector_restarts = [value * ratio for value in profile["collector_restarts"]]
    if args.agent_restart_at is not None:
        agent_restarts = parse_duration_list(args.agent_restart_at)
    else:
        agent_restarts = [value * ratio for value in profile["agent_restarts"]]
    if not 0 < args.duration:
        raise ValueError("--duration must be positive")
    if args.sample_interval <= 0:
        raise ValueError("--sample-interval must be positive")
    if args.storage_interval <= 0:
        raise ValueError("--storage-interval must be positive")
    if args.progress_interval <= 0:
        raise ValueError("--progress-interval must be positive")
    if args.config_interval is None or args.config_interval <= 0:
        raise ValueError("--config-interval must be positive")
    if args.config_timeout <= 0 or args.drain_timeout <= 0 or args.http_timeout <= 0:
        raise ValueError("timeout values must be positive")
    if not 1 <= args.clients <= 200:
        raise ValueError("--clients must be between 1 and 200")
    if len(config_updates) > 3:
        raise ValueError("at most three --config-update-at events are supported")
    for label, values in (
        ("config update", config_updates),
        ("collector restart", collector_restarts),
        ("agent restart", agent_restarts),
    ):
        for value in values:
            if value < 0 or value >= args.duration:
                raise ValueError(f"{label} time {value}s must be inside [0, duration)")
    if args.outage > 0:
        if args.outage_at < 0 or args.outage_at + args.outage > args.duration:
            raise ValueError("outage must finish inside the configured duration")
    if args.flush_interval <= 0:
        raise ValueError("--flush-interval must be positive")
    return {
        "duration": args.duration,
        "outage_at": args.outage_at,
        "outage_duration": args.outage,
        "config_updates": sorted(config_updates),
        "collector_restarts": sorted(collector_restarts),
        "agent_restarts": sorted(agent_restarts),
    }


class SoakRunner:
    def __init__(self, args: argparse.Namespace, timeline: dict) -> None:
        self.args = args
        self.timeline = timeline
        self.workdir = Path(tempfile.mkdtemp(prefix="netqmon-quality-soak-")).resolve()
        try:
            os.chmod(self.workdir, 0o700)
        except OSError:
            pass
        self.collector: CollectorManager | None = None
        self.gate: LoopbackGate | None = None
        self.agent: SyntheticAgent | None = None
        self.api: InternalApi | None = None
        self.storage: StorageMonitor | None = None
        self.failures: list[str] = []
        self.events: list[dict] = []
        self.ingest_success = LatencyRecorder()
        self.ingest_all = LatencyRecorder()
        self.config_success = LatencyRecorder()
        self.config_all = LatencyRecorder()
        self.internal_query_success = LatencyRecorder()
        self.internal_auth = LatencyRecorder()
        self.retention_seed: dict | None = None
        self.retention_result: dict | None = None
        self.retention_verified = False
        self.retention_timed_out = False
        self.retention_verified_elapsed: float | None = None
        self.config_checks: list[dict] = []
        self.pending_config_waits: list[dict] = []
        self.secrets: set[str] = set()
        self.outages: list[dict] = []
        self.collector_restarts: list[dict] = []
        self.agent_restarts: list[dict] = []
        self.outage_state: dict | None = None
        self.t0 = 0.0
        self.tick_index = 0
        self.next_sample_elapsed = 0.0
        self.next_config_elapsed = 0.0
        self.next_storage_elapsed = 0.0
        self.next_progress_elapsed = 0.0
        self.next_retention_check_elapsed = 28.0
        self.next_config_wait_poll = 0.0
        self.initial_storage: dict | None = None
        self.final_storage: dict | None = None
        self.post_shutdown_storage: dict | None = None
        self.api_checks: dict = {}
        self.final_api: dict = {}
        self.final_db: dict | None = None
        self.canary: dict = {}
        self.status_checks: list[dict] = []
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.collector_restart_count = 0

    def elapsed(self) -> float:
        if self.t0 == 0.0:
            return 0.0
        return time.monotonic() - self.t0

    def event(self, name: str, **detail: object) -> None:
        entry = {"elapsed_s": round(self.elapsed(), 3), "event": name}
        entry.update(detail)
        self.events.append(entry)

    def secret_values(self) -> set[str]:
        secrets = set(self.secrets)
        collector = getattr(self, "collector", None)
        if collector is not None:
            token = getattr(collector, "enrollment_token", None)
            if token:
                secrets.add(token)
        api = getattr(self, "api", None)
        if api is not None:
            for attr in ("password", "token"):
                secret = getattr(api, attr, None)
                if secret:
                    secrets.add(secret)
        agent = getattr(self, "agent", None)
        if agent is not None:
            token = getattr(agent, "agent_token", None)
            if token:
                secrets.add(token)
        return secrets

    def sanitize(self, text: object) -> str:
        return sanitize_text(str(text), self.secret_values())

    def sanitize_value(self, value: object) -> object:
        if isinstance(value, str):
            return self.sanitize(value)
        if isinstance(value, list):
            return [self.sanitize_value(item) for item in value]
        if isinstance(value, dict):
            return {key: self.sanitize_value(item) for key, item in value.items()}
        return value

    def record_final_api_failure(self, label: str, exc: BaseException) -> None:
        detail = self.sanitize(f"{type(exc).__name__}: {exc}")
        self.failures.append(f"final {label} failed: {detail}")

    def progress(self, message: str) -> None:
        print(
            f"[quality-soak] {self.elapsed():8.1f}s {message}",
            file=sys.stderr,
            flush=True,
        )

    def setup(self) -> None:
        args = self.args
        if not self.collector_binary_ok():
            raise RuntimeError(f"collector binary not found or not executable: {args.collector}")
        self.collector = CollectorManager(args, self.workdir)
        self.secrets.add(self.collector.enrollment_token)
        self.progress(f"workdir={self.workdir} collector={self.collector.binary}")
        self.collector.start("schema-bootstrap")
        init_stop = self.collector.stop("schema-bootstrap")
        self.event("collector_stopped_for_seed", graceful=init_stop.get("graceful"))
        self.retention_seed = seed_retention_rows(self.collector.quality_db)
        self.event(
            "retention_seeded",
            pending_budget_after_seed=self.retention_seed["pending_budget_after_seed"],
        )
        self.gate = LoopbackGate(self.collector.public_port)
        self.collector.start("soak")
        self.t0 = time.monotonic()
        self.storage = StorageMonitor(self.collector.quality_db)
        self.initial_storage = self.storage.sample(0.0)
        self.api = InternalApi(
            self.collector.internal_port,
            self.internal_auth,
            self.internal_query_success,
            "soak_admin",
            random_hex(16),
        )
        self.secrets.add(self.api.password)
        self.api.authenticate()
        if self.api.token:
            self.secrets.add(self.api.token)
        self.event("internal_admin_created")
        status, _, _, _ = loopback_request(
            self.collector.internal_port, "GET", "/internal/quality/status", timeout=3.0
        )
        self.api_checks["quality_unauthenticated_status"] = status
        if status != 401:
            self.failures.append(
                f"unauthenticated quality status returned HTTP {status}, expected 401"
            )
        enrollment = encode_enroll_request(
            self.collector.enrollment_token,
            "quality-soak/1.0",
            f"soak-boot-{random_hex(8)}",
            "quality-soak-gateway",
        )
        status, _, data, ms = loopback_request(
            self.gate.port,
            "POST",
            "/v1/ingest/enroll",
            body=enrollment,
            headers={"Content-Type": MIME},
            timeout=5.0,
        )
        self.ingest_all.add(ms)
        if status != 200:
            raise RuntimeError(f"agent enrollment failed: HTTP {status} {data[:300]!r}")
        enrolled = decode_enroll_response(data)
        if (
            not enrolled["gateway_id"]
            or not enrolled["agent_token"]
            or enrolled["protocol_version"] != VERSION
        ):
            raise RuntimeError(f"unexpected enrollment response: {enrolled!r}")
        self.api_checks["enrolled_protocol_version"] = enrolled["protocol_version"]
        self.event("agent_enrolled", gateway_id=enrolled["gateway_id"])
        self.secrets.add(enrolled["agent_token"])
        self.agent = SyntheticAgent(
            args,
            self.collector,
            self.gate,
            enrolled["gateway_id"],
            enrolled["agent_token"],
            self.ingest_success,
            self.ingest_all,
            self.config_success,
            self.config_all,
            self.events,
            self.failures,
        )
        if not self.agent.perform_config_sync(self.elapsed()):
            raise RuntimeError("initial config sync failed: " + "; ".join(self.failures))
        self.agent.config_ack_pending = True
        self.agent.next_send_elapsed = self.elapsed()
        time.sleep(0.02)
        if not self.agent.perform_config_sync(self.elapsed()):
            raise RuntimeError("initial config sync ACK failed: " + "; ".join(self.failures))
        config = self.api.config()
        self.api_checks["initial_config"] = {
            "revision": config["revision"],
            "ack_status": config["ack_status"],
            "reasons": config["reasons"],
        }
        if config["ack_status"] != "applied" or config["revision"] != 0:
            self.failures.append(f"initial config was not applied: {config!r}")
        status_data = self.api.quality("status")
        self.status_checks.append({"elapsed_s": round(self.elapsed(), 3), **status_data})
        if status_data["status"] != "healthy":
            self.failures.append(f"initial quality status is {status_data['status']!r}, expected healthy")
        if status_data["pro"] is not False:
            self.failures.append("expected free/basic mode (pro=false) without a real entitlement")
        self.run_canary()
        self.next_sample_elapsed = self.elapsed()
        self.next_config_elapsed = self.elapsed() + self.args.config_interval
        self.next_storage_elapsed = self.elapsed() + self.args.storage_interval
        self.next_progress_elapsed = self.elapsed() + self.args.progress_interval

    def collector_binary_ok(self) -> bool:
        candidate = Path(self.args.collector)
        return candidate.is_file() and os.access(candidate, os.X_OK)

    def run_canary(self) -> None:
        assert self.agent is not None and self.gate is not None and self.api is not None
        agent = self.agent
        now_ms = unix_ms()
        observation = {
            "observed_at_ms": now_ms,
            "path": "wan",
            "family": "ipv4",
            "client_id": "",
            "quality_flow_id": "",
            "config_revision": agent.applied_revision,
            "grant_id": agent.applied_grant_id,
            "metrics": {"observed": 1, "eligible": 1},
            "detail": "interface",
            "interface": {
                "ifindex": 777,
                "generation": 1,
                "rx_bps": 1_234_567,
                "tx_bps": 2_345_678,
                "drops": 0,
                "errors": 0,
                "backlog_bytes": 4096,
                "qlen": 3,
                "qdisc_drops": 0,
                "kind": "ether",
                "handle": 10,
                "parent": 0,
            },
        }
        agent.stream["sequence"] += 1
        sequence = agent.stream["sequence"]
        body = encode_quality_batch(
            agent.gateway_id,
            agent.stream["boot_id"],
            agent.stream["stream_id"],
            sequence,
            unix_ms(),
            [observation],
            health={"dropped_windows": 0, "reasons": []},
        )
        headers = {
            "Authorization": f"Bearer {agent.agent_token}",
            "Content-Type": MIME,
        }
        started = time.perf_counter()
        status, response_headers, data, ms = loopback_request(
            self.gate.port,
            "POST",
            "/v1/ingest/quality",
            body,
            headers,
            timeout=self.args.http_timeout,
        )
        self.ingest_all.add(ms)
        self.canary["first_status"] = status
        if status != 200:
            raise RuntimeError(f"canary ingest failed: HTTP {status} {data[:300]!r}")
        ack = decode_quality_ack(data)
        if ack["sequence"] != sequence or ack["stream_id"] != agent.stream["stream_id"]:
            raise RuntimeError(f"canary ACK mismatch: {ack!r}")
        self.ingest_success.add(ms)
        agent.stream["accepted_batches"] += 1
        agent.stream["accepted_observations"] += 1
        agent.stream["last_accepted_sequence"] = sequence
        agent.batches_generated += 1
        agent.observations_generated += 1
        agent.batches_accepted += 1
        agent.observations_accepted += 1
        canary_id = "777-1-ether-10-0"

        def bucket_stats() -> str | None:
            conn = sqlite_connect(self.collector.quality_db, timeout=2.0)
            try:
                row = conn.execute(
                    "SELECT stats FROM quality_bucket WHERE dimension='interface' AND width_ms=3600000 AND id=? ORDER BY at_ms DESC LIMIT 1",
                    (canary_id,),
                ).fetchone()
                return row[0] if row else None
            finally:
                conn.close()

        stats_before = bucket_stats()
        if stats_before is None:
            raise RuntimeError("canary bucket row was not durably recorded")
        status_dup, _, data_dup, ms_dup = loopback_request(
            self.gate.port,
            "POST",
            "/v1/ingest/quality",
            body,
            headers,
            timeout=self.args.http_timeout,
        )
        self.ingest_all.add(ms_dup)
        duplicate_ack = decode_quality_ack(data_dup) if status_dup == 200 else None
        stats_after_duplicate = bucket_stats()
        self.canary.update(
            {
                "duplicate_status": status_dup,
                "duplicate_sequence": duplicate_ack["sequence"] if duplicate_ack else None,
                "duplicate_bucket_unchanged": stats_after_duplicate == stats_before,
                "duplicate_latency_ms": round(ms_dup, 3),
            }
        )
        agent.duplicate_batches_sent += 1
        if status_dup != 200 or duplicate_ack is None or duplicate_ack["sequence"] != sequence:
            self.failures.append(
                f"canary duplicate replay was not acknowledged idempotently: HTTP {status_dup} {data_dup[:200]!r}"
            )
        if stats_after_duplicate != stats_before:
            self.failures.append("canary duplicate replay changed durable bucket stats")
        changed_observation = json.loads(json.dumps(observation))
        changed_observation["interface"]["rx_bps"] = 9_999_999
        conflict_body = encode_quality_batch(
            agent.gateway_id,
            agent.stream["boot_id"],
            agent.stream["stream_id"],
            sequence,
            unix_ms(),
            [changed_observation],
            health={"dropped_windows": 0, "reasons": []},
        )
        status_conflict, _, data_conflict, ms_conflict = loopback_request(
            self.gate.port,
            "POST",
            "/v1/ingest/quality",
            conflict_body,
            headers,
            timeout=self.args.http_timeout,
        )
        self.ingest_all.add(ms_conflict)
        stats_after_conflict = bucket_stats()
        self.canary.update(
            {
                "conflict_status": status_conflict,
                "conflict_bucket_unchanged": stats_after_conflict == stats_before,
                "conflict_latency_ms": round(ms_conflict, 3),
            }
        )
        if status_conflict != 409:
            self.failures.append(
                f"canary sequence conflict returned HTTP {status_conflict}, expected 409"
            )
        if stats_after_conflict != stats_before:
            self.failures.append("canary sequence conflict changed durable bucket stats")
        self.canary["elapsed_s"] = round(self.elapsed(), 3)
        self.event(
            "canary_duplicate_conflict",
            duplicate_status=status_dup,
            conflict_status=status_conflict,
        )

    def process_events(self, elapsed: float) -> None:
        assert self.agent is not None and self.collector is not None
        assert self.gate is not None and self.api is not None
        for event in self.event_queue:
            if event["done"] or elapsed < event["time"]:
                continue
            kind = event["kind"]
            if kind == "outage_start":
                self.gate.set_offline(True)
                self.agent.in_outage = True
                self.agent.outage_batches_buffered = 0
                self.agent.outage_observations_buffered = 0
                self.agent.outage_failed_attempts = 0
                self.outage_state = {
                    "start_elapsed_s": round(elapsed, 3),
                    "duration_target_s": round(self.timeline["outage_duration"], 3),
                    "start_sequence": self.agent.stream["sequence"],
                    "baseline_accepted_batches": self.agent.batches_accepted,
                    "baseline_observations": self.agent.observations_accepted,
                    "replay_started_elapsed_s": None,
                    "replayed_seconds": None,
                }
                self.event("outage_start", duration_s=round(self.timeline["outage_duration"], 3))
                event["done"] = True
            elif kind == "outage_end":
                self.gate.set_offline(False)
                self.agent.in_outage = False
                self.agent.send_backoff = 0.0
                self.agent.next_send_elapsed = elapsed
                if self.outage_state is not None:
                    self.outage_state["end_elapsed_s"] = round(elapsed, 3)
                    self.outage_state["buffered_batches"] = self.agent.outage_batches_buffered
                    self.outage_state["buffered_observations"] = (
                        self.agent.outage_observations_buffered
                    )
                    self.outage_state["network_failed_attempts"] = (
                        self.agent.outage_failed_attempts
                    )
                    self.outage_state["accepted_during_outage"] = (
                        self.agent.batches_accepted
                        - self.outage_state["baseline_accepted_batches"]
                    )
                    self.outage_state["replay_started_elapsed_s"] = round(elapsed, 3)
                    self.outages.append(self.outage_state)
                    self.outage_state = None
                self.event("outage_end")
                event["done"] = True
            elif kind == "config_update":
                if self.pending_config_waits or self.gate.offline:
                    continue
                stage = event["stage"]
                self.apply_config_stage(stage, elapsed)
                event["done"] = True
            elif kind == "agent_restart":
                if self.agent.pending or self.gate.offline:
                    continue
                self.restart_agent(elapsed)
                event["done"] = True
            elif kind == "collector_restart":
                if not self.retention_verified and not self.retention_timed_out:
                    continue
                self.restart_collector(elapsed)
                event["done"] = True

    def apply_config_stage(self, stage: int, elapsed: float) -> None:
        assert self.agent is not None and self.api is not None
        current = self.api.config()
        revision = int(current["revision"])
        desired = normalize_settings(current["desired"])
        effective_before = normalize_settings(
            current["effective"] if current.get("effective") is not None else desired
        )
        expected_status = "applied"
        expected_effective = None
        reasons_expected: list[str] = []
        if stage == 0:
            desired = normalize_settings(
                {
                    **desired,
                    "enabled": True,
                    "passive_enabled": True,
                    "active_enabled": True,
                    "upload_bps": 1_000_000,
                    "download_bps": 5_000_000,
                    "targets": [
                        {
                            "id": "soak-target",
                            "label": "Soak target",
                            "host": "127.0.0.1",
                            "family": "ipv4",
                            "method": "tcp",
                            "port": 9,
                            "path": "wan",
                            "interval_seconds": 10,
                            "timeout_ms": 1000,
                            "enabled": True,
                            "confirmed": True,
                        }
                    ],
                }
            )
            expected_effective = normalize_settings(desired)
            label = "enable_active_target"
        elif stage == 1:
            desired = normalize_settings(
                {
                    **desired,
                    "upload_bps": 2_000_000,
                    "download_bps": 10_000_000,
                    "targets": [
                        {**desired["targets"][0], "label": "Soak target v2"}
                    ],
                }
            )
            expected_effective = normalize_settings(desired)
            label = "update_rates_and_label"
        elif stage == 2:
            self.agent.local_base["upload_bps"] = effective_before["upload_bps"]
            self.agent.local_locks.add("upload_bps")
            desired = normalize_settings(
                {
                    **desired,
                    "active_enabled": False,
                    "upload_bps": 3_000_000,
                    "download_bps": 12_000_000,
                }
            )
            expected_status = "partial"
            reasons_expected = ["local_limit"]
            expected_effective = normalize_settings(desired)
            expected_effective["upload_bps"] = effective_before["upload_bps"]
            label = "local_lock_partial"
        else:
            raise RuntimeError(f"unsupported config update stage {stage}")
        started_ms = unix_ms()
        result = self.api.put_config(desired, revision)
        new_revision = int(result["revision"])
        if new_revision != revision + 1:
            self.failures.append(
                f"config update {label} expected revision {revision + 1}, got {new_revision}"
            )
        wait = {
            "stage": stage,
            "label": label,
            "revision_before": revision,
            "revision": new_revision,
            "expected_status": expected_status,
            "expected_effective": expected_effective,
            "expected_reasons": reasons_expected,
            "started_elapsed": elapsed,
            "deadline_elapsed": elapsed + self.args.config_timeout,
            "desired": desired,
            "started_ms": started_ms,
        }
        self.pending_config_waits.append(wait)
        self.event(
            "config_update_requested",
            stage=stage,
            label=label,
            revision=new_revision,
        )
        self.agent.next_config_elapsed = elapsed

    def check_config_waits(self, elapsed: float) -> None:
        assert self.api is not None
        if not self.pending_config_waits:
            return
        if elapsed < self.next_config_wait_poll:
            return
        self.next_config_wait_poll = elapsed + 0.2
        for wait in list(self.pending_config_waits):
            config = self.api.config()
            data = {
                "stage": wait["stage"],
                "label": wait["label"],
                "revision": int(config["revision"]),
                "ack_status": config["ack_status"],
                "reasons": config["reasons"],
                "effective": normalize_settings(config.get("effective")),
                "elapsed_s": round(elapsed, 3),
            }
            if data["revision"] != wait["revision"]:
                if elapsed >= wait["deadline_elapsed"]:
                    self.failures.append(
                        f"config update {wait['label']} revision not visible before timeout: {data!r}"
                    )
                    self.pending_config_waits.remove(wait)
                continue
            status_ok = data["ack_status"] == wait["expected_status"]
            effective_ok = data["effective"] == wait["expected_effective"]
            reasons_ok = all(r in data["reasons"] for r in wait["expected_reasons"])
            if status_ok and effective_ok and reasons_ok:
                data["latency_ms"] = round((unix_ms() - wait["started_ms"]), 3)
                data["passed"] = True
                self.config_checks.append(data)
                self.event(
                    "config_update_acked",
                    stage=wait["stage"],
                    label=wait["label"],
                    revision=wait["revision"],
                    status=data["ack_status"],
                )
                self.pending_config_waits.remove(wait)
                continue
            if elapsed >= wait["deadline_elapsed"]:
                data["passed"] = False
                self.config_checks.append(data)
                self.failures.append(
                    f"config update {wait['label']} ack mismatch/timeout: expected status={wait['expected_status']} effective={wait['expected_effective']!r} reasons={wait['expected_reasons']}, got {data!r}"
                )
                self.pending_config_waits.remove(wait)

    def restart_agent(self, elapsed: float) -> None:
        assert self.agent is not None
        agent = self.agent
        old_stream = agent.stream
        old_last = old_stream["sequence"]
        agent.regenerate_stream(elapsed)
        agent.snapshot = None
        agent.grant = None
        agent.applied = agent._effective_config()
        agent.applied_revision = 0
        agent.applied_grant_id = ""
        agent.config_ack_pending = False
        agent.next_config_elapsed = elapsed
        record = {
            "elapsed_s": round(elapsed, 3),
            "old_stream_id": old_stream["stream_id"],
            "old_last_sequence": old_last,
            "old_accepted_batches": old_stream["accepted_batches"],
            "new_stream_id": agent.stream["stream_id"],
        }
        self.agent_restarts.append(record)
        self.event("agent_restarted", **{k: v for k, v in record.items() if k != "elapsed_s"})

    def restart_collector(self, elapsed: float) -> None:
        assert self.collector is not None and self.api is not None and self.agent is not None
        assert self.gate is not None
        before = self.api.config()
        stop = self.collector.stop("scheduled_restart", elapsed)
        if stop.get("forced"):
            self.failures.append("collector required forced kill during scheduled restart")
        started = time.monotonic()
        self.collector.start("scheduled_restart", elapsed)
        restart_seconds = time.monotonic() - started
        config_after = self.api.config()
        ok = int(config_after["revision"]) == int(before["revision"]) and normalize_settings(
            config_after["desired"]
        ) == normalize_settings(before["desired"])
        if not ok:
            self.failures.append(
                f"config revision/desired did not survive collector restart: before={before!r} after={config_after!r}"
            )
        record = {
            "elapsed_s": round(elapsed, 3),
            "restart_seconds": round(restart_seconds, 3),
            "graceful_stop": stop.get("graceful"),
            "revision_before": int(before["revision"]),
            "revision_after": int(config_after["revision"]),
            "desired_persisted": ok,
            "stream_sequence_before": self.agent.stream["sequence"],
            "pending_batches_before": len(self.agent.pending),
        }
        self.collector_restarts.append(record)
        self.collector_restart_count += 1
        self.event(
            "collector_restarted",
            restart_seconds=record["restart_seconds"],
            desired_persisted=ok,
        )
        self.agent.next_config_elapsed = elapsed
        self.next_storage_elapsed = min(self.next_storage_elapsed, elapsed)

    def poll_retention(self, elapsed: float) -> None:
        assert self.collector is not None and self.retention_seed is not None
        try:
            state = check_retention_state(self.collector.quality_db, self.retention_seed)
        except sqlite3.Error:
            return
        self.retention_result = state
        budget = state["pending_budget"]
        verified = (
            state["remaining_expired"] == 0
            and state["live_present"]
            and budget.get("entries") == 0
            and budget.get("bytes") == 0
        )
        if verified:
            self.retention_verified = True
            self.retention_verified_elapsed = elapsed
            self.retention_result["verified_elapsed_s"] = round(elapsed, 3)
            self.event(
                "retention_verified",
                live_ids=state["live_ids_present"],
                pending_budget=budget,
            )

    def generate_due_ticks(self, elapsed: float) -> None:
        assert self.agent is not None
        generated = 0
        while elapsed >= self.next_sample_elapsed and generated < 4:
            if elapsed >= self.args.duration:
                break
            now_ms = unix_ms()
            observations = self.agent.generate_tick_observations(now_ms, self.tick_index)
            self.agent.enqueue_observations(observations, elapsed)
            self.tick_index += 1
            generated += 1
            step = self.args.sample_interval
            self.next_sample_elapsed += step
            if self.next_sample_elapsed < elapsed - step:
                self.next_sample_elapsed = elapsed + step

    def maybe_send(self, elapsed: float) -> None:
        assert self.agent is not None
        agent = self.agent
        if not agent.pending:
            return
        if elapsed < agent.next_send_elapsed:
            return
        wall = time.monotonic()
        if wall - agent.last_send_time < self.args.flush_interval:
            return
        before_pending = len(agent.pending)
        agent.try_send_head(elapsed)
        if len(agent.pending) != before_pending:
            self.next_config_wait_poll = min(self.next_config_wait_poll, elapsed)

    def check_outages_drained(self, elapsed: float) -> None:
        assert self.agent is not None
        for outage in self.outages:
            if outage.get("replayed_seconds") is not None:
                continue
            if self.gate is not None and self.gate.offline:
                continue
            if self.agent.pending:
                outage.setdefault("drain_started_elapsed_s", round(elapsed, 3))
                continue
            start = outage.get("replay_started_elapsed_s")
            if start is None:
                continue
            outage["replayed_seconds"] = round(elapsed - start, 3)
            outage["replayed_batches"] = (
                self.agent.batches_accepted - outage["baseline_accepted_batches"]
            )
            outage["replayed_observations"] = (
                self.agent.observations_accepted - outage.get("baseline_observations", 0)
            )
            outage["queue_empty_after_replay"] = True
            self.event(
                "outage_replay_drained",
                replayed_batches=outage["replayed_batches"],
                replayed_seconds=outage["replayed_seconds"],
            )

    def main_loop(self) -> None:
        assert self.agent is not None and self.collector is not None
        assert self.api is not None and self.storage is not None and self.gate is not None
        args = self.args
        duration = args.duration
        events: list[dict] = []
        if self.timeline["outage_duration"] > 0:
            events.append(
                {
                    "time": self.timeline["outage_at"],
                    "kind": "outage_start",
                    "done": False,
                    "orig": self.timeline["outage_at"],
                }
            )
            events.append(
                {
                    "time": self.timeline["outage_at"] + self.timeline["outage_duration"],
                    "kind": "outage_end",
                    "done": False,
                    "orig": self.timeline["outage_at"] + self.timeline["outage_duration"],
                }
            )
        for stage, when in enumerate(self.timeline["config_updates"]):
            events.append(
                {
                    "time": when,
                    "kind": "config_update",
                    "stage": stage,
                    "done": False,
                    "orig": when,
                }
            )
        for when in self.timeline["agent_restarts"]:
            events.append(
                {"time": when, "kind": "agent_restart", "done": False, "orig": when}
            )
        for when in self.timeline["collector_restarts"]:
            events.append(
                {"time": when, "kind": "collector_restart", "done": False, "orig": when}
            )
        events.sort(key=lambda e: e["time"])
        self.event_queue = events
        retention_deadline = 30.0 + args.retention_timeout
        while True:
            elapsed = self.elapsed()
            if not self.collector.alive():
                raise RuntimeError("collector exited unexpectedly\n" + self.collector.log_tail())
            required_events = any(
                not e["done"] and e["orig"] < duration for e in events
            )
            retention_waiting = (
                not self.retention_verified and not self.retention_timed_out
            )
            if elapsed >= duration and not required_events and not retention_waiting:
                break
            if elapsed >= self.next_retention_check_elapsed and not self.retention_verified:
                self.poll_retention(elapsed)
                self.next_retention_check_elapsed = elapsed + 0.5
                if self.retention_verified:
                    pass
                elif elapsed >= retention_deadline:
                    self.retention_timed_out = True
                    self.failures.append(
                        f"retention maintenance did not remove seeded expired rows within {args.retention_timeout}s after the first maintenance tick: {self.retention_result!r}"
                    )
                    self.event("retention_timeout", state=self.retention_result)
            before_done = sum(1 for e in events if e["done"])
            self.process_events(elapsed)
            after_done = sum(1 for e in events if e["done"])
            if after_done != before_done:
                continue
            if elapsed < duration:
                self.generate_due_ticks(elapsed)
                if elapsed >= self.next_config_elapsed:
                    ok = self.agent.perform_config_sync(elapsed)
                    if self.agent.config_ack_pending and ok:
                        self.next_config_elapsed = elapsed + min(0.15, args.config_interval)
                    elif ok:
                        self.next_config_elapsed = elapsed + args.config_interval
                    else:
                        self.next_config_elapsed = elapsed + max(0.3, self.agent.config_backoff)
            self.maybe_send(elapsed)
            self.check_config_waits(elapsed)
            self.check_outages_drained(elapsed)
            if elapsed >= self.next_storage_elapsed:
                self.storage.sample(elapsed)
                self.next_storage_elapsed += args.storage_interval
                if self.next_storage_elapsed <= elapsed:
                    self.next_storage_elapsed = elapsed + args.storage_interval
            if elapsed >= self.next_progress_elapsed:
                peak = self.storage.peak or {}
                self.progress(
                    f"batches accepted={self.agent.batches_accepted} pending={len(self.agent.pending)} "
                    f"db/wal/shm={peak.get('total_bytes', 0)}B storage_peak "
                    f"ingest_p95={self.ingest_success.summary()['p95_ms']}ms"
                )
                self.next_progress_elapsed += args.progress_interval
                if self.next_progress_elapsed <= elapsed:
                    self.next_progress_elapsed = elapsed + args.progress_interval
            now = self.elapsed()
            wake_times = [duration, self.next_config_elapsed]
            if now < duration:
                wake_times.append(self.next_sample_elapsed)
            if self.agent.pending:
                wake_times.append(max(now, self.agent.next_send_elapsed))
            wake_times.extend(
                [self.next_storage_elapsed, self.next_progress_elapsed]
            )
            if not self.retention_verified and not self.retention_timed_out:
                wake_times.append(self.next_retention_check_elapsed)
            if self.pending_config_waits:
                wake_times.append(self.next_config_wait_poll)
            for event in events:
                if not event["done"] and event["time"] > now:
                    wake_times.append(event["time"])
            delay = max(0.0, min(wake_times) - self.elapsed())
            time.sleep(min(max(delay, 0.005), 0.5))

    def drain(self) -> None:
        assert self.agent is not None and self.gate is not None
        duration = self.args.duration
        deadline = time.monotonic() + self.args.drain_timeout
        self.progress(
            f"draining pending batches={len(self.agent.pending)} bytes={self.agent.pending_bytes}"
        )
        while self.agent.pending and time.monotonic() < deadline:
            elapsed = self.elapsed()
            if self.agent.config_ack_pending:
                self.agent.perform_config_sync(elapsed)
            if elapsed >= self.agent.next_send_elapsed:
                wall = time.monotonic()
                if wall - self.agent.last_send_time >= self.args.flush_interval:
                    self.agent.try_send_head(elapsed)
            self.check_config_waits(elapsed)
            self.check_outages_drained(elapsed)
            time.sleep(0.02)
        if self.agent.pending:
            self.failures.append(
                f"drain timeout: {len(self.agent.pending)} batches / {self.agent.pending_bytes} bytes still pending"
            )
        else:
            elapsed = self.elapsed()
            self.check_outages_drained(elapsed)
            self.progress(
                f"drained batches accepted={self.agent.batches_accepted} max_pending_batches={self.agent.max_pending_batches}"
            )
        if self.pending_config_waits:
            for wait in list(self.pending_config_waits):
                self.pending_config_waits.remove(wait)
                self.failures.append(
                    f"config update {wait['label']} was not acknowledged before drain end"
                )

    def verify_final(self) -> None:
        assert self.agent is not None and self.api is not None and self.collector is not None
        assert self.storage is not None
        elapsed = self.elapsed()
        self.final_storage = self.storage.sample(elapsed)
        apps_status: int | None = None
        try:
            apps_status = loopback_request(
                self.collector.internal_port,
                "GET",
                "/internal/quality/applications",
                timeout=3.0,
            )[0]
        except Exception as exc:
            self.record_final_api_failure("unauthenticated quality applications", exc)
        self.api_checks["quality_unauthenticated_applications"] = apps_status
        if apps_status is not None and apps_status != 401:
            self.failures.append("unauthenticated quality applications did not return 401")
        failed_final_resources: set[str] = set()

        def fetch_final_quality(resource: str) -> dict | None:
            try:
                if resource == "config":
                    value = self.api.config()
                else:
                    value = self.api.quality(resource)
            except Exception as exc:
                failed_final_resources.add(resource)
                self.record_final_api_failure(f"quality {resource} API", exc)
                return None
            if value is None:
                return None
            if not isinstance(value, dict):
                failed_final_resources.add(resource)
                self.record_final_api_failure(
                    f"quality {resource} API",
                    RuntimeError(f"unexpected payload type {type(value).__name__}"),
                )
                return None
            return value

        status = fetch_final_quality("status")
        config = fetch_final_quality("config")
        overview = fetch_final_quality("overview")
        series = fetch_final_quality("series")
        targets = fetch_final_quality("targets")
        clients = fetch_final_quality("clients")
        interfaces = fetch_final_quality("interfaces")
        pro_status: int | None = None
        try:
            pro_status, _, _, _ = self.api.request(
                "GET", "/internal/quality/applications"
            )
        except Exception as exc:
            self.record_final_api_failure("free applications endpoint", exc)
        wrong_gateway_status: int | None = None
        try:
            wrong_gateway_status, _, _, _ = self.api.request(
                "GET", "/internal/quality/status?gateway_id=not-this-gateway"
            )
        except Exception as exc:
            self.record_final_api_failure("cross-gateway quality status", exc)

        def item_count(payload: dict | None) -> int | None:
            if payload is None:
                return None
            items = payload.get("items")
            return len(items) if isinstance(items, list) else None

        self.api_checks.update(
            {
                "final_status": status.get("status") if status is not None else None,
                "final_pro": status.get("pro") if status is not None else None,
                "final_ack_status": (
                    config.get("ack_status") if config is not None else None
                ),
                "final_reasons": config.get("reasons") if config is not None else None,
                "targets_items": item_count(targets),
                "clients_items": item_count(clients),
                "interfaces_items": item_count(interfaces),
                "series_points": (
                    len(series["points"])
                    if series is not None and isinstance(series.get("points"), list)
                    else None
                ),
                "overview_present": overview is not None,
                "applications_free_status": pro_status,
                "wrong_gateway_status": wrong_gateway_status,
            }
        )
        if status is not None and status.get("pro") is not False:
            self.failures.append("final status expected pro=false in free mode")
        elif status is None and "status" not in failed_final_resources:
            self.failures.append("final status returned no data envelope")
        if pro_status is not None and pro_status != 403:
            self.failures.append(f"free applications endpoint returned HTTP {pro_status}, expected 403")
        if wrong_gateway_status is not None and wrong_gateway_status != 403:
            self.failures.append(
                f"cross-gateway quality status returned HTTP {wrong_gateway_status}, expected 403"
            )
        if (
            "overview" not in failed_final_resources
            and "series" not in failed_final_resources
            and (overview is None or series is None)
        ):
            self.failures.append("final overview/series returned no data envelope")
        if "targets" not in failed_final_resources and (
            not targets or not targets.get("items")
        ):
            self.failures.append("final targets list is empty (active target observations missing)")
        if "clients" not in failed_final_resources and (
            not clients or not clients.get("items")
        ):
            self.failures.append("final clients list is empty (passive client observations missing)")
        if "interfaces" not in failed_final_resources and (
            not interfaces or not interfaces.get("items")
        ):
            self.failures.append("final interfaces list is empty (interface observations missing)")
        expected_ack = "partial" if len(self.timeline["config_updates"]) >= 3 else "applied"
        if config is not None:
            revision = config.get("revision")
            ack_status = config.get("ack_status")
            reasons = config.get("reasons") or []
            if revision != len(self.timeline["config_updates"]):
                self.failures.append(
                    f"final config revision {revision} != {len(self.timeline['config_updates'])}"
                )
            if ack_status != expected_ack:
                self.failures.append(
                    f"final config ack_status {ack_status!r} != expected {expected_ack!r}"
                )
            if expected_ack == "partial" and "local_limit" not in reasons:
                self.failures.append("final partial config reasons missing local_limit")
        elif "config" not in failed_final_resources:
            self.failures.append("final config returned no data envelope")
        if not self.config_checks and self.timeline["config_updates"]:
            self.failures.append("no configured config update was acknowledged")
        if status is not None:
            self.status_checks.append({"elapsed_s": round(elapsed, 3), **status})
        if self.outage_state is not None:
            self.failures.append("outage did not finish before test end")
        for outage in self.outages:
            if outage.get("accepted_during_outage", 0) != 0:
                self.failures.append("batches were accepted while outage gate was offline")
            if outage.get("buffered_batches", 0) <= 0:
                self.failures.append("outage buffered no batches to replay")
            if outage.get("replayed_seconds") is None:
                self.failures.append("outage replay did not drain")
        stop_record = self.collector.stop("final", elapsed)
        if stop_record.get("forced"):
            self.failures.append("collector required forced kill on final shutdown")
        self.event("collector_final_stop", graceful=stop_record.get("graceful"))
        self.post_shutdown_storage = file_sizes(self.collector.quality_db)
        if self.collector.log_contains_panic():
            self.failures.append("collector log contains a panic")
        self.final_db = inspect_quality_db(
            self.collector.quality_db, self.agent.gateway_id
        )
        if self.final_db["quick_check"] != "ok":
            self.failures.append(f"quality quick_check failed: {self.final_db['quick_check']!r}")
        if self.final_db["journal_mode"] != "wal":
            self.failures.append(f"quality journal_mode is {self.final_db['journal_mode']!r}, expected wal")
        if self.final_db["auto_vacuum"] != 2:
            self.failures.append(
                f"quality auto_vacuum is {self.final_db['auto_vacuum']!r}, expected 2 (INCREMENTAL)"
            )
        if self.final_db["page_size"] != 4096:
            self.failures.append(f"quality page_size is {self.final_db['page_size']!r}, expected 4096")
        db_streams = {s["stream_id"]: s for s in self.final_db["streams"]}
        for stream in self.agent.streams:
            db_stream = db_streams.get(stream["stream_id"])
            if db_stream is None:
                self.failures.append(f"stream {stream['stream_id']} missing from quality_streams")
                continue
            if db_stream["highwater"] != stream["sequence"]:
                self.failures.append(
                    f"stream {stream['stream_id']} highwater {db_stream['highwater']} != generated sequence {stream['sequence']}"
                )
            if stream["accepted_batches"] <= 0 or stream["accepted_observations"] <= 0:
                self.failures.append(f"stream {stream['stream_id']} accepted no quality batches")
        dims = self.final_db["bucket_dimensions"]
        for required in ("gateway", "client", "interface", "target"):
            if dims.get(required, 0) <= 0:
                self.failures.append(f"final quality store has no {required} bucket rows: {dims!r}")
        if not self.final_db["config_desired"]:
            self.failures.append("quality_config_desired row missing after final stop")
        if self.retention_seed is not None:
            self.retention_result = check_retention_state(
                self.collector.quality_db, self.retention_seed
            )
            if not self.retention_verified:
                self.failures.append("retention cleanup was not verified during the run")
            elif (
                self.retention_result["remaining_expired"] != 0
                or not self.retention_result["live_present"]
                or self.retention_result["pending_budget"].get("entries") != 0
                or self.retention_result["pending_budget"].get("bytes") != 0
            ):
                self.failures.append(
                    f"final retention state invalid: {self.retention_result!r}"
                )
        if self.agent.queue_drops:
            self.failures.append(f"agent queue dropped {self.agent.queue_drops} batches")
        if self.agent.storage_pressure:
            pass
        peak_total = (self.storage.peak or {}).get("total_bytes", 0)
        if peak_total > HARD_LIMIT:
            self.failures.append(
                f"quality DB+WAL+SHM peak {peak_total} exceeds hard limit {HARD_LIMIT}"
            )
        if self.agent.network_errors == 0 and self.timeline["outage_duration"] > 0:
            self.failures.append("outage was configured but no agent network failures were observed")
        if self.api_checks.get("quality_unauthenticated_status") != 401:
            self.failures.append("unauthenticated quality query did not return 401")

    def run(self) -> dict:
        try:
            self.setup()
            self.main_loop()
            self.drain()
            self.verify_final()
        except Exception as exc:
            detail = self.sanitize(f"{type(exc).__name__}: {exc}")
            self.failures.append(f"fatal: {detail}")
            self.events.append(
                {
                    "elapsed_s": round(self.elapsed(), 3),
                    "event": "fatal_error",
                    "detail": detail,
                    "traceback_tail": [
                        self.sanitize(line)
                        for line in traceback.format_exc().splitlines()[-8:]
                    ],
                }
            )
            try:
                if self.collector is not None:
                    self.collector.stop("failure", self.elapsed())
            except Exception:
                pass
        finally:
            try:
                if self.collector is not None:
                    self.collector.kill()
            except Exception:
                pass
            if self.gate is not None:
                self.gate.close()
            self.finished_at = time.time()
        return self.report()

    def ensure_agent(self) -> SyntheticAgent | None:
        return self.agent

    def report(self) -> dict:
        agent = self.agent
        storage_report = self.storage.report() if self.storage else {}
        if self.final_storage is not None:
            storage_report["final_while_running"] = self.final_storage
        if self.post_shutdown_storage is not None:
            storage_report["after_graceful_shutdown"] = self.post_shutdown_storage
        if storage_report:
            storage_report["initial"] = self.initial_storage or storage_report.get("initial")
        status = "passed" if not self.failures else "failed"
        templates = []
        if self.retention_seed is not None:
            templates.append(
                {
                    "seeded": {
                        k: v
                        for k, v in self.retention_seed.items()
                        if k != "seeded_at_ms"
                    },
                    "result": self.retention_result,
                    "verified": self.retention_verified,
                    "verified_elapsed_s": (
                        round(self.retention_verified_elapsed, 3)
                        if self.retention_verified_elapsed is not None
                        else None
                    ),
                    "timed_out": self.retention_timed_out,
                }
            )
        report = {
            "schema": "netqmon.quality.soak.v1",
            "status": status,
            "profile": self.args.profile,
            "started_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started_at)
            ),
            "finished_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started_at)
            ),
            "wall_seconds": round(
                (self.finished_at or time.time()) - self.started_at, 3
            ),
            "duration_target_seconds": round(self.args.duration, 3),
            "environment": {
                "collector_binary": str(self.collector.binary)
                if self.collector is not None
                else self.args.collector,
                "python": platform.python_version(),
                "platform": platform.platform(),
                "workdir": str(self.workdir),
                "kept_workdir": bool(self.args.keep_workdir),
                "gateway_id": agent.gateway_id if agent else None,
                "upstreams": "loopback-only",
            },
            "arguments": {
                "sample_interval_s": self.args.sample_interval,
                "clients": self.args.clients,
                "flush_interval_s": self.args.flush_interval,
                "queue_max_bytes": self.args.queue_max_bytes,
                "http_timeout_s": self.args.http_timeout,
                "drain_timeout_s": self.args.drain_timeout,
                "config_interval_s": self.args.config_interval,
                "config_timeout_s": self.args.config_timeout,
                "retention_timeout_s": self.args.retention_timeout,
            },
            "timeline": self.timeline,
            "workload": {
                "batches_generated": agent.batches_generated if agent else 0,
                "observations_generated": agent.observations_generated if agent else 0,
                "batches_accepted": agent.batches_accepted if agent else 0,
                "observations_accepted": agent.observations_accepted if agent else 0,
                "ingest_status_counts": dict(agent.status_counts) if agent else {},
                "network_errors": agent.network_errors if agent else 0,
                "retryable_errors": agent.retryable_errors if agent else 0,
                "rate_limited": agent.rate_limited if agent else 0,
                "storage_pressure": agent.storage_pressure if agent else 0,
                "queue_drops": agent.queue_drops if agent else 0,
                "max_pending_batches": agent.max_pending_batches if agent else 0,
                "max_pending_bytes": agent.max_pending_bytes if agent else 0,
                "duplicate_batches_sent": agent.duplicate_batches_sent if agent else 0,
                "streams": agent.streams if agent else [],
                "canary": self.canary,
                "outages": self.outages,
                "collector_restarts": self.collector_restarts,
                "agent_restarts": self.agent_restarts,
                "config_checks": self.config_checks,
                "status_checks": self.status_checks,
                "events": self.events,
            },
            "latency_ms": {
                "ingest_success": self.ingest_success.summary(),
                "ingest_all_attempts": self.ingest_all.summary(),
                "config_sync_success": self.config_success.summary(),
                "config_sync_all": self.config_all.summary(),
                "internal_quality_success": self.internal_query_success.summary(),
                "internal_auth": self.internal_auth.summary(),
            },
            "storage": storage_report,
            "retention": templates[0] if templates else None,
            "sqlite": self.final_db,
            "api_checks": self.api_checks,
            "verification": {
                "enrollment": bool(agent and agent.agent_token),
                "config_sync": bool(self.config_success.values),
                "config_updates": all(c.get("passed") for c in self.config_checks)
                if self.config_checks
                else not self.timeline["config_updates"],
                "duplicate_idempotent": bool(
                    self.canary
                    and self.canary.get("duplicate_status") == 200
                    and self.canary.get("duplicate_bucket_unchanged")
                ),
                "conflict_rejected": bool(
                    self.canary
                    and self.canary.get("conflict_status") == 409
                    and self.canary.get("conflict_bucket_unchanged")
                ),
                "outage_replay": bool(
                    all(o.get("replayed_seconds") is not None for o in self.outages)
                    and all(o.get("buffered_batches", 0) > 0 for o in self.outages)
                )
                if self.outages
                else self.timeline["outage_duration"] <= 0,
                "collector_restarts": bool(
                    all(r.get("desired_persisted") for r in self.collector_restarts)
                )
                if self.collector_restarts
                else True,
                "agent_restarts": bool(
                    all(r.get("new_stream_id") for r in self.agent_restarts)
                )
                if self.agent_restarts
                else True,
                "retention": self.retention_verified,
                "sqlite_integrity": bool(self.final_db and self.final_db.get("quick_check") == "ok"),
                "peak_under_hard_limit": peak_under_hard_limit(storage_report),
                "failures": self.failures,
            },
        }
        report["finished_at"] = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.finished_at or time.time())
        )
        sanitized = self.sanitize_value(report)
        return sanitized if isinstance(sanitized, dict) else report


def peak_under_hard_limit(storage_report: dict) -> bool:
    peak = storage_report.get("peak") or {}
    return int(peak.get("total_bytes", 0)) <= HARD_LIMIT


def format_duration(seconds: float) -> str:
    seconds = float(seconds)
    if seconds >= 3600:
        return f"{seconds / 3600:.2f}h"
    if seconds >= 60:
        return f"{seconds / 60:.2f}m"
    return f"{seconds:.2f}s"


def human_report(report: dict) -> str:
    w = report.get("workload", {})
    lat = report.get("latency_ms", {})
    storage = report.get("storage", {})
    lines = []
    lines.append("NetQMon network-quality soak report")
    lines.append("=" * 38)
    lines.append(f"status: {report['status']}")
    lines.append(f"profile: {report['profile']}  target duration: {format_duration(report['duration_target_seconds'])}  wall: {format_duration(report['wall_seconds'])}")
    env = report.get("environment", {})
    lines.append(f"platform: {env.get('platform')}  python: {env.get('python')}")
    lines.append(f"upstreams: {env.get('upstreams')}  workdir: {env.get('workdir')} (kept={env.get('kept_workdir')})")
    lines.append("")
    lines.append("Workload")
    lines.append(f"  batches generated/accepted: {w.get('batches_generated')} / {w.get('batches_accepted')}")
    lines.append(f"  observations generated/accepted: {w.get('observations_generated')} / {w.get('observations_accepted')}")
    lines.append(f"  max pending: {w.get('max_pending_batches')} batches / {w.get('max_pending_bytes')} bytes")
    lines.append(f"  ingest statuses: {w.get('ingest_status_counts')}")
    lines.append(f"  network errors: {w.get('network_errors')}  retryable: {w.get('retryable_errors')}  rate_limited: {w.get('rate_limited')}  storage_pressure: {w.get('storage_pressure')}  queue_drops: {w.get('queue_drops')}")
    for outage in w.get("outages", []):
        lines.append(
            f"  outage: start={outage.get('start_elapsed_s')}s target={outage.get('duration_target_s')}s "
            f"buffered={outage.get('buffered_batches')} batches/{outage.get('buffered_observations')} obs "
            f"failed_attempts={outage.get('network_failed_attempts')} "
            f"accepted_during={outage.get('accepted_during_outage')} replay={outage.get('replayed_seconds')}s"
        )
    for restart in w.get("collector_restarts", []):
        lines.append(
            f"  collector restart @ {restart.get('elapsed_s')}s: {restart.get('restart_seconds')}s "
            f"desired_persisted={restart.get('desired_persisted')} graceful={restart.get('graceful_stop')}"
        )
    for restart in w.get("agent_restarts", []):
        lines.append(
            f"  agent stream restart @ {restart.get('elapsed_s')}s: old_seq={restart.get('old_last_sequence')} "
            f"new_stream={restart.get('new_stream_id')}"
        )
    for cfg in w.get("config_checks", []):
        lines.append(
            f"  config {cfg.get('label')} rev={cfg.get('revision')} status={cfg.get('ack_status')} "
            f"reasons={cfg.get('reasons')} ack={cfg.get('latency_ms')}ms passed={cfg.get('passed')}"
        )
    lines.append(f"  streams: {len(w.get('streams', []))}")
    for stream in w.get("streams", []):
        lines.append(
            f"    {stream.get('stream_id')} seq={stream.get('sequence')} accepted={stream.get('accepted_batches')} "
            f"batches/{stream.get('accepted_observations')} obs created={stream.get('created_elapsed_s')}s "
            f"ended={stream.get('ended_elapsed_s')}"
        )
    lines.append("")
    lines.append("Latency (ms)")
    for name in ("ingest_success", "ingest_all_attempts", "config_sync_success", "config_sync_all", "internal_quality_success", "internal_auth"):
        item = lat.get(name, {})
        lines.append(
            f"  {name}: n={item.get('count')} min={item.get('min_ms')} mean={item.get('mean_ms')} "
            f"p50={item.get('p50_ms')} p95={item.get('p95_ms')} p99={item.get('p99_ms')} max={item.get('max_ms')}"
        )
    lines.append("")
    lines.append("Storage (actual quality.sqlite3 + -wal + -shm)")
    initial = storage.get("initial") or {}
    peak = storage.get("peak") or {}
    final = storage.get("final_while_running") or storage.get("final") or {}
    post = storage.get("after_graceful_shutdown") or {}
    lines.append(f"  initial: db={initial.get('db_bytes')} wal={initial.get('wal_bytes')} shm={initial.get('shm_bytes')} total={initial.get('total_bytes')}")
    lines.append(f"  peak:    db={peak.get('db_bytes')} wal={peak.get('wal_bytes')} shm={peak.get('shm_bytes')} total={peak.get('total_bytes')} at={peak.get('elapsed_s')}s")
    lines.append(f"  final:   db={final.get('db_bytes')} wal={final.get('wal_bytes')} shm={final.get('shm_bytes')} total={final.get('total_bytes')}")
    lines.append(f"  after graceful stop: db={post.get('db_bytes')} wal={post.get('wal_bytes')} shm={post.get('shm_bytes')} total={post.get('total_bytes')}")
    lines.append(f"  hard limit: {storage.get('hard_limit_bytes')} peak_under={storage.get('peak_under_hard_limit')} thresholds_crossed={storage.get('thresholds_crossed')}")
    sqlite = report.get("sqlite") or {}
    lines.append(
        f"  sqlite: quick_check={sqlite.get('quick_check')} journal_mode={sqlite.get('journal_mode')} "
        f"auto_vacuum={sqlite.get('auto_vacuum')} page_size={sqlite.get('page_size')} page_count={sqlite.get('page_count')} freelist={sqlite.get('freelist_count')}"
    )
    lines.append(f"  table counts: {sqlite.get('table_counts')}")
    lines.append(f"  bucket dimensions: {sqlite.get('bucket_dimensions')}")
    lines.append("")
    retention = report.get("retention")
    if retention:
        lines.append("Retention")
        lines.append(
            f"  verified={retention.get('verified')} at_elapsed={retention.get('verified_elapsed_s')}s "
            f"timed_out={retention.get('timed_out')} result={retention.get('result')}"
        )
        lines.append("")
    lines.append("Verification")
    v = report.get("verification", {})
    for key in (
        "enrollment",
        "config_sync",
        "config_updates",
        "duplicate_idempotent",
        "conflict_rejected",
        "outage_replay",
        "collector_restarts",
        "agent_restarts",
        "retention",
        "sqlite_integrity",
        "peak_under_hard_limit",
    ):
        lines.append(f"  {key}: {v.get(key)}")
    failures = v.get("failures") or []
    lines.append(f"  failures ({len(failures)}):")
    for failure in failures:
        lines.append(f"    - {failure}")
    return "\n".join(lines)


def self_test() -> int:
    settings = default_settings()
    settings["active_enabled"] = True
    settings["upload_bps"] = 2_000_000
    settings["targets"] = [
        {
            "id": "soak-target",
            "label": "Soak target",
            "host": "127.0.0.1",
            "family": "ipv4",
            "method": "tcp",
            "port": 9,
            "path": "wan",
            "interval_seconds": 10,
            "timeout_ms": 1000,
            "enabled": True,
            "confirmed": True,
        }
    ]
    encoded_settings = encode_settings(settings)
    decoded_settings = decode_settings(encoded_settings)
    assert decoded_settings == normalize_settings(settings), (decoded_settings, normalize_settings(settings))
    assert len(settings_hash(settings)) == 64
    observation = {
        "observed_at_ms": 1_700_000_000_000,
        "path": "wan",
        "family": "ipv4",
        "client_id": "client-1",
        "config_revision": 3,
        "grant_id": "",
        "metrics": SyntheticAgent._latency_metrics(12_500),
        "detail": "tcp",
        "tcp": {"direction": "download", "syn_retries": 2, "resets": 1},
    }
    batch = encode_quality_batch(
        "gateway-a",
        "boot-a",
        "0123456789abcdef0123456789abcdef",
        7,
        1_700_000_000_000,
        [observation],
        health={"dropped_windows": 0, "reasons": []},
    )
    decoded = decode_quality_batch(batch)
    assert decoded["gateway_id"] == "gateway-a"
    assert decoded["sequence"] == 7
    assert decoded["quality_protocol_version"] == 1
    assert len(decoded["observations"]) == 1
    decoded_obs = decoded["observations"][0]
    assert decoded_obs["metrics"]["latency_sum_us"] == 12_500
    assert decoded_obs["metrics"]["histogram_schema"] == 1
    assert sum(decoded_obs["metrics"]["histogram"]) == 1
    assert decoded_obs["detail"][0] == "tcp"
    ack = decode_quality_ack(
        b"".join(
            [
                _f_str(1, "gateway-a"),
                _f_str(2, "0123456789abcdef0123456789abcdef"),
                _f_uint(3, 7),
                _f_uint(4, 1),
            ]
        )
    )
    assert ack["sequence"] == 7 and ack["quality_protocol_version"] == 1
    response = decode_config_sync_response(
        b"".join(
            [
                _f_str(1, "gateway-a"),
                _f_str(2, "0123456789abcdef0123456789abcdef"),
                _f_uint(3, 1),
                _f_msg(
                    4,
                    b"".join(
                        [
                            _f_str(1, "epoch-1"),
                            _f_uint(2, 4),
                            _f_str(3, settings_hash(settings)),
                            _f_msg(4, encoded_settings),
                        ]
                    ),
                ),
            ]
        )
    )
    assert response["snapshot"]["desired"] == normalize_settings(settings)
    assert response["snapshot"]["revision"] == 4
    assert response["grant"] is None
    assert parse_duration("24h") == 86400.0
    assert parse_duration("30m") == 1800.0
    assert parse_duration("1.5s") == 1.5
    assert parse_size("64MiB") == 64 * MIB
    assert latency_summary([1.0, 2.0, 3.0, 4.0])["p95_ms"] == 4.0
    print("quality_soak self-test passed")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run a local network-quality soak test against a real temporary netqmon-collector. "
            "Default: 24h; use --smoke for a short ~60s smoke run."
        )
    )
    parser.add_argument(
        "collector",
        nargs="?",
        default=os.environ.get("NETQMON_COLLECTOR_BIN", "target/debug/netqmon-collector"),
        help="path to netqmon-collector binary (default: %(default)s)",
    )
    parser.add_argument("--profile", choices=("long", "smoke"), default="long")
    parser.add_argument("--smoke", action="store_true", help="shorthand for --profile smoke")
    parser.add_argument("--duration", type=parse_duration, default=None)
    parser.add_argument("--sample-interval", type=parse_duration, default=None)
    parser.add_argument("--storage-interval", type=parse_duration, default=None)
    parser.add_argument("--progress-interval", type=parse_duration, default=None)
    parser.add_argument("--clients", type=int, default=None)
    parser.add_argument("--outage", type=parse_duration, default=None)
    parser.add_argument("--outage-at", type=parse_duration, default=None)
    parser.add_argument("--config-update-at", default=None, help="comma-separated elapsed times")
    parser.add_argument("--collector-restart-at", default=None, help="comma-separated elapsed times")
    parser.add_argument("--agent-restart-at", default=None, help="comma-separated elapsed times")
    parser.add_argument("--flush-interval", type=parse_duration, default=0.12)
    parser.add_argument("--retention-timeout", type=parse_duration, default=None)
    parser.add_argument("--http-timeout", type=float, default=5.0)
    parser.add_argument("--startup-timeout", type=float, default=20.0)
    parser.add_argument("--shutdown-timeout", type=float, default=10.0)
    parser.add_argument("--drain-timeout", type=float, default=60.0)
    parser.add_argument("--config-interval", type=float, default=None)
    parser.add_argument("--config-timeout", type=float, default=15.0)
    parser.add_argument("--queue-max-bytes", type=parse_size, default=64 * MIB)
    parser.add_argument("--report", default=None, help="write the JSON report to this path")
    parser.add_argument("--keep-workdir", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if args.smoke:
        args.profile = "smoke"
    try:
        timeline = resolve_timeline(args)
    except ValueError as exc:
        parser.error(str(exc))
    runner = SoakRunner(args, timeline)
    report = runner.run()
    text = human_report(report)
    print(text)
    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(f"\nJSON report: {report_path.resolve()}")
    if args.keep_workdir:
        print(f"Workdir kept: {runner.workdir}")
    else:
        shutil.rmtree(runner.workdir, ignore_errors=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())

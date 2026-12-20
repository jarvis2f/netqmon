#!/usr/bin/env python3
"""Paired Linux Agent resource comparison for network quality.

Run as root inside a disposable Linux network and mount namespace, for example:

    sudo unshare --net --mount --mount-proc sh -ec '
      exec python3 tests/integration/quality_resources.py \
        --baseline-agent /path/to/v1.2.1/netqmon-agent \
        --candidate-agent target/debug/netqmon-agent \
        --collector target/debug/netqmon-collector
    '

The script refuses the host network/mount namespace and non-empty namespaces by
reusing the isolation and registration helpers in ``quality_agent_e2e.py``. It
runs real baseline/candidate Agent binaries in temporary chroots with isolated
veth segments, a temporary Collector and synthetic credentials.

Default workload: fixed-PPS bidirectional IPv4 UDP, 10,000 flows (5,000 per
direction), 1,250-byte UDP payload and 10,000 packets/s total (100 Mbps
payload). Every workload parameter is adjustable via CLI flags. The default
measurement is 15 minutes per round and 3 rounds per scenario; ``--smoke`` uses
a short run (20 seconds, 1 round, 3 seconds warmup).

Default scenarios (Community behavior, Collector ``pro=false``):
  * baseline_old               - old Agent (no network-quality subsystem)
  * candidate_quality_disabled - candidate with NETQMON_QUALITY_ENABLED=false
  * candidate_default_passive  - candidate with default passive monitoring
  * candidate_active_enabled   - candidate with confirmed active targets

Opt-in scenarios (select explicitly with ``--scenarios``):
  * candidate_active_only      - active probes enabled with ``passive=false``
  * candidate_pro_full         - full Pro effective fields under a test-only
                                 signed Ed25519 entitlement

The default scenarios fabricate no Pro entitlement and assert that the
Collector reports ``pro=false``. ``candidate_pro_full`` uses a fixed synthetic
Ed25519 key that exists only for this test. The Collector must therefore be
built with the matching compile-time trust anchor::

    NETQMON_QUALITY_PUBLIC_KEYS=quality-resources-test:<public-key-hex> \
      cargo build --locked -p netqmon-collector
    cargo build --locked -p netqmon-classifier-client --example mock-classifierd

The script writes a temporary local license through the loopback mock
activation/check endpoint, exercises the Collector's real signature
verification, requires an active signed ``quality_pro`` entitlement and full
Agent effective Pro fields, and starts the repository's public
``mock-classifierd`` example for the ``quality_pro_v1`` classifier capability.
Missing signatures, rejected keys or missing Agent/classifier capabilities fail
explicitly; the script never fabricates the Collector's authorization result.
The synthetic key and loopback endpoint are test-only evidence, not production
cloud licensing.

For every round the script records actual PPS, single-core CPU percentage,
RSS/PSS, BPF map memlock owned by the measured Agent process, application-level
packet loss, raw JSON samples and per-round/per-scenario medians. Unsupported
or missing evidence is recorded as ``null`` with an explicit reason instead of
being synthesized.

The script only writes the new test script's temporary workdir (removed during
cleanup) and the JSON report. Startup failures and interrupts still run cleanup
and write partial evidence to the report.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import http.server
import json
import math
import os
import platform
import resource
import selectors
import shutil
import signal
import socket
import sqlite3
import statistics
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import quality_agent_e2e as qe2e  # noqa: E402


SCENARIO_BASELINE_OLD = "baseline_old"
SCENARIO_QUALITY_DISABLED = "candidate_quality_disabled"
SCENARIO_DEFAULT_PASSIVE = "candidate_default_passive"
SCENARIO_ACTIVE_ENABLED = "candidate_active_enabled"
SCENARIO_ACTIVE_ONLY = "candidate_active_only"
SCENARIO_PRO_FULL = "candidate_pro_full"
SCENARIOS = [
    SCENARIO_BASELINE_OLD,
    SCENARIO_QUALITY_DISABLED,
    SCENARIO_DEFAULT_PASSIVE,
    SCENARIO_ACTIVE_ENABLED,
]
OPT_IN_SCENARIOS = [
    SCENARIO_ACTIVE_ONLY,
    SCENARIO_PRO_FULL,
]
ALL_SCENARIOS = [*SCENARIOS, *OPT_IN_SCENARIOS]
SCENARIO_DESCRIPTIONS = {
    SCENARIO_BASELINE_OLD: "old baseline Agent binary without network-quality support",
    SCENARIO_QUALITY_DISABLED: (
        "candidate Agent with local network quality disabled "
        "(NETQMON_QUALITY_ENABLED=false)"
    ),
    SCENARIO_DEFAULT_PASSIVE: (
        "candidate Agent with default passive quality settings and active probes off"
    ),
    SCENARIO_ACTIVE_ENABLED: (
        "candidate Agent with confirmed active targets enabled; Pro fields stay false"
    ),
    SCENARIO_ACTIVE_ONLY: (
        "candidate Agent with confirmed active targets enabled and passive monitoring "
        "disabled (passive=false); Pro fields stay false"
    ),
    SCENARIO_PRO_FULL: (
        "opt-in candidate Agent with all Pro effective fields enabled using a test-only "
        "signed Ed25519 license; requires a Collector built with the test trust anchor"
    ),
}

PRO_TEST_KEY_ID = "quality-resources-test"
PRO_TEST_SEED = bytes([0x11]) * 32
PRO_TEST_PUBLIC_KEY_HEX = (
    "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
)
PRO_TEST_PUBLIC_KEY_ENTRY = f"{PRO_TEST_KEY_ID}:{PRO_TEST_PUBLIC_KEY_HEX}"
PRO_TEST_LICENSE_KEY = "quality-resources-test-license"
PRO_TEST_INSTALLATION_CREDENTIAL = (
    "quality-resources-test-installation-credential"
)
PRO_REQUIRED_FEATURES = ("quality_pro",)
PRO_REQUIRED_EFFECTIVE_FIELDS = (
    "enabled",
    "passive_enabled",
    "active_enabled",
    "deep_enabled",
    "retransmission_enabled",
    "congestion_enabled",
)
PRO_ONLY_RESOURCES = ("applications", "congestion")
PRO_CLASSIFIER_REASON_HELP = {
    "classifier_upgrade_required": (
        "classifierd did not advertise quality_pro_v1"
    ),
    "classifier_unavailable": (
        "classifierd IPC was unavailable; start the public mock-classifierd example"
    ),
    "quality_pro_required": "classifierd rejected the Pro entitlement/evaluation",
    "invalid_quality_checkpoint": "classifierd rejected an opaque congestion checkpoint",
}

DEFAULT_DURATION_S = 15 * 60.0
DEFAULT_ROUNDS = 3
SMOKE_DURATION_S = 20.0
SMOKE_ROUNDS = 1
DEFAULT_WARMUP_S = 5.0
SMOKE_WARMUP_S = 3.0
DEFAULT_SAMPLE_INTERVAL_S = 1.0
DEFAULT_STATS_INTERVAL_S = 1.0
DEFAULT_DRAIN_SECONDS = 1.0
DEFAULT_MBPS = 100.0
DEFAULT_FLOWS = 10_000
DEFAULT_PAYLOAD_BYTES = 1250
DEFAULT_PPS = 10_000.0
UDP_SOCKET_BUFFER_MIN = 4096
UDP_SOCKET_BUFFER_MAX = 1024 * 1024
UDP_HEADER_BYTES = 8
IPV4_HEADER_BYTES = 20

QUALITY_ENDPOINTS = (
    "/v1/ingest/enroll",
    "/v1/ingest/quality",
    "/v1/agent/quality/config/sync",
    "/v1/ingest/telemetry",
)

LIMITATIONS = [
    (
        "The default scenarios use no Pro entitlement and require Collector "
        "status.pro=false. The opt-in candidate_pro_full scenario uses only a "
        "test-only synthetic Ed25519 key, a local temporary license and a loopback "
        "mock activation/check endpoint; the Collector must be compiled with the "
        "matching NETQMON_QUALITY_PUBLIC_KEYS trust anchor and the public "
        "mock-classifierd example is required for quality_pro_v1. It verifies the "
        "real Collector signature and Agent effective paths but is not production "
        "cloud licensing evidence."
    ),
    (
        "BPF map memlock is summed from unique map_ids whose fds are present in "
        "/proc/<measured-pid>/fdinfo. Maps not opened by that process are excluded. "
        "If the kernel does not expose map_id/memlock fdinfo fields, the value is "
        "reported as null with an explicit reason."
    ),
    (
        "CPU is process CPU time (all threads) from /proc/<pid>/stat as percent of "
        "one core. RSS/PSS come from /proc/<pid>/status and /proc/<pid>/smaps_rollup; "
        "PSS is null with a reason when smaps_rollup is unavailable."
    ),
    (
        "The old baseline Agent has no network-quality subsystem. Quality API/DB "
        "status is not attributed to baseline rounds and quality requests must be zero."
    ),
    (
        "Packet loss is application-level UDP datagrams sent minus received after a "
        "drain interval. Generator scheduling misses and send errors are reported "
        "separately; traffic helpers run in separate namespaces and their CPU is not "
        "included in the Agent CPU metric."
    ),
    (
        "This script measures one isolated Linux host/namespace. It does not "
        "establish router/OpenWrt/hardware behavior, multi-platform capability, "
        "static ELF size growth, Collector RSS or telemetry ACK latency gates."
    ),
]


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


def udp_socket_buffer_bytes(flows: int) -> int:
    return max(UDP_SOCKET_BUFFER_MIN, min(UDP_SOCKET_BUFFER_MAX, 2_000_000 // max(1, flows)))


def median_non_none(values: list[object]) -> float | int | None:
    numeric = [float(v) for v in values if v is not None]
    if not numeric:
        return None
    result = statistics.median(numeric)
    if result.is_integer():
        return int(result)
    return result


def max_non_none(values: list[object]) -> float | int | None:
    numeric = [float(v) for v in values if v is not None]
    if not numeric:
        return None
    result = max(numeric)
    if result.is_integer():
        return int(result)
    return result


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def binary_info(path: Path, label: str) -> dict:
    stat = path.stat()
    return {
        "label": label,
        "path": str(path),
        "size_bytes": stat.st_size,
        "sha256": sha256_file(path),
    }


def proxy_path_total(stats: dict, path: str) -> int:
    entries = (stats.get("paths") or {}).get(path) or {}
    return sum(int(value) for value in entries.values())


def proxy_deltas(before: dict, after: dict) -> dict[str, int]:
    return {
        path: max(0, proxy_path_total(after, path) - proxy_path_total(before, path))
        for path in QUALITY_ENDPOINTS
    }


_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, _ED_P - 2, _ED_P) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = x * _ED_I % _ED_P
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BY = 4 * pow(5, _ED_P - 2, _ED_P) % _ED_P
_ED_BX = _ed_xrecover(_ED_BY)
_ED_BASE = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % _ED_P)
_ED_IDENTITY = (0, 1, 1, 0)


def _ed_point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    a = (p[1] - p[0]) * (q[1] - q[0]) % _ED_P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _ED_P
    c = 2 * p[3] * q[3] * _ED_D % _ED_P
    d = 2 * p[2] * q[2] % _ED_P
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return (
        e * f % _ED_P,
        g * h % _ED_P,
        f * g % _ED_P,
        e * h % _ED_P,
    )


def _ed_point_double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    a = p[0] * p[0] % _ED_P
    b = p[1] * p[1] % _ED_P
    c = 2 * p[2] * p[2] % _ED_P
    h = (a + b) % _ED_P
    e = (h - (p[0] + p[1]) * (p[0] + p[1])) % _ED_P
    g = (a - b) % _ED_P
    f = (c + g) % _ED_P
    return (
        e * f % _ED_P,
        g * h % _ED_P,
        f * g % _ED_P,
        e * h % _ED_P,
    )


def _ed_scalarmult(p: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    q = _ED_IDENTITY
    while e > 0:
        if e & 1:
            q = _ed_point_add(q, p)
        p = _ed_point_double(p)
        e >>= 1
    return q


def _ed_compress(p: tuple[int, int, int, int]) -> bytes:
    zinv = pow(p[2], _ED_P - 2, _ED_P)
    x = p[0] * zinv % _ED_P
    y = p[1] * zinv % _ED_P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    sign_bit = value >> 255
    y = value & ((1 << 255) - 1)
    if y >= _ED_P:
        return None
    yy = y * y % _ED_P
    xx = (yy - 1) * pow(_ED_D * yy + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = x * _ED_I % _ED_P
    if (x * x - xx) % _ED_P != 0:
        return None
    if x == 0 and sign_bit:
        return None
    if (x & 1) != sign_bit:
        x = _ED_P - x
    return (x, y, 1, x * y % _ED_P)


def _ed_point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    return (
        (p[0] * q[2] - q[0] * p[2]) % _ED_P == 0
        and (p[1] * q[2] - q[1] * p[2]) % _ED_P == 0
    )


def _ed_secret_expand(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    scalar, _ = _ed_secret_expand(seed)
    return _ed_compress(_ed_scalarmult(_ED_BASE, scalar))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    scalar, prefix = _ed_secret_expand(seed)
    public_key = ed25519_public_key(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_bytes = _ed_compress(_ed_scalarmult(_ED_BASE, r))
    k = int.from_bytes(
        hashlib.sha512(r_bytes + public_key + message).digest(), "little"
    ) % _ED_L
    s = (r + k * scalar) % _ED_L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a = _ed_decompress(public_key)
    r = _ed_decompress(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    ) % _ED_L
    return _ed_point_equal(
        _ed_scalarmult(_ED_BASE, s),
        _ed_point_add(r, _ed_scalarmult(a, k)),
    )


def b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_nopad_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def pro_license_claims(
    installation_id: str,
    *,
    issued_at: int,
    lease_valid_until: int,
    key_id: str = PRO_TEST_KEY_ID,
    features: tuple[str, ...] = PRO_REQUIRED_FEATURES,
) -> dict:
    return {
        "schema_version": 1,
        "key_id": key_id,
        "installation_id": str(installation_id),
        "edition": "pro",
        "license_status": "active",
        "features": list(features),
        "issued_at": int(issued_at),
        "lease_valid_until": int(lease_valid_until),
    }


def sign_pro_license_claims(seed: bytes, claims: dict) -> str:
    payload = json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = ed25519_sign(seed, payload)
    return f"{b64url_nopad(payload)}.{b64url_nopad(signature)}"


def verify_pro_entitlement(
    token: object,
    public_key_hex: str = PRO_TEST_PUBLIC_KEY_HEX,
    *,
    now: int,
    installation_id: str | None = None,
    expected_key_id: str = PRO_TEST_KEY_ID,
    required_features: tuple[str, ...] = PRO_REQUIRED_FEATURES,
) -> dict:
    """Local verification helper used by self-tests, not Collector authorization."""
    if not isinstance(token, str) or token.count(".") != 1:
        raise ValueError("malformed signed entitlement token")
    payload_text, signature_text = token.split(".", 1)
    try:
        payload = b64url_nopad_decode(payload_text)
        signature = b64url_nopad_decode(signature_text)
        public_key = bytes.fromhex(public_key_hex)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid signed entitlement encoding") from exc
    if not ed25519_verify(public_key, payload, signature):
        raise ValueError("invalid Ed25519 signature ")
    try:
        claims = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ValueError("signed entitlement payload is not JSON") from exc
    if not isinstance(claims, dict):
        raise ValueError("signed entitlement payload is not an object")
    if claims.get("schema_version") != 1:
        raise ValueError("signed entitlement schema_version is not 1")
    if claims.get("key_id") != expected_key_id:
        raise ValueError("signed entitlement key_id does not match test key")
    if installation_id is not None and claims.get("installation_id") != installation_id:
        raise ValueError("signed entitlement installation_id mismatch")
    if claims.get("edition") != "pro":
        raise ValueError("signed entitlement edition is not pro")
    if claims.get("license_status") != "active":
        raise ValueError("signed entitlement license_status is not active")
    features = claims.get("features")
    if not isinstance(features, list) or not all(isinstance(item, str) for item in features):
        raise ValueError("signed entitlement features must be a string list")
    missing = [name for name in required_features if name not in features]
    if missing:
        raise ValueError(
            "signed entitlement missing required capabilities: " + ", ".join(missing)
        )
    issued_at = claims.get("issued_at")
    lease_until = claims.get("lease_valid_until")
    if not isinstance(issued_at, int) or not isinstance(lease_until, int):
        raise ValueError("signed entitlement timestamps are invalid")
    if not (issued_at <= now < lease_until):
        raise ValueError("signed entitlement is outside its validity window")
    return claims


def pro_license_artifact_errors(summary: dict) -> list[str]:
    errors: list[str] = []
    if not summary.get("present"):
        errors.append("temporary license file is missing")
        return errors
    if summary.get("file_mode") != "0o600":
        errors.append(f"temporary license mode is {summary.get('file_mode')!r}, expected 0o600")
    if summary.get("edition") != "pro":
        errors.append(f"temporary license edition is {summary.get('edition')!r}, expected pro")
    if summary.get("license_status") != "active":
        errors.append(
            "temporary license status is "
            f"{summary.get('license_status')!r}, expected active"
        )
    if not summary.get("signed_entitlement_present"):
        errors.append("temporary license is missing a signed entitlement")
    if summary.get("key_id") != PRO_TEST_KEY_ID:
        errors.append(
            f"signed entitlement key_id is {summary.get('key_id')!r}, "
            f"expected {PRO_TEST_KEY_ID}"
        )
    features = summary.get("features")
    if not isinstance(features, list):
        features = []
    missing = [name for name in PRO_REQUIRED_FEATURES if name not in features]
    if missing:
        errors.append(
            "signed entitlement is missing required capabilities: " + ", ".join(missing)
        )
    if not summary.get("installation_credential_present"):
        errors.append("temporary license is missing an installation credential")
    return errors


def full_pro_effective_errors(effective: dict | None) -> list[str]:
    effective = effective if isinstance(effective, dict) else {}
    return [
        field
        for field in PRO_REQUIRED_EFFECTIVE_FIELDS
        if effective.get(field) is not True
    ]


def pro_status_error(status: dict, expected_pro: bool, scenario: str) -> str | None:
    actual = status.get("pro")
    if actual is expected_pro:
        return None
    if expected_pro:
        return (
            f"{scenario} requires a Collector-verified Pro entitlement, but quality "
            f"status reports pro={actual!r}. Ensure the Collector was built with "
            f"NETQMON_QUALITY_PUBLIC_KEYS={PRO_TEST_PUBLIC_KEY_ENTRY}, the local "
            "temporary license contains a valid signed quality_pro entitlement, and "
            "the system clock is inside the lease window."
        )
    return (
        f"{scenario} is a Community scenario and requires Collector pro=false "
        f"without a Pro entitlement, got pro={actual!r}"
    )


def scenario_expectations(scenario: str) -> dict:
    if scenario not in ALL_SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}")
    quality = scenario not in (SCENARIO_BASELINE_OLD, SCENARIO_QUALITY_DISABLED)
    active = scenario in (
        SCENARIO_ACTIVE_ENABLED,
        SCENARIO_ACTIVE_ONLY,
        SCENARIO_PRO_FULL,
    )
    passive = scenario in (
        SCENARIO_DEFAULT_PASSIVE,
        SCENARIO_ACTIVE_ENABLED,
        SCENARIO_PRO_FULL,
    )
    pro = scenario == SCENARIO_PRO_FULL
    return {
        "quality_enabled": quality,
        "passive_enabled": passive,
        "active_enabled": active,
        "deep_enabled": pro,
        "retransmission_enabled": pro,
        "congestion_enabled": pro,
        "pro": pro,
    }


def settings_for_scenario(scenario: str) -> dict:
    if scenario == SCENARIO_PRO_FULL:
        return full_pro_settings()
    if scenario == SCENARIO_ACTIVE_ENABLED:
        return active_settings()
    if scenario == SCENARIO_ACTIVE_ONLY:
        return active_only_settings()
    return default_passive_settings()


def collector_binary_contains_test_key(path: Path) -> bool:
    marker = PRO_TEST_PUBLIC_KEY_ENTRY.encode("ascii")
    overlap = len(marker) - 1
    tail = b""
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    return False
                window = tail + chunk
                if marker in window:
                    return True
                tail = window[-overlap:] if overlap > 0 else b""
    except OSError:
        return False


def read_license_file_summary(path: Path) -> dict:
    summary: dict = {
        "present": False,
        "file_mode": None,
        "edition": None,
        "license_status": None,
        "signed_entitlement_present": False,
        "signed_entitlement_length": 0,
        "key_id": None,
        "features": [],
        "installation_credential_present": False,
        "last_success_at": None,
        "lease_valid_until": None,
        "installation_id_present": False,
    }
    try:
        summary["file_mode"] = oct(path.stat().st_mode & 0o777)
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return summary
    summary["present"] = True
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return summary
    if not isinstance(data, dict):
        return summary
    summary["edition"] = data.get("edition")
    summary["license_status"] = data.get("license_status")
    summary["last_success_at"] = data.get("last_success_at")
    summary["lease_valid_until"] = data.get("lease_valid_until")
    summary["installation_id_present"] = bool(data.get("installation_id"))
    credential = data.get("installation_credential")
    summary["installation_credential_present"] = isinstance(credential, str) and bool(credential)
    token = data.get("signed_entitlement")
    if isinstance(token, str) and token:
        summary["signed_entitlement_present"] = True
        summary["signed_entitlement_length"] = len(token)
        try:
            payload_text = token.split(".", 1)[0]
            claims = json.loads(b64url_nopad_decode(payload_text))
            if isinstance(claims, dict):
                summary["key_id"] = claims.get("key_id")
                features = claims.get("features")
                if isinstance(features, list) and all(isinstance(v, str) for v in features):
                    summary["features"] = features
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            pass
    return summary


class ProLicenseMockServer:
    """Loopback-only mock Cloud activation/check endpoint for test licenses."""

    def __init__(
        self,
        *,
        mode: str = "pro",
        features: tuple[str, ...] = PRO_REQUIRED_FEATURES,
        include_signature: bool = True,
    ) -> None:
        self.mode = mode
        self.features = tuple(features)
        self.include_signature = bool(include_signature)
        self.installation_id: str | None = None
        self.credential = PRO_TEST_INSTALLATION_CREDENTIAL
        self._lock = threading.Lock()
        self._requests: list[dict] = []
        self._httpd: _ProLicenseHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> "ProLicenseMockServer":
        if self._httpd is not None:
            return self
        httpd = _ProLicenseHTTPServer(("127.0.0.1", 0), _ProLicenseRequestHandler)
        httpd.owner = self
        self._httpd = httpd
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            name="quality-resources-license-mock",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        httpd = self._httpd
        thread = self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None:
            thread.join(timeout=3.0)

    @property
    def port(self) -> int:
        if self._httpd is None:
            raise RuntimeError("license mock server is not started")
        return int(self._httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> "ProLicenseMockServer":
        return self.start()

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.stop()

    def set_mode(self, mode: str) -> None:
        with self._lock:
            self.mode = mode

    def stats(self) -> dict:
        with self._lock:
            return {
                "activate": sum(1 for item in self._requests if item["path"] == "activate"),
                "check": sum(1 for item in self._requests if item["path"] == "check"),
                "other": sum(1 for item in self._requests if item["path"] == "other"),
                "last_requests": [dict(item) for item in self._requests[-8:]],
            }

    def _record(self, path: str, status: int, *, mode: str | None = None, **extra) -> None:
        item = {"path": path, "status": int(status)}
        if mode is not None:
            item["mode"] = mode
        item.update(extra)
        with self._lock:
            self._requests.append(item)

    def handle_post(self, handler: http.server.BaseHTTPRequestHandler) -> None:
        parsed = urllib.parse.urlsplit(handler.path)
        length_header = handler.headers.get("Content-Length", "0")
        try:
            length = int(length_header)
        except ValueError:
            length = -1
        if length < 0 or length > 256 * 1024:
            self._respond(handler, 400, {"error": {"code": "invalid_request", "message": "invalid body length"}})
            self._record("other", 400)
            return
        raw = handler.rfile.read(length) if length else b""
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._respond(handler, 400, {"error": {"code": "invalid_request", "message": "invalid JSON"}})
            self._record("other", 400)
            return
        if not isinstance(body, dict):
            self._respond(handler, 400, {"error": {"code": "invalid_request", "message": "invalid JSON object"}})
            self._record("other", 400)
            return
        if parsed.path == "/api/v1/licenses/activate":
            self._handle_activate(handler, body)
        elif parsed.path == "/api/v1/installations/check":
            self._handle_check(handler, body)
        else:
            self._respond(handler, 404, {"error": {"code": "not_found", "message": "unknown mock endpoint"}})
            self._record("other", 404)

    def _handle_activate(self, handler: http.server.BaseHTTPRequestHandler, body: dict) -> None:
        if body.get("license_key") != PRO_TEST_LICENSE_KEY:
            self._respond(handler, 403, {
                "error": {
                    "code": "invalid_license",
                    "message": "test-only license key was rejected",
                    "category": "license",
                }
            })
            self._record("activate", 403)
            return
        raw_id = body.get("installation_id")
        try:
            installation_id = str(uuid.UUID(str(raw_id)))
        except (ValueError, TypeError, AttributeError):
            self._respond(handler, 400, {
                "error": {"code": "invalid_installation", "message": "invalid installation_id"}
            })
            self._record("activate", 400)
            return
        with self._lock:
            self.installation_id = installation_id
        self._respond(handler, 200, {
            "installation_id": installation_id,
            "installation_credential": self.credential,
        })
        self._record("activate", 200, signed_entitlement=False)

    def _handle_check(self, handler: http.server.BaseHTTPRequestHandler, _body: dict) -> None:
        auth = handler.headers.get("Authorization", "")
        if auth != f"Bearer {self.credential}":
            self._respond(handler, 401, {
                "error": {"code": "invalid_credential", "message": "invalid test install credential"}
            })
            self._record("check", 401)
            return
        with self._lock:
            mode = self.mode
            installation_id = self.installation_id
            features = self.features
            include_signature = self.include_signature
        if mode == "community":
            self._respond(handler, 403, {
                "error": {
                    "code": "license_revoked",
                    "message": "test-only mock license revoked for Community scenario",
                    "category": "license",
                    "action": "contact_support",
                }
            })
            self._record("check", 403, mode=mode)
            return
        if mode != "pro" or not installation_id:
            self._respond(handler, 400, {
                "error": {"code": "invalid_request", "message": "mock license is not activated"}
            })
            self._record("check", 400, mode=mode)
            return
        now = int(time.time())
        lease_until = now + 3600
        claims = pro_license_claims(
            installation_id,
            issued_at=now - 60,
            lease_valid_until=lease_until,
            features=features,
        )
        token = sign_pro_license_claims(PRO_TEST_SEED, claims) if include_signature else None
        response = {
            "signed_entitlement": token,
            "edition": "pro",
            "license_status": "active",
            "lease_valid_until": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(lease_until)
            ),
            "check_after_seconds": 900,
            "allowed_rule": {
                "artifact_id": "00000000-0000-0000-0000-000000000001",
                "rule_version": "quality-resources-test-1.0.0",
            },
            "sealed_rule_key": None,
        }
        self._respond(handler, 200, response)
        self._record(
            "check",
            200,
            mode=mode,
            signed_entitlement=token is not None,
            features=list(features),
        )

    @staticmethod
    def _respond(handler: http.server.BaseHTTPRequestHandler, status: int, payload: dict) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)


class _ProLicenseHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    owner: ProLicenseMockServer


class _ProLicenseRequestHandler(http.server.BaseHTTPRequestHandler):
    server: _ProLicenseHTTPServer

    def log_message(self, _format: str, *args) -> None:
        return

    def do_POST(self) -> None:
        self.server.owner.handle_post(self)


class ProcessSampleError(RuntimeError):
    pass


def parse_proc_stat_cpu(text: str) -> tuple[str, float]:
    lparen = text.find("(")
    rparen = text.rfind(")")
    if lparen == -1 or rparen == -1 or rparen <= lparen:
        raise ValueError("malformed /proc stat line")
    comm = text[lparen + 1 : rparen]
    rest = text[rparen + 2 :].split()
    if len(rest) < 13:
        raise ValueError("short /proc stat line")
    try:
        utime = int(rest[11])
        stime = int(rest[12])
    except ValueError as exc:
        raise ValueError("non-numeric /proc stat CPU fields") from exc
    clk_tck = os.sysconf("SC_CLK_TCK")
    return comm, (utime + stime) / float(clk_tck)


def read_process_cpu(pid: int) -> tuple[str, float]:
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ProcessSampleError(f"failed reading /proc/{pid}/stat: {exc}") from exc
    try:
        return parse_proc_stat_cpu(text)
    except ValueError as exc:
        raise ProcessSampleError(str(exc)) from exc


def parse_proc_status_memory(text: str) -> dict:
    result = {"rss_bytes": None, "hwm_bytes": None, "swap_bytes": None}
    mapping = {"VmRSS": "rss_bytes", "VmHWM": "hwm_bytes", "VmSwap": "swap_bytes"}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, raw = line.split(":", 1)
        target = mapping.get(key.strip())
        if not target:
            continue
        tokens = raw.strip().split()
        if not tokens:
            continue
        try:
            result[target] = int(tokens[0]) * 1024
        except ValueError:
            pass
    return result


def parse_smaps_rollup(text: str) -> dict:
    totals: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, raw = line.split(":", 1)
        key = key.strip()
        if key not in (
            "Rss",
            "Pss",
            "Swap",
            "Anonymous",
            "Shared_Clean",
            "Shared_Dirty",
            "Private_Clean",
            "Private_Dirty",
        ):
            continue
        tokens = raw.strip().split()
        if not tokens:
            continue
        try:
            totals[key] = totals.get(key, 0) + int(tokens[0]) * 1024
        except ValueError:
            continue
    return {
        "rss_bytes": totals.get("Rss"),
        "pss_bytes": totals.get("Pss"),
        "swap_bytes": totals.get("Swap"),
        "anon_rss_bytes": totals.get("Anonymous"),
    }


def read_process_memory(pid: int) -> dict:
    base = Path(f"/proc/{pid}")
    rss = None
    pss = None
    swap = None
    hwm = None
    anon = None
    pss_reason = None
    try:
        status = parse_proc_status_memory(
            (base / "status").read_text(encoding="utf-8", errors="replace")
        )
        rss = status["rss_bytes"]
        hwm = status["hwm_bytes"]
        swap = status["swap_bytes"]
    except OSError as exc:
        pss_reason = f"failed reading /proc/{pid}/status: {exc}"
    try:
        rollup = parse_smaps_rollup(
            (base / "smaps_rollup").read_text(encoding="utf-8", errors="replace")
        )
        if rollup["rss_bytes"] is not None:
            rss = rollup["rss_bytes"]
        pss = rollup["pss_bytes"]
        if rollup["swap_bytes"] is not None:
            swap = rollup["swap_bytes"]
        anon = rollup["anon_rss_bytes"]
        if pss is None:
            pss_reason = "Pss field missing in /proc/<pid>/smaps_rollup"
    except PermissionError:
        pss_reason = f"permission denied reading /proc/{pid}/smaps_rollup"
    except OSError as exc:
        pss_reason = f"failed reading /proc/{pid}/smaps_rollup: {exc}"
    return {
        "rss_bytes": rss,
        "hwm_bytes": hwm,
        "pss_bytes": pss,
        "pss_unavailable_reason": pss_reason if pss is None else None,
        "swap_bytes": swap,
        "anon_rss_bytes": anon,
    }


def parse_bpf_map_fdinfo(entries: dict[str, str]) -> dict:
    """Sum memlock for unique BPF map_ids visible in fdinfo entries.

    Entries must be only the fdinfo of the measured PID. Non-map fdinfo is
    ignored; duplicate fds referencing the same map_id are counted once.
    """
    maps: dict[str, int | None] = {}
    conflicts: set[str] = set()
    for text in entries.values():
        fields: dict[str, str] = {}
        for line in text.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
        map_id = fields.get("map_id")
        if not map_id:
            continue
        raw_memlock = fields.get("memlock")
        memlock: int | None = None
        if raw_memlock is not None:
            try:
                memlock = int(raw_memlock)
            except ValueError:
                memlock = None
        if map_id in maps:
            previous = maps[map_id]
            if previous is not None and memlock is not None and previous != memlock:
                conflicts.add(map_id)
            if previous is None:
                maps[map_id] = memlock
        else:
            maps[map_id] = memlock
    map_count = len(maps)
    if map_count == 0:
        return {
            "map_count": 0,
            "memlock_bytes": 0,
            "missing_reason": None,
        }
    missing_ids = [
        map_id for map_id, value in maps.items() if value is None or map_id in conflicts
    ]
    if missing_ids:
        return {
            "map_count": map_count,
            "memlock_bytes": None,
            "missing_reason": (
                "fdinfo missing or conflicting memlock for map ids: "
                + ",".join(sorted(missing_ids)[:8])
            ),
        }
    return {
        "map_count": map_count,
        "memlock_bytes": sum(int(value) for value in maps.values() if value is not None),
        "missing_reason": None,
    }


def read_bpf_map_memlock(pid: int) -> dict:
    base = Path(f"/proc/{pid}/fdinfo")
    entries: dict[str, str] = {}
    try:
        names = list(base.iterdir())
    except PermissionError:
        return {
            "map_count": None,
            "memlock_bytes": None,
            "missing_reason": f"permission denied reading {base}",
        }
    except OSError as exc:
        return {
            "map_count": None,
            "memlock_bytes": None,
            "missing_reason": f"failed reading {base}: {exc}",
        }
    read_errors = 0
    for entry in names:
        try:
            entries[entry.name] = entry.read_text(encoding="utf-8", errors="replace")
        except OSError:
            read_errors += 1
            continue
    result = parse_bpf_map_fdinfo(entries)
    if read_errors and result["missing_reason"] is None:
        result["fdinfo_read_errors"] = read_errors
    return result


def sample_process(pid: int) -> dict:
    try:
        comm, cpu_seconds = read_process_cpu(pid)
    except ProcessSampleError:
        raise
    memory = read_process_memory(pid)
    bpf = read_bpf_map_memlock(pid)
    return {
        "t_monotonic_s": time.monotonic(),
        "t_unix_ms": unix_ms(),
        "comm": comm,
        "cpu_core_seconds": cpu_seconds,
        **memory,
        "bpf_map_count": bpf.get("map_count"),
        "bpf_map_memlock_bytes": bpf.get("memlock_bytes"),
        "bpf_map_memlock_missing_reason": bpf.get("missing_reason"),
        "bpf_fdinfo_read_errors": bpf.get("fdinfo_read_errors"),
    }


def summarize_agent_samples(samples: list[dict]) -> dict:
    enriched = [dict(sample) for sample in samples]
    for index in range(1, len(enriched)):
        prev = enriched[index - 1]
        cur = enriched[index]
        dt = float(cur["t_monotonic_s"]) - float(prev["t_monotonic_s"])
        dc = float(cur["cpu_core_seconds"]) - float(prev["cpu_core_seconds"])
        if dt > 0 and dc >= 0:
            cur["cpu_one_core_percent_since_previous"] = dc / dt * 100.0
        else:
            cur["cpu_one_core_percent_since_previous"] = None
    if enriched:
        enriched[0]["cpu_one_core_percent_since_previous"] = None
    elapsed = 0.0
    if len(enriched) >= 2:
        elapsed = max(
            0.0,
            float(enriched[-1]["t_monotonic_s"]) - float(enriched[0]["t_monotonic_s"]),
        )
    cpu_total = None
    cpu_overall = None
    if len(enriched) >= 2:
        delta = float(enriched[-1]["cpu_core_seconds"]) - float(
            enriched[0]["cpu_core_seconds"]
        )
        cpu_total = max(0.0, delta)
        if elapsed > 0:
            cpu_overall = cpu_total / elapsed * 100.0
    interval_cpu = [
        sample["cpu_one_core_percent_since_previous"]
        for sample in enriched
        if sample.get("cpu_one_core_percent_since_previous") is not None
    ]
    rss_values = [s.get("rss_bytes") for s in enriched]
    pss_values = [s.get("pss_bytes") for s in enriched]
    bpf_values = [s.get("bpf_map_memlock_bytes") for s in enriched]
    bpf_counts = [s.get("bpf_map_count") for s in enriched]
    pss_reason = None
    if median_non_none(pss_values) is None:
        reasons = [
            s.get("pss_unavailable_reason")
            for s in enriched
            if s.get("pss_unavailable_reason")
        ]
        pss_reason = reasons[0] if reasons else "no PSS samples captured"
    bpf_reason = None
    if median_non_none(bpf_values) is None:
        reasons = [
            s.get("bpf_map_memlock_missing_reason")
            for s in enriched
            if s.get("bpf_map_memlock_missing_reason")
        ]
        bpf_reason = reasons[0] if reasons else "no BPF map memlock samples captured"
    summary = {
        "sample_count": len(enriched),
        "elapsed_s": elapsed,
        "cpu_core_seconds_total": cpu_total,
        "cpu_one_core_percent_overall": cpu_overall,
        "cpu_one_core_percent_sample_median": median_non_none(interval_cpu),
        "cpu_one_core_percent_sample_max": max_non_none(interval_cpu),
        "rss_bytes_median": median_non_none(rss_values),
        "rss_bytes_peak": max_non_none(rss_values),
        "pss_bytes_median": median_non_none(pss_values),
        "pss_bytes_peak": max_non_none(pss_values),
        "pss_missing_reason": pss_reason,
        "bpf_map_memlock_bytes_median": median_non_none(bpf_values),
        "bpf_map_memlock_bytes_peak": max_non_none(bpf_values),
        "bpf_map_memlock_missing_reason": bpf_reason,
        "bpf_map_count_median": median_non_none(bpf_counts),
        "cpu_sampling_method": "/proc/<pid>/stat process utime+stime",
        "memory_sampling_method": "/proc/<pid>/status + /proc/<pid>/smaps_rollup",
        "bpf_sampling_method": "/proc/<pid>/fdinfo unique map_id memlock",
    }
    return {"summary": summary, "samples": enriched}


@dataclasses.dataclass(frozen=True)
class PortPlan:
    flows_total: int
    c2s_flows: int
    s2c_flows: int
    client_send_base: int
    server_recv_base: int
    server_send_base: int
    client_recv_base: int


def plan_ports(flows: int) -> PortPlan:
    if flows < 2:
        raise ValueError("--flows must be at least 2 for bidirectional UDP")
    c2s = flows // 2
    s2c = flows - c2s
    block = max(c2s, s2c)
    client_send_base = 20_000
    server_recv_base = client_send_base + block
    server_send_base = server_recv_base + block
    client_recv_base = server_send_base + block
    if client_recv_base + block > 65_536:
        max_flows = (65_536 - client_send_base) // 4 * 2
        raise ValueError(
            f"--flows {flows} needs port range ending at "
            f"{client_recv_base + block - 1}; reduce --flows to <= {max_flows}"
        )
    return PortPlan(
        flows_total=flows,
        c2s_flows=c2s,
        s2c_flows=s2c,
        client_send_base=client_send_base,
        server_recv_base=server_recv_base,
        server_send_base=server_send_base,
        client_recv_base=client_recv_base,
    )


def resolve_workload(args: argparse.Namespace) -> dict:
    payload_bytes = int(args.payload_bytes)
    if not 1 <= payload_bytes <= 65_000:
        raise ValueError("--payload-bytes must be between 1 and 65000")
    if int(args.flows) < 2:
        raise ValueError("--flows must be at least 2")
    plan_ports(int(args.flows))
    pps_arg = args.pps
    mbps_arg = args.mbps
    if pps_arg is not None and mbps_arg is not None:
        derived = float(mbps_arg) * 1_000_000.0 / (payload_bytes * 8.0)
        if abs(derived - float(pps_arg)) > max(1.0, derived * 0.01):
            raise ValueError(
                f"--pps {pps_arg} conflicts with --mbps {mbps_arg} for "
                f"{payload_bytes}-byte payload (derived {derived:.3f} pps)"
            )
        pps = float(pps_arg)
        payload_mbps = float(mbps_arg)
    elif mbps_arg is not None:
        payload_mbps = float(mbps_arg)
        pps = payload_mbps * 1_000_000.0 / (payload_bytes * 8.0)
    elif pps_arg is not None:
        pps = float(pps_arg)
        payload_mbps = pps * payload_bytes * 8.0 / 1_000_000.0
    else:
        payload_mbps = DEFAULT_MBPS
        pps = payload_mbps * 1_000_000.0 / (payload_bytes * 8.0)
    if not math.isfinite(pps) or pps <= 0:
        raise ValueError("--pps/--mbps must resolve to a positive finite packet rate")
    if not math.isfinite(payload_mbps) or payload_mbps <= 0:
        raise ValueError("--mbps must be positive and finite")
    l3_mbps = pps * (payload_bytes + UDP_HEADER_BYTES + IPV4_HEADER_BYTES) * 8.0 / 1_000_000.0
    return {
        "protocol": "ipv4_udp_bidirectional_fixed_pps",
        "requested_pps_total": pps,
        "pps_per_direction": pps / 2.0,
        "flows_total": int(args.flows),
        "flows_client_to_server": int(args.flows) // 2,
        "flows_server_to_client": int(args.flows) - int(args.flows) // 2,
        "payload_bytes": payload_bytes,
        "requested_payload_mbps": payload_mbps,
        "requested_l3_mbps": l3_mbps,
        "socket_buffer_bytes": udp_socket_buffer_bytes(int(args.flows)),
        "mode": "fixed_pps",
    }


def write_json_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def run_udp_load(args: argparse.Namespace) -> int:
    role = args.role
    stop_requested = {"flag": False, "signal": None}

    def on_signal(signum: int, _frame) -> None:
        stop_requested["flag"] = True
        stop_requested["signal"] = signum

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, on_signal)
        except (ValueError, OSError):
            pass

    send_socks: list[socket.socket] = []
    recv_socks: list[socket.socket] = []
    selector: selectors.BaseSelector | None = None
    stats_handle = None
    try:
        needed = args.send_count + args.recv_count + 64
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < needed:
            if hard != resource.RLIM_INFINITY and hard < needed:
                raise RuntimeError(
                    f"RLIMIT_NOFILE hard limit {hard} < required {needed}; "
                    "reduce --flows or raise the limit"
                )
            resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))

        payload = bytes([0x5A]) * int(args.payload_bytes)
        recv_buffer = max(4096, int(args.payload_bytes) + 128)
        socket_buffer = udp_socket_buffer_bytes(
            int(args.send_count) + int(args.recv_count)
        )
        for index in range(int(args.send_count)):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, socket_buffer)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, socket_buffer)
            sock.bind((args.bind_ip, int(args.send_local_port_base) + index))
            sock.connect((args.remote_ip, int(args.send_remote_port_base) + index))
            sock.setblocking(False)
            send_socks.append(sock)
        for index in range(int(args.recv_count)):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, socket_buffer)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, socket_buffer)
            sock.bind((args.bind_ip, int(args.recv_local_port_base) + index))
            sock.setblocking(False)
            recv_socks.append(sock)
    except Exception as exc:
        for sock in send_socks + recv_socks:
            try:
                sock.close()
            except OSError:
                pass
        print(f"udp load {role} setup failed: {exc}", file=sys.stderr, flush=True)
        return 1

    try:
        selector = selectors.DefaultSelector()
        for sock in recv_socks:
            selector.register(sock, selectors.EVENT_READ)
        ready_path = Path(args.ready_path)
        ready_path.write_text(f"{os.getpid()}\n", encoding="ascii")
        go_path = Path(args.go_path)
        go_deadline = time.monotonic() + float(args.go_timeout)
        while not go_path.exists():
            if stop_requested["flag"]:
                return 0
            if time.monotonic() >= go_deadline:
                print(
                    f"udp load {role} timed out waiting for go file {go_path}",
                    file=sys.stderr,
                    flush=True,
                )
                return 1
            time.sleep(0.002)

        stats_handle = open(args.stats_path, "a", buffering=1, encoding="utf-8")
        payload_bytes = len(payload)
        rate = float(args.pps)
        duration = float(args.duration)
        start = time.monotonic()
        end_send = start + duration
        last_stats = start
        next_send_index = 0
        sent_packets = 0
        sent_bytes = 0
        attempted_packets = 0
        send_blocked = 0
        send_errors = 0
        send_error_sample = None
        recv_packets = 0
        recv_bytes = 0
        recv_errors = 0
        recv_error_sample = None

        def drain_events(timeout: float) -> None:
            nonlocal recv_packets, recv_bytes, recv_errors, recv_error_sample
            assert selector is not None
            try:
                events = selector.select(max(0.0, timeout))
            except OSError as exc:
                recv_errors += 1
                recv_error_sample = f"select: {type(exc).__name__}: {exc}"
                return
            for key, _mask in events:
                sock = key.fileobj
                while True:
                    try:
                        data = sock.recv(recv_buffer)
                    except BlockingIOError:
                        break
                    except OSError as exc:
                        recv_errors += 1
                        recv_error_sample = f"recv: {type(exc).__name__}: {exc}"
                        break
                    if not data:
                        break
                    recv_packets += 1
                    recv_bytes += len(data)

        def write_snapshot(now: float) -> None:
            assert stats_handle is not None
            stats_handle.write(
                json.dumps(
                    {
                        "role": role,
                        "elapsed_s": round(now - start, 6),
                        "sent_packets": sent_packets,
                        "sent_bytes": sent_bytes,
                        "recv_packets": recv_packets,
                        "recv_bytes": recv_bytes,
                        "send_blocked": send_blocked,
                        "send_errors": send_errors,
                        "recv_errors": recv_errors,
                    },
                    separators=(",", ":"),
                )
                + "\n"
            )

        write_snapshot(start)

        while not stop_requested["flag"]:
            now = time.monotonic()
            if now >= end_send:
                break
            target_index = int((now - start) * rate)
            due = target_index - next_send_index
            if due > 0:
                if due > 4096:
                    due = 4096
                for _ in range(due):
                    sock = send_socks[next_send_index % len(send_socks)]
                    next_send_index += 1
                    attempted_packets += 1
                    try:
                        written = sock.send(payload)
                        if written == payload_bytes:
                            sent_packets += 1
                            sent_bytes += written
                        else:
                            send_errors += 1
                            send_error_sample = f"short send {written}/{payload_bytes}"
                    except (BlockingIOError, InterruptedError) as exc:
                        send_blocked += 1
                        send_error_sample = f"{type(exc).__name__}: {exc}"
                    except OSError as exc:
                        send_errors += 1
                        send_error_sample = f"{type(exc).__name__}: {exc}"
                drain_events(0.0)
            else:
                next_time = start + (next_send_index + 1) / rate
                wait = min(0.002, max(0.0, next_time - time.monotonic()))
                drain_events(wait)
            now = time.monotonic()
            if now - last_stats >= float(args.stats_interval):
                write_snapshot(now)
                last_stats = now

        send_end = time.monotonic()
        send_elapsed = max(0.000001, send_end - start)
        write_snapshot(send_end)
        scheduled_total = int(duration * rate)
        unsent_scheduled = max(0, scheduled_total - attempted_packets)
        drain_deadline = time.monotonic() + float(args.drain_seconds)
        while not stop_requested["flag"] and time.monotonic() < drain_deadline:
            remaining = drain_deadline - time.monotonic()
            drain_events(min(0.05, max(0.0, remaining)))
        final = {
            "role": role,
            "flows_send": int(args.send_count),
            "flows_recv": int(args.recv_count),
            "send_local_port_base": int(args.send_local_port_base),
            "send_remote_port_base": int(args.send_remote_port_base),
            "recv_local_port_base": int(args.recv_local_port_base),
            "target_pps_per_direction": rate,
            "payload_bytes": payload_bytes,
            "send_elapsed_s": send_elapsed,
            "attempted_packets": attempted_packets,
            "sent_packets": sent_packets,
            "sent_bytes": sent_bytes,
            "unsent_scheduled_packets": unsent_scheduled,
            "send_blocked": send_blocked,
            "send_errors": send_errors,
            "send_error_sample": send_error_sample,
            "recv_packets": recv_packets,
            "recv_bytes": recv_bytes,
            "recv_errors": recv_errors,
            "recv_error_sample": recv_error_sample,
            "drain_seconds": float(args.drain_seconds),
            "socket_buffer_bytes": socket_buffer,
            "signal_stopped": bool(stop_requested["flag"]),
            "signal": stop_requested["signal"],
            "return_code": 0 if not stop_requested["flag"] else 2,
        }
        write_json_atomic(Path(args.final_path), final)
        return int(final["return_code"])
    except Exception as exc:
        print(f"udp load {role} failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 1
    finally:
        if stats_handle is not None:
            try:
                stats_handle.close()
            except OSError:
                pass
        if selector is not None:
            try:
                selector.close()
            except OSError:
                pass
        for sock in send_socks + recv_socks:
            try:
                sock.close()
            except OSError:
                pass


def build_udp_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--role", choices=("client", "server"), required=True)
    parser.add_argument("--bind-ip", required=True)
    parser.add_argument("--remote-ip", required=True)
    parser.add_argument("--send-count", type=int, required=True)
    parser.add_argument("--send-local-port-base", type=int, required=True)
    parser.add_argument("--send-remote-port-base", type=int, required=True)
    parser.add_argument("--recv-count", type=int, required=True)
    parser.add_argument("--recv-local-port-base", type=int, required=True)
    parser.add_argument("--pps", type=float, required=True)
    parser.add_argument("--payload-bytes", type=int, required=True)
    parser.add_argument("--duration", type=float, required=True)
    parser.add_argument("--stats-interval", type=float, default=DEFAULT_STATS_INTERVAL_S)
    parser.add_argument("--drain-seconds", type=float, default=DEFAULT_DRAIN_SECONDS)
    parser.add_argument("--go-timeout", type=float, default=60.0)
    parser.add_argument("--ready-path", required=True)
    parser.add_argument("--go-path", required=True)
    parser.add_argument("--stats-path", required=True)
    parser.add_argument("--final-path", required=True)
    return parser


def summarize_traffic(
    workload: dict,
    client_final: dict,
    server_final: dict,
    client_snapshots: list[dict],
    server_snapshots: list[dict],
) -> dict:
    payload_bytes = int(workload["payload_bytes"])

    def direction(
        sent: int,
        received: int,
        send_elapsed_s: float,
    ) -> dict:
        lost = max(0, int(sent) - int(received))
        unexpected_extra = max(0, int(received) - int(sent))
        ratio = lost / sent if sent > 0 else None
        actual_pps = sent / send_elapsed_s if send_elapsed_s > 0 else None
        payload_mbps = (
            sent * payload_bytes * 8.0 / 1_000_000.0 / send_elapsed_s
            if send_elapsed_s > 0
            else None
        )
        l3_mbps = (
            sent * (payload_bytes + UDP_HEADER_BYTES + IPV4_HEADER_BYTES) * 8.0 / 1_000_000.0 / send_elapsed_s
            if send_elapsed_s > 0
            else None
        )
        return {
            "sent_packets": int(sent),
            "received_packets": int(received),
            "lost_packets": lost,
            "unexpected_extra_packets": unexpected_extra,
            "loss_ratio": ratio,
            "send_elapsed_s": send_elapsed_s,
            "actual_pps": actual_pps,
            "actual_payload_mbps": payload_mbps,
            "actual_l3_mbps": l3_mbps,
        }

    c2s = direction(
        int(client_final.get("sent_packets", 0)),
        int(server_final.get("recv_packets", 0)),
        float(client_final.get("send_elapsed_s", 0.0) or 0.0),
    )
    s2c = direction(
        int(server_final.get("sent_packets", 0)),
        int(client_final.get("recv_packets", 0)),
        float(server_final.get("send_elapsed_s", 0.0) or 0.0),
    )
    total_sent = c2s["sent_packets"] + s2c["sent_packets"]
    total_received = c2s["received_packets"] + s2c["received_packets"]
    total_lost = c2s["lost_packets"] + s2c["lost_packets"]
    total_ratio = total_lost / total_sent if total_sent > 0 else None

    def median_interval_pps(snapshots: list[dict]) -> float | None:
        rates: list[float] = []
        for prev, cur in zip(snapshots, snapshots[1:]):
            try:
                dt = float(cur["elapsed_s"]) - float(prev["elapsed_s"])
                ds = float(cur["sent_packets"]) - float(prev["sent_packets"])
            except (KeyError, TypeError, ValueError):
                continue
            if dt > 0.01 and ds >= 0:
                rates.append(ds / dt)
        if not rates:
            return None
        return float(statistics.median(rates))

    c2s_median = median_interval_pps(client_snapshots)
    s2c_median = median_interval_pps(server_snapshots)
    total_median = (
        c2s_median + s2c_median
        if c2s_median is not None and s2c_median is not None
        else None
    )
    total_actual_pps = (
        (c2s["actual_pps"] or 0.0) + (s2c["actual_pps"] or 0.0)
        if c2s["actual_pps"] is not None and s2c["actual_pps"] is not None
        else None
    )
    total_payload_mbps = (
        (c2s["actual_payload_mbps"] or 0.0) + (s2c["actual_payload_mbps"] or 0.0)
        if c2s["actual_payload_mbps"] is not None
        and s2c["actual_payload_mbps"] is not None
        else None
    )
    total_l3_mbps = (
        (c2s["actual_l3_mbps"] or 0.0) + (s2c["actual_l3_mbps"] or 0.0)
        if c2s["actual_l3_mbps"] is not None and s2c["actual_l3_mbps"] is not None
        else None
    )
    return {
        "target": {
            "pps_total": workload["requested_pps_total"],
            "pps_per_direction": workload["pps_per_direction"],
            "payload_mbps": workload["requested_payload_mbps"],
            "l3_mbps": workload["requested_l3_mbps"],
        },
        "client_to_server": c2s,
        "server_to_client": s2c,
        "totals": {
            "sent_packets": total_sent,
            "received_packets": total_received,
            "lost_packets": total_lost,
            "loss_ratio": total_ratio,
            "actual_pps": total_actual_pps,
            "actual_payload_mbps": total_payload_mbps,
            "actual_l3_mbps": total_l3_mbps,
            "median_interval_pps_total": total_median,
            "median_interval_pps_client_to_server": c2s_median,
            "median_interval_pps_server_to_client": s2c_median,
        },
        "helpers": {
            "client": client_final,
            "server": server_final,
        },
        "client_stats_snapshots": client_snapshots,
        "server_stats_snapshots": server_snapshots,
    }


def parse_stats_jsonl(path: Path) -> list[dict]:
    lines: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return lines
    for raw in text.splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            lines.append(item)
    return lines


def active_settings() -> dict:
    return qe2e.desired_settings()


def active_only_settings() -> dict:
    settings = qe2e.desired_settings()
    settings["passive_enabled"] = False
    settings["active_enabled"] = True
    return settings


def default_passive_settings() -> dict:
    settings = qe2e.desired_settings()
    settings["active_enabled"] = False
    settings["targets"] = []
    return settings


def full_pro_settings() -> dict:
    settings = qe2e.desired_settings()
    settings["deep_enabled"] = True
    settings["retransmission_enabled"] = True
    settings["congestion_enabled"] = True
    return settings


def target_signature(target: dict) -> tuple:
    keys = (
        "id",
        "label",
        "host",
        "family",
        "method",
        "port",
        "path",
        "interval_seconds",
        "timeout_ms",
        "enabled",
        "confirmed",
    )
    return tuple(target.get(key) for key in keys)


def desired_matches(current: dict | None, target: dict) -> bool:
    if not isinstance(current, dict):
        return False
    for key in (
        "enabled",
        "passive_enabled",
        "active_enabled",
        "deep_enabled",
        "retransmission_enabled",
        "congestion_enabled",
    ):
        if bool(current.get(key, False)) != bool(target[key]):
            return False
    for key in ("upload_bps", "download_bps"):
        try:
            if int(current.get(key, 0) or 0) != int(target[key]):
                return False
        except (TypeError, ValueError):
            return False
    current_targets = current.get("targets") or []
    if not isinstance(current_targets, list):
        return False
    return [target_signature(item) for item in current_targets] == [
        target_signature(item) for item in target["targets"]
    ]


class ResourceCollectorManager(qe2e.CollectorManager):
    def env(self) -> dict[str, str]:
        env = super().env()
        overrides = self.e2e.collector_env_overrides()
        env.update(overrides)
        return env


class QualityResourceRunner(qe2e.QualityAgentE2E):
    def __init__(self, args: argparse.Namespace) -> None:
        mock_classifierd = getattr(
            args, "mock_classifierd", "target/debug/examples/mock-classifierd"
        )
        base_args = qe2e.build_parser().parse_args(
            [
                "--agent",
                args.candidate_agent,
                "--collector",
                args.collector,
                "--storage-backend",
                "local",
                "--mock-classifierd",
                mock_classifierd,
                "--startup-timeout",
                str(args.startup_timeout),
                "--observation-timeout",
                str(args.observation_timeout),
                "--config-timeout",
                str(args.config_timeout),
                "--shutdown-timeout",
                str(args.shutdown_timeout),
            ]
        )
        super().__init__(base_args)
        self.resource_args = args
        self.baseline_binary: Path | None = None
        self.candidate_binary: Path | None = None
        self.current_scenario: str | None = None
        self.traffic_procs: list[tuple[subprocess.Popen, Path]] = []
        self.shared_credentials: bytes | None = None
        self.pro_requested = SCENARIO_PRO_FULL in args.scenarios
        self.license_server: ProLicenseMockServer | None = None
        self.license_mode = "community"
        self.license_activation: dict | None = None
        self.round_results: dict[str, list[dict]] = {name: [] for name in ALL_SCENARIOS}
        self.report: dict = self.build_report_skeleton()

    def note(self, message: str) -> None:
        print(f"[quality-resources] {message}", file=sys.stderr, flush=True)

    def sanitize(self, text: str) -> str:
        return qe2e.sanitize_text(str(text), self.secrets)

    def build_report_skeleton(self) -> dict:
        args = self.resource_args
        return {
            "schema_version": 1,
            "tool": "quality_resources",
            "status": "running",
            "result": None,
            "stage": "init",
            "error": None,
            "generated_at_unix_ms": unix_ms(),
            "config": {
                "smoke": bool(args.smoke),
                "duration_s": float(args.duration),
                "rounds": int(args.rounds),
                "warmup_s": float(args.warmup),
                "sample_interval_s": float(args.sample_interval),
                "traffic_stats_interval_s": float(args.stats_interval),
                "traffic_drain_seconds": float(args.drain_seconds),
                "scenarios_requested": list(args.scenarios),
                "scenarios_not_measured": [
                    name for name in ALL_SCENARIOS if name not in args.scenarios
                ],
                "default_scenarios": list(SCENARIOS),
                "opt_in_scenarios": list(OPT_IN_SCENARIOS),
                "workload": args.resolved_workload,
                "binaries": {},
                "isolation": {},
                "pro_license": {
                    "requested": self.pro_requested,
                    "test_key_id": PRO_TEST_KEY_ID,
                    "public_key_hex": PRO_TEST_PUBLIC_KEY_HEX,
                    "collector_public_keys_env": PRO_TEST_PUBLIC_KEY_ENTRY,
                },
            },
            "enrollment": {},
            "scenarios": {
                name: {
                    "description": SCENARIO_DESCRIPTIONS[name],
                    "quality_applicable": name
                    not in (SCENARIO_BASELINE_OLD, SCENARIO_QUALITY_DISABLED),
                    "rounds": self.round_results[name],
                    "median": {},
                    "missing_metrics": {},
                }
                for name in ALL_SCENARIOS
            },
            "pro_license": {
                "requested": self.pro_requested,
                "activation": None,
                "downgrade": None,
            },
            "limitations": list(LIMITATIONS),
            "cleanup": {"errors": [], "workdir_removed": None},
        }


    def preflight(self) -> None:
        if not self.resource_args.baseline_agent:
            raise qe2e.StageError(
                "--baseline-agent (or NETQMON_BASELINE_AGENT_BIN) is required"
            )
        super().preflight()
        self.candidate_binary = self.agent_binary
        assert self.candidate_binary is not None
        self.baseline_binary = self.resolve_binary(
            self.resource_args.baseline_agent, "baseline agent"
        )
        assert self.collector_binary is not None
        binaries = {
            "baseline_old": binary_info(self.baseline_binary, "baseline old Agent"),
            "candidate": binary_info(self.candidate_binary, "candidate Agent"),
            "collector": binary_info(self.collector_binary, "temporary Collector"),
        }
        if self.pro_requested:
            mock_classifierd = getattr(
                self.resource_args,
                "mock_classifierd",
                "target/debug/examples/mock-classifierd",
            )
            self.mock_classifier_binary = self.resolve_binary(
                mock_classifierd, "mock-classifierd"
            )
            binaries["mock_classifierd"] = binary_info(
                self.mock_classifier_binary, "public mock-classifierd example"
            )
            embedded = collector_binary_contains_test_key(self.collector_binary)
            self.report["config"]["pro_license"].update(
                {
                    "collector_test_key_embedded": embedded,
                    "mock_classifierd": str(self.mock_classifier_binary),
                    "mock_cloud_endpoint": "loopback 127.0.0.1 ephemeral HTTP",
                    "license_state_path": "temporary workdir/license.json",
                }
            )
            if not embedded:
                raise qe2e.StageError(
                    "candidate_pro_full requires --collector to be built with the "
                    "test-only Pro trust anchor "
                    f"(NETQMON_QUALITY_PUBLIC_KEYS={PRO_TEST_PUBLIC_KEY_ENTRY}); "
                    "the supplied Collector binary does not embed that public key. "
                    "Rebuild a disposable Collector for this scenario or select the "
                    "Community/active-only scenarios instead."
                )
        self.report["config"]["binaries"] = binaries
        self.report["config"]["isolation"] = {
            "platform": platform.system(),
            "kernel_release": platform.release(),
            "machine": platform.machine(),
            "euid": os.geteuid(),
            "self_net_ns_inode": os.stat("/proc/self/ns/net").st_ino,
            "self_mnt_ns_inode": os.stat("/proc/self/ns/mnt").st_ino,
            "pid1_net_ns_inode": os.stat("/proc/1/ns/net").st_ino,
            "pid1_mnt_ns_inode": os.stat("/proc/1/ns/mnt").st_ino,
            "host_network_namespace_refused": True,
            "host_mount_namespace_refused": True,
            "namespace_preflight": "passed reuse of quality_agent_e2e preflight",
        }

    def binary_for_scenario(self, scenario: str) -> Path:
        if scenario == SCENARIO_BASELINE_OLD:
            assert self.baseline_binary is not None
            return self.baseline_binary
        assert self.candidate_binary is not None
        return self.candidate_binary

    def prepare_jail(self, label: str, binary: Path) -> None:
        assert self.workdir is not None
        self.agent_binary = binary
        root = self.workdir / f"rootfs-{label}"
        root.mkdir(mode=0o755, exist_ok=True)
        self.jail = root
        self.setup_jail()

    def clean_jail_runtime(self) -> None:
        assert self.jail is not None
        for relative in ("etc/netqmon", "var/run", "tmp"):
            directory = self.jail / relative
            directory.mkdir(parents=True, exist_ok=True)
            for child in list(directory.iterdir()):
                try:
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                except OSError:
                    pass
        assert self.shared_credentials is not None
        credential_path = self.credentials_path()
        credential_path.write_bytes(self.shared_credentials)
        os.chmod(credential_path, 0o600)

    def agent_env(self) -> dict[str, str]:
        env = super().agent_env()
        scenario = self.current_scenario
        if scenario == SCENARIO_BASELINE_OLD:
            for key in list(env):
                if key.startswith("NETQMON_QUALITY_"):
                    env.pop(key)
        elif scenario == SCENARIO_QUALITY_DISABLED:
            env["NETQMON_QUALITY_ENABLED"] = "false"
        return env

    def collector_env_overrides(self) -> dict[str, str]:
        if self.license_server is not None:
            return {"NETQMON_CLOUD_API_URL": self.license_server.url}
        return {}

    def start_services(self) -> None:
        assert self.collector_binary is not None
        if self.pro_requested:
            self.start_mock_classifierd()
            self.license_server = ProLicenseMockServer().start()
            self.report["config"]["pro_license"]["mock_cloud_url"] = (
                self.license_server.url
            )
        self.collector = ResourceCollectorManager(self, self.collector_binary)
        self.collector.start(self.args.startup_timeout)
        self.proxy = qe2e.TinyProxy(self.collector.public_port)
        self.proxy.start()
        self.api = qe2e.InternalApi(
            self.collector.internal_port,
            self.admin_user,
            self.admin_password,
            self.secrets,
        )
        self.api.authenticate()

    def read_license_file_summary(self) -> dict:
        if self.workdir is None:
            return read_license_file_summary(Path("/nonexistent/license.json"))
        return read_license_file_summary(self.workdir / "license.json")

    def read_collector_license_status(self) -> dict:
        assert self.api is not None
        status, _, data = self.api.request("GET", "/internal/settings/license")
        if status != 200:
            raise qe2e.StageError(
                f"GET /internal/settings/license returned HTTP {status}"
            )
        payload = json.loads(data)
        if not isinstance(payload, dict) or payload.get("schema_version") != 1:
            raise qe2e.StageError("GET /internal/settings/license returned unexpected envelope")
        data_payload = payload.get("data")
        if not isinstance(data_payload, dict):
            raise qe2e.StageError("GET /internal/settings/license returned invalid data")
        return {
            key: data_payload.get(key)
            for key in (
                "installation_id",
                "activated",
                "edition",
                "license_status",
                "lease_valid_until",
                "last_success_at",
                "last_error",
            )
        }

    def ensure_collector_license_mode(self, scenario: str) -> None:
        if not self.pro_requested:
            return
        target = "pro" if scenario == SCENARIO_PRO_FULL else "community"
        if self.license_mode == target:
            return
        if target == "pro":
            self.activate_pro_license()
        else:
            self.downgrade_to_community_license()
        self.license_mode = target

    def activate_pro_license(self) -> None:
        assert self.api is not None and self.license_server is not None
        self.stage = "license-activate"
        self.license_server.set_mode("pro")
        body = json.dumps({"license_key": PRO_TEST_LICENSE_KEY}).encode("utf-8")
        status, _, data = self.api.request(
            "POST",
            "/internal/settings/license/activate",
            body,
            {"Content-Type": "application/json"},
            timeout=15.0,
        )
        if status != 200:
            detail = ""
            try:
                parsed = json.loads(data)
                error = parsed.get("error") if isinstance(parsed, dict) else None
                if isinstance(error, dict):
                    detail = f": {error.get('code')}: {error.get('message')}"
                elif error:
                    detail = f": {error}"
            except (json.JSONDecodeError, UnicodeDecodeError):
                pass
            raise qe2e.StageError(
                f"test Pro license activation failed: HTTP {status}{self.sanitize(detail)}"
            )
        try:
            activation = json.loads(data)["data"]
        except (KeyError, json.JSONDecodeError, TypeError, UnicodeDecodeError) as exc:
            raise qe2e.StageError("test Pro license activation returned invalid JSON") from exc
        artifact = self.read_license_file_summary()
        artifact_errors = pro_license_artifact_errors(artifact)
        if artifact_errors:
            raise qe2e.StageError(
                "test Pro license artifact is missing required signature or capability: "
                + "; ".join(artifact_errors)
            )
        if (
            not activation.get("activated")
            or activation.get("edition") != "pro"
            or activation.get("license_status") != "active"
        ):
            raise qe2e.StageError(
                "test Pro license activation did not report an active Pro installation: "
                f"activated={activation.get('activated')!r} "
                f"edition={activation.get('edition')!r} "
                f"license_status={activation.get('license_status')!r} "
                f"last_error={self.sanitize(str(activation.get('last_error')))}"
            )
        quality_status = self.api.quality("status")
        status_error = pro_status_error(quality_status, True, SCENARIO_PRO_FULL)
        if status_error:
            raise qe2e.StageError(status_error)
        license_status = self.read_collector_license_status()
        if (
            license_status.get("edition") != "pro"
            or license_status.get("license_status") != "active"
        ):
            raise qe2e.StageError(
                "Collector license endpoint did not report active Pro after activation: "
                f"edition={license_status.get('edition')!r} "
                f"license_status={license_status.get('license_status')!r} "
                f"last_error={self.sanitize(str(license_status.get('last_error')))}"
            )
        self.license_activation = {
            "activated_at_unix_ms": unix_ms(),
            "license_artifact": artifact,
            "collector_license_status": {
                key: value
                for key, value in license_status.items()
                if key not in ("installation_id",)
            },
            "collector_quality_status": {
                "pro": quality_status.get("pro"),
                "status": quality_status.get("status"),
                "reason_codes": quality_status.get("reason_codes"),
            },
            "license_endpoint_stats": self.license_server.stats(),
            "test_key": {
                "key_id": PRO_TEST_KEY_ID,
                "public_key_hex": PRO_TEST_PUBLIC_KEY_HEX,
                "trust_anchor_env": (
                    f"NETQMON_QUALITY_PUBLIC_KEYS={PRO_TEST_PUBLIC_KEY_ENTRY}"
                ),
            },
        }
        self.report["pro_license"]["activation"] = self.license_activation
        self.write_report()

    def downgrade_to_community_license(self) -> None:
        assert self.api is not None and self.license_server is not None
        self.stage = "license-downgrade"
        self.license_server.set_mode("community")
        status, _, _data = self.api.request(
            "POST",
            "/internal/settings/license/check",
            b"{}",
            {"Content-Type": "application/json"},
            timeout=15.0,
        )
        def community_ready() -> dict | None:
            current = self.api.quality("status")
            return current if current.get("pro") is False else None

        try:
            quality_status = self.wait_for(
                "Collector downgrade to Community after test license revocation",
                community_ready,
                timeout=15.0,
                interval=0.2,
            )
        except qe2e.StageError as exc:
            raise qe2e.StageError(
                "Collector did not return to Community pro=false after the test "
                f"license check rejection (HTTP {status}): {exc}"
            ) from exc
        self.report["pro_license"]["downgrade"] = {
            "downgraded_at_unix_ms": unix_ms(),
            "check_http_status": status,
            "collector_quality_status": {
                "pro": quality_status.get("pro"),
                "status": quality_status.get("status"),
            },
            "license_artifact": self.read_license_file_summary(),
            "license_endpoint_stats": self.license_server.stats(),
        }
        self.write_report()

    def enroll_agent(self) -> None:
        assert self.api is not None and self.proxy is not None
        first_scenario = self.resource_args.scenarios[0]
        self.current_scenario = first_scenario
        self.prepare_jail("enroll", self.binary_for_scenario(first_scenario))
        self.start_agent("enroll")
        self.gateway_id = self.wait_for(
            "gateway enrollment",
            self.current_gateway_id,
            timeout=self.args.startup_timeout,
            interval=0.2,
        )
        self.secrets.add(self.gateway_id)
        self.wait_for(
            "credentials file written by Agent",
            lambda: self.credentials_path().is_file()
            and self.credentials_path().stat().st_size > 0,
            timeout=self.args.startup_timeout,
            interval=0.1,
        )
        credentials = qe2e.parse_credentials_file(self.credentials_path())
        self.refresh_secrets_from_credentials()
        if credentials.get("gateway_id") != self.gateway_id:
            raise qe2e.StageError(
                "persisted credentials gateway_id does not match enrolled gateway"
            )
        mode = self.credentials_path().stat().st_mode & 0o777
        if mode != 0o600:
            raise qe2e.StageError(f"credential file mode is {oct(mode)}, expected 0600")
        self.shared_credentials = self.credentials_path().read_bytes()
        stop_result = self.stop_agent_record(require_graceful=True)
        enroll_requests = proxy_path_total(
            self.proxy.state.stats(), "/v1/ingest/enroll"
        )
        if enroll_requests != 1:
            raise qe2e.StageError(
                f"expected exactly one successful Agent enrollment request, got {enroll_requests}"
            )
        self.report["enrollment"] = {
            "status": "registered",
            "agent_scenario_used": first_scenario,
            "enroll_requests": enroll_requests,
            "credentials_mode": "0600",
            "credentials_reused_across_rounds": True,
            "agent_stop": stop_result,
        }

    def stop_agent_record(self, require_graceful: bool = True) -> dict:
        proc = self.agent
        if proc is None:
            return {"stopped": True, "already_stopped": True}
        self.stop_agent(require_graceful=require_graceful)
        return {
            "stopped": True,
            "exit_code": proc.returncode,
            "forced": proc.returncode not in (0, None) and require_graceful,
        }


    def ensure_desired_settings(self, scenario: str) -> tuple[dict, int]:
        assert self.api is not None
        target = settings_for_scenario(scenario)
        current = self.api.config()
        current_desired = current.get("desired")
        if desired_matches(current_desired, target):
            return target, int(current.get("revision", 0))
        result = self.api.put_config(target, int(current.get("revision", 0)))
        return target, int(result["revision"])

    def read_local_quality_status(self) -> dict:
        if self.jail is None:
            return {"present": False, "text": None}
        path = self.jail / "var" / "run" / "netqmon-quality.status"
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:4096]
        except OSError:
            return {"present": False, "text": None}
        return {"present": True, "text": self.sanitize(text.strip())}

    def read_config_ack_seen(self) -> int | None:
        assert self.workdir is not None
        path = self.workdir / "quality.sqlite3"
        if not path.is_file():
            return None
        uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=2.0)
            try:
                row = conn.execute(
                    "SELECT seen FROM quality_config_ack WHERE gateway=?",
                    (self.gateway_id,),
                ).fetchone()
            finally:
                conn.close()
        except sqlite3.Error:
            return None
        return int(row[0]) if row else None

    def wait_quality_config_applied(
        self,
        scenario: str,
        expected_revision: int,
        desired: dict,
        proxy_before: dict,
        agent_started_ms: int,
    ) -> dict:
        assert self.api is not None and self.proxy is not None
        expect = scenario_expectations(scenario)
        expected_fields = (
            ("enabled", "quality_enabled"),
            ("passive_enabled", "passive_enabled"),
            ("active_enabled", "active_enabled"),
            ("deep_enabled", "deep_enabled"),
            ("retransmission_enabled", "retransmission_enabled"),
            ("congestion_enabled", "congestion_enabled"),
        )

        def applied() -> dict | None:
            stats = self.proxy.state.stats()
            deltas = proxy_deltas(proxy_before, stats)
            if deltas["/v1/agent/quality/config/sync"] < 2:
                return None
            ack_seen = self.read_config_ack_seen()
            if ack_seen is None or ack_seen < agent_started_ms:
                return None
            config = self.api.config()
            if int(config.get("revision", -1)) != expected_revision:
                return None
            ack_status = config.get("ack_status")
            effective = config.get("effective") or {}
            reasons = config.get("reasons") or []
            if ack_status in ("partial", "rejected", "local_disabled", "unsupported"):
                if scenario == SCENARIO_PRO_FULL:
                    missing = full_pro_effective_errors(effective)
                    raise qe2e.StageError(
                        f"{scenario} requires full Pro effective capabilities; Agent ACK "
                        f"status={ack_status!r} reasons={reasons!r} invalid/missing effective "
                        f"fields={missing!r}. Missing Agent capabilities include deep/"
                        "retransmission (passive quality must be available and flow "
                        "offloading disabled) and congestion; the signed Pro license and "
                        "public mock-classifierd quality_pro_v1 capability are required."
                    )
                raise qe2e.StageError(
                    f"{scenario} quality config was not fully applied: ACK "
                    f"status={ack_status!r} reasons={reasons!r} "
                    f"effective={effective!r}"
                )
            if ack_status != "applied":
                return None
            for field, expectation_key in expected_fields:
                actual = bool(effective.get(field, False))
                expected = bool(expect[expectation_key])
                if actual != expected:
                    raise qe2e.StageError(
                        f"{scenario} Agent effective field {field} is {actual}, "
                        f"expected {expected}; reasons={reasons!r} "
                        f"effective={effective!r}"
                    )
            if expect["active_enabled"]:
                if effective.get("active_enabled") is not True:
                    return None
                actual_by_id = {
                    item.get("id"): item for item in effective.get("targets", [])
                }
                for target in desired["targets"]:
                    actual = actual_by_id.get(target["id"])
                    if not actual or not actual.get("enabled") or not actual.get("confirmed"):
                        return None
            elif effective.get("active_enabled") is True:
                raise qe2e.StageError(
                    f"{scenario} unexpectedly reports active_enabled=true"
                )
            if scenario == SCENARIO_PRO_FULL:
                missing = full_pro_effective_errors(effective)
                if missing:
                    raise qe2e.StageError(
                        f"{scenario} requires full Pro effective capabilities; missing or "
                        f"false fields={missing!r}; reasons={reasons!r}"
                    )
            return config

        return self.wait_for(
            f"{scenario} quality config ACK applied",
            applied,
            timeout=self.args.config_timeout,
            interval=0.5,
        )

    def read_active_target_buckets_since(
        self, since_ms: int, target_ids: set[str]
    ) -> list[dict] | None:
        assert self.workdir is not None
        path = self.workdir / "quality.sqlite3"
        if not path.is_file():
            return None
        uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=2.0)
            try:
                rows = conn.execute(
                    "SELECT id, method, latest_observed_at FROM quality_bucket "
                    "WHERE gateway_id=? AND dimension='target' AND latest_observed_at>=?",
                    (self.gateway_id, int(since_ms)),
                ).fetchall()
            finally:
                conn.close()
        except sqlite3.Error:
            return None
        return [
            {"id": row[0], "method": row[1], "latest_observed_at": int(row[2])}
            for row in rows
            if row[0] in target_ids
        ]

    def read_congestion_status(self) -> str | None:
        assert self.workdir is not None
        path = self.workdir / "quality.sqlite3"
        if not path.is_file():
            return None
        uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=2.0)
            try:
                row = conn.execute(
                    "SELECT reason FROM congestion_status WHERE gateway=?",
                    (self.gateway_id,),
                ).fetchone()
            finally:
                conn.close()
        except sqlite3.Error:
            return None
        return str(row[0]) if row else None

    def read_deep_bucket_count_since(self, since_ms: int) -> int | None:
        assert self.workdir is not None
        path = self.workdir / "quality.sqlite3"
        if not path.is_file():
            return None
        uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=2.0)
            try:
                row = conn.execute(
                    "SELECT COUNT(*) FROM quality_bucket WHERE gateway_id=? "
                    "AND deep=1 AND latest_observed_at>=?",
                    (self.gateway_id, int(since_ms)),
                ).fetchone()
            finally:
                conn.close()
        except sqlite3.Error:
            return None
        return int(row[0]) if row else None

    def wait_quality_reporting(
        self,
        scenario: str,
        proxy_before: dict,
        desired: dict,
        agent_started_ms: int,
    ) -> dict:
        assert self.api is not None and self.proxy is not None
        expect = scenario_expectations(scenario)
        tier = "Pro" if expect["pro"] else "basic-tier"
        status = self.wait_for(
            f"{scenario} {tier} quality status with health report",
            lambda: self._quality_status_if_ready(proxy_before, scenario),
            timeout=self.args.observation_timeout,
            interval=0.5,
        )
        if expect["active_enabled"]:
            target_ids = {target["id"] for target in desired["targets"]}
            required = {qe2e.TARGET_TCP, qe2e.TARGET_DNS} & target_ids
            if required:
                def active_observed() -> list[dict] | None:
                    rows = self.read_active_target_buckets_since(
                        agent_started_ms, required
                    )
                    if rows is None:
                        return None
                    found = {row["id"] for row in rows}
                    return rows if required <= found else None

                self.wait_for(
                    f"active target observations for {scenario}",
                    active_observed,
                    timeout=self.args.observation_timeout,
                    interval=0.5,
                )
        if scenario == SCENARIO_PRO_FULL:
            def classifier_ready() -> bool:
                reason = self.read_congestion_status()
                if reason in PRO_CLASSIFIER_REASON_HELP:
                    raise qe2e.StageError(
                        f"{scenario} requires classifier quality_pro_v1 capability: "
                        f"congestion status reason={reason!r} "
                        f"({PRO_CLASSIFIER_REASON_HELP[reason]})"
                    )
                return reason == "ready"

            self.wait_for(
                f"{scenario} classifier quality_pro_v1 congestion status ready",
                classifier_ready,
                timeout=self.args.observation_timeout,
                interval=0.5,
            )
        return status

    def _quality_status_if_ready(
        self, proxy_before: dict, scenario: str
    ) -> dict | None:
        assert self.api is not None and self.proxy is not None
        stats = self.proxy.state.stats()
        deltas = proxy_deltas(proxy_before, stats)
        if deltas["/v1/ingest/quality"] < 1:
            return None
        status = self.api.quality("status")
        expect_pro = scenario_expectations(scenario)["pro"]
        error = pro_status_error(status, expect_pro, scenario)
        if error:
            raise qe2e.StageError(error)
        if status.get("gateway_id") != self.gateway_id:
            raise qe2e.StageError("quality status gateway mismatch")
        if scenario == SCENARIO_PRO_FULL:
            reasons = status.get("reason_codes") or []
            bad = [
                reason for reason in reasons if reason in PRO_CLASSIFIER_REASON_HELP
            ]
            if bad:
                details = ", ".join(
                    f"{reason} ({PRO_CLASSIFIER_REASON_HELP[reason]})" for reason in bad
                )
                raise qe2e.StageError(
                    f"{scenario} requires classifier quality_pro_v1 capability: {details}"
                )
        if not status.get("last_report_ms"):
            return None
        return status

    def start_udp_helpers(self, scenario: str, round_no: int) -> dict:
        assert self.workdir is not None
        plan = plan_ports(int(self.resource_args.resolved_workload["flows_total"]))
        payload_mbps_state: dict = self.resource_args.resolved_workload
        round_dir = self.workdir / f"traffic-{scenario}-r{round_no}"
        round_dir.mkdir(parents=True, exist_ok=True)
        paths = {
            "client": {
                "ready": round_dir / "client.ready",
                "go": round_dir / "go",
                "stats": round_dir / "client.stats.jsonl",
                "final": round_dir / "client.final.json",
                "log": round_dir / "client.log",
            },
            "server": {
                "ready": round_dir / "server.ready",
                "go": round_dir / "go",
                "stats": round_dir / "server.stats.jsonl",
                "final": round_dir / "server.final.json",
                "log": round_dir / "server.log",
            },
        }
        pps_per_direction = float(payload_mbps_state["pps_per_direction"])
        common = [
            "--pps",
            str(pps_per_direction),
            "--payload-bytes",
            str(payload_mbps_state["payload_bytes"]),
            "--duration",
            str(float(self.resource_args.duration)),
            "--stats-interval",
            str(float(self.resource_args.stats_interval)),
            "--drain-seconds",
            str(float(self.resource_args.drain_seconds)),
            "--ready-path",
        ]
        helper_procs: dict[str, tuple[subprocess.Popen, Path]] = {}
        specs = {
            "client": {
                "pid": self.netns_pids["client"],
                "args": [
                    "--_udp_load",
                    "--role",
                    "client",
                    "--bind-ip",
                    qe2e.CLIENT_IP,
                    "--remote-ip",
                    qe2e.SERVER_IP,
                    "--send-count",
                    str(plan.c2s_flows),
                    "--send-local-port-base",
                    str(plan.client_send_base),
                    "--send-remote-port-base",
                    str(plan.server_recv_base),
                    "--recv-count",
                    str(plan.s2c_flows),
                    "--recv-local-port-base",
                    str(plan.client_recv_base),
                    *common,
                    str(paths["client"]["ready"]),
                    "--go-path",
                    str(paths["client"]["go"]),
                    "--stats-path",
                    str(paths["client"]["stats"]),
                    "--final-path",
                    str(paths["client"]["final"]),
                ],
            },
            "server": {
                "pid": self.netns_pids["server"],
                "args": [
                    "--_udp_load",
                    "--role",
                    "server",
                    "--bind-ip",
                    qe2e.SERVER_IP,
                    "--remote-ip",
                    qe2e.CLIENT_IP,
                    "--send-count",
                    str(plan.s2c_flows),
                    "--send-local-port-base",
                    str(plan.server_send_base),
                    "--send-remote-port-base",
                    str(plan.client_recv_base),
                    "--recv-count",
                    str(plan.c2s_flows),
                    "--recv-local-port-base",
                    str(plan.server_recv_base),
                    *common,
                    str(paths["server"]["ready"]),
                    "--go-path",
                    str(paths["server"]["go"]),
                    "--stats-path",
                    str(paths["server"]["stats"]),
                    "--final-path",
                    str(paths["server"]["final"]),
                ],
            },
        }
        try:
            for role in ("client", "server"):
                spec = specs[role]
                handle = open(paths[role]["log"], "ab", buffering=0)
                try:
                    proc = subprocess.Popen(
                        self.nsenter_cmdline(
                            spec["pid"],
                            [
                                sys.executable,
                                str(Path(__file__).resolve()),
                                *spec["args"],
                            ],
                        ),
                        stdin=subprocess.DEVNULL,
                        stdout=handle,
                        stderr=subprocess.STDOUT,
                    )
                finally:
                    handle.close()
                helper_procs[role] = (proc, paths[role]["log"])
                self.traffic_procs.append((proc, paths[role]["log"]))
            deadline = time.monotonic() + float(self.resource_args.traffic_ready_timeout)
            while time.monotonic() < deadline:
                for role in ("client", "server"):
                    proc, log = helper_procs[role]
                    if proc.poll() is not None:
                        raise qe2e.StageError(
                            f"UDP {role} helper exited during setup with code "
                            f"{proc.returncode}; log tail:\n{self.sanitized_tail(log)}"
                        )
                if all(paths[role]["ready"].exists() for role in ("client", "server")):
                    break
                time.sleep(0.05)
            else:
                raise qe2e.StageError(
                    "timed out waiting for UDP helper socket setup; logs:\n"
                    f"client:\n{self.sanitized_tail(paths['client']['log'])}\n"
                    f"server:\n{self.sanitized_tail(paths['server']['log'])}"
                )
        except Exception:
            for role in ("client", "server"):
                if role in helper_procs:
                    proc, _log = helper_procs[role]
                    self.stop_process(proc, f"udp {role} helper", 3.0)
                    self.traffic_procs = [
                        item for item in self.traffic_procs if item[0] is not proc
                    ]
            raise
        return {
            "plan": dataclasses.asdict(plan),
            "paths": paths,
            "procs": helper_procs,
        }

    def sample_agent_during_traffic(
        self,
        pid: int,
        duration_s: float,
        helper_procs: dict[str, tuple[subprocess.Popen, Path]],
        agent_log: Path,
    ) -> list[dict]:
        samples: list[dict] = []
        try:
            first = sample_process(pid)
        except ProcessSampleError as exc:
            raise qe2e.StageError(
                f"could not sample Agent process {pid}: {exc}; log tail:\n"
                f"{self.sanitized_tail(agent_log)}"
            ) from exc
        samples.append(first)
        start = float(first["t_monotonic_s"])
        deadline = start + duration_s
        while True:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                break
            for role, (proc, _log) in helper_procs.items():
                if proc.poll() is not None and (now - start) < duration_s - 1.0:
                    raise qe2e.StageError(
                        f"UDP {role} helper exited early with code {proc.returncode}"
                    )
            time.sleep(min(float(self.resource_args.sample_interval), remaining))
            try:
                samples.append(sample_process(pid))
            except ProcessSampleError as exc:
                raise qe2e.StageError(
                    f"Agent process {pid} disappeared during measurement: {exc}; "
                    f"log tail:\n{self.sanitized_tail(agent_log)}"
                ) from exc
        if samples[-1]["t_monotonic_s"] - start < duration_s - 0.25:
            try:
                samples.append(sample_process(pid))
            except ProcessSampleError as exc:
                raise qe2e.StageError(
                    f"Agent process {pid} disappeared at end of measurement: {exc}; "
                    f"log tail:\n{self.sanitized_tail(agent_log)}"
                ) from exc
        return samples

    def wait_udp_helpers(
        self,
        helper_procs: dict[str, tuple[subprocess.Popen, Path]],
        paths: dict[str, dict[str, Path]],
        duration_s: float,
    ) -> dict[str, dict]:
        finals: dict[str, dict] = {}
        deadline = time.monotonic() + duration_s + float(
            self.resource_args.drain_seconds
        ) + 30.0
        for role in ("client", "server"):
            proc, log = helper_procs[role]
            remaining = max(0.1, deadline - time.monotonic())
            try:
                code = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                self.stop_process(proc, f"udp {role} helper", 3.0)
                raise qe2e.StageError(
                    f"UDP {role} helper did not finish after measurement; log tail:\n"
                    f"{self.sanitized_tail(log)}"
                )
            if code != 0:
                raise qe2e.StageError(
                    f"UDP {role} helper exited with code {code}; log tail:\n"
                    f"{self.sanitized_tail(log)}"
                )
            self.traffic_procs = [
                item for item in self.traffic_procs if item[0] is not proc
            ]
        for role in ("client", "server"):
            path = paths[role]["final"]
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise qe2e.StageError(f"missing/invalid {role} helper final report: {exc}") from exc
            if not isinstance(data, dict):
                raise qe2e.StageError(f"invalid {role} helper final report")
            finals[role] = data
        return finals

    def capture_quality_evidence(
        self,
        scenario: str,
        round_started_ms: int,
        agent_started_ms: int,
        proxy_before: dict,
        desired: dict,
        expected_revision: int,
    ) -> dict:
        assert self.proxy is not None and self.api is not None
        stats = self.proxy.state.stats()
        deltas = proxy_deltas(proxy_before, stats)
        evidence: dict = {
            "proxy_request_deltas": deltas,
            "local_quality_status_file": self.read_local_quality_status(),
        }
        if scenario == SCENARIO_BASELINE_OLD:
            evidence["applicable"] = False
            evidence["reason"] = (
                "old baseline Agent has no network-quality feature; no quality state "
                "is attributed to this round"
            )
            return evidence
        if scenario == SCENARIO_QUALITY_DISABLED:
            evidence["applicable"] = True
            evidence["quality_worker_enabled"] = False
            evidence["reason"] = (
                "candidate local NETQMON_QUALITY_ENABLED=false; quality worker and "
                "quality requests are expected to be absent"
            )
            return evidence
        evidence["applicable"] = True
        expect = scenario_expectations(scenario)
        if expect["active_enabled"]:
            target_ids = {target["id"] for target in desired["targets"]}
            evidence["active_target_buckets_since_agent_start"] = (
                self.read_active_target_buckets_since(agent_started_ms, target_ids)
            )
        if scenario == SCENARIO_PRO_FULL:
            artifact = self.read_license_file_summary()
            artifact_errors = pro_license_artifact_errors(artifact)
            if artifact_errors:
                raise qe2e.StageError(
                    f"{scenario} Pro license evidence is missing required signature or "
                    "capability: " + "; ".join(artifact_errors)
                )
            evidence["pro_license"] = {
                "license_artifact": artifact,
                "collector_license_status": self.read_collector_license_status(),
                "license_endpoint_stats": (
                    self.license_server.stats() if self.license_server is not None else None
                ),
                "deep_bucket_count_since_agent_start": (
                    self.read_deep_bucket_count_since(agent_started_ms)
                ),
            }
        try:
            config = self.api.config()
            evidence["config"] = {
                "revision": config.get("revision"),
                "expected_revision": expected_revision,
                "ack_status": config.get("ack_status"),
                "reasons": config.get("reasons"),
                "desired": config.get("desired"),
                "effective": config.get("effective"),
            }
        except Exception as exc:
            evidence["config"] = {"unavailable": self.sanitize(f"{type(exc).__name__}: {exc}")}
        try:
            status = self.api.quality("status")
            evidence["status"] = {
                "status": status.get("status"),
                "pro": status.get("pro"),
                "reason_codes": status.get("reason_codes"),
                "last_report_ms": status.get("last_report_ms"),
                "last_seen_ms": status.get("last_seen_ms"),
                "dropped_windows": status.get("dropped_windows"),
                "storage_bytes": status.get("storage_bytes"),
                "attribution_drops": status.get("attribution_drops"),
                "attribution_pending": status.get("attribution_pending"),
                "rule_lag_ms": status.get("rule_lag_ms"),
                "sampling_level": status.get("sampling_level"),
            }
            status_error = pro_status_error(status, expect["pro"], scenario)
            if status_error:
                raise qe2e.StageError(status_error)
        except qe2e.StageError:
            raise
        except Exception as exc:
            evidence["status"] = {"unavailable": self.sanitize(f"{type(exc).__name__}: {exc}")}
        now = unix_ms()
        query = urllib.parse.urlencode(
            {
                "from_ms": max(0, round_started_ms - 1_000),
                "to_ms": now + 2_000,
            }
        )
        for resource in ("targets", "interfaces", "clients", "overview", "series"):
            try:
                if resource == "series":
                    data = self.api.quality(
                        resource,
                        urllib.parse.urlencode(
                            {
                                "from_ms": max(0, round_started_ms - 1_000),
                                "to_ms": now + 2_000,
                                "points": 60,
                            }
                        ),
                    )
                else:
                    data = self.api.quality(resource, query)
                evidence[resource] = data
            except Exception as exc:
                evidence[resource] = {
                    "unavailable": self.sanitize(f"{type(exc).__name__}: {exc}")
                }
        if scenario == SCENARIO_PRO_FULL:
            pro_query = urllib.parse.urlencode(
                {
                    "from_ms": max(0, round_started_ms - 1_000),
                    "to_ms": now + 2_000,
                    "points": 60,
                }
            )
            for resource in PRO_ONLY_RESOURCES:
                try:
                    evidence[f"pro_only_{resource}"] = self.api.quality(
                        resource, pro_query
                    )
                except Exception as exc:
                    raise qe2e.StageError(
                        f"{scenario} requires verified Pro access to quality resource "
                        f"{resource!r}: {self.sanitize(f'{type(exc).__name__}: {exc}')}"
                    ) from exc
        assert self.workdir is not None
        db_path = self.workdir / "quality.sqlite3"
        try:
            snapshot = qe2e.quality_db_snapshot(db_path)
            evidence["db_snapshot"] = {
                "scope": "cumulative quality.sqlite3 after round (not per-round isolated)",
                "quick_check": snapshot["quick_check"],
                "schema_versions": snapshot["schema_versions"],
                "tables": snapshot["tables"],
                "streams": len(snapshot["streams"]),
                "receipts": len(snapshot["receipts"]),
                "bucket_count": snapshot["bucket_count"],
                "dimensions": snapshot["dimensions"],
                "targets_width_10s": snapshot["targets_width_10s"],
            }
        except Exception as exc:
            evidence["db_snapshot"] = {
                "unavailable": self.sanitize(f"{type(exc).__name__}: {exc}")
            }
        return evidence

    def run_round(self, scenario: str, round_no: int) -> None:
        assert self.workdir is not None and self.api is not None
        result: dict = {
            "round": round_no,
            "status": "running",
            "started_at_unix_ms": unix_ms(),
        }
        scenario_record = self.report["scenarios"][scenario]
        scenario_record["rounds"].append(result)
        helper_state: dict | None = None
        traffic_summary: dict | None = None
        agent_metrics: dict | None = None
        error: Exception | None = None
        round_started_ms = unix_ms()
        try:
            self.clean_jail_runtime()
            expect = scenario_expectations(scenario)
            self.ensure_collector_license_mode(scenario)
            desired, expected_revision = self.ensure_desired_settings(scenario)
            result["desired_revision"] = expected_revision
            result["scenario_expected"] = {
                "quality_enabled": expect["quality_enabled"],
                "passive_enabled": expect["passive_enabled"],
                "active_enabled": expect["active_enabled"],
                "deep_enabled": expect["deep_enabled"],
                "retransmission_enabled": expect["retransmission_enabled"],
                "congestion_enabled": expect["congestion_enabled"],
                "pro_expected": expect["pro"],
            }
            proxy_before = self.proxy.state.stats() if self.proxy is not None else {}
            agent_started_ms = unix_ms()
            self.current_scenario = scenario
            self.start_agent(f"{scenario}-r{round_no}")
            agent_proc = self.agent
            assert agent_proc is not None
            agent_log = self.agent_logs[-1]
            stop_result: dict | None = None
            try:
                if expect["quality_enabled"]:
                    config = self.wait_quality_config_applied(
                        scenario,
                        expected_revision,
                        desired,
                        proxy_before,
                        agent_started_ms,
                    )
                    result["config_ack"] = {
                        "revision": config.get("revision"),
                        "ack_status": config.get("ack_status"),
                        "reasons": config.get("reasons"),
                        "effective": config.get("effective"),
                    }
                    status = self.wait_quality_reporting(
                        scenario, proxy_before, desired, agent_started_ms
                    )
                    result["status_after_ack"] = {
                        "status": status.get("status"),
                        "pro": status.get("pro"),
                        "last_report_ms": status.get("last_report_ms"),
                    }
                if float(self.resource_args.warmup) > 0:
                    self.note(
                        f"{scenario} round {round_no}: warmup "
                        f"{self.resource_args.warmup:.1f}s (excluded from metrics)"
                    )
                    time.sleep(float(self.resource_args.warmup))
                    if agent_proc.poll() is not None:
                        raise qe2e.StageError(
                            f"Agent exited during warmup with code {agent_proc.returncode}; "
                            f"log tail:\n{self.sanitized_tail(agent_log)}"
                        )
                helper_state = self.start_udp_helpers(scenario, round_no)
                result["workload_plan"] = helper_state["plan"]
                round_started_ms = unix_ms()
                Path(helper_state["paths"]["client"]["go"]).write_text(
                    "go\n", encoding="ascii"
                )
                self.note(
                    f"{scenario} round {round_no}: UDP workload "
                    f"{self.resource_args.duration:.1f}s target_pps="
                    f"{self.resource_args.resolved_workload['requested_pps_total']:.1f} "
                    f"flows={self.resource_args.resolved_workload['flows_total']}"
                )
                samples = self.sample_agent_during_traffic(
                    agent_proc.pid,
                    float(self.resource_args.duration),
                    helper_state["procs"],
                    agent_log,
                )
                agent_metrics = summarize_agent_samples(samples)
                finals = self.wait_udp_helpers(
                    helper_state["procs"],
                    helper_state["paths"],
                    float(self.resource_args.duration),
                )
                client_snapshots = parse_stats_jsonl(
                    helper_state["paths"]["client"]["stats"]
                )
                server_snapshots = parse_stats_jsonl(
                    helper_state["paths"]["server"]["stats"]
                )
                traffic_summary = summarize_traffic(
                    self.resource_args.resolved_workload,
                    finals["client"],
                    finals["server"],
                    client_snapshots,
                    server_snapshots,
                )
                quality_evidence = self.capture_quality_evidence(
                    scenario,
                    round_started_ms,
                    agent_started_ms,
                    proxy_before,
                    desired,
                    expected_revision,
                )
                deltas = quality_evidence.get("proxy_request_deltas") or {}
                if scenario in (SCENARIO_BASELINE_OLD, SCENARIO_QUALITY_DISABLED):
                    unexpected = (
                        deltas.get("/v1/ingest/quality", 0)
                        + deltas.get("/v1/agent/quality/config/sync", 0)
                    )
                    if unexpected:
                        raise qe2e.StageError(
                            f"{scenario} unexpectedly made {unexpected} quality requests"
                        )
                else:
                    if deltas.get("/v1/ingest/quality", 0) < 1:
                        raise qe2e.StageError(
                            f"{scenario} made no committed quality ingest requests"
                        )
                stop_result = self.stop_agent_record(require_graceful=True)
                result["agent_stop"] = stop_result
                result["agent_samples"] = agent_metrics
                result["traffic"] = traffic_summary
                result["quality_evidence"] = quality_evidence
                metrics = {
                    "actual_pps_total": traffic_summary["totals"]["actual_pps"],
                    "actual_pps_client_to_server": traffic_summary[
                        "client_to_server"
                    ]["actual_pps"],
                    "actual_pps_server_to_client": traffic_summary[
                        "server_to_client"
                    ]["actual_pps"],
                    "actual_payload_mbps": traffic_summary["totals"][
                        "actual_payload_mbps"
                    ],
                    "actual_l3_mbps": traffic_summary["totals"]["actual_l3_mbps"],
                    "median_interval_pps_total": traffic_summary["totals"][
                        "median_interval_pps_total"
                    ],
                    "cpu_one_core_percent_overall": agent_metrics["summary"][
                        "cpu_one_core_percent_overall"
                    ],
                    "cpu_one_core_percent_sample_median": agent_metrics["summary"][
                        "cpu_one_core_percent_sample_median"
                    ],
                    "rss_bytes_median": agent_metrics["summary"]["rss_bytes_median"],
                    "pss_bytes_median": agent_metrics["summary"]["pss_bytes_median"],
                    "bpf_map_memlock_bytes_median": agent_metrics["summary"][
                        "bpf_map_memlock_bytes_median"
                    ],
                    "bpf_map_count_median": agent_metrics["summary"][
                        "bpf_map_count_median"
                    ],
                    "packet_loss_total": traffic_summary["totals"]["lost_packets"],
                    "packet_loss_ratio_total": traffic_summary["totals"]["loss_ratio"],
                }
                result["medians"] = metrics
                result["missing_metrics"] = {
                    key: self.missing_metric_reason(key, agent_metrics["summary"])
                    for key, value in metrics.items()
                    if value is None
                }
                result["elapsed_s"] = to_number_safe(
                    agent_metrics["summary"].get("elapsed_s")
                )
                result["status"] = "ok"
                result["finished_at_unix_ms"] = unix_ms()
            finally:
                if self.agent is not None:
                    proc = self.agent
                    try:
                        self.stop_agent(require_graceful=False)
                        result.setdefault("agent_stop", {})["emergency_stop"] = True
                        result["agent_stop"]["exit_code"] = proc.returncode
                    except Exception as stop_exc:
                        result.setdefault("round_cleanup_errors", []).append(
                            self.sanitize(f"stop agent: {stop_exc}")
                        )
        except Exception as exc:
            error = exc
            result["status"] = "error"
            result["stage"] = self.stage
            result["error"] = self.sanitize(f"{type(exc).__name__}: {exc}")
            if self.agent_logs:
                result["agent_log_tail"] = self.sanitized_tail(self.agent_logs[-1])
            if helper_state is not None:
                result["helper_log_tails"] = {
                    role: self.sanitized_tail(helper_state["paths"][role]["log"])
                    for role in ("client", "server")
                }
                result["helper_finals_available"] = {
                    role: helper_state["paths"][role]["final"].exists()
                    for role in ("client", "server")
                }
            if agent_metrics is not None:
                result["agent_samples_partial"] = agent_metrics
            if traffic_summary is not None:
                result["traffic_partial"] = traffic_summary
        finally:
            if helper_state is not None:
                for role in ("client", "server"):
                    proc, _log = helper_state["procs"][role]
                    if proc.poll() is None:
                        self.stop_process(proc, f"udp {role} helper", 3.0)
                    self.traffic_procs = [
                        item for item in self.traffic_procs if item[0] is not proc
                    ]
            self.update_scenario_median(scenario)
            self.write_report()
        if error is not None:
            raise error

    def missing_metric_reason(self, key: str, summary: dict | None) -> str:
        if key == "pss_bytes_median":
            return (summary or {}).get("pss_missing_reason") or "PSS unavailable"
        if key == "bpf_map_memlock_bytes_median":
            return (
                (summary or {}).get("bpf_map_memlock_missing_reason")
                or "BPF map memlock unavailable"
            )
        return "metric unavailable in this round"

    def update_scenario_median(self, scenario: str) -> None:
        record = self.report["scenarios"][scenario]
        ok_rounds = [
            item
            for item in self.round_results[scenario]
            if item.get("status") == "ok" and isinstance(item.get("medians"), dict)
        ]
        metric_names = [
            "actual_pps_total",
            "actual_pps_client_to_server",
            "actual_pps_server_to_client",
            "actual_payload_mbps",
            "actual_l3_mbps",
            "median_interval_pps_total",
            "cpu_one_core_percent_overall",
            "cpu_one_core_percent_sample_median",
            "rss_bytes_median",
            "pss_bytes_median",
            "bpf_map_memlock_bytes_median",
            "bpf_map_count_median",
            "packet_loss_total",
            "packet_loss_ratio_total",
        ]
        medians: dict = {}
        missing: dict = {}
        for key in metric_names:
            values = [item["medians"].get(key) for item in ok_rounds]
            value = median_non_none(values)
            medians[key] = value
            if value is None:
                reasons = [
                    item.get("missing_metrics", {}).get(key)
                    for item in ok_rounds
                    if item.get("missing_metrics", {}).get(key)
                ]
                missing[key] = reasons[0] if reasons else (
                    "no successful rounds" if not ok_rounds else "metric unavailable"
                )
        medians["rounds_used"] = len(ok_rounds)
        record["median"] = medians
        record["missing_metrics"] = missing

    def write_report(self) -> None:
        path = Path(self.resource_args.report).expanduser()
        self.report["stage"] = self.stage
        self.report["generated_at_unix_ms"] = unix_ms()
        try:
            write_json_atomic(path, self.report)
        except OSError as exc:
            self.note(f"failed writing report {path}: {exc}")

    def run_scenario(self, scenario: str) -> None:
        assert self.workdir is not None
        self.current_scenario = scenario
        self.prepare_jail(scenario, self.binary_for_scenario(scenario))
        self.ensure_collector_license_mode(scenario)
        for round_no in range(1, int(self.resource_args.rounds) + 1):
            self.stage = f"{scenario}-round-{round_no}"
            self.note(
                f"stage={self.stage} binary={self.binary_for_scenario(scenario).name}"
            )
            self.run_round(scenario, round_no)

    def run(self) -> None:
        self.run_phase("preflight", self.preflight)
        self.run_phase("workdir", self.create_workdir)
        self.run_phase("network", self.setup_network)
        self.run_phase("collector", self.start_services)
        self.run_phase("enroll", self.enroll_agent)
        for scenario in self.resource_args.scenarios:
            self.run_scenario(scenario)
        self.report["status"] = "ok"
        self.report["result"] = "NETQMON_QUALITY_RESOURCES_OK"


    def cleanup(self) -> list[str]:
        extra_errors: list[str] = []
        for proc, _log in list(self.traffic_procs):
            try:
                self.stop_process(proc, "udp helper", 3.0)
            except Exception as exc:
                extra_errors.append(f"stop udp helper: {exc}")
        self.traffic_procs.clear()
        try:
            base_errors = super().cleanup()
        except Exception as exc:
            base_errors = [f"base cleanup: {exc}"]
        if self.license_server is not None:
            try:
                self.license_server.stop()
            except Exception as exc:
                extra_errors.append(f"stop license mock server: {exc}")
            self.license_server = None
        errors = extra_errors + list(base_errors or [])
        self.report["cleanup"] = {
            "errors": [self.sanitize(item) for item in errors],
            "workdir_removed": self.workdir is None,
        }
        return errors

    def failure_diagnostics(self) -> str:
        lines: list[str] = []
        if self.workdir is not None:
            lines.append(f"workdir={self.workdir}")
        for log_path in self.agent_logs[-3:]:
            lines.append(
                f"agent_log_tail[{log_path.name}]:\n{self.sanitized_tail(log_path)}"
            )
        if self.proxy is not None:
            lines.append("proxy=" + json.dumps(self.proxy.state.stats(), sort_keys=True))
        if self.collector is not None:
            lines.append(
                "collector_log_tail:\n" + self.sanitized_tail(self.collector.log_path)
            )
        if self.license_server is not None:
            lines.append(
                "license_mock=" + json.dumps(self.license_server.stats(), sort_keys=True)
            )
        if self.license_activation is not None:
            lines.append(
                "pro_license="
                + json.dumps(self.license_activation, sort_keys=True)
            )
        return self.sanitize("\n".join(lines))


def to_number_safe(value: object) -> float | None:
    if isinstance(value, (int, float)):
        return float(value)
    return None


def self_test() -> int:
    assert parse_duration("15m") == 900.0
    assert parse_duration("20s") == 20.0
    args = argparse.Namespace(
        payload_bytes=DEFAULT_PAYLOAD_BYTES,
        flows=DEFAULT_FLOWS,
        pps=None,
        mbps=None,
    )
    workload = resolve_workload(args)
    assert abs(workload["requested_pps_total"] - 10_000.0) < 1e-6
    assert abs(workload["requested_payload_mbps"] - 100.0) < 1e-6
    assert workload["flows_total"] == 10_000
    plan = plan_ports(10_000)
    assert plan.c2s_flows == 5_000 and plan.s2c_flows == 5_000
    assert plan.client_send_base == 20_000
    assert plan.server_recv_base == 25_000
    assert plan.server_send_base == 30_000
    assert plan.client_recv_base == 35_000
    assert median_non_none([1, None, 3]) == 2
    comm, cpu = parse_proc_stat_cpu("123 (netqmon-agent) S 1 2 3 4 5 6 7 8 9 10 20 30 0")
    assert comm == "netqmon-agent"
    assert cpu > 0
    rollup = parse_smaps_rollup(
        "Rss: 100 kB\nPss: 40 kB\nPss_Anon: 40 kB\nSwap: 0 kB\nAnonymous: 60 kB\n"
    )
    assert rollup["rss_bytes"] == 100 * 1024
    assert rollup["pss_bytes"] == 40 * 1024
    fdinfo = parse_bpf_map_fdinfo(
        {
            "0": "pos:\t0\nflags:\t02000002\nmap_type:\t1\nmap_id:\t7\nmemlock:\t4096\n",
            "1": "pos:\t0\nflags:\t02000002\nmap_type:\t1\nmap_id:\t7\nmemlock:\t4096\n",
            "2": "pos:\t0\nflags:\t02000002\nmap_type:\t2\nmap_id:\t9\nmemlock:\t8192\n",
            "3": "pos:\t0\nflags:\t02\n",
        }
    )
    assert fdinfo["map_count"] == 2
    assert fdinfo["memlock_bytes"] == 4096 + 8192
    missing = parse_bpf_map_fdinfo(
        {"0": "map_id:\t5\n"}
    )
    assert missing["map_count"] == 1 and missing["memlock_bytes"] is None
    traffic = summarize_traffic(
        {"payload_bytes": 1250, "requested_pps_total": 10000.0, "pps_per_direction": 5000.0, "requested_payload_mbps": 100.0, "requested_l3_mbps": 102.24},
        {"sent_packets": 100, "recv_packets": 99, "send_elapsed_s": 1.0},
        {"sent_packets": 100, "recv_packets": 100, "send_elapsed_s": 1.0},
        [{"elapsed_s": 0.0, "sent_packets": 0}, {"elapsed_s": 1.0, "sent_packets": 100}],
        [{"elapsed_s": 0.0, "sent_packets": 0}, {"elapsed_s": 1.0, "sent_packets": 100}],
    )
    assert traffic["totals"]["sent_packets"] == 200
    assert traffic["totals"]["received_packets"] == 199
    assert traffic["totals"]["lost_packets"] == 1
    assert traffic["totals"]["actual_pps"] == 200.0
    assert traffic["totals"]["median_interval_pps_total"] == 200.0
    assert desired_matches(default_passive_settings(), default_passive_settings())

    assert SCENARIOS == [
        SCENARIO_BASELINE_OLD,
        SCENARIO_QUALITY_DISABLED,
        SCENARIO_DEFAULT_PASSIVE,
        SCENARIO_ACTIVE_ENABLED,
    ]
    assert SCENARIO_ACTIVE_ONLY not in SCENARIOS
    assert SCENARIO_PRO_FULL not in SCENARIOS
    assert SCENARIO_ACTIVE_ONLY in ALL_SCENARIOS and SCENARIO_PRO_FULL in ALL_SCENARIOS
    assert scenario_expectations(SCENARIO_ACTIVE_ONLY) == {
        "quality_enabled": True,
        "passive_enabled": False,
        "active_enabled": True,
        "deep_enabled": False,
        "retransmission_enabled": False,
        "congestion_enabled": False,
        "pro": False,
    }
    assert scenario_expectations(SCENARIO_PRO_FULL) == {
        "quality_enabled": True,
        "passive_enabled": True,
        "active_enabled": True,
        "deep_enabled": True,
        "retransmission_enabled": True,
        "congestion_enabled": True,
        "pro": True,
    }
    active_only = settings_for_scenario(SCENARIO_ACTIVE_ONLY)
    assert active_only["active_enabled"] is True
    assert active_only["passive_enabled"] is False
    assert desired_matches(active_only, active_only)
    pro_settings = settings_for_scenario(SCENARIO_PRO_FULL)
    assert pro_settings["deep_enabled"] is True
    assert pro_settings["retransmission_enabled"] is True
    assert pro_settings["congestion_enabled"] is True
    assert desired_matches(pro_settings, pro_settings)
    assert default_passive_settings()["passive_enabled"] is True
    assert default_passive_settings()["active_enabled"] is False

    rfc_seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    rfc_pub = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    rfc_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_public_key(rfc_seed) == rfc_pub
    assert ed25519_sign(rfc_seed, b"") == rfc_sig
    assert ed25519_verify(rfc_pub, b"", rfc_sig)
    assert not ed25519_verify(rfc_pub, b"x", rfc_sig)
    assert ed25519_public_key(PRO_TEST_SEED).hex() == PRO_TEST_PUBLIC_KEY_HEX
    now = int(time.time())
    installation_id = str(uuid.UUID(int=0x1234))
    claims = pro_license_claims(
        installation_id, issued_at=now - 60, lease_valid_until=now + 3600
    )
    token = sign_pro_license_claims(PRO_TEST_SEED, claims)
    verified = verify_pro_entitlement(
        token, now=now, installation_id=installation_id
    )
    assert verified["installation_id"] == installation_id
    payload_text, signature_text = token.split(".", 1)
    tampered_signature = payload_text + "." + ("A" if signature_text[0] != "A" else "B") + signature_text[1:]
    try:
        verify_pro_entitlement(tampered_signature, now=now)
    except ValueError:
        pass
    else:
        raise AssertionError("tampered entitlement signature was accepted")
    missing_feature_token = sign_pro_license_claims(
        PRO_TEST_SEED,
        pro_license_claims(
            installation_id,
            issued_at=now - 60,
            lease_valid_until=now + 3600,
            features=("traffic_pro",),
        ),
    )
    try:
        verify_pro_entitlement(missing_feature_token, now=now)
    except ValueError as exc:
        assert "quality_pro" in str(exc)
    else:
        raise AssertionError("missing quality_pro capability was accepted")
    missing_signature = {
        "present": True,
        "file_mode": "0o600",
        "edition": "pro",
        "license_status": "active",
        "signed_entitlement_present": False,
        "key_id": None,
        "features": [],
        "installation_credential_present": True,
    }
    assert any(
        "signed entitlement" in item
        for item in pro_license_artifact_errors(missing_signature)
    )
    valid_artifact = read_license_file_summary(Path("/nonexistent/license.json"))
    assert "missing" in pro_license_artifact_errors(valid_artifact)[0]
    assert full_pro_effective_errors(
        {
            "enabled": True,
            "passive_enabled": True,
            "active_enabled": True,
            "deep_enabled": True,
            "retransmission_enabled": True,
            "congestion_enabled": True,
        }
    ) == []
    assert full_pro_effective_errors(
        {"enabled": True, "passive_enabled": True, "active_enabled": True}
    ) == ["deep_enabled", "retransmission_enabled", "congestion_enabled"]
    assert pro_status_error({"pro": False}, True, SCENARIO_PRO_FULL)
    assert pro_status_error({"pro": True}, False, SCENARIO_ACTIVE_ENABLED)
    assert pro_status_error({"pro": False}, False, SCENARIO_ACTIVE_ENABLED) is None

    with ProLicenseMockServer() as mock_license:
        activation_body = json.dumps(
            {"license_key": PRO_TEST_LICENSE_KEY, "installation_id": installation_id}
        ).encode()
        status, _, body = qe2e.http_request(
            mock_license.port,
            "POST",
            "/api/v1/licenses/activate",
            activation_body,
            {"Content-Type": "application/json"},
            timeout=5.0,
        )
        assert status == 200
        activated = json.loads(body)
        assert activated["installation_id"] == installation_id
        assert activated["installation_credential"] == PRO_TEST_INSTALLATION_CREDENTIAL
        check_status, _, check_body = qe2e.http_request(
            mock_license.port,
            "POST",
            "/api/v1/installations/check",
            b"{}",
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {PRO_TEST_INSTALLATION_CREDENTIAL}",
            },
            timeout=5.0,
        )
        assert check_status == 200
        checked = json.loads(check_body)
        assert checked["edition"] == "pro"
        assert checked["license_status"] == "active"
        verify_pro_entitlement(
            checked["signed_entitlement"],
            now=int(time.time()),
            installation_id=installation_id,
        )
        mock_license.set_mode("community")
        revoked_status, _, _ = qe2e.http_request(
            mock_license.port,
            "POST",
            "/api/v1/installations/check",
            b"{}",
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {PRO_TEST_INSTALLATION_CREDENTIAL}",
            },
            timeout=5.0,
        )
        assert revoked_status == 403
        assert mock_license.stats()["activate"] == 1
        assert mock_license.stats()["check"] == 2

    resource_args, _ = parse_args(
        [
            "--baseline-agent",
            "/bin/true",
            "--candidate-agent",
            "/bin/true",
            "--collector",
            "/bin/true",
            "--smoke",
        ]
    )
    runner = QualityResourceRunner(resource_args)
    assert runner.args.storage_backend == "local"
    base_defaults = vars(qe2e.build_parser().parse_args([]))
    missing_base_args = sorted(set(base_defaults) - set(vars(runner.args)))
    assert not missing_base_args, missing_base_args

    runner.workdir = Path("/tmp/netqmon-quality-resources-unit")
    runner.free_port = lambda: 19001
    collector_env = qe2e.CollectorManager(runner, Path("/bin/true")).env()
    assert collector_env["NETQMON_STORAGE_BACKEND"] == "local"
    assert not [key for key in collector_env if "CLICKHOUSE" in key.upper()]
    assert not [key for key in collector_env if key.startswith("NETQMON_TEST_")]
    assert runner.pro_requested is False
    assert runner.report["config"]["scenarios_requested"] == SCENARIOS
    assert set(runner.report["scenarios"]) == set(ALL_SCENARIOS)
    assert SCENARIO_PRO_FULL in runner.report["config"]["scenarios_not_measured"]

    selected_args, _ = parse_args(
        [
            "--baseline-agent",
            "/bin/true",
            "--candidate-agent",
            "/bin/true",
            "--collector",
            "/bin/true",
            "--scenarios",
            f"{SCENARIO_ACTIVE_ONLY},{SCENARIO_PRO_FULL}",
            "--smoke",
        ]
    )
    assert selected_args.scenarios == [SCENARIO_ACTIVE_ONLY, SCENARIO_PRO_FULL]
    selected_runner = QualityResourceRunner(selected_args)
    assert selected_runner.pro_requested is True
    assert selected_runner.report["config"]["scenarios_requested"] == [
        SCENARIO_ACTIVE_ONLY,
        SCENARIO_PRO_FULL,
    ]
    assert SCENARIO_BASELINE_OLD in selected_runner.report["config"]["scenarios_not_measured"]

    runner.collector = argparse.Namespace(public_port=19002)
    runner.proxy = argparse.Namespace(port=19003)
    runner.current_scenario = SCENARIO_BASELINE_OLD
    baseline_env = runner.agent_env()
    assert baseline_env["NETQMON_CONTROLLER_URL"] == "http://127.0.0.1:19003"
    assert not [key for key in baseline_env if key.startswith("NETQMON_QUALITY_")]
    runner.current_scenario = SCENARIO_QUALITY_DISABLED
    disabled_env = runner.agent_env()
    assert disabled_env["NETQMON_QUALITY_ENABLED"] == "false"
    print("quality_resources self-test passed")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Paired baseline/candidate Linux Agent resource comparison under a "
            "fixed-PPS bidirectional UDP workload. Must run as root inside an "
            "isolated Linux network and mount namespace."
        ),
        epilog=(
            "Example: unshare --net --mount --mount-proc sh -ec "
            "'exec python3 tests/integration/quality_resources.py "
            "--baseline-agent /path/to/v1.2.1/netqmon-agent "
            "--candidate-agent target/debug/netqmon-agent "
            "--collector target/debug/netqmon-collector' "
            "Add --scenarios candidate_active_only for active probes with passive=false. "
            "Add --scenarios candidate_pro_full with a disposable Collector built using "
            f"NETQMON_QUALITY_PUBLIC_KEYS={PRO_TEST_PUBLIC_KEY_ENTRY} and "
            "--mock-classifierd target/debug/examples/mock-classifierd for opt-in Pro."
        ),
    )
    parser.add_argument(
        "--baseline-agent",
        default=os.environ.get("NETQMON_BASELINE_AGENT_BIN", ""),
        help="path to the old v1.2.1 baseline netqmon-agent binary (or NETQMON_BASELINE_AGENT_BIN)",
    )
    parser.add_argument(
        "--candidate-agent",
        default=os.environ.get("NETQMON_AGENT_BIN", "target/debug/netqmon-agent"),
        help="path to the candidate built netqmon-agent binary",
    )
    parser.add_argument(
        "--collector",
        default=os.environ.get(
            "NETQMON_COLLECTOR_BIN", "target/debug/netqmon-collector"
        ),
        help=(
            "path to the built netqmon-collector binary (for candidate_pro_full "
            "it must embed the test-only NETQMON_QUALITY_PUBLIC_KEYS trust anchor)"
        ),
    )
    parser.add_argument(
        "--mock-classifierd",
        default="target/debug/examples/mock-classifierd",
        help=(
            "path to the public mock-classifierd example binary; required only "
            "when candidate_pro_full is selected"
        ),
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="short run (20s duration, 1 round, 3s warmup) unless explicitly overridden",
    )
    parser.add_argument("--duration", type=parse_duration, default=None, help="measurement seconds per round (default: 15m)")
    parser.add_argument("--rounds", type=int, default=None, help="rounds per scenario (default: 3)")
    parser.add_argument("--warmup", type=parse_duration, default=None, help="warmup seconds per round, excluded from metrics")
    parser.add_argument("--sample-interval", type=parse_duration, default=DEFAULT_SAMPLE_INTERVAL_S)
    parser.add_argument("--stats-interval", type=parse_duration, default=DEFAULT_STATS_INTERVAL_S)
    parser.add_argument("--drain-seconds", type=parse_duration, default=DEFAULT_DRAIN_SECONDS)
    parser.add_argument("--pps", type=float, default=None, help="fixed total bidirectional packets/s (default derives 100 Mbps from payload)")
    parser.add_argument("--mbps", type=float, default=None, help="fixed payload Mbps; ignored if --pps is given unless consistent")
    parser.add_argument("--flows", type=int, default=DEFAULT_FLOWS, help="total unidirectional UDP flows, split across directions (default: 10000)")
    parser.add_argument("--payload-bytes", type=int, default=DEFAULT_PAYLOAD_BYTES, help="UDP payload bytes (default: 1250)")
    parser.add_argument(
        "--scenarios",
        default=",".join(SCENARIOS),
        help=(
            "comma-separated subset/order of scenarios (default: the four "
            "Community scenarios; opt-in: " + ", ".join(OPT_IN_SCENARIOS) + ")"
        ),
    )
    parser.add_argument("--startup-timeout", type=float, default=30.0)
    parser.add_argument("--observation-timeout", type=float, default=60.0)
    parser.add_argument("--config-timeout", type=float, default=90.0)
    parser.add_argument("--shutdown-timeout", type=float, default=10.0)
    parser.add_argument("--traffic-ready-timeout", type=float, default=90.0)
    parser.add_argument(
        "--report",
        default="target/quality-resources/report.json",
        help="raw JSON report path (written incrementally, survives cleanup)",
    )
    parser.add_argument("--self-test", action="store_true", help="run pure local self-tests and exit")
    return parser


def parse_args(argv: list[str] | None = None) -> tuple[argparse.Namespace, argparse.ArgumentParser]:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return args, parser
    if args.smoke:
        if args.duration is None:
            args.duration = SMOKE_DURATION_S
        if args.rounds is None:
            args.rounds = SMOKE_ROUNDS
        if args.warmup is None:
            args.warmup = SMOKE_WARMUP_S
    else:
        if args.duration is None:
            args.duration = DEFAULT_DURATION_S
        if args.rounds is None:
            args.rounds = DEFAULT_ROUNDS
        if args.warmup is None:
            args.warmup = DEFAULT_WARMUP_S
    if args.duration <= 0:
        parser.error("--duration must be positive")
    if args.rounds < 1:
        parser.error("--rounds must be >= 1")
    if args.warmup < 0:
        parser.error("--warmup must be >= 0")
    if args.sample_interval <= 0:
        parser.error("--sample-interval must be positive")
    if args.stats_interval <= 0:
        parser.error("--stats-interval must be positive")
    if args.drain_seconds < 0:
        parser.error("--drain-seconds must be >= 0")
    scenarios = [part.strip() for part in args.scenarios.split(",") if part.strip()]
    if not scenarios:
        parser.error("--scenarios must select at least one scenario")
    unknown = [name for name in scenarios if name not in ALL_SCENARIOS]
    if unknown:
        parser.error(
            f"unknown scenarios {unknown}; choose from {', '.join(ALL_SCENARIOS)}"
        )
    if len(set(scenarios)) != len(scenarios):
        parser.error("--scenarios contains duplicates")
    args.scenarios = scenarios
    try:
        args.resolved_workload = resolve_workload(args)
    except ValueError as exc:
        parser.error(str(exc))
    return args, parser


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else list(argv)
    if raw and raw[0] == "--_udp_load":
        return run_udp_load(build_udp_parser().parse_args(raw[1:]))
    args, parser = parse_args(raw)
    if args.self_test:
        return self_test()
    os.umask(0o077)
    runner = QualityResourceRunner(args)

    def handle_signal(signum: int, _frame) -> None:
        raise KeyboardInterrupt(f"received signal {signum}")

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, handle_signal)
        except (ValueError, OSError):
            pass

    exit_code = 0
    succeeded = False
    try:
        runner.run()
        succeeded = True
    except KeyboardInterrupt as exc:
        runner.report["status"] = "error"
        runner.report["stage"] = runner.stage
        runner.report["error"] = runner.sanitize(f"interrupted: {exc}")
        print(
            f"[quality-resources] ERROR stage={runner.stage}: interrupted: {exc}",
            file=sys.stderr,
        )
        exit_code = 130
    except qe2e.StageError as exc:
        runner.report["status"] = "error"
        runner.report["stage"] = runner.stage
        runner.report["error"] = runner.sanitize(str(exc))
        print(
            f"[quality-resources] ERROR stage={runner.stage}: {runner.sanitize(str(exc))}",
            file=sys.stderr,
        )
        exit_code = 1
    except Exception as exc:
        runner.report["status"] = "error"
        runner.report["stage"] = runner.stage
        runner.report["error"] = runner.sanitize(f"{type(exc).__name__}: {exc}")
        print(
            f"[quality-resources] ERROR stage={runner.stage}: "
            f"{type(exc).__name__}: {runner.sanitize(str(exc))}",
            file=sys.stderr,
        )
        exit_code = 1
    finally:
        if not succeeded:
            runner.report["diagnostics"] = runner.failure_diagnostics()
        cleanup_errors = runner.cleanup()
        runner.write_report()
        if cleanup_errors:
            print(
                "[quality-resources] ERROR stage=cleanup: "
                + runner.sanitize("; ".join(cleanup_errors)),
                file=sys.stderr,
            )
            exit_code = 1
        if exit_code == 0 and succeeded:
            runner.report["result"] = "NETQMON_QUALITY_RESOURCES_OK"
        else:
            runner.report["result"] = "NETQMON_QUALITY_RESOURCES_FAILED"
        runner.write_report()
        summary = {
            "status": runner.report.get("status"),
            "result": runner.report.get("result"),
            "report": str(Path(args.report).expanduser().resolve()),
            "cleanup_errors": runner.report.get("cleanup", {}).get("errors", []),
            "scenarios": {
                name: runner.report["scenarios"][name]["median"]
                for name in args.scenarios
            },
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        if succeeded:
            print(
                f"[quality-resources] cleanup=ok workdir_removed={runner.workdir is None}",
                file=sys.stderr,
            )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

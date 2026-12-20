#!/usr/bin/env python3
"""Local Collector upgrade, rollback and re-upgrade test for network quality.

This script drives two already-built ``netqmon-collector`` binaries through a
real on-disk lifecycle in one isolated temporary directory:

    v1.2.1 Collector -> candidate Collector -> v1.2.1 Collector -> candidate

Only loopback sockets, temporary files and synthetic credentials/identity are
used. No existing database, real license, production credential, external
network or device is touched. The old binary is started with only environment
settings it understands; the candidate uses the default sibling
``quality.sqlite3`` path so a production v1.2.1 startup environment does not
need a new required variable.

Both binaries must already be runnable in the current environment (including
any loader path required by their shared libraries). This script performs no
builds. Use ``--self-test`` for a binary-free static check.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import platform
import shutil
import sqlite3
import sys
import tempfile
import time
import traceback
import urllib.parse
import uuid
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import quality_soak as soak  # noqa: E402


MIME = soak.MIME
VERSION = soak.VERSION
QUALITY_DB_NAME = "quality.sqlite3"
REPORT_SCHEMA = "netqmon.quality.upgrade.v1"
CONFIG_UPDATE_UPLOAD_BPS = 3_500_000
CONFIG_UPDATE_DOWNLOAD_BPS = 7_500_000
UPGRADE_CAPABILITIES = ["icmp", "tcp", "dns", "https", "netlink"]
CANDIDATE_ONLY_ENV = ("NETQMON_QUALITY_DB_PATH", "NETQMON_QUALITY_PUBLIC_KEYS")


def build_legacy_license(now_s: int | None = None) -> dict:
    """Build a v1.2.1-shaped license identity without signed_entitlement."""

    now = int(time.time()) if now_s is None else int(now_s)
    return {
        "installation_id": str(uuid.uuid4()),
        "installation_credential": "synthetic-legacy-installation-credential",
        "last_success_at": now,
        "edition": "pro",
        "license_status": "active",
        "lease_valid_until": now + 3600,
    }


def write_legacy_license(path: Path, payload: dict) -> None:
    if "signed_entitlement" in payload:
        raise ValueError("legacy license fixture must not contain signed_entitlement")
    path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    os.chmod(path, 0o600)


def license_file_summary(path: Path) -> dict:
    if not path.exists():
        return {
            "exists": False,
            "mode": None,
            "size": 0,
            "sha256": None,
            "installation_id": None,
            "edition": None,
            "license_status": None,
            "activated": False,
            "signed_entitlement_present": False,
            "keys": [],
        }
    raw = path.read_bytes()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    mode = path.stat().st_mode & 0o777
    return {
        "exists": True,
        "mode": oct(mode),
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "installation_id": str(data.get("installation_id", "")),
        "edition": data.get("edition"),
        "license_status": data.get("license_status"),
        "activated": bool(data.get("installation_credential")),
        "signed_entitlement_present": "signed_entitlement" in data,
        "signed_entitlement_value_present": bool(data.get("signed_entitlement")),
        "keys": sorted(data.keys()),
    }


def quality_files_fingerprint(workdir: Path) -> dict:
    """Byte/mtime fingerprint of quality.sqlite3 and all sidecars."""

    quality_db = workdir / QUALITY_DB_NAME
    files = []
    for path in sorted(workdir.glob(QUALITY_DB_NAME + "*")):
        if not path.is_file():
            continue
        stat = path.stat()
        files.append(
            {
                "name": path.name,
                "size": stat.st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "mtime_ns": stat.st_mtime_ns,
            }
        )
    return {"exists": quality_db.is_file(), "files": files}


def _quality_readonly_connection(path: Path) -> sqlite3.Connection:
    uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def quality_db_snapshot(quality_db: Path) -> dict:
    """Logical snapshot of durable quality config, batches and dedup state."""

    if not quality_db.is_file():
        raise FileNotFoundError(str(quality_db))
    conn = _quality_readonly_connection(quality_db)
    try:
        quick_check = conn.execute("PRAGMA quick_check").fetchone()[0]
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        auto_vacuum = conn.execute("PRAGMA auto_vacuum").fetchone()[0]
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        schema_versions = [
            int(row[0])
            for row in conn.execute(
                "SELECT version FROM quality_schema_migrations ORDER BY version"
            ).fetchall()
        ]
        existing = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        table_counts = {
            table: int(conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])
            for table in sorted(existing)
        }
        streams = []
        if "quality_streams" in existing:
            for row in conn.execute(
                "SELECT gateway_id, stream_id, highwater, ingested_at "
                "FROM quality_streams ORDER BY gateway_id, stream_id"
            ).fetchall():
                streams.append(
                    {
                        "gateway_id": row[0],
                        "stream_id": row[1],
                        "highwater": int.from_bytes(bytes(row[2]), "big"),
                        "ingested_at": int(row[3]),
                    }
                )
        receipts = []
        if "quality_receipts" in existing:
            for row in conn.execute(
                "SELECT gateway_id, stream_id, sequence, digest, license_filtered, ingested_at "
                "FROM quality_receipts ORDER BY gateway_id, stream_id, sequence"
            ).fetchall():
                receipts.append(
                    {
                        "gateway_id": row[0],
                        "stream_id": row[1],
                        "sequence": int.from_bytes(bytes(row[2]), "big"),
                        "digest": bytes(row[3]).hex(),
                        "license_filtered": int(row[4]),
                        "ingested_at": int(row[5]),
                    }
                )
        bucket_rows = []
        bucket_dimensions: dict[str, int] = {}
        stats_totals = {"windows": 0, "attempts": 0, "successes": 0, "timeouts": 0}
        if "quality_bucket" in existing:
            for row in conn.execute(
                "SELECT gateway_id, dimension, deep, width_ms, at_ms, id, method, "
                "family, path, config_revision, stats, latest_observed_at, ingested_at "
                "FROM quality_bucket ORDER BY gateway_id, dimension, deep, width_ms, "
                "at_ms, id, method, family, path, config_revision"
            ).fetchall():
                values = list(row)
                bucket_rows.append(values)
                dimension = str(row[1])
                bucket_dimensions[dimension] = bucket_dimensions.get(dimension, 0) + 1
                try:
                    stats = json.loads(row[10])
                except (json.JSONDecodeError, TypeError):
                    stats = {}
                if isinstance(stats, dict):
                    for key in stats_totals:
                        value = stats.get(key)
                        if isinstance(value, int) and not isinstance(value, bool):
                            stats_totals[key] += value
        buckets = {
            "count": len(bucket_rows),
            "dimensions": dict(sorted(bucket_dimensions.items())),
            "digest": hashlib.sha256(
                json.dumps(bucket_rows, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
            "stats_totals": stats_totals,
        }
        desired = []
        if "quality_config_desired" in existing:
            for row in conn.execute(
                "SELECT gateway, epoch, revision, settings FROM quality_config_desired "
                "ORDER BY gateway"
            ).fetchall():
                raw_settings = bytes(row[3])
                desired.append(
                    {
                        "gateway": row[0],
                        "epoch": row[1],
                        "revision": int(row[2]),
                        "settings_hex": raw_settings.hex(),
                        "settings": soak.decode_settings(raw_settings),
                    }
                )
        ack = []
        if "quality_config_ack" in existing:
            for row in conn.execute(
                "SELECT gateway, stream, ack, seen FROM quality_config_ack ORDER BY gateway"
            ).fetchall():
                ack.append(
                    {
                        "gateway": row[0],
                        "stream": row[1],
                        "ack_hex": bytes(row[2]).hex(),
                        "seen": int(row[3]),
                    }
                )
        audit = []
        if "quality_config_audit" in existing:
            for row in conn.execute(
                "SELECT gateway, revision, changed, hash FROM quality_config_audit "
                "ORDER BY gateway, revision"
            ).fetchall():
                audit.append(
                    {
                        "gateway": row[0],
                        "revision": int(row[1]),
                        "changed": int(row[2]),
                        "hash": row[3],
                    }
                )
        health = []
        if "quality_agent_health" in existing:
            for row in conn.execute(
                "SELECT gateway, stream, seen, health FROM quality_agent_health "
                "ORDER BY gateway"
            ).fetchall():
                health.append(
                    {
                        "gateway": row[0],
                        "stream": row[1],
                        "seen": int(row[2]),
                        "health_hex": bytes(row[3]).hex(),
                    }
                )
        grants = []
        if "quality_grant_generation" in existing:
            for row in conn.execute(
                "SELECT gateway, generation FROM quality_grant_generation ORDER BY gateway"
            ).fetchall():
                grants.append({"gateway": row[0], "generation": int(row[1])})
        return {
            "quick_check": quick_check,
            "schema_versions": schema_versions,
            "journal_mode": str(journal_mode).lower(),
            "auto_vacuum": int(auto_vacuum),
            "page_size": int(page_size),
            "tables": table_counts,
            "streams": streams,
            "receipts": receipts,
            "buckets": buckets,
            "desired": desired,
            "ack": ack,
            "audit": audit,
            "health": health,
            "grant_generation": grants,
        }
    finally:
        conn.close()


def build_config_update(defaults: dict) -> dict:
    return soak.normalize_settings(
        {
            **defaults,
            "upload_bps": CONFIG_UPDATE_UPLOAD_BPS,
            "download_bps": CONFIG_UPDATE_DOWNLOAD_BPS,
        }
    )


def build_quality_observations(
    tick: int,
    config_revision: int,
    *,
    interface_rx: int = 1_000_000,
    interface_tx: int = 200_000,
    now_ms: int | None = None,
) -> list[dict]:
    now = soak.unix_ms() if now_ms is None else int(now_ms)
    base = {
        "observed_at_ms": now,
        "path": "wan",
        "family": "ipv4",
        "client_id": "upgrade-client-0000",
        "quality_flow_id": "",
        "config_revision": config_revision,
        "grant_id": "",
    }
    tcp_latency = 900 + ((tick * 7919) % 9000)
    dns_latency = 350 + ((tick * 1237) % 2200)
    return [
        {
            **base,
            "metrics": soak.SyntheticAgent._latency_metrics(tcp_latency),
            "detail": "tcp",
            "tcp": {
                "syn_retries": 1 if tick % 3 == 0 else 0,
                "resets": 0,
                "incomplete": 0,
                "direction": "download",
                "deep": False,
            },
        },
        {
            **base,
            "family": "ipv6",
            "metrics": soak.SyntheticAgent._latency_metrics(dns_latency),
            "detail": "dns",
            "dns": {"scope": "client", "rcode": 0},
        },
        {
            **base,
            "family": "",
            "client_id": "",
            "metrics": {"observed": 1, "eligible": 1},
            "detail": "interface",
            "interface": {
                "ifindex": 777,
                "generation": 1,
                "rx_bps": interface_rx + tick * 10_000,
                "tx_bps": interface_tx + tick * 5_000,
                "drops": 0,
                "errors": 0,
                "backlog_bytes": 4096,
                "qlen": 3,
                "qdisc_drops": 0,
                "kind": "ether",
                "handle": 10,
                "parent": 0,
            },
        },
        {
            **base,
            "path": "",
            "family": "",
            "client_id": "",
            "metrics": {"observed": 1, "eligible": 1},
            "detail": "coverage",
            "coverage": {"reasons": ["upgrade_coverage"]},
        },
    ]


class UpgradeCollectorManager(soak.CollectorManager):
    """CollectorManager that swaps binaries while keeping one data directory."""

    def __init__(self, args: argparse.Namespace, workdir: Path) -> None:
        soak_args = argparse.Namespace(
            collector=args.old_collector,
            startup_timeout=args.startup_timeout,
            shutdown_timeout=args.shutdown_timeout,
        )
        super().__init__(soak_args, workdir)
        self.binaries = {
            "old": Path(args.old_collector).resolve(),
            "candidate": Path(args.candidate_collector).resolve(),
        }
        self.role: str | None = None

    def use_binary(self, role: str) -> None:
        if role not in self.binaries:
            raise ValueError(f"unknown collector role {role!r}")
        self.role = role
        self.binary = self.binaries[role]

    def env(self) -> dict[str, str]:
        env = super().env()
        env.pop("NETQMON_QUALITY_DB_PATH", None)
        return env


class UpgradeGateway:
    """Minimal synthetic quality gateway using the real protobuf codecs."""

    def __init__(self, port: int, gateway_id: str, agent_token: str) -> None:
        self.port = port
        self.gateway_id = gateway_id
        self.agent_token = agent_token
        self.stream_id = soak.random_hex(16)
        self.boot_id = f"upgrade-boot-{soak.random_hex(8)}"
        self.sequence = 0
        self.snapshot: dict | None = None
        self.grant: dict | None = None

    def headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.agent_token}",
            "Content-Type": MIME,
        }

    def ack_pending(self) -> dict:
        return {
            "config_epoch": "",
            "revision": 0,
            "hash": "",
            "status": "pending",
            "reasons": [],
        }

    def ack_applied(self) -> dict:
        if self.snapshot is None:
            raise RuntimeError("cannot build an applied ACK before receiving a snapshot")
        return {
            "config_epoch": self.snapshot["config_epoch"],
            "revision": self.snapshot["revision"],
            "hash": self.snapshot["hash"],
            "status": "applied",
            "reasons": [],
            "effective": self.snapshot["desired"],
        }

    def config_sync(self, ack: dict, timeout: float = 5.0) -> dict:
        body = soak.encode_config_sync_request(
            self.gateway_id,
            self.stream_id,
            UPGRADE_CAPABILITIES,
            ack,
            [],
        )
        status, headers, data, _ = soak.loopback_request(
            self.port,
            "POST",
            "/v1/agent/quality/config/sync",
            body=body,
            headers=self.headers(),
            timeout=timeout,
        )
        if status != 200:
            raise RuntimeError(
                f"quality config sync failed: HTTP {status} {data[:300]!r}"
            )
        if not headers.get("content-type", "").startswith(MIME):
            raise RuntimeError(
                f"quality config sync content-type is {headers.get('content-type')!r}"
            )
        response = soak.decode_config_sync_response(data)
        if (
            response["gateway_id"] != self.gateway_id
            or response["stream_id"] != self.stream_id
            or response["quality_protocol_version"] != VERSION
        ):
            raise RuntimeError(f"quality config sync identity mismatch: {response!r}")
        snapshot = response["snapshot"]
        if snapshot is None or snapshot["desired"] is None:
            raise RuntimeError("quality config sync response missing snapshot desired")
        if not snapshot["config_epoch"]:
            raise RuntimeError("quality config sync response missing config epoch")
        if soak.settings_hash(snapshot["desired"]) != snapshot["hash"]:
            raise RuntimeError("quality config sync snapshot hash mismatch")
        if self.snapshot is not None and self.snapshot["config_epoch"] == snapshot["config_epoch"]:
            if snapshot["revision"] < self.snapshot["revision"]:
                raise RuntimeError("quality config snapshot revision moved backwards")
        self.snapshot = snapshot
        self.grant = response["grant"]
        return response

    def send_body(self, body: bytes, timeout: float = 5.0) -> dict:
        status, headers, data, ms = soak.loopback_request(
            self.port,
            "POST",
            "/v1/ingest/quality",
            body=body,
            headers=self.headers(),
            timeout=timeout,
        )
        ack = soak.decode_quality_ack(data) if status == 200 else None
        return {
            "status": status,
            "headers": headers,
            "data": data,
            "ack": ack,
            "latency_ms": ms,
        }

    def send_batch(
        self,
        observations: list[dict],
        *,
        health: dict | None = None,
        timeout: float = 5.0,
    ) -> dict:
        self.sequence += 1
        sent_at = soak.unix_ms()
        body = soak.encode_quality_batch(
            self.gateway_id,
            self.boot_id,
            self.stream_id,
            self.sequence,
            sent_at,
            observations,
            health=health,
        )
        result = self.send_body(body, timeout=timeout)
        result.update(
            {
                "sequence": self.sequence,
                "sent_at_unix_ms": sent_at,
                "body": body,
                "observations": observations,
                "health": health,
            }
        )
        return result


class UpgradeRunner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.workdir = Path(tempfile.mkdtemp(prefix="netqmon-quality-upgrade-")).resolve()
        try:
            os.chmod(self.workdir, 0o700)
        except OSError:
            pass
        self.manager = UpgradeCollectorManager(args, self.workdir)
        self.quality_db = self.workdir / QUALITY_DB_NAME
        self.license_path = self.workdir / "license.json"
        self.admin_username = "upgrade_admin"
        self.admin_password = soak.random_hex(16)
        self.api = soak.InternalApi(
            self.manager.internal_port,
            soak.LatencyRecorder(),
            soak.LatencyRecorder(),
            self.admin_username,
            self.admin_password,
        )
        self.failures: list[str] = []
        self.events: list[dict] = []
        self.verification: dict[str, bool] = {}
        self.phases: list[dict] = []
        self.snapshots: dict[str, dict] = {}
        self.current_phase: dict | None = None
        self.license_seed: dict = {}
        self.license_initial: dict = {}
        self.gateway_id: str | None = None
        self.gateway_token: str | None = None
        self.gateway: UpgradeGateway | None = None
        self.config_epoch: str | None = None
        self.config_hash: str | None = None
        self.config_revision = 1
        self.expected_config: dict | None = None
        self.batches: list[dict] = []
        self.pre_rollback_snapshot: dict | None = None
        self.pre_rollback_fingerprint: dict | None = None
        self.duplicate_result: dict | None = None
        self.conflict_result: dict | None = None
        self.started_at = time.time()
        self.finished_at: float | None = None

    def event(self, name: str, **detail: object) -> None:
        entry = {"event": name}
        entry.update(detail)
        self.events.append(entry)

    def note(self, message: str) -> None:
        print(f"[quality-upgrade] {message}", file=sys.stderr, flush=True)

    def verify(self, name: str, condition: bool, message: str) -> bool:
        condition = bool(condition)
        self.verification[name] = self.verification.get(name, True) and condition
        if not condition:
            self.failures.append(message)
        return condition

    def raw_internal(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict | None = None,
        timeout: float = 5.0,
    ) -> tuple[int, dict[str, str], bytes, float]:
        return soak.loopback_request(
            self.manager.internal_port,
            method,
            path,
            body=body,
            headers=headers,
            timeout=timeout,
        )

    def auth_setup_required(self) -> bool:
        status, _, data, _ = self.raw_internal("GET", "/internal/auth/status", timeout=3.0)
        if status != 200:
            raise RuntimeError(f"GET /internal/auth/status returned HTTP {status}")
        payload = json.loads(data)
        return bool(payload["data"]["setup_required"])

    def authenticate(self, expect_setup_required: bool) -> None:
        setup_required = self.auth_setup_required()
        self.verify(
            "admin_state_persisted",
            setup_required is expect_setup_required,
            f"expected setup_required={expect_setup_required}, got {setup_required}",
        )
        self.api.token = None
        self.api.authenticate()

    def preflight(self) -> None:
        for label, value in (
            ("old collector", self.args.old_collector),
            ("candidate collector", self.args.candidate_collector),
        ):
            path = Path(value)
            if not path.is_file() or not os.access(path, os.X_OK):
                raise RuntimeError(f"{label} binary not found or not executable: {value}")
        if Path(self.args.old_collector).resolve() == Path(self.args.candidate_collector).resolve():
            raise RuntimeError("old and candidate collector paths must be distinct binaries")
        self.license_seed = build_legacy_license()
        write_legacy_license(self.license_path, self.license_seed)
        self.license_initial = license_file_summary(self.license_path)
        self.verify(
            "legacy_license_fixture_valid",
            self.license_initial["exists"]
            and self.license_initial["mode"] == "0o600"
            and not self.license_initial["signed_entitlement_present"]
            and self.license_initial["activated"] is True,
            f"legacy license fixture invalid: {self.license_initial!r}",
        )

    def verify_license(self, label: str) -> None:
        summary = license_file_summary(self.license_path)
        ok = (
            summary["exists"]
            and summary["mode"] == "0o600"
            and summary["installation_id"] == self.license_seed["installation_id"]
            and summary["edition"] == self.license_seed["edition"]
            and summary["license_status"] == self.license_seed["license_status"]
            and summary["activated"] is True
            and not summary["signed_entitlement_present"]
            and summary["sha256"] == self.license_initial["sha256"]
        )
        self.verify(
            "legacy_license_without_signed_entitlement_preserved",
            ok,
            f"{label}: license file changed or gained signed_entitlement: {summary!r}",
        )

    def start(self, role: str, reason: str) -> None:
        env = self.manager.env()
        self.verify(
            "startup_environment_121_compatible",
            all(key not in env for key in CANDIDATE_ONLY_ENV),
            f"collector environment includes candidate-only keys: "
            f"{[key for key in CANDIDATE_ONLY_ENV if key in env]}",
        )
        self.manager.use_binary(role)
        self.manager.start(reason)
        record = self.manager.starts[-1]
        self.current_phase = {
            "role": role,
            "binary": str(self.manager.binary),
            "reason": reason,
            "startup_seconds": record["startup_seconds"],
            "public_port": record["public_port"],
            "internal_port": record["internal_port"],
            "stop": None,
            "log_panic": False,
        }
        self.phases.append(self.current_phase)
        self.event(
            "collector_started",
            role=role,
            binary=self.manager.binary.name,
            reason=reason,
            startup_seconds=record["startup_seconds"],
        )

    def stop(self, reason: str) -> dict:
        record = self.manager.stop(reason)
        panic = self.manager.log_contains_panic()
        record["log_panic"] = panic
        if self.current_phase is not None:
            self.current_phase["stop"] = {
                "reason": reason,
                "graceful": record.get("graceful"),
                "forced": record.get("forced"),
                "exit_code": record.get("exit_code"),
                "shutdown_seconds": record.get("shutdown_seconds"),
            }
            self.current_phase["log_panic"] = panic
        self.verify(
            "collector_graceful_stops",
            not record.get("forced") and not panic,
            f"collector stop {reason!r} was not graceful or log contains panic: {record!r}",
        )
        self.event(
            "collector_stopped",
            reason=reason,
            graceful=record.get("graceful"),
            forced=record.get("forced"),
            exit_code=record.get("exit_code"),
        )
        return record

    def batch_ok(self, result: dict, expected_sequence: int) -> bool:
        ack = result.get("ack")
        headers = result.get("headers") or {}
        headers_ok = (
            headers.get("content-type", "").startswith(MIME)
            and headers.get("x-netqmon-quality-ack") == "1"
        )
        ack_ok = (
            ack is not None
            and ack["gateway_id"] == self.gateway_id
            and self.gateway is not None
            and ack["stream_id"] == self.gateway.stream_id
            and ack["sequence"] == expected_sequence
            and ack["quality_protocol_version"] == VERSION
            and ack["license_filtered"] == 0
        )
        return result.get("status") == 200 and headers_ok and ack_ok

    def require_batch(
        self,
        label: str,
        result: dict,
        expected_sequence: int,
        verification_name: str = "quality_batch_ingest_success",
    ) -> dict:
        ok = self.batch_ok(result, expected_sequence)
        self.verify(
            verification_name,
            ok,
            f"{label}: quality batch failed: status={result.get('status')} "
            f"headers={result.get('headers')!r} ack={result.get('ack')!r} "
            f"body={result.get('data', b'')[:200]!r}",
        )
        if not ok:
            raise RuntimeError(f"{label}: quality batch failed")
        return result

    def send_gateway_batch(self, tick: int) -> dict:
        assert self.gateway is not None and self.expected_config is not None
        observations = build_quality_observations(
            tick,
            self.config_revision,
            interface_rx=1_000_000,
            interface_tx=200_000,
        )
        result = self.gateway.send_batch(
            observations,
            health={"dropped_windows": 0, "reasons": []},
            timeout=self.args.http_timeout,
        )
        self.require_batch(
            f"candidate batch sequence {result.get('sequence')}",
            result,
            result["sequence"],
        )
        self.event(
            "quality_batch_accepted",
            sequence=result["sequence"],
            observations=len(observations),
        )
        return result

    def snapshot_diff(self, before: dict, after: dict) -> list[str]:
        return [
            key
            for key in sorted(set(before) | set(after))
            if before.get(key) != after.get(key)
        ]

    def phase_old_initial(self) -> None:
        self.note("phase old_initial: v1.2.1 startup, admin setup, gateway enrollment")
        self.start("old", "old_initial")
        fingerprint = quality_files_fingerprint(self.workdir)
        self.verify(
            "old_initial_no_quality_db",
            not self.quality_db.exists()
            and fingerprint["exists"] is False
            and not fingerprint["files"],
            f"v1.2.1 startup created quality database files: {fingerprint!r}",
        )
        self.authenticate(expect_setup_required=True)
        self.verify(
            "old_initial_no_quality_db_after_admin",
            not self.quality_db.exists(),
            "v1.2.1 admin setup created a quality database",
        )
        license_payload = self.api.get_json("/internal/settings/license")
        license_status = license_payload.get("data", {})
        self.verify(
            "old_license_loaded",
            str(license_status.get("installation_id")) == self.license_seed["installation_id"]
            and license_status.get("activated") is True,
            f"v1.2.1 did not load the legacy license identity: {license_status!r}",
        )
        self.verify_license("old_initial")

        enrollment = soak.encode_enroll_request(
            self.manager.enrollment_token,
            "quality-upgrade/1.0",
            f"upgrade-enroll-{soak.random_hex(8)}",
            "quality-upgrade-gateway",
        )
        status, _, data, _ = soak.loopback_request(
            self.manager.public_port,
            "POST",
            "/v1/ingest/enroll",
            body=enrollment,
            headers={"Content-Type": MIME},
            timeout=self.args.http_timeout,
        )
        if status != 200:
            raise RuntimeError(f"agent enrollment failed in v1.2.1: HTTP {status} {data[:300]!r}")
        enrolled = soak.decode_enroll_response(data)
        if (
            not enrolled["gateway_id"]
            or not enrolled["agent_token"]
            or enrolled["protocol_version"] != VERSION
        ):
            raise RuntimeError(f"unexpected v1.2.1 enrollment response: {enrolled!r}")
        self.gateway_id = enrolled["gateway_id"]
        self.gateway_token = enrolled["agent_token"]
        self.event("gateway_enrolled", gateway_id=self.gateway_id)

        internal_status, _, _, _ = self.api.request("GET", "/internal/quality/status")
        probe_stream = soak.random_hex(16)
        probe_sync = soak.encode_config_sync_request(
            self.gateway_id,
            probe_stream,
            UPGRADE_CAPABILITIES,
            {
                "config_epoch": "",
                "revision": 0,
                "hash": "",
                "status": "pending",
            },
            [],
        )
        probe_batch = soak.encode_quality_batch(
            self.gateway_id,
            "old-probe-boot",
            probe_stream,
            1,
            soak.unix_ms(),
            build_quality_observations(0, 0),
            health={"dropped_windows": 0, "reasons": []},
        )
        gateway_headers = {
            "Authorization": f"Bearer {self.gateway_token}",
            "Content-Type": MIME,
        }
        sync_status, _, _, _ = soak.loopback_request(
            self.manager.public_port,
            "POST",
            "/v1/agent/quality/config/sync",
            body=probe_sync,
            headers=gateway_headers,
            timeout=self.args.http_timeout,
        )
        ingest_status, _, _, _ = soak.loopback_request(
            self.manager.public_port,
            "POST",
            "/v1/ingest/quality",
            body=probe_batch,
            headers=gateway_headers,
            timeout=self.args.http_timeout,
        )
        self.verify(
            "old_quality_routes_absent",
            internal_status == 404 and sync_status == 404 and ingest_status == 404,
            "v1.2.1 exposed a quality route: "
            f"internal={internal_status} config_sync={sync_status} ingest={ingest_status}",
        )
        fingerprint_running = quality_files_fingerprint(self.workdir)
        self.verify(
            "old_initial_quality_db_stays_absent",
            not fingerprint_running["exists"] and not fingerprint_running["files"],
            f"v1.2.1 created quality files before stop: {fingerprint_running!r}",
        )
        self.verify_license("old_initial_before_stop")
        self.stop("old_initial_stop")
        fingerprint_after = quality_files_fingerprint(self.workdir)
        self.verify(
            "old_initial_no_quality_files_after_stop",
            not self.quality_db.exists()
            and not fingerprint_after["exists"]
            and not fingerprint_after["files"],
            f"v1.2.1 stop left quality database files: {fingerprint_after!r}",
        )
        self.verify_license("old_initial_after_stop")

    def phase_candidate_upgrade(self) -> None:
        self.note(
            "phase candidate_upgrade: default active off, legacy license, config update, batches"
        )
        self.start("candidate", "candidate_upgrade")
        self.verify(
            "candidate_created_default_quality_db",
            self.quality_db.is_file(),
            "candidate did not create quality.sqlite3 at the default sibling path",
        )
        self.authenticate(expect_setup_required=False)
        license_payload = self.api.get_json("/internal/settings/license")
        license_status = license_payload.get("data", {})
        self.verify(
            "candidate_legacy_license_loaded",
            str(license_status.get("installation_id")) == self.license_seed["installation_id"],
            f"candidate did not preserve the legacy license identity: {license_status!r}",
        )
        self.verify_license("candidate_upgrade")

        unauth_status, _, _, _ = self.raw_internal(
            "GET", "/internal/quality/status", timeout=3.0
        )
        self.verify(
            "quality_auth_required",
            unauth_status == 401,
            f"unauthenticated quality status returned HTTP {unauth_status}, expected 401",
        )
        initial_status = self.api.quality("status")
        self.verify(
            "legacy_license_no_pro_quality",
            initial_status.get("pro") is False,
            f"candidate reported pro={initial_status.get('pro')!r} for an unsigned legacy license",
        )
        self.verify(
            "gateway_persisted_old_to_candidate",
            initial_status.get("gateway_id") == self.gateway_id,
            f"candidate quality gateway {initial_status.get('gateway_id')!r} "
            f"!= enrolled {self.gateway_id!r}",
        )
        applications_status, _, _, _ = self.api.request(
            "GET", "/internal/quality/applications"
        )
        self.verify(
            "pro_quality_endpoints_forbidden_for_legacy_license",
            applications_status == 403,
            f"applications endpoint returned HTTP {applications_status}, expected 403",
        )

        default_expected = soak.normalize_settings(soak.default_settings())
        initial_config = self.api.config()
        initial_desired = soak.normalize_settings(initial_config.get("desired"))
        self.verify(
            "active_default_off",
            initial_desired == default_expected
            and initial_desired.get("enabled") is True
            and initial_desired.get("passive_enabled") is True
            and initial_desired.get("active_enabled") is False
            and initial_desired.get("deep_enabled") is False
            and initial_desired.get("congestion_enabled") is False,
            f"default quality config mismatch: {initial_config!r}",
        )
        self.verify(
            "initial_config_revision_zero",
            int(initial_config.get("revision", -1)) == 0,
            f"initial config revision is not 0: {initial_config!r}",
        )
        config_epoch = initial_config.get("config_epoch")
        if not isinstance(config_epoch, str) or not config_epoch:
            raise RuntimeError(f"candidate config response missing config_epoch: {initial_config!r}")

        pro_put_desired = soak.normalize_settings({**default_expected, "deep_enabled": True})
        pro_put_status, _, pro_put_data, _ = self.api.request(
            "PUT",
            "/internal/quality/config",
            body=json.dumps(pro_put_desired).encode(),
            headers={
                "Content-Type": "application/json",
                "If-Match": "0",
                "X-Expected-Quality-Revision": "0",
            },
            timeout=self.args.http_timeout,
        )
        self.verify(
            "pro_config_rejected_without_signed_entitlement",
            pro_put_status == 403,
            f"Pro config PUT returned HTTP {pro_put_status}, expected 403: {pro_put_data[:200]!r}",
        )
        after_reject = self.api.config()
        self.verify(
            "config_unchanged_after_pro_reject",
            int(after_reject.get("revision", -1)) == 0
            and soak.normalize_settings(after_reject.get("desired")) == default_expected
            and soak.normalize_settings(after_reject.get("desired")).get("active_enabled") is False,
            f"config changed after rejected Pro PUT: {after_reject!r}",
        )

        assert self.gateway_id is not None and self.gateway_token is not None
        self.gateway = UpgradeGateway(
            self.manager.public_port, self.gateway_id, self.gateway_token
        )
        first_sync = self.gateway.config_sync(
            self.gateway.ack_pending(), timeout=self.args.http_timeout
        )
        first_snapshot = first_sync["snapshot"]
        self.verify(
            "default_config_sync_active_off",
            first_snapshot is not None
            and first_snapshot["revision"] == 0
            and first_snapshot["config_epoch"] == config_epoch
            and soak.normalize_settings(first_snapshot["desired"]) == default_expected
            and first_snapshot["desired"].get("active_enabled") is False,
            f"initial config sync snapshot mismatch: {first_sync!r}",
        )
        self.verify(
            "no_quality_feature_grant_without_signature",
            first_sync["grant"] is None,
            f"legacy unsigned license received a quality grant: {first_sync['grant']!r}",
        )
        second_sync = self.gateway.config_sync(
            self.gateway.ack_applied(), timeout=self.args.http_timeout
        )
        self.verify(
            "initial_config_ack_applied",
            second_sync["snapshot"] is not None
            and second_sync["snapshot"]["config_epoch"] == config_epoch
            and second_sync["snapshot"]["revision"] == 0
            and soak.normalize_settings(second_sync["snapshot"]["desired"]) == default_expected
            and second_sync["grant"] is None,
            f"initial ACK sync mismatch: {second_sync!r}",
        )
        config_applied = self.api.config()
        self.verify(
            "initial_config_effective_default",
            config_applied.get("ack_status") == "applied"
            and int(config_applied.get("revision", -1)) == 0
            and config_applied.get("config_epoch") == config_epoch
            and soak.normalize_settings(config_applied.get("desired")) == default_expected
            and soak.normalize_settings(config_applied.get("effective")) == default_expected,
            f"initial config was not applied: {config_applied!r}",
        )
        status_after_sync = self.api.quality("status")
        self.verify(
            "candidate_quality_healthy_basic",
            status_after_sync.get("status") == "healthy"
            and status_after_sync.get("pro") is False,
            f"candidate quality status is not healthy/basic: {status_after_sync!r}",
        )

        updated_config = build_config_update(default_expected)
        self.expected_config = updated_config
        put_result = self.api.put_config(updated_config, 0)
        self.verify(
            "config_update_revision_advances",
            int(put_result.get("revision", -1)) == 1
            and soak.normalize_settings(put_result.get("desired")) == updated_config
            and soak.normalize_settings(put_result.get("desired")).get("active_enabled") is False,
            f"quality config PUT did not advance to revision 1: {put_result!r}",
        )
        updated_sync = self.gateway.config_sync(
            self.gateway.ack_applied(), timeout=self.args.http_timeout
        )
        updated_snapshot = updated_sync["snapshot"]
        self.verify(
            "updated_config_sync_received",
            updated_snapshot is not None
            and updated_snapshot["revision"] == 1
            and updated_snapshot["config_epoch"] == config_epoch
            and updated_snapshot["hash"] == soak.settings_hash(updated_config)
            and soak.normalize_settings(updated_snapshot["desired"]) == updated_config
            and updated_snapshot["desired"].get("active_enabled") is False
            and updated_sync["grant"] is None,
            f"updated config sync snapshot mismatch: {updated_sync!r}",
        )
        ack_sync = self.gateway.config_sync(
            self.gateway.ack_applied(), timeout=self.args.http_timeout
        )
        self.verify(
            "updated_config_ack_ok",
            ack_sync["snapshot"] is not None
            and ack_sync["snapshot"]["revision"] == 1
            and ack_sync["snapshot"]["config_epoch"] == config_epoch
            and ack_sync["snapshot"]["hash"] == soak.settings_hash(updated_config)
            and ack_sync["grant"] is None,
            f"updated config ACK sync mismatch: {ack_sync!r}",
        )
        config_rev1 = self.api.config()
        self.verify(
            "updated_config_applied",
            config_rev1.get("ack_status") == "applied"
            and int(config_rev1.get("revision", -1)) == 1
            and config_rev1.get("config_epoch") == config_epoch
            and soak.normalize_settings(config_rev1.get("desired")) == updated_config
            and soak.normalize_settings(config_rev1.get("effective")) == updated_config,
            f"updated config was not applied: {config_rev1!r}",
        )
        self.config_epoch = config_epoch
        self.config_hash = soak.settings_hash(updated_config)
        self.config_revision = 1

        self.batches = [
            self.send_gateway_batch(1),
            self.send_gateway_batch(2),
        ]
        self.verify_license("candidate_upgrade_before_stop")
        self.stop("candidate_upgrade_stop")
        self.verify_license("candidate_upgrade_after_stop")

        snapshot = quality_db_snapshot(self.quality_db)
        fingerprint = quality_files_fingerprint(self.workdir)
        self.pre_rollback_snapshot = snapshot
        self.pre_rollback_fingerprint = fingerprint
        self.snapshots["before_rollback"] = snapshot
        self.verify(
            "quality_sqlite_integrity",
            snapshot["quick_check"] == "ok"
            and snapshot["schema_versions"] == [1]
            and snapshot["journal_mode"] == "wal"
            and snapshot["auto_vacuum"] == 2
            and snapshot["page_size"] == 4096,
            f"quality database integrity/format mismatch: "
            f"quick_check={snapshot['quick_check']!r} schema={snapshot['schema_versions']!r} "
            f"journal={snapshot['journal_mode']!r} auto_vacuum={snapshot['auto_vacuum']!r} "
            f"page_size={snapshot['page_size']!r}",
        )
        desired_rows = snapshot["desired"]
        ack_rows = snapshot["ack"]
        streams = snapshot["streams"]
        receipts = snapshot["receipts"]
        self.verify(
            "quality_config_persisted",
            len(desired_rows) == 1
            and desired_rows[0]["gateway"] == self.gateway_id
            and desired_rows[0]["epoch"] == self.config_epoch
            and desired_rows[0]["revision"] == 1
            and desired_rows[0]["settings"] == updated_config
            and desired_rows[0]["settings"].get("active_enabled") is False
            and len(ack_rows) == 1
            and ack_rows[0]["gateway"] == self.gateway_id
            and ack_rows[0]["stream"] == self.gateway.stream_id,
            f"persisted quality config mismatch: desired={desired_rows!r} ack={ack_rows!r}",
        )
        self.verify(
            "quality_batches_persisted",
            len(streams) == 1
            and streams[0]["gateway_id"] == self.gateway_id
            and streams[0]["stream_id"] == self.gateway.stream_id
            and streams[0]["highwater"] == 2
            and [row["sequence"] for row in receipts] == [1, 2]
            and all(row["gateway_id"] == self.gateway_id for row in receipts)
            and all(row["stream_id"] == self.gateway.stream_id for row in receipts)
            and all(row["license_filtered"] == 0 for row in receipts)
            and all(len(row["digest"]) == 64 for row in receipts)
            and snapshot["buckets"]["count"] > 0
            and snapshot["buckets"]["dimensions"].get("gateway", 0) > 0
            and snapshot["buckets"]["dimensions"].get("interface", 0) > 0
            and snapshot["buckets"]["stats_totals"].get("windows", 0) > 0,
            f"persisted quality batches mismatch: streams={streams!r} "
            f"receipts={receipts!r} buckets={snapshot['buckets']!r}",
        )

    def phase_old_rollback(self) -> None:
        self.note("phase old_rollback: v1.2.1 restart with existing quality store")
        assert self.pre_rollback_fingerprint is not None and self.gateway is not None
        fingerprint_before = quality_files_fingerprint(self.workdir)
        self.verify(
            "quality_files_ready_before_old_rollback",
            fingerprint_before == self.pre_rollback_fingerprint,
            "quality files changed before old rollback started",
        )
        self.start("old", "old_rollback")
        fingerprint_running = quality_files_fingerprint(self.workdir)
        self.verify(
            "old_rollback_quality_files_untouched_on_start",
            fingerprint_running == fingerprint_before,
            f"v1.2.1 touched quality files on startup: before={fingerprint_before!r} "
            f"after={fingerprint_running!r}",
        )
        self.authenticate(expect_setup_required=False)
        license_payload = self.api.get_json("/internal/settings/license")
        license_status = license_payload.get("data", {})
        self.verify(
            "old_rollback_license_loaded",
            str(license_status.get("installation_id")) == self.license_seed["installation_id"],
            f"v1.2.1 rollback did not load the legacy license: {license_status!r}",
        )
        internal_status, _, _, _ = self.api.request("GET", "/internal/quality/status")
        config_body = soak.encode_config_sync_request(
            self.gateway.gateway_id,
            self.gateway.stream_id,
            UPGRADE_CAPABILITIES,
            self.gateway.ack_applied(),
            [],
        )
        sync_status, _, _, _ = soak.loopback_request(
            self.manager.public_port,
            "POST",
            "/v1/agent/quality/config/sync",
            body=config_body,
            headers=self.gateway.headers(),
            timeout=self.args.http_timeout,
        )
        ingest_status, _, _, _ = soak.loopback_request(
            self.manager.public_port,
            "POST",
            "/v1/ingest/quality",
            body=self.batches[1]["body"],
            headers=self.gateway.headers(),
            timeout=self.args.http_timeout,
        )
        self.verify(
            "old_rollback_quality_routes_absent",
            internal_status == 404 and sync_status == 404 and ingest_status == 404,
            "v1.2.1 rollback exposed a quality route: "
            f"internal={internal_status} config_sync={sync_status} ingest={ingest_status}",
        )
        fingerprint_requests = quality_files_fingerprint(self.workdir)
        self.verify(
            "old_rollback_quality_files_untouched_after_requests",
            fingerprint_requests == fingerprint_before,
            f"v1.2.1 touched quality files after quality route probes: "
            f"before={fingerprint_before!r} after={fingerprint_requests!r}",
        )
        self.verify_license("old_rollback_before_stop")
        self.stop("old_rollback_stop")
        fingerprint_after = quality_files_fingerprint(self.workdir)
        self.verify(
            "old_rollback_quality_files_untouched_after_stop",
            fingerprint_after == fingerprint_before,
            f"v1.2.1 rollback changed quality files: before={fingerprint_before!r} "
            f"after={fingerprint_after!r}",
        )
        self.verify_license("old_rollback_after_stop")

    def phase_candidate_reupgrade(self) -> None:
        self.note(
            "phase candidate_reupgrade: restore config, batches and dedup; replay/conflict/new"
        )
        assert (
            self.pre_rollback_snapshot is not None
            and self.pre_rollback_fingerprint is not None
            and self.gateway is not None
            and self.expected_config is not None
        )
        fingerprint_before = quality_files_fingerprint(self.workdir)
        self.verify(
            "quality_files_preserved_through_old_rollback",
            fingerprint_before == self.pre_rollback_fingerprint,
            "quality files changed across the v1.2.1 rollback",
        )
        self.start("candidate", "candidate_reupgrade")
        self.verify(
            "candidate_reupgrade_quality_db_exists",
            self.quality_db.is_file(),
            "candidate re-upgrade could not open the existing quality database",
        )
        self.verify_license("candidate_reupgrade_start")
        self.authenticate(expect_setup_required=False)
        license_payload = self.api.get_json("/internal/settings/license")
        license_status = license_payload.get("data", {})
        self.verify(
            "candidate_reupgrade_license_loaded",
            str(license_status.get("installation_id")) == self.license_seed["installation_id"],
            f"candidate re-upgrade did not load the legacy license: {license_status!r}",
        )

        restored_snapshot = quality_db_snapshot(self.quality_db)
        self.snapshots["after_reupgrade_start"] = restored_snapshot
        diff_keys = self.snapshot_diff(self.pre_rollback_snapshot, restored_snapshot)
        self.verify(
            "quality_state_restored_after_old_rollback",
            restored_snapshot == self.pre_rollback_snapshot,
            "quality database state changed across the v1.2.1 rollback; differing keys: "
            f"{diff_keys} before_streams={self.pre_rollback_snapshot['streams']!r} "
            f"after_streams={restored_snapshot['streams']!r} "
            f"before_receipts={len(self.pre_rollback_snapshot['receipts'])} "
            f"after_receipts={len(restored_snapshot['receipts'])}",
        )

        status_before = self.api.quality("status")
        self.verify(
            "candidate_reupgrade_pro_false",
            status_before.get("pro") is False,
            f"candidate re-upgrade reported pro={status_before.get('pro')!r}",
        )
        self.verify(
            "candidate_reupgrade_gateway_same",
            status_before.get("gateway_id") == self.gateway_id,
            f"candidate re-upgrade gateway mismatch: {status_before!r}",
        )
        config_before = self.api.config()
        desired_before = soak.normalize_settings(config_before.get("desired"))
        effective_before = soak.normalize_settings(config_before.get("effective"))
        self.verify(
            "quality_config_restored",
            int(config_before.get("revision", -1)) == 1
            and config_before.get("config_epoch") == self.config_epoch
            and config_before.get("ack_status") in ("applied", "offline")
            and desired_before == self.expected_config
            and effective_before == self.expected_config
            and desired_before.get("active_enabled") is False,
            f"quality config was not restored after re-upgrade: {config_before!r}",
        )

        sync_after = self.gateway.config_sync(
            self.gateway.ack_applied(), timeout=self.args.http_timeout
        )
        snapshot = sync_after["snapshot"]
        self.verify(
            "quality_config_sync_restored",
            snapshot is not None
            and snapshot["revision"] == 1
            and snapshot["config_epoch"] == self.config_epoch
            and snapshot["hash"] == self.config_hash
            and snapshot["hash"] == soak.settings_hash(self.expected_config)
            and soak.normalize_settings(snapshot["desired"]) == self.expected_config
            and snapshot["desired"].get("active_enabled") is False
            and sync_after["grant"] is None,
            f"config sync after re-upgrade mismatch: {sync_after!r}",
        )
        config_after = self.api.config()
        self.verify(
            "quality_config_applied_after_reupgrade",
            config_after.get("ack_status") == "applied"
            and int(config_after.get("revision", -1)) == 1
            and config_after.get("config_epoch") == self.config_epoch
            and soak.normalize_settings(config_after.get("desired")) == self.expected_config
            and soak.normalize_settings(config_after.get("effective")) == self.expected_config,
            f"config not applied after re-upgrade sync: {config_after!r}",
        )
        status_after_sync = self.api.quality("status")
        self.verify(
            "candidate_reupgrade_healthy",
            status_after_sync.get("status") == "healthy"
            and status_after_sync.get("pro") is False,
            f"candidate re-upgrade status not healthy/basic: {status_after_sync!r}",
        )

        before_dup = quality_db_snapshot(self.quality_db)
        replay_target = self.batches[1]
        duplicate = self.gateway.send_body(
            replay_target["body"], timeout=self.args.http_timeout
        )
        self.duplicate_result = {
            "sequence": replay_target["sequence"],
            "status": duplicate["status"],
            "ack": duplicate["ack"],
        }
        self.require_batch(
            "exact replay after re-upgrade",
            duplicate,
            replay_target["sequence"],
            verification_name="dedup_exact_replay_acknowledged",
        )
        after_dup = quality_db_snapshot(self.quality_db)
        self.verify(
            "dedup_exact_replay_idempotent",
            after_dup == before_dup,
            "exact replay changed durable quality state; differing keys: "
            f"{self.snapshot_diff(before_dup, after_dup)}",
        )

        conflict_observations = copy.deepcopy(replay_target["observations"])
        for observation in conflict_observations:
            if observation.get("detail") == "interface":
                observation["interface"]["rx_bps"] += 7_777_777
                break
        else:
            raise RuntimeError("replay batch has no interface observation to mutate")
        conflict_body = soak.encode_quality_batch(
            self.gateway.gateway_id,
            self.gateway.boot_id,
            self.gateway.stream_id,
            replay_target["sequence"],
            replay_target["sent_at_unix_ms"],
            conflict_observations,
            health=replay_target["health"],
        )
        conflict = self.gateway.send_body(
            conflict_body, timeout=self.args.http_timeout
        )
        self.conflict_result = {
            "sequence": replay_target["sequence"],
            "status": conflict["status"],
            "body": conflict["data"][:200].decode("utf-8", "replace"),
        }
        after_conflict = quality_db_snapshot(self.quality_db)
        self.verify(
            "dedup_conflict_rejected",
            conflict["status"] == 409 and after_conflict == after_dup,
            f"same-sequence conflict returned HTTP {conflict['status']} and "
            f"changed={after_conflict != after_dup}",
        )

        old_receipts = after_conflict["receipts"]
        new_batch = self.send_gateway_batch(3)
        after_new = quality_db_snapshot(self.quality_db)
        streams_after = [
            row
            for row in after_new["streams"]
            if row["gateway_id"] == self.gateway_id
            and row["stream_id"] == self.gateway.stream_id
        ]
        receipts_after = after_new["receipts"]
        self.verify(
            "quality_stream_continued_after_reupgrade",
            len(streams_after) == 1
            and streams_after[0]["highwater"] == new_batch["sequence"] == 3
            and len(receipts_after) == len(old_receipts) + 1 == 3
            and all(row in receipts_after for row in old_receipts)
            and all(row["license_filtered"] == 0 for row in receipts_after)
            and after_new["buckets"]["count"] >= after_conflict["buckets"]["count"]
            and after_new["buckets"]["digest"] != after_conflict["buckets"]["digest"],
            f"stream did not continue cleanly: streams={after_new['streams']!r} "
            f"receipts={receipts_after!r}",
        )

        overview = self.api.quality("overview")
        series = self.api.quality("series")
        interfaces = self.api.quality("interfaces")
        self.verify(
            "quality_query_api_restored",
            isinstance(overview, dict)
            and (overview.get("attempts") or 0) > 0
            and isinstance(series, dict)
            and isinstance(series.get("points"), list)
            and isinstance(interfaces, dict)
            and bool(interfaces.get("items")),
            f"quality query API did not reflect restored batches: "
            f"overview={overview!r} series={series!r} interfaces={interfaces!r}",
        )

        self.verify_license("candidate_reupgrade_before_stop")
        self.stop("candidate_reupgrade_stop")
        self.verify_license("candidate_reupgrade_after_stop")
        final_snapshot = quality_db_snapshot(self.quality_db)
        self.snapshots["final"] = final_snapshot
        final_streams = [
            row
            for row in final_snapshot["streams"]
            if row["gateway_id"] == self.gateway_id
            and row["stream_id"] == self.gateway.stream_id
        ]
        self.verify(
            "final_quality_sqlite_integrity",
            final_snapshot["quick_check"] == "ok"
            and final_snapshot["schema_versions"] == [1]
            and final_snapshot["journal_mode"] == "wal"
            and final_snapshot["auto_vacuum"] == 2
            and final_snapshot["page_size"] == 4096,
            f"final quality database integrity/format mismatch: "
            f"quick_check={final_snapshot['quick_check']!r} "
            f"schema={final_snapshot['schema_versions']!r} "
            f"journal={final_snapshot['journal_mode']!r} "
            f"auto_vacuum={final_snapshot['auto_vacuum']!r} "
            f"page_size={final_snapshot['page_size']!r}",
        )
        self.verify(
            "final_quality_state_complete",
            len(final_streams) == 1
            and final_streams[0]["highwater"] == 3
            and len(final_snapshot["receipts"]) == 3
            and len(final_snapshot["desired"]) == 1
            and final_snapshot["desired"][0]["revision"] == 1
            and final_snapshot["desired"][0]["settings"] == self.expected_config
            and final_snapshot["desired"][0]["settings"].get("active_enabled") is False,
            f"final quality state incomplete: streams={final_snapshot['streams']!r} "
            f"receipts={len(final_snapshot['receipts'])} desired={final_snapshot['desired']!r}",
        )

    def run(self) -> dict:
        try:
            self.preflight()
            self.phase_old_initial()
            self.phase_candidate_upgrade()
            self.phase_old_rollback()
            self.phase_candidate_reupgrade()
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
                if self.manager.alive():
                    self.stop("failure_cleanup")
            except Exception:
                pass
        finally:
            try:
                self.manager.kill()
            except Exception:
                pass
            self.finished_at = time.time()
        return self.report()

    def report(self) -> dict:
        status = "passed" if not self.failures else "failed"
        return {
            "schema": REPORT_SCHEMA,
            "status": status,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.started_at)),
            "finished_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.finished_at or time.time())
            ),
            "wall_seconds": round((self.finished_at or time.time()) - self.started_at, 3),
            "environment": {
                "old_collector": str(Path(self.args.old_collector).resolve()),
                "candidate_collector": str(Path(self.args.candidate_collector).resolve()),
                "python": platform.python_version(),
                "platform": platform.platform(),
                "workdir": str(self.workdir),
                "kept_workdir": bool(self.args.keep_workdir),
                "gateway_id": self.gateway_id,
                "upstreams": "loopback-only",
                "quality_db": QUALITY_DB_NAME,
                "quality_db_path_source": "default sibling of NETQMON_COLLECTOR_DATABASE_PATH",
                "startup_environment": "v1.2.1-compatible keys only; UI disabled",
            },
            "license": {
                "installation_id": self.license_seed.get("installation_id"),
                "edition": self.license_seed.get("edition"),
                "license_status": self.license_seed.get("license_status"),
                "activated": bool(self.license_seed.get("installation_credential")),
                "signed_entitlement_present": False,
                "file_mode": self.license_initial.get("mode"),
                "file_sha256": self.license_initial.get("sha256"),
            },
            "phases": self.phases,
            "quality_config": {
                "epoch": self.config_epoch,
                "revision": self.config_revision if self.expected_config is not None else None,
                "hash": self.config_hash,
                "active_enabled": (
                    self.expected_config.get("active_enabled")
                    if isinstance(self.expected_config, dict)
                    else False
                ),
            },
            "quality_batches": [
                {
                    "sequence": item["sequence"],
                    "status": item["status"],
                    "observations": len(item["observations"]),
                    "ack": item["ack"],
                    "latency_ms": round(item["latency_ms"], 3),
                }
                for item in self.batches
            ],
            "dedup": {
                "exact_replay": self.duplicate_result,
                "conflict": self.conflict_result,
            },
            "snapshots": self.snapshots,
            "events": self.events,
            "verification": {
                **self.verification,
                "failures": self.failures,
            },
        }


def human_report(report: dict) -> str:
    lines = [
        "NetQMon network-quality upgrade/rollback report",
        "=" * 48,
        f"status: {report['status']}  wall: {report['wall_seconds']}s",
        f"old collector: {report['environment']['old_collector']}",
        f"candidate collector: {report['environment']['candidate_collector']}",
        f"workdir: {report['environment']['workdir']} "
        f"(kept={report['environment']['kept_workdir']})",
        f"quality db: {report['environment']['quality_db']} "
        f"({report['environment']['quality_db_path_source']})",
        f"startup env: {report['environment']['startup_environment']}",
        "",
        "Phases",
    ]
    for phase in report.get("phases", []):
        stop = phase.get("stop") or {}
        lines.append(
            f"  {phase.get('reason')}: role={phase.get('role')} "
            f"startup={phase.get('startup_seconds')}s "
            f"graceful={stop.get('graceful')} forced={stop.get('forced')} "
            f"exit={stop.get('exit_code')} panic={phase.get('log_panic')}"
        )
    config = report.get("quality_config", {})
    lines.extend(
        [
            "",
            "Recovered quality state",
            f"  config: epoch={config.get('epoch')} revision={config.get('revision')} "
            f"active_enabled={config.get('active_enabled')} hash={config.get('hash')}",
            f"  batches: {report.get('quality_batches')}",
            f"  dedup: {report.get('dedup')}",
            "",
            "Verification",
        ]
    )
    verification = report.get("verification", {})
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
    defaults = soak.normalize_settings(soak.default_settings())
    assert defaults["enabled"] is True
    assert defaults["passive_enabled"] is True
    assert defaults["active_enabled"] is False
    assert defaults["deep_enabled"] is False
    assert defaults["retransmission_enabled"] is False
    assert defaults["congestion_enabled"] is False

    updated = build_config_update(defaults)
    assert updated["active_enabled"] is False
    assert updated["upload_bps"] == CONFIG_UPDATE_UPLOAD_BPS
    assert updated["download_bps"] == CONFIG_UPDATE_DOWNLOAD_BPS
    assert soak.decode_settings(soak.encode_settings(updated)) == updated
    assert len(soak.settings_hash(updated)) == 64

    legacy = build_legacy_license(now_s=1_700_000_000)
    assert "signed_entitlement" not in legacy
    uuid.UUID(str(legacy["installation_id"]))
    assert legacy["installation_credential"]
    assert legacy["last_success_at"] == 1_700_000_000
    assert legacy["lease_valid_until"] == 1_700_003_600
    assert legacy["edition"] == "pro" and legacy["license_status"] == "active"
    with tempfile.TemporaryDirectory(prefix="netqmon-quality-upgrade-selftest-") as tmp:
        root = Path(tmp)
        license_path = root / "license.json"
        write_legacy_license(license_path, legacy)
        summary = license_file_summary(license_path)
        assert summary["exists"] is True
        assert summary["mode"] == "0o600"
        assert summary["installation_id"] == legacy["installation_id"]
        assert summary["activated"] is True
        assert summary["signed_entitlement_present"] is False
        assert "signed_entitlement" not in summary["keys"]
        assert license_file_summary(root / "missing.json")["exists"] is False

        work = root / "work"
        work.mkdir()
        empty = quality_files_fingerprint(work)
        assert empty == {"exists": False, "files": []}
        db = work / QUALITY_DB_NAME
        db.write_bytes(b"first")
        first = quality_files_fingerprint(work)
        assert first["exists"] is True
        assert len(first["files"]) == 1
        (work / (QUALITY_DB_NAME + "-wal")).write_bytes(b"wal")
        second = quality_files_fingerprint(work)
        assert len(second["files"]) == 2
        db.write_bytes(b"second")
        third = quality_files_fingerprint(work)
        assert third["files"][0]["sha256"] != first["files"][0]["sha256"]

        try:
            quality_db_snapshot(root / "missing-quality.sqlite3")
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("quality_db_snapshot must reject a missing database")

    observations = build_quality_observations(1, 0, now_ms=1_700_000_000_000)
    assert len(observations) == 4
    assert [item["detail"] for item in observations] == [
        "tcp",
        "dns",
        "interface",
        "coverage",
    ]
    body = soak.encode_quality_batch(
        "gateway-a",
        "boot-a",
        "0123456789abcdef0123456789abcdef",
        1,
        1_700_000_000_000,
        observations,
        health={"dropped_windows": 0, "reasons": []},
    )
    decoded = soak.decode_quality_batch(body)
    assert decoded["gateway_id"] == "gateway-a"
    assert decoded["sequence"] == 1
    assert len(decoded["observations"]) == 4
    assert decoded["observations"][2]["detail"][0] == "interface"
    assert decoded["observations"][3]["detail"][0] == "coverage"

    sync_body = soak.encode_config_sync_request(
        "gateway-a",
        "0123456789abcdef0123456789abcdef",
        UPGRADE_CAPABILITIES,
        {
            "config_epoch": "epoch-1",
            "revision": 1,
            "hash": soak.settings_hash(updated),
            "status": "applied",
            "reasons": [],
            "effective": updated,
        },
        [],
    )
    assert len(sync_body) <= soak.CONFIG_LIMIT
    print("quality_upgrade self-test passed")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run a real v1.2.1 -> candidate -> v1.2.1 -> candidate Collector "
            "upgrade/rollback/re-upgrade test in a temporary loopback directory."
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
    parser.add_argument("--http-timeout", type=float, default=5.0)
    parser.add_argument("--startup-timeout", type=float, default=20.0)
    parser.add_argument("--shutdown-timeout", type=float, default=10.0)
    parser.add_argument("--report", default=None, help="write the JSON report to this path")
    parser.add_argument("--keep-workdir", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.old_collector or not args.candidate_collector:
        parser.error("--old-collector and --candidate-collector are required")
    runner = UpgradeRunner(args)
    report = runner.run()
    print(human_report(report))
    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"\nJSON report: {report_path.resolve()}")
    if args.keep_workdir:
        print(f"Workdir kept: {runner.workdir}")
    else:
        shutil.rmtree(runner.workdir, ignore_errors=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Unit/self-tests for tests/integration/quality_soak.py (no Collector required)."""

from __future__ import annotations

import json
import pathlib
import shutil
import sqlite3
import sys
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import quality_soak as soak  # noqa: E402


class QualitySoakCodecTests(unittest.TestCase):
    def test_settings_encode_decode_and_hash(self):
        settings = soak.default_settings()
        settings["active_enabled"] = True
        settings["upload_bps"] = 2_000_000
        settings["download_bps"] = 10_000_000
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
        encoded = soak.encode_settings(settings)
        self.assertEqual(soak.decode_settings(encoded), soak.normalize_settings(settings))
        self.assertEqual(len(soak.settings_hash(settings)), 64)
        self.assertEqual(encoded, soak.encode_settings(soak.decode_settings(encoded)))
        self.assertNotIn(b"\x00", encoded[:1])

    def test_batch_roundtrip_all_observation_kinds(self):
        base = {
            "observed_at_ms": 1_700_000_000_000,
            "path": "wan",
            "family": "ipv4",
            "client_id": "client-1",
            "config_revision": 4,
            "grant_id": "",
        }
        metrics = soak.SyntheticAgent._latency_metrics(12_500)
        self.assertEqual(sum(metrics["histogram"]), 1)
        observations = [
            {
                **base,
                "metrics": metrics,
                "detail": "tcp",
                "tcp": {"direction": "download", "syn_retries": 1, "incomplete": 2},
            },
            {
                **base,
                "metrics": {"observed": 1, "eligible": 1},
                "detail": "dns",
                "dns": {"scope": "client", "rcode": 3},
            },
            {
                **base,
                "metrics": {"observed": 1, "eligible": 1},
                "detail": "interface",
                "interface": {
                    "ifindex": 2,
                    "generation": 1,
                    "rx_bps": 123,
                    "tx_bps": 456,
                    "drops": 0,
                    "errors": 0,
                    "backlog_bytes": 4096,
                    "qlen": 3,
                    "qdisc_drops": 0,
                    "kind": "ether",
                    "handle": 1,
                    "parent": 0,
                },
            },
            {
                **base,
                "metrics": {"observed": 1, "eligible": 1},
                "detail": "coverage",
                "coverage": {"reasons": ["soak_interval"]},
            },
            {
                **base,
                "metrics": soak.SyntheticAgent._latency_metrics(None),
                "detail": "active",
                "active": {
                    "target_id": "soak-target",
                    "method": "tcp",
                    "outcome": "timeout",
                    "address": "127.0.0.1",
                },
            },
        ]
        body = soak.encode_quality_batch(
            "gateway-a",
            "boot-a",
            "0123456789abcdef0123456789abcdef",
            9,
            1_700_000_000_000,
            observations,
            health={"dropped_windows": 2, "reasons": ["pressure"]},
        )
        decoded = soak.decode_quality_batch(body)
        self.assertEqual(decoded["gateway_id"], "gateway-a")
        self.assertEqual(decoded["boot_id"], "boot-a")
        self.assertEqual(decoded["stream_id"], "0123456789abcdef0123456789abcdef")
        self.assertEqual(decoded["sequence"], 9)
        self.assertEqual(decoded["quality_protocol_version"], 1)
        self.assertEqual(decoded["health"], {"dropped_windows": 2, "reasons": ["pressure"]})
        self.assertEqual(len(decoded["observations"]), 5)
        first = decoded["observations"][0]
        self.assertEqual(first["detail"][0], "tcp")
        self.assertEqual(first["metrics"]["latency_sum_us"], 12_500)
        self.assertEqual(first["metrics"]["latency_min_us"], 12_500)
        self.assertEqual(first["metrics"]["latency_max_us"], 12_500)
        self.assertEqual(first["metrics"]["histogram_schema"], 1)
        self.assertEqual(sum(first["metrics"]["histogram"]), 1)
        active = decoded["observations"][4]
        self.assertEqual(active["detail"][0], "active")
        self.assertEqual(active["metrics"]["timeouts"], 1)
        self.assertEqual(active["metrics"]["latency_count"], 0)

    def test_config_sync_response_decode(self):
        settings = soak.default_settings()
        snapshot = b"".join(
            [
                soak._f_str(1, "epoch-1"),
                soak._f_uint(2, 7),
                soak._f_str(3, soak.settings_hash(settings)),
                soak._f_msg(4, soak.encode_settings(settings)),
            ]
        )
        grant = b"".join(
            [
                soak._f_str(1, "grant-1"),
                soak._f_uint(2, 3),
                soak._f_uint(3, 300000),
                soak._f_str(4, "deep"),
                soak._f_uint(5, 7),
            ]
        )
        body = b"".join(
            [
                soak._f_str(1, "gateway-a"),
                soak._f_str(2, "0123456789abcdef0123456789abcdef"),
                soak._f_uint(3, 1),
                soak._f_msg(4, snapshot),
                soak._f_msg(5, grant),
            ]
        )
        decoded = soak.decode_config_sync_response(body)
        self.assertEqual(decoded["gateway_id"], "gateway-a")
        self.assertEqual(decoded["quality_protocol_version"], 1)
        self.assertEqual(decoded["snapshot"]["revision"], 7)
        self.assertEqual(decoded["snapshot"]["desired"], soak.normalize_settings(settings))
        self.assertEqual(soak.settings_hash(decoded["snapshot"]["desired"]), decoded["snapshot"]["hash"])
        self.assertEqual(decoded["grant"]["allowed_features"], ["deep"])
        self.assertEqual(decoded["grant"]["ttl_ms"], 300000)

    def test_enroll_and_ack_codec(self):
        request = soak.encode_enroll_request("token", "agent/1", "boot-1", "gateway")
        fields = soak.decode_fields(request)
        self.assertEqual([field for field, _, _ in fields], [1, 2, 3, 4, 5])
        ack = soak.decode_quality_ack(
            b"".join(
                [
                    soak._f_str(1, "gateway-a"),
                    soak._f_str(2, "0123456789abcdef0123456789abcdef"),
                    soak._f_uint(3, 42),
                    soak._f_uint(4, 1),
                    soak._f_uint(5, 2),
                ]
            )
        )
        self.assertEqual(
            ack,
            {
                "gateway_id": "gateway-a",
                "stream_id": "0123456789abcdef0123456789abcdef",
                "sequence": 42,
                "quality_protocol_version": 1,
                "license_filtered": 2,
            },
        )


class QualitySoakHelpersTests(unittest.TestCase):
    def test_duration_and_size_parsers(self):
        self.assertEqual(soak.parse_duration("24h"), 86400.0)
        self.assertEqual(soak.parse_duration("30m"), 1800.0)
        self.assertEqual(soak.parse_duration("250ms"), 0.25)
        self.assertEqual(soak.parse_duration("45"), 45.0)
        self.assertEqual(soak.parse_duration_list("1m, 30s"), [60.0, 30.0])
        self.assertEqual(soak.parse_duration_list(""), [])
        self.assertEqual(soak.parse_size("64MiB"), 64 * 1024 * 1024)
        with self.assertRaises(ValueError):
            soak.parse_duration("-1s")
        with self.assertRaises(ValueError):
            soak.parse_size("nope")

    def test_latency_summary(self):
        summary = soak.latency_summary([1.0, 2.0, 3.0, 4.0, 100.0])
        self.assertEqual(summary["count"], 5)
        self.assertEqual(summary["min_ms"], 1.0)
        self.assertEqual(summary["p50_ms"], 3.0)
        self.assertEqual(summary["p95_ms"], 100.0)
        self.assertEqual(summary["max_ms"], 100.0)
        empty = soak.latency_summary([])
        self.assertEqual(empty["count"], 0)
        self.assertIsNone(empty["p95_ms"])

    def test_smoke_timeline_scales_with_duration(self):
        parser = soak.build_parser()
        args = parser.parse_args(["--smoke", "--duration", "30s"])
        timeline = soak.resolve_timeline(args)
        self.assertEqual(timeline["duration"], 30.0)
        self.assertLess(timeline["outage_at"] + timeline["outage_duration"], 30.0)
        self.assertEqual(len(timeline["config_updates"]), 3)
        self.assertEqual(len(timeline["collector_restarts"]), 1)
        self.assertEqual(len(timeline["agent_restarts"]), 1)
        self.assertEqual(args.clients, soak.PROFILE_DEFAULTS["smoke"]["clients"])

    def test_long_defaults_and_explicit_validation(self):
        parser = soak.build_parser()
        args = parser.parse_args([])
        timeline = soak.resolve_timeline(args)
        self.assertEqual(timeline["duration"], 24 * 3600.0)
        self.assertEqual(timeline["outage_duration"], 30 * 60.0)
        self.assertEqual(timeline["outage_at"], 2 * 3600.0)
        self.assertEqual(timeline["collector_restarts"], [6 * 3600.0, 18 * 3600.0])
        self.assertEqual(timeline["agent_restarts"], [12 * 3600.0])
        self.assertEqual(timeline["config_updates"], [4 * 3600.0, 8 * 3600.0, 16 * 3600.0])

        args = parser.parse_args(
            [
                "--smoke",
                "--duration",
                "60s",
                "--config-update-at",
                "1,2",
                "--collector-restart-at",
                "",
                "--agent-restart-at",
                "",
            ]
        )
        timeline = soak.resolve_timeline(args)
        self.assertEqual(timeline["config_updates"], [1.0, 2.0])
        self.assertEqual(timeline["collector_restarts"], [])
        self.assertEqual(timeline["agent_restarts"], [])

        args = parser.parse_args(["--smoke", "--duration", "10s", "--outage", "20s"])
        with self.assertRaises(ValueError):
            soak.resolve_timeline(args)

    def test_self_test_entry(self):
        self.assertEqual(soak.self_test(), 0)


class _FakeFinalApi:
    """Minimal internal API double for final-verification regression tests."""

    def __init__(self, clients_error: str) -> None:
        self.clients_error = clients_error
        self.calls: list[str] = []
        self.requests: list[tuple[str, str]] = []
        self.password = "api-password-secret"
        self.token = "api-token-secret"

    def quality(self, resource: str, expect_status: int = 200, query: str = "") -> dict:
        self.calls.append(resource)
        if resource == "clients":
            raise RuntimeError(self.clients_error)
        responses = {
            "status": {"status": "healthy", "pro": False},
            "overview": {},
            "series": {"points": []},
            "targets": {"items": [{"id": "soak-target"}]},
            "interfaces": {"items": [{"name": "wan"}]},
        }
        return responses[resource]

    def config(self) -> dict:
        self.calls.append("config")
        return {
            "revision": 3,
            "ack_status": "partial",
            "reasons": ["local_limit"],
            "desired": {},
            "effective": {},
        }

    def request(
        self, method: str, path: str, body: bytes | None = None, **kwargs: object
    ) -> tuple[int, dict[str, str], bytes, float]:
        self.requests.append((method, path))
        if path == "/internal/quality/applications":
            return 403, {}, b"", 1.0
        if path.startswith("/internal/quality/status?gateway_id="):
            return 403, {}, b"", 1.0
        return 500, {}, b"", 1.0


class _FakeFinalCollector:
    def __init__(self, quality_db: pathlib.Path) -> None:
        self.quality_db = quality_db
        self.binary = pathlib.Path("/tmp/fake-netqmon-collector")
        self.internal_port = 9
        self.stop_calls: list[tuple[str, float | None]] = []

    def stop(self, reason: str, elapsed: float | None = None) -> dict:
        self.stop_calls.append((reason, elapsed))
        return {"reason": reason, "graceful": True, "forced": False, "exit_code": 0}

    def log_contains_panic(self) -> bool:
        return False

    def kill(self) -> None:
        pass


def _create_final_quality_db(path: pathlib.Path, gateway_id: str) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA auto_vacuum=2")
        conn.execute("PRAGMA page_size=4096")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(
            """
            CREATE TABLE quality_streams (
                gateway_id TEXT, stream_id TEXT, highwater BLOB, ingested_at INTEGER
            );
            CREATE TABLE quality_bucket (
                gateway_id TEXT, dimension TEXT, width_ms INTEGER,
                at_ms INTEGER, id TEXT, stats BLOB
            );
            CREATE TABLE quality_config_desired (
                gateway TEXT, epoch TEXT, revision INTEGER
            );
            CREATE TABLE quality_config_ack (gateway TEXT, seen INTEGER);
            """
        )
        for dimension in ("gateway", "client", "interface", "target"):
            conn.execute(
                "INSERT INTO quality_bucket VALUES (?, ?, 3600000, 0, ?, ?)",
                (gateway_id, dimension, f"seed-{dimension}", b"{}"),
            )
        conn.execute(
            "INSERT INTO quality_config_desired VALUES (?, 'epoch-1', 3)",
            (gateway_id,),
        )
        conn.execute(
            "INSERT INTO quality_config_ack VALUES (?, 123)", (gateway_id,)
        )
        conn.commit()
    finally:
        conn.close()


class QualitySoakFinalVerificationTests(unittest.TestCase):
    def test_final_api_failure_still_runs_database_checks_and_redacts(self):
        parser = soak.build_parser()
        args = parser.parse_args(["--smoke", "--duration", "30s"])
        timeline = soak.resolve_timeline(args)
        runner = soak.SoakRunner(args, timeline)
        try:
            gateway_id = "soak-gateway-final"
            db_path = runner.workdir / "quality.sqlite3"
            _create_final_quality_db(db_path, gateway_id)
            secret = "final-client-secret-token"
            api = _FakeFinalApi(
                "GET /internal/quality/clients expected HTTP 200, got 503: "
                + repr(
                    {
                        "error": "storage_pressure",
                        "session_token": secret,
                    }
                )
            )
            collector = _FakeFinalCollector(db_path)
            runner.collector = collector
            runner.storage = soak.StorageMonitor(db_path)
            runner.storage.sample(0.0)
            runner.api = api
            runner.api_checks = {"quality_unauthenticated_status": 401}
            runner.config_checks = [{"passed": True}]
            runner.agent = types.SimpleNamespace(
                gateway_id=gateway_id,
                agent_token="agent-secret-token",
                streams=[],
                batches_generated=0,
                observations_generated=0,
                batches_accepted=0,
                observations_accepted=0,
                status_counts={},
                network_errors=1,
                retryable_errors=0,
                rate_limited=0,
                storage_pressure=0,
                queue_drops=0,
                max_pending_batches=0,
                max_pending_bytes=0,
                duplicate_batches_sent=0,
            )
            runner.t0 = time.monotonic() - 1.0

            with mock.patch.object(
                soak, "loopback_request", return_value=(401, {}, b"", 1.0)
            ):
                runner.verify_final()

            self.assertEqual(
                api.calls,
                [
                    "status",
                    "config",
                    "overview",
                    "series",
                    "targets",
                    "clients",
                    "interfaces",
                ],
            )
            self.assertEqual(len(collector.stop_calls), 1)
            self.assertIsNotNone(runner.final_db)
            self.assertEqual(runner.final_db["quick_check"], "ok")
            self.assertIsNone(runner.api_checks["clients_items"])
            self.assertEqual(runner.api_checks["targets_items"], 1)
            self.assertEqual(runner.api_checks["interfaces_items"], 1)

            client_failures = [
                failure
                for failure in runner.failures
                if "clients" in failure and "503" in failure
            ]
            self.assertEqual(len(client_failures), 1, runner.failures)
            self.assertIn("<redacted>", client_failures[0])
            self.assertNotIn(secret, client_failures[0])

            report = runner.report()
            self.assertEqual(report["schema"], "netqmon.quality.soak.v1")
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["sqlite"]["quick_check"], "ok")
            self.assertTrue(report["verification"]["sqlite_integrity"])
            rendered = json.dumps(report, sort_keys=True) + soak.human_report(report)
            self.assertNotIn(secret, rendered)
            self.assertNotIn("api-token-secret", rendered)
        finally:
            shutil.rmtree(runner.workdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

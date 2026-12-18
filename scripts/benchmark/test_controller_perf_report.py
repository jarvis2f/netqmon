#!/usr/bin/env python3
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPORT = Path(__file__).with_name("controller_perf_report.py")


def fixture(sha: str, throughput: float, p95: float, peak: int) -> dict:
    endpoint = "/internal/overview?summary=true"
    return {
        "schema_version": 1,
        "git": {"sha": sha},
        "run": {"url": "https://github.com/owner/repo/actions/runs/1", "repository": "owner/repo"},
        "started_at_utc": "2026-12-18T00:00:00+00:00",
        "runner": {"os": "Linux", "machine": "x86_64", "cpu_count": 4, "name": "runner"},
        "config": {
            "sessions": 200000,
            "devices": 200,
            "flow_batch": 128,
            "concurrency": 2,
            "idle_seconds": 120,
            "memory_limit_mb": 768,
            "memory_limit_enforced": True,
            "limit_method": "systemd-run-user-scope",
            "cpu_quota_percent": 200,
            "hot_session_max_bytes": 268435456,
            "classifier": "mock-classifierd",
        },
        "ingest": {
            "throughput_sessions_per_sec": throughput,
            "elapsed_sec": 200000 / throughput,
            "ack_latency_ms": {"p50": 80.0, "p95": 190.0, "p99": 1400.0},
            "cpu_pct_one_core": 90.0,
            "cpu_core_seconds": 150.0,
            "memory": {"max_current_bytes": peak, "max_anon_bytes": peak * 0.8},
            "queries": {
                endpoint: {"n": 10, "errors": 0, "p50": p95 * 0.7, "p95": p95, "p99": p95 * 1.1, "max": p95 * 1.2}
            },
            "query_summary": {
                "n": 10,
                "ok": 10,
                "errors": 0,
                "worst_p95_path": endpoint,
                "worst_p95": p95,
            },
            "errors": 0,
            "rejected_rows": 0,
        },
        "idle": {
            "cpu_pct_one_core": 30.0,
            "cpu_core_seconds": 36.0,
            "memory": {"last_current_bytes": peak * 0.5},
            "queries": {
                endpoint: {"n": 10, "errors": 0, "p50": p95 * 0.6, "p95": p95 * 0.8, "p99": p95 * 0.9, "max": p95}
            },
            "query_summary": {"n": 10, "ok": 10, "errors": 0, "worst_p95_path": endpoint, "worst_p95": p95 * 0.8},
        },
        "memory": {"peak_bytes": peak, "max_events": 0, "high_events": 0, "oom_kill_events": 0},
        "storage": {
            "db_bytes": 70 * 1024 * 1024,
            "db_wal_bytes": 0,
            "traffic_archive_bytes": 40 * 1024 * 1024,
            "total_bytes": 110 * 1024 * 1024,
            "archive_files": {"sessions": 1, "contrib": 2, "traffic": 3},
        },
        "maintenance": {"maintenance_max_ms": 5000, "slow_telemetry_batch_count": 1},
        "validation_errors": [],
    }


class ReportTests(unittest.TestCase):
    def run_report(self, current: dict, previous: dict | None) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cur_path = tmp_path / "cur.json"
            cur_path.write_text(json.dumps(current))
            args = [sys.executable, str(REPORT), "--current", str(cur_path)]
            if previous is not None:
                prev_path = tmp_path / "prev.json"
                prev_path.write_text(json.dumps(previous))
                args += ["--previous", str(prev_path)]
            out = tmp_path / "summary.md"
            args += ["--output", str(out)]
            subprocess.run(args, check=True)
            return out.read_text()

    def test_first_run_has_no_previous_column(self):
        markdown = self.run_report(fixture("a" * 40, 1000.0, 120.0, 400 * 1024 * 1024), None)
        self.assertIn("Previous: none published yet", markdown)
        self.assertIn("Throughput (sessions/s)", markdown)
        self.assertIn("| Throughput (sessions/s) | — | 1000.0 | — |", markdown)
        self.assertIn("Worst ingest p95 endpoint", markdown)
        self.assertNotIn("Validation errors", markdown)

    def test_comparison_reports_direction_and_percent(self):
        previous = fixture("1" * 40, 800.0, 200.0, 500 * 1024 * 1024)
        current = fixture("2" * 40, 1000.0, 100.0, 400 * 1024 * 1024)
        markdown = self.run_report(current, previous)
        self.assertIn("Previous: `111111111111`", markdown)
        self.assertIn("+25.0% (better)", markdown)  # throughput
        self.assertIn("-50.0%, 0.50× (better)", markdown)  # p95
        self.assertIn("-20.0% (better)", markdown)  # memory
        self.assertIn("| `", markdown)
        self.assertIn("/internal/overview?summary=true", markdown)

    def test_validation_errors_are_rendered(self):
        current = fixture("3" * 40, 1000.0, 100.0, 400 * 1024 * 1024)
        current["validation_errors"] = ["loadgen reported 3 errors"]
        markdown = self.run_report(current, None)
        self.assertIn("### Validation errors", markdown)
        self.assertIn("loadgen reported 3 errors", markdown)


if __name__ == "__main__":
    unittest.main()

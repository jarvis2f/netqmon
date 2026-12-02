#!/usr/bin/env python3
"""Unit and smoke tests for scripts/benchmark/collect_metrics.py."""

import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import collect_metrics as cm


class CollectMetricsTests(unittest.TestCase):
    def test_parse_ps_cputime(self) -> None:
        self.assertAlmostEqual(cm.parse_ps_cputime("0:00.12"), 0.12)
        self.assertAlmostEqual(cm.parse_ps_cputime("01:02.50"), 62.5)
        self.assertAlmostEqual(cm.parse_ps_cputime("01:02:03"), 3723.0)
        self.assertAlmostEqual(cm.parse_ps_cputime("2-00:01:00"), 172860.0)
        self.assertIsNone(cm.parse_ps_cputime("bad"))

    def test_parse_proc_stat_handles_spaces_in_comm(self) -> None:
        line = "1234 (netqmon collect) S 100 1234 1234 0 -1 4194304 100 0 0 0 150 50 0 0 20 0 1 0 100 0 0"
        parsed = cm.parse_proc_stat(line, 100)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["comm"], "netqmon collect")
        self.assertEqual(parsed["ppid"], 100)
        self.assertAlmostEqual(parsed["cpu_core_seconds"], 2.0)

    def test_parse_proc_smaps_rollup_and_io(self) -> None:
        smaps = "Rss: 2048 kB\nPss: 1024 kB\nAnonymous: 1536 kB\nSwap: 0 kB\n"
        mem = cm.parse_proc_smaps_rollup(smaps)
        self.assertEqual(mem["rss_bytes"], 2048 * 1024)
        self.assertEqual(mem["pss_bytes"], 1024 * 1024)
        self.assertEqual(mem["anon_rss_bytes"], 1536 * 1024)
        self.assertEqual(mem["file_mapped_bytes"], 512 * 1024)
        self.assertEqual(mem["swap_bytes"], 0)

        io_data = cm.parse_proc_io("rchar: 10\nwchar: 200\nwrite_bytes: 4096\n")
        self.assertEqual(io_data["write_bytes"], 4096)

    def test_sqlite_and_directory_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            db_path = root / "collector.db"
            conn = sqlite3.connect(db_path)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT)")
            conn.executemany(
                "INSERT INTO items(body) VALUES (?)",
                [(f"payload-{i}",) for i in range(200)],
            )
            conn.commit()
            # Keep WAL uncheckpointed to verify WAL byte measurement
            snap = cm.snapshot_storage([str(root)], [])
            conn.close()

            self.assertEqual(len(snap["sqlite_databases"]), 1)
            db_info = snap["sqlite_databases"][0]
            self.assertGreater(db_info["main_logical_bytes"], 0)
            self.assertTrue(db_info["wal_exists"])
            self.assertGreater(db_info["wal_logical_bytes"], 0)
            self.assertEqual(
                db_info["logical_bytes_page_count_x_page_size"],
                db_info["page_count"] * db_info["page_size"],
            )
            self.assertGreater(snap["total_logical_bytes"], db_info["main_logical_bytes"])

    def test_end_to_end_command_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            out_json = root / "metrics.json"
            db_path = root / "smoke.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE t(x INT)")
            conn.commit()
            conn.close()

            proc = subprocess.run(
                [
                    sys.executable,
                    str(pathlib.Path(__file__).resolve().parent / "collect_metrics.py"),
                    "--output",
                    str(out_json),
                    "--storage-root",
                    str(root),
                    "--deltas-count",
                    "100000",
                    "--",
                    sys.executable,
                    "-c",
                    "sum(range(500000))",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            data = json.loads(out_json.read_text())
            self.assertIn("non-official", data["label"])
            self.assertIsNotNone(data["cpu_core_seconds"])
            self.assertGreater(data["cpu_core_seconds"], 0.0)
            self.assertIsNotNone(data["peak_sampled_rss_bytes"])
            self.assertGreater(len(data["per_process"]), 0)
            self.assertIsNotNone(data["disk"]["sqlite_logical_bytes"])
            self.assertEqual(proc.returncode, 0)

    def test_loadgen_json_and_stop_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            out_json = root / "metrics.json"
            lg_json = root / "loadgen.json"
            ql_jsonl = root / "query.jsonl"
            stop_file = root / "stop"
            lg_json.write_text(
                json.dumps(
                    {
                        "deltas_sent": 500,
                        "latency_p50_ms": 1.2,
                        "latency_p95_ms": 2.4,
                        "latency_p99_ms": 3.6,
                        "backlog": 0,
                    }
                )
            )
            ql_jsonl.write_text(
                "\n".join(json.dumps({"latency_ms": v}) for v in [1.0, 2.0, 3.0, 4.0]) + "\n"
            )
            stop_file.write_text("stop")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(pathlib.Path(__file__).resolve().parent / "collect_metrics.py"),
                    "--output",
                    str(out_json),
                    "--pid",
                    str(os.getpid()),
                    "--no-include-children",
                    "--loadgen-json",
                    str(lg_json),
                    "--query-latencies-jsonl",
                    str(ql_jsonl),
                    "--stop-file",
                    str(stop_file),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            data = json.loads(out_json.read_text())
            self.assertEqual(data["ingest_latency_ms"]["p95"], 2.4)
            self.assertEqual(data["backlog"], 0)
            self.assertIsNotNone(data["query_latency_ms"]["p95"])
            self.assertIsNotNone(data["cpu_core_seconds_per_million_deltas"])
            self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()

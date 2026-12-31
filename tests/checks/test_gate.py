import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts/checks"))
import gate


class ImpactTests(unittest.TestCase):
    def test_protocol_consumers(self):
        packages, areas = gate.impact(["crates/protocol/proto/netqmon/v1/telemetry.proto"])
        self.assertTrue({"netqmon-collector", "netqmon-storage", "netqmon-agent"} <= set(packages))
        self.assertEqual(areas, {"ui", "openwrt"})

    def test_dataplane_and_platform(self):
        packages, areas = gate.impact(["bpf/flow.bpf.c"])
        self.assertEqual(packages, ["netqmon-agent"])
        self.assertIn("openwrt", areas)

    def test_linux_packaging_selects_release_checks(self):
        packages, areas = gate.impact(["packaging/linux/systemd/netqmon-agent.service"])
        self.assertEqual(packages, [])
        self.assertEqual(areas, {"openwrt"})

    def test_migrations_cross_storage_boundary(self):
        packages, areas = gate.impact(["migrations/sqlite/example.sql"])
        self.assertIn("netqmon-storage", packages)
        self.assertIn("ui", areas)

    def test_quality_migrations_select_collector_not_storage(self):
        packages, areas = gate.impact(["migrations/quality/0001_initial.sql"])
        self.assertEqual(packages, ["netqmon-collector"])
        self.assertNotIn("netqmon-storage", packages)
        self.assertEqual(areas, {"ui"})

    def test_ordinary_migrations_keep_existing_scope(self):
        for path in (
            "migrations/sqlite/0001_initial.sql",
            "migrations/clickhouse/0001_initial.sql",
            "migrations/policy/0001_initial.sql",
        ):
            with self.subTest(path=path):
                packages, areas = gate.impact([path])
                self.assertEqual(packages, ["netqmon-collector", "netqmon-storage"])
                self.assertEqual(areas, {"ui"})

    def test_quality_changes_require_quality_sqlite_evidence(self):
        for path in (
            "crates/collector/src/quality/mod.rs",
            "migrations/quality/0001_initial.sql",
        ):
            with self.subTest(path=path):
                packages, areas = gate.impact([path])
                evidence = gate.evidence_needed([path], packages, areas)
                self.assertTrue(any("quality.sqlite3" in item for item in evidence), evidence)

    def test_quality_sqlite_benchmark_selection(self):
        expected = [
            "cargo",
            "run",
            "--locked",
            "--manifest-path",
            "scripts/benchmark/quality_sqlite/Cargo.toml",
        ]
        for path in (
            "scripts/benchmark/quality_sqlite/Cargo.toml",
            "scripts/benchmark/quality_sqlite/src/main.rs",
        ):
            with self.subTest(path=path):
                packages, areas = gate.impact([path])
                self.assertEqual(areas, {"quality-sqlite"})
                self.assertNotIn("full", areas)
                commands = [command for command, _ in gate.selection("changed", packages, areas)]
                self.assertTrue(
                    any(command[: len(expected)] == expected for command in commands),
                    commands,
                )
                self.assertFalse(
                    any("--workspace" in " ".join(command) for command in commands),
                    commands,
                )

    def test_documentation_only(self):
        self.assertEqual(gate.impact(["crates/storage/AGENTS.md"]), ([], set()))

    def test_unclassified_changes_expand(self):
        packages, areas = gate.impact([".github/workflows/ci.yml"])
        self.assertIn("full", areas)
        self.assertIn("netqmon-classifier-manager", packages)

    def test_plan_does_not_execute(self):
        self.assertEqual(gate.run(["missing-tool"], "", True)[0], "SKIPPED")
        self.assertEqual(gate.run(["missing-tool"], "", False)[0], "BLOCKED")

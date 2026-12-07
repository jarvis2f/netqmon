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

    def test_migrations_cross_storage_boundary(self):
        packages, areas = gate.impact(["migrations/sqlite/example.sql"])
        self.assertIn("netqmon-storage", packages)
        self.assertIn("ui", areas)

    def test_documentation_only(self):
        self.assertEqual(gate.impact(["crates/storage/AGENTS.md"]), ([], set()))

    def test_unclassified_changes_expand(self):
        packages, areas = gate.impact([".github/workflows/ci.yml"])
        self.assertIn("full", areas)
        self.assertIn("netqmon-classifier-manager", packages)

    def test_plan_does_not_execute(self):
        self.assertEqual(gate.run(["missing-tool"], "", True)[0], "SKIPPED")
        self.assertEqual(gate.run(["missing-tool"], "", False)[0], "BLOCKED")

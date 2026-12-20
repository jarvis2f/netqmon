import copy
import ipaddress
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import quality_golden
import quality_oracle

FIXTURE = HERE / "fixtures/quality/golden.json"
REQUIRED_SCENARIOS = {
    "rtt_10_50_100ms",
    "loss_1pct_and_5pct",
    "out_of_order_not_loss",
    "syn_retry_and_duplicate_events",
    "nat_and_ipv6_canonicalization",
    "tuple_reuse_after_rst",
    "zero_window_stall",
    "policy_block_excluded",
    "dnsmasq_forwarded_dns",
    "expiry_and_wall_clock_jump",
    "active_icmp_10_50_100ms",
    "active_icmp_timeout_1pct_and_5pct",
    "active_icmp_errors_excluded_and_zero_denominator",
    "active_icmp_jitter_gap",
}


class QualityGoldenFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = quality_golden.build_manifest()
        cls.golden = json.loads(FIXTURE.read_text())
        cls.results = {
            scenario["name"]: quality_oracle.compute_scenario(scenario)
            for scenario in cls.manifest["scenarios"]
        }

    def scenario(self, name):
        for scenario in self.manifest["scenarios"]:
            if scenario["name"] == name:
                return scenario
        self.fail(f"missing scenario {name}")

    def result(self, name):
        return self.results[name]

    def test_checked_in_fixture_matches_generator_and_is_repeatable(self):
        generated = quality_golden.dumps(self.manifest)
        self.assertEqual(json.loads(generated), self.golden)
        self.assertEqual(self.golden, quality_golden.build_manifest())
        self.assertEqual(generated, quality_golden.dumps(quality_golden.build_manifest()))
        self.assertTrue(self.golden["deterministic"])
        self.assertEqual(self.golden["clock"]["monotonic_unit"], "ms")
        self.assertTrue(self.golden["clock"]["monotonic_injected"])
        self.assertTrue(self.golden["clock"]["wall_clock_injected"])
        self.assertFalse(self.golden["clock"]["uses_real_time"])

    def test_generator_check_compares_json_structure_and_rejects_diffs(self):
        with tempfile.TemporaryDirectory() as directory:
            structurally_equal = Path(directory) / "compact.json"
            structurally_equal.write_text(
                json.dumps(self.manifest, separators=(",", ":"), sort_keys=False)
            )
            checked = subprocess.run(
                [
                    sys.executable,
                    str(HERE / "quality_golden.py"),
                    "--check",
                    str(structurally_equal),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn("OK", checked.stdout)

            drifted = copy.deepcopy(self.manifest)
            drifted["scenarios"][0]["description"] += " drifted"
            drifted_path = Path(directory) / "drifted.json"
            drifted_path.write_text(json.dumps(drifted))
            failed = subprocess.run(
                [
                    sys.executable,
                    str(HERE / "quality_golden.py"),
                    "--check",
                    str(drifted_path),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("differs", failed.stderr)

        checked_fixture = subprocess.run(
            [
                sys.executable,
                str(HERE / "quality_golden.py"),
                "--check",
                str(FIXTURE),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(checked_fixture.returncode, 0, checked_fixture.stderr)
        self.assertIn("OK", checked_fixture.stdout)

    def test_direct_cli_runs_export_repeatable_json(self):
        generator = subprocess.run(
            [sys.executable, str(HERE / "quality_golden.py")],
            capture_output=True,
            text=True,
        )
        generator_again = subprocess.run(
            [sys.executable, str(HERE / "quality_golden.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(generator.returncode, 0, generator.stderr)
        self.assertEqual(generator_again.returncode, 0, generator_again.stderr)
        self.assertEqual(generator.stdout, generator_again.stdout)
        self.assertEqual(json.loads(generator.stdout), self.golden)

        first = subprocess.run(
            [sys.executable, str(HERE / "quality_oracle.py"), "--json"],
            capture_output=True,
            text=True,
        )
        second = subprocess.run(
            [sys.executable, str(HERE / "quality_oracle.py"), "--json"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        exported = json.loads(first.stdout)
        self.assertEqual(set(exported), REQUIRED_SCENARIOS)

        verified = subprocess.run(
            [sys.executable, str(HERE / "quality_oracle.py"), "--verify"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        report = json.loads(verified.stdout)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["scenarios"], len(REQUIRED_SCENARIOS))

    def test_required_scenarios_and_explicit_tolerances(self):
        names = {scenario["name"] for scenario in self.manifest["scenarios"]}
        self.assertEqual(names, REQUIRED_SCENARIOS)
        for scenario in self.manifest["scenarios"]:
            tolerance = scenario["tolerance"]
            self.assertLessEqual(tolerance["rtt_ms"], 0.001, scenario["name"])
            self.assertLessEqual(tolerance["retransmit_pct"], 0.001, scenario["name"])
            self.assertLessEqual(tolerance["timeout_pct"], 0.001, scenario["name"])
            self.assertLessEqual(tolerance["jitter_ms"], 0.001, scenario["name"])
            self.assertLessEqual(tolerance["dns_rtt_ms"], 0.001, scenario["name"])
            self.assertEqual(tolerance["zero_window_ms"], 0.0, scenario["name"])
            self.assertEqual(tolerance["counts"], "exact", scenario["name"])
            self.assertNotIn("loss_pct", tolerance)
            self.assertIn("expected", scenario)
            self.assertIn("events", scenario)
            self.assertTrue(scenario["events"], scenario["name"])
            self.assertEqual(
                set(scenario["expected"]),
                {"flows", "dns_samples", "probes", "counters"},
                scenario["name"],
            )

    def test_oracle_matches_every_golden_expectation(self):
        for scenario in self.manifest["scenarios"]:
            actual = quality_oracle.compute_scenario(scenario)
            errors = quality_oracle.compare_scenario(
                actual, scenario["expected"], scenario["tolerance"]
            )
            self.assertEqual(errors, [], scenario["name"])
        _, errors = quality_oracle.verify_manifest(self.manifest)
        self.assertEqual(errors, [])

    def test_oracle_ignores_wall_clock_changes(self):
        for scenario in self.manifest["scenarios"]:
            baseline = quality_oracle.compute_scenario(scenario)
            mutated = copy.deepcopy(scenario)
            for index, event in enumerate(mutated["events"]):
                event["wall_ms"] = (-1 if index % 2 else 1) * (10**14 + index * 999_999)
            self.assertEqual(
                quality_oracle.compute_scenario(mutated),
                baseline,
                scenario["name"],
            )

    def test_validator_enforces_tolerance_and_rejects_counterexamples(self):
        base_scenario = self.scenario("rtt_10_50_100ms")
        actual = quality_oracle.compute_scenario(base_scenario)
        tolerance = base_scenario["tolerance"]

        within = copy.deepcopy(base_scenario["expected"])
        within["flows"][0]["rtt_ms"] += 0.0005
        self.assertEqual(quality_oracle.compare_scenario(actual, within, tolerance), [])

        outside = copy.deepcopy(base_scenario["expected"])
        outside["flows"][0]["rtt_ms"] += 0.01
        self.assertTrue(quality_oracle.compare_scenario(actual, outside, tolerance))

        extra_expected = copy.deepcopy(base_scenario["expected"])
        extra = copy.deepcopy(extra_expected["flows"][0])
        extra["epoch"] = 2
        extra_expected["flows"].append(extra)
        self.assertTrue(any("missing" in error for error in quality_oracle.compare_scenario(actual, extra_expected, tolerance)))

        unexpected_actual = copy.deepcopy(actual)
        unexpected_flow = copy.deepcopy(unexpected_actual["flows"][0])
        unexpected_flow["epoch"] = 2
        unexpected_actual["flows"].append(unexpected_flow)
        self.assertTrue(any("unexpected" in error for error in quality_oracle.compare_scenario(unexpected_actual, base_scenario["expected"], tolerance)))

        missing_flow = copy.deepcopy(base_scenario["expected"])
        missing_flow["flows"].pop()
        self.assertTrue(any("unexpected" in error for error in quality_oracle.compare_scenario(actual, missing_flow, tolerance)))

        wrong_counter = copy.deepcopy(base_scenario["expected"])
        wrong_counter["counters"]["duplicate_events"] = 1
        self.assertTrue(quality_oracle.compare_scenario(actual, wrong_counter, tolerance))

        loss_scenario = self.scenario("loss_1pct_and_5pct")
        loss_actual = quality_oracle.compute_scenario(loss_scenario)
        wrong_retransmit = copy.deepcopy(loss_scenario["expected"])
        wrong_retransmit["flows"][0]["retransmit_pct"] = 5.0
        self.assertTrue(quality_oracle.compare_scenario(loss_actual, wrong_retransmit, loss_scenario["tolerance"]))
        self.assertNotIn("loss_pct", loss_actual["flows"][0])

        dns_scenario = self.scenario("dnsmasq_forwarded_dns")
        dns_actual = quality_oracle.compute_scenario(dns_scenario)
        wrong_dns = copy.deepcopy(dns_scenario["expected"])
        wrong_dns["dns_samples"][0]["rtt_ms"] = 32.0
        self.assertTrue(quality_oracle.compare_scenario(dns_actual, wrong_dns, dns_scenario["tolerance"]))

        probe_scenario = self.scenario("active_icmp_timeout_1pct_and_5pct")
        probe_actual = quality_oracle.compute_scenario(probe_scenario)
        within_timeout = copy.deepcopy(probe_scenario["expected"])
        within_timeout["probes"][0]["timeout_pct"] += 0.0005
        self.assertEqual(
            quality_oracle.compare_scenario(probe_actual, within_timeout, probe_scenario["tolerance"]),
            [],
        )
        outside_timeout = copy.deepcopy(probe_scenario["expected"])
        outside_timeout["probes"][0]["timeout_pct"] += 0.01
        self.assertTrue(
            quality_oracle.compare_scenario(probe_actual, outside_timeout, probe_scenario["tolerance"])
        )
        missing_probe = copy.deepcopy(probe_scenario["expected"])
        missing_probe["probes"].pop()
        self.assertTrue(
            any(
                "unexpected" in error
                for error in quality_oracle.compare_scenario(
                    probe_actual, missing_probe, probe_scenario["tolerance"]
                )
            )
        )
        extra_probe = copy.deepcopy(probe_scenario["expected"])
        extra = copy.deepcopy(extra_probe["probes"][0])
        extra["target"] = "203.0.113.199"
        extra_probe["probes"].append(extra)
        self.assertTrue(
            any(
                "missing" in error
                for error in quality_oracle.compare_scenario(
                    probe_actual, extra_probe, probe_scenario["tolerance"]
                )
            )
        )

        jitter_scenario = self.scenario("active_icmp_jitter_gap")
        jitter_actual = quality_oracle.compute_scenario(jitter_scenario)
        wrong_jitter = copy.deepcopy(jitter_scenario["expected"])
        wrong_jitter["probes"][0]["jitter_ms"] = 9.5
        self.assertTrue(
            quality_oracle.compare_scenario(jitter_actual, wrong_jitter, jitter_scenario["tolerance"])
        )

        zero_scenario = self.scenario("active_icmp_errors_excluded_and_zero_denominator")
        zero_actual = quality_oracle.compute_scenario(zero_scenario)
        wrong_null = copy.deepcopy(zero_scenario["expected"])
        wrong_null["probes"][1]["timeout_pct"] = 0.0
        self.assertTrue(
            quality_oracle.compare_scenario(zero_actual, wrong_null, zero_scenario["tolerance"])
        )

    def test_rtt_10_50_100ms_explicit_expectations(self):
        flows = self.result("rtt_10_50_100ms")["flows"]
        self.assertEqual([flow["rtt_ms"] for flow in flows], [10.0, 50.0, 100.0])
        self.assertEqual([flow["rtt_samples"] for flow in flows], [2, 2, 2])
        self.assertEqual([flow["retransmit_pct"] for flow in flows], [0.0, 0.0, 0.0])

    def test_retransmit_1_and_5_percent_explicit_expectations(self):
        flows = self.result("loss_1pct_and_5pct")["flows"]
        self.assertEqual([flow["retransmit_pct"] for flow in flows], [1.0, 5.0])
        self.assertEqual([flow["retransmissions"] for flow in flows], [1, 5])
        self.assertEqual([flow["unique_segments"] for flow in flows], [99, 95])
        self.assertEqual([flow["segment_observations"] for flow in flows], [100, 100])
        self.assertEqual([flow["out_of_order_segments"] for flow in flows], [0, 0])
        for flow in flows:
            self.assertNotIn("loss_pct", flow)

    def test_zero_denominator_retransmit_pct_is_null(self):
        for scenario in self.manifest["scenarios"]:
            for flow in self.result(scenario["name"])["flows"]:
                self.assertNotIn("loss_pct", flow)
                if flow["segment_observations"] == 0:
                    self.assertIsNone(flow["retransmit_pct"], scenario["name"])
                else:
                    self.assertIsInstance(flow["retransmit_pct"], (int, float), scenario["name"])
        zero_window = self.result("zero_window_stall")["flows"][0]
        self.assertEqual(zero_window["segment_observations"], 0)
        self.assertIsNone(zero_window["retransmit_pct"])

    def test_out_of_order_is_not_loss(self):
        flow = self.result("out_of_order_not_loss")["flows"][0]
        self.assertEqual(flow["out_of_order_segments"], 2)
        self.assertEqual(flow["retransmissions"], 0)
        self.assertEqual(flow["retransmit_pct"], 0.0)
        self.assertEqual(flow["unique_segments"], 5)
        self.assertEqual(self.scenario("out_of_order_not_loss")["kind"], "negative_control")

    def test_syn_retry_and_duplicate_events(self):
        result = self.result("syn_retry_and_duplicate_events")
        flow = result["flows"][0]
        self.assertEqual(flow["rtt_ms"], 10.0)
        self.assertEqual(flow["rtt_samples"], 1)
        self.assertEqual(flow["syn_retries"], 1)
        self.assertEqual(flow["retransmissions"], 0)
        self.assertEqual(flow["retransmit_pct"], 0.0)
        self.assertEqual(result["counters"]["duplicate_events"], 3)

    def test_nat_ipv6_and_tuple_reuse_identity(self):
        nat_flows = self.result("nat_and_ipv6_canonicalization")["flows"]
        keys = [flow["key"] for flow in nat_flows]
        self.assertEqual(
            keys,
            [
                quality_golden._key("192.0.2.2", 40000),
                quality_golden._key("192.0.2.2", 40001),
                quality_golden._key("192.0.2.3", 40000),
                quality_golden._key("2001:db8::2", 40000, "2001:db8::53", 443, af=6),
            ],
        )
        self.assertEqual([flow["rtt_ms"] for flow in nat_flows], [20.0, 40.0, 60.0, 30.0])
        self.assertTrue(all(flow["retransmit_pct"] is None for flow in nat_flows))
        self.assertTrue(all("nat" not in flow["key"] for flow in nat_flows))

        reuse = self.result("tuple_reuse_after_rst")
        self.assertEqual([flow["epoch"] for flow in reuse["flows"]], [1, 2])
        self.assertEqual([flow["rtt_ms"] for flow in reuse["flows"]], [10.0, 100.0])
        self.assertEqual([flow["retransmit_pct"] for flow in reuse["flows"]], [0.0, 0.0])
        self.assertEqual(reuse["counters"]["closed_flows"], 1)

    def test_zero_window_and_policy_blocked(self):
        zero = self.result("zero_window_stall")["flows"][0]
        self.assertEqual(zero["zero_window_events"], 1)
        self.assertEqual(zero["zero_window_ms"], 250)
        self.assertEqual(zero["rtt_ms"], 50.0)
        self.assertEqual(zero["rtt_samples"], 1)
        self.assertIsNone(zero["retransmit_pct"])

        blocked = self.result("policy_block_excluded")
        self.assertEqual(len(blocked["flows"]), 1)
        self.assertEqual(blocked["flows"][0]["key"]["client_ip"], "192.0.2.71")
        self.assertIsNone(blocked["flows"][0]["retransmit_pct"])
        self.assertEqual(blocked["counters"]["blocked_events"], 3)
        self.assertEqual(blocked["counters"]["blocked_flows"], 1)

    def test_dnsmasq_forwarded_dns(self):
        result = self.result("dnsmasq_forwarded_dns")
        self.assertEqual(result["flows"], [])
        self.assertEqual(result["probes"], [])
        self.assertEqual(
            result["dns_samples"],
            [
                {
                    "correlation_id": "d1c",
                    "qname": "api.example.invalid",
                    "rtt_ms": 30.0,
                    "client_rtt_ms": 32.0,
                }
            ],
        )
        self.assertEqual(result["counters"]["duplicate_events"], 1)
        self.assertEqual(result["counters"]["dns_client_only"], 1)
        self.assertEqual(result["counters"]["dns_unanswered"], 1)

    def test_expiry_and_wall_clock_jump(self):
        result = self.result("expiry_and_wall_clock_jump")
        self.assertEqual(len(result["flows"]), 4)
        self.assertEqual([flow["epoch"] for flow in result["flows"]], [1, 1, 2, 1])
        self.assertEqual([flow["rtt_ms"] for flow in result["flows"]], [50.0, 10.0, 100.0, 20.0])
        self.assertEqual(result["flows"][0]["rtt_samples"], 2)
        self.assertEqual(result["flows"][0]["retransmit_pct"], 0.0)
        self.assertEqual(result["counters"]["expired_flows"], 2)
        self.assertEqual(result["counters"]["late_events"], 1)
        self.assertEqual(result["counters"]["closed_flows"], 0)
        wall_values = {event["wall_ms"] for event in self.scenario("expiry_and_wall_clock_jump")["events"]}
        self.assertGreater(max(wall_values) - min(wall_values), 500_000_000)

    def test_active_icmp_10_50_100ms(self):
        probes = self.result("active_icmp_10_50_100ms")["probes"]
        self.assertEqual(
            [(probe["target"], probe["rtt_ms"]) for probe in probes],
            [
                ("203.0.113.91", 10.0),
                ("203.0.113.92", 50.0),
                ("203.0.113.93", 100.0),
            ],
        )
        for probe in probes:
            self.assertEqual(probe["protocol"], "icmp")
            self.assertEqual(probe["attempts"], 3)
            self.assertEqual(probe["valid_sends"], 3)
            self.assertEqual(probe["successes"], 3)
            self.assertEqual(probe["timeouts"], 0)
            self.assertEqual(probe["timeout_pct"], 0.0)
            self.assertEqual(probe["jitter_ms"], 0.0)
            self.assertEqual(probe["jitter_samples"], 2)

    def test_active_icmp_timeout_1_and_5_percent(self):
        probes = self.result("active_icmp_timeout_1pct_and_5pct")["probes"]
        self.assertEqual([probe["timeout_pct"] for probe in probes], [1.0, 5.0])
        self.assertEqual([probe["valid_sends"] for probe in probes], [100, 100])
        self.assertEqual([probe["attempts"] for probe in probes], [100, 100])
        self.assertEqual([probe["successes"] for probe in probes], [99, 95])
        self.assertEqual([probe["timeouts"] for probe in probes], [1, 5])
        self.assertEqual([probe["rtt_ms"] for probe in probes], [20.0, 40.0])
        self.assertTrue(all(probe["local_errors"] == 0 and probe["cancelled"] == 0 for probe in probes))

    def test_active_icmp_errors_excluded_and_zero_denominator(self):
        scenario = self.scenario("active_icmp_errors_excluded_and_zero_denominator")
        probes = self.result("active_icmp_errors_excluded_and_zero_denominator")["probes"]
        excluded, zero = probes
        self.assertEqual(excluded["attempts"], 102)
        self.assertEqual(excluded["valid_sends"], 100)
        self.assertEqual(excluded["successes"], 99)
        self.assertEqual(excluded["timeouts"], 1)
        self.assertEqual(excluded["local_errors"], 1)
        self.assertEqual(excluded["cancelled"], 1)
        self.assertEqual(excluded["timeout_pct"], 1.0)

        self.assertEqual(zero["attempts"], 4)
        self.assertEqual(zero["valid_sends"], 0)
        self.assertEqual(zero["successes"], 0)
        self.assertEqual(zero["timeouts"], 0)
        self.assertEqual(zero["local_errors"], 2)
        self.assertEqual(zero["cancelled"], 2)
        self.assertIsNone(zero["timeout_pct"])
        self.assertIsNone(zero["rtt_ms"])
        self.assertEqual(zero["rtt_samples"], 0)
        self.assertIsNone(zero["jitter_ms"])
        self.assertEqual(zero["jitter_samples"], 0)
        self.assertEqual(scenario["kind"], "negative_control")
        self.assertIn("counterexample", scenario)

    def test_active_icmp_jitter_gap(self):
        scenario = self.scenario("active_icmp_jitter_gap")
        probe = self.result("active_icmp_jitter_gap")["probes"][0]
        self.assertEqual(probe["attempts"], 6)
        self.assertEqual(probe["valid_sends"], 6)
        self.assertEqual(probe["successes"], 5)
        self.assertEqual(probe["timeouts"], 1)
        self.assertEqual(probe["timeout_pct"], 16.667)
        self.assertEqual(probe["rtt_ms"], 23.2)
        self.assertEqual(probe["rtt_samples"], 5)
        self.assertEqual(probe["jitter_ms"], 8.0)
        self.assertEqual(probe["jitter_samples"], 3)
        self.assertEqual(scenario["kind"], "negative_control")
        self.assertIn("seq 4", scenario["counterexample"])

    def test_fixture_uses_compact_synthetic_series(self):
        for scenario in self.golden["scenarios"]:
            self.assertLessEqual(len(scenario["events"]), 20, scenario["name"])
        loss_types = {
            event["type"]
            for event in self.scenario("loss_1pct_and_5pct")["events"]
        }
        self.assertIn("tcp_series", loss_types)
        for name in (
            "active_icmp_10_50_100ms",
            "active_icmp_timeout_1pct_and_5pct",
            "active_icmp_errors_excluded_and_zero_denominator",
            "active_icmp_jitter_gap",
        ):
            types = {event["type"] for event in self.scenario(name)["events"]}
            self.assertIn("active_probe_series", types, name)

    def test_synthetic_addresses_stay_in_documentation_ranges(self):
        allowed_v4 = [
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
        ]
        allowed_v6 = ipaddress.ip_network("2001:db8::/32")

        def allowed(address):
            version, canonical = quality_oracle.canonical_ip(address)
            parsed = ipaddress.ip_address(canonical)
            if version == 4:
                return any(parsed in network for network in allowed_v4)
            return parsed in allowed_v6

        for scenario in self.manifest["scenarios"]:
            for event in scenario["events"]:
                if event["type"] in ("tcp", "tcp_series"):
                    addresses = [event["flow"]["client_ip"], event["flow"]["server_ip"]]
                    if "nat" in event:
                        addresses.append(event["nat"]["client_ip"])
                elif event["type"] in ("active_probe", "active_probe_series"):
                    addresses = [event["target"]]
                elif event["type"] == "dns":
                    addresses = [event["client_ip"]]
                else:
                    addresses = []
                for address in addresses:
                    self.assertTrue(allowed(address), f"{scenario['name']}: {address}")


if __name__ == "__main__":
    unittest.main()

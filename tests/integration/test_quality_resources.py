#!/usr/bin/env python3
"""Static and loopback self-tests for tests/integration/quality_resources.py.

These tests do not require Linux, root, built Agent/Collector binaries or a
classifier daemon. They cover default/opt-in scenario selection, active-only
and full-Pro settings, the test-only Ed25519 entitlement helpers, loopback mock
license endpoint behavior, invalid signature/capability rejection helpers and
Collector environment isolation.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sqlite3
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import quality_resources as qr  # noqa: E402


def parse_resource_args(*extra: str) -> qr.argparse.Namespace:
    args, _ = qr.parse_args(
        [
            "--baseline-agent",
            "/bin/true",
            "--candidate-agent",
            "/bin/true",
            "--collector",
            "/bin/true",
            "--smoke",
            *extra,
        ]
    )
    return args


class ScenarioSelectionTests(unittest.TestCase):
    def test_default_scenarios_remain_the_original_four_community_cases(self):
        self.assertEqual(
            qr.SCENARIOS,
            [
                qr.SCENARIO_BASELINE_OLD,
                qr.SCENARIO_QUALITY_DISABLED,
                qr.SCENARIO_DEFAULT_PASSIVE,
                qr.SCENARIO_ACTIVE_ENABLED,
            ],
        )
        self.assertNotIn(qr.SCENARIO_ACTIVE_ONLY, qr.SCENARIOS)
        self.assertNotIn(qr.SCENARIO_PRO_FULL, qr.SCENARIOS)
        args = parse_resource_args()
        self.assertEqual(args.scenarios, qr.SCENARIOS)

    def test_explicit_scenario_selection_supports_opt_in_cases(self):
        args = parse_resource_args(
            "--scenarios",
            f"{qr.SCENARIO_ACTIVE_ONLY},{qr.SCENARIO_PRO_FULL}",
        )
        self.assertEqual(args.scenarios, [qr.SCENARIO_ACTIVE_ONLY, qr.SCENARIO_PRO_FULL])
        single = parse_resource_args("--scenarios", qr.SCENARIO_ACTIVE_ONLY)
        self.assertEqual(single.scenarios, [qr.SCENARIO_ACTIVE_ONLY])

    def test_unknown_and_duplicate_scenarios_are_rejected(self):
        for value in ("unknown", f"{qr.SCENARIO_ACTIVE_ONLY},{qr.SCENARIO_ACTIVE_ONLY}"):
            with self.subTest(value=value):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        parse_resource_args("--scenarios", value)

    def test_scenario_settings_and_expectations(self):
        active_only = qr.settings_for_scenario(qr.SCENARIO_ACTIVE_ONLY)
        self.assertTrue(active_only["active_enabled"])
        self.assertFalse(active_only["passive_enabled"])
        self.assertFalse(active_only["deep_enabled"])
        self.assertTrue(qr.desired_matches(active_only, active_only))
        self.assertEqual(
            qr.scenario_expectations(qr.SCENARIO_ACTIVE_ONLY),
            {
                "quality_enabled": True,
                "passive_enabled": False,
                "active_enabled": True,
                "deep_enabled": False,
                "retransmission_enabled": False,
                "congestion_enabled": False,
                "pro": False,
            },
        )
        pro = qr.settings_for_scenario(qr.SCENARIO_PRO_FULL)
        self.assertTrue(pro["enabled"])
        self.assertTrue(pro["passive_enabled"])
        self.assertTrue(pro["active_enabled"])
        self.assertTrue(pro["deep_enabled"])
        self.assertTrue(pro["retransmission_enabled"])
        self.assertTrue(pro["congestion_enabled"])
        self.assertTrue(qr.desired_matches(pro, pro))
        self.assertEqual(
            qr.scenario_expectations(qr.SCENARIO_PRO_FULL),
            {
                "quality_enabled": True,
                "passive_enabled": True,
                "active_enabled": True,
                "deep_enabled": True,
                "retransmission_enabled": True,
                "congestion_enabled": True,
                "pro": True,
            },
        )
        for scenario in qr.SCENARIOS:
            self.assertFalse(qr.scenario_expectations(scenario)["pro"])
        self.assertFalse(
            qr.scenario_expectations(qr.SCENARIO_ACTIVE_ENABLED)["deep_enabled"]
        )

    def test_wait_quality_config_applied_matches_collector_effective_fields(self):
        class FakeProxyState:
            def stats(self) -> dict:
                return {
                    "paths": {
                        "/v1/agent/quality/config/sync": {"200": 2},
                    }
                }

        class FakeProxy:
            state = FakeProxyState()

        class FakeApi:
            def __init__(self, config: dict) -> None:
                self._config = config

            def config(self) -> dict:
                return self._config

        args = parse_resource_args()
        args.config_timeout = 0.05
        runner = qr.QualityResourceRunner(args)
        with tempfile.TemporaryDirectory(prefix="netqmon-qr-config-") as workdir:
            runner.workdir = Path(workdir)
            runner.gateway_id = "gateway-test"
            runner.proxy = FakeProxy()
            ack_path = runner.workdir / "quality.sqlite3"
            conn = sqlite3.connect(ack_path)
            try:
                conn.execute(
                    "CREATE TABLE quality_config_ack("
                    "gateway TEXT PRIMARY KEY, stream TEXT, ack BLOB, seen INTEGER)"
                )
                conn.execute(
                    "INSERT INTO quality_config_ack VALUES(?,?,?,?)",
                    (runner.gateway_id, "stream-test", b"", 2_000),
                )
                conn.commit()
            finally:
                conn.close()

            def effective_for(scenario: str, desired: dict) -> dict:
                expect = qr.scenario_expectations(scenario)
                return {
                    "enabled": expect["quality_enabled"],
                    "passive_enabled": expect["passive_enabled"],
                    "active_enabled": expect["active_enabled"],
                    "deep_enabled": expect["deep_enabled"],
                    "retransmission_enabled": expect["retransmission_enabled"],
                    "congestion_enabled": expect["congestion_enabled"],
                    "upload_bps": desired["upload_bps"],
                    "download_bps": desired["download_bps"],
                    "targets": [
                        dict(target) for target in desired["targets"]
                    ]
                    if expect["active_enabled"]
                    else [],
                }

            for scenario in qr.ALL_SCENARIOS:
                with self.subTest(scenario=scenario):
                    desired = qr.settings_for_scenario(scenario)
                    effective = effective_for(scenario, desired)
                    revision = 7
                    runner.api = FakeApi(
                        {
                            "revision": revision,
                            "config_epoch": "epoch-test",
                            "desired": desired,
                            "effective": effective,
                            "ack_status": "applied",
                            "reasons": [],
                        }
                    )
                    config = runner.wait_quality_config_applied(
                        scenario,
                        revision,
                        desired,
                        {"paths": {}},
                        1_000,
                    )
                    self.assertEqual(config["effective"], effective)
                    self.assertEqual(config["ack_status"], "applied")
            scenario = qr.SCENARIO_DEFAULT_PASSIVE
            desired = qr.settings_for_scenario(scenario)
            broken = effective_for(scenario, desired)
            broken["enabled"] = False
            runner.api = FakeApi(
                {
                    "revision": 7,
                    "config_epoch": "epoch-test",
                    "desired": desired,
                    "effective": broken,
                    "ack_status": "applied",
                    "reasons": [],
                }
            )
            with self.assertRaises(qr.qe2e.StageError) as context:
                runner.wait_quality_config_applied(
                    scenario, 7, desired, {"paths": {}}, 1_000
                )
            self.assertIn("effective field enabled", str(context.exception))

    def test_default_runner_report_and_environment_stay_community(self):
        args = parse_resource_args()
        runner = qr.QualityResourceRunner(args)
        self.assertFalse(runner.pro_requested)
        self.assertEqual(runner.report["config"]["scenarios_requested"], qr.SCENARIOS)
        self.assertEqual(
            runner.report["config"]["scenarios_not_measured"],
            list(qr.OPT_IN_SCENARIOS),
        )
        self.assertEqual(set(runner.report["scenarios"]), set(qr.ALL_SCENARIOS))
        with tempfile.TemporaryDirectory(prefix="netqmon-qr-test-") as workdir:
            runner.workdir = Path(workdir)
            runner.free_port = lambda: 19001
            manager = qr.ResourceCollectorManager(runner, Path("/bin/true"))
            env = manager.env()
        self.assertEqual(env["NETQMON_STORAGE_BACKEND"], "local")
        self.assertEqual(env["NETQMON_CLOUD_API_URL"], "http://127.0.0.1:1")
        self.assertEqual(runner.collector_env_overrides(), {})
        self.assertFalse([key for key in env if "CLICKHOUSE" in key.upper()])
        self.assertFalse([key for key in env if key.startswith("NETQMON_TEST_")])

    def test_pro_runner_uses_loopback_mock_cloud_url_only_when_requested(self):
        args = parse_resource_args("--scenarios", qr.SCENARIO_PRO_FULL)
        runner = qr.QualityResourceRunner(args)
        self.assertTrue(runner.pro_requested)
        self.assertEqual(runner.report["config"]["pro_license"]["test_key_id"], qr.PRO_TEST_KEY_ID)
        with tempfile.TemporaryDirectory(prefix="netqmon-qr-test-") as workdir:
            runner.workdir = Path(workdir)
            runner.free_port = lambda: 19001
            with qr.ProLicenseMockServer() as server:
                self.assertEqual(server.url, f"http://127.0.0.1:{server.port}")
                runner.license_server = server
                env = qr.ResourceCollectorManager(runner, Path("/bin/true")).env()
                self.assertEqual(env["NETQMON_CLOUD_API_URL"], server.url)
                self.assertEqual(
                    env["NETQMON_LICENSE_STATE_PATH"],
                    str(Path(workdir) / "license.json"),
                )
                self.assertEqual(
                    env["NETQMON_CLASSIFIER_SOCKET"],
                    str(Path(workdir) / "classifierd.sock"),
                )
                self.assertEqual(runner.collector_env_overrides()["NETQMON_CLOUD_API_URL"], server.url)
            runner.license_server = None
            self.assertEqual(runner.collector_env_overrides(), {})

    def test_collector_binary_test_key_marker_detection(self):
        with tempfile.TemporaryDirectory(prefix="netqmon-qr-test-") as workdir:
            marked = Path(workdir) / "collector-with-key"
            marked.write_bytes(b"prefix" + qr.PRO_TEST_PUBLIC_KEY_ENTRY.encode() + b"suffix")
            missing = Path(workdir) / "collector-without-key"
            missing.write_bytes(b"prefix" + qr.PRO_TEST_PUBLIC_KEY_HEX.encode() + b"suffix")
            self.assertTrue(qr.collector_binary_contains_test_key(marked))
            self.assertFalse(qr.collector_binary_contains_test_key(missing))
            self.assertFalse(qr.collector_binary_contains_test_key(Path(workdir) / "absent"))


class SyntheticProLicenseTests(unittest.TestCase):
    def test_ed25519_matches_rfc8032_vector_and_fixed_fixture_key(self):
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        public_key = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        signature = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(qr.ed25519_public_key(seed), public_key)
        self.assertEqual(qr.ed25519_sign(seed, b""), signature)
        self.assertTrue(qr.ed25519_verify(public_key, b"", signature))
        self.assertFalse(qr.ed25519_verify(public_key, b"changed", signature))
        self.assertEqual(qr.PRO_TEST_PUBLIC_KEY_HEX, qr.ed25519_public_key(qr.PRO_TEST_SEED).hex())
        self.assertEqual(
            qr.PRO_TEST_PUBLIC_KEY_ENTRY,
            f"quality-resources-test:{qr.PRO_TEST_PUBLIC_KEY_HEX}",
        )

    def test_entitlement_verification_rejects_invalid_signature_and_capabilities(self):
        now = int(time.time())
        installation_id = str(uuid.UUID(int=0x1234))
        claims = qr.pro_license_claims(
            installation_id, issued_at=now - 60, lease_valid_until=now + 3600
        )
        token = qr.sign_pro_license_claims(qr.PRO_TEST_SEED, claims)
        verified = qr.verify_pro_entitlement(
            token, now=now, installation_id=installation_id
        )
        self.assertEqual(verified["features"], list(qr.PRO_REQUIRED_FEATURES))
        payload_text, signature_text = token.split(".", 1)
        flipped_signature = (
            payload_text
            + "."
            + ("A" if signature_text[0] != "A" else "B")
            + signature_text[1:]
        )
        flipped_payload = (
            ("A" if payload_text[0] != "A" else "B") + payload_text[1:]
        ) + "." + signature_text
        for bad_token in (
            flipped_signature,
            flipped_payload,
            "not-a-token",
            None,
        ):
            with self.subTest(bad_token=bad_token):
                with self.assertRaises(ValueError):
                    qr.verify_pro_entitlement(bad_token, now=now)
        with self.assertRaises(ValueError):
            qr.verify_pro_entitlement(token, now=now, installation_id=str(uuid.uuid4()))
        with self.assertRaises(ValueError):
            qr.verify_pro_entitlement(token, now=now + 7200)
        missing_capability = qr.sign_pro_license_claims(
            qr.PRO_TEST_SEED,
            qr.pro_license_claims(
                installation_id,
                issued_at=now - 60,
                lease_valid_until=now + 3600,
                features=("traffic_pro",),
            ),
        )
        with self.assertRaises(ValueError) as context:
            qr.verify_pro_entitlement(missing_capability, now=now)
        self.assertIn("quality_pro", str(context.exception))
        missing_signature = qr.sign_pro_license_claims(
            qr.PRO_TEST_SEED,
            qr.pro_license_claims(
                installation_id,
                issued_at=now - 60,
                lease_valid_until=now + 3600,
                features=(),
            ),
        )
        with self.assertRaises(ValueError) as context:
            qr.verify_pro_entitlement(missing_signature, now=now)
        self.assertIn("quality_pro", str(context.exception))

    def test_artifact_and_effective_failures_are_explicit(self):
        now = int(time.time())
        installation_id = str(uuid.UUID(int=0x99))
        token = qr.sign_pro_license_claims(
            qr.PRO_TEST_SEED,
            qr.pro_license_claims(
                installation_id, issued_at=now - 60, lease_valid_until=now + 3600
            ),
        )
        with tempfile.TemporaryDirectory(prefix="netqmon-qr-test-") as workdir:
            path = Path(workdir) / "license.json"
            path.write_text(
                json.dumps(
                    {
                        "signed_entitlement": token,
                        "installation_id": installation_id,
                        "installation_credential": "test-credential",
                        "last_success_at": now,
                        "edition": "pro",
                        "license_status": "active",
                        "lease_valid_until": now + 3600,
                    }
                ),
                encoding="utf-8",
            )
            path.chmod(0o600)
            summary = qr.read_license_file_summary(path)
        self.assertEqual(qr.pro_license_artifact_errors(summary), [])
        self.assertTrue(summary["signed_entitlement_present"])
        self.assertEqual(summary["key_id"], qr.PRO_TEST_KEY_ID)
        self.assertEqual(summary["features"], ["quality_pro"])
        self.assertNotIn(token, json.dumps(summary))
        missing_signature = dict(
            summary, signed_entitlement_present=False, key_id=None, features=[]
        )
        errors = qr.pro_license_artifact_errors(missing_signature)
        self.assertTrue(any("signed entitlement" in item for item in errors))
        missing_feature = dict(summary, features=["traffic_pro"])
        errors = qr.pro_license_artifact_errors(missing_feature)
        self.assertTrue(any("quality_pro" in item for item in errors))
        errors = qr.pro_license_artifact_errors(dict(summary, file_mode="0o644"))
        self.assertTrue(any("0o600" in item for item in errors))
        full = {
            "enabled": True,
            "passive_enabled": True,
            "active_enabled": True,
            "deep_enabled": True,
            "retransmission_enabled": True,
            "congestion_enabled": True,
        }
        self.assertEqual(qr.full_pro_effective_errors(full), [])
        missing = dict(full, deep_enabled=False, retransmission_enabled=False)
        self.assertEqual(
            qr.full_pro_effective_errors(missing),
            ["deep_enabled", "retransmission_enabled"],
        )
        self.assertIn(
            "NETQMON_QUALITY_PUBLIC_KEYS",
            qr.pro_status_error({"pro": False}, True, qr.SCENARIO_PRO_FULL),
        )
        self.assertIsNone(
            qr.pro_status_error({"pro": False}, False, qr.SCENARIO_DEFAULT_PASSIVE)
        )
        self.assertIn(
            "pro=false",
            qr.pro_status_error({"pro": True}, False, qr.SCENARIO_ACTIVE_ONLY),
        )

    def test_loopback_mock_license_endpoint_signs_and_fails_closed(self):
        installation_id = str(uuid.UUID(int=0x1234))
        activation = json.dumps(
            {"license_key": qr.PRO_TEST_LICENSE_KEY, "installation_id": installation_id}
        ).encode()
        headers = {"Content-Type": "application/json"}
        with qr.ProLicenseMockServer() as server:
            status, _, _ = qr.qe2e.http_request(
                server.port,
                "POST",
                "/api/v1/licenses/activate",
                json.dumps(
                    {"license_key": "wrong", "installation_id": installation_id}
                ).encode(),
                headers,
                timeout=5.0,
            )
            self.assertEqual(status, 403)
            status, _, body = qr.qe2e.http_request(
                server.port,
                "POST",
                "/api/v1/licenses/activate",
                activation,
                headers,
                timeout=5.0,
            )
            self.assertEqual(status, 200)
            activated = json.loads(body)
            self.assertEqual(activated["installation_id"], installation_id)
            check_headers = {
                **headers,
                "Authorization": f"Bearer {activated['installation_credential']}",
            }
            bad_auth, _, _ = qr.qe2e.http_request(
                server.port,
                "POST",
                "/api/v1/installations/check",
                b"{}",
                {**headers, "Authorization": "Bearer wrong"},
                timeout=5.0,
            )
            self.assertEqual(bad_auth, 401)
            status, _, body = qr.qe2e.http_request(
                server.port,
                "POST",
                "/api/v1/installations/check",
                b"{}",
                check_headers,
                timeout=5.0,
            )
            self.assertEqual(status, 200)
            checked = json.loads(body)
            self.assertEqual(checked["edition"], "pro")
            self.assertEqual(checked["license_status"], "active")
            verified = qr.verify_pro_entitlement(
                checked["signed_entitlement"],
                now=int(time.time()),
                installation_id=installation_id,
            )
            self.assertEqual(verified["key_id"], qr.PRO_TEST_KEY_ID)

            server.include_signature = False
            status, _, body = qr.qe2e.http_request(
                server.port,
                "POST",
                "/api/v1/installations/check",
                b"{}",
                check_headers,
                timeout=5.0,
            )
            self.assertEqual(status, 200)
            unsigned = json.loads(body)
            self.assertIsNone(unsigned["signed_entitlement"])
            with self.assertRaises(ValueError):
                qr.verify_pro_entitlement(
                    unsigned["signed_entitlement"], now=int(time.time())
                )

            server.include_signature = True
            server.features = ("traffic_pro",)
            status, _, body = qr.qe2e.http_request(
                server.port,
                "POST",
                "/api/v1/installations/check",
                b"{}",
                check_headers,
                timeout=5.0,
            )
            self.assertEqual(status, 200)
            wrong_features = json.loads(body)
            with self.assertRaises(ValueError) as context:
                qr.verify_pro_entitlement(
                    wrong_features["signed_entitlement"], now=int(time.time())
                )
            self.assertIn("quality_pro", str(context.exception))

            server.features = qr.PRO_REQUIRED_FEATURES
            server.set_mode("community")
            status, _, _ = qr.qe2e.http_request(
                server.port,
                "POST",
                "/api/v1/installations/check",
                b"{}",
                check_headers,
                timeout=5.0,
            )
            self.assertEqual(status, 403)
            stats = server.stats()
            self.assertEqual(stats["activate"], 2)
            self.assertEqual(stats["check"], 5)
            self.assertGreaterEqual(stats["other"], 0)
            self.assertNotIn(qr.PRO_TEST_INSTALLATION_CREDENTIAL, json.dumps(stats))

    def test_mock_license_server_requires_loopback_url(self):
        with qr.ProLicenseMockServer() as server:
            self.assertTrue(server.url.startswith("http://127.0.0.1:"))
            self.assertEqual(server.port, int(server.url.rsplit(":", 1)[1]))


if __name__ == "__main__":
    unittest.main()

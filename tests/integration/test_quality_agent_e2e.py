#!/usr/bin/env python3
"""Static/unit self-tests for tests/integration/quality_agent_e2e.py.

These tests do not require Linux, root, ClickHouse or a built Agent/Collector.
They exercise the opt-in ClickHouse configuration guards, credential
sanitization and Collector environment mapping on any platform.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import quality_agent_e2e as e2e  # noqa: E402


class ClickHouseConfigTests(unittest.TestCase):
    def test_clickhouse_mode_is_explicit_opt_in(self):
        parser = e2e.build_parser()
        self.assertEqual(parser.parse_args([]).storage_backend, "local")
        self.assertEqual(
            parser.parse_args(["--storage-backend", "clickhouse"]).storage_backend,
            "clickhouse",
        )
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args(["--storage-backend", "postgres"])

    def test_only_dedicated_test_clickhouse_variables_are_read(self):
        with self.assertRaises(e2e.StageError) as context:
            e2e.load_clickhouse_test_config(
                {
                    "NETQMON_CLICKHOUSE_URL": "http://127.0.0.1:8123",
                    "NETQMON_CLICKHOUSE_DATABASE": "default",
                }
            )
        self.assertIn(e2e.CLICKHOUSE_URL_ENV, str(context.exception))
        with self.assertRaises(e2e.StageError) as context:
            e2e.load_clickhouse_test_config(
                {e2e.CLICKHOUSE_URL_ENV: "http://127.0.0.1:8123"}
            )
        self.assertIn(e2e.CLICKHOUSE_DATABASE_ENV, str(context.exception))

    def test_config_generates_fresh_disposable_database(self):
        config = e2e.load_clickhouse_test_config(
            {
                e2e.CLICKHOUSE_URL_ENV: "http://127.0.0.1:18123",
                e2e.CLICKHOUSE_DATABASE_ENV: "default",
                e2e.CLICKHOUSE_USER_ENV: "tester",
                e2e.CLICKHOUSE_PASSWORD_ENV: "s3cret-pass",
            }
        )
        self.assertEqual(config.url, "http://127.0.0.1:18123")
        self.assertEqual(config.host, "127.0.0.1")
        self.assertEqual(config.port, 18123)
        self.assertEqual(config.admin_database, "default")
        self.assertRegex(config.test_database, r"^netqmon_quality_e2e_[0-9]+_[0-9]+_[0-9a-f]{12}$")
        self.assertNotEqual(config.test_database, config.admin_database)
        self.assertEqual(config.user, "tester")
        self.assertEqual(config.password, "s3cret-pass")
        self.assertEqual(
            e2e.load_clickhouse_test_config(
                {
                    e2e.CLICKHOUSE_URL_ENV: "http://127.0.0.1:8123",
                    e2e.CLICKHOUSE_DATABASE_ENV: "default",
                    e2e.CLICKHOUSE_USER_ENV: "",
                    e2e.CLICKHOUSE_PASSWORD_ENV: "",
                }
            ).user,
            None,
        )

    def test_clickhouse_password_is_not_in_validation_errors(self):
        secret = "do-not-print-this-password"
        with self.assertRaises(e2e.StageError) as context:
            e2e.load_clickhouse_test_config(
                {
                    e2e.CLICKHOUSE_URL_ENV: "http://127.0.0.1:8123",
                    e2e.CLICKHOUSE_DATABASE_ENV: "default",
                    e2e.CLICKHOUSE_PASSWORD_ENV: secret + "\n",
                }
            )
        self.assertNotIn(secret, str(context.exception))
        with self.assertRaises(e2e.StageError) as context:
            e2e.load_clickhouse_test_config(
                {
                    e2e.CLICKHOUSE_URL_ENV: f"http://user:{secret}@127.0.0.1:8123",
                    e2e.CLICKHOUSE_DATABASE_ENV: "default",
                }
            )
        self.assertNotIn(secret, str(context.exception))


class ClickHouseUrlTests(unittest.TestCase):
    def test_accepts_loopback_ipv4_and_localhost(self):
        url, host, port = e2e.validate_clickhouse_loopback_url(
            "http://127.0.0.1:18123"
        )
        self.assertEqual((url, host, port), ("http://127.0.0.1:18123", "127.0.0.1", 18123))
        url, host, port = e2e.validate_clickhouse_loopback_url("http://127.0.0.1")
        self.assertEqual((url, host, port), ("http://127.0.0.1:8123", "127.0.0.1", 8123))
        url, host, port = e2e.validate_clickhouse_loopback_url(
            "http://localhost:18124/"
        )
        self.assertEqual(url, f"http://{host}:18124")
        self.assertTrue(host.startswith("127."))
        self.assertEqual(port, 18124)

    def test_rejects_non_loopback_or_non_http_urls(self):
        invalid = [
            "",
            "https://127.0.0.1:8123",
            "http://example.com:8123",
            "http://localhost.example:8123",
            "http://[::1]:8123",
            "http://user:pass@127.0.0.1:8123",
            "http://127.0.0.1:8123/path",
            "http://127.0.0.1:8123?database=default",
            "http://127.0.0.1:8123#fragment",
            "http://127.0.0.1:0",
            "http://127.0.0.1:70000",
            "file:///tmp/clickhouse",
            "http://127.0.0.1:8123\r\nX-Test: 1",
        ]
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(e2e.StageError):
                    e2e.validate_clickhouse_loopback_url(value)


class ClickHouseSqlTests(unittest.TestCase):
    def test_identifiers_and_quotes_are_strict(self):
        self.assertEqual(e2e.validate_clickhouse_identifier("default", "db"), "default")
        self.assertEqual(
            e2e.validate_clickhouse_identifier("netqmon_quality_e2e_1_2_ab", "db"),
            "netqmon_quality_e2e_1_2_ab",
        )
        for bad in (
            "",
            "default; DROP DATABASE default",
            "has space",
            "has-dash",
            "1leading",
            "system",
            "INFORMATION_SCHEMA",
        ):
            with self.subTest(value=bad):
                with self.assertRaises(e2e.StageError) as context:
                    e2e.validate_clickhouse_identifier(bad, "db")
                if "DROP" in bad:
                    self.assertNotIn("DROP", str(context.exception))
        self.assertEqual(
            e2e.clickhouse_quote("a'b\\c\n"),
            "'a\\'b\\\\c\\n'",
        )
        with self.assertRaises(e2e.StageError):
            e2e.clickhouse_quote("bad\x00value")

    def test_destructive_statements_are_refused(self):
        self.assertEqual(e2e.validate_clickhouse_sql(" SELECT 1 ; "), "SELECT 1")
        self.assertEqual(
            e2e.validate_clickhouse_sql("CREATE DATABASE netqmon_quality_e2e_x"),
            "CREATE DATABASE netqmon_quality_e2e_x",
        )
        for statement in (
            "DROP DATABASE default",
            "DROP TABLE traffic_total_minute",
            "TRUNCATE TABLE gateways",
            "ALTER TABLE gateways DELETE WHERE 1",
            "DELETE FROM gateways WHERE 1",
            "DETACH DATABASE default",
            "KILL QUERY WHERE 1",
            "RENAME TABLE a TO b",
            "drop database default",
        ):
            with self.subTest(statement=statement):
                with self.assertRaises(e2e.ClickHouseRequestError):
                    e2e.validate_clickhouse_sql(statement)
        with self.assertRaises(e2e.ClickHouseRequestError):
            e2e.validate_clickhouse_sql("  ;  ")

    def test_clickhouse_integer_and_fingerprint_helpers(self):
        self.assertEqual(e2e.parse_clickhouse_int(7), 7)
        self.assertEqual(e2e.parse_clickhouse_int(" 18446744073709551615 "), 18446744073709551615)
        for bad in (True, None, "nope", {"value": 1}):
            with self.subTest(value=bad):
                with self.assertRaises(e2e.ClickHouseRequestError):
                    e2e.parse_clickhouse_int(bad)
        snapshot = {
            "batches": 2,
            "gateways": 1,
            "upload_bytes": 10,
            "download_bytes": 20,
            "total_bytes": 30,
            "packets": 4,
            "flow_count": 3,
            "traffic_rows": 9,
            "max_migration": 10,
            "quality_tables": 0,
        }
        fingerprint = e2e.clickhouse_traffic_fingerprint(snapshot)
        self.assertNotIn("traffic_rows", fingerprint)
        self.assertEqual(fingerprint["total_bytes"], 30)
        changed = dict(snapshot, traffic_rows=99)
        self.assertEqual(
            e2e.clickhouse_traffic_fingerprint(changed), fingerprint
        )


class SanitizationTests(unittest.TestCase):
    def test_clickhouse_secret_like_lines_are_redacted(self):
        sanitized = e2e.sanitize_text(
            "X-ClickHouse-Key: verysecret-clickhouse\n"
            "NETQMON_CLICKHOUSE_PASSWORD=verysecret-env\n"
            "x-clickhouse-key: another-secret\n"
            "password=hunter2\n",
            set(),
        )
        for secret in (
            "verysecret-clickhouse",
            "verysecret-env",
            "another-secret",
            "hunter2",
        ):
            self.assertNotIn(secret, sanitized)

    def test_clickhouse_client_error_sanitizer_redacts_short_password(self):
        config = e2e.load_clickhouse_test_config(
            {
                e2e.CLICKHOUSE_URL_ENV: "http://127.0.0.1:8123",
                e2e.CLICKHOUSE_DATABASE_ENV: "default",
                e2e.CLICKHOUSE_PASSWORD_ENV: "x",
            }
        )
        client = e2e.ClickHouseTestClient(config, {config.password})
        sanitized = client._sanitize("failed header value x here")
        self.assertNotIn(" x ", sanitized)
        self.assertIn("<redacted>", sanitized)


class CollectorEnvironmentTests(unittest.TestCase):
    def _e2e(self, backend: str, clickhouse_config=None):
        args = e2e.build_parser().parse_args(["--storage-backend", backend])
        instance = e2e.QualityAgentE2E(args)
        instance.workdir = Path("/tmp/netqmon-quality-agent-e2e-unit")
        instance.free_port = lambda: 19001
        instance.clickhouse_config = clickhouse_config
        return instance

    def test_local_environment_is_unchanged_and_clickhouse_free(self):
        instance = self._e2e("local")
        manager = e2e.CollectorManager(instance, Path("/bin/true"))
        env = manager.env()
        self.assertEqual(env["NETQMON_STORAGE_BACKEND"], "local")
        self.assertEqual(
            env["NETQMON_QUALITY_DB_PATH"],
            "/tmp/netqmon-quality-agent-e2e-unit/quality.sqlite3",
        )
        self.assertNotIn("NETQMON_TRAFFIC_DATA_DIR", env)
        clickhouse_keys = [
            key
            for key in env
            if "CLICKHOUSE" in key.upper()
        ]
        self.assertEqual(clickhouse_keys, [])
        test_keys = [key for key in env if key.startswith("NETQMON_TEST_")]
        self.assertEqual(test_keys, [])

    def test_clickhouse_environment_uses_real_storage_names_and_independent_quality_db(self):
        config = e2e.load_clickhouse_test_config(
            {
                e2e.CLICKHOUSE_URL_ENV: "http://127.0.0.1:18123",
                e2e.CLICKHOUSE_DATABASE_ENV: "default",
                e2e.CLICKHOUSE_USER_ENV: "tester",
                e2e.CLICKHOUSE_PASSWORD_ENV: "s3cret-pass",
            }
        )
        instance = self._e2e("clickhouse", config)
        manager = e2e.CollectorManager(instance, Path("/bin/true"))
        env = manager.env()
        self.assertEqual(env["NETQMON_STORAGE_BACKEND"], "clickhouse")
        self.assertEqual(env["NETQMON_CLICKHOUSE_URL"], "http://127.0.0.1:18123")
        self.assertEqual(env["NETQMON_CLICKHOUSE_DATABASE"], config.test_database)
        self.assertEqual(env["NETQMON_CLICKHOUSE_USER"], "tester")
        self.assertEqual(env["NETQMON_CLICKHOUSE_PASSWORD"], "s3cret-pass")
        self.assertNotEqual(env["NETQMON_CLICKHOUSE_DATABASE"], "default")
        self.assertNotIn("NETQMON_TRAFFIC_DATA_DIR", env)
        self.assertEqual(
            env["NETQMON_QUALITY_DB_PATH"],
            "/tmp/netqmon-quality-agent-e2e-unit/quality.sqlite3",
        )
        self.assertFalse(
            [key for key in env if key.startswith("NETQMON_TEST_")]
        )

    def test_clickhouse_environment_omits_unset_credentials(self):
        config = e2e.load_clickhouse_test_config(
            {
                e2e.CLICKHOUSE_URL_ENV: "http://127.0.0.1:8123",
                e2e.CLICKHOUSE_DATABASE_ENV: "default",
            }
        )
        instance = self._e2e("clickhouse", config)
        manager = e2e.CollectorManager(instance, Path("/bin/true"))
        env = manager.env()
        self.assertNotIn("NETQMON_CLICKHOUSE_USER", env)
        self.assertNotIn("NETQMON_CLICKHOUSE_PASSWORD", env)

    def test_clickhouse_mode_refuses_unvalidated_config(self):
        instance = self._e2e("clickhouse", None)
        manager = e2e.CollectorManager(instance, Path("/bin/true"))
        with self.assertRaises(e2e.StageError):
            manager.env()


if __name__ == "__main__":
    unittest.main()

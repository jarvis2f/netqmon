import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release import gen_openwrt_matrix, verify_openwrt_sdk_matrix

MATRIX = ROOT / "scripts/release/openwrt-sdk-matrix.json"
IPK_BLOCKING = {
    "x86_64",
    "aarch64_generic",
    "aarch64_cortex-a53",
    "aarch64_cortex-a72",
    "aarch64_cortex-a76",
    "arm_cortex-a7_vfpv4",
    "arm_cortex-a7_neon-vfpv4",
    "arm_cortex-a9_neon",
    "arm_cortex-a9_vfpv3-d16",
    "arm_cortex-a15_neon-vfpv4",
    "arm_cortex-a5_vfpv4",
    "arm_cortex-a8_vfpv3",
}
IPK_EXPERIMENTAL = {"riscv64_riscv64", "mipsel_24kc", "mipsel_74kc", "mipsel_24kc_24kf"}
APK_EXPERIMENTAL = {"riscv64_generic", "mipsel_24kc", "mipsel_74kc", "mipsel_24kc_24kf"}


class CommittedMatrix(unittest.TestCase):
    def setUp(self):
        self.data = verify_openwrt_sdk_matrix.load(MATRIX)

    def test_matrix_is_valid(self):
        self.assertEqual(verify_openwrt_sdk_matrix.local_errors(self.data), [])

    def test_both_channels_cover_the_same_platforms(self):
        ipk = {entry["platform"] for entry in self.data["entries"] if entry["channel"] == "ipk"}
        apk = {entry["platform"] for entry in self.data["entries"] if entry["channel"] == "apk"}
        self.assertEqual(ipk ^ apk, {"riscv64_riscv64", "riscv64_generic"})
        self.assertEqual(len(ipk), 16)
        self.assertEqual(len(apk), 16)

    def test_blocking_split_is_stable(self):
        ipk_blocking = {
            entry["platform"]
            for entry in self.data["entries"]
            if entry["channel"] == "ipk" and entry["blocking"]
        }
        ipk_experimental = {
            entry["platform"]
            for entry in self.data["entries"]
            if entry["channel"] == "ipk" and not entry["blocking"]
        }
        apk_experimental = {
            entry["platform"]
            for entry in self.data["entries"]
            if entry["channel"] == "apk" and not entry["blocking"]
        }
        self.assertEqual(ipk_blocking, IPK_BLOCKING)
        self.assertEqual(ipk_experimental, IPK_EXPERIMENTAL)
        self.assertEqual(apk_experimental, APK_EXPERIMENTAL)

    def test_every_archive_is_pinned_to_a_release_version(self):
        for entry in self.data["entries"]:
            self.assertNotEqual(entry["sdk_version"], "snapshots")
            self.assertIn(entry["sdk_version"], entry["archive"])

    def test_riscv64_apk_matches_the_previously_pinned_digest(self):
        entry = next(
            item
            for item in self.data["entries"]
            if item["channel"] == "apk" and item["platform"] == "riscv64_generic"
        )
        self.assertEqual(entry["target"], "d1")
        self.assertEqual(entry["subtarget"], "generic")
        self.assertEqual(
            entry["sha256"],
            "6cdb2e5ccdf061d61e7e5bbbdeae7daaa9205f130d2a82621b2c09c65fe8e390",
        )


class Generator(unittest.TestCase):
    def setUp(self):
        self.data = gen_openwrt_matrix.load(MATRIX)

    def test_blocking_selection_renders_action_matrix(self):
        rendered = gen_openwrt_matrix.render(self.data, "blocking")
        self.assertEqual(len(rendered["include"]), 24)
        self.assertTrue(all(entry["channel"] in {"ipk", "apk"} for entry in rendered["include"]))
        self.assertNotIn("blocking", rendered["include"][0])
        self.assertEqual(set(rendered["include"][0]), set(gen_openwrt_matrix.FIELDS))

    def test_experimental_selection_matches_non_blocking_entries(self):
        rendered = gen_openwrt_matrix.render(self.data, "experimental")
        expected = {
            (entry["channel"], entry["platform"])
            for entry in self.data["entries"]
            if not entry["blocking"]
        }
        self.assertEqual(
            {(entry["channel"], entry["platform"]) for entry in rendered["include"]},
            expected,
        )

    def test_cli_writes_github_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            output.write_text("")
            subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/release/gen_openwrt_matrix.py"),
                    "--set",
                    "experimental",
                    "--output-key",
                    "experimental_packages",
                ],
                check=True,
                env={**os.environ, "GITHUB_OUTPUT": str(output)},
                capture_output=True,
                text=True,
            )
            line = output.read_text().strip()
        key, _, value = line.partition("=")
        self.assertEqual(key, "experimental_packages")
        self.assertEqual(len(json.loads(value)["include"]), 8)


class Validator(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(MATRIX.read_text())

    def test_duplicate_entries_are_rejected(self):
        broken = json.loads(json.dumps(self.data))
        broken["entries"].append(dict(broken["entries"][0]))
        errors = verify_openwrt_sdk_matrix.local_errors(broken)
        self.assertTrue(any("duplicate" in error for error in errors))

    def test_digest_format_is_checked(self):
        broken = json.loads(json.dumps(self.data))
        broken["entries"][0]["sha256"] = broken["entries"][0]["sha256"].upper()
        errors = verify_openwrt_sdk_matrix.local_errors(broken)
        self.assertTrue(any("sha256" in error for error in errors))

    def test_archive_must_match_target(self):
        broken = json.loads(json.dumps(self.data))
        broken["entries"][0]["archive"] = "openwrt-sdk-1.0.0-other-target_gcc-13.3.0_musl.Linux-x86_64.tar.zst"
        errors = verify_openwrt_sdk_matrix.local_errors(broken)
        self.assertTrue(any("does not match its target" in error for error in errors))

    def test_arch_must_match_platform(self):
        broken = json.loads(json.dumps(self.data))
        entry = next(
            item
            for item in broken["entries"]
            if item["channel"] == "ipk" and item["platform"] == "x86_64"
        )
        entry["arch"] = "aarch64"
        errors = verify_openwrt_sdk_matrix.local_errors(broken)
        self.assertTrue(any("does not match" in error for error in errors))

    def test_remote_digest_lookup_uses_published_sums(self):
        data = {
            "sdk_base": "https://example.invalid",
            "entries": [
                {
                    "channel": "ipk",
                    "sdk_version": "1.0.0",
                    "format": "ipk",
                    "platform": "x86_64",
                    "arch": "x86_64",
                    "target": "x86",
                    "subtarget": "64",
                    "archive": "openwrt-sdk-1.0.0-x86-64_gcc-13.3.0_musl.Linux-x86_64.tar.zst",
                    "sha256": "a" * 64,
                    "blocking": True,
                }
            ],
        }
        published = (
            "a" * 64 + " *openwrt-sdk-1.0.0-x86-64_gcc-13.3.0_musl.Linux-x86_64.tar.zst\n"
        )
        original = verify_openwrt_sdk_matrix.fetch
        verify_openwrt_sdk_matrix.fetch = lambda url, timeout=30: published
        try:
            results = verify_openwrt_sdk_matrix.remote_results(data)
        finally:
            verify_openwrt_sdk_matrix.fetch = original
        self.assertEqual(results[0][1], "ok")

        data["entries"][0]["sha256"] = "b" * 64
        verify_openwrt_sdk_matrix.fetch = lambda url, timeout=30: published
        try:
            results = verify_openwrt_sdk_matrix.remote_results(data)
        finally:
            verify_openwrt_sdk_matrix.fetch = original
        self.assertEqual(results[0][1], "mismatch")


if __name__ == "__main__":
    unittest.main()

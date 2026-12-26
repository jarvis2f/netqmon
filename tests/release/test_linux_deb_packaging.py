"""Regression tests for Linux gateway .deb packaging, systemd unit, and unified installer."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD_DEB = ROOT / "scripts" / "release" / "build-deb.py"
INSTALL_LINUX = ROOT / "scripts" / "install-linux-agent.sh"
INSTALL_UNIFIED = ROOT / "scripts" / "install-agent.sh"
SERVICE_FILE = ROOT / "packaging" / "linux" / "systemd" / "netqmon-agent.service"


def parse_ar(data: bytes) -> dict[str, bytes]:
    assert data.startswith(b"!<arch>\n"), "not a valid ar archive"
    pos = 8
    members: dict[str, bytes] = {}
    while pos < len(data):
        header = data[pos : pos + 60]
        assert len(header) == 60
        assert header[58:60] == b"`\n"
        name = header[0:16].decode("ascii").strip().rstrip("/")
        size = int(header[48:58].decode("ascii").strip())
        pos += 60
        content = data[pos : pos + size]
        members[name] = content
        pos += size
        if size % 2 == 1:
            pos += 1
    return members


class LinuxDebPackagingTests(unittest.TestCase):
    def test_deterministic_deb_build_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_bin = tmp_path / "netqmon-agent"
            fake_bin.write_bytes(b"\x7fELFfake-static-binary-payload")
            out_a = tmp_path / "out-a"
            out_b = tmp_path / "out-b"

            for out_dir in (out_a, out_b):
                subprocess.run(
                    [
                        "python3",
                        str(BUILD_DEB),
                        "--binary",
                        str(fake_bin),
                        "--arch",
                        "x86_64",
                        "--version",
                        "v1.2.2",
                        "--out-dir",
                        str(out_dir),
                        "--base-url",
                        "https://example.invalid/releases/v1.2.2",
                    ],
                    check=True,
                    capture_output=True,
                )

            deb_a = out_a / "netqmon-agent_1.2.2_amd64.deb"
            deb_b = out_b / "netqmon-agent_1.2.2_amd64.deb"
            self.assertTrue(deb_a.is_file())
            self.assertEqual(deb_a.read_bytes(), deb_b.read_bytes(), "deb build must be deterministic")

            members = parse_ar(deb_a.read_bytes())
            self.assertEqual(list(members.keys()), ["debian-binary", "control.tar.gz", "data.tar.gz"])
            self.assertEqual(members["debian-binary"], b"2.0\n")

            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(members["control.tar.gz"])), mode="r:") as tf:
                names = {m.name: m for m in tf.getmembers()}
                self.assertIn("./control", names)
                self.assertIn("./conffiles", names)
                for script in ("./postinst", "./prerm", "./postrm"):
                    self.assertIn(script, names)
                    self.assertEqual(names[script].mode, 0o755)
                control = tf.extractfile("./control").read().decode("utf-8")
                self.assertIn("Package: netqmon-agent\n", control)
                self.assertIn("Version: 1.2.2\n", control)
                self.assertIn("Architecture: amd64\n", control)
                conffiles = tf.extractfile("./conffiles").read().decode("utf-8")
                self.assertIn("/etc/netqmon/agent.toml", conffiles)
                self.assertIn("/etc/netqmon/agent.env", conffiles)

            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(members["data.tar.gz"])), mode="r:") as tf:
                names = {m.name: m for m in tf.getmembers()}
                self.assertIn("./etc/netqmon", {n.rstrip("/") for n in names})
                self.assertIn("./usr/bin/netqmon-agent", names)
                self.assertEqual(names["./usr/bin/netqmon-agent"].mode, 0o755)
                self.assertIn("./lib/systemd/system/netqmon-agent.service", names)
                self.assertEqual(names["./etc/netqmon/agent.env"].mode, 0o600)

            expected_sha = hashlib.sha256(deb_a.read_bytes()).hexdigest()
            sums = (out_a / "SHA256SUMS").read_text(encoding="utf-8")
            self.assertIn(f"{expected_sha}  netqmon-agent_1.2.2_amd64.deb", sums)

            manifest = json.loads((out_a / "linux-agent-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(manifest["version"], "1.2.2")
            self.assertEqual(manifest["packages"][0]["sha256"], expected_sha)
            self.assertEqual(manifest["packages"][0]["arch"], "amd64")

    def test_systemd_unit_enforces_minimal_capabilities_and_hardening(self) -> None:
        unit = SERVICE_FILE.read_text(encoding="utf-8")
        for directive in (
            "User=netqmon",
            "NoNewPrivileges=true",
            "ProtectSystem=strict",
            "ProtectHome=true",
            "PrivateTmp=true",
            "CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN CAP_PERFMON CAP_DAC_READ_SEARCH",
            "AmbientCapabilities=CAP_BPF CAP_NET_ADMIN CAP_PERFMON CAP_DAC_READ_SEARCH",
            "EnvironmentFile=-/etc/netqmon/agent.env",
            "TimeoutStopSec=15s",
        ):
            self.assertIn(directive, unit)

    def test_installer_scripts_syntax_and_dry_run(self) -> None:
        for script in (INSTALL_UNIFIED, INSTALL_LINUX):
            subprocess.run(["sh", "-n", str(script)], check=True)
        for maintainer_script in (
            ROOT / "packaging" / "linux" / "deb" / "postinst",
            ROOT / "packaging" / "linux" / "deb" / "prerm",
            ROOT / "packaging" / "linux" / "deb" / "postrm",
        ):
            subprocess.run(["sh", "-n", str(maintainer_script)], check=True)

        result = subprocess.run(
            [
                "sh",
                str(INSTALL_LINUX),
                "--dry-run",
                "--controller-url",
                "http://192.0.2.1:8090",
                "--interface",
                "br0",
                "--version",
                "v1.2.2",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("dry-run: action=install", result.stdout)
        self.assertIn("version=v1.2.2", result.stdout)

        uninstall = subprocess.run(
            ["sh", str(INSTALL_LINUX), "--dry-run", "--uninstall"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("dry-run: action=uninstall", uninstall.stdout)
        self.assertIn("purge=0", uninstall.stdout)


if __name__ == "__main__":
    unittest.main()

import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/benchmark"))
import quality_elf

NAMES = ("netqmon-agent", "netqmon-agent-priority")


def make_elf(elf_class, machine, size=64):
    data = bytearray(size)
    data[:4] = b"\x7fELF"
    data[4] = elf_class
    data[5] = 1
    data[18:20] = machine.to_bytes(2, "little")
    return bytes(data)


def tgz(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def ipk_for(name, payload):
    return tgz([("data.tar.gz", tgz([(f"usr/bin/{name}", payload)]))])


class Release:
    def __init__(self, root):
        self.root = Path(root)
        self.packages = []
        for target, elf_class, machine in quality_elf.TARGETS.values():
            for name in NAMES:
                self.add_package(name, target, make_elf(elf_class, machine))

    def add_package(self, name, target, payload):
        filename = f"{name}_1.2.1-r1_{target}.ipk"
        data = ipk_for(name, payload)
        (self.root / filename).write_bytes(data)
        package = {
            "package_format": "ipk",
            "openwrt_arch": target,
            "name": name,
            "url": f"https://example.invalid/releases/{filename}",
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        self.packages.append(package)
        return package

    def set_ipk(self, name, target, data):
        package = next(
            p for p in self.packages
            if p["openwrt_arch"] == target and p["name"] == name
        )
        filename = package["url"].rsplit("/", 1)[-1]
        (self.root / filename).write_bytes(data)
        package["sha256"] = hashlib.sha256(data).hexdigest()
        return package

    def write_manifest(self, **overrides):
        manifest = {
            "format": "netqmon-openwrt-agent",
            "format_version": 2,
            "channels": {"stable": {"version": "1.2.1", "packages": self.packages}},
        }
        manifest.update(overrides)
        (self.root / "openwrt-agent-manifest.json").write_text(json.dumps(manifest))


def measure(release, **overrides):
    release.write_manifest(**overrides)
    return quality_elf.measure(release.root, "stable")


class QualityElfTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.release = Release(self.root)

    def test_measures_all_architectures_and_binaries(self):
        result = measure(self.release)
        self.assertEqual(result["version"], "1.2.1")
        self.assertEqual(result["channel"], "stable")
        expected_count = len(quality_elf.TARGETS) * len(NAMES)
        self.assertEqual(len(result["binaries"]), expected_count)
        records = {(r["arch"], r["name"]): r for r in result["binaries"]}
        self.assertEqual(len(records), expected_count)
        for arch, (target, elf_class, machine) in quality_elf.TARGETS.items():
            for name in NAMES:
                with self.subTest(arch=arch, name=name):
                    record = records[(arch, name)]
                    payload = make_elf(elf_class, machine)
                    package = next(
                        p for p in self.release.packages
                        if p["openwrt_arch"] == target and p["name"] == name
                    )
                    self.assertEqual(record["ipk"], f"{name}_1.2.1-r1_{target}.ipk")
                    self.assertEqual(record["ipk_sha256"], package["sha256"])
                    self.assertEqual(record["elf_bytes"], len(payload))
                    self.assertEqual(
                        record["elf_sha256"], hashlib.sha256(payload).hexdigest()
                    )
        self.assertTrue(any(elf_class == 1 for _, elf_class, _ in quality_elf.TARGETS.values()))
        self.assertTrue(any(elf_class == 2 for _, elf_class, _ in quality_elf.TARGETS.values()))

    def test_baseline_matches_measure_shape(self):
        baseline = json.loads(
            (ROOT / "scripts/benchmark/baselines/quality-elf-v1.2.1.json").read_text()
        )
        result = measure(self.release)
        self.assertEqual(set(baseline), set(result))
        self.assertEqual(
            [(b["arch"], b["name"]) for b in baseline["binaries"]],
            [(b["arch"], b["name"]) for b in result["binaries"]],
        )
        keys = set(result["binaries"][0])
        for record in baseline["binaries"]:
            self.assertEqual(set(record), keys)
            self.assertGreater(record["elf_bytes"], 0)

    def test_rejects_unsupported_manifest(self):
        for overrides in ({"format": "other"}, {"format_version": 1}):
            with self.subTest(overrides=overrides):
                with self.assertRaisesRegex(ValueError, "unsupported OpenWrt manifest"):
                    measure(self.release, **overrides)

    def test_rejects_missing_or_duplicate_package(self):
        with tempfile.TemporaryDirectory() as root:
            release = Release(Path(root))
            release.packages = [
                p for p in release.packages
                if not (p["openwrt_arch"] == "riscv64_riscv64"
                        and p["name"] == "netqmon-agent-priority")
            ]
            with self.assertRaisesRegex(
                ValueError, "expected exactly one riscv64_riscv64 netqmon-agent-priority IPK"
            ):
                measure(release)
        with tempfile.TemporaryDirectory() as root:
            release = Release(Path(root))
            release.packages.append(dict(release.packages[0]))
            with self.assertRaisesRegex(
                ValueError, "expected exactly one x86_64 netqmon-agent IPK"
            ):
                measure(release)

    def test_rejects_ipk_checksum_mismatch(self):
        package = next(
            p for p in self.release.packages
            if p["openwrt_arch"] == "arm_cortex-a7_neon-vfpv4"
            and p["name"] == "netqmon-agent"
        )
        package["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "IPK checksum mismatch"):
            measure(self.release)
        with tempfile.TemporaryDirectory() as root:
            release = Release(Path(root))
            ipk = release.root / "netqmon-agent_1.2.1-r1_x86_64.ipk"
            ipk.write_bytes(ipk.read_bytes() + b"\0")
            with self.assertRaisesRegex(ValueError, "IPK checksum mismatch"):
                measure(release)

    def test_rejects_wrong_architecture(self):
        cases = (
            ("machine", "x86_64", 2, 183),
            ("elf_class", "x86_64", 1, 62),
            ("truncated", "x86_64", 2, 62),
        )
        for label, arch, elf_class, machine in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as root:
                release = Release(Path(root))
                target = quality_elf.TARGETS[arch][0]
                payload = make_elf(elf_class, machine)
                if label == "truncated":
                    payload = payload[:32]
                release.set_ipk("netqmon-agent", target, ipk_for("netqmon-agent", payload))
                with self.assertRaisesRegex(ValueError, "unexpected ELF architecture"):
                    measure(release)

    def test_rejects_unstripped_elf(self):
        for arch in ("x86_64", "mipsel32r2"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as root:
                release = Release(Path(root))
                target, elf_class, machine = quality_elf.TARGETS[arch]
                payload = bytearray(make_elf(elf_class, machine))
                offset = 40 if elf_class == 2 else 32
                payload[offset] = 1
                release.set_ipk(
                    "netqmon-agent", target,
                    ipk_for("netqmon-agent", bytes(payload)),
                )
                with self.assertRaisesRegex(
                    ValueError, "expected a sectionless OpenWrt ELF"
                ):
                    measure(release)

    def test_rejects_bad_ipk_payload_members(self):
        target = quality_elf.TARGETS["x86_64"][0]
        payload = make_elf(2, 62)
        member = "usr/bin/netqmon-agent"
        cases = {
            "missing-data": tgz([("control.tar.gz", b"x")]),
            "duplicate-data": tgz([
                ("data.tar.gz", tgz([(member, payload)])),
                ("data.tar.gz", tgz([(member, payload)])),
            ]),
            "missing-elf": tgz([("data.tar.gz", tgz([("usr/bin/other", payload)]))]),
            "duplicate-elf": tgz([
                ("data.tar.gz", tgz([(member, payload), (member, payload)])),
            ]),
            "non-file-elf": tgz([("data.tar.gz", tgz([(member, None)]))]),
        }
        for label, data in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as root:
                release = Release(Path(root))
                release.set_ipk("netqmon-agent", target, data)
                with self.assertRaisesRegex(
                    ValueError, "missing, duplicate or invalid payload"
                ):
                    measure(release)


if __name__ == "__main__":
    unittest.main()

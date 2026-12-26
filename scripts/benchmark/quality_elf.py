"""Measure shipped OpenWrt ELF payloads without installing or executing them."""
import argparse
import hashlib
import io
import json
import tarfile
from pathlib import Path

TARGETS = {
    "x86_64": ("x86_64", 2, 62),
    "aarch64": ("aarch64_generic", 2, 183),
    "armv7hf": ("arm_cortex-a7_neon-vfpv4", 1, 40),
    "riscv64": ("riscv64_riscv64", 2, 243),
    "mipsel32r2": ("mipsel_24kc", 1, 8),
}


def member(data, name):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        matches = [m for m in archive if m.name.removeprefix("./") == name]
        if len(matches) != 1 or not matches[0].isfile() or matches[0].size > 64 << 20:
            raise ValueError(f"missing, duplicate or invalid payload: {name}")
        return archive.extractfile(matches[0]).read()


def measure(directory, channel):
    manifest = json.loads((directory / "openwrt-agent-manifest.json").read_text())
    if manifest["format"] != "netqmon-openwrt-agent" or manifest["format_version"] != 2:
        raise ValueError("unsupported OpenWrt manifest")
    release = manifest["channels"][channel]
    records = []
    for arch, (target, elf_class, machine) in TARGETS.items():
        for name in ("netqmon-agent", "netqmon-agent-priority"):
            matches = [p for p in release["packages"] if p["package_format"] == "ipk"
                       and p["openwrt_arch"] == target and p["name"] == name]
            if len(matches) != 1:
                raise ValueError(f"expected exactly one {target} {name} IPK")
            package = matches[0]
            filename = package["url"].rsplit("/", 1)[-1]
            data = (directory / filename).read_bytes()
            if hashlib.sha256(data).hexdigest() != package["sha256"]:
                raise ValueError(f"IPK checksum mismatch: {filename}")
            elf = member(member(data, "data.tar.gz"), f"usr/bin/{name}")
            if (len(elf) < (64 if elf_class == 2 else 52)
                    or elf[:6] != b"\x7fELF" + bytes([elf_class, 1])
                    or int.from_bytes(elf[18:20], "little") != machine):
                raise ValueError(f"unexpected ELF architecture: {filename}")
            shoff = elf[40:48] if elf_class == 2 else elf[32:36]
            if any(shoff):
                raise ValueError(f"expected a sectionless OpenWrt ELF: {filename}")
            records.append(dict(arch=arch, name=name, ipk=filename, ipk_sha256=package["sha256"],
                                elf_bytes=len(elf), elf_sha256=hashlib.sha256(elf).hexdigest()))
    return dict(version=release["version"], channel=channel, binaries=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="release manifest and matching IPKs")
    parser.add_argument("--channel", default="stable")
    args = parser.parse_args()
    print(json.dumps(measure(args.directory, args.channel), indent=2))

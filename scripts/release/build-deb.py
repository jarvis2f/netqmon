#!/usr/bin/env python3
"""Deterministic Debian (.deb) package builder for NetQMon Linux Gateway Agent."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGING_DIR = ROOT / "packaging" / "linux"
ARCH_MAP = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
}
DETERMINISTIC_MTIME = 1735689600  # 2025-01-01T00:00:00Z


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ar_member(name: str, data: bytes) -> bytes:
    header = (
        f"{name:<16}"
        f"{DETERMINISTIC_MTIME:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{len(data):<10}"
        "`\n"
    ).encode("ascii")
    assert len(header) == 60
    padding = b"\n" if len(data) % 2 == 1 else b""
    return header + data + padding


def make_tar_gz(entries: list[tuple[str, bytes, int]], include_dirs: bool = False) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        if include_dirs:
            emitted_dirs: set[str] = set()
            for arcname, _, _ in entries:
                parts = arcname.split("/")
                for depth in range(1, len(parts)):
                    dir_path = "/".join(parts[:depth]) + "/"
                    if dir_path in emitted_dirs:
                        continue
                    emitted_dirs.add(dir_path)
                    dinfo = tarfile.TarInfo(name=dir_path)
                    dinfo.type = tarfile.DIRTYPE
                    dinfo.mode = 0o755
                    dinfo.uid = 0
                    dinfo.gid = 0
                    dinfo.uname = "root"
                    dinfo.gname = "root"
                    dinfo.mtime = DETERMINISTIC_MTIME
                    tf.addfile(dinfo)
        for arcname, content, mode in entries:
            info = tarfile.TarInfo(name=arcname)
            info.size = len(content)
            info.mode = mode
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mtime = DETERMINISTIC_MTIME
            tf.addfile(info, io.BytesIO(content))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()


def normalize_deb_version(version: str) -> str:
    cleaned = version.strip().lstrip("v")
    if "-" in cleaned:
        base, prerelease = cleaned.split("-", 1)
        cleaned = f"{base}~{prerelease.replace('-', '.')}"
    return cleaned


def build_deb(binary_path: Path, arch: str, version: str, out_dir: Path) -> Path:
    if arch not in ARCH_MAP:
        raise ValueError(f"unsupported architecture: {arch} (expected one of {sorted(ARCH_MAP)})")
    deb_arch = ARCH_MAP[arch]
    deb_version = normalize_deb_version(version)
    binary_data = binary_path.read_bytes()

    service_data = (PACKAGING_DIR / "systemd" / "netqmon-agent.service").read_bytes()
    toml_data = (PACKAGING_DIR / "etc" / "netqmon" / "agent.toml.example").read_bytes()
    env_data = (PACKAGING_DIR / "etc" / "netqmon" / "agent.env.example").read_bytes()
    conffiles_data = (PACKAGING_DIR / "deb" / "conffiles").read_bytes()
    postinst_data = (PACKAGING_DIR / "deb" / "postinst").read_bytes()
    prerm_data = (PACKAGING_DIR / "deb" / "prerm").read_bytes()
    postrm_data = (PACKAGING_DIR / "deb" / "postrm").read_bytes()

    installed_size_kb = max(1, (len(binary_data) + len(service_data) + len(toml_data) + len(env_data)) // 1024)
    control_text = (
        "Package: netqmon-agent\n"
        f"Version: {deb_version}\n"
        "Section: net\n"
        "Priority: optional\n"
        f"Architecture: {deb_arch}\n"
        f"Installed-Size: {installed_size_kb}\n"
        "Maintainer: NetQMon Maintainers <maintainers@netqmon.com>\n"
        "Homepage: https://github.com/jarvis2f/netqmon\n"
        "Recommends: nftables, iproute2\n"
        "Description: NetQMon Linux gateway telemetry agent\n"
        " Fully static eBPF TC/TCX gateway telemetry agent for Debian and Ubuntu.\n"
        " Observes gateway traffic without taking over existing routing or firewall rules.\n"
    ).encode("utf-8")

    control_tar_gz = make_tar_gz(
        [
            ("./control", control_text, 0o644),
            ("./conffiles", conffiles_data, 0o644),
            ("./postinst", postinst_data, 0o755),
            ("./prerm", prerm_data, 0o755),
            ("./postrm", postrm_data, 0o755),
        ]
    )

    data_tar_gz = make_tar_gz(
        [
            ("./usr/bin/netqmon-agent", binary_data, 0o755),
            ("./lib/systemd/system/netqmon-agent.service", service_data, 0o644),
            ("./etc/netqmon/agent.toml", toml_data, 0o640),
            ("./etc/netqmon/agent.env", env_data, 0o600),
        ],
        include_dirs=True,
    )

    deb_bytes = (
        b"!<arch>\n"
        + ar_member("debian-binary", b"2.0\n")
        + ar_member("control.tar.gz", control_tar_gz)
        + ar_member("data.tar.gz", data_tar_gz)
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    deb_name = f"netqmon-agent_{deb_version}_{deb_arch}.deb"
    deb_path = out_dir / deb_name
    deb_path.write_bytes(deb_bytes)
    return deb_path


def write_checksums_and_manifest(
    deb_paths: list[Path], version: str, out_dir: Path, base_url: str | None
) -> None:
    checksums_lines = []
    packages = []
    for path in sorted(deb_paths, key=lambda p: p.name):
        digest = sha256_file(path)
        checksums_lines.append(f"{digest}  {path.name}")
        stem = path.stem  # netqmon-agent_<ver>_<arch>
        deb_arch = stem.rsplit("_", 1)[-1]
        entry = {
            "name": "netqmon-agent",
            "version": normalize_deb_version(version),
            "arch": deb_arch,
            "package_format": "deb",
            "filename": path.name,
            "sha256": digest,
            "size": path.stat().st_size,
        }
        if base_url:
            entry["url"] = f"{base_url.rstrip('/')}/{path.name}"
        packages.append(entry)

    (out_dir / "linux-deb-SHA256SUMS").write_text(
        "\n".join(checksums_lines) + "\n", encoding="utf-8"
    )
    manifest = {
        "schema_version": 1,
        "version": normalize_deb_version(version),
        "packages": packages,
    }
    (out_dir / "linux-agent-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path, help="Path to static netqmon-agent ELF")
    parser.add_argument("--arch", required=True, help="Target architecture (amd64/x86_64/arm64/aarch64)")
    parser.add_argument("--version", required=True, help="Package version (e.g. 1.2.2)")
    parser.add_argument("--out-dir", required=True, type=Path, help="Output directory")
    parser.add_argument("--base-url", default=None, help="Optional release download base URL for manifest")
    args = parser.parse_args()

    deb_path = build_deb(args.binary, args.arch, args.version, args.out_dir)
    existing_debs = sorted(args.out_dir.glob("netqmon-agent_*.deb"))
    write_checksums_and_manifest(existing_debs, args.version, args.out_dir, args.base_url)
    print(f"Built {deb_path} ({deb_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

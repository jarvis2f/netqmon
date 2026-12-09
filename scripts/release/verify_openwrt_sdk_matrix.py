#!/usr/bin/env python3
"""Validate the pinned OpenWrt SDK matrix (Python 3.11+).

Local checks catch a stale or malformed entry before a packaging run starts.
``--remote`` additionally compares every pinned digest with the release
``sha256sums`` published by OpenWrt. Unreachable mirrors are reported as
warnings because cached archives can still satisfy the build; a digest
mismatch is always an error.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

MATRIX_PATH = Path(__file__).with_name("openwrt-sdk-matrix.json")
REQUIRED = (
    "channel",
    "sdk_version",
    "format",
    "platform",
    "arch",
    "target",
    "subtarget",
    "archive",
    "sha256",
    "blocking",
)
CHANNELS = ("ipk", "apk")
ARCH_FAMILIES = (
    ("x86_64", "x86_64"),
    ("aarch64", "aarch64"),
    ("arm_", "armv7hf"),
    ("riscv64", "riscv64"),
    ("mipsel", "mipsel32r2"),
)


def expected_arch(platform):
    for prefix, arch in ARCH_FAMILIES:
        if platform == prefix or platform.startswith(prefix):
            return arch
    raise ValueError(f"Unknown package architecture {platform}")


def expected_archive(sdk_version, target, subtarget):
    return re.compile(
        rf"^openwrt-sdk-{re.escape(sdk_version)}-{re.escape(target)}-{re.escape(subtarget)}"
        r"_gcc-[0-9.]+_musl[a-z0-9_]*\.Linux-x86_64\.tar\.zst$"
    )


def load(path=MATRIX_PATH):
    return json.loads(path.read_text(encoding="utf-8"))


def local_errors(data):
    entries = data.get("entries", [])
    errors = []
    seen = set()
    if not data.get("sdk_base", "").startswith("https://"):
        errors.append("sdk_base must be an https URL")
    for index, entry in enumerate(entries):
        missing = [field for field in REQUIRED if field not in entry]
        if missing:
            errors.append(f"entry {index} is missing {', '.join(missing)}")
            continue
        channel, platform = entry["channel"], entry["platform"]
        if channel not in CHANNELS:
            errors.append(f"entry {index} has unknown channel {channel}")
        if entry["format"] != channel:
            errors.append(f"entry {index} format {entry['format']} differs from channel {channel}")
        if not isinstance(entry["blocking"], bool):
            errors.append(f"entry {index} blocking must be a boolean")
        if (channel, platform) in seen:
            errors.append(f"duplicate entry for {channel} {platform}")
        seen.add((channel, platform))
        if not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
            errors.append(f"entry {index} sha256 is not a lowercase hex digest")
        if not expected_archive(entry["sdk_version"], entry["target"], entry["subtarget"]).match(
            entry["archive"]
        ):
            errors.append(f"entry {index} archive {entry['archive']} does not match its target")
        try:
            if expected_arch(platform) != entry["arch"]:
                errors.append(f"entry {index} arch {entry['arch']} does not match {platform}")
        except ValueError as error:
            errors.append(str(error))
    for channel in CHANNELS:
        platforms = {entry["platform"] for entry in entries if entry.get("channel") == channel}
        if not platforms:
            errors.append(f"channel {channel} has no entries")
    if not any(entry.get("blocking") for entry in entries):
        errors.append("no blocking entries; the release would never wait for a package")
    if not any(not entry.get("blocking") for entry in entries):
        errors.append("no experimental entries; unexpected without a reason")
    return errors


def fetch(url, timeout=30):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def remote_results(data):
    base = data["sdk_base"].rstrip("/")
    cache = {}
    results = []
    for entry in data["entries"]:
        key = (entry["sdk_version"], entry["target"], entry["subtarget"])
        status = "ok"
        detail = ""
        if key not in cache:
            url = f"{base}/{key[0]}/targets/{key[1]}/{key[2]}/sha256sums"
            try:
                cache[key] = fetch(url)
            except (urllib.error.URLError, OSError, TimeoutError) as error:
                cache[key] = error
        sums = cache[key]
        if isinstance(sums, Exception):
            status, detail = "unknown", str(sums)
        else:
            published = {}
            for line in sums.splitlines():
                match = re.match(r"^([0-9a-f]{64}) \*(.+)$", line.strip())
                if match:
                    published[match.group(2)] = match.group(1)
            if entry["archive"] not in published:
                status, detail = "mismatch", "archive is not listed in sha256sums"
            elif published[entry["archive"]] != entry["sha256"]:
                status, detail = (
                    "mismatch",
                    f"pinned {entry['sha256']} != published {published[entry['archive']]}",
                )
        results.append((entry, status, detail))
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--matrix", type=Path, default=MATRIX_PATH)
    parser.add_argument("--remote", action="store_true", help="Compare pinned digests with OpenWrt")
    parser.add_argument("--summary", action="store_true", help="Write a Markdown table to stdout")
    parser.add_argument(
        "--strict", action="store_true", help="Fail on unreachable mirrors as well"
    )
    args = parser.parse_args()

    data = load(args.matrix)
    errors = local_errors(data)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    entries = len(data["entries"])

    if not args.summary:
        print(f"matrix ok: {entries} pinned SDK archives")
    if not args.remote:
        return 0

    failures = 0
    warnings = 0
    rows = [
        f"### Pinned OpenWrt SDKs\n\n{entries} archives pinned.",
        "",
        "| channel | platform | SDK | scope | status |",
        "|---|---|---|---|---|",
    ]
    for entry, status, detail in remote_results(data):
        if status == "mismatch":
            failures += 1
            print(f"error: {entry['channel']} {entry['platform']}: {detail}", file=sys.stderr)
        elif status == "unknown":
            warnings += 1
            print(
                f"warning: {entry['channel']} {entry['platform']}: cannot verify digest: {detail}",
                file=sys.stderr,
            )
        rows.append(
            f"| {entry['channel']} | {entry['platform']} | {entry['sdk_version']} "
            f"| {'blocking' if entry['blocking'] else 'experimental'} "
            f"| {status}{(' — ' + detail) if detail else ''} |"
        )
    if args.summary:
        print("\n".join(rows))
    if warnings:
        print(f"warning: {warnings} archives could not be verified against OpenWrt", file=sys.stderr)
    if failures:
        return 1
    return 1 if args.strict and warnings else 0


if __name__ == "__main__":
    sys.exit(main())

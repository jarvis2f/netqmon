"""Run a local NetQMon check profile. stdout is one JSON report, logs go to stderr."""
import argparse
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)


def git(*args):
    return subprocess.check_output(["git", *args]).decode()


def changes(base):
    ancestor = git("merge-base", base, "HEAD").strip()
    paths = git("diff", "--name-only", "--no-renames", "-z", ancestor)
    paths += git("diff", "--cached", "--name-only", "--no-renames", "-z", ancestor)
    paths += git("ls-files", "--others", "--exclude-standard", "-z")
    return sorted(set(paths.split("\0")) - {""})


def impact(paths):
    meta = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"]))
    packages = meta["packages"]
    roots = {p["name"]: str(Path(p["manifest_path"]).parent.relative_to(ROOT)) + "/" for p in packages}
    rust, areas = set(), set()
    for path in paths:
        if path.endswith(".md") or path.startswith((".agents/", "docs/")):
            continue
        owners = {name for name, prefix in roots.items() if path.startswith(prefix)}
        if owners:
            rust.update(owners)
        elif path.startswith(("bpf/", "crates/libbpf-sys/")):
            rust.add("netqmon-agent")
        elif path.startswith("migrations/quality/"):
            rust.add("netqmon-collector")
        elif path.startswith("scripts/benchmark/quality_sqlite/"):
            areas.add("quality-sqlite")
        elif path.startswith("migrations/"):
            rust.update(["netqmon-collector", "netqmon-storage"])
        elif path.startswith(("apps/", "pnpm-", "package.json")):
            areas.add("ui")
        elif path.startswith(("packaging/openwrt/", "packaging/linux/", "scripts/release/")):
            areas.add("openwrt")
        else:
            areas.add("full")
    while True:
        callers = {p["name"] for p in packages if any(d["name"] in rust for d in p["dependencies"])}
        if callers <= rust:
            break
        rust |= callers
    if "netqmon-classifier-manager" in rust:
        rust.add("netqmon-collector")
    if "netqmon-agent" in rust:
        areas.add("openwrt")
    if "netqmon-collector" in rust:
        areas.add("ui")
    if "full" in areas:
        rust.update(roots)
        areas.update(["ui", "openwrt"])
    return sorted(rust), areas


def evidence_needed(paths, packages, areas):
    evidence = set()
    if any(p.startswith(("migrations/quality/", "crates/collector/src/quality/", "scripts/benchmark/quality_sqlite/"))
           and not p.endswith(".md") for p in paths):
        evidence.add("quality.sqlite3: DB + WAL + SHM budget, pinned readers, checkpoint and backup restore")
    if "netqmon-storage" in packages:
        evidence.add("Durability and performance: compatibility, oracle, reopen; real ClickHouse CI")
    if "netqmon-protocol" in packages:
        evidence.add("Wire compatibility: old producer / new collector, identity and zstd")
    if "ui" in areas:
        evidence.add("Public API: collector UI handlers and Playwright")
    if "openwrt" in areas:
        evidence.add("Platform: OpenWrt SDK target matrix; device-specific behavior needs lab evidence")
    if "netqmon-agent" in packages:
        evidence.add("Linux: CI BPF verifier, map ABI, TC lifecycle and foreign qdisc suites")
    if any(p.startswith(("bpf/", "scripts/benchmark/", "crates/storage/", "crates/agent/", "crates/collector/")) and not p.endswith(".md") for p in paths):
        evidence.add("Hot path: compare bounded resource use and counters if execution behavior changed")
    return sorted(evidence)


def selection(mode, rust, areas):
    if mode == "hardware":
        yield ["sh", "scripts/test/validate-hardware.sh"], "hardware"
        return
    yield ["python3", "scripts/checks/contracts.py", "docs"], ""
    if mode == "docs":
        return
    yield ["python3", "scripts/checks/contracts.py", "versions"], ""
    yield ["cargo", "fmt", "--all", "--check"], ""
    yield ["python3", "-m", "unittest", "discover", "-s", "tests/checks", "-v"], ""
    if mode == "quick":
        return
    if mode == "full" or areas.intersection({"full", "quality-sqlite"}):
        manifest = "scripts/benchmark/quality_sqlite/Cargo.toml"
        yield ["cargo", "fmt", "--manifest-path", manifest, "--check"], ""
        yield ["cargo", "run", "--locked", "--manifest-path", manifest], ""
    if mode == "full" or "full" in areas:
        yield ["cargo", "clippy", "--locked", "--workspace", "--all-targets", "--all-features"], "linux"
        yield ["cargo", "test", "--locked", "--workspace"], "linux"
    elif rust:
        for package in rust:
            yield ["cargo", "test", "--locked", "-p", package], "linux" if package == "netqmon-agent" else ""
    if mode == "full" or "openwrt" in areas:
        yield ["python3", "-m", "unittest", "discover", "-s", "tests/release", "-v"], ""
        for test in ("openwrt_priority_service", "openwrt_luci_packaging"):
            yield ["bash", f"tests/integration/{test}.sh"], ""
    if mode == "full" or "ui" in areas:
        for command in ("pnpm lint", "pnpm typecheck", "pnpm --filter @netqmon/controller-ui check:i18n", "pnpm build", "pnpm e2e"):
            yield shlex.split(command), "ui"


def run(command, requirement, plan):
    if plan:
        return "SKIPPED", "plan only"
    if not shutil.which(command[0]):
        return "BLOCKED", f"{command[0]} missing"
    if requirement == "linux" and platform.system() != "Linux":
        return "BLOCKED", "requires Linux agent build"
    if requirement == "ui" and not Path("apps/controller-ui/node_modules").is_dir():
        return "BLOCKED", "run pnpm install --frozen-lockfile"
    if requirement == "hardware" and (not Path("/etc/openwrt_release").is_file() or os.getenv("NQM_HARDWARE_APPROVED") != "1"):
        return "BLOCKED", "requires approved OpenWrt lab target"
    if requirement == "hardware" and not os.getenv("NQM_INTERFACE"):
        return "BLOCKED", "select an isolated NQM_INTERFACE"
    code = subprocess.run(command, stdout=sys.stderr).returncode
    return ("PASS" if code == 0 else "FAIL"), f"exit {code}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["quick", "changed", "full", "docs", "hardware"])
    parser.add_argument("--base", default=os.getenv("BASE", "main"))
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    paths, rust, areas, results = [], [], set(), []
    try:
        if args.mode == "changed":
            paths = changes(args.base)
            rust, areas = impact(paths)
        for command, requirement in selection(args.mode, rust, areas):
            status, detail = run(command, requirement, args.plan)
            results.append(dict(command=command, status=status, detail=detail))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        results.append(dict(status="BLOCKED", detail=str(error)))
    statuses = {row["status"] for row in results}
    overall = next(s for s in ("FAIL", "BLOCKED", "SKIPPED", "PASS") if s in statuses)
    print(json.dumps(dict(mode=args.mode, status=overall, paths=paths, packages=rust,
                          areas=sorted(areas), follow_up=evidence_needed(paths, rust, areas), results=results), ensure_ascii=False))
    return 0 if overall == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

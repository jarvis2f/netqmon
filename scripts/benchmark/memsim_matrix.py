#!/usr/bin/env python3
"""Run netqmon-memsim over a profile/horizon matrix and summarize results."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

PROFILES = {
    "light": {"clients": 10, "flows_per_minute": 60, "domains": 1000},
    "home": {"clients": 75, "flows_per_minute": 383, "domains": 5000},
    "office": {"clients": 300, "flows_per_minute": 1000, "domains": 10000},
}

# Default time-compression knobs. Explicit CLI flags override every horizon.
HORIZON_DEFAULTS = {
    1: {"maintenance": 5, "compaction": 5},
    7: {"maintenance": 15, "compaction": 30},
    30: {"maintenance": 60, "compaction": 60},
}


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", default="target/release/netqmon-memsim")
    p.add_argument("--out-dir", default="/tmp/netqmon-memsim-matrix")
    p.add_argument("--data-root", default=None,
                   help="Parent for per-case data dirs (e.g. /dev/shm/netqmon-memsim)")
    p.add_argument("--profiles", default="light,home,office")
    p.add_argument("--days", default="1,7,30")
    p.add_argument("--rate-scale", type=float, default=1.0,
                   help="Multiply synthetic flows/min (use <1 for a bounded-volume 30d run)")
    p.add_argument("--clients-scale", type=float, default=1.0)
    p.add_argument("--maintenance-every-ticks", type=int, default=None)
    p.add_argument("--compaction-every-ticks", type=int, default=None)
    p.add_argument("--compaction-trigger-parts", type=int, default=512,
                   help="Trigger compaction early above this manifest part count (0 disables)")
    p.add_argument("--checkpoint-interval-ms", type=int, default=3_600_000)
    p.add_argument("--policy-prune-interval-ms", type=int, default=3_600_000)
    p.add_argument("--idle-ticks", type=int, default=5)
    p.add_argument("--timeout-sec", type=int, default=3600)
    p.add_argument("--baseline-dir", default=None,
                   help="Directory with previous summary.json for RSS regression comparison")
    p.add_argument("--fail-rss-growth-percent", type=float, default=None)
    p.add_argument("--keep-dir", action="store_true")
    return p.parse_args()


def run_case(binary: Path, out_dir: Path, profile_name: str, profile: dict,
             days: int, args: argparse.Namespace) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / f"{profile_name}-{days}d.json"
    data_base = Path(args.data_root) if args.data_root else out_dir
    suffix = f"-{int(time.time() * 1000)}" if args.keep_dir else ""
    data_dir = data_base / f"{profile_name}-{days}d-data{suffix}"
    knobs = HORIZON_DEFAULTS.get(days, HORIZON_DEFAULTS[max(HORIZON_DEFAULTS)])
    maint = args.maintenance_every_ticks or knobs["maintenance"]
    compact = args.compaction_every_ticks or knobs["compaction"]
    flows = max(1, round(profile["flows_per_minute"] * args.rate_scale))
    clients = max(1, round(profile["clients"] * args.clients_scale))
    cmd = [
        str(binary),
        "--dir", str(data_dir),
        "--days", str(days),
        "--flows-per-minute", str(flows),
        "--clients", str(clients),
        "--domains", str(profile["domains"]),
        "--maintenance-every-ticks", str(maint),
        "--compaction-every-ticks", str(compact),
        "--compaction-trigger-parts", str(args.compaction_trigger_parts),
        "--checkpoint-interval-ms", str(args.checkpoint_interval_ms),
        "--policy-prune-interval-ms", str(args.policy_prune_interval_ms),
        "--idle-ticks", str(args.idle_ticks),
        "--log-every-hours", "24",
        "--out", str(out_json),
    ]
    if args.keep_dir:
        cmd.append("--keep-dir")
    started = time.time()
    env = os.environ.copy()
    env.setdefault("MIMALLOC_ALLOW_THP", "0")
    env.setdefault("MIMALLOC_PURGE_DELAY", "100")
    if sys.platform == "darwin" and Path("/opt/homebrew/lib").is_dir():
        env.setdefault("DYLD_FALLBACK_LIBRARY_PATH", "/opt/homebrew/lib")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout_sec, env=env)
    wall = time.time() - started
    if proc.returncode != 0:
        raise RuntimeError(
            f"{profile_name}-{days}d failed ({proc.returncode}): {proc.stderr[-1000:]}"
        )
    report = json.loads(out_json.read_text())
    final = report.get("final_engine", {})
    return {
        "profile": profile_name,
        "days": days,
        "flows_per_minute": flows,
        "clients": clients,
        "maintenance_every_ticks": maint,
        "compaction_every_ticks": compact,
        "wall_sec": round(wall, 2),
        "rss_start_bytes": report.get("start_memory", {}).get("rss_bytes"),
        "rss_end_bytes": report.get("end_memory", {}).get("rss_bytes"),
        "rss_delta_bytes": report.get("rss_delta_bytes"),
        "rss_peak_bytes": report.get("end_memory", {}).get("hwm_bytes"),
        "known_logical_bytes": final.get("known_logical_bytes_estimate"),
        "unaccounted_rss_bytes": report.get("unaccounted_rss_bytes"),
        "dictionary_estimated_bytes": final.get("dictionary_estimated_bytes"),
        "policy_flows": final.get("policy_flows"),
        "cold_session_rows": final.get("cold_session_rows"),
        "session_parts": final.get("session_parts"),
        "contrib_parts": final.get("contrib_parts"),
        "traffic_parts": final.get("traffic_parts"),
        "insight_bytes": final.get("insight_bytes"),
        "disk_total_bytes": final.get("disk", {}).get("total_bytes"),
        "query_count": report.get("config", {}).get("query_count", 0),
        "query_errors": report.get("config", {}).get("query_errors", 0),
        "day_rss_deltas": [
            day.get("day_rss_delta_bytes") for day in report.get("days", [])
        ],
        "report": str(out_json),
    }


def mib(value) -> str:
    if value is None:
        return "—"
    return f"{value / 1048576:.1f} MiB"


def main() -> int:
    args = parse_args()
    binary = Path(args.binary)
    if not binary.is_file():
        print(f"binary not found: {binary}; build with --features memory-sim first", file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir)
    result_path = out_dir / "summary.json"
    baseline = None
    if args.baseline_dir:
        bp = Path(args.baseline_dir) / "summary.json"
        if bp.is_file():
            baseline = {
                (item["profile"], item["days"]): item
                for item in json.loads(bp.read_text()).get("cases", [])
            }
    cases = []
    errors = []
    days_list = [int(value) for value in args.days.split(",") if value]
    profile_names = [value.strip() for value in args.profiles.split(",") if value.strip()]
    for name in profile_names:
        if name not in PROFILES:
            print(f"unknown profile {name!r}; expected one of {', '.join(PROFILES)}", file=sys.stderr)
            return 2
        for days in days_list:
            print(f"running profile={name} days={days} ...", file=sys.stderr, flush=True)
            try:
                case = run_case(binary, out_dir, name, PROFILES[name], days, args)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                errors.append({"profile": name, "days": days, "error": str(exc)})
                print(f"  ERROR: {exc}", file=sys.stderr)
                continue
            if baseline and (name, days) in baseline:
                prev = baseline[(name, days)].get("rss_end_bytes")
                cur = case.get("rss_end_bytes")
                if prev and cur:
                    pct = (cur - prev) / prev * 100.0
                    case["rss_vs_baseline_percent"] = round(pct, 2)
                    if args.fail_rss_growth_percent is not None and pct > args.fail_rss_growth_percent:
                        errors.append({
                            "profile": name,
                            "days": days,
                            "error": f"RSS regression {pct:.2f}% > {args.fail_rss_growth_percent:.2f}%",
                        })
            cases.append(case)
            print(
                f"  rss={mib(case['rss_end_bytes'])} unaccounted={mib(case['unaccounted_rss_bytes'])} "
                f"known={mib(case['known_logical_bytes'])} wall={case['wall_sec']}s",
                file=sys.stderr,
            )
    out_dir.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps({"schema_version": 1, "cases": cases, "errors": errors}, indent=2))
    lines = [
        "# netqmon-memsim matrix",
        "",
        "| profile | days | flows/min | clients | wall(s) | RSS end | unaccounted | known logical | dict est | cold rows | traffic/contrib/session parts | disk |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |",
    ]
    for case in cases:
        parts = f"{case.get('traffic_parts')}/{case.get('contrib_parts')}/{case.get('session_parts')}"
        lines.append(
            f"| {case['profile']} | {case['days']} | {case['flows_per_minute']} | {case['clients']} | "
            f"{case['wall_sec']} | {mib(case['rss_end_bytes'])} | {mib(case['unaccounted_rss_bytes'])} | "
            f"{mib(case['known_logical_bytes'])} | {mib(case['dictionary_estimated_bytes'])} | "
            f"{case['cold_session_rows']} | {parts} | {mib(case['disk_total_bytes'])} |"
        )
    if errors:
        lines += ["", "## errors", ""] + [f"- {item}" for item in errors]
    summary_md = out_dir / "summary.md"
    summary_md.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"summary: {summary_md}")
    return 1 if any("error" in item for item in errors) else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Render a GitHub-friendly Markdown comparison of controller benchmark runs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--current", type=Path, required=True)
    ap.add_argument("--previous", type=Path)
    ap.add_argument("--output", type=Path, required=True)
    return ap.parse_args()


def get(data: dict, path: str, default=None):
    cur = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def num(value) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def mib(value_bytes) -> float | None:
    val = num(value_bytes)
    return val / (1024 * 1024) if val is not None else None


def fmt_value(value, kind: str = "num") -> str:
    val = num(value)
    if val is None:
        return "—"
    if kind == "int":
        return f"{int(round(val))}"
    if kind == "mib":
        return f"{val:.1f}"
    if kind == "ms":
        return f"{val:.1f}"
    if kind == "seconds":
        return f"{val:.1f}"
    if kind == "rate":
        return f"{val:.1f}"
    return f"{val:.2f}"


def fmt_delta(cur, prev, better: str) -> str:
    cur_v = num(cur)
    prev_v = num(prev)
    if cur_v is None or prev_v is None:
        return "—"
    if cur_v == prev_v:
        return "0.0% (flat)"
    if prev_v == 0:
        return "—"
    pct = (cur_v - prev_v) / abs(prev_v) * 100.0
    if abs(pct) < 0.05:
        verdict = "flat"
    elif better == "higher":
        verdict = "better" if pct > 0 else "worse"
    elif better == "lower":
        verdict = "better" if pct < 0 else "worse"
    else:
        verdict = "changed"
    suffix = ""
    if abs(pct) >= 50:
        ratio = cur_v / prev_v if prev_v else 0.0
        suffix = f", {ratio:.2f}×"
    return f"{pct:+.1f}%{suffix} ({verdict})"


def worst_endpoint_max(summary: dict, phase: str):
    queries = get(summary, f"{phase}.queries", {}) or {}
    values = [
        (data.get("max"), path)
        for path, data in queries.items()
        if isinstance(data, dict) and num(data.get("max")) is not None
    ]
    return max(values, default=(None, None))


def main() -> int:
    args = parse_args()
    cur = json.loads(args.current.read_text())
    prev = json.loads(args.previous.read_text()) if args.previous and args.previous.exists() and args.previous.stat().st_size > 0 else None

    sha = (get(cur, "git.sha") or "unknown")[:12]
    run_url = get(cur, "run.url")
    repository = get(cur, "run.repository")
    cfg = get(cur, "config", {}) or {}
    runner = get(cur, "runner", {}) or {}
    lines: list[str] = []
    lines.append(f"## Controller replay performance — `{sha}`")
    lines.append("")
    meta_bits = [
        f"sessions={cfg.get('sessions')}",
        f"devices={cfg.get('devices')}",
        f"flow_batch={cfg.get('flow_batch')}",
        f"concurrency={cfg.get('concurrency')}",
        f"idle={cfg.get('idle_seconds')}s",
        f"memory_limit={cfg.get('memory_limit_mb')}MiB(enforced={cfg.get('memory_limit_enforced')}, method={cfg.get('limit_method')})",
        f"cpu_quota={cfg.get('cpu_quota_percent')}%",
        f"hot_session_max={cfg.get('hot_session_max_bytes')}B",
        f"classifier={cfg.get('classifier')}",
    ]
    lines.append(f"- Run: {get(cur, 'started_at_utc', '')}" + (f" ([workflow run]({run_url}))" if run_url else ""))
    if runner:
        lines.append(
            "- Runner: "
            + f"{runner.get('os', '')} {runner.get('machine', '')}, {runner.get('cpu_count')} vCPU, "
            + f"`{runner.get('name', '')}`"
        )
    lines.append("- Config: " + ", ".join(meta_bits))
    if prev:
        prev_sha = (get(prev, "git.sha") or "unknown")[:12]
        prev_url = get(prev, "run.url")
        prev_bits = f"`{prev_sha}` ({get(prev, 'started_at_utc', '')})"
        if prev_url:
            prev_bits += f" ([run]({prev_url}))"
        lines.append(f"- Previous: {prev_bits}")
        prev_cfg = get(prev, "config", {}) or {}
        changed = [
            f"{key}: {prev_cfg.get(key)} → {cfg.get(key)}"
            for key in sorted(set(cfg) | set(prev_cfg))
            if key not in {"cgroup_path"} and cfg.get(key) != prev_cfg.get(key)
        ]
        if changed:
            lines.append("- Config differs from previous: " + "; ".join(changed))
    else:
        lines.append("- Previous: none published yet — this run establishes the baseline.")
    lines.append("")

    def add_row(label: str, cur_val, prev_val, kind: str, better: str) -> None:
        cur_text = fmt_value(cur_val, kind)
        prev_text = fmt_value(prev_val, kind) if prev is not None else "—"
        delta_text = fmt_delta(cur_val, prev_val, better) if prev is not None else "—"
        rows.append(f"| {label} | {prev_text} | {cur_text} | {delta_text} |")

    rows: list[str] = []
    add_row(
        "Throughput (sessions/s)",
        get(cur, "ingest.throughput_sessions_per_sec"),
        get(prev, "ingest.throughput_sessions_per_sec") if prev else None,
        "rate",
        "higher",
    )
    add_row(
        "Replay elapsed (s)",
        get(cur, "ingest.elapsed_sec"),
        get(prev, "ingest.elapsed_sec") if prev else None,
        "seconds",
        "lower",
    )
    add_row(
        "ACK p95 (ms)",
        get(cur, "ingest.ack_latency_ms.p95"),
        get(prev, "ingest.ack_latency_ms.p95") if prev else None,
        "ms",
        "lower",
    )
    add_row(
        "Ingest CPU (% of one core)",
        get(cur, "ingest.cpu_pct_one_core"),
        get(prev, "ingest.cpu_pct_one_core") if prev else None,
        "num",
        "lower",
    )
    add_row(
        "Ingest CPU (core-seconds)",
        get(cur, "ingest.cpu_core_seconds"),
        get(prev, "ingest.cpu_core_seconds") if prev else None,
        "num",
        "lower",
    )
    add_row(
        "Idle CPU (% of one core)",
        get(cur, "idle.cpu_pct_one_core"),
        get(prev, "idle.cpu_pct_one_core") if prev else None,
        "num",
        "lower",
    )
    cur_worst_p95 = get(cur, "ingest.query_summary.worst_p95")
    cur_worst_p95_path = get(cur, "ingest.query_summary.worst_p95_path")
    prev_worst_p95 = get(prev, "ingest.query_summary.worst_p95") if prev else None
    add_row("Ingest query p95, worst endpoint (ms)", cur_worst_p95, prev_worst_p95, "ms", "lower")
    cur_worst_max, _cur_worst_max_path = worst_endpoint_max(cur, "ingest")
    prev_worst_max, _ = worst_endpoint_max(prev, "ingest") if prev else (None, None)
    add_row("Ingest query max, worst endpoint (ms)", cur_worst_max, prev_worst_max, "ms", "lower")
    add_row(
        "Idle query p95, worst endpoint (ms)",
        get(cur, "idle.query_summary.worst_p95"),
        get(prev, "idle.query_summary.worst_p95") if prev else None,
        "ms",
        "lower",
    )
    add_row(
        "Memory peak (MiB)",
        mib(get(cur, "memory.peak_bytes")),
        mib(get(prev, "memory.peak_bytes")) if prev else None,
        "mib",
        "lower",
    )
    add_row(
        "Ingest memory sampled max current (MiB)",
        mib(get(cur, "ingest.memory.max_current_bytes")),
        mib(get(prev, "ingest.memory.max_current_bytes")) if prev else None,
        "mib",
        "lower",
    )
    add_row(
        "Ingest memory sampled max anon (MiB)",
        mib(get(cur, "ingest.memory.max_anon_bytes")),
        mib(get(prev, "ingest.memory.max_anon_bytes")) if prev else None,
        "mib",
        "lower",
    )
    add_row(
        "Idle memory last current (MiB)",
        mib(get(cur, "idle.memory.last_current_bytes")),
        mib(get(prev, "idle.memory.last_current_bytes")) if prev else None,
        "mib",
        "lower",
    )
    add_row(
        "Storage total (MiB)",
        mib(get(cur, "storage.total_bytes")),
        mib(get(prev, "storage.total_bytes")) if prev else None,
        "mib",
        "lower",
    )
    add_row(
        "Storage DB (MiB)",
        mib(get(cur, "storage.db_bytes")),
        mib(get(prev, "storage.db_bytes")) if prev else None,
        "mib",
        "lower",
    )
    add_row(
        "Storage traffic archive (MiB)",
        mib(get(cur, "storage.traffic_archive_bytes")),
        mib(get(prev, "storage.traffic_archive_bytes")) if prev else None,
        "mib",
        "lower",
    )
    add_row(
        "Maintenance max pause (ms)",
        get(cur, "maintenance.maintenance_max_ms"),
        get(prev, "maintenance.maintenance_max_ms") if prev else None,
        "ms",
        "lower",
    )
    add_row(
        "Slow telemetry batches (count)",
        get(cur, "maintenance.slow_telemetry_batch_count"),
        get(prev, "maintenance.slow_telemetry_batch_count") if prev else None,
        "int",
        "lower",
    )
    cur_errors = num(get(cur, "ingest.errors", 0)) + num(get(cur, "ingest.rejected_rows", 0))
    prev_errors = (num(get(prev, "ingest.errors", 0)) + num(get(prev, "ingest.rejected_rows", 0))) if prev else None
    add_row("Replay errors + rejected rows", cur_errors, prev_errors, "int", "lower")
    cur_q_errors = num(get(cur, "ingest.query_summary.errors", 0)) + num(get(cur, "idle.query_summary.errors", 0))
    prev_q_errors = (num(get(prev, "ingest.query_summary.errors", 0)) + num(get(prev, "idle.query_summary.errors", 0))) if prev else None
    add_row("Query errors", cur_q_errors, prev_q_errors, "int", "lower")

    lines.append("| Metric | Previous | Current | Change |")
    lines.append("|---|---:|---:|---:|")
    lines.extend(rows)
    lines.append("")

    def endpoint_table(title: str, phase: str, with_max: bool) -> None:
        lines.append(f"### {title}")
        lines.append("")
        if with_max:
            lines.append("| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |")
            lines.append("|---|---:|---:|---:|---:|---:|---:|")
        else:
            lines.append("| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |")
            lines.append("|---|---:|---:|---:|")
        paths = list((get(cur, f"{phase}.queries", {}) or {}).keys())
        if prev:
            for path in (get(prev, f"{phase}.queries", {}) or {}):
                if path not in paths:
                    paths.append(path)
        for path in paths:
            cur_q = get(cur, f"{phase}.queries.{path}") or {}
            prev_q = (get(prev, f"{phase}.queries.{path}") or {}) if prev else {}
            if with_max:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            f"`{path}`",
                            fmt_value(prev_q.get("p95"), "ms") if prev else "—",
                            fmt_value(cur_q.get("p95"), "ms"),
                            fmt_delta(cur_q.get("p95"), prev_q.get("p95"), "lower") if prev else "—",
                            fmt_value(prev_q.get("max"), "ms") if prev else "—",
                            fmt_value(cur_q.get("max"), "ms"),
                            fmt_delta(cur_q.get("max"), prev_q.get("max"), "lower") if prev else "—",
                        ]
                    )
                    + " |"
                )
            else:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            f"`{path}`",
                            fmt_value(prev_q.get("p95"), "ms") if prev else "—",
                            fmt_value(cur_q.get("p95"), "ms"),
                            fmt_delta(cur_q.get("p95"), prev_q.get("p95"), "lower") if prev else "—",
                        ]
                    )
                    + " |"
                )
        lines.append("")

    endpoint_table("Ingest query latency", "ingest", with_max=True)
    endpoint_table("Idle query latency", "idle", with_max=False)

    val_errors = get(cur, "validation_errors", []) or []
    if val_errors:
        lines.append("### Validation errors")
        lines.append("")
        for err in val_errors:
            lines.append(f"- {err}")
        lines.append("")
    if cur_worst_p95_path:
        lines.append(f"- Worst ingest p95 endpoint: `{cur_worst_p95_path}`")
    archive_files = get(cur, "storage.archive_files", {}) or {}
    if archive_files:
        lines.append(
            "- Archive files (sessions/contrib/traffic): "
            + f"{archive_files.get('sessions')}/{archive_files.get('contrib')}/{archive_files.get('traffic')}"
        )
    if get(cur, "memory.max_events") is not None:
        lines.append(
            f"- Memory events: max={get(cur, 'memory.max_events')}, high={get(cur, 'memory.high_events')}, "
            f"oom_kill={get(cur, 'memory.oom_kill_events')}"
        )
    if repository:
        lines.append(
            f"- Published history: [{repository}@benchmark-results](https://github.com/{repository}/blob/benchmark-results/latest.md)"
        )
    lines.append("")

    args.output.write_text("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

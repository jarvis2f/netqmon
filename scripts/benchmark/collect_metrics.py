#!/usr/bin/env python3
"""Collect unified per-process, cgroup, latency, and SQLite/directory disk metrics."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import signal
import sqlite3
import subprocess
import sys
import time
from typing import Any


SQLITE_HEADER = b"SQLite format 3\x00"


def default_label(cgroup_info: dict[str, Any] | None = None) -> str:
    sysname = platform.system()
    machine = platform.machine()
    if sysname == "Darwin":
        return f"non-official: macOS {machine}, no cgroup limit"
    if sysname == "Linux":
        if cgroup_info and cgroup_info.get("memory_max_bytes") == 1024 * 1024 * 1024:
            return f"linux {machine}, cgroup memory_max=1GiB"
        return f"non-official: Linux {machine}, no 1GiB cgroup limit detected"
    return f"non-official: {sysname} {machine}, no cgroup limit"


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int((len(ordered) - 1) * p))
    return ordered[idx]


def parse_ps_cputime(text: str) -> float | None:
    """Parse ps time format ([D-]HH:MM:SS[.cc] or MM:SS[.cc] or SS[.cc])."""
    raw = text.strip()
    if not raw:
        return None
    days = 0
    if "-" in raw:
        day_part, raw = raw.split("-", 1)
        try:
            days = int(day_part)
        except ValueError:
            return None
    parts = raw.split(":")
    try:
        if len(parts) == 1:
            seconds = float(parts[0])
        elif len(parts) == 2:
            seconds = int(parts[0]) * 60 + float(parts[1])
        elif len(parts) == 3:
            seconds = int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
        else:
            return None
    except ValueError:
        return None
    return days * 86400.0 + seconds


def parse_proc_stat(text: str, clk_tck: int) -> dict[str, Any] | None:
    """Parse /proc/<pid>/stat for ppid, comm, and CPU core-seconds."""
    rparen = text.rfind(")")
    lparen = text.find("(")
    if lparen == -1 or rparen == -1 or rparen <= lparen:
        return None
    comm = text[lparen + 1 : rparen]
    rest = text[rparen + 2 :].split()
    if len(rest) < 15:
        return None
    try:
        ppid = int(rest[1])
        utime = int(rest[11])
        stime = int(rest[12])
    except ValueError:
        return None
    return {
        "comm": comm,
        "ppid": ppid,
        "cpu_core_seconds": (utime + stime) / float(clk_tck),
    }


def parse_proc_smaps_rollup(text: str) -> dict[str, int | None]:
    """Parse /proc/<pid>/smaps_rollup (or smaps) for Rss, Pss, Swap, file/anon."""
    totals: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        tokens = rest.strip().split()
        if not tokens:
            continue
        try:
            val_kb = int(tokens[0])
        except ValueError:
            continue
        if key in ("Rss", "Pss", "Swap", "Anonymous", "Shared_Clean", "Shared_Dirty", "Private_Clean", "Private_Dirty"):
            totals[key] = totals.get(key, 0) + val_kb * 1024
    file_mapped = None
    if "Rss" in totals and "Anonymous" in totals:
        file_mapped = max(0, totals["Rss"] - totals["Anonymous"])
    return {
        "rss_bytes": totals.get("Rss"),
        "pss_bytes": totals.get("Pss"),
        "swap_bytes": totals.get("Swap"),
        "anon_rss_bytes": totals.get("Anonymous"),
        "file_mapped_bytes": file_mapped,
    }


def parse_proc_status(text: str) -> dict[str, int | None]:
    out: dict[str, int | None] = {"rss_bytes": None, "hwm_bytes": None, "swap_bytes": None}
    mapping = {"VmRSS": "rss_bytes", "VmHWM": "hwm_bytes", "VmSwap": "swap_bytes"}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        if k in mapping:
            parts = v.strip().split()
            if parts:
                try:
                    out[mapping[k]] = int(parts[0]) * 1024
                except ValueError:
                    pass
    return out


def parse_proc_io(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        try:
            out[k.strip()] = int(v.strip())
        except ValueError:
            continue
    return out


def list_all_ps_processes() -> dict[int, dict[str, Any]]:
    """Query ps for pid, ppid, rss (bytes), cputime (seconds), comm."""
    try:
        output = subprocess.check_output(
            ["ps", "-eo", "pid=,ppid=,rss=,time=,comm="],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        return {}
    rows: dict[int, dict[str, Any]] = {}
    for line in output.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 4:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            rss_kb = int(parts[2])
        except ValueError:
            continue
        cpu_sec = parse_ps_cputime(parts[3])
        comm = parts[4].strip() if len(parts) >= 5 else ""
        rows[pid] = {
            "pid": pid,
            "ppid": ppid,
            "rss_bytes": rss_kb * 1024,
            "cpu_core_seconds": cpu_sec,
            "comm": comm,
        }
    return rows


def expand_pid_tree(root_pids: set[int], all_procs: dict[int, dict[str, Any]], include_children: bool) -> set[int]:
    if not include_children:
        return set(root_pids)
    children_by_ppid: dict[int, list[int]] = {}
    for pid, info in all_procs.items():
        children_by_ppid.setdefault(info["ppid"], []).append(pid)
    visited = set(root_pids)
    stack = list(root_pids)
    while stack:
        cur = stack.pop()
        for child in children_by_ppid.get(cur, ()):
            if child not in visited:
                visited.add(child)
                stack.append(child)
    return visited


def linux_list_pid_ppids() -> dict[int, dict[str, Any]]:
    out: dict[int, dict[str, Any]] = {}
    clk_tck = os.sysconf("SC_CLK_TCK")
    proc_dir = pathlib.Path("/proc")
    if not proc_dir.exists():
        return out
    for entry in proc_dir.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat_text = (entry / "stat").read_text()
        except OSError:
            continue
        parsed = parse_proc_stat(stat_text, clk_tck)
        if parsed:
            parsed["pid"] = pid
            out[pid] = parsed
    return out


def sample_linux_pid(pid: int, proc_stat_row: dict[str, Any] | None) -> dict[str, Any]:
    base = pathlib.Path(f"/proc/{pid}")
    comm = proc_stat_row["comm"] if proc_stat_row else ""
    ppid = proc_stat_row["ppid"] if proc_stat_row else None
    cpu_sec = proc_stat_row["cpu_core_seconds"] if proc_stat_row else None

    rss_bytes = None
    pss_bytes = None
    swap_bytes = None
    anon_rss_bytes = None
    file_mapped_bytes = None
    pss_reason = None

    smaps_rollup = base / "smaps_rollup"
    try:
        rollup_data = parse_proc_smaps_rollup(smaps_rollup.read_text())
        rss_bytes = rollup_data["rss_bytes"]
        pss_bytes = rollup_data["pss_bytes"]
        swap_bytes = rollup_data["swap_bytes"]
        anon_rss_bytes = rollup_data["anon_rss_bytes"]
        file_mapped_bytes = rollup_data["file_mapped_bytes"]
        if pss_bytes is None:
            pss_reason = "Pss field missing in /proc/<pid>/smaps_rollup"
    except PermissionError:
        pss_reason = f"permission denied reading /proc/{pid}/smaps_rollup"
    except OSError as exc:
        pss_reason = f"failed reading /proc/{pid}/smaps_rollup: {exc}"

    try:
        status_data = parse_proc_status((base / "status").read_text())
        if rss_bytes is None:
            rss_bytes = status_data["rss_bytes"]
        if swap_bytes is None:
            swap_bytes = status_data["swap_bytes"]
        hwm_bytes = status_data["hwm_bytes"]
    except OSError:
        hwm_bytes = None

    write_bytes = None
    wchar_bytes = None
    io_reason = None
    try:
        io_data = parse_proc_io((base / "io").read_text())
        if "write_bytes" in io_data:
            write_bytes = io_data["write_bytes"]
        else:
            io_reason = f"write_bytes missing in /proc/{pid}/io"
        wchar_bytes = io_data.get("wchar")
    except PermissionError:
        io_reason = f"permission denied reading /proc/{pid}/io"
    except OSError as exc:
        io_reason = f"failed reading /proc/{pid}/io: {exc}"

    return {
        "pid": pid,
        "ppid": ppid,
        "comm": comm,
        "cpu_core_seconds": cpu_sec,
        "cpu_sampling_method": "/proc/<pid>/stat",
        "rss_bytes": rss_bytes,
        "hwm_bytes": hwm_bytes,
        "pss_bytes": pss_bytes,
        "pss_unavailable_reason": pss_reason,
        "swap_bytes": swap_bytes,
        "anon_rss_bytes": anon_rss_bytes,
        "file_mapped_bytes": file_mapped_bytes,
        "write_bytes_cumulative": write_bytes,
        "wchar_bytes_cumulative": wchar_bytes,
        "process_write_bytes_unavailable_reason": io_reason,
    }


def detect_cgroup_path(pids: set[int], explicit_path: str | None) -> pathlib.Path | None:
    if explicit_path:
        p = pathlib.Path(explicit_path)
        return p if p.exists() else None
    if platform.system() != "Linux":
        return None
    for pid in sorted(pids):
        cg_file = pathlib.Path(f"/proc/{pid}/cgroup")
        try:
            content = cg_file.read_text()
        except OSError:
            continue
        for line in content.splitlines():
            if line.startswith("0::"):
                rel = line[3:].strip()
                candidate = pathlib.Path("/sys/fs/cgroup") / rel.lstrip("/")
                if candidate.exists():
                    return candidate
    return None


def read_cgroup_metrics(cgroup_dir: pathlib.Path | None) -> dict[str, Any]:
    if platform.system() != "Linux":
        return {
            "path": None,
            "memory_current_bytes": None,
            "memory_peak_bytes": None,
            "memory_max_bytes": None,
            "memory_swap_current_bytes": None,
            "memory_swap_max_bytes": None,
            "oom_kill_count": None,
            "cpu_usage_usec": None,
            "unavailable_reason": f"{platform.system()} does not support Linux cgroup v2",
        }
    if cgroup_dir is None or not cgroup_dir.exists():
        return {
            "path": str(cgroup_dir) if cgroup_dir else None,
            "memory_current_bytes": None,
            "memory_peak_bytes": None,
            "memory_max_bytes": None,
            "memory_swap_current_bytes": None,
            "memory_swap_max_bytes": None,
            "oom_kill_count": None,
            "cpu_usage_usec": None,
            "unavailable_reason": "cgroup v2 directory not found for target PIDs",
        }

    def read_int(name: str) -> int | str | None:
        p = cgroup_dir / name
        if not p.exists():
            return None
        val = p.read_text().strip()
        if val == "max":
            return "max"
        try:
            return int(val)
        except ValueError:
            return None

    oom_kill = None
    events_file = cgroup_dir / "memory.events"
    if events_file.exists():
        for line in events_file.read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "oom_kill":
                try:
                    oom_kill = int(parts[1])
                except ValueError:
                    pass

    cpu_usage_usec = None
    cpu_stat = cgroup_dir / "cpu.stat"
    if cpu_stat.exists():
        for line in cpu_stat.read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "usage_usec":
                try:
                    cpu_usage_usec = int(parts[1])
                except ValueError:
                    pass

    return {
        "path": str(cgroup_dir),
        "memory_current_bytes": read_int("memory.current"),
        "memory_peak_bytes": read_int("memory.peak"),
        "memory_max_bytes": read_int("memory.max"),
        "memory_swap_current_bytes": read_int("memory.swap.current"),
        "memory_swap_max_bytes": read_int("memory.swap.max"),
        "oom_kill_count": oom_kill,
        "cpu_usage_usec": cpu_usage_usec,
        "unavailable_reason": None,
    }


def is_sqlite_file(path: pathlib.Path) -> bool:
    if path.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
        return True
    try:
        with path.open("rb") as f:
            return f.read(16) == SQLITE_HEADER
    except OSError:
        return False


def file_sizes(path: pathlib.Path) -> tuple[int, int | None]:
    st = path.stat()
    blocks = getattr(st, "st_blocks", None)
    return st.st_size, (blocks * 512 if blocks is not None else None)


def inspect_sqlite_db(db_path: pathlib.Path) -> dict[str, Any]:
    main_logical, main_alloc = file_sizes(db_path)
    wal_path = pathlib.Path(f"{db_path}-wal")
    shm_path = pathlib.Path(f"{db_path}-shm")

    wal_exists = wal_path.is_file()
    wal_logical, wal_alloc = file_sizes(wal_path) if wal_exists else (0, 0)
    shm_exists = shm_path.is_file()
    shm_logical, shm_alloc = file_sizes(shm_path) if shm_exists else (0, 0)

    page_count = None
    page_size = None
    freelist_count = None
    logical_pages_bytes = None
    dbstat_rows = None
    dbstat_error = None
    pragma_error = None

    for mode_suffix in ("mode=ro", "mode=ro&immutable=1"):
        try:
            conn = sqlite3.connect(f"file:{db_path}?{mode_suffix}", uri=True, timeout=0.5)
            try:
                page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
                page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
                freelist_count = int(conn.execute("PRAGMA freelist_count").fetchone()[0])
                logical_pages_bytes = page_count * page_size
                try:
                    rows = conn.execute(
                        "SELECT name, SUM(pgsize) AS bytes, COUNT(*) AS pages FROM dbstat GROUP BY name ORDER BY bytes DESC"
                    ).fetchall()
                    dbstat_rows = [
                        {"name": r[0], "bytes": int(r[1]), "pages": int(r[2])} for r in rows
                    ]
                except sqlite3.Error as exc:
                    dbstat_error = str(exc)
            finally:
                conn.close()
            pragma_error = None
            break
        except sqlite3.Error as exc:
            pragma_error = str(exc)

    return {
        "path": str(db_path),
        "main_logical_bytes": main_logical,
        "main_allocated_bytes": main_alloc,
        "wal_path": str(wal_path),
        "wal_exists": wal_exists,
        "wal_logical_bytes": wal_logical,
        "wal_allocated_bytes": wal_alloc,
        "shm_exists": shm_exists,
        "shm_logical_bytes": shm_logical,
        "shm_allocated_bytes": shm_alloc,
        "page_count": page_count,
        "page_size": page_size,
        "freelist_count": freelist_count,
        "logical_bytes_page_count_x_page_size": logical_pages_bytes,
        "dbstat": dbstat_rows,
        "dbstat_error": dbstat_error,
        "pragma_error": pragma_error,
    }


def snapshot_storage(storage_roots: list[str], explicit_dbs: list[str]) -> dict[str, Any]:
    files: dict[str, dict[str, Any]] = {}
    roots_summary: list[dict[str, Any]] = []
    discovered_dbs: list[pathlib.Path] = []
    seen_db_paths: set[str] = set()

    for db_str in explicit_dbs:
        p = pathlib.Path(db_str)
        if p.is_file():
            resolved = str(p.resolve())
            if resolved not in seen_db_paths:
                seen_db_paths.add(resolved)
                discovered_dbs.append(p)

    for root in storage_roots:
        root_path = pathlib.Path(root)
        root_logical = 0
        root_alloc = 0
        root_count = 0
        if root_path.exists():
            candidates = [root_path] if root_path.is_file() else list(root_path.rglob("*"))
            for p in candidates:
                if not p.is_file():
                    continue
                logical, alloc = file_sizes(p)
                files[str(p)] = {
                    "logical_bytes": logical,
                    "allocated_bytes": alloc,
                }
                root_logical += logical
                if alloc is not None:
                    root_alloc += alloc
                root_count += 1
                if not p.name.endswith(("-wal", "-shm", "-journal")) and is_sqlite_file(p):
                    resolved = str(p.resolve())
                    if resolved not in seen_db_paths:
                        seen_db_paths.add(resolved)
                        discovered_dbs.append(p)
        roots_summary.append(
            {
                "path": root,
                "exists": root_path.exists(),
                "total_logical_bytes": root_logical,
                "total_allocated_bytes": root_alloc if root_path.exists() else 0,
                "file_count": root_count,
            }
        )

    sqlite_dbs = [inspect_sqlite_db(p) for p in sorted(discovered_dbs)]
    return {
        "files": files,
        "storage_roots": roots_summary,
        "sqlite_databases": sqlite_dbs,
        "total_logical_bytes": sum(v["logical_bytes"] for v in files.values()),
        "total_allocated_bytes": sum(
            v["allocated_bytes"] for v in files.values() if v["allocated_bytes"] is not None
        ),
        "sqlite_main_actual_bytes": sum(
            d["main_allocated_bytes"] if d["main_allocated_bytes"] is not None else d["main_logical_bytes"]
            for d in sqlite_dbs
        ),
        "sqlite_main_logical_bytes": sum(d["main_logical_bytes"] for d in sqlite_dbs),
        "sqlite_wal_actual_bytes": sum(
            d["wal_allocated_bytes"] if d["wal_allocated_bytes"] is not None else d["wal_logical_bytes"]
            for d in sqlite_dbs
        ),
        "sqlite_wal_logical_bytes": sum(d["wal_logical_bytes"] for d in sqlite_dbs),
        "sqlite_logical_bytes": sum(
            d["logical_bytes_page_count_x_page_size"]
            for d in sqlite_dbs
            if d["logical_bytes_page_count_x_page_size"] is not None
        )
        if sqlite_dbs
        else None,
    }


def read_latencies_jsonl(path_str: str | None) -> list[float]:
    if not path_str:
        return []
    p = pathlib.Path(path_str)
    if not p.exists():
        return []
    vals: list[float] = []
    for line in p.read_text().splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            if "latency_ms" in obj:
                vals.append(float(obj["latency_ms"]))
        except (ValueError, KeyError, TypeError):
            continue
    return vals


def load_pid_args(pids: list[int], pid_files: list[str]) -> set[int]:
    result = set(pids)
    for pf in pid_files:
        p = pathlib.Path(pf)
        if not p.exists():
            continue
        for token in p.read_text().replace(",", " ").split():
            if token.isdigit():
                result.add(int(token))
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="Unified NetQmon benchmark metrics collector")
    ap.add_argument("--output", required=True, help="Output JSON file path")
    ap.add_argument("--storage-root", action="append", default=[], help="Directory or file to measure")
    ap.add_argument("--sqlite-db", action="append", default=[], help="Explicit SQLite DB path")
    ap.add_argument("--pid", type=int, action="append", default=[], help="Existing PID to monitor")
    ap.add_argument("--pid-file", action="append", default=[], help="File containing PIDs to monitor")
    ap.add_argument("--include-children", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--cgroup-path", help="Explicit Linux cgroup v2 directory path")
    ap.add_argument("--latencies-jsonl", help="JSONL file with {latency_ms} ingest records")
    ap.add_argument("--query-latencies-jsonl", help="JSONL file with {latency_ms} query records")
    ap.add_argument("--loadgen-json", help="Optional netqmon-loadgen --out JSON for ingest latencies/backlog")
    ap.add_argument("--deltas-count", type=int, help="Processed deltas for core-seconds/1M deltas")
    ap.add_argument("--sample-interval", type=float, default=0.2)
    ap.add_argument("--duration", type=float, help="Max sampling seconds when watching --pid")
    ap.add_argument("--stop-file", help="Stop sampling loop cleanly once this file exists")
    ap.add_argument("--label", help="Override environment label")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()

    if args.command and args.command[0] == "--":
        args.command = args.command[1:]

    is_linux = platform.system() == "Linux"
    started = time.time()
    mono_start = time.monotonic()

    before_snapshot = snapshot_storage(args.storage_root, args.sqlite_db)
    before_bytes = before_snapshot["total_logical_bytes"]

    proc: subprocess.Popen[bytes] | None = None
    wait4_rusage = None
    exit_code: int | None = None

    if args.command:
        proc = subprocess.Popen(args.command)
        root_pids = {proc.pid}
    else:
        root_pids = load_pid_args(args.pid, args.pid_file)

    per_process: dict[int, dict[str, Any]] = {}
    timeseries_samples: list[dict[str, Any]] = []
    detected_cgroup: pathlib.Path | None = detect_cgroup_path(root_pids, args.cgroup_path)
    peak_cgroup_mem: int | None = None
    last_cgroup_snapshot: dict[str, Any] | None = None
    stop_requested = False

    def handle_stop_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, handle_stop_signal)
    signal.signal(signal.SIGINT, handle_stop_signal)

    def record_sample() -> set[int]:
        nonlocal detected_cgroup, peak_cgroup_mem, last_cgroup_snapshot
        if not args.command and args.pid_file:
            root_pids.update(load_pid_args([], args.pid_file))

        if is_linux:
            all_procs = linux_list_pid_ppids()
        else:
            all_procs = list_all_ps_processes()

        target_pids = expand_pid_tree(root_pids, all_procs, args.include_children)
        if is_linux and detected_cgroup is None and target_pids:
            detected_cgroup = detect_cgroup_path(target_pids, args.cgroup_path)

        tick_rss = 0
        tick_pss = 0
        has_pss = False
        tick_cpu = 0.0
        alive_pids: set[int] = set()

        for pid in sorted(target_pids):
            if pid not in all_procs:
                continue
            alive_pids.add(pid)
            if is_linux:
                s = sample_linux_pid(pid, all_procs.get(pid))
            else:
                ps_row = all_procs[pid]
                s = {
                    "pid": pid,
                    "ppid": ps_row["ppid"],
                    "comm": ps_row["comm"],
                    "cpu_core_seconds": ps_row["cpu_core_seconds"],
                    "cpu_sampling_method": "ps_cputime",
                    "rss_bytes": ps_row["rss_bytes"],
                    "hwm_bytes": None,
                    "pss_bytes": None,
                    "pss_unavailable_reason": "macOS does not expose Linux PSS (/proc/<pid>/smaps_rollup unavailable)",
                    "swap_bytes": None,
                    "anon_rss_bytes": None,
                    "file_mapped_bytes": None,
                    "write_bytes_cumulative": None,
                    "wchar_bytes_cumulative": None,
                    "process_write_bytes_unavailable_reason": "macOS lacks /proc/<pid>/io",
                }

            entry = per_process.setdefault(
                pid,
                {
                    "pid": pid,
                    "ppid": s["ppid"],
                    "comm": s["comm"],
                    "cpu_sampling_method": s["cpu_sampling_method"],
                    "cpu_core_seconds": None,
                    "rss_bytes": None,
                    "peak_rss_bytes": None,
                    "pss_bytes": None,
                    "peak_pss_bytes": None,
                    "pss_unavailable_reason": s["pss_unavailable_reason"],
                    "swap_bytes": None,
                    "anon_rss_bytes": None,
                    "file_mapped_bytes": None,
                    "initial_write_bytes": s["write_bytes_cumulative"],
                    "last_write_bytes": s["write_bytes_cumulative"],
                    "process_write_bytes": None,
                    "process_write_bytes_unavailable_reason": s["process_write_bytes_unavailable_reason"],
                    "samples_count": 0,
                },
            )
            entry["samples_count"] += 1
            if s["comm"]:
                entry["comm"] = s["comm"]
            if s["cpu_core_seconds"] is not None:
                prev_cpu = entry["cpu_core_seconds"] or 0.0
                entry["cpu_core_seconds"] = max(prev_cpu, s["cpu_core_seconds"])
                tick_cpu += entry["cpu_core_seconds"]
            if s["rss_bytes"] is not None:
                entry["rss_bytes"] = s["rss_bytes"]
                entry["peak_rss_bytes"] = max(entry["peak_rss_bytes"] or 0, s["rss_bytes"])
                tick_rss += s["rss_bytes"]
            if s["hwm_bytes"] is not None:
                entry["peak_rss_bytes"] = max(entry["peak_rss_bytes"] or 0, s["hwm_bytes"])
            if s["pss_bytes"] is not None:
                entry["pss_bytes"] = s["pss_bytes"]
                entry["peak_pss_bytes"] = max(entry["peak_pss_bytes"] or 0, s["pss_bytes"])
                entry["pss_unavailable_reason"] = None
                tick_pss += s["pss_bytes"]
                has_pss = True
            for k in ("swap_bytes", "anon_rss_bytes", "file_mapped_bytes"):
                if s[k] is not None:
                    entry[k] = s[k]
            if s["write_bytes_cumulative"] is not None:
                if entry["initial_write_bytes"] is None:
                    entry["initial_write_bytes"] = s["write_bytes_cumulative"]
                entry["last_write_bytes"] = s["write_bytes_cumulative"]
                if args.command:
                    # Wrapped commands start at 0 cumulative bytes, so last_write_bytes is total written.
                    entry["process_write_bytes"] = s["write_bytes_cumulative"]
                else:
                    entry["process_write_bytes"] = max(
                        0, s["write_bytes_cumulative"] - entry["initial_write_bytes"]
                    )
                entry["process_write_bytes_unavailable_reason"] = None

        if alive_pids:
            cg_now = read_cgroup_metrics(detected_cgroup) if detected_cgroup else None
            if cg_now and cg_now.get("unavailable_reason") is None:
                last_cgroup_snapshot = cg_now
            cg_cur = cg_now.get("memory_current_bytes") if cg_now else None
            if isinstance(cg_cur, int):
                peak_cgroup_mem = max(peak_cgroup_mem or 0, cg_cur)
            timeseries_samples.append(
                {
                    "t_sec": round(time.monotonic() - mono_start, 3),
                    "active_pids": len(alive_pids),
                    "rss_bytes": tick_rss,
                    "pss_bytes": tick_pss if has_pss else None,
                    "cpu_core_seconds": round(tick_cpu, 6),
                    "cgroup_memory_current_bytes": cg_cur,
                }
            )
        return alive_pids

    if proc is not None:
        while True:
            record_sample()
            pid_done, status, rusage = os.wait4(proc.pid, os.WNOHANG)
            if pid_done == proc.pid:
                exit_code = os.waitstatus_to_exitcode(status)
                proc.returncode = exit_code
                wait4_rusage = rusage
                break
            if stop_requested or (args.stop_file and pathlib.Path(args.stop_file).exists()):
                break
            time.sleep(args.sample_interval)
    elif root_pids:
        while True:
            alive = record_sample()
            if not alive:
                break
            if stop_requested or (args.stop_file and pathlib.Path(args.stop_file).exists()):
                break
            if args.duration is not None and (time.monotonic() - mono_start) >= args.duration:
                break
            time.sleep(args.sample_interval)

    elapsed_seconds = time.monotonic() - mono_start
    after_snapshot = snapshot_storage(args.storage_root, args.sqlite_db)
    cgroup_final = read_cgroup_metrics(detected_cgroup)
    if cgroup_final.get("unavailable_reason") is not None and last_cgroup_snapshot is not None:
        cgroup_final = dict(last_cgroup_snapshot)
    if (
        isinstance(cgroup_final.get("memory_peak_bytes"), int)
        and isinstance(peak_cgroup_mem, int)
    ):
        cgroup_final["memory_peak_bytes"] = max(cgroup_final["memory_peak_bytes"], peak_cgroup_mem)
    elif cgroup_final.get("memory_peak_bytes") is None and peak_cgroup_mem is not None:
        cgroup_final["memory_peak_bytes"] = peak_cgroup_mem

    # Aggregate per-process metrics
    per_process_list = []
    for pid in sorted(per_process):
        item = dict(per_process[pid])
        item.pop("initial_write_bytes", None)
        item.pop("last_write_bytes", None)
        per_process_list.append(item)

    sampled_cpu_total = sum(
        p["cpu_core_seconds"] for p in per_process_list if p["cpu_core_seconds"] is not None
    )
    has_sampled_cpu = any(p["cpu_core_seconds"] is not None for p in per_process_list)

    cpu_core_seconds: float | None
    cpu_method: str
    if wait4_rusage is not None:
        wait4_cpu = float(wait4_rusage.ru_utime + wait4_rusage.ru_stime)
        if has_sampled_cpu:
            cpu_core_seconds = max(wait4_cpu, sampled_cpu_total)
            cpu_method = (
                "os.wait4+/proc/<pid>/stat" if is_linux else "os.wait4+ps_cputime"
            )
        else:
            cpu_core_seconds = wait4_cpu
            cpu_method = "os.wait4"
        if proc is not None and proc.pid in per_process and per_process[proc.pid]["cpu_core_seconds"] is None:
            for item in per_process_list:
                if item["pid"] == proc.pid:
                    item["cpu_core_seconds"] = wait4_cpu
                    item["cpu_sampling_method"] = "os.wait4"
    elif has_sampled_cpu:
        cpu_core_seconds = sampled_cpu_total
        cpu_method = "/proc/<pid>/stat" if is_linux else "ps_cputime"
    else:
        cpu_core_seconds = None
        cpu_method = "none"

    if wait4_rusage is not None:
        rusage_rss = wait4_rusage.ru_maxrss * (1 if platform.system() == "Darwin" else 1024)
        if proc is not None:
            for item in per_process_list:
                if item["pid"] == proc.pid:
                    item["peak_rss_bytes"] = max(item["peak_rss_bytes"] or 0, rusage_rss)
                    if item["rss_bytes"] is None:
                        item["rss_bytes"] = rusage_rss
    else:
        rusage_rss = None

    peak_sampled_rss = max((s["rss_bytes"] for s in timeseries_samples), default=None)
    if rusage_rss is not None:
        peak_sampled_rss = max(peak_sampled_rss or 0, rusage_rss)

    pss_values = [p["peak_pss_bytes"] for p in per_process_list if p["peak_pss_bytes"] is not None]
    pss_bytes = sum(p["pss_bytes"] for p in per_process_list if p["pss_bytes"] is not None) if any(
        p["pss_bytes"] is not None for p in per_process_list
    ) else None
    peak_pss_bytes = sum(pss_values) if pss_values else None
    pss_reason = None
    if peak_pss_bytes is None:
        reasons = [p["pss_unavailable_reason"] for p in per_process_list if p["pss_unavailable_reason"]]
        pss_reason = reasons[0] if reasons else (
            "macOS does not expose Linux PSS (/proc/<pid>/smaps_rollup unavailable)"
            if not is_linux
            else "no PSS samples captured"
        )

    write_values = [p["process_write_bytes"] for p in per_process_list if p["process_write_bytes"] is not None]
    process_write_bytes = sum(write_values) if write_values else None
    write_reason = None
    if process_write_bytes is None:
        reasons = [
            p["process_write_bytes_unavailable_reason"]
            for p in per_process_list
            if p["process_write_bytes_unavailable_reason"]
        ]
        write_reason = reasons[0] if reasons else (
            "macOS lacks /proc/<pid>/io" if not is_linux else "no /proc/<pid>/io samples captured"
        )

    ingest_lats = read_latencies_jsonl(args.latencies_jsonl)
    query_lats = read_latencies_jsonl(args.query_latencies_jsonl)
    ingest_summary = {
        "count": len(ingest_lats),
        "p50": percentile(ingest_lats, 0.50),
        "p95": percentile(ingest_lats, 0.95),
        "p99": percentile(ingest_lats, 0.99),
    }
    backlog_val = None
    deltas_count = args.deltas_count
    if args.loadgen_json and pathlib.Path(args.loadgen_json).exists():
        try:
            lg = json.loads(pathlib.Path(args.loadgen_json).read_text())
            if ingest_summary["count"] == 0:
                ingest_summary = {
                    "count": lg.get("deltas_sent", 0),
                    "p50": lg.get("latency_p50_ms"),
                    "p95": lg.get("latency_p95_ms"),
                    "p99": lg.get("latency_p99_ms"),
                }
            if backlog_val is None:
                backlog_val = lg.get("backlog")
            if deltas_count is None and isinstance(lg.get("deltas_sent"), int):
                deltas_count = lg["deltas_sent"]
        except (OSError, ValueError, TypeError):
            pass

    cpu_per_million_deltas = None
    if cpu_core_seconds is not None and deltas_count and deltas_count > 0:
        cpu_per_million_deltas = cpu_core_seconds / (deltas_count / 1_000_000.0)

    label = args.label or default_label(cgroup_final)
    first_dbstat = (
        after_snapshot["sqlite_databases"][0]["dbstat"]
        if after_snapshot["sqlite_databases"]
        else None
    )

    result = {
        "label": label,
        "environment": {
            "os": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "hostname": platform.node(),
            "cpu_count": os.cpu_count(),
            "is_official_contract_env": bool(
                is_linux
                and cgroup_final.get("memory_max_bytes") == 1024 * 1024 * 1024
                and not label.startswith("non-official")
            ),
        },
        "sampling": {
            "interval_seconds": args.sample_interval,
            "cpu_sampling_method": cpu_method,
            "memory_sampling_method": "/proc/<pid>/smaps_rollup+status" if is_linux else "ps_rss+os.wait4",
            "io_sampling_method": "/proc/<pid>/io" if is_linux else "unavailable_on_macos",
            "cgroup_sampling_method": "cgroup_v2" if is_linux else "unavailable_on_macos",
            "target_pids": sorted(per_process.keys()) if per_process else sorted(root_pids),
        },
        "command": args.command,
        "exit_code": exit_code,
        "elapsed_seconds": elapsed_seconds,
        "observed_at_unix": started,
        "cpu_core_seconds": cpu_core_seconds,
        "cpu_core_seconds_per_million_deltas": cpu_per_million_deltas,
        "peak_sampled_rss_bytes": peak_sampled_rss,
        "rss_bytes": sum(p["rss_bytes"] for p in per_process_list if p["rss_bytes"] is not None)
        if any(p["rss_bytes"] is not None for p in per_process_list)
        else None,
        "pss_bytes": pss_bytes,
        "peak_pss_bytes": peak_pss_bytes,
        "pss_unavailable_reason": pss_reason,
        "process_write_bytes": process_write_bytes,
        "process_write_bytes_unavailable_reason": write_reason,
        "cgroup_memory_bytes": cgroup_final.get("memory_current_bytes"),
        "cgroup_memory_current_bytes": cgroup_final.get("memory_current_bytes"),
        "cgroup_memory_peak_bytes": cgroup_final.get("memory_peak_bytes"),
        "cgroup_swap_bytes": cgroup_final.get("memory_swap_current_bytes"),
        "cgroup_oom_events": cgroup_final.get("oom_kill_count"),
        "cgroup": cgroup_final,
        "per_process": per_process_list,
        "process_samples": timeseries_samples,
        "ingest_latency_ms": ingest_summary,
        "query_latency_ms": {
            "count": len(query_lats),
            "p50": percentile(query_lats, 0.50),
            "p95": percentile(query_lats, 0.95),
            "p99": percentile(query_lats, 0.99),
        },
        "backlog": backlog_val,
        "disk": {
            "storage_roots": after_snapshot["storage_roots"],
            "sqlite_databases": after_snapshot["sqlite_databases"],
            "total_logical_bytes": after_snapshot["total_logical_bytes"],
            "total_allocated_bytes": after_snapshot["total_allocated_bytes"],
            "sqlite_main_actual_bytes": after_snapshot["sqlite_main_actual_bytes"],
            "sqlite_main_logical_bytes": after_snapshot["sqlite_main_logical_bytes"],
            "sqlite_wal_actual_bytes": after_snapshot["sqlite_wal_actual_bytes"],
            "sqlite_wal_logical_bytes": after_snapshot["sqlite_wal_logical_bytes"],
            "sqlite_logical_bytes": after_snapshot["sqlite_logical_bytes"],
        },
        "storage_files": after_snapshot["files"],
        "storage_before_bytes": before_bytes,
        "storage_after_bytes": after_snapshot["total_logical_bytes"],
        "dbstat": first_dbstat,
    }

    out_path = pathlib.Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
    return exit_code or 0


if __name__ == "__main__":
    sys.exit(main())

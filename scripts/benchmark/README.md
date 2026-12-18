# Synthetic benchmark & metrics collection

This directory contains benchmark dataset generation, unified process/storage metrics collection, and baseline execution scripts.

- `synthetic_dataset.py`: deterministic, payload-free 20-device / 100,000-session CSV generator.
- `collect_metrics.py`: unified machine-readable JSON collector supporting wrapped commands or `--pid` / `--pid-file` process trees:
  - Per-process & total CPU core-seconds (`os.wait4` + `ps` on macOS, `/proc/<pid>/stat` + `os.wait4` on Linux), with explicit `cpu_sampling_method`
  - RSS & PSS (`ps`/rusage on macOS with explicit `null` + reason for PSS; `/proc/<pid>/smaps_rollup` on Linux)
  - Process write bytes (`/proc/<pid>/io` on Linux; explicit `null` + reason on macOS)
  - Disk usage: SQLite main DB & WAL actual/logical bytes, `page_count * page_size` logical bytes, `dbstat` breakdown, and total `--storage-root` directory usage
  - Linux cgroup v2 memory/swap/oom metrics (`null` + reason on macOS)
- `linux_baseline.sh`: Linux x86_64 baseline runner (validated on Debian 12) wrapped in `systemd-run -p CPUQuota=200% -p MemoryMax=1G -p MemorySwapMax=0`, guarded by `flock` and `uptime` load check. An earlier name of this script referenced one internal test host; any older note pointing at a differently named `*_baseline.sh` in this directory describes the same runner.
- `client_detail_load.sh`: Linux client detail concurrency probe that seeds synthetic sessions, triggers retention to cold Parquet archives, and measures endpoint latencies during concurrent ingest.
- `accuracy_report.py`: scores a run against a labelled session set (unknown rate, top-1 accuracy, per-session diff) and supports a negative-control mode for the recognition audit.

Run three independent sequential repetitions for synthetic dataset validation:

```sh
mkdir -p /tmp/netqmon-bench
for n in 1 2 3; do
  python3 scripts/benchmark/synthetic_dataset.py --seed 20261129 --sessions 100000 --devices 20 --output /tmp/netqmon-bench/small-$n.csv
done
```

Metrics wrapper examples:

```sh
python3 scripts/benchmark/collect_metrics.py --output result.json --storage-root /path/to/controller/data -- command arg...
python3 scripts/benchmark/collect_metrics.py --output result.json --storage-root /path/to/controller/data --pid 1234 --duration 60
```

Use only one benchmark process at a time. macOS measurements are labeled `non-official: macOS <arch>, no cgroup limit` and cannot satisfy the Linux 2 CPU / 1 GiB contract.

### Benchmark host and throughput

Reserve the benchmark host for one run at a time and use the same shared lock
path for every run. The Debian runner acquires `flock`, checks the host load,
and applies the CPU and memory limits with `systemd-run`. For throughput,
run three independent sequential repetitions with the same input and limits,
a fresh data directory each time, and report the median of the three throughput
measurements from `loadgen.json`.

```sh
for n in 1 2 3; do
  bash scripts/benchmark/linux_baseline.sh \
    --input /tmp/netqmon-bench/small-1.csv --mode saturate \
    --output-dir "/tmp/netqmon-bench/throughput-$n"
done
```

The runner uses the collector, load generator, and classifier binaries. Use the
`--collector-bin`, `--loadgen-bin`, and `--classifier-mgr-bin` flags to
select explicit builds. Each output directory includes the metrics, replay
report, logs, and run metadata.

### Controller replay performance (GitHub Actions)

`.github/workflows/performance.yml` runs the 200k-session controller replay in
GitHub Actions (weekly, on perf-relevant pull requests, and on manual dispatch).
The job builds release binaries, runs the replay under a 2048 MiB memory /
200% CPU cgroup scope when `systemd-run --user --scope` is available (the
headroom keeps the 200k-session replay from clamping at the limit), samples six
internal query endpoints during ingest and idle phases (idle probes are paced
at 5/s), and publishes:

- the Markdown comparison and per-endpoint p95/max table to the workflow run
  **Summary** and its `controller-performance-<run_id>` artifact;
- `latest.json`, `latest.md` and timestamped `history/*.json` entries on the
  `benchmark-results` branch; each run compares against the previous
  `latest.json` on that branch.

Run the same benchmark locally on Linux with prebuilt binaries:

```sh
python3 scripts/benchmark/controller_perf.py --output-dir /tmp/netqmon-perf
python3 scripts/benchmark/controller_perf_report.py \
  --current /tmp/netqmon-perf/summary.json --output /tmp/netqmon-perf/summary.md
```

`controller_perf.py` synthesizes a deterministic 200k-session CSV with domains
spread evenly over 20 hours (`--sessions`, `--devices`, `--seed`,
`--span-hours`) with 1-second sessions ending 38 hours ago
(`--dataset-age-hours`, `--session-duration-ms`), so events use the hourly
archive tier, stay inside the 7-day session-detail retention and avoid minute
partition counts exceeding the query scan-part budget. It starts
mock-classifierd and the collector, runs saturating loadgen batches
(`--flow-batch 128 --concurrency 2`), and writes raw `queries.jsonl`,
`cgroup.csv`, `collector.log`, `loadgen.json`, `summary.json` and optional
Markdown comparison. Query probes retry once on transient 5xx or connection
errors; replay errors, rejected rows, non-204 responses or persistent query
errors make the command exit non-zero. The report script can be checked with
`python3 -m unittest scripts/benchmark/test_controller_perf_report.py`.

### Metrics collector tests

`test_collect_metrics.py` exercises process and SQLite metric parsing and
runs local smoke tests with temporary processes and databases. It requires
Python 3 and no benchmark input.

```sh
python3 scripts/benchmark/test_collect_metrics.py
```

### Labeled replay scoring

`accuracy_report.py` takes a label CSV with `session_id`, `client_ip`,
`client_port`, and `expected_application_id` and reads the collector's
paginated `/internal/flows` endpoint. It reports top-1 accuracy, unknown and
missing flows, and confusions. Use `--compare` with the first JSON report
to compare predictions from a second replay of the same input.

The loadgen from this branch supports the optional trailing `domain` column
introduced in `e09bc5a`. Use that revision or a compatible later loadgen for
domain-bearing replay CSVs. The synthetic generator in this directory generates
unlabeled input. To generate a matching labeled input and sidecar, use
`synthetic_dataset.py` from `e09bc5a` with PyYAML and the application rules
that match the classifier package.

```sh
python3 /path/to/e09bc5a/scripts/benchmark/synthetic_dataset.py \
  --sessions 2000 --domain-count 20 \
  --anchor-ms "$(python3 -c 'import time; print(int(time.time()) // 3600 * 3600000)')" \
  --recent-only --rules-dir /path/to/rules/applications \
  --output /tmp/replay.csv --labels /tmp/replay-labels.csv
netqmon-loadgen 127.0.0.1:18090 "$ENROLLMENT_TOKEN" --scenario replay \
  --input /tmp/replay.csv --out /tmp/replay-ingest.json
python3 scripts/benchmark/accuracy_report.py --labels /tmp/replay-labels.csv \
  --collector http://127.0.0.1:18091 --output /tmp/accuracy.json
```

Start each replay with a fresh collector data directory and the classifier
configured. Keep the CSV in its original order so replay client tuples match
the labels, and check the accepted session count before scoring.

### Client detail concurrency probe

`client_detail_load.sh` targets an isolated Linux host and benchmarks client
detail query latency while concurrent ingest runs. By default it queries:

- `/internal/clients/{id}`
- `/internal/clients/{id}/traffic?limit=100&from=...&to=...`
- `/internal/clients/{id}/applications?limit=100&scope=all&from=...&to=...`
- `/internal/clients/{id}/domains?limit=100&scope=all&from=...&to=...`
- `/internal/clients/{id}/destinations?limit=100&scope=all&from=...&to=...`
- `/internal/clients/{id}/flows?limit=100&scope=all&from=...&to=...`
- `/internal/clients/{id}/associations/v2?limit=100&scope=all&from=...&to=...`
- `/internal/clients/{id}/flows/v2?limit=100&scope=all&from=...&to=...`

Use `--include-behaviors` to also probe `/internal/clients/{id}/behaviors`
(disabled by default so clean `main` baseline runs incur zero 404s). Use
repeatable `--collector-env KEY=VAL` arguments to pass environment overrides
(such as behavior feature toggles) directly to `netqmon-collector` during A/B
comparisons. `summary.json` records `"include_behaviors"` and per-endpoint
`"p50_ms"`, `"p95_ms"`, `"p99_ms"`, `"max_ms"`, `"non_2xx"`, and
`"status_counts"`.

For A/B comparisons against a clean `main` baseline (without `--include-behaviors`)
and same-commit `off` vs `on` runs on a feature branch (with `--include-behaviors`):

```sh
# Feature off vs feature on at the same commit (replace <FEATURE_ENV> with the active toggle):
bash scripts/benchmark/client_detail_load.sh ... \
  --include-behaviors --collector-env <FEATURE_ENV>=false
bash scripts/benchmark/client_detail_load.sh ... \
  --include-behaviors --collector-env <FEATURE_ENV>=true
```

# Virtual-time memory simulator (`netqmon-memsim`)

`netqmon-memsim` drives the local `TrafficEngine` directly with a synthetic or
CSV-replay workload and an explicit virtual clock. It is intended for fast
memory regression checks: no real HTTP listener or real-time sleep is involved;
protocol encode/decode, auth hashing, a local mock classifierd IPC socket, and
the real bounded Collector caches are exercised in-process.

## Build and run

Use the `memory-sim` collector feature. It skips OS `fsync` barriers in the
storage crate so a simulated day does not pay per-tick disk latency; never ship a
container or release binary built with this feature.

```sh
cargo build --release -p netqmon-collector \
  --features memory-sim --bin netqmon-memsim

./target/release/netqmon-memsim \
  --days 1 --flows-per-minute 30 --clients 5 --domains 100 \
  --maintenance-every-ticks 5 --checkpoint-interval-ms 3600000 \
  --idle-ticks 5 --out /tmp/memsim-day1.json
```

On Linux, prefer a fresh directory on tmpfs for `--dir` when running a larger
matrix. Use `--keep-dir` to retain the generated state for inspection.

## What it simulates

- One synthetic gateway/boot and a configurable number of clients.
- `--flows-per-minute` new flow sessions per virtual minute. Every flow has
  deterministic 32-hex `policy_flow_id`s (`--policy-flow-ids true`, matching the
  Agent's uniqueness domain) so the PolicyFlow dictionary/reference path is
  exercised; use `--policy-flow-ids false` as a control.
- Flow sessions carry DNS/domain attribution, application/category/organization
  dictionaries, evidence JSON, device observations (hourly) and byte/packet
  counters.
- Every virtual minute: ingest; every `--maintenance-every-ticks`:
  `maintain_retention_with_deferred_reclaim`; every
  `--compaction-every-ticks`: traffic/contrib/session compaction.
  `--compaction-trigger-parts N` (default 512) also runs compaction early when
  any archive manifest exceeds N parts, matching the Collector safety trigger;
  set it to `0` for an explicit no-compaction control run.
- `--checkpoint-interval-ms` controls projection-checkpoint frequency. The
  simulator defaults to hourly (3,600,000 ms) for speed; pass `0` to reproduce
  the production every-tick checkpoint. Layout, rotation, and pending-retention
  recovery events still checkpoint immediately; the interval defers ordinary
  maintenance ticks, including retention-watermark updates.
- `--policy-prune-interval-ms` controls how often unreferenced PolicyFlow IDs
  are pruned. `0` is the production every-maintenance-tick behavior; pruning
  uses incremental hot/cold reference tracking, so tick cost tracks released
  references rather than all retained data.
- `--input-csv FILE` replays a `netqmon-loadgen` replay CSV (12 or 13
  columns, optional trailing `domain`) once into the engine, then runs
  `--days` virtual days of maintenance/retention. Replay uses
  `max(last_ms)+60s` as virtual now unless `--base-ms` is given; `--flow-batch`
  controls replay batch size (default 500). The report includes `replay_phase`.
- `--query-every-ticks N` injects a query every N virtual ticks (using the
  24h-default `--query-window-hours` window) and reports `query_ms`.
  `--query-kind all|rollup|flows|applications` selects the path; `all` cycles
  through rollup Total/ApplicationProtocol, `TrafficEngine::session_page`
  (`/internal/flows` path), `application_organizations` +
  `application_client_counts` (`/internal/applications` path), and
  `insight_window` (`/internal/insights` path).
- `--collector-caches true|false` (default true) drives the real Collector cache
  implementations with the same batches: `FlowContextCache`, `DnsDomainCache`,
  `ClassificationCache`, `DestinationEvidenceCache` and the bounded DPI
  result cache; their entries/estimated bytes and classifier IPC call/error
  counts are reported under `collector_caches`. Set it to false to skip the
  caches (and the mock classifier socket).
- `--protocol-roundtrip true|false` (default true) encodes each batch with
  `netqmon_protocol::encode_telemetry_batch` (including zstd threshold logic)
  and decodes it with `decode_telemetry_batch`, exercising protobuf codec
  allocations; `--auth-roundtrip` verifies the synthetic Bearer header through
  the Collector's token-hash helper. This covers the decode/auth stages, not a
  real Axum TCP listener or a real classifierd/DPI worker thread.
- `--alloc-sample-mb N` enables sampled allocation-call-site profiling
  (`std::backtrace` sampling every N MiB of sampled allocations) and writes the
  top sites to `allocation_profile`; keep it off for normal timing runs.
- `--idle-ticks` runs maintenance/compaction with no new flows after the last
  simulated day; this is the quickest leak/allocator-retention check.
- `--retention-days`, `--minute-days`, `--hour-days`, `--day-days` configure
  the retention policy.

## Output

The JSON report contains:

- `start_memory`, `end_memory`, `rss_delta_bytes`, `total_elapsed_sec`;
- per-day snapshots with RSS/VmHWM/PSS/anon/file (Linux; macOS reports RSS only),
  `day_rss_delta_bytes`, `phase_deltas_bytes`, and engine composition:
  dictionary raw/estimated bytes, PolicyFlow count, tombstones, insight rows/bytes,
  hot session/contribution bytes, cold session rows/parts, aggregate facts,
  cache entries/bytes, and disk archive bytes;
- `memory_breakdown`: summary container counts (dest metadata capped entries,
  device traffic timestamps, app classification, app clients), session/contrib
  manifest entries/dict-ref IDs and traffic manifest entries;
- `known_logical_bytes_estimate` and `unaccounted_rss_bytes` so growth in
  unlogged structures or allocator fragmentation stands out;
- phase timing (`ingest_ms`, `maintenance_ms`, `compaction_ms`) in the stderr/stdout
  hourly progress line.

## Profile matrix

`scripts/benchmark/memsim_matrix.py` runs `light` / `home` / `office` profiles
over the requested horizons, writes each report plus `summary.json` and
`summary.md`, and supports baseline comparison:

```sh
python3 scripts/benchmark/memsim_matrix.py \
  --binary ./target/release/netqmon-memsim \
  --profiles light --days 1 \
  --out-dir /tmp/netqmon-memsim-matrix

# bounded-volume 30d run with a smaller per-minute rate
python3 scripts/benchmark/memsim_matrix.py \
  --profiles home --days 1,7,30 --rate-scale 0.25 \
  --out-dir /tmp/netqmon-memsim-home
```

The script sets `MIMALLOC_ALLOW_THP=0` and `MIMALLOC_PURGE_DELAY=100` by
default to match the container entrypoint and uses coarser
maintenance/compaction cadences for 7d/30d; pass the `--maintenance-every-ticks`,
`--compaction-every-ticks`, `--checkpoint-interval-ms` flags explicitly to
override.

## Current prototype notes

- `maintenance_every_ticks` defaults to 5 and checkpointing to hourly so a
  single day at low load finishes in seconds. For strict production-tick
  fidelity use `--maintenance-every-ticks 1 --checkpoint-interval-ms 0`; expect
  longer runs because maintenance and compaction still scan retained session
  and manifest state every tick.
- `netqmon-loadgen` and `pcap-feeder` currently send empty `policy_flow_id`
  fields, so this simulator generates them itself.
- `--dir` safety: the simulator writes a `.netqmon-memsim-owned` marker and
  refuses to erase a non-empty directory that lacks it. Without `--keep-dir`, a
  marked directory is removed after the run; with `--keep-dir`, the data
  directory is preserved and `memsim_matrix.py` gives it a unique suffix.
- `memory-sim` disables fsync barriers in `netqmon-storage`. Do not enable this
  feature in production builds; the storage engine logs a warning and the
  collector binary logs a startup warning when it is compiled in. The collector
  `main.rs` binary remains runnable only as a warning path for `--all-features`
  CI builds, while `netqmon-memsim` declares `required-features = ["memory-sim"]`.
- The first prototype covers the storage engine path. Collector-only caches
  (`FlowContextCache`, DPI/classification/DNS caches) and query injection are
  not yet included; they should be added in the next pass once the engine probe
  is validated against production curves.

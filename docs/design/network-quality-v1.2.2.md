# Network Quality — Architecture

Network quality adds a local-only observation path for per-gateway and per-client
DNS, TCP handshake, interface and active-probe health, plus optional Pro-gated
deep client/application detail, retransmission estimates and congestion events.
Quality is independent of traffic accounting and policy enforcement.

Companion documents: [operations and API](../network-quality.md),
[decision note](../../.agents/notes/proposed/network-quality.md),
[testing](../testing.md).

## 1. Scope and non-goals

- **No changes to existing contracts**: telemetry protobuf (`TelemetryBatch` /
  `FlowDelta`), policy JSON/WebSocket (`POLICY_WIRE_VERSION = 1`), traffic
  journal/Parquet formats, SQLite control-plane migrations and ClickHouse tables
  remain untouched.
- **Local-only, zero payload retention**: no packet payloads are persisted and
  no quality data is uploaded to any cloud endpoint.
- **Fault isolation**: quality never becomes a dependency for forwarding,
  traffic accounting or policy enforcement; unsupported platforms or storage
  pressure degrade quality only.

## 2. System architecture

```
Agent gateway (Linux TC/eBPF)                     Collector (Local or ClickHouse)
┌──────────────────────────────────────┐          ┌─────────────────────────────────────┐
│ passive quality observation          │          │ POST /v1/ingest/quality             │
│ active probes (explicit opt-in)      │─quality─▶│  bounded protobuf per stream        │
│ local limits/locks + effective cfg   │ protobuf │  stream/sequence dedup + ACK        │
│ never runs local application analysis│          │  ▼ commit then ACK                  │
│ POST /v1/agent/quality/config/sync   │◀─desired─│ QualityService (single writer)      │
│  (desired / effective / ACK)         │          │  quality.sqlite3 (256 MiB budget)   │
└──────────────────────────────────────┘          │  retention, budget, pressure        │
                                                  │  optional Pro local analysis        │
                                                  │  ▼ local quality read API / UI      │
                                                  └─────────────────────────────────────┘
```

- **Agent** (`bpf/include/netqmon_quality.h`, `crates/agent/src/quality*`):
  samples passive TCP/DNS/interface evidence in isolated TC stages and runs
  rate-limited active probes only for explicitly confirmed targets. Never
  invokes the classifier.
- **Collector** (`crates/collector/src/quality/*`): authenticates agent ingest
  and config sync on port `8090`, owns the single-writer `quality.sqlite3`,
  evaluates Pro license/grants locally, invokes local `classifierd` IPC only for
  congestion diagnosis, and serves loopback internal APIs on `8091`.
- **Controller UI** (`apps/controller-ui/components/dashboard/quality/*`):
  session-authenticated on port `3000` (`/api/quality/*`), proxying to the
  loopback quality service.

## 3. Protocol, stream identity and config sync

- **Ingest (`POST /v1/ingest/quality`, protocol v2)**: bounded protobuf
  (`crates/protocol/proto/netqmon/v1/quality.proto`, 128 KiB wire / 512 KiB
  decoded / ≤512 observations, 10 req/s admission).
- **Stream identity**: `gateway_id + quality_stream_id + sequence` with a random
  128-bit `quality_stream_id` per session and monotonic `sequence >= 1` (never
  `boot_id`, never traffic `policy_flow_id`). Commit-then-ACK is atomic:
  same-digest retries are idempotent, differing digests return `409`, and
  receipts are retained for 1 day alongside a durable high-water mark.
- **Config sync (`POST /v1/agent/quality/config/sync`)**: reconciles Collector
  `desired` settings against Agent `effective` state, capabilities, local hard
  limits and `locked_fields`. Local locks and `remote_config_enabled = false`
  always win. Presets are drafts until explicitly confirmed (`enabled &&
  confirmed`).
- **Tiers and Pro grants**: basic passive observation is default-on on supported
  Linux agents; active probes and Pro depth (deep client/application detail,
  retransmission estimates, congestion events) are opt-in. Collector issues
  short-lived per-stream feature grants (≤5 min TTL, bounded clock/renewal
  window skew) tied to the active Pro license generation and gateway credential;
  revocation or credential rotation invalidates grants immediately.

## 4. Storage (`quality.sqlite3`)

Local and ClickHouse deployments share the same independent SQLite store
(`NETQMON_QUALITY_DB_PATH`, schema v2 in `migrations/quality/001.sql`, 4 KiB
pages, `auto_vacuum=INCREMENTAL`, WAL, mode `0600`).

- **Concurrency**: one writer serializes ingest, config and 30 s maintenance;
  read queries use up to six independent read-only connections (`query_only=ON`,
  2 s progress handler, 5 s HTTP timeout).
- **Retention**: target/gateway/interface `10s×1d`, `1m×7d`, `15m×30d`,
  `1h×90d`; client/application detail `1m×1d`, `15m×7d`, `1h×30d`; receipts
  `1d`; pending attribution/flow links bounded to 16,384 rows / 8 MiB with
  oldest-first eviction when full and 6 h expiry.
- **Global 256 MiB budget (DB + WAL + SHM)**:
  - **192 MiB**: evict ≤500 expired/detail rows per ≤20 ms pass +
    `incremental_vacuum(256)` + `PASSIVE` checkpoint (detail TTL cut to 1/4).
  - **232 MiB**: stop new detail projections, halve summary TTL, attempt
    `RESTART` checkpoint (skip page rewrites if a pinned reader blocks it).
  - **248 MiB**: reject non-health metrics with `503 storage_pressure`
    (`Retry-After: 30`); keep a control reserve up to **252 MiB** for
    health-only batches and config sync.
  - **256 MiB**: global hard ceiling.
- **Online backup**: `netqmon-collector quality-backup SOURCE DESTINATION`
  (SQLite backup API to temp file, `PRAGMA quick_check`, fsync, no-clobber
  `0600` publish; no HTTP backup endpoint).

## 5. Observation, attribution and degradation

- **Passive observation**: BPF stages (`quality_prepare` / `quality_dispatch`)
  record TCP handshake/RST/retransmission and DNS timing into a 256 KiB ring
  buffer and bounded maps. `netlink` sampling (5–60 s) collects link counters
  and non-`noqueue` qdisc gauges/deltas (delegating to lower/bridge slaves when
  needed). Adaptive sampling responds to PSI, ring drops and queue pressure and
  reports explicit coverage/drop reasons.
- **Attribution boundary**: quality keeps an independent `quality_flow_id` and
  never guesses client or application identity; insufficient or ambiguous
  evidence stays explicitly `unattributed`. Late attribution updates coalesce
  through a bounded handoff into `quality_attribution_pending`.
- **Platform degradation**: if passive BPF loading fails, the Agent retries the
  normal dataplane and reports `passive_unavailable`. Retransmission requires
  both software and hardware flow offload confirmed disabled.

## 6. Resource budgets: Agent and Collector

Design gates versus a quality-disabled v1.2.1 baseline on isolated Linux:

- **Agent**: RSS + BPF memlock increment `≤ +8 MiB`, single-core CPU
  `≤ +2 pp`, static ELF increment `≤ +1.5 MiB` (no UDP loss).
- **Collector**: RSS increment `≤ +32 MiB`, with no regression in traffic
  telemetry ACK latency, policy sync or cumulative traffic totals.

## 7. Verification

Executable checks and integration harnesses are documented in
[testing.md](../testing.md) and invoked via `make check-changed` /
`make check-full`:

- Protocol, storage, fanout and WAL pressure tests:
  `cargo test --locked -p netqmon-protocol --test quality`,
  `cargo test --locked -p netqmon-storage --test quality --test quality_fanout`,
  `cargo test --locked -p netqmon-collector quality::tests`.
- Integration and benchmark harnesses: `tests/checks/test_quality_golden.py`,
  `tests/integration/{quality_agent_e2e,quality_upgrade,quality_concurrent,quality_resources,quality_soak}.py`,
  `scripts/benchmark/{quality_sqlite,quality_elf.py}`.

# Data path: ingest, storage, classification, and UI

## Scope and evidence

This is a source-level audit of the controller data path at commit `d85d088` (covering the journal/Parquet local storage engine, `c6b6c85` cold/hot storage, and `0f24aaf` memory bounds; DuckDB was removed before 1.2.0), with network-quality extensions (see [network-quality.md](../network-quality.md) and [design notes](../design/network-quality-v1.2.2.md)). It is not a deployment specification; behavior not visible in these crates is marked unknown.

## Runtime flow

Collector authenticates the gateway request, decodes the bounded protocol body and validates the batch (PROTOCOL_VERSION = 1). Collector resolves
DNS history, runs device/DPI/signature classification, merges attribution by
dimension, and persists traffic/session facts through `storage`. Realtime/UI
handlers read the same storage projections and publish snapshots/SSE; the UI is
therefore a consumer, not a second aggregation authority. Late classification
is represented as signed correction legs and can update existing facts.

The local backend is the default (`NETQMON_STORAGE_BACKEND=local`); ClickHouse is
an explicit alternative. Storage maintains hot session state, cold archive and
columnar facts, plus bounded checkpoints/manifests. Dedup checkpoints are a
separate concern from traffic retention and must be published at the same durable
boundary as ingest.

## Network quality path

Network quality is an independent local path attached to the collector but not
to the traffic/control-plane stores:

- **Agent ingest:** Linux Agent passive observation (`quality_passive` and
  isolated BPF stages in `bpf/flow.bpf.c`, `bpf/include/netqmon_quality.h`)
  plus opt-in active probes report `QualityBatch` protobuf to
  `POST /v1/ingest/quality` on the agent-authenticated ingest listener. The
  stream identity is `gateway_id + quality_stream_id + sequence` with a random
  128-bit stream ID and no `boot_id` in the key; the current store admits a
  monotonic high-water mark with 1-day receipt digests and accepts sequence
  gaps above the high-water mark. Config sync is
  `POST /v1/agent/quality/config/sync`; capabilities and locked fields are
  answered with a desired snapshot and recorded ACK.
- **Storage:** `crates/storage/src/quality` owns `quality.sqlite3` (default
  sibling of the control-plane DB, overridable by `NETQMON_QUALITY_DB_PATH`),
  used for both local and ClickHouse backends. It uses WAL,
  `auto_vacuum=INCREMENTAL`, schema version 2, bounded additive buckets,
  configuration state and maintenance metadata. All writes and
  `status`/`config` reads go through the quality service mutex; other read
  queries use independent read-only connections (up to six concurrent query
  slots, 2 s progress bound, 5 s HTTP timeout) after releasing the writer lock.
  Maintenance runs every 30 s with 192/232/248 MiB pressure thresholds, a
  252 MiB control-write limit and a global 256 MiB design cap: health-only
  batches (empty observations with health) bypass the 248 MiB metric guard
  below 252 MiB, config sync/PUT also require the reserve, and a pinned reader
  blocking `RESTART` skips that maintenance pass. Online backup is the
  `netqmon-collector quality-backup SOURCE DESTINATION` CLI (read-only
  schema-2 source, temp file, `PRAGMA quick_check`, no-clobber publish, no
  HTTP endpoint); online and offline backup/restore procedures are in the
  operations guide.
- **Deep analysis:** Pro deep analysis runs on the local Collector; the Agent
  never calls the classifier, and payload samples stay memory-only.
- **API:** session-authenticated UI routes `/api/quality/*` are forwarded to
  the loopback `/internal/quality/*` router (up to six concurrent quality query
  slots; `status`/`config` use the serialized store, other reads including
  `events` use independent read-only readers; 5 s HTTP timeout, 2 s query
  progress bound). Resources: `status`, `overview`, `series`, `targets`,
  `clients[/{id}]`, `applications[/{id}]`, `interfaces`, `events`, `config`
  GET/PUT; settings PUT accepts optional `previous` for conflict detection.
  `applications`/`events` and deep filters require Pro; basic results drop deep
  dimensions; checks return JSON envelopes with `null` for missing metrics.
  Series `points` defaults to 720 (range 1–720) and returns `step_ms` with
  sparse populated buckets; bucket timestamps are merged on a stride aligned
  to the first bucket boundary at/after `from_ms` and a multiple of the bucket
  width, so at most `points` output points are returned and gaps stay absent. Overview percentiles are
  histogram upper bounds requiring single-source groups and at least 10/20/100
  samples; `phase_ms` averages recorded active-probe stages; `loss_pct` is
  ICMP-only and mixed sources suppress same-source fields. Status returns
  `storage_bytes`, current-stream `dropped_windows`/`last_report_ms` (with
  reason `queue_drop` when non-zero, not summed across retries or inherited
  across streams).

## Contracts and invariants

* Fact buckets have positive width, aligned starts, and no timestamp overflow.
* Additive facts are append-only after caller deduplication; zero-byte/packet
  facts are ignored. Session snapshots are upserts where greatest revision wins.
* Queries use half-open windows and deterministic byte-descending/key-ascending
  ordering; session counts count a key once when its inclusive observed span
  intersects the window.
* Client detail session scans are device-scoped: they project only the columns a
  client view needs, skip cold parts whose manifest dictionary refs exclude the
  device, charge every decoded row and byte against the scan budget, and mark the
  response `truncated` when a deadline cuts them short. The combined
  `/internal/clients/{id}/associations` endpoint and the three legacy relations
  share one scan. Client flows selection is bounded by the query page bound
  (`offset + limit <= 10_000`) and materializes each selected cold row group once.
* The collector resolves the client identity from the control-plane database and
  releases that read snapshot before scanning traffic, so a slow traffic scan no
  longer pins SQLite WAL truncation.
* Attribution never lets generic protocol evidence replace a known application;
  dimensions choose higher confidence, with explicit incoming-tie behavior for
  late evidence. Evidence is retained and confidence follows application,
  otherwise protocol, otherwise organization.
* Wire batches reject unsupported versions, missing metadata, duplicate/empty
  flow IDs, invalid tuples/directions/timestamps, and oversized samples. Decoder
  limits compressed and decoded bodies (16 MiB telemetry limit; sample limits
  are in `protocol/src/sample.rs`).
* Classifier IPC is Unix-socket JSON, protocol 1, bounded frames (4 MiB current,
  1 MiB legacy); client timeouts and readiness failures are explicit errors.
  Manager verifies signed manifest, size and SHA-256 before atomic activation,
  and rolls back a failed upgrade.
* Quality ingest is bounded (128 KiB wire, 512 KiB decoded, 512 observations),
  commits allowed facts with the stream receipt before ACK, returns idempotent
  ACK for same-digest retries and conflicts for different-digest sequences,
  and never shares traffic dedup, policy sync or the control-plane database.
  Config desired settings are not effective state until an Agent ACK matches
  the settings digest; local locks and consent confirmation win. Series
  queries cap output at 720 points by striding aligned buckets. Quality
  pressure returns `503 storage_pressure` without affecting traffic/policy;
  missing metrics are `null`.

## Decisions and trade-offs

Journal + Parquet separates write durability from analytical scans and
keeps hot state bounded; SQLite remains control-plane storage and compatibility
surface. Cold archive/checkpoint overlays avoid cloning row-proportional indexes,
at the cost of more recovery and manifest invariants. Corrections preserve
historical facts while allowing late DPI/DNS attribution, at the cost of query
logic that must apply paired signed deltas. Classifier is an isolated component
so rule data and updates do not enter the controller process; this adds IPC,
health, compatibility, and rollback failure modes.

## Unknowns / gaps

The agent-side production batching and UI query rendering are outside these
crates; exact end-to-end delivery/retry semantics and deployment-specific
ClickHouse schema/consistency are not established here. No source evidence was
found in this checkout for a formal compatibility matrix between every archived
checkpoint version and every released binary. Validate these before changing
retention, correction, or IPC DTOs.

## Validation

Relevant evidence is in `crates/storage/src/tests.rs`, `crates/storage/tests/*`,
`crates/protocol/src/{codec,validation,sample}.rs`, collector integration tests,
and classifier-manager unit tests. Run crate tests plus a restart/recovery test
when changing durable formats; the latest retention test adjustment is
`d85d088`. Network quality validation remains incomplete; see
[testing.md](../testing.md).

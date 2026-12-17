# Data path: ingest, storage, classification, and UI

## Scope and evidence

This is a source-level audit of the controller data path at commit `d85d088` (covering the journal/Parquet local storage engine, `c6b6c85` cold/hot storage, and `0f24aaf` memory bounds; DuckDB was removed before 1.2.0). It is not a deployment specification; behavior not visible in these crates is marked unknown.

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
`d85d088`.

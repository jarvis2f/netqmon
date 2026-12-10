# Device-scoped session scans for client detail

## Background and observable problem

A controller client detail view issued `applications`, `domains`, `destinations`
and `flows` for the same client at once. Each relation scanned every session in
the default 24h window and filtered by device in memory, so every request spent
the full query deadline (~5s of CPU), returned silently truncated data, and held
the shared traffic-store lock while doing it. Ingest batches stalled behind the
same lock (observed 5s and 10s batch processing together with busy WAL
checkpoint truncation), and the detail page never finished loading.

## Constraints and affected components

- `crates/storage` owns session projections and the cold archive; the collector
  owns HTTP relations and metadata enrichment; the UI owns request timing.
- The scan budget (`SessionScanBudget`) must stay meaningful (NQM-010); filtering
  may reduce decoded columns and skipped parts, not the accounting of work.
- Hot-first dedup depends on the *full* hot session id set (NQM-002): narrowing
  it to filtered sessions lets a stale cold revision survive a device change.
- No disk format, migration or wire change: cold parts already carry `device_id`,
  `scope`, `ip_version` and per-part `dict_refs.device_ids`.

## Options considered

1. **Add a device predicate to `SessionPageFilter` and keep page-based paging.**
   Rejected: `visit_session_pages` re-plans row groups per 256-row page, rebuilds
   the hot id set per page, and `materialize_offsets` reopens the part and
   re-charges the whole compressed group per batch. On a busy device this stays
   O(window) with a large constant.
2. **Single-pass projected scan** (chosen): associations project 14 columns and
   aggregate in one streaming pass; flows select a bounded top-k over 7 projected
   columns and materialize only the selected rows once per row group.
3. **`RwLock<StoreQueries>` plus `spawn_blocking` ingest.** Rejected for this
   change: `TrafficEngine` embeds `HotAggregator` with `RefCell`/`Cell` (not
   `Sync`), a read lock still blocks writers, and `spawn_blocking` would activate
   the 5s ingest `TimeoutLayer` (25ms in tests), changing agent 408/retry
   semantics. Recorded as a separate proposal.

## Decision and implementation reference

- `TrafficEngine::visit_client_associations` and `TrafficEngine::client_flow_page`
  (`crates/storage/src/engine/client_scan.rs`) run the hot segment through the
  last-seen index and the cold segment through the projected readers in
  `crates/storage/src/cold/session`. Parts are skipped by time bounds and
  `dict_refs.device_ids`; rows are filtered by device, scope, window and
  `has_traffic` before any allocation; every decoded row and byte is charged.
- Cold rows are suppressed by the full hot id set and `superseded_sessions`.
- The collector resolves the client identity from the control-plane database,
  **drops the read snapshot**, then makes one `store::serve` call that resolves
  the traffic device id and scans. This removes the long-lived `BEGIN DEFERRED`
  reader that blocked WAL truncation.
- `GET /internal/clients/{id}/associations` returns the three association groups
  produced by one scan; the three legacy relations keep their shapes and are
  served from the same scan.
- Client `flows` keeps `(last_seen desc, session_id asc)` ordering with
  `offset + limit <= 10_000` (the query page bound); deeper offsets return 422.
- Responses add only `truncated: true` when the deadline cut a scan short. It is
  omitted otherwise, so frozen HTTP baselines are unchanged. ClickHouse keeps
  database-side timeout errors and never reports the field.

## Compatibility, recovery and invariants

- Half-open windows, ordering, hot-first dedup, pagination cursors and the
  422 `query_budget_exceeded` mapping are unchanged.
- Budget accounting is unchanged: every examined or decoded row is charged.
- No durable format change; reopen/recovery paths are unaffected.
- Downgrade: the optional field is ignored by older clients; the new endpoint is
  additive.

## Verification commands, environment and outstanding evidence

- `cargo test -p netqmon-collector --lib client_scope` (device part pruning,
  combined relations, hot device move, empty device shape, snapshot guard).
- `cargo test -p netqmon-collector --lib query_api::store::tests`.
- Pre-fix reproduction on `origin/main` recorded in the task plan evidence.
- Outstanding: pve-dev client-detail load comparison and `make check-changed`
  results; macOS-only local runs do not establish Linux behaviour.

## Source paths

- `crates/storage/src/engine/client_scan.rs`
- `crates/storage/src/cold/session/{mod,parquet_io}.rs`
- `crates/collector/src/query_api/store/details.rs`
- `crates/collector/src/query_api/mod.rs`

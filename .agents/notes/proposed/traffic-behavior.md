# Traffic behavior from accounted minutes

## Background and observable problem

A session can start before a window, add bytes inside it and finish later.
Filtering by last seen loses those bytes. Charging its lifetime total imports
bytes from outside the window. We need reproducible device and client-port
evidence for multi-peer upload, sustained upload and sustained download. Each
window must reconcile **both** byte columns independently for every gateway,
device, scope and event minute, including minutes that cross a storage boundary.

## Constraints and affected components

Storage owns visibility, identity, corrections, retention and read budgets.
Collector would own bounded analysis away from ingest and request handling.
Behavior is an observation of accounted traffic. Application attribution,
Unknown, policy and capture remain unchanged. Different observations can share
bytes. Only Internet scope is eligible. Retain all scopes for reconciliation.

| Capability at the baseline | Local | ClickHouse |
|---|---|---|
| Traffic time and dimensions | Event-minute contributions and full-dimensional facts. No dedicated gateway/device/scope/direction/minute table. | `traffic_scope_minute` carries those dimensions, remote IP and L4. Writes floor `batch.sent_at` for the batch. |
| Client port and directed lifetime per minute | Hot key or parsed cold contribution ID plus dictionary. | Scope minutes omit client IP, ports and lifetime ID. `flow_sessions FINAL` has tuples and cumulative counters. |
| Consistency and access | One traffic engine plus a separate SQLite control plane. A frozen verifier is proposed below. | Separate SQL backend. No equivalent contribution checkpoint or proven retention, correction and query-cost parity. |
| Behavior availability | Offline contract only. Live analysis requires the gates below. | `disabled` when the flag is off (zero runtime, zero backend queries). Enabled reuses the same bounded Collector window, fed only after each committed batch. Offline `cpart` replay stays Local-only. |

Only Local attaches the traffic store. Branch on the backend before resolving a
client or calling `inner.storage.connection()`. That accessor panics on ClickHouse.
Existing `client_related` and v2 handlers resolve SQLite identity before the
backend branch. Future code must check the variant or use the optional
`sqlite_connection()` accessor first. No handler changes are part of this proposal.

## Options considered and evidence for each

### Which rows and identities are authoritative?

- Use whole UTC minutes in `[from_ms, to_ms)`. Reject invalid bounds without
  rounding. `Flow::event_at_ms` uses the delta's last-seen timestamp with send
  time as fallback. `Session::add` uses `Tier::Minute.floor` even if the rollup
  tier is coarser. Read hot `Projection.sessions` by `FlowSessionKey` and the
  **total** of each `HotContributionMap` entry. Read cold `ColdContribRow` from
  one committed contribution manifest. The contribution supplies scope, device,
  attribution and counters. Never interpolate using event extrema.
- `CONTRIBUTION_COOLING_WINDOW_MS` equals `ATTRIBUTION_WINDOW_MS` (60,000 ms).
  With cooling enabled, a publishing checkpoint transfers retained slices whose
  `max_event_at_ms < cool_before_ms`. Equality stays hot. Maintenance uses
  current time minus the window. Other publishers can use a different clock,
  defer a checkpoint or disable cooling. Read the actual split. A ten-minute
  request can be mostly cold.
- The publisher appends cooled rows, saves a filtered projection, commits the
  traffic manifest and prunes memory. Count each published slice once.
  For copy-on-write (COW), skip a part's row when its sequence is **below**
  `superseded_sessions[gateway_id:hour_bucket_ms:session_id]`. Replacement
  may also rewrite parts outright. Match full IDs even on hash collisions.
  Preserve distinct attribution slices, tracked and untracked split rows,
  and late hot increments to a previously cooled minute. Neither the largest
  `contrib_version` nor hot membership alone decides visibility. Reject an
  ambiguous handoff instead of guessing which byte counts overlap.
- `session_id_string` and `parse_session_id` round-trip canonical, same-family
  addresses, both ports (including zero), protocol, direction and start time.
  Right splits preserve colons in the gateway. Brackets contain 4 or 16
  comma-space-separated hexadecimal octets. Re-encoding rejects alternate
  spellings. The parser returns gateway text and **GatewayId(0)**. Follow
  `session_by_id` to resolve the gateway in the same dictionary and verify it
  against the part and row. Check the ID hash, IP version, L4, direction and
  remote address reference. An invalid ID makes coverage partial. A conflicting
  snapshot identity blocks the read. No session archive join is needed for
  tuple recovery. Keep the parser inside the engine.
- Agent Download sends `(0, bytes)`, Upload sends `(bytes, 0)`, and Internal
  and Unknown send `(bytes, 0)` with wire direction Unspecified. Storage
  preserves both columns as supplied. Sum them across all directions without
  reconstructing either from the enum. Count full directed IDs for sessions.
  For bidirectional peers combine directions by group and canonical remote IP.
  Collapse IPv4-mapped IPv6 only for grouping. Preserve zero ports and
  unidentified devices in the ledger without inferring a socket or identity.

### Can a live scan release the traffic lock?

`HotAggregator` contains `RefCell` and `Cell`. The enclosing `TrafficEngine`
is not `Sync`. Collector shares one `Arc<Mutex<StoreQueries>>` between ingest,
reclassification, maintenance and traffic reads. `store::serve` holds its guard
through the endpoint. A different query lane or blocking thread still contends
on that mutex. A read lock cannot make this engine shareable.

**A. Short snapshot and off-lock decode.** Try the store lock once. Capture a
bounded owned hot slice, dictionary references, retention, loss state, seal
watermark and pinned immutable manifest for the same cut. Count traversed hot
entries, including rejected ones. Never send engine borrows to a worker. Require
a nonblocking cached pin or acquire it outside and revalidate its generation
under the guard. Existing `pin_for_query` can lock, list and parse on a cache
miss. Abort on contention, pending recovery, changed generation or exhausted
budget. Propose a 1 ms hold budget per tick and measure actual holds and skips.
Drop the guard before file verification, Parquet decode, sorting or analysis.
Release the pin promptly, including on cancellation. Pins can delay compaction,
rotation and reclaim. Reject A if they stall maintenance or writes.

**B. Bounded ten-minute memory window.** A separate Collector worker would
consume committed, deduplicated minute deltas and correction legs through a
bounded nonblocking handoff. Rotate by event minute, replace revisions
idempotently and expire old state. Include the open bucket and any late
recomputation history in the same memory budget. Queue gaps, overflow or lost
corrections invalidate affected windows. Refill after restart or a gap, with
`not_ready` until ten complete minutes are provable. Measure handoff cost,
backpressure and memory. This option needs a verified correction feed and
adds no durable index or longer retention.

### How much work does a minute scan decode?

`cpart` partitions by gateway and hour and sorts first by session hash, then
minute. The contribution index (`cidx-*.bin`) has a Bloom filter and maps a
hash to row group, offset and length. It cannot select a device or minute.
Use part time bounds and `dict_refs.device_ids` for safe exclusions.
Page statistics exist, but hash
order can spread a minute or device across every group. Three full groups of
16,384 rows consume 49,152 rows. Four consume 65,536.

TB-11 (`crates/storage/tests/behavior_reader.rs::cpart_amplification`) measured
the verified `FrozenBehaviorReader` across sparse (1 port × 3 directions = 180
rows/hour), regular (100 ports × 3 directions = 18,000 rows/hour), and busy
(300 ports × 3 directions = 54,000 rows/hour) synthetic single-hour partitions
plus a 5-minute second-hour partition:

| Workload | Window | Row groups read | Cold rows decoded | Cold rows matched | Read amplification | Default 50,000-row budget outcome |
|---|---|---:|---:|---:|---:|---|
| Sparse (180 rows/h) | 10m (`50..60`) | 1 | 180 | 30 | 6.0× | `complete` |
| Regular (18,000 rows/h) | 10m (`50..60`) | 2 | 18,000 | 3,000 | 6.0× | `complete` |
| Busy (54,000 rows/h) | 10m (`50..60`) | 4 | 54,000 | 9,000 | 6.0× | Directly measured: stops at 3 RGs / 49,152 rows (`partial`, `budget_rows_exceeded`) |
| Busy (54,000 rows/h) | 5m (`55..60`) | 4 | 54,000 | 4,500 | 12.0× | Exceeds 50k full scan (truncation inferred from 54,000 > 50,000) |
| Busy (54,000 rows/h) | 30m (`30..60`) | 4 | 54,000 | 27,000 | 2.0× | Exceeds 50k full scan (truncation inferred from 54,000 > 50,000) |
| Busy cross-hour | 10m (`55..65`) | 5 | 58,500 | 9,000 | 6.5× | Exceeds 50k full scan (truncation inferred from 58,500 > 50,000) |

Because `(session_key_hash, minute_start_ms)` distributes every minute across
all row groups in an hour part, reading a 10-minute window decodes the entire
hour (`6.0×` within an hour, `6.5×` across an hour boundary, `12.0×` for 5m).
On the measured busy synthetic 10-minute workload, enforcing the 50,000-row
budget halts admission after 3 row groups (`49,152` decoded rows, `8,190`
matched), degrading the scan to `partial` with `budget_rows_exceeded` and
suppressing all rule hits.

### Phase 1 offline integration and replay evidence (`TB-14`)

`crates/storage/tests/behavior_replay.rs` and
`crates/storage/examples/nqm_behavior_replay.rs` integrate `FrozenBehaviorReader`
(`TB-11`), `BehaviorEvaluator` / `summarize_ledger` (`TB-12`), and the 30-scenario
synthetic fixture set and independent oracle (`TB-13`, pinned dataset SHA-256
`5ff85a39bb83a73946f7ac9ff4dde6b76f9de254c59195993b636c152ee208ca`):

- **Zero-diff ledger reconciliation**: across all 30 scenarios, 34 windows
  (5m/8m-clipped/10m/30m), and 345 `(window, gateway, device, minute, scope)`
  cells (`1,504,324,006` upload bytes, `649,286,941` download bytes),
  `summarize_ledger` matches `oracle::reconcile_ledger` with `0` byte difference.
- **Byte-for-byte JSONL parity & determinism**: `evaluate_behavior` matches
  `oracle::records_for_window` byte-for-byte across all 30 scenarios / 34 windows
  (74 JSONL records), including `complete` and `partial` coverage
  (`revision_and_retention` plus forced `ScanPartial`), `DeviceId::UNIDENTIFIED`,
  non-Internet scopes, and reversed input order.
- **Candidate pre-filter recall**: `is_device_candidate_for_rule` achieves
  `100.00%` recall (`0` missed golden positives) across all labeled scenarios
  (`MultiPeerUpload` 4/4, `SustainedUpload` 5/5, `SustainedDownload` 2/2),
  filtering 29 Internet devices down to 20 candidates overall (16/8/4 per rule).
- **Synthetic confusion matrix & sensitivity (`tb-v1` over 26 complete labeled
  10m scenarios; 1/34 partial window = `2.94%`)**:
  - `tb-v1` (baseline): `MultiPeerUpload` TP=4/FP=0/FN=0/TN=22, `SustainedUpload`
    TP=5/FP=0/FN=0/TN=21, `SustainedDownload` TP=2/FP=0/FN=0/TN=24 (100% synthetic
    precision and recall).
  - `tb-v1-active-gt0` (`> 0 B/min`): introduces 2 false positives on below-floor
    minute-byte edge cases (`threshold_multi_peer_minute_bytes_below`,
    `threshold_sustained_upload_minute_bytes_below`), confirming the necessity of
    the `64 KiB/min` active-minute floor.
  - `tb-v1-active-high` (`256 KiB/min` / `750 KB/min`): drops 1 true positive on
    `threshold_multi_peer_exact_edges` (`MultiPeerUpload` recall `75.00%`).
  - `tb-v1-top10-total` (total-byte denominator): `0` verdict deltas against
    `tb-v1` on the synthetic suite.
- **End-to-end frozen snapshot replay (`TrafficEngine` → `FrozenBehaviorReader` →
  `BehaviorEvaluator`)**: on a multi-device frozen snapshot spanning the
  `CONTRIBUTION_COOLING_WINDOW_MS` hot/cold boundary, cross-direction
  `Upload`/`Download`/`Unspecified` traffic, `Internal` scope, `DeviceId::UNIDENTIFIED`,
  and a COW reclassification on a cooled session, repeated 5m/10m/30m replays
  produce byte-identical JSONL, `0`-diff ledger reconciliation against
  `TrafficEngine::query_window`, exact expected rule hits/misses on 10m, empty
  rule maps on 5m/30m, and verified COW attribution updates without double counting.

## Decision and implementation reference

Land the offline types in `crates/storage/src/behavior/mod.rs`, exposed as
`netqmon_storage::behavior`. Both storage and Collector can use them without
a dependency change. Stream one `FeatureInput` per additive slice. Produce
one `BehaviorJsonlRecord` per window and group in key order with ordered
reason codes and rule IDs. Record explicit versioned misses. Omit unevaluated
rules. Preserve window coverage separately when no group exists. Keep
`BehaviorSnapshotReadStats` out of deterministic output.

### Phase 2 live read-path decision: Option B (Collector-side bounded 10-minute hot sliding window)

Based on the `TB-11` read-amplification measurements and `TB-14` end-to-end
replay evidence above, **Option A (short snapshot + off-lock `cpart` cold scan)
is rejected for live 60-second ticks**, and **Option B (Collector-side bounded
10-minute hot in-memory sliding window) is selected for Phase 2 (`TB-21` /
`TB-22`)**:

1. **Why Option A is rejected for live ticks**: `cpart` is partitioned by
   `(gateway, hour)` and sorted by `(session_key_hash, minute_start_ms)`.
   Even a single busy hour (`54,000` rows/hour) incurs `6.0×`–`12.0×` read
   amplification and breaches the `50,000`-row/round budget on every tick
   (stopping at 3 row groups / `49,152` rows with `partial` /
   `budget_rows_exceeded`). Scaling to busier gateways or cross-hour windows
   (`58,500` decoded rows / `6.5×`) makes Option A unable to produce complete
   verdicts within budget while also risking pin contention on compaction.
   `FrozenBehaviorReader` remains the authoritative offline replay, audit, and
   regression-verification path.
2. **Concrete Option B invariants for `TB-21` / `TB-22`**:
   - **Lock-isolated bounded handoff**: ingest and reclassification publish
     committed, deduplicated Internet minute deltas (and correction legs) over
     a non-blocking bounded channel after commit, strictly outside the
     `StoreQueries` mutex. Ingest never blocks on analysis; analysis never
     acquires `StoreQueries` for Parquet decode, sorting, or rule evaluation.
   - **Per-minute ring rotation within `<= 16 MiB`**: the Collector worker
     maintains a per-minute sliding ring covering the 10 closed minutes plus
     the currently open minute and up to 2 closed minutes of late-arrival /
     reclassification history. All per-minute state, candidate state, and the
     `<= 1,024`-entry result cache share a strict `<= 16 MiB` working-set cap.
   - **Zero new persistent tables**: no SQLite or Parquet schema migrations, no
     extended raw retention, and no durable behavior-detail table. Disabling
     the feature flag (default `off`) spawns zero background tasks and adds
     zero extra I/O or handoff allocations.
   - **Cold-start `not_ready` semantics**: after process restart or ring reset,
     availability remains `not_ready` until 10 complete consecutive UTC minutes
     have accumulated without gaps.
   - **Fail-closed `Partial` / `Budget*` degradation**: channel backpressure,
     dropped handoff messages, lost correction legs, or memory/group/peer/time
     budget exhaustion mark affected windows `partial` with explicit
     `reason_codes` (`BudgetMemoryExceeded`, `BudgetGroupsExceeded`,
     `BudgetPeersExceeded`, `BudgetTimeExceeded`, `ScanPartial`), suppress new
     rule hits, and never advance a `resolved` transition from incomplete data.
   - **Phase 5 ClickHouse parity (`TB-43`)**: feeding Option B from committed
     Collector telemetry deltas decouples live 10-minute behavior analysis from
     backend-specific cold storage layouts. The same worker now runs on both
     backends: see the `TB-43` section below for the exact contract.

Phase 2 remains subject to the isolated Linux 2 vCPU / 1 GiB A/B performance
gates (analysis P95 `<= 200 ms`, peak RSS growth `<= 16 MiB`, CPU core-seconds
and ACK P99 regressions `<= 5%` each, query P95 regression `<= 10%`, zero
freshness stalls, and zero ledger drift). Live analysis stays behind a
default-off feature flag until Phase 4 sign-off.

### Phase 5 ClickHouse live parity (`TB-43`)

The ClickHouse backend reuses the Phase 2 worker without a schema migration.
No `migrations/clickhouse/*` file was added or changed, so upgrade and
downgrade keep the existing schema. The audited tables (`traffic_scope_minute`,
`flow_sessions`) are not used for live behavior reads; the bounded window is
fed from the same wire `FlowDelta` rows that the ClickHouse ingest path already
commits.

1. **Flag off (default)**: `NETQMON_TRAFFIC_BEHAVIOR_ENABLED=false` yields
   `availability_state: "disabled"` on both backends. On ClickHouse this starts
   zero background tasks, issues zero backend queries for either behavior
   endpoint, and never opens SQLite.
2. **Flag on**: the identical bounded runtime starts (`<= 16 MiB`, `<= 32`
   candidates per tick, 60 s tick, 200 ms deadline, `K = 6` ring-buffer state
   machine, one `CancellationToken` wired to `SIGTERM`). It is fed only after
   `ClickHouseStorage::persist_classified_batch` returns `Accepted`; duplicate
   or failed writes never contribute.
3. **Event identity**: `engine::clickhouse_behavior_changes` derives the same
   fields the Local journal tap records: canonical client/remote address, both
   ports, L2 protocol, wire direction (`Unspecified` keeps its own session and
   bytes), event-time minute (`last_seen`, falling back to batch `sent_at`),
   start time (`first_seen`, falling back to receive time), `scope == Internet`,
   and an additive upload/download contribution. Application attribution maps
   to a stable slice id plus the same `known_dimension` unknown flag.
4. **Device identity**: the feed asks the backend, once per committed batch
   while enabled, which 6-byte MACs are registered on the gateway. Registered
   MACs use the same FNV-1a value stored in `devices.id`; every other flow stays
   `DeviceId::UNIDENTIFIED` exactly like the Local projection. Gateway identity
   is a stable non-zero hash of the gateway name so two gateways never merge.
5. **Read endpoints**: `/internal/clients/{id}/behaviors` and
   `/internal/insights/behaviors` resolve identity, display name and primary
   address through bounded `devices` / `device_addresses` queries (2 s timeout,
   row cap, `QueryLane::Interactive`). They never call
   `Storage::connection()`, return `404` for an unknown client and `400` for an
   unknown query parameter, and keep the same `schema_version: 1`, `#44`-aligned
   coverage, sorting and caps as Local. Backend errors degrade to
   `storage_error` without a panic.
6. **Offline replay stays Local-only**: `FrozenBehaviorReader` and the
   `cpart` audit path are not exposed on ClickHouse. ClickHouse only supports
   the live 10-minute window; historical/offline replay remains a Local-store
   capability and is documented as such.
7. **Verification**: a mock-server parity test drives both backends from one
   fixture (multi-peer, sustained upload/download, internal scope, unidentified
   device, cross-gateway, late revision) and compares canonical `items`,
   coverage, scheduler counters, `404`/`400`, and disabled zero-query behavior.
   `crates/collector/src/tests/clickhouse_compat.rs::clickhouse_live_behavior_parity`
   (`#[ignore]`) runs the same end-to-end path against a disposable ClickHouse
   server for Night 3. Local↔ClickHouse numeric `gateway_id`/`device_id` remain
   backend-local; group identity and every rule/coverage field are identical.

## Reasons for declining alternatives

- The session association visitor operates on last seen, remote port and
  cumulative counters. Raw part globs bypass manifest visibility and hot state.
- `InsightKey` lacks gateway, scope, direction and client port. Its flow count
  counts deltas. `HotAggregator` and `traffic-archive` retain full fact keys.
  `execute_rollup` selects a dimension with optional filters and chart buckets.
  These can support independent checks where minute precision remains, but
  cannot recover client-port lifetimes or replace the contribution stream.
- Reopening a copy with `TrafficEngine::open` acquires `.traffic-writer.lock`.
  Ingest resumes writable journals and republishes a dedup checkpoint.
  Archive open can create directories, clean orphans and roll back uncommitted
  contribution generations. Recovery can replay, checkpoint, rotate and reclaim.
  Even normal query pins can create lock files.

## Compatibility, recovery and invariants

### How can offline replay open a frozen copy?

Propose a separate storage verifier accepting only an immutable copy and an
external inventory. Its initial supported cut is fully checkpointed.

1. Use synthetic data or a separately authorized, minimized copy. With the
   writer stopped at a verified checkpoint, or from an atomic filesystem
   snapshot of the entire traffic root, record relative names, sizes, SHA-256,
   archive generations, cold enablement and seal identity together. Never copy
   a changing tree file by file. Keep inputs restricted, mount the copy
   read-only, reject links and path escapes and write output elsewhere.
   Read existing files without acquiring `.traffic-writer.lock` or archive
   locks. The verifier must perform zero directory writes. Never invoke writer
   or archive open, repair, cleanup, temporary file creation or SQLite access.
2. Verify inventory and ingest seal version, segment base, dedup checkpoint
   bounds, journal and batch prefix lengths, checksums, record counts, sequence
   and batch identities. Reconstruct dictionary references in memory from the
   segment base and sealed batches with dictionary tombstones. Require the
   traffic manifest's archive `through` to equal the acknowledged seal sequence
   and cover the segment base. Reject a tail needing replay or repair.
3. Validate the committed traffic manifest, layout, bounds and parts. Use its
   **checkpoint** to select `projection-<checkpoint>.json.zst`. Compaction can
   advance manifest generation alone. Verify projection version (currently 5),
   embedded generation and archive state, exact stream end, unique keys,
   minute bounds and dictionary references. Read serialized drop counters
   explicitly. Normal `Session` deserialization skips `dropped_contributions`.
4. Verify the frozen contribution head against the inventory and traffic cut.
   Its `checkpoint` and `through` must not be ahead. They can lag when no rows
   cooled. Require evidence for a lagging or intentionally absent head from
   the same capture. Reject a pending COW generation without rolling back.
   Check sequence and retention bounds, tombstones, part names, dictionary
   references, sizes, hashes, Parquet schema/counts and sidecars before use.
   Verify the session manifest and loss metadata used for coverage separately.
   Only the cold session row carries the drop count in the cold archives.
   Require independent drop evidence (for example a bounded projected check
   of retained session drop counters at capture, without tuple joins). If the
   history cannot be confirmed, never assume zero loss.
5. Recheck inventory and head identities before publishing. Missing required
   data, inconsistent hashes, unsupported versions, changing heads or an
   unprovable cut produce an explicit error, `unavailable` with
   `snapshot_inconsistent`, and a `BLOCKED` replay. Never silently pick an older
   cut. Test this with a held writer lock, read-only permissions, before/after
   inventories, corrupt parts, torn checkpoints and an acknowledged tail.

### Coverage and accounting

- Respect the published contribution floor, the maximum of layout `day_from`
  and contribution `retained_from_ms`. Clip the effective start at the request
  end. A fully clipped interval is partial. Rollup minute precision
  (`minute_from`) and session retention (`sessions_retained_from_ms` by last
  seen) are separate. Never infer minute detail from a coarser rollup.
- Follow the client coverage semantics from #44 with basis
  `contribution_minute`. Missing, unreadable, dirty or unknown loss markers
  and time before a known `since_ms` leave history unconfirmed. A known
  nonzero loss overlaps when `last_ms >= from && first_ms < to` or bounds
  are missing. Use the effective window. Preserve requested and effective
  bounds, retention, scan status, detail summary and specific reasons.
- Parse failure, positive drops, overlap, unconfirmed history, clipping or
  budget exhaustion make the result partial. Cancellation discards work.
  A prior result may be stale. Unknown coverage cannot support a negative
  conclusion. Complete means complete for the observable ledger only.
- Preserve NQM-001/002/003 for totals, retry identity and lifetimes,
  NQM-008/011 for durable cuts and session detail, NQM-009 for compatibility
  and NQM-010 for bounded work. No migration, wire, HTTP, Agent or disk change.
  Reverting the types needs no data conversion.

## Verification commands, environment and outstanding evidence

Use `make check-worktree`, `make check-docs`, `cargo test -p netqmon-storage`,
`cargo check --workspace` and `BASE=main make check-changed`. The local target
is macOS arm64 with Python 3.11 or newer and a non-symlinked temporary directory.
Focused tests in `crates/storage/src/behavior/tests.rs` cover invalid windows,
canonical keys, directed inputs, budgets, partial coverage and a synthetic
JSONL line. Existing storage tests cover IPv6 session lookup, partial insight
COW, replay, retention and detail loss.

To reproduce the baseline probe on a disposable synthetic store, set
`NETQMON_HOT_CONTRIB_MAX_BYTES=33554432` for fixture generation only. Start
60 minutes at UTC epoch millisecond 864000000. Emit one batch per minute at
the minute start plus 1 ms, with one gateway, one address pair,
unidentified device, Internet scope, TCP and client ports 0 through 299.
For each port reuse the first batch's start time and send separate active
Upload, Download and Unspecified deltas of 1, 2 and 3 bytes respectively.
Run `maintain_traffic` at 867600000 with minute/hour/day retention of 1/2/3
days. Compare `nqm_contrib <copy> 864000000 867600000 1 0` and
`nqm_contrib <copy> 867000000 867600000 1 0` using totals across devices.
The latter window had 10,800/5,400 upload/download bytes cold and 1,200/600
hot, matching the pre-cooling 12,000/6,000. The first clean loss marker had
`since_ms` equal to the window end, so coverage would be partial with
`history_unconfirmed` even though the byte totals match. Seed the marker
before the first event when testing complete coverage.

Isolated 2 vCPU / 1 GiB / 0 swap Linux A/B benchmarks (`TB-41`), Local rollback/downgrade drills (`TB-42`), disposable ClickHouse `24.3.18.7` container live parity (`TB-43`), and independent cross-vendor reviews have been executed against synthetic fixtures. Still needed before any default-on change or external real-world accuracy claim are authorized sanitized real-sample validation (`>= 30` independent positive and `>= 50` negative scenarios), privileged Linux eBPF/TC runs (unchanged `crates/agent`), and an optional ClickHouse-enabled ingest A/B measurement for the post-commit `behavior_known_device_macs` lookup.

## Source paths and revision

Baseline `e89cae71b42a23bc3475bccbf35a6088e0de0907` is two commits after
`v1.2.1-beta.2` (`c235a5009189b5fe6c5af7f07bd366c457e5cdad`). Neither
intervening commit changes the audited crates.

- `crates/storage/src/engine/{mod,types,session,projection,maintenance,client_scan,session_query}.rs`
- `crates/storage/src/{aggregate,fact,insight_minutes,archive,ingest,manifest,query,query/rust_exec}.rs`
- `crates/storage/src/cold/{manifest,contrib,session/mod}.rs`
- `crates/storage/src/{lib,clickhouse}.rs` and `migrations/clickhouse/0002_traffic_scope_protocol.sql`
- `crates/agent/src/telemetry.rs` and `crates/collector/src/lib.rs`
- `crates/collector/src/query_api/{mod,execution,store,store/details}.rs`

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
| Behavior availability | Offline contract only. Live analysis requires the gates below. | `unavailable` with `unsupported_backend`. No background scan or empty success. |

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

A synthetic baseline probe produced a single 53,100-row part. The existing
`nqm_contrib` example decoded the entire part for 8,100 matching rows in a
ten-minute window (6.56×). This already exceeds the row limit for a full
scan. The example filters after decoding and bypasses manifest visibility.
The result only demonstrates the cost of this scan on this fixture. It does
not measure a projected reader or establish the cost of A.

1. Replay identical seeded 5/10/30-minute windows, including sparse, busy,
   high fan-out, cross-hour, COW, hot/cold and zero-match cases. Compare cold
   and warm caches, concurrent reads, late updates, restart and candidate
   overflow. Record fixture hash, generation, builds and limits.
2. For each tick record hot rows examined, physical cold groups and rows decoded
   before filtering (including rereads), cold rows matched, bytes, peak working
   set, lock wait/hold and decode time, limits hit, cancellations and skipped
   candidates. Report decoded / matched alongside raw counts. Leave the ratio
   undefined at zero matches. Include partial and skipped rounds. Stop before
   starting work that cannot fit the remaining allowance.
3. Compare the same release build off/on and clean main on isolated Linux
   (2 vCPU, 1 GiB, no swap). Warm up five minutes and alternate at least three
   runs of at least twenty steady minutes each. Use real telemetry ACKs and
   concurrent client v2 and Insights queries. Record absolute values and P99
   analysis time alongside the gates below.

## Decision and implementation reference

Land the offline types in `crates/storage/src/behavior/mod.rs`, exposed as
`netqmon_storage::behavior`. Both storage and Collector can use them without
a dependency change. Stream one `FeatureInput` per additive slice. Produce
one `BehaviorJsonlRecord` per window and group in key order with ordered
reason codes and rule IDs. Record explicit versioned misses. Omit unevaluated
rules. Preserve window coverage separately when no group exists. Keep
`BehaviorSnapshotReadStats` out of deterministic output.

Evaluate A first, using the same contribution stream for device totals and
port evidence. For a 60-second tick over the latest ten closed minutes, allow
at most 32 candidates, 50,000 decoded rows, 16 MiB additional working set and
1,024 cached results. The initial budget conservatively charges hot rows to
that same row limit, caps groups at 1,024 and total group-peer entries at
50,000, and uses the 200 ms P95 target as a provisional cancellation deadline.
These last bounds are engineering defaults subject to measurement. Do not
queue overruns or publish incomplete evidence as a hit or a recovery.

Require zero per-key ledger differences and zero missed golden candidates.
Require analysis P95 at most 200 ms, peak RSS growth at most 16 MiB, CPU
core-seconds and ACK P99 regressions at most 5% each and query P95 regression
at most 10%. Require no new timeouts, retries or freshness stalls. If A cannot
finish required workloads within these bounds or isolate the lock, evaluate
B against the same gates. If neither passes, remain offline. TB-11 measures
the read path and TB-14 selects a candidate. Live analysis remains unapproved.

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

Still needed are frozen-copy fault tests, per-minute oracle parity, read
amplification and lock measurements, deterministic rule calibration, isolated
Linux load tests, independent review and a separate ClickHouse parity study.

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

# Decision record: recognition reporting coverage and empty outcomes

**Background / observable problem.** The daily recognition-gap report treated an
empty scan whose window had already been clipped by session retention as a
retryable error. Retrying cannot help because the retention watermark only moves
forward, so the report retried three times, kept the UI in `error`, and then
advanced the window without uploading anything. The summary also used one flag
for retention clipping and for scan-deadline exhaustion.

**Constraints and affected components.** `RecognitionSessionSummary` feeds both
reporting and diagnostics; the report payload and persisted reporting state are
versioned contracts; the scan holds the traffic query lane for at most
`NETQMON_RECOGNITION_SCAN_TIMEOUT_MS`. The automatic window is the previous
complete UTC day and starts 0-6 hours after it ends. Local and ClickHouse
backends have separate aggregation paths.

**Options considered.** (a) Keep retrying every truncated empty scan: rejects
valid empty days and can never recover evicted hours. (b) Infer the cause from
`coverage_from` or `total_flows`: cannot distinguish a completed scan from one
stopped by the deadline. (c) Add a mutually exclusive reason: loses information
when clipping and deadline expiry coexist. (d) Add a separate `deadline_hit`
bit while keeping `recognition_truncated` as the public completeness flag:
chosen. Empty outcomes are not uploaded because Cloud accepts them, consumes a
rate-limit slot and stores a report row with no aggregate rows. The logical
window stays the previous UTC day; clipping remains visible through
`coverage.from` so retries keep the same bounds.

**Decision and implementation reference.** `deadline_hit` is set at the summary
pre-check, hot-loop break and cold-archive `Interrupted` exit. The collector
propagates it through `RecognitionAggregate`; `ReportScan::DeadlineEmpty`
retains the existing pending id, backoff and error text, while a coverage-only
empty scan follows `ReportScan::Empty` (record `empty`, clear the pending id and
errors, advance the window). Items still upload with `coverage.truncated` set.
Implemented in `crates/storage/src/engine/{types,session_query}.rs`,
`crates/collector/src/cloud_reporting/{snapshot,scheduler}.rs`, commit
`64c6493`.

**Compatibility, recovery and invariants.** The change adds an in-memory summary
field, adds no persisted JSON or payload fields, and keeps payload v1 semantics.
A persisted pending report that rescans as coverage-only empty closes on its
next eligible tick; a deadline empty keeps retrying. A fully evicted window
returns the exclusive window end as `coverage_from` and never reports a deadline
hit, even when the budget already expired, because there is no retained
interval to scan.

**Verification.** `cargo test --locked -p netqmon-storage` (281 lib tests) and
`cargo test --locked -p netqmon-collector` (458 lib tests plus integration)
pass locally. New cases cover full scan, partial retention, full eviction,
expired budget over an evicted window, aggregate classification and the empty
completion transition. ClickHouse reporting has no reliable totals, coverage or
deadline signal; its empty result is treated as terminal and needs separate
coverage signalling. Cloud files a report under the UTC date of the exclusive
`window_end`; that is tracked separately. Deduplication records only the top
items actually uploaded, so an item outside the upload cap is not suppressed.
Manual runs keep their own report id and window: they never advance the
automatic checkpoint, clear its pending report or change its backoff, and the
per-installation offset is assigned before the first automatic due check.

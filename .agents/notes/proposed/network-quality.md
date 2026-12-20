# Network quality observations

## Background and observable problem

The public tree records traffic volumes/lifetimes, DNS observations, bounded
packet samples and policy intent/applied state, but no dedicated quality
measurements (TCP handshake timing, active probe reachability/latency,
retransmission or congestion). Operators need a local quality view without
changing traffic accounting or policy enforcement.

The design is implemented across the public agent, protocol, storage, collector
and controller UI paths in this tree, but validation is incomplete: real-Agent
24-hour TTL, Linux eBPF/TC/router behavior, multi-platform capability evidence,
storage backup/restore failure paths and ClickHouse parity remain outstanding.
Public validation includes isolated Linux Agent/Collector integration in local
and ClickHouse traffic modes, a temporary-store Collector upgrade/rollback/
re-upgrade lifecycle, a paired Linux Agent resource comparison meeting the
documented Agent RSS+BPF/CPU gates on its measured free-tier workload with no
UDP loss and static ELF growth under +1.5 MiB (maximum 991,968 bytes across
five architectures), and a Linux 2 CPU / 1 GiB / zero-swap 24-hour
synthetic-Agent soak that passed with 17,281/17,281 batches, 1,149,121
observations, zero queue drops, an 1,800-second outage backlog drained on
recovery, `quick_check` `ok`, and peak DB+WAL+SHM of 81,748,520 bytes. The
soak did not cover real-Agent 24-hour TTL and was not rerun for a full day
after later source changes. Detail-list reads combine complete interior
rollups with fine resolution at both range edges and consistent pagination
while keeping the 2-second query progress budget; one macOS arm64 release run
with 32 clients, mixed legacy/sparse statistics JSON and an unaligned full-day
window matched all three pages, with slowest page 84.916→6.406 ms (one run, not
p95). A standalone development-build `linux_baseline.sh` comparison did not
concurrently refresh quality pages; `quality_concurrent.py` adds concurrent
quality refresh, writes, config sync and maintenance with exact cumulative
traffic checks. Measured results, environment and limits for both comparisons
are under
[Collector baseline](../../../docs/design/network-quality-v1.2.2.md#resource-budgets-agent-and-collector):
the concurrent current-build rounds passed, but the unmodified v1.2.1
baseline's archive-lock HTTP 500s prevented an overall pass. The record stays
proposed because the validation gate and outstanding negative paths are not
complete; it is not a release commitment.
Detailed design, current source notes and validation evidence:
[network-quality-v1.2.2.md](../../../docs/design/network-quality-v1.2.2.md)
(the filename is a working label, not a release commitment). Operator, API,
consent/privacy, backup/restore and rollback details:
[network-quality.md](../../../docs/network-quality.md).

## Constraints and affected components

- Existing contracts stay intact: telemetry protobuf (`TelemetryBatch`,
  `FlowDelta`), policy JSON/WebSocket `POLICY_WIRE_VERSION = 1`, traffic
  journal/Parquet formats, SQLite control-plane migrations and ClickHouse
  tables. BPF ABI/map changes require ABI review.
- Affected components: agent flow/TC observation and active probe path;
  independent quality protocol schema; collector ingest/config/local quality
  service; separate single-writer `quality.sqlite3`; local-only presentation;
  collector-side local Pro feature availability for Pro depth.
- Traffic flow lifetime identity follows `FlowKey` + `first_seen_ns` /
  `policy_flow_id` (boot-scoped; existing traffic-side usage only). Quality
  never depends on, derives from or reuses `policy_flow_id` and keeps an
  independent quality lifetime. A traffic/application identity is shown only
  on exact proof; otherwise attribution stays explicitly `unknown`.
  Normalized topology/conntrack dimensions are display dimensions only;
  insufficient or ambiguous evidence is never guessed.
- Budgets: bounded on a disconnected router and under local pressure within
  agent/collector gates and the quality store's global 256 MiB cap; local hard
  limits/locks win over controller intent.
- Recovery: ACK only after atomic durable commit; duplicates never double-apply;
  crash recovery preserves admitted sequence and facts at the same boundary.
  Lacking kernel/BPF capabilities degrades quality only and preserves
  traffic/policy.
- Privacy/security: local-only quality data, no cloud upload or payload
  retention. Pro depth is off by default, requires an active Pro license on the
  Collector, remains local-only with no payload persistence, and falls back to
  basic when unavailable. The Agent does not perform application-level
  analysis. Active probes are explicit opt-in.

## Options considered and evidence for each

The design document records the full alternatives and evidence; summary:

1. **Reuse traffic/sample routes or a shared store** (declined): couples quality
   durability to traffic dedup/retention and backend storage. Chosen:
   independent `POST /v1/ingest/quality` with its own stream/sequence, atomic
   dedup and commit-then-ACK, stored in a shared single-writer `quality.sqlite3`
   (WAL, threshold checkpoint, online backup) for Local and ClickHouse alike.
2. **Key by normalized client tuple** (declined as primary key): conntrack
   snapshots change late and NAT aliases collide. Quality keeps an independent
   quality lifetime instead of traffic `policy_flow_id`; normalized endpoints
   are display dimensions, and insufficient or ambiguous attribution stays
   explicitly `unknown` rather than guessed.
3. **Controller pushes config as policy/feature defaults** (declined): bypasses
   local limits/locks and acts like consent. Per-gateway config sync carries
   desired/effective/ACK; presets require ACK; local limits/locks win.
4. **Always-on active probes or unlicensed Pro depth** (declined): active probes
   and Pro depth require explicit acknowledgment; Pro depth requires an active
   Pro license, is off by default and degrades to basic when unavailable.
   Basic passive is the only default-on tier.
5. **Fixed-rate sampling or silent loss** (declined): adaptive downsampling
   with explicit coverage metadata (rate, gaps, drops, timeouts, revision,
   degradation reasons).
6. **Shared traffic budget or unbounded detail** (declined): 90-day summaries
   and 30-day detail under a global 256 MiB cap with 192/232/248/256 MiB
   thresholds (evict detail, reject detail, reject new metrics, hard limit).
7. **Separate version promises per capability** (declined): unified scope
   covering active connectivity, passive observation and Pro depth under one
   feature gate.

## Decision and implementation reference

Adopt the design linked above. The current public tree implements the
independent quality protobuf schema and routes, storage, collector config/
ingest services, agent passive observation and active probes, controller UI/API
and tests. Core boundaries:

- independent protobuf route/stream with atomic commit+dedup+ACK, leaving
  traffic/policy v1 unchanged. Each stream has an independent random 128-bit
  `quality_stream_id`, identified by `gateway_id + quality_stream_id +
  sequence` with `sequence` starting at 1 and no `boot_id`. Same-hash retry
  returns an idempotent ACK; different-hash sequence is a conflict;
- shared local `quality.sqlite3` (WAL, incremental vacuum,
  threshold checkpoint, independent read-only query readers, online
  `quality-backup SOURCE DESTINATION` CLI; operator procedure in the
  operations guide) for Local and ClickHouse;
- independent quality lifetime attribution (never `policy_flow_id`) with
  normalized topology/conntrack dimensions as display dimensions; a
  traffic/application identity is shown only when evidence is unambiguous and
  otherwise `unknown`, and ambiguous or conflicting evidence stays explicitly
  unattributed;
- basic passive default-on when the passive capability is available;
  active probes and Pro depth explicit; Pro depth (deep client/application
  detail, retransmission estimates and congestion events) requires an active
  Pro license, stays local-only, and never affects traffic or policy;
- per-gateway config sync desired/effective/ACK with local precedence and
  preset confirmation; local locks and explicit local settings win over
  remote desired values, and health/config control writes retain a small
  reserve under storage pressure (health-only batches below 252 MiB);
- adaptive downsampling with coverage reporting;
- retention and resource budgets, per-platform degradation, and unified scope
  for active connectivity, passive observation and Pro depth;
- quality store global budget 256 MiB over DB+WAL+SHM: 192 MiB evicts ≤500
  rows in ≤20 ms + `PRAGMA incremental_vacuum(256)` + `PASSIVE`; 232 MiB
  rejects detail + `RESTART` (skipped if a pinned reader blocks it) + status
  `degraded`; 248 MiB rejects non-health metrics with 503 `Retry-After`
  `storage_pressure` while retaining health/config reserves up to 252 MiB;
  256 MiB is the global hard limit.

Current source notes, with remaining open validation/design items: sequence
admission uses a durable high-water mark with 1-day receipts and an
older-sequence tombstone, and accepts gaps above the high-water mark rather
than enforcing a bounded pending window or expected-next-sequence rejection;
`QualityAck` carries only identity/sequence and committed state; config sync
probes base `tcp`/`dns`/`https`/`netlink` plus per-family `icmp_v4`/`icmp_v6`
sockets and passive availability (`passive_tcp`, `passive_dns`, otherwise
`passive_unavailable` masks passive off), while detailed per-platform
capability matrices remain open. Flow offload not confirmed disabled makes
retransmission unavailable while other quality continues; netlink interface
samples carry link counters and per-qdisc backlog/qlen gauges plus
non-regressing drop/requeue/overlimit deltas keyed by link generation and
queue key. Query series return a bucket-width-multiple `step_ms` stride with
sparse populated buckets, null unmeasured metrics and mixed-source suppression;
detail-list queries spanning minute buckets read complete interior rollups
(15 minutes for minute detail, 1 hour for 15-minute detail) while keeping fine
resolution at both range edges, select page keys across all disjoint spans with
the same filters, and keep `page`/`limit`/`has_more` pagination consistent with
the 2-second progress budget unchanged; overview percentiles are histogram
upper bounds requiring 10/20/100 samples and `phase_ms` averages recorded probe
stages; status exposes current-stream `dropped_windows`/`last_report_ms` with
reason `queue_drop` without summing retries or inheriting streams. Agent
ingest/config uses bounded HTTP retry/backoff (honoring `Retry-After` up to
900 s; terminal ingest 4xx not replayed); `quality.sqlite3` online backup is a
`quality-backup SOURCE DESTINATION` CLI command with no HTTP endpoint
(offline manual backup documented), and restore/corruption failure-path tests
remain outstanding; Local/ClickHouse parity, telemetry ACK latency under
concurrent quality load, peak-throughput/full-load behavior and
router/hardware resource gates and failure-path tests remain outstanding.
Agent telemetry encoding accumulates repeated flow fields as an incrementally
encoded protobuf stream preserving wire order, saturated byte/packet counters
and retries; tests cover wire equivalence, retries and queue accounting. The
paired Linux resource tool covers baseline/disabled/passive/active scenarios
plus opt-in active-only; all measured scenarios met the Agent RSS+BPF/CPU gates
on the documented workload with no UDP loss, and static ELF growth across five
architectures passed (maximum 991,968 bytes). Synthetic fixtures, the local
soak script (`--smoke` in CI) and an ignored three-gateway 90-day load check
exist as tools, but do not establish full performance acceptance.
`crates/storage/tests/quality_fanout.rs` covers full-day 32-client
fanout/page boundaries and matched three pages in a single macOS arm64 release
run with mixed legacy/sparse JSON and an unaligned full-day window (slowest
page 84.916→6.406 ms, single run not p95). `tests/integration/quality_concurrent.py`
adds concurrent quality refresh, writes, config sync and maintenance with exact
cumulative upload/download byte and packet totals checked against accepted
telemetry and traffic API points/breakdown. In the release-build Linux 2 CPU /
1 GiB / zero-swap run (`--duration 180s`, three alternating rounds), every
current-build round passed, but the unmodified v1.2.1 baseline's archive-lock
HTTP 500s kept the overall comparison from passing; measured numbers and
limits are under
[Collector baseline](../../../docs/design/network-quality-v1.2.2.md#resource-budgets-agent-and-collector).

## Reasons for declining alternatives

- Reusing traffic/sample routes or a shared store leaks quality pressure,
  schema changes or provider behavior into traffic dedup, policy delivery or
  the control-plane database; the public boundaries require a separate durable
  writer and local-only lifetime.
- Keying by normalized tuple alone loses NAT alias and late-conntrack
  distinctions; quality keeps an independent quality lifetime and leaves
  traffic-side `FlowKey`/`policy_flow_id` separate.
- Unconfirmed presets, unlicensed Pro depth and always-on active probes
  violate local precedence, consent and the Pro feature boundary; silent
  downsampling or unbounded detail make coverage ambiguous.
- Inferring attribution from incomplete evidence would guess client or
  application identity; quality leaves insufficient or ambiguous attribution
  explicitly unknown with coverage.

## Compatibility, recovery and invariants

- No change to telemetry protobuf, policy wire v1, traffic formats, SQLite
  control-plane migrations or ClickHouse tables. Turning quality off is
  additive; older agents send nothing.
- `quality.sqlite3` commits sequence admission, payload hash and facts in one
  transaction before ACK: same-hash retries are idempotent, different hashes
  conflict, duplicates apply once. The current source uses a high-water mark
  plus 1-day receipts and accepts sequence gaps above it; the bounded pending
  window/expected-next-sequence rejection is not implemented. Restart/recovery
  preserves the durable boundary. Checkpoints use `PASSIVE`/`RESTART`/`TRUNCATE`
  per the retention and storage budget rules with busy handling and a 252 MiB
  control reserve; `QualityStore::backup_existing` and the
  `netqmon-collector quality-backup SOURCE DESTINATION` CLI take a consistent
  online backup (read-only schema-1 source, temp file, `quick_check`,
  no-clobber publish), and online plus offline backup/restore procedures are
  documented in
  [network-quality.md](../../../docs/network-quality.md#backup-restore-and-rollback).
- Retention/eviction preserves summaries and exposes partial coverage;
  filesystem headroom and hard limits stop quality writes before traffic/policy
  are affected. Unknown or ambiguous attribution is never silently guessed.
- Capability probes degrade quality without partial TC attachment, BPF ABI
  changes or policy journal ownership changes. Downgrade: older peers ignore
  the optional endpoints; no existing contract requires migration; quality data
  stays local.

## Verification commands, environment and outstanding evidence

Documentation checks:

```sh
make check-docs
python3 scripts/checks/contracts.py docs
cargo metadata --locked --no-deps --format-version 1
```

Local synthetic, storage, soak and resource checks:

```sh
python3 -m unittest tests/checks/test_quality_golden.py
python3 tests/checks/quality_oracle.py --verify
cargo test --locked -p netqmon-protocol --test quality
cargo test --locked -p netqmon-storage --test quality
cargo run --locked --manifest-path scripts/benchmark/quality_sqlite/Cargo.toml
python3 -m unittest tests/checks/test_quality_elf.py
python3 scripts/benchmark/quality_elf.py DIR
# local Collector + synthetic Agent soak (default 24h profile; --smoke is short)
python3 tests/integration/quality_soak.py --smoke
python3 -m unittest discover -s tests/integration -p 'test_quality_soak.py'
# paired Linux Agent resource comparison and upgrade/rollback lifecycle self-tests
python3 tests/integration/quality_resources.py --self-test
python3 tests/integration/quality_upgrade.py --self-test
# concurrent telemetry/traffic comparison with current-build quality polling
# (default 3 alternating paired rounds of 45s per role; --smoke is 1 round of
# 35s and still crosses the 30s maintenance interval; loopback/synthetic only)
python3 tests/integration/quality_concurrent.py --self-test
sudo unshare --net --mount --mount-proc sh -ec '
  exec python3 tests/integration/quality_concurrent.py \
    --old-collector /path/to/v1.2.1/netqmon-collector \
    --candidate-collector target/debug/netqmon-collector
'
# focused detail-list fanout/pagination tests and ignored 24h 32-client stress
cargo test --locked -p netqmon-storage --test quality_fanout
mkdir -p target/quality-fanout-tmp && TMPDIR=$PWD/target/quality-fanout-tmp \
  cargo test --locked --release -p netqmon-storage --test quality_fanout -- --ignored --nocapture
# ignored three-gateway 90-day QualityStore load check
cargo test --locked -p netqmon-storage --test quality_load -- --ignored --nocapture
```

The design document records the current benchmark results and the outstanding
implementation validation matrix. Synthetic fixtures only check metric math on
synthetic inputs; the local soak script and three-gateway 90-day load check are
diagnostic tools, not evidence of full performance acceptance. Synthetic local
results and mock UI E2E are not a production hard-limit proof. Isolated Linux
Agent/Collector and ClickHouse runs, the upgrade/rollback lifecycle,
resource/ELF measurements, the Linux synthetic-Agent 24-hour soak, the
detail-list fanout/pagination check, and the standalone `linux_baseline.sh` and
concurrent `quality_concurrent.py` comparisons cover the paths noted above (the
concurrent current-build rounds passed, but the unmodified baseline's
archive-lock errors prevented an overall pass). Real-Agent 24-hour TTL, a
post-change full-day soak rerun, telemetry ACK latency under concurrent quality
load, production Linux WAL/SHM accounting, router/OpenWrt dataplane behavior
and multi-platform capability remain unverified or outstanding. Current source
paths include `bpf/include/netqmon_quality.h`, `crates/agent/src/quality*`,
`crates/collector/src/quality/*`,
`crates/storage/src/quality/*`,
`crates/protocol/proto/netqmon/v1/quality.proto`,
`crates/protocol/tests/quality.rs`, `apps/controller-ui/components/dashboard/
network-quality-dashboard.tsx`, `apps/controller-ui/components/dashboard/quality/*`,
`apps/controller-ui/tests/e2e/network-quality.spec.ts`, `migrations/quality/001.sql`,
`tests/checks/{quality_golden,quality_oracle}.py`,
`tests/checks/test_quality_golden.py`, `tests/checks/test_quality_elf.py`,
`tests/integration/{quality_agent_e2e,quality_concurrent,quality_resources,quality_soak,quality_upgrade}.py`,
`tests/integration/test_quality_*.py`,
`crates/storage/tests/{quality_load,quality_fanout}.rs` and
`scripts/benchmark/quality_sqlite/src/main.rs`.

## Source paths, commits, issues or PRs

Design and fuller source path listing are in the design document linked above.
No issues or PRs are referenced.

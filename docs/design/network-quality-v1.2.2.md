# Network Quality — Design and Implementation Status

**Status: implemented in this source tree for validation; not released or
production-ready.** The target **v1.2.2-beta.3** is an unreleased beta
candidate; this document describes the candidate sources and evidence, not a
formal release. Real-device data-plane validation, 24-hour real-Agent
validation, and performance and network-environment validation do not block
this beta; after the beta build is published, users validate it on their own
networks. Those items remain unverified and are not claimed as passed; existing
known limitations and the formal-release verification requirements below still
apply. Protocol messages, storage, Collector ingest/config
services, Agent passive observation and active probes, receiver UI and local
APIs are present. Public validation includes isolated Linux runs of the real
Agent/Collector integration test in local and real ClickHouse traffic modes
(including active probes, Agent/Collector restart and idempotent batch replay);
a temporary-store Collector upgrade/rollback/re-upgrade lifecycle check; a
paired Linux Agent resource comparison; standalone and concurrent Collector
baseline comparisons; and a 24-hour synthetic-Agent soak. On the documented
isolated Linux workload, every measured free-tier scenario met the Agent
RSS+BPF and CPU budgets with no UDP loss, and static ELF growth across five
architectures stayed under the +1.5 MiB gate (maximum 991,968 bytes). A
Linux 2 CPU / 1 GiB / zero-swap 24-hour synthetic-Agent soak completed and
passed: 17,281/17,281 batches, 1,149,121 observations, zero queue drops, an
1,800-second outage backlog of 360 batches / 23,760 observations drained on
recovery, restart/config/idempotent-conflict/retention checks passed, 50
clients returned, `quick_check` was `ok`, and peak DB+WAL+SHM was 81,748,520
bytes. That soak did not include real-Agent 24-hour TTL and was not rerun
after later source changes. Detail-list pagination/performance evidence is
under [section 8](#8-verification-plan-and-current-evidence), and
standalone/concurrent Collector baseline results are under
[Resource budgets](#resource-budgets-agent-and-collector); the current-build
concurrent rounds passed, but the unmodified v1.2.1 baseline's archive-lock
HTTP 500s kept the overall comparison from passing. Device/router validation
covers lifecycle only. Peak-throughput and full-load behavior, router
eBPF/TC behavior, multi-platform capability behavior, backup/restore failure
modes, telemetry ACK latency under concurrent quality load and full
performance acceptance remain outstanding. Schemas and thresholds below
describe the current source; the filename is a working document label, not a
release commitment.

Companion documents:
[operations, API and recovery](../network-quality.md),
[decision note](../../.agents/notes/proposed/network-quality.md),
[testing](../testing.md).

## 1. Scope, goals and non-goals

The goal is a local network quality view that answers, per gateway and client:
how healthy are DNS, TCP connect, response latency and optionally active probe
paths, and — with an active Pro license — deep client/application detail,
retransmission estimates and congestion events. Quality is a separate
observation stream, not a replacement for traffic accounting or policy
enforcement.

Non-goals:

- No change to telemetry protobuf (`TelemetryBatch` / `FlowDelta`), policy
  JSON/WebSocket `POLICY_WIRE_VERSION = 1`, traffic journal/Parquet formats,
  SQLite control-plane migrations or ClickHouse tables.
- No packet payload retention, no Collector deep packet inspection of quality
  data, no cloud upload of quality observations or derived data.
- No interception, proxying or new blocking path; quality never becomes a
  dependency for forwarding, policy installation or recovery.
- No support promise where the capability probe fails; those platforms keep
  existing traffic and policy behavior.

The public tree provides traffic-side `FlowKey` / `FlowLifecycleEvent` /
`policy_flow_id` lifetimes, conntrack-normalized `NormalizedFlow`,
`FlowAttribution`, bounded local classification boundaries, policy revisions
and local storage budgets. Quality reuses these patterns without changing
their contracts, but never depends on or reuses `policy_flow_id` for quality
identity.

## 2. Architecture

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

The quality store is local-only and identical for
`NETQMON_STORAGE_BACKEND=local` and `clickhouse`. Traffic ingestion, policy
streams and the control-plane database stay independent; quality pressure must
never stall traffic ACK or policy sync. Boundaries: Agent observation/probes
and config sync, quality wire schema, Collector single-writer quality store,
local API/UI. Pro features are available only with an active Pro license,
are evaluated locally on the Collector, and degrade to basic when unavailable.

The Agent POSTs `/v1/agent/quality/config/sync` carrying its ACK/effective
state and receives the desired snapshot. The UI/API is session-authenticated
on port 3000 and forwards to the loopback quality service.

## 3. Architecture decisions and current implementation

### Independent protobuf ingest, stream identity, dedup and ACK

**Design.** Dedicated quality schema
(`crates/protocol/proto/netqmon/v1/quality.proto`) and
`POST /v1/ingest/quality` on the agent-authenticated public ingest listener;
telemetry/policy field numbers and versions untouched.

Each quality stream has an independent random 128-bit `quality_stream_id`
(32 hex characters), generated per Agent quality session. Stream identity is
`gateway_id + quality_stream_id + sequence`, with `sequence` starting at 1 and
increasing monotonically; it does **not** use `boot_id` (the batch still
carries `boot_id` as context) and is independent of `TelemetryBatch.gateway_id
+ boot_id + sequence` and sample numbering. Batches carry stream, sequence,
send time, protocol version 1, observations and health; body/decoded limits
are 128 KiB / 512 KiB and at most 512 observations. The HTTP ACK is returned
only after the sequence admission, payload hash and accepted observations are
committed in one `quality.sqlite3` transaction.

**Current source.** The current source uses a durable monotonic high-water mark
per stream, a 1-day receipt digest table and an older-sequence tombstone; a
bounded pending window with gap rejection and richer ACK fields remains
outstanding design work:
- same sequence + same digest returns an idempotent ACK;
- same sequence + different digest returns `409 quality_sequence_conflict`;
- a sequence at or below the water mark without a retained receipt is
  acknowledged without applying;
- a new sequence above the water mark commits observations and the receipt;
  **sequence gaps are accepted** (no bounded pending window or expected-next
  sequence rejection yet);
- `QualityAck` carries `gateway_id`, `stream_id`, `sequence`,
  `quality_protocol_version`. Committed-through,
  expected-next and coverage/backpressure fields remain outstanding design
  work.
- `QualityHealth` adds optional `sampling_level` (0–6) carrying the Agent
  passive reader's current level when passive quality is available; absent is
  accepted for older Agents or unavailable passive quality, and values above 6
  reject the batch with `400 invalid_quality_request`. The optional field is
  ignored by older Collectors, and newer Collectors accept batches that omit
  it; status exposes the latest current-stream value (null when absent).

Validation rejects unknown protocol versions (422), stream IDs not 32 hex,
sequence 0 or above `i64::MAX`, empty/oversized `boot_id`, timestamps outside
past 24 hours/future 5 minutes, invalid observations, and batches over 512
observations. The quality service admits at most 10 ingest requests per
second (429), allows 2 concurrent ingest transactions and 2 concurrent control
operations, and maps pressure/disk-full to `503 storage_pressure` with
`Retry-After: 30`.

### Independent single-writer quality database, checkpoints and backup

**Design.** Local and ClickHouse collectors both store quality in one
independent SQLite database at `NETQMON_QUALITY_DB_PATH` (default
`<directory of NETQMON_COLLECTOR_DATABASE_PATH>/quality.sqlite3`, never
`netqmon.db` or the traffic directory). One quality service owns the writer
connection; all ingest, config and maintenance writes
go through it. Read queries other than `status` and `config` open independent
read-only connections (read-only flags with `NOFOLLOW`, `PRAGMA query_only=ON`,
512 KiB cache, 250 ms busy timeout) after releasing the writer lock, bounded to
six concurrent query slots; `status`/`config` and in-memory stores keep the
serialized connection. Queries use short progress bounds (2-second progress
handler, 5-second HTTP timeout). Schema version is 1
(`migrations/quality/001.sql`); files are mode 0600 and symlink/hardlink
targets and unrelated existing databases are rejected.

**Implemented.** Open pragmas: `page_size=4096`,
`auto_vacuum=INCREMENTAL`, WAL, `synchronous=NORMAL`, foreign keys on,
`temp_store=MEMORY`, 2 MiB cache, `max_page_count=61440` (~240 MiB),
`journal_size_limit=2 MiB`, `wal_autocheckpoint=512`, 5-second busy timeout.
Maintenance runs every 30 seconds with bounded deletes (up to 500 rows/20 ms)
then `PRAGMA incremental_vacuum(256)` and `wal_checkpoint(PASSIVE)`; at
232 MiB it tries `RESTART` with a 10 ms busy timeout and skips the pass if a
pinned reader blocks it, and runs `TRUNCATE` after deletion if still above.
Query output is sparse: series responses include a bucket-width-multiple
`step_ms` stride and only populated buckets, leaving gaps absent; unmeasured
metrics are `null`. Mixed-source groups omit same-source latency/jitter/
availability/`phase_ms`/percentiles. Detail-list queries (`clients`/
`applications`) spanning minute-resolution ranges read complete interior
rollups (15 minutes for minute detail, 1 hour for 15-minute detail) while
preserving the original fine resolution at both range edges; page-key
selection, filters and `page`/`limit`/`has_more` pagination apply consistently
across all disjoint spans, and the 2-second progress budget is unchanged.
`latency_p50_ms`/`p95_ms`/`p99_ms` are
histogram upper-bound estimates requiring a single source and at least
10/20/100 samples; `phase_ms` averages recorded `dns`/`connect`/`tls`/`ttfb`/
`total` probe stages; `loss_pct` is ICMP-only. Status diagnostics include
`storage_bytes`/`physical_bytes` (same combined main DB + WAL + SHM bytes),
`wal_bytes` (WAL sidecar bytes; 0 when absent or in memory), `retained_days`
(age of the oldest retained bucket for the gateway across retained dimensions
and levels; null when empty), and `sampling_level` from the latest
current-stream health batch.
`QualityStore::reader()` provides the independent read-only connection, and
`QualityStore::backup_existing(source, destination)` plus the Collector CLI
`netqmon-collector quality-backup SOURCE DESTINATION` perform a consistent
online backup: the source opens read-only with `NOFOLLOW` and must have schema
version 1; the SQLite backup API writes a temporary file in the destination
directory, then `PRAGMA quick_check` is verified, the file is fsynced and
published no-clobber with mode 0600. An existing destination, missing parent,
symlink, unrelated database or non-v1 source fails without replacing anything.
There is no HTTP backup endpoint. **Open items:** restore, corruption/
truncated-tail, stale-sidecar and other failure-path validation remain open;
storage tests cover read-only reader pragmas, held read snapshots, backup
source/overwrite rejection and the pinned-reader WAL pressure/recovery test.
Online backup and the offline (Collector stopped) backup/restore procedure are
in the [operations guide](../network-quality.md#backup-restore-and-rollback).

### Independent quality identity and attribution

**Design.** Quality observations attach to an independent quality lifetime,
not a traffic session row and not traffic `policy_flow_id`. Normalized
client/remote tuples are display dimensions only. A traffic identity is shown
only on exact proof; otherwise the relationship is explicitly `unknown`.

**Implemented.** Passive observations carry original client address as
`client_id`, path `if-<ifindex>`, family and explicit coverage/count fields.
Observations use normalized topology and conntrack dimensions for display.
Missing, ambiguous or conflicting evidence is represented as
`unattributed`/unknown and never guessed. The Agent never derives or reuses
`policy_flow_id`. Attribution detail is optional and Pro-only; ambiguous or
conflicting links remain explicitly unattributed across retries and restarts.

### Basic passive default-on; active probes and Pro depth explicit opt-in

**Design and status.** On supported Linux agents, when quality is not
disabled, basic passive observation is default-on once the passive path is
available; it derives from passive flow/DNS timing and interface/coverage
observations and sends no probe traffic. Active probes and Pro depth are
off by default and require explicit acknowledged per-gateway configuration.
Unsupported capability, Pro license loss or pressure falls back to passive
basic; quality never fails traffic or policy.

**Passive implementation details.**
- BPF `quality_prepare`/`quality_dispatch` stages in `bpf/flow.bpf.c` and
  `bpf/include/netqmon_quality.h` observe TCP flags/handshake/SYN
  retransmission/reset evidence and DNS
  transaction/question-hash/rcode/latency evidence into a 256 KiB ring buffer
  and bounded maps, without changing flow key/lifecycle semantics or policy
  verdicts. A reader resolves identities with topology and conntrack and
  handles coordinated WAN reply ordering without refreshing conntrack on the
  packet path.
- Passive basic emits TCP handshake (`synack_ns`, incomplete/syn retry/reset
  counts), DNS (`dns_ns`, rcode, scope `client_to_router`/`forwarded_dns`),
  gateway/client/interface summaries, WAN availability epochs and explicit
  coverage metrics (`eligible`, `observed`, `excluded`, `dropped`). With Pro
  depth active, the Agent can additionally record deep client/application
  detail (zero-window, ECN/ECE/CWR, client latency) and optional
  retransmission estimates only when software and hardware flow offloading
  are both explicitly disabled; otherwise retransmission is unavailable while
  other quality continues. Ambiguous evidence is excluded rather than guessed.
- `netlink` interface sampling is read-only (route/link/qdisc dumps with
  250 ms/4096-message bounds) every `interface_interval_seconds` (5–60,
  default 5), covering at most 8 links and 128 qdisc observations per pass.
  Link observations carry rx/tx bytes and packets deltas, rx/tx bit rates and
  summed dropped/error deltas; qdisc observations carry `backlog_bytes` and
  `qlen` gauges plus `qdisc_drops`/`requeues`/`overlimits` deltas. Link
  identity/state changes, zero intervals or counter regressions start a new
  generation (invalidating route paths) and omit interval deltas; any qdisc
  counter reset omits all three qdisc deltas for that queue while gauges
  remain. Interface list rows keep queue handles distinct; series merge queues
  per link generation and never add queue counters to link totals. Dump
  failures emit `netlink_unavailable` coverage and clear paths.
- Adaptive sampling: `/proc/pressure/{cpu,memory}` `avg10 >= 10`, ring
  busyness, drops or backlog increase the reader level; basic sampling
  widens the Binder hash mask.
  Queue limits (default 1 MiB, 30-minute age), ring drops and health counters
  make loss visible (`event_drop`, `health.dropped_windows`); per-observation
  outcomes include `local_error`, `skipped_budget`, `timeout`, `refused`,
  `unreachable`, `invalid_response` and `socket_error`.
- Capability advertisement in config sync is probed per Agent run: base
  `tcp`, `dns`, `https`, `netlink`; `icmp_v4` and/or `icmp_v6` only when that
  ICMP probe socket can be opened; `passive_tcp` and `passive_dns`
  only while passive quality is available. Passive availability is set after
  the quality dataplane loads and cleared with passive mode when the reader or
  tick fails; when unavailable, effective `passive_enabled` is masked false
  with ACK reason `passive_unavailable`, and Pro depth is unavailable. When
  offload is enabled or unknown, retransmission is unavailable while other
  quality continues. Detailed per-platform capability matrices and
  default-on platform validation remain open.

### Free basic vs Pro depth; local-only data

**Design and status.** Basic covers passive TCP handshake/DNS/gateway/client
summaries and explicitly enabled active probes (ICMP, TCP, DNS, HTTPS) to
confirmed targets, with no Pro license required. Pro adds deep
client/application detail (zero-window, ECN/ECE/CWR, client latency,
attribution detail), optional retransmission estimates and congestion events.
Pro features are off by default, require an active Pro license on the
Collector, and are presented only in the local Controller UI/API. Without an
active license or when local analysis is unavailable, Pro falls back to basic
and never affects traffic or policy. Pro-only resources and filters return a
permission error (`403`) without an active license, and Pro depth settings
writes require Pro. The Agent does not perform application-level analysis.

All quality data remains local-only. Pro analysis retains no packet payloads;
bounded diagnostic samples are memory-only and never logged, persisted or
returned by queries.

### Local hard limits and locks take precedence; config sync desired/effective/ACK

**Design and status.** Per-gateway config reconciles through
`POST /v1/agent/quality/config/sync` with authenticated gateway identity.
Collector records desired snapshot and ACK; local hard limits/locks/UCI,
disk/memory guards and unsupported platform flags cap or veto desired values.
Desired is intent; effective is the intersection in force on the Agent. Local
changes produce a new effective report/ACK; identical revisions are
idempotent; ACK ordering tolerates retries and stale snapshots.

**Implemented.**
- Collector tables `quality_config_desired`, `quality_config_ack` and
  `quality_config_audit` (last 128 revisions) track epoch (random UUID),
  revision, settings protobuf and SHA-256 lower-case hex digest. First sync
  creates defaults `enabled=true`, `passive_enabled=true` at revision 0.
  `PUT /internal/quality/config` (and `/api/quality/config`) requires
  `If-Match` or `X-Expected-Quality-Revision`, validates settings (including
  Pro-only settings), bumps revision only when the digest changes, and
  rejects stale revisions with `409 revision_conflict`. An ACK is
  current for Collector config status only while epoch/revision/hash match
  and it is younger than 120 seconds; otherwise status shows `pending` or
  `offline`.
- Agent local config (`[network_quality]`, `NETQMON_QUALITY_*`, UCI
  `quality_*`) supports explicit fields, `locked_fields` and
  `remote_config_enabled` (false -> `local_disabled`), limits
  (`max_concurrent_probes` 1–4 default 4, `max_targets` 1–8 default 8,
  `max_probe_streams` 1–32 default 16, `queue_max_bytes` 4 KiB–1 MiB default
  1 MiB, `timeout_ms` 200–10000 default 2000, `interface_interval_seconds`
  5–60 default 5), target/method/WAN/address policy, `source_address` and
  `dns_tcp_fallback`. Explicit local fields and `locked_fields` win over
  remote desired values; targets are truncated to
  `min(max_targets, max_probe_streams)`, timeouts clamped to the local cap,
  targets enabled only when confirmed and permitted by method/WAN/address
  policy, and feature flags masked by dependencies and Pro availability.
  While the ACK is `local_disabled`, remote desired values are ignored and
  effective flags remain locally disabled or limited. The Collector accepts a
  current `local_disabled` ACK as effective config alongside
  `applied`/`partial`.
- Agent config sync keeps the highest snapshot revision/epoch for 24 hours to
  reject rollback; validates digest and epoch consistency; sends status
  `applied`, `partial` (reasons `local_limit`, `passive_unavailable`),
  `rejected`, `local_disabled` or `pending`.
  Config sync uses a jittered exponential delay starting from a 30 s base and
  capped at 900 s on rejection, invalid response or retryable error, honors
  positive `Retry-After` on 429/503 capped at 900 s, and waits 900 s after
  404/405 from an older Collector. Ingest uses jittered exponential 1–900 s per
  batch within its 30-minute queue age, honors `Retry-After` on 429/503 up to
  900 s, pauses 401/403 until credentials refresh, waits 900 s on 404/405, and
  does not replay batches rejected with 400/409/413/415/422 (they count as
  drops).
  A quality session is bound to the full gateway credential: any credential
  change ends the current session, starts a new random stream ID and reruns
  config sync.
  Committed batch health is stored per gateway/current stream; status exposes
  `dropped_windows` (adding reason `queue_drop` when non-zero) and
  `last_report_ms`, without summing across retries or inheriting after
  re-enrollment. **Open items:** preset catalogue/confirmation audit event
  fields, offline lock conflict reconciliation and replay/negative-path tests
  remain to be validated beyond the current protocol/config tests.

### Presets require explicit confirmation

**Design and status.** Presets are suggestions, not consent. Selecting a
preset creates a desired revision only; it is not active until the Agent ACKs
that revision with confirmation recorded for active and Pro features. The
Collector never displays a sent preset as enabled before the gateway ACK;
basic passive remains the only default-on behavior.

**Implemented.** The UI settings panel offers `1.1.1.1`, `8.8.8.8`,
`upstream-gateway.invalid` and `system-dns.invalid` presets (plus manual
targets). Each new target is a draft with `confirmed=false` and `enabled=true`;
the save button is disabled while any enabled target is unconfirmed, editing
a target clears its confirmation, and `validate_settings` rejects
`enabled && !confirmed` and requires Pro depth settings to have an active
enabled confirmed target. API/UI distinguish desired, last effective and ACK
status/reasons; Pro features still require an active Pro license and the
Agent's effective ACK. The dynamic `.invalid` presets resolve only at probe
time (default-route gateway for `upstream-gateway.invalid` with method ICMP;
first matching nameserver from `/etc/resolv.conf` for `system-dns.invalid`
with DNS port 53) and remain subject to local allowlist/private-address
policy; details and consent text are in the
[operations guide](../network-quality.md#active-probing-consent-and-privacy).

### Pressure-adaptive downsampling with explicit report coverage

**Design and status.** Collection adapts under Agent/Collector pressure:
normal -> reduced active cadence/paused probes -> reduced sampling/detail ->
detail dropping while preserving basic summaries -> quality-only write
rejection. Optional Pro detail is sacrificed before basic summaries and
before traffic/policy paths. Reports carry coverage metadata and ordered
degradation reasons; consumers distinguish healthy, not sampled, dropped,
timed out and expired detail.

**Implemented.** Agent reader adjusts sampling levels from PSI, ring loss/
busyness and queue state; active scheduler uses a token bucket/concurrency
limit with `skipped_budget` outcomes; probe queue limits age/drop; coverage
observations carry reason codes (`event_drop`, `wan_available`,
`wan_unavailable`, `wan_unknown`, `netlink_unavailable`, route reasons);
metrics carry eligible/observed/excluded/dropped counters and window health
counts drops. Collector suspends detail at 232 MiB and rejects ingest at the
248 MiB guard while retaining basic summaries where recorded. **Open items:**
full pressure hysteresis, slow/blocked store tests, detailed degraded-reason
ordering and coverage parity across Local/ClickHouse remain validation items.

### Retention and global 256 MiB budget thresholds

**Design.** Retention is 90 days for basic summaries and 30 days for detail
(configurable within local bounds). The quality store has a global 256 MiB
cap over DB + WAL + SHM together, not per gateway or stream:

| Combined DB + WAL + SHM | Action |
|---|---|
| 192 MiB | **Evict**: at most **500 rows** (oldest/expired detail, preserving basic summaries) in a bounded transaction of **≤20 ms**; then `PRAGMA incremental_vacuum(256)` and `PRAGMA wal_checkpoint(PASSIVE)` (`auto_vacuum=INCREMENTAL` required). |
| 232 MiB | **Reject detail + RESTART**: reject new detailed observations (continue basic summaries where safe and mark coverage) and run `PRAGMA wal_checkpoint(RESTART)`. A long reader that pins a snapshot makes RESTART return busy; keep the pressure state and retry with backoff, never claim success. |
| 248 MiB | **Reject new metrics**: reject new quality metric writes with HTTP **503**, `Retry-After` and reason **`storage_pressure`**; retain health and config sync under a small reserved **micro-quota** so state reporting and effective config still work. Traffic and policy remain untouched. |
| 256 MiB | **Hard limit**: global ceiling; reject/stop any quality write that would exceed it, enter guarded local state and alert. The health/config micro-quota stays within the cap and never pushes the store over 256 MiB. |

**Current source.** Retention levels are target/gateway/interface 10 s×1 day,
1 min×7 days, 15 min×30 days, 1 h×90 days; client/application detail 1 min×1
day, 15 min×7 days, 1 h×30 days; receipts 1 day.
The store uses a 192 MiB soft watermark, 232 MiB detail cutoff, 248 MiB guard,
252 MiB control-write limit and projected-main-file check at 236 MiB, with
SQLite `max_page_count=61440` (~240 MiB) as a backstop; the synthetic harness
asserts the combined 256 MiB ceiling. At 192 MiB, detailed bucket retention
age is cut to one quarter; at 232 MiB new detail projections stop, basic
bucket retention age is halved (detail stays at one quarter), and `RESTART`
is attempted with a 10 ms busy timeout. If a pinned reader blocks `RESTART`,
maintenance returns without rewriting pages to preserve the control reserve.
At 248 MiB non-health ingest returns `503 storage_pressure`
(`Retry-After: 30`); health-only batches (empty observations with health) are
accepted only below 252 MiB, and config sync/UI config saves require the store
below 252 MiB. Maintenance deletes up
to 500 rows/20 ms, vacuums incrementally and checkpoints `PASSIVE`; at/above
232 MiB it runs `RESTART` and truncates when possible with short busy
timeouts. Periodic maintenance re-evaluates rather than using explicit
hysteresis; long-reader checkpoint contention is exercised by the real-store
pinned-reader test below, while explicit retry/backoff and production Linux
WAL/SHM accounting remain unverified. Detail expiration is visible as
missing/partial coverage; there is no quality schema version migration in this
revision.

**Synthetic local capacity experiment (not a production hard-limit proof).**
Run:

```sh
cargo run --locked --manifest-path scripts/benchmark/quality_sqlite/Cargo.toml
```

Bundled SQLite 3.53.2 on Linux x86_64 dev (three runs, 205008 rows):
500-row eviction took **7192/6307/5429 µs**; with a pinned read transaction,
`wal_checkpoint(RESTART)` at 232 MiB returned busy; after the 248 MiB stop,
the health write succeeded with total size **261728824 bytes** =
`54837248` main + `206465592` WAL + `425984` SHM; releasing the reader and
`wal_checkpoint(TRUNCATE)` left WAL at 0 bytes; SQLite backup API reopen
passed `quick_check` and totals/health matched. The archived macOS arm64
baseline (SQLite 3.43.2) records **1823/2115/2024 µs** (median 2024 µs). These
synthetic observations do not prove production hard limits, Linux filesystem
headroom, production concurrency, eBPF/WAL/SHM accounting or platform limits.

**Pinned-reader WAL pressure test (current).** Run with `TMPDIR` set to a
writable temporary directory:

```sh
cargo test --locked --release -p netqmon-storage --test quality_wal -- --ignored --nocapture
```

The real `QualityStore` with a pinned SQLite read transaction reached
`IngestError::Pressure` at batch **1355** with main + WAL + SHM totaling
**259783152 bytes** (within the 256 MiB physical cap); the rejected batch left
no receipt, high-water mark or bucket update. A health-only batch then
committed under the control reserve, replay returned the same ACK without
growing main/WAL/SHM or duplicating receipts, and maintenance with the reader
still pinned skipped deletions and page rewrites. After releasing the reader,
maintenance evicted expired rows, restored space below the soft watermark,
truncated the WAL and re-enabled metric writes; a reopened store passed
`PRAGMA quick_check`. This is single-host synthetic evidence, not a production
hard-limit or Linux filesystem proof.

### Resource budgets: Agent and Collector

**Design gates.** Agent full RSS plus BPF memory increment at most **+8 MiB**
and CPU at most **+2 percentage points** of one core; Agent static ELF
increment at most **+1.5 MiB**; Collector RSS increment at most **+32 MiB**
versus the baseline without quality under a reference workload. These are
gates to measure on isolated, documented Linux; exceeding a gate blocks
default-on or requires reduced scope/downsampling. Quality must not regress
telemetry ACK latency, policy sync or storage budgets.

**Current evidence.** The repository contains the synthetic SQLite benchmark,
the OpenWrt ELF measurement script (`scripts/benchmark/quality_elf.py`,
baseline `quality-elf-v1.2.1.json` for v1.2.1 stable IPKs), and the paired
Linux Agent comparison tool `tests/integration/quality_resources.py`. The tool
runs real baseline/current-build Agent binaries in isolated namespaces and records
PPS, single-core CPU%, RSS/PSS, BPF map memlock summed from unique `map_id`
entries in `/proc/<pid>/fdinfo`, and application-level UDP loss. Default
scenarios are baseline v1.2.1, quality-disabled, default-passive and
active-enabled; an opt-in active-only scenario is also available.

Measured medians on Debian x86_64 Linux with 2 CPUs, a 100 Mbps workload of
10,000 flows and 10,000 packets/s bidirectional UDP, 15 minutes × 3 rounds,
baseline v1.2.1 and current build; every scenario recorded no UDP loss:

| Scenario | RSS bytes | BPF fdinfo memlock bytes | Single-core CPU% |
| :--- | ---: | ---: | ---: |
| v1.2.1 baseline | 79675392 | 8716288 | 12.740 |
| quality disabled | 48467968 | 8740864 | 8.331 |
| passive | 51777536 | 9125888 | 8.374 |
| active only | 52264960 | 9125888 | 8.447 |
| active + passive | 52269056 | 9125888 | 8.416 |

The Agent RSS+BPF increment (≤ +8 MiB) and CPU increment (≤ +2 percentage
points) gates are met in all measured scenarios on this workload. Repeated
flow fields are accumulated as an incrementally encoded protobuf stream
preserving wire order, saturated byte/packet counters, and retry behavior.

Static ELF measurement across five OpenWrt architectures (`x86_64`,
`aarch64`, `armv7hf`, `riscv64`, `mipsel32r2`) for base and priority packages
passed sectionless-ELF/`sstrip` checks and native or QEMU `--version`
execution, with maximum growth 991,968 bytes versus v1.2.1 (within the
+1.5 MiB gate). A packaged-archive unpack and ELF byte-for-byte comparison for
OpenWrt 24.10 IPK and 25.12 APK across three architectures and both Agent
packages exists as separate packaging evidence; it has not been rerun for this
source tree, and no release has been published. This is a paired Agent
workload and packaging smoke measurement, not a physical-device,
peak-throughput or full-load result.

**Collector baseline.** Standalone development-build `linux_baseline.sh`
comparisons (3 × 100k requests per binary, v1.2.1 → current build, six
alternating rounds) recorded no OOM/swap, 100k HTTP 204 responses in every
round, peak RSS median 141,979,648 → 142,512,128 bytes, ingest p95/p99
-0.57%/+1.454%, and query p95/p99 +0.709%/-4.014%. These runs did not
concurrently refresh quality pages.

`tests/integration/quality_concurrent.py` adds concurrent quality refresh,
queries, writes, config sync and maintenance with exact cumulative traffic
checks. On a release-build Linux 2 CPU / 1 GiB / zero-swap host (`--duration
180s`, three alternating rounds, v1.2.1 baseline and current build), every
current-build round passed with 2700/2700 telemetry requests, 10800/10800
traffic queries and a completed quality workload, and exact upload/download
byte and packet totals matched on both the baseline and current build. The
unmodified v1.2.1 baseline returned three HTTP 500s (10797/10800 traffic
queries), so the comparison as a whole failed. The baseline binary and gate
thresholds were not changed. Pooled p95/p99 and peak RSS were: ingest
10.084/94.771 → 10.396/16.702 ms (+3.09%/-82.38%), traffic query
7.167/12.403 → 7.868/12.616 ms (+9.78%/+1.72%), and RSS 59.16 → 60.53 MiB
(+1.37 MiB). These are single-host measurements subject to run-to-run noise,
and the baseline's HTTP 500s limit confidence in the comparison; this is not a
clean overall pass. Telemetry ACK latency under concurrent quality load and
full performance acceptance remain outstanding. These items do not block the
unreleased v1.2.2-beta.3 beta, but **default-on expansion and formal release
still require the remaining validation below.**

### Platform degradation that protects traffic and policy

**Design.** Capability is advertised per Agent build/kernel/platform tier
after probe. On unsupported platforms or failed probes (ring-buffer support,
BTF-less/MIPS32 constraints, missing TC features), the Agent disables only
unsupported quality features, advertises effective capability and preserves
traffic telemetry and policy enforcement. Hooks follow existing attachment
rules: both hooks or clean rollback, dedicated handles/priorities,
non-replacement of foreign filters/qdiscs, journaled policy ownership
untouched; failures never leave a partial dataplane or alter verdicts. On the
Collector, unavailable Pro analysis or license degrades Pro to basic.

**Current source.** Quality uses isolated TC stages within the existing
flow program (no new hook ownership); if loading with passive quality fails,
the Agent logs `Retrying BPF load without passive quality` and loads the
normal dataplane; reader creation/tick failures disable passive quality,
clear its control map and mark passive availability false. Config sync
advertises base `tcp`, `dns`, `https`, `netlink`, adds `icmp_v4`/`icmp_v6`
when that ICMP probe socket can be opened, and adds `passive_tcp` and
`passive_dns` only while passive quality is available; when passive quality is
unavailable, effective passive and Pro depth flags are unavailable and the ACK
reports `passive_unavailable`. When offload is enabled or unknown,
retransmission is unavailable and other quality continues. Per-platform
capability matrices, BTF-less/MIPS32/tail-call interactions and router
validation remain outstanding.

### Unified scope and feature areas

**Design.** Active connectivity, passive observation and Pro depth share one
feature-gate/config model and a unified validation status, not separate
version promises. Each area still requires exit criteria and verification
evidence; none is called released or production-ready here.

- **Active connectivity:** independent ingest/dedup/ACK, single-writer
  `quality.sqlite3`, config sync desired/effective/ACK, health, explicit
  opt-in probes for ICMP/TCP/DNS/HTTPS to confirmed targets and local reads.
- **Passive observation:** passive TCP handshake/DNS/gateway/client/interface
  summaries, coverage/pressure/retention and platform degradation; traffic-side
  attribution boundaries for Pro depth.
- **Pro depth:** optional deep client/application detail, retransmission
  estimates and congestion events with an active Pro license, local
  presentation, off by default, and degrading to basic when unavailable.

## 4. Mapping to existing public source

### 4.1 `FlowKey`, flow lifetime and events

`crates/agent/src/flow.rs` defines the 44-byte BPF `flow_key` ABI (`ip_version`,
`protocol`, `direction`, `hook` 1 ingress/2 egress, `ifindex`, 16-byte
addresses, big-endian ports). `FlowCounters` carries packets, bytes, monotonic
`first_seen_ns`/`last_seen_ns` and `tcp_flags`.
`FlowRuntime::update_with_policy_ids` starts a lifetime when `first_seen_ns`
changes, emits `Active`/`Idle`/`End`, ends a direction on FIN/RST via
`tcp_close_evidence`, and computes boot-scoped `policy_flow_id` with SHA-256
over boot id, raw key bytes and `first_seen_ns`. That `policy_flow_id` is
traffic-side only; quality does not depend on, derive from or reuse it.
Quality stream identity uses random 128-bit `quality_stream_id` and never
`boot_id`. Passive observation reuses
accumulated TCP flags without changing traffic flow map layout or lifecycle
state; quality maps are dedicated (`quality_control`, `quality_stats`,
`quality_flows`, `quality_syn`, `quality_packet`, `quality_events`).

### 4.2 `normalization.rs` and `conntrack.rs`

`normalize_with_resolution` calls `ConntrackContext::resolve(key)`, converts
a hit to original orientation via `original_orientation`, then classifies
endpoints through topology into `NormalizedFlow` (`client_addr/port`,
`remote_addr/port`, segments, `direction` Upload/Download/Internal/Unknown,
`scope` Client/RouterLocal/Internal/Tunnel/Ignored/Unknown, `path_type`,
`NatInfo` source/destination NAT, `resolved`). Conntrack comes from
`/proc/net/nf_conntrack` or `/proc/net/ip_conntrack` snapshots resolving
original/reply/reversed forms; `ProxySocketContext` handles accepted local-proxy
sockets whose translated reply tuples may not appear in conntrack. Snapshots
can miss or change.

Quality uses normalized endpoints, direction, scope and NAT flags as display
dimensions; only client-scoped observations contribute to client summaries and
gateway DNS includes explicit client-to-router/forwarded scopes. A conntrack
miss is provisional; pending quality events wait for the next shared snapshot
rather than refreshing conntrack on the packet path, and unresolved evidence is
excluded/reported rather than merging identities. Client association is never
synthesized from `ProxySocketContext` or a NAT tuple alone.

### 4.3 `FlowAttribution` and unknown attribution

`FlowAttribution` in `crates/storage/src/lib.rs` carries optional `domain`,
`organization_id`, `application_id`, `category_id`, `traffic_role`,
`protocol_id`, per-dimension confidences, `confidence`, `reason` and
`evidence_json`. `known_dimension` treats empty or `"unknown"` as unknown;
merge improves a dimension only with a known value and higher score (or tie
per `TiePreference`); fallback category/role only update when appropriate. Late
evidence is preserved; `Flow::new` validates finite confidences and domain
normalization at the storage boundary.

Quality represents insufficient or ambiguous attribution explicitly as
`unattributed`/`unknown` and does not let generic evidence replace a known
application. With Pro depth enabled, application-level detail requires known
attribution; unknown slices stay visible with coverage. Application-level
detail remains a Pro feature requiring an active Pro license; evidence is
never overwritten with a guess.

### 4.4 Existing wire and storage boundaries unchanged

- `crates/protocol/proto/netqmon/v1/telemetry.proto` and
  `crates/protocol/src/policy.rs` (`POLICY_WIRE_VERSION = 1`) are compatibility
  contracts; quality adds `crates/protocol/proto/netqmon/v1/quality.proto` and
  `/v1/ingest/quality` plus `/v1/agent/quality/config/sync`.
- `crates/storage/src/dedup.rs` establishes the durable atomic boundary for
  traffic batch identity `gateway_id + boot_id + sequence`. Quality repeats a
  separate durable boundary in `quality.sqlite3` with
  `gateway_id + quality_stream_id + sequence`, random 128-bit stream id, no
  `boot_id`, same-digest idempotent ACK, different-digest conflict and
  high-water admission (the pending-window/gap portion remains pending as
  noted above).
- `crates/collector/src/sample_ingest.rs` shows the isolated bounded sample
  route; quality uses its own durable single-writer store, not an in-memory
  queue, and traffic reconciliation exits `behavior`/storage commit paths
  without changing them.

## 5. Attribution boundary: explicit unknown and Pro authorization

Quality shows client or application attribution only when evidence is
unambiguous. Insufficient, ambiguous or conflicting evidence remains
explicitly unknown and visible with coverage rather than guessed, including
across retries and restarts. Application-level detail remains a Pro feature
that requires an active Pro license and is available only in the local
Controller UI/API; quality attribution never changes traffic accounting or
policy enforcement.

## 6. Storage schema and config sync shape (current)

`migrations/quality/001.sql` plus service-created tables:

- `quality_streams(gateway_id, stream_id, highwater, ingested_at)` — durable
  monotonic sequence admission; no `boot_id`.
- `quality_receipts(gateway_id, stream_id, sequence, digest, ingested_at)` —
  retry/conflict proof (1-day retention; highwater tombstone handles older
  sequences).
- `quality_agent_health(gateway, stream, seen, health)` — latest committed
  `QualityHealth` per gateway/stream (including optional `sampling_level`);
  status exposes it only for the current ACK stream and adds reason
  `queue_drop` when `dropped_windows > 0`.
- `quality_bucket(gateway_id, dimension, width_ms, at_ms, id, method, family,
  path, config_revision, stats, latest_observed_at, ingested_at)` — additive
  rollup buckets for target/interface/gateway/client/application dimensions
  (including detail-level rollups); `quality_windows_10s` and `quality_targets`
  views.
- `quality_config_desired`, `quality_config_ack`, `quality_config_audit` —
  desired/effective/ACK and pruned configuration audit.

Config sync wire (`QualityConfigSyncRequest` / `QualityConfigSyncResponse`):

```
POST /v1/agent/quality/config/sync
Authorization: Bearer <agent token>
Content-Type: application/x-protobuf
Content-Encoding: optional

Request: gateway_id, stream_id, quality_protocol_version,
         capabilities[], ack {config_epoch, revision, hash, status, reasons[],
         effective QualitySettings}, locked_fields[]
Response: gateway_id, stream_id, quality_protocol_version,
          snapshot {config_epoch, revision, hash, desired QualitySettings}
```

`QualitySettings`: `enabled`, `passive_enabled`, `active_enabled`,
`targets[]` where each target has `id`, `label`, `host`, `family`, `method`,
`port`, `path`, `interval_seconds`, `timeout_ms`, `enabled`, `confirmed`.
Pro depth settings are available only with an active Pro license.

## 7. Compatibility, recovery, privacy and invariants

- **Compatibility:** traffic protobuf and policy v1 unchanged; no SQLite
  control-plane/traffic migration; no ClickHouse migration for quality.
  Older agents ignore the endpoint; older collectors return 404/405 and agents
  degrade quality (900-second wait) without affecting telemetry/policy.
  Quality wire additions are optional (`QualityHealth.sampling_level` is
  ignored by older Collectors and omitted by older Agents), and status/API
  additions (`physical_bytes`, `wal_bytes`, `retained_days`,
  `sampling_level`) are additive JSON fields/routes.
  Quality can be disabled/turned off without changing existing paths. A
  temporary-store upgrade/rollback/re-upgrade lifecycle check exercises
  rollback/re-upgrade and dedup preservation. Pro license lifecycle is outside
  the public compatibility checks.
- **Recovery:** WAL plus atomic stream/high-water/receipt/fact commits; restart
  continues from durable admission and retention bookkeeping; SQLite WAL
  recovery is used as provided. Online backup is available through
  `QualityStore::backup_existing` and `netqmon-collector quality-backup
  SOURCE DESTINATION` (read-only `NOFOLLOW` schema-1 source, SQLite backup API
  to a temp file, `PRAGMA quick_check`, fsync, no-clobber mode-0600 publish);
  there is no HTTP backup endpoint. Online backup plus the offline (Collector
  stopped) backup/restore procedure are documented in the operations guide,
  but corruption/truncated-tail, stale-sidecar and restore failure-mode tests
  remain outstanding.
- **Invariants:** accounting integrity, retry/ordering, lifetime identity,
  QoS ownership, ABI stability, platform evidence, crash recovery, public
  contract stability, bounded work/retention and explicit unknown/partial
  coverage. Quality never weakens policy enforcement or traffic dedup.
- **Privacy:** aggregate/header-derived quality and memory-only bounded
  samples; no payload persistence; local-only data, no cloud upload path.
  Pro analysis is local-only and retains no payloads; bounded diagnostic
  samples are memory-only and never logged, persisted or query-returned.
  Active probes are explicit opt-in, rate-limited, allowlisted/denylisted and
  carry no user data; `.invalid` presets resolve dynamically but remain
  subject to target confirmation and address policy. Detail expires before
  summaries; drops/backlog are visible via coverage.
- **Resource/operations:** quality has its own backpressure/metrics under the
  global 256 MiB design cap; at 248 MiB new metrics get 503 with `Retry-After`
  and `storage_pressure`, while health-only batches are accepted below the
  252 MiB control-write limit and config control writes share that
  reserve. Traffic 503 capacity semantics remain traffic-specific. The single
  writer serializes ingestion and checkpoints; `status`/`config` and in-memory
  stores use the serialized path while other queries use independent read-only
  readers (up to six concurrent query slots, 2-second progress handler) and
  release snapshots after each request.

## 8. Verification plan and current evidence

Documentation checks:

- `make check-docs` — document/link/Make-target checks (Python 3.11+ on `PATH`).
- `python3 scripts/checks/contracts.py docs` — equivalent doc check.
- `cargo metadata --locked --no-deps --format-version 1`.
- Trailing-whitespace check on changed Markdown files.

Useful source and synthetic checks recorded in this revision:

- Protocol integration tests in `crates/protocol/tests/quality.rs` cover
  quality wire types, settings serde/validation boundaries, canonical
  settings hashing, bounded batch encoding/limits, zstd/decode errors and
  independence from telemetry/sample messages. Run
  `cargo test --locked -p netqmon-protocol --test quality`.
- Storage integration tests in `crates/storage/tests/quality.rs` cover schema
  admission and retry/conflict/tombstone replay, retention and maintenance
  pressure, independent read-only readers (`PRAGMA query_only`, cache bounds,
  held read-transaction snapshots, in-memory fallback) and online backup
  snapshots with invalid-source, schema-version, symlink and destination
  overwrite refusal. Run
  `cargo test --locked -p netqmon-storage --test quality`.
- `crates/storage/tests/quality_fanout.rs` covers half-open minute/rollup
  boundaries, source-key deduplication and filter consistency across pages,
  and an ignored 24-hour 32-client fanout stress check
  (`cargo test --locked --release -p netqmon-storage --test quality_fanout -- --ignored --nocapture`
  with `TMPDIR` pointing at a writable temporary directory). In one macOS
  arm64 release run with mixed legacy and sparse statistics JSON and an
  unaligned full-day window, all three pages matched expected keys and totals;
  the slowest page was 84.916 ms before and 6.406 ms with the segmented
  detail-list query (one run, not p95), using the unchanged 2-second SQLite
  progress budget.
- Real-store pinned-reader WAL pressure test in
  `crates/storage/tests/quality_wal.rs` covers `IngestError::Pressure`,
  control-reserve health-only commits and idempotent replay, pinned-reader
  maintenance skip, post-release recovery and `PRAGMA quick_check`. Run
  `cargo test --locked --release -p netqmon-storage --test quality_wal -- --ignored --nocapture`
  with `TMPDIR` pointing at a writable temporary directory; the local
  measurement reached Pressure at batch 1355 with main + WAL + SHM totaling
  259783152 bytes.
- Deterministic synthetic golden fixtures and independent oracle under
  `tests/checks/{quality_golden.py,quality_oracle.py,fixtures/quality/golden.json}`
  are exercised by `tests/checks/test_quality_golden.py`; run
  `python3 -m unittest tests/checks/test_quality_golden.py` or the whole
  `tests/checks` suite. They cover RTT/loss/jitter/DNS/NAT/IPv6/tuple reuse/
  policy-blocked/expiry/wall-clock/probe timeout/exclusion cases on synthetic
  inputs, not live kernel behavior.
- Real Agent/Collector integration tooling
  `tests/integration/quality_agent_e2e.py` has passing isolated Linux evidence
  in local and opt-in ClickHouse traffic modes against a real ClickHouse
  server, including Agent/Collector restart, durable dedup replay, API/auth
  checks and preservation of ClickHouse traffic with quality remaining in
  `quality.sqlite3`; the test exercises the free basic tier. Its static and
  self-tests in `tests/integration/test_quality_agent_e2e.py` cover ClickHouse
  opt-in validation, SQL refusal, redaction and environment isolation.
- Collector lifecycle test `tests/integration/quality_upgrade.py` drives real
  v1.2.1 and current-build Collector binaries through
  v1.2.1 → current → v1.2.1 → current on a temporary local store with loopback
  sockets and synthetic credentials. Passing evidence covers: v1.2.1 never
  creates, opens or changes `quality.sqlite3*`; default active probing stays
  off; config updates, quality batches, stream high-water marks and dedup
  receipts survive rollback and re-upgrade; exact replay stays idempotent, a
  changed payload at the same sequence returns HTTP 409 without mutating
  state, and the same stream continues with a new sequence.
- Paired resource comparison `tests/integration/quality_resources.py`
  (baseline v1.2.1, quality-disabled, default-passive and active-enabled
  default scenarios plus opt-in active-only; `--smoke` short run or default
  15 minutes × 3 rounds; local backend only) records PPS, single-core CPU%,
  RSS/PSS, BPF fdinfo memlock and UDP loss and includes `--self-test`.
  Measured medians and scope limits are under
  [Resource budgets](#resource-budgets-agent-and-collector): all measured
  scenarios met the paired Agent RSS+BPF and CPU gates with no UDP loss on the
  documented isolated Linux workload. Standalone development-build
  `linux_baseline.sh` and concurrent `quality_concurrent.py` results are
  recorded under [Resource budgets](#resource-budgets-agent-and-collector);
  the concurrent current-build rounds passed, but the unmodified baseline's
  archive-lock HTTP 500s kept the overall comparison from passing.
- Concurrent quality comparison `tests/integration/quality_concurrent.py`
  compares a v1.2.1 baseline Collector with the current build under fixed
  telemetry ingest and traffic-dashboard query load while the current build
  ingests passive quality observations and polls
  `overview`/`series`/`clients` across the 30-second maintenance interval.
  Default profile is three alternating paired rounds of 45 seconds per role
  (`--smoke`: one 35-second paired round); loopback sockets, a temporary
  directory and synthetic credentials only. It checks independently expected
  upload/download byte and packet totals exactly against client-accepted
  telemetry and both traffic API points/breakdown, and gates pooled request
  p95/p99 and per-process peak RSS growth. The release-build Linux 2 CPU /
  1 GiB / zero-swap run with `--duration 180s` is recorded under
  [Collector baseline](#resource-budgets-agent-and-collector): current-build
  rounds passed, but the unmodified v1.2.1 baseline's archive-lock HTTP 500s
  prevented an overall pass.
- Browser E2E coverage in `apps/controller-ui/tests/e2e/network-quality.spec.ts`
  checks auth, API envelopes, config preconditions/conflicts, route loading
  and language rendering against the local mock collector. Run via
  `make check-full` or the UI Playwright suite after installing locked pnpm
  dependencies and Chromium.
- Synthetic SQLite pressure experiment (`quality_sqlite`) and OpenWrt payload
  baseline script (`scripts/benchmark/quality_elf.py`) are selected by
  `make check-full`/`make check-changed` through `scripts/checks/gate.py`;
  the checked-in ELF baseline is the published v1.2.1 stable measurement.
  Static ELF growth was measured separately across five OpenWrt architectures
  for base and priority packages (section 3): maximum growth 991,968 bytes,
  within the +1.5 MiB gate, with sectionless-ELF and native or QEMU `--version`
  checks passing. A packaged-archive unpack and ELF byte-for-byte comparison
  for OpenWrt 24.10 IPK and 25.12 APK across three architectures and both
  Agent packages exists as separate packaging evidence; it has not been rerun
  for this source tree, and no release has been published.
- Longer local diagnostic tools are available but are not production or
  all-platform performance evidence: `tests/integration/quality_soak.py` runs
  a real temporary Collector with a synthetic Agent (default profile 24 hours;
  `--smoke` is the short run used in CI) and checks ingest, config, outage
  replay, restart and retention behavior. An earlier Linux 24-hour run ended
  with HTTP 503 from the final clients API before database integrity checks
  ran and does not count as passed. A Linux 2 CPU / 1 GiB / zero-swap
  24-hour synthetic-Agent run passed: 17,281/17,281 batches, 1,149,121
  observations, zero queue drops, an 1,800-second outage backlog of 360
  batches / 23,760 observations drained on recovery,
  restart/config/idempotent-conflict/retention checks passed, 50 clients
  returned, `quick_check` was `ok`, and peak DB+WAL+SHM was 81,748,520
  bytes. It did not cover real-Agent 24-hour TTL and has not been rerun for a
  full day since subsequent source changes.
  `crates/storage/tests/quality_load.rs` contains an ignored three-gateway
  90-day `QualityStore` load check
  (`cargo test --locked -p netqmon-storage --test quality_load -- --ignored
  --nocapture`) with synthetic hourly/two-minute buckets and 300/500 ms hot and
  cold query p95 budgets; it writes a local report under `target/quality-load`.
  These tools do not establish full performance acceptance.
- Device/router validation covers lifecycle only; router dataplane behavior,
  capability matrices and hardware performance remain outstanding.
- UI/collector source and mock E2E verify the dashboard/config flow shapes;
  browser E2E does not cover live Rust handlers or a live Collector/Agent.

Required before formal release, validation completion or default-on expansion
(not required for the unreleased v1.2.2-beta.3 beta; beta users validate on
their own networks, and these items remain unverified and are not claimed as
passed):

- Protocol/ingest: bounded pending-window/gap behavior and richer ACK fields
  if retained in scope; request limits/backpressure; crash/restart, duplicate/
  conflict/gap/retry matrix; endpoint/peer coverage for status diagnostics and
  optional `sampling_level` old/new peer compatibility.
- Storage: path configuration, reader contention model, busy timeouts under
  concurrent writers/readers, WAL checkpoints, online backup/restore failure
  paths, stale sidecars, corruption/truncated tail, page/freelist/WAL/SHM
  sizing, single-writer concurrency, threshold/hysteresis and slow-store
  tests; Linux WAL/SHM accounting. Basic read-only reader, backup source/
  overwrite refusal and the pinned-reader WAL pressure/recovery test now run
  in storage tests.
- Attribution presentation: insufficient, ambiguous or conflicting evidence
  stays explicitly unknown and visible with coverage, and application-level
  detail remains gated by an active Pro license (ClickHouse traffic
  preservation and restart/replay pass above).
- Configuration: preset catalogue/confirmation audit fields, offline lock
  conflicts/reconciliation, local precedence and error-path tests; config
  update, restart and rollback persistence have lifecycle coverage in
  `quality_upgrade.py` above.
- Capability/pressure: per-platform capability advertisement and default-on
  set, BPF ABI/platform checks, no traffic/policy regression proof, pressure
  thresholds/hysteresis/coverage schema, slow-store tests and no traffic ACK
  latency regression; Agent RSS+BPF/CPU and static ELF gates pass on the
  documented measured workload and architectures. Standalone and concurrent
  Collector baseline results are recorded above (the concurrent current-build
  rounds passed, but the unmodified baseline's archive-lock errors prevented
  an overall pass); telemetry ACK latency under concurrent quality load,
  peak-throughput and full load remain outstanding. The synthetic-Agent
  24-hour soak passed above, but real-Agent 24-hour TTL and a post-change
  full-day rerun remain open; `doctor` probes, TCX/netlink/MIPS tail-call
  interaction and OpenWrt/router/hardware validation remain unverified until
  authorized (device evidence covers lifecycle only).
- UI verification beyond mock collector against live Rust handlers; release
  exit criteria/review owners.

Host-side documentation and synthetic checks cannot establish Linux eBPF,
production WAL/SHM accounting or platform behavior.

## 9. References and inspected public sources

Companion decision note is linked at the top; operator/API/recovery details
are in [../network-quality.md](../network-quality.md). Public sources
inspected: `bpf/{flow.bpf.c,include/netqmon_quality.h}`;
`crates/agent/src/{config,linux}.rs`, `crates/agent/src/quality/*`,
`crates/agent/src/quality_passive/*`; `crates/protocol/proto/netqmon/v1/
quality.proto`, `crates/protocol/src/quality.rs`,
`crates/protocol/tests/quality.rs`; `crates/storage/src/quality/*`,
`migrations/quality/001.sql`; `crates/collector/src/quality/*`,
`crates/collector/src/{http_ingest,sample_ingest,lib}.rs`;
`apps/controller-ui/components/dashboard/
{network-quality-dashboard.tsx,quality/*}`, `apps/controller-ui/lib/quality.ts`,
`apps/controller-ui/tests/e2e/network-quality.spec.ts`;
`tests/checks/{quality_golden,quality_oracle}.py`,
`tests/integration/{quality_agent_e2e,quality_concurrent,quality_resources,quality_soak,quality_upgrade}.py`,
`tests/integration/test_quality_*.py`,
`crates/storage/tests/quality_fanout.rs`,
`scripts/benchmark/quality_sqlite/src/main.rs`,
`scripts/benchmark/quality_elf.py`; `docs/architecture.md`,
`docs/subsystems/{data,dataplane}.md`, `docs/storage-budgets.md`,
`docs/agent-cli-reference.md`, `docs/controller-configuration.md`,
`docs/testing.md`, `docs/network-quality.md`.

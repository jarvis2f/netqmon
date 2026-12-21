# Network quality operations, API and recovery

Network quality adds local DNS, TCP handshake, interface, active-probe and
congestion observations per gateway without changing traffic accounting or
policy enforcement. This page covers the current implementation, its public
interfaces, consent and privacy rules, troubleshooting, and backup, restore
and rollback. Design notes are in
[network-quality-v1.2.2.md](design/network-quality-v1.2.2.md).

> **Status.** The quality protocol, storage, agent observation and probe paths,
> collector endpoints, local UI and deep-analysis integration are present in
> this source tree, but validation is incomplete and the feature is released as
> a beta, not production-ready. Isolated Linux validation covers the
> real Agent/Collector path in local and ClickHouse traffic modes (including
> active TCP/DNS/ICMP probes, restart and idempotent batch replay). On one
> documented isolated Linux workload (15 minutes × 3 rounds medians), the
> Agent RSS+BPF and CPU budgets were met in every measured scenario with no
> UDP loss, and static ELF growth across five architectures stayed under the
> +1.5 MiB gate (maximum 991,968 bytes). A synthetic-Agent 24-hour soak on
> Linux 2 CPU / 1 GiB / zero-swap completed and passed: 17,281/17,281 batches,
> 1,149,121 observations, zero queue drops, an 1,800-second outage backlog
> drained after recovery, restart/config/idempotent-conflict/retention checks
> passed, 50 clients returned, `quick_check` was `ok`, and peak DB+WAL+SHM was
> 81,748,520 bytes. Router Linux eBPF/TC behavior, peak throughput, real
> congestion-engine load, multi-platform capability evidence, online
> backup/restore failure modes, telemetry ACK latency under concurrent quality
> load and full performance acceptance remain outstanding. Do not treat this
> feature as production-ready.

## Capabilities, tiers and degradation

| Capability | Default | Tier |
| :--- | :--- | :--- |
| Passive observation (TCP handshake, SYN retries/resets/incomplete, DNS latency/rcode, interface and coverage summaries) | On for supported Linux agents when quality is enabled | Basic tier; Pro not required |
| Active probes (ICMP, TCP connect, DNS, HTTPS) | Off; each target explicitly enabled and confirmed | Basic tier; Pro not required, local target policy applies |
| Deep client/application detail (zero-window, ECN/ECE/CWR, client latency, attribution links) | Off | Pro |
| Retransmission estimates and congestion events | Off | Pro |

- **Pro features.** Deep client/application detail, retransmission estimates
  and congestion events require an active Pro license. When Pro is unavailable
  or disabled, these views fall back to the basic tier without disabling
  traffic or policy. Deep analysis runs locally on the Collector; the Agent
  does not perform application-level analysis.
- **Degradation.** If the Agent cannot load the BPF program with passive
  quality, it retries the normal dataplane without quality and logs
  `Retrying BPF load without passive quality`; a later passive reader failure
  logs `Passive quality disabled` and leaves traffic and policy running. When
  passive observation is unavailable, passive and deep quality features stay
  off and the ACK reports `passive_unavailable`. Retransmission also requires
  software and hardware flow offloading to be explicitly disabled: the Agent
  omits the retransmission capability when offloading is enabled or cannot be
  confirmed disabled, while other quality features continue.
- **Capabilities.** Config sync advertises `tcp`, `dns`, `https` and `netlink`,
  adds `icmp_v4` and/or `icmp_v6` only when the corresponding ICMP probe socket
  can be opened, and adds `passive_tcp` and `passive_dns` only while passive
  quality is available.

## Active probing: consent and privacy

Active checks send real network traffic from the gateway. They are **off by
default** and require explicit per-gateway configuration plus explicit
confirmation of every enabled target:

- `QualitySettings.targets[].enabled` must be paired with
  `targets[].confirmed = true`; the protocol rejects an enabled but
  unconfirmed target. The UI resets confirmation whenever a target is edited
  and refuses to save active settings until every enabled target is confirmed.
- Selecting a preset only adds a target draft. Presets are not consent and do
  not start probes until the operator confirms the target, saves the settings and the gateway ACKs that effective configuration.
- Only confirmed destinations are probed. Local limits and policy can still
  veto them: `enabled`, `passive_enabled`, `active_enabled`, local
  `locked_fields`, `allowed_methods`, `allowed_wans`, `allowlist`,
  `denylist`, `allow_external_targets`, target count and timeouts.
- What each probe sends:
  - **ICMP**: echo request with a 24-byte random payload (no user data),
    matching the reply address, identifier, sequence and checksum.
  - **TCP**: connection establishment only; no application payload.
  - **DNS**: one recursive query for the root `NS` record with a random
    transaction ID to the configured DNS server; records RTT and rcode. When
    `dns_tcp_fallback` is true, a truncated UDP response is retried over TCP.
  - **HTTPS**: TLS connection with normal certificate/hostname verification
    and a `HEAD / HTTP/1.1` request with a `Host` header; only timing and the
    parsed status code are kept. No response body is stored.
- Probes are rate-limited and bounded: ICMP interval at least 2 s, other
  methods at least 10 s, interval at most 86400 s, timeout 200–10000 ms, at
  most 8 targets, concurrency 1–4 (default 4), a 4-token/8-per-second token
  bucket, and a queue limit (default 1 MiB) with 30-minute maximum age. Excess
  work is skipped (`skipped_budget`) or dropped and counted.
- `allowlist`, when set, is a strict allowlist of resolved IP addresses.
  `denylist` always wins. Unspecified, multicast, documentation and special
  addresses are denied. For custom targets, loopback requires an `allowlist`
  entry; other private addresses require an `allowlist` entry or an exact
  enabled local target with the same id and IP. Public targets require
  `allow_external_targets` not false (the default allows them). A hostname is
  resolved at probe time and every resolved address must pass the policy.
  Target `path` optionally binds the probe to an egress device and
  `source_address` binds a source IP.
- **Dynamic `.invalid` presets** are placeholders, not real DNS names:
  - `upstream-gateway.invalid` accepts only method `icmp`. At probe time the
    scheduler resolves it to the current unambiguous default-route gateway
    address and egress path for the selected address family. If no
    unambiguous default path exists, the probe reports `local_error` without
    sending traffic. A private gateway discovered this way is allowed by default.
  - `system-dns.invalid` accepts only method `dns` on port 53. At probe time
    it reads the first matching-family `nameserver` from `/etc/resolv.conf`
    and queries that address. A missing nameserver yields `local_error`.
    Private and loopback resolvers are allowed by default.
  - Both presets still require confirmation. Explicit allowlists, denylists,
    public address restrictions and special-address exclusions still apply.
    Custom IPs and hostnames get no such exception. Private and loopback
    results do not contribute to public WAN availability.
  - When an automatic probe reports only `local_error`, check the selected
    family, default route, resolver and gateway policy. Local failures are
    excluded from attempts and loss. OpenWrt's `quality_allowlist` is strict.
    Include every intended destination, including existing public probes.
- **Privacy and local-only data.** Passive quality uses flow/header-derived
  metadata, timing, counts, flags and rcode; it retains no packet payload.
  Active probes carry no user data and write no payloads to storage. Quality
  observations, derived data and coverage stay on the local Collector;
  no quality upload or cloud endpoint exists. Existing bounded packet-sample
  matching remains memory-only and is never logged, persisted or returned.
- **Local-only API.** Quality queries and configuration are served by the
  Controller UI/API on the local deployment. The internal quality router is
  only mounted on the loopback query listener and requires the session bearer
  token forwarded by the UI.

## Configuration and precedence

The agent reads local quality options from `[network_quality]` in
`agent.toml`, `NETQMON_QUALITY_*` environment variables (including the UCI
mapping) and the LuCI Advanced page. See the
[Agent CLI reference](agent-cli-reference.md#3-configuration-file-reference-agenttoml)
for the complete option list and defaults. Collector settings are documented
in the [Controller configuration](controller-configuration.md#29-network-quality-experimental).

The passive TCP handshake completion deadline is local-only configuration:
`handshake_timeout_seconds` (3–30 seconds, default 10) in `[network_quality]`,
`NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS`, or OpenWrt
`quality_handshake_timeout_seconds`. Values outside 3–30 fail local
configuration validation; an unset TOML/UCI option or environment variable
inherits the 10-second default. It is not part of Controller desired settings,
local lock fields, or the synced `QualitySettings` payload.

Per gateway, the Collector stores desired settings (initially
`enabled=true`, `passive_enabled=true`, everything else off) in
`quality.sqlite3`. The Agent POSTs its capabilities, locked fields and
last ACK/effective state to `/v1/agent/quality/config/sync` and receives the
desired snapshot. A quality session uses a random 128-bit stream ID and is
bound to the full gateway credential: any credential change (token rotation
or gateway change) ends the current session, starts a new random stream ID
and reruns config sync.

1. **Desired** is operator intent from the Controller. Saving settings does
   not activate them until the gateway applies them.
2. **Effective** is computed on the Agent as the intersection of local
   configuration, local locks, target/method/address policy, capability
   filters and, for Pro features, an active Pro license. Local fields set
   explicitly (or named in `locked_fields`) win over desired values;
   `remote_config_enabled = false` rejects remote changes
   (`local_disabled`). Target lists are truncated to
   `min(max_targets, max_probe_streams)`. Effective flags are masked:
   `passive_enabled` and `active_enabled` require `enabled`; Pro deep,
   retransmission and congestion flags require their local and target
   prerequisites and Pro.
3. **ACK** reports `applied`, `partial` (`local_limit`, `license_expired`,
   `passive_unavailable`, etc.), `rejected`, `local_disabled` or `pending`,
   with the effective settings and the desired settings digest. Config sync
   retries with a jittered exponential delay starting from a 30 s base and
   capped at 900 s on rejection, invalid response or retryable error; HTTP
   429/503 honors a positive `Retry-After` capped at 900 s, and 404/405 waits
   900 s. The Collector considers an ACK current for config status only while
   its hash matches the desired settings and it was
   seen within 120 seconds; an ACK with status `local_disabled` also supplies
   current effective settings.

The UI and API distinguish desired from last Agent-confirmed effective state
and show `ack_status`, `reasons`, and status `pending`, `stale` (>120 s),
`offline`, `disabled`, `partial`, `degraded`, `no_data`, `healthy` or
`unavailable`. Local locks or a conflicting ACK disable editing with an
explicit message. The dashboard submits the original settings with each edit to detect concurrent changes.

**Configuration changes.** When effective settings change, the Agent resets passive observation state (windows, queued
events, coverage gaps and in-flight TCP/DNS tracking) and rotates its kernel
event generation; a brief new coverage window follows the switch.

## Wire and HTTP API

All quality protobuf routes are on the agent-authenticated public ingest
listener (`NETQMON_COLLECTOR_PUBLIC_ADDR`, default port `8090`). They require
the gateway bearer token; the request `gateway_id` must match the credential.

### `POST /v1/ingest/quality`

- Request: `QualityBatch` protobuf (`application/x-protobuf`, optional
  `Content-Encoding: zstd` or `identity`). Wire body limit 128 KiB, decoded
  limit 512 KiB, at most 512 observations per batch. Each observation carries
  timing/count metrics and one detail variant (`active`, `tcp`, `dns`,
  `interface` or `coverage`).
- Identity: `gateway_id + stream_id + sequence`. `stream_id` is a random
  128-bit value encoded as 32 lowercase/uppercase hex digits, generated per
  Agent quality session; `sequence` starts at 1 and increases monotonically
  (zero and values above `i64::MAX` are rejected). `boot_id` is carried for
  context but is **not** part of quality stream identity. Protocol version is
  `2`. Observation and send timestamps must stay within the accepted past
  24-hour/future 5-minute window.
- Health: `QualityHealth` carries `dropped_windows`, `reasons` and an optional
  `sampling_level` (0–6) from the Agent passive reader when passive quality is
  available. Absent `sampling_level` is accepted for older Agents or
  unavailable passive quality; values above 6 reject the batch with
  `400 invalid_quality_request`. The optional field is ignored by older
  Collectors and newer Collectors remain compatible with batches that omit it.
- Current sequence behavior: the store keeps a monotonic high-water mark,
  a 1-day receipt digest table and an older-sequence tombstone. A new sequence
  above the high-water mark commits its allowed observations and the receipt
  in one transaction before returning protobuf `QualityAck` with
  `x-netqmon-quality-ack: 1`. A retry with the same digest/sequence returns an
  idempotent ACK; a different digest for the same sequence returns
  `409 quality_sequence_conflict`; a sequence at or below the high-water mark
  without a retained receipt is acknowledged without applying it. Sequence
  gaps above the high-water mark are accepted. The ACK fields are
  `gateway_id`, `stream_id`, `sequence` and `quality_protocol_version`.
- Responses: `200` protobuf ACK; `400 invalid_quality_request`; `401/403`
  authentication/gateway mismatch; `409 quality_sequence_conflict`; `413`
  payload too large; `415` unsupported media/encoding; `422` unsupported
  protocol version; `429` quality ingest admitted-rate limit (10 batches/s
  across the service); `503 quality_unavailable` when storage or a worker is
  unavailable; `503 storage_pressure` with `Retry-After: 30` under the storage
  guard. Traffic and policy endpoints are independent and are not blocked by
  quality pressure.

### `POST /v1/agent/quality/config/sync`

- Request: `QualityConfigSyncRequest` protobuf (limit 32 KiB): gateway ID,
  32-hex stream ID, protocol version, capabilities, optional `QualityConfigAck`
  (`hash`, `status`, `reasons`, `effective`) and
  `locked_fields`. Response: `QualityConfigSyncResponse` with the desired
  `QualityConfigSnapshot` (SHA-256 protobuf hash as
  lowercase hex, `desired`).
- The Collector creates the default desired snapshot on first sync, stores the
  last ACK with its receive time, validates status/reasons/effective settings.
  Responses never cross gateway identities.
- Status codes mirror ingest: `400 invalid_quality_request`, `403` gateway
  mismatch, `413` too large, `415` unsupported media, `422` version,
  `503 quality_unavailable`.

### UI/controller read and configuration API

The browser uses session-cookie authentication on the UI listener (`3000`)
and same-origin checks for mutations. `/api/quality/*` is forwarded to the
loopback-only `/internal/quality/*` router with the session bearer token.
Available resources:

| Resource | Purpose | Pro required |
| :--- | :--- | :--- |
| `GET /api/quality/status` | Gateway status, `pro`, reason codes, `last_seen_ms`, `storage_bytes`/`physical_bytes`, `wal_bytes`, `retained_days`, `sampling_level`, current-stream `dropped_windows` and `last_report_ms` | No |
| `GET /api/quality/overview` | Summary metrics for a time range | No (deep dimensions filtered) |
| `GET /api/quality/series?points=...` | Time series | No (deep dimensions filtered) |
| `GET /api/quality/congestion?points=...` | Pro-protected alias of `series` with the same query, filters and response shape | Yes |
| `GET /api/quality/targets` | Active target rows | No |
| `GET /api/quality/clients` and `/api/quality/clients/{id}` | Client summaries/detail | Basic tier only unless Pro; UI locks detail views |
| `GET /api/quality/interfaces` | Interface health rows | No |
| `GET /api/quality/applications` and `/api/quality/applications/{id}` | Application rows/detail | Yes |
| `GET /api/quality/events` | Congestion event list | Yes |
| `GET /api/quality/events/{id}` | Single congestion event detail (`404 quality_event_not_found` when absent) | Yes |
| `GET /api/quality/config` | Desired/effective config, ACK status, reasons | No |
| `PUT /api/quality/config` | Save desired settings | Pro switches require Pro |

- Query filters: `gateway_id`, `from_ms`, `to_ms`, `method`, `target_id`,
  `interface_id`, `direction`, `path`, `family`, `client_id`,
  `application_id`, `id`, `cursor`, `state`, `kind`,
  `group_by`, `measurements`, `limit`, `page`, `points`; values are limited to 256 characters and unknown
  filters are rejected with `400 invalid_quality_request`. Defaults are last
  24 hours, `limit=100`, `page=1`, `points=720`. Required bounds:
  `from_ms < to_ms`, range at most 90 days, `to_ms` at most 5 minutes in the
  future, `limit` 1–100, `page` 1–10000, `points` 1–720. Series queries merge
  buckets onto output timestamps aligned to the first bucket-width boundary at
  or after `from_ms` with a stride that is a multiple of the selected bucket
  width, returning `{"points":[...],"step_ms":<stride>}` with at most `points`
  (hard cap 720) points. Only buckets with recorded data are returned, so
  missing buckets are omitted rather than zero-filled. The UI uses `step_ms`
  to break trend lines when adjacent points exceed the stride and to mark
  isolated points (falling back to the full range only if an older server omits
  `step_ms`). The Congestion tab scopes the target lookup and trend to the selected
  target. Interface health remains gateway-wide.
- Successful reads return JSON envelopes `{"schema_version":1,"data":...,
  "truncated":false}`. Lists return `{"items":[...]}`, series return
  `{"points":[...],"step_ms":...}`, overview returns summary fields; missing
  or unmeasured metrics are `null` (not zero): `attempts`, `successes` and
  `timeouts` are null when no window was measured, and sparse chart gaps stay
  absent. Mixed-source groups suppress same-source latency average/min/max,
  jitter, availability, `phase_ms` and percentiles. `latency_p50_ms`,
  `latency_p95_ms` and `latency_p99_ms` are histogram upper-bound estimates in
  milliseconds and are null unless the group has one source and at least 10,
  20 or 100 samples respectively; `loss_pct` is ICMP-only. `phase_ms` maps the
  recorded active-probe stages (`dns`, `connect`, `tls`, `ttfb`, `total`) to
  mean milliseconds. Pro-only resources are available with an active Pro
  license and return `403` otherwise; the UI locks their tabs and detail views
  without Pro. Invalid or unknown routes return `404`.
- Dashboard overview and trend requests use the same `measurements` scope.
  `active` reads probe targets, `passive` reads observed TCP/DNS activity, and
  `wan` reads the WAN availability evidence windows. Active and passive
  success rates describe attempts. WAN availability describes reachable
  windows among those with sufficient probe evidence. Comparable samples share a bucket regardless of settings changes. The response marks
  measurement groups as `single`, `mixed`, or `empty` via `source_status`.
  Mixed passive and WAN overviews include up to 50 distinct `source_options`.
  The dashboard selects one option and sends its `method`, `family`, `path`
  and normalized `id` together for both overview and series. Empty IDs and
  paths are significant in this selection. Changing the observation path
  refreshes both views. Unfiltered responses retain mixed-source suppression.
- `PUT /api/quality/config?gateway_id=...` accepts JSON
  `QualitySettings` with an optional `previous` object containing the original
  desired settings (unknown fields rejected; null `upload_bps`,
  `download_bps` and target `path` are normalized to 0/empty). Invalid
  settings return `422` with the validation reason. Deep, congestion or
  retransmission changes without Pro return `403`.
  Unenrolled gateway returns `409 not_enrolled`; a mismatch with `previous` returns
  `409 settings_changed`. The mutation is same-origin protected and the
  response reports the updated desired config and ACK state.
- Without Pro, Pro-only resources return `403`; the underlying query also
  filters deep dimensions out of basic results. A missing quality store returns
  `503 quality_unavailable`, except `status` returns an `unavailable` status
  object with `storage_unavailable`.
- Query reads are bounded to six concurrent query slots. `status` and
  `config` use the serialized quality store; other resources open an
  independent read-only connection (`query_only=ON`, 512 KiB cache, 250 ms
  busy timeout) after releasing the writer lock, so reads do not block or
  serialize with ingest. Reader open/query failures return
  `503 quality_unavailable`; in-memory stores have no independent reader and
  fall back to the serialized store. Requests have a 5-second HTTP timeout and
  a 2-second in-query progress budget. `status.storage_bytes` and
  `status.physical_bytes` both report the same combined main DB + WAL + SHM
  bytes; `wal_bytes` reports the `-wal` sidecar size (0 when absent or in
  memory). `retained_days` is the age in days of the oldest retained rollup
  bucket for the gateway across basic dimensions and levels (deep buckets are
  included only with Pro), or `null` when no bucket is retained.
  `sampling_level` is the optional 0–6 level from the latest committed health
  batch of the current stream (`null` when missing, such as older Agents or
  unavailable passive quality). Status adds `storage_pressure` and becomes
  `degraded` at 232 MiB or above. Status also returns current-stream health
  from the latest committed batch: `dropped_windows` (cumulative Agent
  queue/failed-delivery drops; non-zero adds `queue_drop`) and `last_report_ms`
  (the batch's receive time; null if none). Health is scoped to the current
  ACK stream and is not summed across retries or inherited after re-enrollment.

## Storage, retention and pressure

- **Independent file.** Local and ClickHouse deployments use the same single
  SQLite store at `NETQMON_QUALITY_DB_PATH`, defaulting to
  `<directory of NETQMON_COLLECTOR_DATABASE_PATH>/quality.sqlite3`
  (`/data/quality.sqlite3` in the stock container). It is never
  `netqmon.db` or inside the traffic data directory. It opens with
  `auto_vacuum=INCREMENTAL`, WAL, `synchronous=NORMAL`, 4096-byte pages,
  5-second busy timeout, 2 MiB journal limit, 512-page autocheckpoint,
  2 MiB cache and `max_page_count=61440` (~240 MiB), and creates only its own
  schema version 2 with 4096-byte (4 KiB) SQLite pages; an existing quality
  database with another page size is rejected before its permissions or
  journal mode are changed. Existing unrelated files are rejected; files are
  created mode `0600` and symlink/hardlink targets are rejected.
- **Single writer and readers.** All ingest, config, congestion and
  maintenance writes and `status`/`config` reads serialize through the
  quality service store mutex. Other API reads open an independent read-only
  connection (`SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NOFOLLOW`, `PRAGMA
  query_only=ON`, 512 KiB cache, 250 ms busy timeout) after dropping the writer
  lock; up to six query slots run concurrently with short statements and a
  2-second progress handler. In-memory stores fall back to the serialized
  store. A concurrent ingest or control slot is bounded (2 each); saturation or
  a reader failure returns `503 quality_unavailable`. The store maintenance
  task runs every 30 seconds. Local traffic and policy stores are separate and
  unaffected.
- **Retention levels.** Bucket widths and ages are:
  - target, gateway and interface summaries: 10 s for 1 day, 1 min for 7
    days, 15 min for 30 days, 1 hour for 90 days;
  - client/application detail: 1 min for 1 day, 15 min for 7 days, 1 hour
    for 30 days (no 10-second detail tier);
  - ingest receipts: 1 day.
- **Pressure thresholds (combined DB + WAL + SHM).** The global design cap is
  256 MiB; the current store enforces a 192 MiB maintenance watermark,
  232 MiB detail cutoff, 248 MiB ingest rejection guard, 252 MiB control-write
  limit and ~240 MiB main-file page cap (`max_page_count=61440`):
  - at **192 MiB** maintenance runs bounded eviction (at most 500 rows and
    20 ms per pass; detailed client/application buckets use one quarter of
    their retention age), then `PRAGMA incremental_vacuum(256)` and `PASSIVE`
    checkpoint;
  - at **232 MiB** new client/application detail projections stop (basic
    summaries continue where safe; basic bucket retention age is
    halved while detail stays at one quarter), maintenance attempts `PRAGMA
    wal_checkpoint(RESTART)` with a 10 ms busy timeout, and status becomes
    `degraded` with `storage_pressure`. If a pinned reader blocks `RESTART`,
    the pass returns without rewriting pages to preserve the control reserve;
    after deletion it vacuums and checkpoints `PASSIVE`, then attempts
    `TRUNCATE` with a short busy timeout while still at or above 232 MiB
    (periodic passes retry);
  - at **248 MiB**, or when projected main-file page growth reaches 236 MiB
    (reserving the last 4 MiB of the ~240 MiB main-file cap for control
    writes), new non-health quality ingest is rejected with
    `503 storage_pressure` and `Retry-After: 30`. A health-only batch
    (`observations` empty with health present) bypasses that guard and is
    accepted only below 252 MiB. Config sync and UI config saves require the
    store below 252 MiB and return `storage_pressure` otherwise. This
    preserves the health/config control reserve;
  - the physical combined cap is 256 MiB.
  There is no hidden traffic or policy write budget shared with quality.
  Disk-full SQLite errors map to the same `storage_pressure` response.
  Maintenance is periodic rather than threshold-hysteretic; sustained pressure
  can repeat warnings while space is reclaimed.
- **Online backup.** `netqmon-collector quality-backup SOURCE DESTINATION`
  performs a consistent online backup while the Collector runs. It opens
  `SOURCE` read-only with `NOFOLLOW`, requires a quality database at schema
  version 2 with 4096-byte (4 KiB) pages, writes a temporary file in
  `DESTINATION`'s directory through the SQLite backup API, verifies `PRAGMA
  quick_check` is `ok`, fsyncs and publishes no-clobber with mode `0600`. An
  existing destination, missing parent directory, symlink, unrelated database,
  unsupported schema version or incompatible page size fails without replacing
  anything. There is no HTTP backup endpoint; for an
  offline backup with the Collector stopped, use the procedure in
  [Backup, restore and rollback](#backup-restore-and-rollback).

## Troubleshooting

**Agent diagnostics**

- `netqmon-agent doctor` prints quality lines such as
  `quality methods=icmp,tcp,dns,https icmp_v4_permission=... icmp_v6_permission=... queue_max_bytes=...`,
  existing runtime status `quality runtime ...` or
  `quality queue_drops=unknown (offline)`, and `quality local ...` plus each
  effective target. Check ICMP permissions for ICMP probes; without raw/
  datagram permission those probes end as `local_error` and are excluded from
  attempts.
- The live runtime status file is `/var/run/netqmon-quality.status` (mode
  `0600`, refreshed every 15 s; stale older than 35 s is ignored). It contains
  `queue_drops` and effective target lines. Queue overflow, age expiry or
  failed delivery increments drops/health; the Agent carries the cumulative
  count as `QualityHealth.dropped_windows` in committed batches. Check
  `quality_queue_bytes`/queue limit.
- Interface sampling uses bounded read-only netlink dumps (250 ms deadline,
  4096 messages; at most 8 links and 128 qdisc rows per pass). Link
  observations carry rx/tx bytes and packets, rx/tx bit rates and summed rx/tx
  drops and errors; qdisc observations report `backlog_bytes` and `qlen` gauges
  plus deltas of `qdisc_drops`, `requeues` and `overlimits`. A changed link
  identity/state, zero interval or counter regression starts a new generation
  and leaves interval deltas null; a reset of any qdisc counter leaves all
  three queue deltas for that interval null while gauges remain. Queue handles
  are distinct list rows, while series merge them by link generation and never
  add queue counters into link totals. Dump failures emit
  `netlink_unavailable` coverage.
- Startup log messages: `Retrying BPF load without passive quality` means the
  normal dataplane is running without passive quality; `Passive quality
  reader unavailable` or `Passive quality disabled` means only passive
  quality is off. Traffic and policy continue.
- No active probes: confirm the target is enabled **and** confirmed, the
  desired `active_enabled` is on, the Agent ACK shows `applied`/`partial`
  with effective `active_enabled=true`, the target was not dropped by local
  `locked_fields`/`max_targets`/`max_probe_streams`, method is in
  `allowed_methods`, `path` is in `allowed_wans` when set, host resolves to
  allowed addresses (`allowlist` strict when present, `denylist` wins,
  custom private/loopback addresses need explicit permission), and
  `allow_external_targets` is not false for public hosts. For
  `upstream-gateway.invalid`, check an unambiguous default route for the
  family; for `system-dns.invalid`, check `/etc/resolv.conf` has a matching
  nameserver and is permitted by local policy. `skipped_budget` means
  concurrency or token-bucket limits applied; `local_error` means the probe
  failed before sending.
- No passive data: check the Agent is Linux with BPF/TC available, `enabled`
  is not false, effective `passive_enabled` is true (a `passive_unavailable`
  ACK reason means passive quality did not become available), and there is real
  matching traffic. Coverage reasons such as `event_drop`, `wan_unknown` and
  `netlink_unavailable` explain gaps. Forwarded DNS and client-to-router DNS
  are distinct scopes (`forwarded_dns`, `client_to_router`).
- Deep/retransmission gaps: deep detail and retransmission require Pro;
  retransmission also requires software and hardware flow offloading disabled
  (otherwise retransmission stays off while other quality features continue).
  Ambiguous sequence/RTT evidence is excluded rather than guessed and appears
  as excluded/coverage, not zero loss.

**Collector/API diagnostics**

- `GET /api/quality/status` shows `status`, `reason_codes`, `pro`,
  `last_seen_ms`, `storage_bytes`, `physical_bytes`, `wal_bytes`,
  `retained_days`, `sampling_level`, `dropped_windows` and `last_report_ms`.
  `dropped_windows` and `queue_drop` come from the latest committed health
  batch of the current stream (both null/absent after a stream change until a
  new batch arrives); `last_report_ms` is that batch's receive time, not the
  ACK time. Diagnostic fields are null when unavailable (for example
  `sampling_level` for older Agents or unavailable passive quality), not zero.
  Common meanings:
  - `no_data`: no ACK/report yet — check gateway enrollment and connectivity;
  - `pending` config: Agent has not ACKed the desired settings yet;
  - `offline`/`stale`: last ACK older than 120 s;
  - `disabled`: effective config disables monitoring;
  - `partial`: ACK/health reasons exist (for example `local_limit`,
    `license_expired`, `passive_unavailable`, `queue_drop`);
  - `degraded`: store at/above 232 MiB, includes `storage_pressure`;
  - `unavailable`: quality store could not be opened (`storage_unavailable`).
- `403` on config or read routes means the server does not have an active Pro
  license or the requested read is Pro-only. Check the Controller's license
  state; Pro status is also shown in `status.pro`; the UI locks Pro
  tabs/settings.
- Congestion events and deep client/application detail are available only
  with Pro. If a Pro view stays empty, check the gateway's `status.pro` and
  license state, the desired/effective configuration and its ACK. Under
  storage pressure, Pro views and events may be delayed while gateway health
  reporting and configuration continue.
- Transport errors: `409 quality_sequence_conflict` means the same stream and
  sequence arrived with a different payload hash; Agent retries with the same
  batch are idempotent. Ingest retries retryable failures with jittered
  exponential backoff from 1 s to 900 s per batch within the 30-minute queue
  age. HTTP 429 (quality ingest admission limit, 10 batches/s) and 503 honor
  a positive `Retry-After` capped at 900 s; ingest 400/409/413/415/422 are
  terminal for that batch (dropped and counted, not replayed); 404/405 waits
  900 s. HTTP 401/403 pauses quality requests until credentials refresh.
  `503 storage_pressure` means the quality store guard or disk-full path was
  hit; free space/relax retention and retry. `503 quality_unavailable` also
  covers reader open/query failures and exhausted query/ingest/control slots.
  Traffic `503 CapacityExhausted` has separate semantics.
- Collector log signals (filter with `RUST_LOG=info` or targeted modules):
  `network quality unavailable`, `quality transaction failed`,
  `quality query failed`, `quality read failed`, `quality maintenance failed`.
- Old Collector compatibility: `404`/`405` from quality endpoints makes the
  Agent treat the Collector as older and wait 900 s before retrying; telemetry
  and policy paths are unaffected. If the quality database cannot be opened,
  Collector logs a warning and quality reads/ingest degrade while traffic and
  policy still run.
- UI settings errors: `local` means effective settings are locked on the
  gateway; `conflict` means the desired settings changed — reload before
  retrying; `denied` means permission/Pro license or same-origin validation
  failed; `rangeError` means a range over 90 days or invalid custom bounds;
  `confirmRequired` means an enabled target lacks confirmation.

## Backup, restore and rollback

**Online backup.** Use the built-in command while the Collector keeps running;
it takes a consistent SQLite snapshot:

```sh
netqmon-collector quality-backup /path/to/quality.sqlite3 /path/to/backup/quality.sqlite3
# in the stock container, after creating the destination directory:
docker compose exec controller netqmon-collector quality-backup /data/quality.sqlite3 /data/backup/quality.sqlite3
```

`SOURCE` is opened read-only and must be a quality database at schema version
2 with 4096-byte (4 KiB) pages; `DESTINATION` must not exist and its parent
directory must exist. The command writes a temporary file in that directory,
verifies `PRAGMA quick_check` is `ok`, fsyncs, publishes without clobbering
and leaves mode `0600`. An invalid source, missing parent or existing
destination fails without replacing anything. Never copy live `quality.sqlite3`
files while the Collector is writing.

**Offline backup (Collector stopped).** Stop the Collector (for example
`docker compose stop controller`) so all writers are closed. Use SQLite's
backup API from a host/tool that has SQLite, for example
`sqlite3 /path/to/quality.sqlite3 ".backup '/path/to/backup/quality.sqlite3'"`
(adjust paths to your data volume), and run
`sqlite3 /path/to/backup/quality.sqlite3 "PRAGMA quick_check;"` to confirm
`ok`. If you instead copy files with the Collector stopped, copy
`quality.sqlite3` **together with** any `-wal` and `-shm` sidecars as one
set; copying only the main file while WAL data exists loses committed rows.
Keep quality backups separate from traffic/Parquet/control-plane snapshots; a
quality backup does not contain traffic facts, policy state, or license
state.

**Restore.** Stop the Collector, keep the failed files for diagnosis, place
the restored `quality.sqlite3` at `NETQMON_QUALITY_DB_PATH` (default
`/data/quality.sqlite3`), remove any stale `-wal` and `-shm` sidecars left
from the old database so SQLite cannot replay them against the restored file,
preserve mode `0600`, run `PRAGMA quick_check` on the restored file, then
start the Collector. Quality history returns to the backup point; the Agent
resynchronizes desired/effective config and resumes from a new quality stream.
If the file is not a quality database, its migration version is not 2 or its
SQLite page size is not 4096 bytes, the Collector refuses it and logs
`network quality unavailable`; traffic and policy continue. Verify
`/api/quality/status` and the Collector log after startup.

**Rollback / disable.** Quality is additive and independent:

1. Disable it on the gateway with `NETQMON_QUALITY_ENABLED=false` (UCI
   `quality_enabled '0'`, then `/etc/init.d/netqmon restart`), or tighten local
   settings such as `remote_config_enabled = false`, `active_enabled = false`,
   `deep_enabled = false`, `congestion_enabled = false`. The Agent stops the
   quality worker/reader and passive quality maps; traffic and policy keep
   running.
2. On the Collector, stop it and move `quality.sqlite3` plus `-wal`/`-shm`
   aside or point `NETQMON_QUALITY_DB_PATH` elsewhere if you want to remove
   stored quality history. There is no control-plane/traffic/ClickHouse
   migration to undo. Restart the Collector; quality APIs report no data or
   unavailable rather than affecting traffic/policy.
3. Upgrade the Agent and Collector together. The quality protocol and SQLite
   format both require 2. Stop the Collector and preserve the old quality database
   and sidecars before selecting a fresh `NETQMON_QUALITY_DB_PATH`. Reconfigure
   probes after startup. There is no import of older Beta settings or samples.
   For rollback, restore the matching binaries and their original quality database.

## Pagination

List reads for `targets`, `interfaces`, `clients` and `applications` accept
`limit` (1–100) and 1-based `page` (1–10000) and return
`{"items":[...],"has_more":<bool>}`; `has_more` is true only when at least one
matching row exists beyond the returned page. `events` instead return
`{"items":[...],"next_cursor":<string|null>,...}`; pass the previous response's
`next_cursor` as `cursor` to fetch older events, and treat it as opaque
(malformed cursors that are not `<timestamp_ms>:<event_id>` with a non-negative
timestamp and valid event id return `400 invalid_quality_request`). The UI
keeps prior cursors/pages so Previous returns to the prior view, disables Next
when `has_more`/`next_cursor` is absent (or the page limit is reached), and
resets pagination to page 1 without a cursor when the tab, time range or
filter scope changes. Detail-list reads (`clients`/`applications`) spanning
minute-resolution ranges combine complete interior rollups (15 minutes for
minute detail, 1 hour for 15-minute detail) with the original fine resolution
at both range edges; page-key selection, filters and `page`/`limit`/`has_more`
pagination apply consistently across all disjoint spans, and the 2-second
in-query progress budget is unchanged. The dashboard requests `group_by=id`
on client and application lists to return and paginate one row per ID after
applying the filters. Each row combines the matching sources, with
source-specific latency and availability shown only for a single source.
Without `group_by=id`, the API returns one row per ID, method, address family,
and path.

Use a new target ID when replacing a host or port so historical samples stay with their endpoint.
For active probes, `targets?group_by=latest` paginates distinct target IDs
after filtering. Each row includes all in-range buckets for the source with
the latest observation time for that ID. Ties prefer method, family and path in descending lexical order.
The dashboard uses the selected target or the first matching row on the
page for active summaries and trends. It pins the target ID,
method, family and path together. With a target ID, an explicit
empty `path=` matches the default route only. Omitting the path allows any
route. Ungrouped target reads still expose all historical sources.

The dashboard requests `group_by=path` on interface lists and paginates by
interface name. The summary averages link rate samples and sums valid link
drop deltas across matching sampling generations. The detail request uses
`group_by=source` with `path`. It groups samples before pagination into one
link row and one row per queue kind, handle and parent on the interface.
The queue rows report peak backlog and length and sum valid queue drop deltas.
The sampler skips `noqueue` and the grouped query excludes historical
`noqueue` rows. Changing probe settings preserves link counter baselines
while monitoring stays enabled. Ungrouped queries retain raw source IDs.

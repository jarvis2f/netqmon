# Network quality operations, API and recovery

Network quality is a local-only beta. Monitoring failures leave traffic
accounting and policy enforcement running. See the [design and validation
notes](design/network-quality-v1.2.2.md) for router and performance limits.

## Capabilities, tiers and degradation

| Capability | Default | Tier |
| :--- | :--- | :--- |
| Passive observation (TCP handshake, DNS, interfaces, coverage) | On for supported Linux agents when quality is enabled | Basic |
| Active probes (ICMP, TCP, DNS, HTTPS) | Off; each target enabled and confirmed | Basic |
| Deep client/application detail, retransmission, congestion | Off | Pro |

Without Pro, basic monitoring continues. Retransmission estimates require
both software and hardware flow offloading to be explicitly disabled.

## Active probing: consent and privacy

Active checks send real gateway traffic and are **off by default**. Every
enabled target needs per-gateway configuration and explicit confirmation
(`enabled=true`, `confirmed=true`). The UI resets confirmation on edit and
blocks saving until confirmed. Presets only add drafts; nothing runs until
confirmed, saved and ACKed.

- **Sent data.** ICMP echo with a 24-byte random payload; TCP connect only;
  DNS recursive root `NS` query with random transaction ID (RTT/rcode only,
  optional TCP fallback); HTTPS verified TLS plus `HEAD /` (timing/status
  only). No payloads stored.
- **Bounds.** ICMP interval ≥2 s, others ≥10 s, ≤86400 s; timeout 200–10000
  ms; ≤8 targets; concurrency 1–4; 4-token/8-per-second bucket; queue default
  1 MiB, max age 30 min. Excess is skipped (`skipped_budget`) or dropped.
- **Address policy.** `allowlist` is strict; `denylist` wins; special
  addresses are denied. Custom loopback needs allowlist; private targets need
  allowlist or an exact enabled local target; public targets require
  `allow_external_targets` not false. Hostnames resolve at probe time and every
  address must pass; local locks/limits (`locked_fields`, `allowed_methods`,
  `allowed_wans`, target count, timeouts) apply.
- **Presets.** `upstream-gateway.invalid` (ICMP only) resolves the unambiguous
  default-route gateway and egress; `system-dns.invalid` (DNS/53 only) queries
  the matching-family `nameserver` in `/etc/resolv.conf`. Missing
  route or resolver yields `local_error` before sending. Both presets require
  confirmation and respect explicit address restrictions. Private gateways
  and private or loopback resolvers are allowed by default and excluded from
  public WAN availability.
- **Privacy.** Quality stores header metadata, timings and counts locally.
  It stores no packet payloads and sends no quality data to the cloud.

## Configuration and precedence

Agent options: `[network_quality]` in `agent.toml`, `NETQMON_QUALITY_*`
variables/UCI and the LuCI Advanced page (see
[Agent CLI reference](agent-cli-reference.md#3-configuration-file-reference-agenttoml)
and [Controller configuration](controller-configuration.md#29-network-quality-experimental)).
`handshake_timeout_seconds` (3–30 s, default 10; OpenWrt
`quality_handshake_timeout_seconds`) is local-only and never synced.

The Collector stores desired settings per gateway in `quality.sqlite3`
(initially `enabled=true`, `passive_enabled=true`, rest off). The Agent posts
capabilities, `locked_fields` and its last ACK to
`/v1/agent/quality/config/sync` for the desired snapshot. Each 128-bit stream
ID is bound to the full gateway credential; credential changes end the stream,
start a new ID and rerun sync.

1. **Desired** is operator intent; saving does not activate it.
2. **Effective** is computed on the Agent from local config, locks,
   target/address policy, capabilities and (for Pro) license; local explicit
   fields and `locked_fields` win, `remote_config_enabled=false` rejects remote
   changes (`local_disabled`), and target lists truncate to local limits.
3. **ACK** reports `applied`, `partial` (`local_limit`, `license_expired`,
   `passive_unavailable`, etc.), `rejected`, `local_disabled` or `pending`,
   with effective settings and desired digest. Sync retries with jittered
   backoff; an ACK is current only with matching hash and age ≤120 s.

The UI shows desired vs effective state, `ack_status`, `reasons` and the
statuses below; locks or conflicting ACKs disable editing. Effective changes
reset passive state and start a brief coverage gap.

## Wire and HTTP API

Agent routes use the gateway-authenticated public ingest listener
(`NETQMON_COLLECTOR_PUBLIC_ADDR`, default `8090`); `gateway_id` must match the
credential.

- **`POST /v1/ingest/quality`.** `QualityBatch` protobuf (optional zstd), 128
  KiB wire / 512 KiB decoded, ≤512 observations. Identity is `gateway_id +
  stream_id + sequence`: 32-hex random session stream, sequence from 1
  increasing, protocol version 2, timestamps within 24 h past / 5 min future.
  New sequences commit before ACK; same-digest retries are idempotent, a
  different digest for a used sequence returns
  `409 quality_sequence_conflict`, old sequences without a retained receipt
  ACK without applying; gaps accepted. Optional health has `dropped_windows`,
  `reasons` and `sampling_level` (0–6; >6 is `400`). Errors: `400`, `401/403`,
  `413`, `415`, `422`, `429` (10 batches/s), `503 quality_unavailable`,
  `503 storage_pressure` (`Retry-After: 30`); traffic/policy unaffected.
  The [Collector](../crates/collector/src/quality/ingest.rs) skips active samples
  whose target ID is absent from both the gateway's desired settings and its
  currently acknowledged effective settings. Other observations and health
  reports in the batch still follow normal processing. The receipt covers the
  original batch, so retrying after a target is added cannot restore skipped
  samples. Previously stored measurements follow normal retention.
- **`POST /v1/agent/quality/config/sync`.** 32 KiB protobuf; responses return
  the desired snapshot and SHA-256 hash, never cross gateways, and mirror
  ingest errors.
- **UI/Controller API.** Session cookies and same-origin mutations on port
  `3000`; `/api/quality/*` maps to loopback `/internal/quality/*`. Resources:
  `status`, `overview`, `series`, `targets`, `clients`, `interfaces`,
  `applications`, `events` (with `/{id}` detail) and `config` (`GET`/`PUT`).
  Query details are in the [design notes](design/network-quality-v1.2.2.md);
  defaults are 24 h, `limit=100`, `page=1`, `points=720`; unknown filters
  return `400`; missing metrics are `null`, mixed-source groups suppress
  same-source stats and percentiles (one source, ≥10/20/100 samples), and
  `loss_pct` is ICMP-only; `measurements` scopes are `active`, `passive`,
  `wan`. `PUT /api/quality/config?gateway_id=...` accepts optional `previous`
  (`422` invalid, `403` Pro, `409 not_enrolled`/`settings_changed`); a missing
  store is `503 quality_unavailable` except `status` (`unavailable`). Use a new
  target ID when replacing a host or port.

### Pagination

Use `page`, `limit` and `has_more`. Group clients and applications by
`group_by=id`, targets by `group_by=latest` and interfaces by `group_by=path`.
For queue details use `group_by=source` with the interface path. For a target
ID, `path=` selects only the default route. Omit it to include all routes.

## Storage, retention and pressure

- **Store.** `quality.sqlite3` at `NETQMON_QUALITY_DB_PATH`, default sibling
  of `NETQMON_COLLECTOR_DATABASE_PATH` (`/data/quality.sqlite3` stock
  container), for local and ClickHouse deployments; never `netqmon.db` or in
  the traffic data directory. Schema version 2, 4096-byte pages, mode `0600`;
  symlinks, hardlinks, unrelated databases and other page sizes are rejected.
  No HTTP backup endpoint.
- **Concurrency.** Writes and `status`/`config` reads serialize through one
  store; other reads use independent read-only connections (six slots, 5 s
  timeout, 2 s budget), returning `503` on saturation. Maintenance every 30 s;
  traffic/policy stores are separate.
- **Retention.** Target/gateway/interface: 10 s for 1 day, 1 min for 7 days,
  15 min for 30 days, 1 hour for 90 days. Client/application detail: 1 min for
  1 day, 15 min for 7 days, 1 hour for 30 days. Receipts: 1 day.
- **Pressure** (DB + WAL + SHM; no shared traffic/policy budget; disk-full maps
  to `storage_pressure`):
  - **192 MiB:** bounded eviction (detail retention one quarter), incremental
    vacuum and `PASSIVE` checkpoint.
  - **232 MiB:** client/application detail stops, basic retention halves,
    `RESTART` checkpoint is attempted (skipped if a pinned reader blocks it),
    status becomes `degraded`/`storage_pressure`.
  - **248 MiB** (or projected file ≥236 MiB): non-health ingest returns
    `503 storage_pressure` (`Retry-After: 30`); health-only batches and config
    writes require <252 MiB.
  - **252 MiB** control limit and **256 MiB** physical cap; warnings may repeat.
- **`status`** reports `pro`, `reason_codes`, `last_seen_ms`,
  `storage_bytes`/`physical_bytes` (DB+WAL+SHM), `wal_bytes`, `retained_days`,
  `sampling_level`, and current-stream `dropped_windows`/`last_report_ms` from
  the latest committed health batch (null when missing, never inherited across
  streams).

## Troubleshooting

**Agent**

- `netqmon-agent doctor` prints `quality methods=...`, ICMP permissions and
  effective `quality local ...`/target lines. Missing ICMP permission makes
  those probes `local_error` (excluded from attempts).
- `/var/run/netqmon-quality.status` (0600, refreshed 15 s; stale >35 s) shows
  queue drops and effective targets. Overflow, expiry or failed delivery
  increments drops and `QualityHealth.dropped_windows`; check
  `quality_queue_bytes` and the queue limit.
- Interface sampling uses bounded netlink dumps; identity/state changes or
  counter regressions start a new generation and null affected deltas; queue
  rows never add into link totals; dump failure emits `netlink_unavailable`.
- Startup logs: `Retrying BPF load without passive quality` runs the dataplane
  without passive quality; `Passive quality reader unavailable`/`Passive
  quality disabled` mean only passive quality is off.
- No active probes: confirm target enabled **and** confirmed, desired/ACK
  effective `active_enabled=true`, target not dropped by local locks/limits,
  allowed method/addresses and public `allow_external_targets`; check `.invalid`
  prerequisites above. `skipped_budget` means concurrency/token-bucket limits;
  `local_error` means failure before sending.
- No passive data: confirm Linux with BPF/TC, `enabled` and effective
  `passive_enabled` true (`passive_unavailable` ACK explains absence), and real
  traffic. Coverage reasons (`event_drop`, `wan_unknown`,
  `netlink_unavailable`) explain gaps; `forwarded_dns` and `client_to_router`
  are distinct scopes.
- Deep/retransmission gaps: require Pro; retransmission also requires both
  flow offloads disabled. Ambiguous sequence/RTT evidence is excluded, never
  zero loss.

**Interpreting passive capture** (sources:
[tests](../crates/agent/src/quality_passive/tests.rs),
[protocol](../crates/protocol/proto/netqmon/v1/quality.proto))

- `drop_count` counts lost observations; coverage `event_drop` counts windows
  with loss. Breakdown counters must never be added to the total: `map_drops`
  (map updates), `rate_drops` (rate limit), `contention_drops` (contention),
  `ring_drops` (ring), `decode_drops` (malformed events), and
  `pending_drops`/`tcp_drops`/`dns_drops`/`window_drops` (pending queue, TCP,
  DNS, output table capacity). Older observations give only the total.
- Untracked TCP resets are sampled at most once per 100 ms gateway-wide and
  stop once 128 of 1,024 output rows are in use. Deliberate exclusions count
  in `excluded_count`; ring/pending gaps still invalidate in-flight evidence.
- For one deep TCP source, `sampled_payload_bytes` and
  `suspected_retransmitted_bytes` are the denominator and numerator of
  `retransmission_pct` when bytes are measurable. Overlapping sequence ranges
  <1 ms apart are ambiguous; bursts exceeding the 16-entry recent history stay
  conservative until evicted evidence ages out. SYN payloads (TCP Fast Open)
  can complete a handshake but yield no latency samples.

**Collector/API**

- `status` meanings: `no_data` (no ACK/report), `pending` (desired not ACKed),
  `offline`/`stale` (last ACK >120 s), `disabled` (effective monitoring off),
  `partial` (reasons such as `local_limit`, `license_expired`,
  `passive_unavailable`, `queue_drop`), `degraded` (store ≥232 MiB,
  `storage_pressure`), `unavailable` (`storage_unavailable`).
- `403` on config/read routes means no active Pro license or a Pro-only
  request; check `status.pro`. Pro events/details may lag under storage
  pressure while health/config continue.
- Transport errors: Agent retries with jittered backoff (1–900 s) within the
  30-minute queue age; 429/503 honor `Retry-After` capped at 900 s; ingest
  400/409/413/415/422 drop and count the batch; 401/403 pause quality requests
  until credentials refresh. `503 quality_unavailable` covers reader/slot
  failure; traffic `503 CapacityExhausted` is separate. 404/405 makes the Agent
  wait 900 s and treat the Collector as older; telemetry/policy are unaffected.
  UI errors: `local`, `conflict`, `denied`, `rangeError`, `confirmRequired`.
  Collector logs: `network quality unavailable`, `quality transaction failed`,
  `quality query failed`, `quality read failed`, `quality maintenance failed`.

## Backup, restore and rollback

**Online backup.** While the Collector runs:

```sh
netqmon-collector quality-backup /path/to/quality.sqlite3 /path/to/backup/quality.sqlite3
# stock container, after creating the destination directory:
docker compose exec controller netqmon-collector quality-backup /data/quality.sqlite3 /data/backup/quality.sqlite3
```

`SOURCE` opens read-only and must be schema version 2 with 4096-byte pages;
`DESTINATION` must not exist and its parent must exist. The command writes a
temporary file, verifies `PRAGMA quick_check` is `ok`, fsyncs and publishes
no-clobber with mode `0600`; invalid input fails without replacing anything.
Never copy a live `quality.sqlite3` while the Collector writes.

**Offline backup (Collector stopped).** Stop the Collector (`docker compose stop
controller`), run
`sqlite3 /path/to/quality.sqlite3 ".backup '/path/to/backup/quality.sqlite3'"`
and verify `PRAGMA quick_check` is `ok`. If copying files instead, copy
`quality.sqlite3` **with** any `-wal`/`-shm` sidecars as one set; copying only
the main file while WAL exists loses committed rows. Quality backups contain no
traffic, policy or license state; keep them separate from
traffic/Parquet/control-plane snapshots.

**Restore.** Stop the Collector. Move the current database and its sidecars
aside together. Restore the snapshot at `NETQMON_QUALITY_DB_PATH` with mode
`0600`. For a file-copy backup, restore its matching sidecars too. Verify
`PRAGMA quick_check` returns `ok` before restarting. Check
`/api/quality/status` and logs for `network quality unavailable`.

**Rollback / disable.** Quality is additive and independent; no traffic,
policy or ClickHouse migration is required.

1. Disable on the gateway with `NETQMON_QUALITY_ENABLED=false` (UCI
   `quality_enabled '0'`, then `/etc/init.d/netqmon restart`), or tighten local
   settings (`remote_config_enabled`, `active_enabled`, `deep_enabled`,
   `congestion_enabled` = false). Traffic and policy keep running.
2. To remove history, stop the Collector, move `quality.sqlite3` plus sidecars
   aside or point `NETQMON_QUALITY_DB_PATH` elsewhere, then restart. Quality
   APIs report no data or unavailable.
3. **Upgrade order.** Within protocol and schema v2, upgrade the Collector
   before the Agent. The drop breakdown requires no database migration.
   Older Collectors ignore the optional fields. Drain
   pending Agent reports before downgrading a Collector, since re-encoding
   unknown fields can change the replay digest. From an incompatible beta, preserve
   the old quality database/sidecars, start with a fresh
   `NETQMON_QUALITY_DB_PATH`, reconfigure probes and keep matching binaries and
   database for rollback.

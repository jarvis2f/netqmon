# NetQmon Controller Configuration & Port Reference

The NetQmon Controller is the central server component of the NetQmon observability stack, packaged and deployed as a Docker container. It coordinates two core runtime processes:
* **`netqmon-collector`**: High-performance telemetry ingestion and query engine (supporting the `local` SQLite control-plane + journal/Parquet traffic backend and optional ClickHouse, bounded nDPI deep packet analysis, GeoIP, and MAC OUI vendor resolution), which also hosts the static `controller-ui` web console, cookie session authentication, `/api/*` endpoints directly on the UI listener, and the local network-quality service backed by `quality.sqlite3`.
* **`netqmon-classifier-manager`**: Classification daemon supervisor and signed component update coordinator.

---

## 1. Network Ports Reference

In a standard deployment (such as via `docker-compose.yml`), the Controller container exposes or utilizes the following network ports:

| Port | Protocol | Scope | Description |
| :--- | :--- | :--- | :--- |
| **`3000`** | TCP (HTTP) | Public / LAN | **Web Console & API Port**. Served directly by `netqmon-collector` (configurable via `NETQMON_UI_ADDR`). Network administrators access this port in a web browser to view the NetQmon dashboard, including the `/network-quality` route and `/api/quality/*` endpoints. |
| **`8090`** | TCP (HTTP/Protobuf/WS) | LAN / Routable | **Agent Telemetry & Policy Stream Port**. OpenWrt routers running `netqmon-agent` connect to this port for initial gateway enrollment, telemetry batch streaming, the `/v1/agent/policies/stream` policy WebSocket, and the optional `/v1/ingest/quality` and `/v1/agent/quality/config/sync` routes. |
| **`8091`** | TCP (HTTP/JSON) | Container Internal (`127.0.0.1`) | **Internal Collector Query API**. Used by internal healthchecks, diagnostics, and test tooling. **Must not be exposed directly to untrusted networks**. |
| **`8123`** | TCP (HTTP) | Optional (ClickHouse Profile) | ClickHouse HTTP query port (only utilized when running with the ClickHouse storage backend). |
| **`9000`** | TCP (Native) | Optional (ClickHouse Profile) | ClickHouse native TCP port (only utilized when running with the ClickHouse storage backend). |

> [!SECURITY]
> * **Ports `3000` and `8090`** should be restricted to trusted local network segments. When deploying on a public VPS, put them behind a reverse proxy (e.g. Caddy, Traefik, or Nginx) with TLS/HTTPS enabled.
> * **Port `8091`** is an internal service endpoint bound strictly to `127.0.0.1` within the container.

---

## 2. Environment Variables Reference

### 2.1 Core Security & Authentication (⚠️ Required for Production)

| Variable | Default | Required | Description |
| :--- | :--- | :---: | :--- |
| `NETQMON_COLLECTOR_ENROLLMENT_TOKEN` | `netqmon-dev-enrollment-token` | **Yes** | **Agent Enrollment Token**. OpenWrt gateways present this shared secret token on first startup to enroll and receive persistent credentials. Must be changed in production! |
| `NETQMON_SESSION_SECRET` | *(none in image; `docker-compose.yml` provides dev fallback)* | **Yes (when UI listener enabled)** | **Web Session Secret**. Used by `netqmon-collector` to sign and verify `netqmon_session` cookies. Required whenever `NETQMON_UI_ADDR` is enabled and must be at least 32 bytes (generate with `openssl rand -base64 32`). Collector fails closed on startup if missing or shorter than 32 bytes. |

### 2.2 Storage & Database Configuration

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NETQMON_STORAGE_BACKEND` | `local` | Supported values are `local` (SQLite control plane and journal/Parquet traffic with Rust columnar queries) and `clickhouse`. |
| `NETQMON_COLLECTOR_DATABASE_PATH` | `/data/netqmon.db` | Path to the local SQLite control-plane database. |
| `NETQMON_QUALITY_DB_PATH` | `<directory of NETQMON_COLLECTOR_DATABASE_PATH>/quality.sqlite3` (e.g. `/data/quality.sqlite3`) | Independent single-writer SQLite database (with independent read-only query readers for API reads) for network-quality observations and configuration state (used by both `local` and `clickhouse` backends). Never place it at `netqmon.db` or inside the traffic data directory. |
| `NETQMON_TRAFFIC_DATA_DIR` | `<NETQMON_COLLECTOR_DATABASE_PATH>.traffic` | Dedicated directory for local traffic storage (`journal-*.log`, `ingest-seal.json`, `ingest-checkpoint.json`, `ingest-batches.log`, `.traffic-writer.lock`, and `traffic-archive/` containing `manifest-*.json` and `part-*.parquet`). Used by read, write, and maintenance paths when `NETQMON_STORAGE_BACKEND=local`. |
| `NETQMON_HOT_SESSION_MAX_BYTES` | `67108864` (64 MiB) | Maximum resident bytes for hot flow sessions in the local backend. When the budget is exhausted, ingest rejects telemetry with `503 CapacityExhausted: hot session budget exceeded`, and the gateway and its clients appear offline until sessions are archived or the limit is raised. Raise it for busy gateways (for example `268435456` / 256 MiB). The value bounds memory and does not change retention. |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | Automatic | Cooling target for hot contributions, estimated at 256 bytes per entry. An explicit value overrides the startup calculation. Contributions count toward the hot session budget. |
| `NETQMON_COLD_DISK_MAX_BYTES` | `4294967296` (4 GiB) | Maximum cold archive bytes before ingest rejects telemetry with `503 CapacityExhausted: cold disk contribution budget exceeded`. Legacy alias: `NETQMON_COLD_CONTRIB_MAX_BYTES`; when both are set, the smaller value wins. |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES` | `268435456` (256 MiB) | Maximum temporary space used while merging or rewriting cold archives before ingest rejects with `503 CapacityExhausted: merge temporary space contribution budget exceeded`. Legacy alias: `NETQMON_COMPACT_TEMP_MAX_BYTES`; when both are set, the smaller value wins. |
| `NETQMON_COLD_CONTRIB` | `true` | Allow contribution archival. When disabled, detail stays in memory and ingest can be rejected if there is insufficient room. |
| `NETQMON_LICENSE_STATE_PATH` | `/data/license.json` | Persistent license identity and installation credential state. Keep this path on the persistent `/data` volume so the installation ID survives container replacement. |
| `NETQMON_ICON_CACHE_PATH` | `<parent of NETQMON_COLLECTOR_DATABASE_PATH>/icon-cache.db` (e.g. `/data/icon-cache.db`) | SQLite file path for the persistent remote favicon cache (survives restarts; set to `memory` or `:memory:` for in-memory only). |
| `NETQMON_ICON_CACHE_MAX_BYTES` | `33554432` (32 MiB) | Maximum total weighted size in bytes for cached remote icons before LRU eviction. |
| `NETQMON_ICON_CACHE_TTL_SECONDS` | `2592000` | Positive cache TTL in seconds for fetched remote icons (default 30 days). |
| `NETQMON_ICON_NEGATIVE_TTL_SECONDS` | `3600` | Negative cache TTL in seconds for domains whose icon fetch returned not found or failed (default 1 hour). |
| `NETQMON_ICON_MAX_OBJECT_BYTES` | `524288` (512 KiB) | Maximum byte size accepted for a single fetched icon. |
| `NETQMON_ICON_FETCH_TIMEOUT_MS` | `3000` | HTTP request timeout in milliseconds when fetching a remote icon. |
| `NETQMON_CLICKHOUSE_URL` | `http://clickhouse:8123` | ClickHouse HTTP endpoint URL (applicable when `NETQMON_STORAGE_BACKEND=clickhouse`). |
| `NETQMON_CLICKHOUSE_DATABASE` | `default` | ClickHouse database name. |
| `NETQMON_CLICKHOUSE_USER` | `default` | ClickHouse authentication username (optional). |
| `NETQMON_CLICKHOUSE_PASSWORD` | *(empty)* | ClickHouse authentication password (optional). |
| `NETQMON_QUERY_TIMEOUT_MS` | `10000` | Per-request deadline for traffic queries. Raise it only on hosts that can tolerate longer interactive latency. |
| `NETQMON_QUERY_HOT_SCAN_ROWS` | `2000000` | Maximum in-memory session records one request may walk. A busy gateway creates one session per connection, so this must stay above the retained session count or full-index endpoints (`/internal/settings/diagnostics`, `/internal/insights`) answer `query_budget_exceeded`. |
| `NETQMON_QUERY_SCAN_ROWS` | `20000000` | Maximum archived rows one request may scan. |
| `NETQMON_QUERY_SCAN_BYTES` | `1073741824` | Maximum charged bytes for one scan. |
| `NETQMON_QUERY_SCAN_PARTS` | `1024` | Maximum Parquet parts one query may scan. Keep compaction ahead of this budget; raise only as an emergency fallback. |

Hot-session budget: the local backend keeps active and recently ended flow sessions in memory up to `NETQMON_HOT_SESSION_MAX_BYTES` (64 MiB by default). When the budget is exhausted, ingest rejects telemetry with `503 CapacityExhausted: hot session budget exceeded`; the gateway then appears offline and policies cannot classify new flows. Raise the limit for busy gateways (for example `268435456`, 256 MiB) and restart the Collector. The budget bounds resident memory only; retention and the Parquet archive are unchanged. Use the `traffic resident composition` log line (`hot_session_bytes`) to size it.

See [Traffic Storage Budgets](storage-budgets.md) for the hot contribution, temporary, and cold disk budgets (`NETQMON_HOT_CONTRIB_MAX_BYTES`, `NETQMON_CONTRIB_TEMP_MAX_BYTES`, `NETQMON_COLD_DISK_MAX_BYTES`), their aliases, what happens when each budget is exhausted, and sizing guidance. Network quality has its own independent store and pressure thresholds; see [Network Quality](#29-network-quality-experimental) and [network-quality.md](network-quality.md).

Local traffic queries read the in-memory traffic projection and Parquet columns directly. Archived scans select the parts and row groups that overlap the requested window and read the columns required by the query.

Traffic journal records use per-frame Zstd compression (level 1) by default. The reader also supports uncompressed records, including segments with both formats.

#### First-Start Directory Layout

When `NETQMON_STORAGE_BACKEND=local` (default) starts on a clean data root (for example `/data/`), it initializes the following layout:

```text
<data-root>/
├── netqmon.db                 # SQLite control-plane DB only (sites, gateways, gateway_public_addresses, users, auth_sessions, devices, settings, dns_observations, ingest_batches, control_plane_schema_migrations; no flow_sessions/traffic_* tables)
├── netqmon.db-wal             # SQLite control-plane WAL
├── netqmon.db-shm             # SQLite control-plane SHM
├── netqmon.db.traffic/        # Separate traffic data dir (overridable via NETQMON_TRAFFIC_DATA_DIR)
│   ├── .traffic-writer.lock   # Single-writer exclusive lock
│   ├── ingest-seal.json       # Durable journal/batch commit seal
│   ├── ingest-checkpoint.json # Durable deduplication checkpoint
│   ├── ingest-batches.log     # Committed batch metadata log
│   ├── journal-0.log          # Append-only traffic journal
│   └── traffic-archive/       # Parquet archive & manifest publication directory
│       ├── manifest-*.json    # Atomic published snapshot manifests
│       └── part-*.parquet     # Immutable ZSTD Parquet traffic parts
├── netqmon-policies.db        # Independent policy SQLite DB (NETQMON_COLLECTOR_POLICY_DB_PATH)
├── icon-cache.db              # Persistent remote favicon cache SQLite DB (NETQMON_ICON_CACHE_PATH)
├── quality.sqlite3            # Independent network-quality SQLite DB (NETQMON_QUALITY_DB_PATH; optional feature)
├── quality.sqlite3-wal        # Network-quality SQLite WAL
├── quality.sqlite3-shm        # Network-quality SQLite SHM
└── license.json               # License identity state (NETQMON_LICENSE_STATE_PATH)
```

#### Upgrading from 1.1.x (Control-Plane Import)

1.2.0 is a breaking storage format change and does not migrate 1.1.x databases automatically at startup. Use the bundled `netqmon-migrate` binary to seed a fresh 1.2.0 control-plane database from a 1.1.x SQLite database:

```sh
# Stop every SQLite writer, then let SQLite checkpoint the source.
sqlite3 /data/netqmon.db "PRAGMA wal_checkpoint(TRUNCATE);"

# Preview table counts without writing anything.
netqmon-migrate --from /data/netqmon.db --to /data/netqmon-1.2.db --dry-run

# Import into a new path (the source is opened read-only).
netqmon-migrate --from /data/netqmon.db --to /data/netqmon-1.2.db
```

Migrated tables: `sites`, `gateways`, `users`, `devices` (including `display_name` and `device_type_override`), `device_addresses`, `device_evidence`, and `settings`. Traffic (`traffic_*`, `flow_*`, `flow_rollup_*`), DNS observations, ingest batches, auth sessions, and self-host endpoint evidence are not migrated. After the import, set `NETQMON_STORAGE_BACKEND=local` and `NETQMON_COLLECTOR_DATABASE_PATH=/data/netqmon-1.2.db` before starting the 1.2.0 Collector. The target must be a new path unless `--merge` is passed; `--skip-orphans` drops rows whose foreign keys are missing in the source, and `--without-evidence` skips `device_evidence`. A non-empty source `-wal` sidecar is rejected, so checkpoint the source first. For busy gateways, also raise `NETQMON_HOT_SESSION_MAX_BYTES` (see Storage & Database Configuration) to avoid telemetry rejection after migration.

The `flow_sessions_days` setting controls session retention: maintenance evicts finished sessions older than the retention window from the projection and cold archive. Sessions still inside the attribution window or inside the retention window are kept.

Read APIs execute on bounded blocking workers: two to four interactive reads, one analysis/diagnostics read, and two overview/status/license reads have separate capacity. Slow diagnostics and insights cannot occupy interactive or overview slots, including on small hosts. Insights responses are cached for 10 seconds per exact request URI; concurrent identical requests share a computation, and failed responses are not cached.

Queries taking longer than 1 second log `slow query handler` with the route path, queue wait time, and total handling duration (query parameters are omitted). Telemetry batches taking longer than 2 seconds log `slow telemetry batch processing` with batch size, flow count, and handling duration so they can be correlated with Agent timeout logs.

### 2.3 Network Listeners & Service Bindings

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NETQMON_UI_ADDR` | `0.0.0.0:3000` | Listen address and port for the built-in static web console, cookie authentication, and `/api/*` gateway. Set to an empty value (`""`), `off`, `disabled`, or `false` (case-insensitive) to disable the port `3000` UI listener (e.g., for backend-only deployments/tests; `NETQMON_SESSION_SECRET` is not required when disabled). |
| `NETQMON_UI_DIST_DIR` | `/app/ui` | Directory containing the built static `controller-ui` SPA assets (`index.html` and `/assets/*`) served by the UI listener. |
| `NETQMON_COLLECTOR_PUBLIC_ADDR` | `0.0.0.0:8090` | Listen address and port for incoming agent telemetry ingestion. |
| `NETQMON_COLLECTOR_INTERNAL_ADDR`| `127.0.0.1:8091` | Listen address and port for the internal collector query service (loopback only). |

### 2.4 Analytics & Parsing Engines

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NETQMON_DPI_ENABLED` | `true` | Enable or disable the embedded nDPI engine (used for deep protocol classification such as TLS, WireGuard, BitTorrent, etc.). |
| `NETQMON_COLLECTOR_GEO_DIR` | `/data/geo` | Directory containing MaxMind GeoLite2 country, city, and ASN MMDB databases. |
| `NETQMON_COLLECTOR_MAC_DATASET_PATH` | `/data/mac-prefixes.json` | Path to the cached MAC OUI vendor prefix database. |
| `NETQMON_SERVICE_BINDING_TTL_SECONDS` | `86400` | Expiration time (in seconds) for LAN service discovery and port binding observations. |

When an ASN database is available, the collector enriches each valid remote IP during
telemetry ingestion and supplies the ASN to the local classifier. Lookups are deduplicated
within an ingestion or late-DPI reclassification batch only; a missing record or lookup error
leaves ASN unset and never blocks traffic persistence or classification.

#### GeoIP Database Operational Contract

* **On-demand `mmap` loading & reclaimable memory**. The Collector always loads `*.mmdb` databases in `NETQMON_COLLECTOR_GEO_DIR` (default `/data/geo`) using read-only `mmap`. Pages are loaded on demand, and the OS can reclaim the file-backed memory.
* **Mapping failures**. If the filesystem does not support `mmap` or mapping fails for another reason, the Collector skips the affected database and logs a warning. There is no `readfile` fallback mode.
* **Manual replacement must use `mv` (never in-place `cp`)**: When replacing `/data/geo/*.mmdb` manually, stage the new file on the same filesystem (e.g. a temporary file in `/data/geo`) and replace the target atomically with `mv` (atomic `rename`). **Never** overwrite a live `.mmdb` file in place with `cp` or shell redirection, as modifying a mapped file in place can trigger `SIGBUS`.
* **Built-in updater & zero-restart updates**: The container's built-in GeoIP updater streams downloads in chunks (and decompresses gzip streams directly to disk), flushes and `sync_all`s the temporary file, validates the MMDB via `mmap`, atomically `rename`s it into place, `fsync`s the directory, cleans up temporary files on failure, and reloads the active provider in memory—no restart is required during updates.
* **Concurrent updates** are rejected by the built-in updater while another Geo database update is in progress in the same Collector process.

### 2.5 Classifier Manager & Component Updates

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NETQMON_CLASSIFIER_UPDATE_CHANNEL` | `stable` | Classifier component update channel: `stable`, `beta`, or `dev`. |
| `NETQMON_CLASSIFIER_UPDATE_INTERVAL_SECONDS` | `300` | Periodic check interval for component updates (in seconds, default 5 minutes). |

### 2.6 Logging & Debugging

| Variable | Default | Description |
| :--- | :--- | :--- |
| `RUST_LOG` | `info` | Rust backend logging level: `error`, `warn`, `info`, `debug`, `trace`, or targeted module filters (e.g. `netqmon_collector=debug`). |

### 2.7 Recognition Gap Reporting

Optional anonymous daily reporting of unrecognized domains and nDPI applications to NetQMon Cloud, used to find classification-coverage gaps.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NETQMON_CLOUD_API_URL` | `https://netqmon.com` | Base URL for Cloud API calls. Recognition reports are posted to `{base}/api/v1/recognition/reports`. |
| `NETQMON_RECOGNITION_SCAN_TIMEOUT_MS` | `2000` | Deadline for a local recognition scan. The scan stops at the deadline and reports `coverage.truncated`, bounding how long the traffic query mutex is held. |

Privacy:

- Off by default; enable it under **Settings → Diagnostics → Recognition gap reporting**.
- Only registrable domains (eTLD+1) and nDPI application names are sent, together with aggregate flow counts and version/window metadata.
- Domain reporting excludes names with suffixes absent from the Public Suffix List, such as `.local`, `.lan`, and `.internal`, as well as names under `.arpa` such as `home.arpa`.
- No MAC addresses, IP addresses, hostnames, full URLs, or payload contents are collected or uploaded.
- Domains and applications reported within the last 7 days are skipped for automatic runs; manual runs can bypass this filter.
- Only the items actually included in an accepted report (currently the top 20 domains and top 20 applications by flow count) enter that seven-day deduplication, so an item outside the upload cap can still be reported on a later day.
- The report payload is capped at 20 domains and 20 applications per submission.

Coverage and empty reports:

- The automatic report targets the last complete UTC day and starts within six hours after it ends, using a per-installation offset.
- Reports are clipped to the retained session interval. `coverage.from` and `coverage.truncated` describe the portion actually scanned. When the target day predates session retention entirely, the scan finishes as `empty` rather than as an error.
- A completed scan with no reportable items is recorded as `empty`: nothing is uploaded and the window is not retried. Only a scan that reaches `NETQMON_RECOGNITION_SCAN_TIMEOUT_MS` is retried (up to three times with backoff), because a later attempt can still examine the same window.
- Manual runs use their own report ID and rolling 24-hour window. They do not advance the automatic checkpoint, consume its pending report or change its retry backoff, so a manual report cannot suppress that day's automatic report.
- With `flow_sessions_days=1`, the start of the previous UTC day is already outside the retention window when the report runs, so routine reports are partially truncated. Keep `flow_sessions_days >= 2` (the default is `7`) when full-day coverage is required; longer session retention increases archived session disk usage.

### 2.8 Traffic Behavior Analysis

Optional bounded 10-minute sliding-window analysis of Internet-scoped communication patterns (`tb-v2`: multi-peer upload, sustained upload, sustained download, sustained bidirectional traffic, and cross-port multi-peer upload). Off by default; when enabled, confirmed `active` episodes are persisted asynchronously to `behavior_episodes` for 24h/7d/30d history queries. Supported for live telemetry on both `local` and `clickhouse` storage backends.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NETQMON_TRAFFIC_BEHAVIOR_ENABLED` | `false` | Opt-in toggle (`true` or `1`) to enable the bounded background behavior worker. When disabled, zero background tasks or behavior queries run. |
| `NETQMON_TRAFFIC_BEHAVIOR_RULE_VERSION` | `tb-v2` | Rule preset to evaluate (`tb-v2` enables all 5 rules including `sustained_bidirectional` and `device_multi_peer_upload`; set `tb-v1` for the original 3-rule baseline). |
| `NETQMON_TRAFFIC_BEHAVIOR_TICK_INTERVAL_SECONDS` | `60` | Evaluation cadence in seconds (clamped to `1..=3600`). |
| `NETQMON_TRAFFIC_BEHAVIOR_TICK_DEADLINE_MS` | `200` | Soft per-tick budget in milliseconds (clamped to `1..=60000`). Exceeding the deadline degrades the window to `partial` rather than blocking ingest. |
| `NETQMON_TRAFFIC_BEHAVIOR_MAX_CANDIDATES_PER_TICK` | `32` | Maximum candidate groups evaluated per tick with fair round-robin rotation (`1..=32`). |
| `NETQMON_TRAFFIC_BEHAVIOR_MAX_MEMORY_BYTES` | `16777216` | Upper bound in bytes for the hot sliding window and cache (default `16 MiB`, configurable up to `256 MiB`). |
| `NETQMON_TRAFFIC_BEHAVIOR_LATE_RECOMPUTE_MINUTES` | `2` | Maximum late-arrival re-fold window in minutes (`<= 2`). |
| `NETQMON_TRAFFIC_BEHAVIOR_STALE_TOLERANCE_MS` | `180000` | Threshold in milliseconds before cached observations are surfaced as `stale`. |
| `NETQMON_TRAFFIC_BEHAVIOR_CACHE_TTL_MS` | `1800000` | Maximum cache entry lifetime in milliseconds (`30` minutes default). |
| `NETQMON_TRAFFIC_BEHAVIOR_MAX_CACHED_ENTRIES` | `1024` | Hard cap on cached client/port behavior entries (`1..=1024`). |
| `NETQMON_TRAFFIC_BEHAVIOR_HISTORY_DAYS` | `30` | Retention window in days (`1..=365`) for persisted confirmed behavior episodes (`behavior_episodes`). |

Behavior observations describe observed communication patterns only; they are not application, PCDN, or malware identification.

### 2.9 Network Quality (Experimental)

Optional local-only network quality observations, active probes and Pro-gated deep analysis, backed by the independent single-writer `quality.sqlite3` store. The feature is present in this tree but validation is incomplete; see [network-quality.md](network-quality.md) for consent/privacy, API, troubleshooting, backup/restore/rollback and [design/network-quality-v1.2.2.md](design/network-quality-v1.2.2.md) for design notes.

| Building block | Current behavior |
| :--- | :--- |
| Quality database | `NETQMON_QUALITY_DB_PATH`, default `<directory of NETQMON_COLLECTOR_DATABASE_PATH>/quality.sqlite3` (for example `/data/quality.sqlite3`). Used by both `local` and `clickhouse` backends; never shares `netqmon.db` or traffic storage. Writes and `status`/`config` reads serialize through the quality service; other reads use independent read-only connections (up to six concurrent query slots). |
| Schema and retention | Independent schema version 2. Basic target/gateway/interface buckets retained at 10 s/1 min/15 min/1 h tiers up to 90 days; client/application detail up to 30 days. Ingest receipts 1 day. |
| Pressure behavior | Combined main DB + WAL + SHM: maintenance watermark 192 MiB (evict at most 500 rows in 20 ms, shorter detail age, incremental vacuum, `PASSIVE`), detail cutoff 232 MiB (`RESTART` with a short busy timeout and skipped when a pinned reader blocks it, status `degraded`/`storage_pressure`), non-health ingest guard at 248 MiB (HTTP `503 storage_pressure`, `Retry-After: 30`), 252 MiB control-write limit (health-only batches bypass the ingest guard only below it; config sync/PUT require it) and ~240 MiB SQLite page backstop with a 256 MiB design ceiling. Traffic and policy paths stay independent. |
| Auth and sync | Agent routes on port `8090`: `POST /v1/ingest/quality` and `POST /v1/agent/quality/config/sync` (bearer agent token, `application/x-protobuf`). UI routes on port `3000`: `/api/quality/*`; internal `/internal/quality/*` is loopback-only on `8091`. |
| Capabilities and credentials | Config sync advertises basic probe capabilities (`tcp`, `dns`, `https`, `netlink`; `icmp_v4`/`icmp_v6` when that ICMP probe socket can be opened; `passive_tcp`, `passive_dns` only while passive quality is available) and reports effective settings and ACK state. Any gateway credential change ends the current quality session, starts a new random stream ID and reruns config sync. |
| Backup | `netqmon-collector quality-backup SOURCE DESTINATION` takes a consistent online SQLite backup while the Collector runs. `SOURCE` is opened read-only with `NOFOLLOW` and must be quality schema version 2; `DESTINATION` must not exist and its parent directory must exist. The command writes a temporary file, verifies `PRAGMA quick_check`, fsyncs and publishes no-clobber with mode `0600`. There is no HTTP backup endpoint; online, offline (Collector stopped), restore and rollback steps are in [network-quality.md](network-quality.md#backup-restore-and-rollback). |
| Local precedence | Per-gateway desired settings sync to the Agent; local `[network_quality]`/UCI/`NETQMON_QUALITY_*` values, `locked_fields`, target policy and `remote_config_enabled=false` cap or veto desired values. The Agent reports desired vs effective and ACK status; a successful controller save alone does not establish enforcement. When the ACK is `local_disabled`, remote desired values are ignored. |
| Defaults and consent | Basic passive observation is on by default for supported Linux agents when quality is enabled. Active probes and deep/retransmission/congestion are off by default; active targets must be confirmed, including `.invalid` presets, and Pro features require an active Pro license. |

The stock `docker-compose.yml` forwards only its listed variables; add `NETQMON_QUALITY_DB_PATH` to the `controller` service `environment:` list if overriding the default under `/data`.

### 2.10 Traffic Policies

Traffic policies are stored in a dedicated SQLite database independent of `netqmon.db`, traffic storage, and `quality.sqlite3`, and pushed to connected gateways over an authenticated WebSocket stream. See [Traffic Policies & QoS Guide](traffic-policies.md) for architecture, policy types, dataplane backends, prerequisites, and recovery.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NETQMON_COLLECTOR_POLICY_DB_PATH` | `/data/netqmon-policies.db` | Path to the dedicated SQLite database storing traffic policy definitions, revisions, audit events, gateway deployment states, and policy traffic metrics. Used by both `local` and `clickhouse` storage backends. Keep this file on persistent storage so policy rules survive container replacement. |

Key operational contracts and limits:

- **Agent policy WebSocket**: Agents connect to `/v1/agent/policies/stream` on `NETQMON_COLLECTOR_PUBLIC_ADDR` (default port `8090`) using their gateway bearer token. When placing port `8090` behind a reverse proxy (Caddy, Nginx, Traefik), ensure HTTP/1.1 `Upgrade` and `Connection` headers are forwarded for WebSocket upgrades (`wss://`).
- **Controller routes**: The web console serves policy management on port `3000` (`/api/policies/*`); loopback-only internal routes live on port `8091` (`/internal/policies/*`).
- **Built-in bounds**: At most `256` policies per gateway, `8 KiB` per policy specification, `192 KiB` total policy specs per gateway, `768 KiB` maximum push bundle size, `64 KiB` maximum API request body, and up to `100` audit events returned per policy detail view.
- **Compose forwarding**: The stock `docker-compose.yml` forwards only its listed variables; add `NETQMON_COLLECTOR_POLICY_DB_PATH` to the `controller` service `environment:` list if overriding the default under `/data`.

---

## 3. Production Deployment Example

Recommended `docker-compose.override.yml` example for production environments:

```yaml
# docker-compose.override.yml
services:
  controller:
    environment:
      # Generate strong random secrets for production
      - NETQMON_COLLECTOR_ENROLLMENT_TOKEN=replace-with-a-random-enrollment-secret
      - NETQMON_SESSION_SECRET=replace-with-at-least-32-random-characters-secret
      - RUST_LOG=info
    ports:
      # Bind web console locally if accessing via reverse proxy
      - "127.0.0.1:3000:3000"
      - "0.0.0.0:8090:8090"
```

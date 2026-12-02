# NetQmon Controller Configuration & Port Reference

The NetQmon Controller is the central server component of the NetQmon observability stack, packaged and deployed as a Docker container. It coordinates two core runtime processes:
* **`netqmon-collector`**: High-performance telemetry ingestion and query engine (supporting SQLite and ClickHouse backends, bounded nDPI deep packet analysis, GeoIP, and MAC OUI vendor resolution), which also hosts the static `controller-ui` web console, cookie session authentication, and `/api/*` endpoints directly on the UI listener.
* **`netqmon-classifier-manager`**: Classification daemon supervisor and signed component update coordinator.

---

## 1. Network Ports Reference

In a standard deployment (such as via `docker-compose.yml`), the Controller container exposes or utilizes the following network ports:

| Port | Protocol | Scope | Description |
| :--- | :--- | :--- | :--- |
| **`3000`** | TCP (HTTP) | Public / LAN | **Web Console & API Port**. Served directly by `netqmon-collector` (configurable via `NETQMON_UI_ADDR`). Network administrators access this port in a web browser to view the NetQmon dashboard. |
| **`8090`** | TCP (HTTP/Protobuf) | LAN / Routable | **Agent Telemetry Ingestion Port**. OpenWrt routers running `netqmon-agent` connect to this port for initial gateway enrollment and ongoing telemetry batch streaming. |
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
| `NETQMON_STORAGE_BACKEND` | `v2` | Supported values are `v2` (SQLite control plane and V2 journal/Parquet/DuckDB traffic), `sqlite` (alias for `v2`), and `clickhouse`. Collector builds with `--no-default-features` require `clickhouse`. |
| `NETQMON_COLLECTOR_DATABASE_PATH` | `/data/netqmon.db` | Path to the local V2 SQLite control-plane database. |
| `NETQMON_STORAGE_V2_QUERY_DIR` | `<NETQMON_COLLECTOR_DATABASE_PATH>.v2` | Dedicated directory for V2 traffic storage (`journal-*.log`, `ingest-seal.json`, `ingest-checkpoint.json`, `ingest-batches.log`, `.v2-writer.lock`, and `traffic-archive/` containing `manifest-*.json` and `part-*.parquet`). Used by read, write, and maintenance paths when `NETQMON_STORAGE_BACKEND=v2`. |
| `NETQMON_LEGACY_PROBE_DIR` | *(system temp dir)* | Optional directory for the bounded (< 1 MiB) read-only legacy V1 startup probe copy (`probe.db`). Also configurable via the `--legacy-probe-dir <DIR>` collector flag (CLI overrides env var). |
| `NETQMON_LICENSE_STATE_PATH` | `/data/license.json` | Persistent license identity and installation credential state. Keep this path on the persistent `/data` volume so the installation ID survives container replacement. |
| `NETQMON_CLICKHOUSE_URL` | `http://clickhouse:8123` | ClickHouse HTTP endpoint URL (applicable when `NETQMON_STORAGE_BACKEND=clickhouse`). |
| `NETQMON_CLICKHOUSE_DATABASE` | `default` | ClickHouse database name. |
| `NETQMON_CLICKHOUSE_USER` | `default` | ClickHouse authentication username (optional). |
| `NETQMON_CLICKHOUSE_PASSWORD` | *(empty)* | ClickHouse authentication password (optional). |
| `NETQMON_QUERY_TIMEOUT_MS` | `5000` | Per-request deadline for traffic queries. Raise it only on hosts that can tolerate longer interactive latency. |
| `NETQMON_QUERY_HOT_SCAN_ROWS` | `2000000` | Maximum in-memory session records one request may walk. A busy gateway creates one session per connection, so this must stay above the retained session count or full-index endpoints (`/internal/settings/diagnostics`, `/internal/insights`) answer `query_budget_exceeded`. |
| `NETQMON_QUERY_SCAN_ROWS` | `4000000` | Maximum archived rows one request may scan. |
| `NETQMON_QUERY_SCAN_BYTES` | `1073741824` | Maximum charged bytes for one scan. |

V2 traffic journal records use per-frame Zstd compression (level 1) by default. The reader also supports uncompressed records, including segments with both formats.

#### V2 First-Start Directory Layout & Isolation

`v2` names the storage engine and does not act as a version compatibility switch.

When `NETQMON_STORAGE_BACKEND=v2` (default) starts on a clean data root (for example `/data/v2/`), it initializes a dedicated V2 layout without mixing files into any existing V1 directory:

```text
<v2-data-root>/
├── netqmon.db                 # SQLite control-plane DB only (sites, gateways, users, auth_sessions, devices, settings, dns_observations, ingest_batches, control_plane_schema_migrations; no flow_sessions/traffic_* tables)
├── netqmon.db-wal             # SQLite control-plane WAL
├── netqmon.db-shm             # SQLite control-plane SHM
├── netqmon.db.v2/             # Separate V2 traffic data dir (overridable via NETQMON_STORAGE_V2_QUERY_DIR)
│   ├── .v2-writer.lock        # Single-writer exclusive lock
│   ├── ingest-seal.json       # Durable journal/batch commit seal
│   ├── ingest-checkpoint.json # Durable deduplication checkpoint
│   ├── ingest-batches.log     # Committed batch metadata log
│   ├── journal-0.log          # Append-only traffic journal
│   └── traffic-archive/       # Parquet archive & manifest publication directory
│       ├── manifest-*.json    # Atomic published snapshot manifests
│       └── part-*.parquet     # Immutable ZSTD Parquet traffic parts
├── netqmon-policies.db        # Independent policy SQLite DB (NETQMON_COLLECTOR_POLICY_DB_PATH)
└── license.json               # License identity state (NETQMON_LICENSE_STATE_PATH)
```

#### Switching from V1 SQLite

1. Stop the Collector and every SQLite writer. Back up the V1 database and its existing `-wal`, `-shm`, and `-journal` files together. Verify each SHA-256 checksum and retain the policy and license configuration and previous image digest.
2. Point `NETQMON_COLLECTOR_DATABASE_PATH` and the policy and license paths at a separate, clean data root. The default V2 traffic path is the new database path with a `.v2` suffix. Keep the original V1 file group and any existing V2 traffic directory.
3. Start V2, recreate the admin account, re-enroll gateways, and restore device settings and policies. Verify ingestion and queries.

V2 refuses startup if it finds a V1 schema, a non-empty WAL, or a database it cannot verify. Existing V1 database files are never modified or deleted by V2. The read-only probe uses less than 1 MiB of temporary space. To re-probe a known control-plane database with a non-empty WAL, stop all writers and have SQLite run `PRAGMA wal_checkpoint(TRUNCATE)` before retrying. If the probe runs out of temporary space, set `NETQMON_LEGACY_PROBE_DIR`, `TMPDIR`, or `--legacy-probe-dir` to a directory with at least 1 MiB available.

#### Optional control-plane import (V1 → V2)

V2 never migrates data at startup, but the bundled `netqmon-migrate` binary can seed a fresh V2 database with the V1 control plane:

```sh
# Stop every SQLite writer, then let SQLite checkpoint the source.
sqlite3 /data/netqmon.db "PRAGMA wal_checkpoint(TRUNCATE);"

# Import into a new path (the source is opened read-only).
netqmon-migrate --from /data/netqmon.db --to /data/netqmon-v2.db

# Preview table counts without writing anything.
netqmon-migrate --from /data/netqmon.db --to /data/netqmon-v2.db --dry-run
```

Migrated tables: `sites`, `gateways`, `users`, `devices` (including `display_name` and `device_type_override`), `device_addresses`, `device_evidence`, and `settings`. Traffic (`traffic_*`, `flow_*`, `flow_rollup_*`), DNS observations, ingest batches, auth sessions, and self-host endpoint evidence are not migrated. The target must be a new path unless `--merge` is passed; `--skip-orphans` drops rows whose foreign keys are missing in the source, and `--without-evidence` skips `device_evidence`. A non-empty source `-wal` sidecar is rejected, so checkpoint the source first. The target must be a separate path from the source. `--merge` is meant for resuming or re-running the same import; do not merge a V1 export into a target that already received telemetry, because `devices` keeps its V1 integer ids and a colliding id would be skipped as an existing row.

#### Rolling back to V1

V1 SQLite and V2 journal/Parquet data are not interchangeable. V2 starts collecting at cutover, and V1 history stays in the original file group.

1. Stop the V2 Collector and keep its data directory.
2. Deploy the previous V1 image or binary with its original configuration and V1 volume or a verified full-group backup.
3. Verify health, login, historical traffic, gateway access, and new batch acknowledgments.

V2 saves the `flow_sessions_days` setting and applies it: maintenance evicts finished sessions older than the retention window from the projection, together with their derived index entries. Sessions still inside the attribution window or inside the retention window are kept, and archived Parquet parts are unaffected until normal retention runs.

Read APIs execute on bounded blocking workers: two to four interactive reads, one analysis/diagnostics read, and two overview/status/license reads have separate capacity. Slow diagnostics and insights cannot occupy interactive or overview slots, including on small hosts. Insights responses are cached for 10 seconds per exact request URI; concurrent identical requests share a computation, and failed responses are not cached.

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

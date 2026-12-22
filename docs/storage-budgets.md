# Traffic Storage Budgets

The local traffic storage backend (`NETQMON_STORAGE_BACKEND=local`) enforces byte budgets on hot in-memory state and cold on-disk archives. This page lists the budget environment variables, what each one limits, what happens when a budget is exhausted, and how to size them for a busy gateway.

When a write would exceed a hard limit, the Collector rejects the telemetry batch with `503 Service Unavailable` (`capacity_exhausted: telemetry storage capacity exhausted; retry batch`, `Retry-After: 1`) and logs `telemetry rejected due to traffic storage capacity exhaustion` with a `storage_error` field naming the exhausted resource. Until space is freed or the limit is raised, the agent keeps retrying, the gateway can appear offline, and new flows cannot be classified.

## Budget variables

| Variable | Default | Default (bytes) | Limit |
| :--- | :--- | :--- | :--- |
| `NETQMON_HOT_SESSION_MAX_BYTES` | 64 MiB | `67108864` | Resident bytes for hot flow sessions in memory. |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | Automatic | See below | Cooling target for attribution detail (256 estimated bytes per entry), included in the hot session budget. |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES` (alias `NETQMON_COMPACT_TEMP_MAX_BYTES`) | 256 MiB | `268435456` | Temporary files (`*.tmp`) plus the projected output of a checkpoint or merge in the archive directories. |
| `NETQMON_COLD_DISK_MAX_BYTES` (alias `NETQMON_COLD_CONTRIB_MAX_BYTES`) | 4 GiB | `4294967296` | Cold archive files (Parquet parts and manifests) in the archive directories, combined with temporary usage against the same limit. |

At startup the [storage engine](../crates/storage/src/engine/mod.rs) takes the minimum of one eighth of the session budget, one sixty-fourth of the detected host or cgroup memory ceiling, and 64 MiB. If memory detection fails, the memory term defaults to 8 MiB. Compare `hot_contribution_bytes` with `hot_contribution_target` in the `traffic resident composition` log.

Above the target, recent contributions can use spare session capacity during the one-minute cooling window. With automatic sizing, routine cooling runs during maintenance. Setting an explicit target also enables inline cooling probes at most once every 15 seconds while session capacity is available. When both limits bind and early archival can make room, the engine saves existing detail before checking the batch again. Late classifications can still update attribution. If session eviction is disabled without an explicit session budget, the contribution target becomes a hard limit. Ingest can still return 503 when it cannot safely persist the data. Detail already discarded in older checkpoints cannot be recovered.

When late classifications change archived traffic, the [storage engine](../crates/storage/src/engine/mod.rs) estimates space from matching index rows, one manifest per batch and one output part per affected gateway and hour. The [archive writer](../crates/storage/src/cold/contrib.rs) writes a delta when the matched parts contain more rows than the replacements. The estimate allows for retained rows during dense rewrites, so it can exceed the bytes actually written.

Early archival uses the existing checkpoint and Parquet formats. Older readers may skip cold contributions for recently started sessions and apply late classification to only part of their traffic. Before downgrading, back up the data, stop incoming writes on the newer version and let the last traffic event age past the cooling window.

Notes:

- Values are plain decimal byte counts. Suffixes such as `64M` or `64MiB` are invalid and fail local traffic engine initialization, preventing the Collector from starting.
- When both a variable and its alias are set, the lower value wins.
- Setting a budget does not preallocate resources. The contribution threshold controls when to try archiving.
- The container environment is fixed when the container is created. After editing the Compose file or environment configuration, recreate the container (`docker compose up -d`) instead of running `docker restart`.

## Related settings

These switches are not budgets, but they change what happens when a budget is approached:

- `NETQMON_COLD_CONTRIB` enables contribution archival by default. Only `false` disables it. With archival disabled, detail remains in memory and writes can fail at the hard limit. A directory with archived contributions requires archival to stay enabled.
- `NETQMON_HOT_SESSION_EVICT` enables idle session eviction by default. Setting `false` or `0` disables eviction and disables the session budget unless explicitly configured.
- `NETQMON_COLD_SESSIONS` (default enabled; `false` disables it): controls the cold session archive. Setting it to `false` on a data directory that already contains cold sessions prevents the Collector from opening the directory.
- `NETQMON_MAX_SESSION_CONTRIBUTIONS` (default `4096`): persisted in `session-contribution-limit.json` under the traffic data directory. If the environment value differs from the stored or archived limit, the engine refuses to open (`configured session contribution limit differs from the durable store limit`). Do not change this as part of budget tuning.

## What exhaustion looks like

| `storage_error` resource | Log signal | Behavior | Variable to raise |
| :--- | :--- | :--- | :--- |
| `hot contribution` | Capacity exhaustion | With the session budget disabled, the contribution limit applies independently when archival cannot make room. | `NETQMON_HOT_CONTRIB_MAX_BYTES` |
| `hot session` | Telemetry rejected warning with `capacity exhaustion` | The Collector attempts to archive idle hot sessions when the session archive and eviction are enabled, then re-checks. Otherwise the batch is rejected. | `NETQMON_HOT_SESSION_MAX_BYTES` |
| `merge temporary space` | `temporary space reservation rejected` with `temp_limit`, `cold`, `temp`, `output`, and `bytes` | Temporary usage plus projected output would exceed the temporary budget. | `NETQMON_CONTRIB_TEMP_MAX_BYTES` |
| `cold disk` | `cold disk reservation rejected` with `cold_limit`, `cold`, `temp`, `output`, and `bytes` | Cold usage plus temporary usage would exceed the cold archive budget. | `NETQMON_COLD_DISK_MAX_BYTES` |
| `filesystem free space` | Telemetry rejected warning with `capacity exhaustion` | Free space on the traffic data volume would drop below the projected write plus journal reservation plus the 1 MiB headroom. Raising budgets does not help; free space, shorten retention, or enlarge the volume. | None |

## Sizing

The Collector periodically writes composition logs that can be used to size budgets:

- `traffic resident composition`: `hot_session_bytes`, `hot_contribution_bytes`, `hot_contribution_target`, `cold_session_rows`, `session_parts`, `contrib_parts`, `traffic_parts`.
- `traffic hot session composition`: `sessions`, `evidence_bytes`, `attribution_bytes`, `contribution_buckets`.
- `traffic dictionary composition`: `dictionary_entries`, `dictionary_bytes`, `policy_flows`, `tombstones`.
- `process resident memory`: `rss`.

Compare `hot_session_bytes` with the session limit. Temporary excursions above the contribution target are expected.

Starting points for busy gateways (hundreds of clients):

| Variable | Starting value | Bytes |
| :--- | :--- | :--- |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | Automatic | Leave unset |
| `NETQMON_HOT_SESSION_MAX_BYTES` | 256–512 MiB | `268435456`–`536870912` |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES` | 1 GiB | `1073741824` |
| `NETQMON_COLD_DISK_MAX_BYTES` | See below | See below |

Cold disk sizing:

- Measure the traffic data directory (`NETQMON_TRAFFIC_DATA_DIR`, default `<NETQMON_COLLECTOR_DATABASE_PATH>.traffic`, e.g. `/data/netqmon.db.traffic`) and the free space on its filesystem (`df -h`).
- Set `NETQMON_COLD_DISK_MAX_BYTES` to no more than free space minus 5 GiB, and at least the current cold archive usage plus 2 GiB.
- If those two requirements conflict, reclaim disk space or shorten retention before increasing the budget. For example, with 100 GiB free and 3 GiB used, the value can be up to 80 GiB (`85899345920`).
- The filesystem free-space check always applies in addition to the cold disk budget.

Memory sizing:

- RSS includes session data, dictionaries, policy flow indexes and caches. The temporary space budget covers disk usage.
- Check the container memory limit (`docker inspect netqmon-controller --format '{{.HostConfig.Memory}}'` and `docker stats`) and host memory before raising budgets. If the container is memory-limited, raise the limit or shorten retention; otherwise higher budgets can end in an OOM kill.
- Budgets do not change retention. Cold rows and parts are governed by the retention settings in Settings → Storage (`flow_sessions_days`, `dns_days`, `minute_days`, and related options).

## Apply and verify

Add the variables to the `environment:` list of the `controller` service. The stock `docker-compose.yml` only forwards environment variables listed there:

```yaml
    environment:
      - NETQMON_HOT_SESSION_MAX_BYTES=536870912
      - NETQMON_CONTRIB_TEMP_MAX_BYTES=1073741824
      - NETQMON_COLD_DISK_MAX_BYTES=85899345920
```

Recreate the container and confirm the values took effect:

```bash
docker compose up -d --force-recreate controller
docker exec netqmon-controller env | grep NETQMON_ | sort
```

Verify over 10–30 minutes, ideally across a traffic peak:

```bash
docker logs --since 10m netqmon-controller 2>&1 \
  | grep -E "capacity exhaustion|reservation rejected|CapacityExhausted"
docker logs --since 5m netqmon-controller 2>&1 \
  | grep -E "traffic resident composition|traffic hot session composition" | tail -n 6
docker stats --no-stream netqmon-controller
```

Expected results:

- No capacity warnings or reservation rejections in the logs.
- Hot sessions stay within the session budget and cooling releases contribution memory.
- The gateway is online and telemetry timestamps keep advancing in the UI.
- CPU and RSS are stable, with RSS below the container memory limit.

If batches are still rejected, check which resource the `storage_error` names and adjust only that budget after rechecking disk and memory headroom. To roll back, restore the previous values and recreate the container.

## Network quality storage budget

Network quality does not share the traffic budgets above. It uses an independent single-writer `quality.sqlite3` store (`NETQMON_QUALITY_DB_PATH`, default sibling of `NETQMON_COLLECTOR_DATABASE_PATH`) for both `local` and `clickhouse` backends, with a global 256 MiB design cap over the main DB plus `-wal` and `-shm`. Current source uses a 192 MiB maintenance watermark (bounded eviction of detailed buckets with shortened age, incremental vacuum, `PASSIVE` checkpoint), a 232 MiB detail cutoff (`RESTART` with a short busy timeout, skipped if a pinned reader blocks it; `degraded`/`storage_pressure`), a 248 MiB non-health ingest reject guard (`503 storage_pressure` with `Retry-After: 30`), a 252 MiB control-write limit (health-only batches bypass the 248 MiB guard only below 252 MiB; config sync/PUT share that reserve), and a ~240 MiB SQLite page backstop. Quality pressure never rejects traffic telemetry or policy delivery. Take online backups with `netqmon-collector quality-backup SOURCE DESTINATION` (read-only schema-2 source, validated `quick_check`, no-clobber destination); offline backup with the Collector stopped and restore/rollback steps are in [Network quality operations](network-quality.md#storage-retention-and-pressure) and [backup/restore/rollback](network-quality.md#backup-restore-and-rollback).

## See also

- [Controller Configuration](controller-configuration.md) for the full environment variable and port reference.
- [Architecture](architecture.md) for the collector and local storage boundaries.
- [Network quality operations](network-quality.md) for quality consent/privacy, API, pressure behavior, troubleshooting and recovery.

Implementation: `crates/storage/src/engine/mod.rs` (`budget_limits`, `disk_write_reservation`, `capacity_exhausted`) and `crates/collector/src/http_ingest.rs` (HTTP 503 mapping).

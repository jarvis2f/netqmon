# Traffic Storage Budgets

The local traffic storage backend (`NETQMON_STORAGE_BACKEND=local`) enforces byte budgets on hot in-memory state and cold on-disk archives. This page lists the budget environment variables, what each one limits, what happens when a budget is exhausted, and how to size them for a busy gateway.

When a write would exceed a budget, the Collector rejects the telemetry batch with `503 Service Unavailable` (`capacity_exhausted: telemetry storage capacity exhausted; retry batch`, `Retry-After: 1`) and logs `telemetry rejected due to traffic storage capacity exhaustion` with a `storage_error` field naming the exhausted resource. Until space is freed or the limit is raised, the agent keeps retrying, the gateway can appear offline, and new flows cannot be classified.

## Budget variables

| Variable | Default | Default (bytes) | Limit |
| :--- | :--- | :--- | :--- |
| `NETQMON_HOT_SESSION_MAX_BYTES` | 64 MiB | `67108864` | Resident bytes for hot flow sessions in memory. |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | 4 MiB | `4194304` | Hot attribution contributions in memory, estimated at 256 bytes per entry (about 16,384 entries by default). |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES` (alias `NETQMON_COMPACT_TEMP_MAX_BYTES`) | 256 MiB | `268435456` | Temporary files (`*.tmp`) plus the projected output of a checkpoint or merge in the archive directories. |
| `NETQMON_COLD_DISK_MAX_BYTES` (alias `NETQMON_COLD_CONTRIB_MAX_BYTES`) | 4 GiB | `4294967296` | Cold archive files (Parquet parts and manifests) in the archive directories, combined with temporary usage against the same limit. |

Notes:

- Values are plain decimal byte counts. Suffixes such as `64M` or `64MiB` are invalid and fail local traffic engine initialization, preventing the Collector from starting.
- When both a variable and its alias are set, the lower value wins.
- Budgets are caps, not reservations. Raising a budget does not allocate memory or disk immediately; it allows usage to grow up to the new cap.
- The container environment is fixed when the container is created. After editing the Compose file or environment configuration, recreate the container (`docker compose up -d`) instead of running `docker restart`.

## Related settings

These switches are not budgets, but they change what happens when a budget is approached:

- `NETQMON_COLD_CONTRIB` (default enabled; only `false` disables it): controls cooling contributions older than the 60-second attribution window into `contrib-archive`. When disabled, hot contributions cannot leave memory, so any overshoot is rejected as `hot contribution`. Setting it to `false` on a data directory that already contains cold contributions prevents the Collector from opening the directory.
- `NETQMON_HOT_SESSION_EVICT` (default enabled; `false` or `0` disables it): controls archiving idle hot sessions to free hot-session budget. Disabling it makes `hot session` overshoots reject immediately.
- `NETQMON_COLD_SESSIONS` (default enabled; `false` disables it): controls the cold session archive. Setting it to `false` on a data directory that already contains cold sessions prevents the Collector from opening the directory.
- `NETQMON_MAX_SESSION_CONTRIBUTIONS` (default `4096`): persisted in `session-contribution-limit.json` under the traffic data directory. If the environment value differs from the stored or archived limit, the engine refuses to open (`configured session contribution limit differs from the durable store limit`). Do not change this as part of budget tuning.

## What exhaustion looks like

| `storage_error` resource | Log signal | Behavior | Variable to raise |
| :--- | :--- | :--- | :--- |
| `hot contribution` | Telemetry rejected warning with `capacity exhaustion` | The Collector first tries to cool contributions older than the 60-second attribution window into `contrib-archive`. If nothing is coolable (everything is inside the window, or cooling is disabled), the batch is rejected immediately. When cooling runs, it writes a checkpoint; repeated overshoot can cause repeated checkpoint work. | `NETQMON_HOT_CONTRIB_MAX_BYTES` |
| `hot session` | Telemetry rejected warning with `capacity exhaustion` | The Collector attempts to archive idle hot sessions when the session archive and eviction are enabled, then re-checks. Otherwise the batch is rejected. | `NETQMON_HOT_SESSION_MAX_BYTES` |
| `merge temporary space` | `temporary space reservation rejected` with `temp_limit`, `cold`, `temp`, `output`, and `bytes` | Temporary usage plus projected output would exceed the temporary budget. | `NETQMON_CONTRIB_TEMP_MAX_BYTES` |
| `cold disk` | `cold disk reservation rejected` with `cold_limit`, `cold`, `temp`, `output`, and `bytes` | Cold usage plus temporary usage would exceed the cold archive budget. | `NETQMON_COLD_DISK_MAX_BYTES` |
| `filesystem free space` | Telemetry rejected warning with `capacity exhaustion` | Free space on the traffic data volume would drop below the projected write plus journal reservation plus the 1 MiB headroom. Raising budgets does not help; free space, shorten retention, or enlarge the volume. | None |

## Sizing

The Collector periodically writes composition logs that can be used to size budgets:

- `traffic resident composition`: `hot_session_bytes`, `hot_contribution_bytes`, `cold_session_rows`, `session_parts`, `contrib_parts`, `traffic_parts`.
- `traffic hot session composition`: `sessions`, `evidence_bytes`, `attribution_bytes`, `contribution_buckets`.
- `traffic dictionary composition`: `dictionary_entries`, `dictionary_bytes`, `policy_flows`, `tombstones`.
- `process resident memory`: `rss`.

`hot_session_bytes` and `hot_contribution_bytes` use the same accounting as the admission checks, so they can be compared directly with the configured budgets. Keep the observed peak below half of the budget to leave room for bursts.

Starting points for busy gateways (hundreds of clients):

| Variable | Starting value | Bytes |
| :--- | :--- | :--- |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | 64 MiB (raise to 128 MiB if the peak approaches half) | `67108864` (`134217728`) |
| `NETQMON_HOT_SESSION_MAX_BYTES` | 256–512 MiB | `268435456`–`536870912` |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES` | 1 GiB | `1073741824` |
| `NETQMON_COLD_DISK_MAX_BYTES` | See below | See below |

Cold disk sizing:

- Measure the traffic data directory (`NETQMON_TRAFFIC_DATA_DIR`, default `<NETQMON_COLLECTOR_DATABASE_PATH>.traffic`, e.g. `/data/netqmon.db.traffic`) and the free space on its filesystem (`df -h`).
- Set `NETQMON_COLD_DISK_MAX_BYTES` to no more than free space minus 5 GiB, and at least the current cold archive usage plus 2 GiB.
- If those two requirements conflict, reclaim disk space or shorten retention before increasing the budget. For example, with 100 GiB free and 3 GiB used, the value can be up to 80 GiB (`85899345920`).
- The filesystem free-space check always applies in addition to the cold disk budget.

Memory sizing:

- The hot session, hot contribution, and temporary budgets bound resident state, but RSS also includes dictionaries, policy flow indexes, and caches.
- Check the container memory limit (`docker inspect netqmon-controller --format '{{.HostConfig.Memory}}'` and `docker stats`) and host memory before raising budgets. If the container is memory-limited, raise the limit or shorten retention; otherwise higher budgets can end in an OOM kill.
- Budgets do not change retention. Cold rows and parts are governed by the retention settings in Settings → Storage (`flow_sessions_days`, `dns_days`, `minute_days`, and related options).

## Apply and verify

Add the variables to the `environment:` list of the `controller` service. The stock `docker-compose.yml` only forwards environment variables listed there:

```yaml
    environment:
      - NETQMON_HOT_CONTRIB_MAX_BYTES=67108864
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
- `hot_contribution_bytes` and `hot_session_bytes` peaks stay below half of their budgets.
- The gateway is online and telemetry timestamps keep advancing in the UI.
- CPU and RSS are stable, with RSS below the container memory limit.

If batches are still rejected, check which resource the `storage_error` names and adjust only that budget after rechecking disk and memory headroom. To roll back, restore the previous values and recreate the container.

## See also

- [Controller Configuration](controller-configuration.md) for the full environment variable and port reference.
- [Architecture](architecture.md) for the collector and local storage boundaries.

Implementation: `crates/storage/src/engine/mod.rs` (`budget_limits`, `disk_write_reservation`, `capacity_exhausted`) and `crates/collector/src/http_ingest.rs` (HTTP 503 mapping).

# 流量存储预算

本地流量存储后端（`NETQMON_STORAGE_BACKEND=local`）会对内存中的热状态和磁盘上的冷归档分别施加字节预算。本文列出这些预算环境变量、各自约束的对象、预算耗尽时的行为，以及繁忙网关下的取值建议。

当写入会超出预算时，Collector 会以 `503 Service Unavailable` 拒绝该遥测批次（响应体为 `capacity_exhausted: telemetry storage capacity exhausted; retry batch`，并带 `Retry-After: 1`），同时在日志中记录 `telemetry rejected due to traffic storage capacity exhaustion`，其 `storage_error` 字段会标明耗尽的资源。在释放空间或调高上限之前，Agent 会持续重试，网关可能显示离线，新流量也无法被策略分类。

## 预算变量

| 环境变量 | 默认值 | 默认值（字节） | 约束对象 |
| :--- | :--- | :--- | :--- |
| `NETQMON_HOT_SESSION_MAX_BYTES` | 64 MiB | `67108864` | 内存中热流量会话的常驻字节数。 |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | 4 MiB | `4194304` | 内存中热归因贡献（contribution）的字节数，按每条约 256 字节估算（默认约 16,384 条）。 |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES`（别名 `NETQMON_COMPACT_TEMP_MAX_BYTES`） | 256 MiB | `268435456` | 归档目录中的临时文件（`*.tmp`）加上一次 checkpoint 或合并的预估输出。 |
| `NETQMON_COLD_DISK_MAX_BYTES`（别名 `NETQMON_COLD_CONTRIB_MAX_BYTES`） | 4 GiB | `4294967296` | 归档目录中的冷归档文件（Parquet 分片与 manifest），并与临时占用合并计入同一上限。 |

说明：

- 取值必须是十进制字节整数。`64M`、`64MiB` 这类带单位的写法无效，会导致本地流量引擎初始化失败，Collector 无法启动。
- 某个变量与其别名同时设置时，取较小值。
- 预算是上限而非预留。调高预算不会立即分配内存或磁盘，只是允许用量增长到新的上限。
- 容器环境变量在容器创建时固定。修改 Compose 文件或环境配置后应重建容器（`docker compose up -d`），单纯执行 `docker restart` 不会生效。

## 相关开关

以下开关本身不是预算，但会影响接近预算时的处理方式：

- `NETQMON_COLD_CONTRIB`（默认启用，仅 `false` 可关闭）：控制是否把超过 60 秒归因窗口的贡献冷却写入 `contrib-archive`。关闭后热贡献无法离开内存，一旦超出 `NETQMON_HOT_CONTRIB_MAX_BYTES` 就会被直接拒绝为 `hot contribution`。如果数据目录中已有冷贡献，设为 `false` 会导致 Collector 拒绝打开目录。
- `NETQMON_HOT_SESSION_EVICT`（默认启用，`false` 或 `0` 可关闭）：控制热会话预算耗尽时是否将空闲热会话归档以腾出空间。关闭后 `hot session` 超限会直接拒绝。
- `NETQMON_COLD_SESSIONS`（默认启用，`false` 可关闭）：控制冷会话归档。如果数据目录中已有冷会话，设为 `false` 会导致 Collector 拒绝打开目录。
- `NETQMON_MAX_SESSION_CONTRIBUTIONS`（默认 `4096`）：持久化在流量数据目录下的 `session-contribution-limit.json` 中。环境变量值与已存值或归档中的上限不一致时，引擎会拒绝打开（`configured session contribution limit differs from the durable store limit`）。不要在调整预算时改动它。

## 预算耗尽时的表现

| `storage_error` 资源名 | 日志特征 | 行为 | 需要调高的变量 |
| :--- | :--- | :--- | :--- |
| `hot contribution` | 带 `capacity exhaustion` 的遥测拒绝告警 | Collector 会先尝试把超过 60 秒归因窗口的贡献冷却写入 `contrib-archive`。如果没有任何可冷却的条目（全部在窗口内，或冷却被关闭），该批次会立即被拒绝。冷却发生时需要写一次 checkpoint；持续超限会引发反复的 checkpoint 工作。 | `NETQMON_HOT_CONTRIB_MAX_BYTES` |
| `hot session` | 带 `capacity exhaustion` 的遥测拒绝告警 | 在会话归档与逐出开关启用时，Collector 会尝试归档空闲热会话后重新检查；否则直接拒绝该批次。 | `NETQMON_HOT_SESSION_MAX_BYTES` |
| `merge temporary space` | `temporary space reservation rejected`，带 `temp_limit`、`cold`、`temp`、`output`、`bytes` | 现有临时占用加预估输出会超出临时空间预算。 | `NETQMON_CONTRIB_TEMP_MAX_BYTES` |
| `cold disk` | `cold disk reservation rejected`，带 `cold_limit`、`cold`、`temp`、`output`、`bytes` | 冷归档占用加临时占用会超出冷归档预算。 | `NETQMON_COLD_DISK_MAX_BYTES` |
| `filesystem free space` | 带 `capacity exhaustion` 的遥测拒绝告警 | 流量数据卷的剩余空间将低于预估写入、journal 预留与 1 MiB 余量之和。调高预算无效，应释放空间、缩短保留期或扩容数据卷。 | 无 |

## 取值方法

Collector 会周期性输出以下组成日志，可用于估算预算：

- `traffic resident composition`：`hot_session_bytes`、`hot_contribution_bytes`、`cold_session_rows`、`session_parts`、`contrib_parts`、`traffic_parts`。
- `traffic hot session composition`：`sessions`、`evidence_bytes`、`attribution_bytes`、`contribution_buckets`。
- `traffic dictionary composition`：`dictionary_entries`、`dictionary_bytes`、`policy_flows`、`tombstones`。
- `process resident memory`：`rss`。

`hot_session_bytes` 与 `hot_contribution_bytes` 采用与准入判断相同的估算口径，可直接与配置的预算比较。建议观测峰值低于预算的一半，为突发流量留出余量。

繁忙网关（数百客户端）可从以下值起步：

| 环境变量 | 建议起始值 | 字节数 |
| :--- | :--- | :--- |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | 64 MiB（峰值接近一半时可升到 128 MiB） | `67108864`（`134217728`） |
| `NETQMON_HOT_SESSION_MAX_BYTES` | 256–512 MiB | `268435456`–`536870912` |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES` | 1 GiB | `1073741824` |
| `NETQMON_COLD_DISK_MAX_BYTES` | 见下文 | 见下文 |

冷盘预算取值：

- 先测量流量数据目录（`NETQMON_TRAFFIC_DATA_DIR`，默认 `<NETQMON_COLLECTOR_DATABASE_PATH>.traffic`，例如 `/data/netqmon.db.traffic`）及其所在文件系统的剩余空间（`df -h`）。
- `NETQMON_COLD_DISK_MAX_BYTES` 不应超过剩余空间减 5 GiB，同时不应低于当前冷归档占用量加 2 GiB。
- 若两个条件无法同时满足，应先回收磁盘空间或缩短保留期，再考虑调高预算。例如剩余 100 GiB、已用 3 GiB 时，最多可设为 80 GiB（`85899345920`）。
- 文件系统的剩余空间检查始终独立于冷盘预算生效。

内存预算取值：

- 热会话、热贡献与临时空间预算约束的是常驻状态，但 RSS 还包含字典、策略流索引和缓存。
- 调高前先确认容器内存限制（`docker inspect netqmon-controller --format '{{.HostConfig.Memory}}'` 与 `docker stats`）及宿主机内存。如果容器受内存限制，应同时调高限制或缩短保留期，否则提高预算可能以 OOM 被杀结束。
- 预算不改变保留期。冷归档行数与分片数量由 Settings → Storage 中的保留期设置（`flow_sessions_days`、`dns_days`、`minute_days` 等）决定。

## 配置与验证

在 `controller` 服务的 `environment:` 列表中加入上述变量。仓库自带的 `docker-compose.yml` 只会透传列在该列表中的环境变量：

```yaml
    environment:
      - NETQMON_HOT_CONTRIB_MAX_BYTES=67108864
      - NETQMON_HOT_SESSION_MAX_BYTES=536870912
      - NETQMON_CONTRIB_TEMP_MAX_BYTES=1073741824
      - NETQMON_COLD_DISK_MAX_BYTES=85899345920
```

重建容器并确认变量生效：

```bash
docker compose up -d --force-recreate controller
docker exec netqmon-controller env | grep NETQMON_ | sort
```

观察 10–30 分钟（最好覆盖一次流量高峰）以验证：

```bash
docker logs --since 10m netqmon-controller 2>&1 \
  | grep -E "capacity exhaustion|reservation rejected|CapacityExhausted"
docker logs --since 5m netqmon-controller 2>&1 \
  | grep -E "traffic resident composition|traffic hot session composition" | tail -n 6
docker stats --no-stream netqmon-controller
```

预期结果：

- 日志中不再出现容量告警或预留拒绝。
- `hot_contribution_bytes` 与 `hot_session_bytes` 的峰值低于各自预算的一半。
- UI 中网关在线，遥测时间持续前进。
- CPU 与 RSS 稳定，RSS 低于容器内存上限。

如果批次仍被拒绝，先看 `storage_error` 指明的资源名，并在重新确认磁盘与内存余量后只调整对应的预算。回退时恢复原值并重建容器即可。

## 另见

- [Controller 配置与端口说明](controller-configuration.zh-CN.md)：完整的环境变量与端口参考。
- [架构说明](architecture.md)：Collector 与本地存储的边界。

实现位置：`crates/storage/src/engine/mod.rs`（`budget_limits`、`disk_write_reservation`、`capacity_exhausted`）和 `crates/collector/src/http_ingest.rs`（HTTP 503 映射）。

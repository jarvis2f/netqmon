# 流量存储预算

本地流量存储后端（`NETQMON_STORAGE_BACKEND=local`）会对内存中的热状态和磁盘上的冷归档分别施加字节预算。本文列出这些预算环境变量、各自约束的对象、预算耗尽时的行为，以及繁忙网关下的取值建议。

当写入会超出硬上限时，Collector 会以 `503 Service Unavailable` 拒绝该遥测批次（响应体为 `capacity_exhausted: telemetry storage capacity exhausted; retry batch`，并带 `Retry-After: 1`），同时在日志中记录 `telemetry rejected due to traffic storage capacity exhaustion`，其 `storage_error` 字段会标明耗尽的资源。在释放空间或调高上限之前，Agent 会持续重试，网关可能显示离线，新流量也无法被策略分类。

## 预算变量

| 环境变量 | 默认值 | 默认值（字节） | 约束对象 |
| :--- | :--- | :--- | :--- |
| `NETQMON_HOT_SESSION_MAX_BYTES` | 64 MiB | `67108864` | 内存中热流量会话的常驻字节数。 |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | 自动 | 见下文 | 热归因明细的归档阈值，每条按 256 字节估算，已计入热会话预算。 |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES`（别名 `NETQMON_COMPACT_TEMP_MAX_BYTES`） | 256 MiB | `268435456` | 归档目录中的临时文件（`*.tmp`）加上一次 checkpoint 或合并的预估输出。 |
| `NETQMON_COLD_DISK_MAX_BYTES`（别名 `NETQMON_COLD_CONTRIB_MAX_BYTES`） | 4 GiB | `4294967296` | 归档目录中的冷归档文件（Parquet 分片与 manifest），并与临时占用合并计入同一上限。 |

[存储引擎](../crates/storage/src/engine/mod.rs)启动时取热会话预算的 1/8、检测到的主机或 cgroup 内存上限的 1/64 和 64 MiB 中的最小值作为归档阈值。无法检测内存时用 8 MiB 代替内存项。可在 `traffic resident composition` 日志中对比 `hot_contribution_bytes` 和 `hot_contribution_target`。

热贡献超过阈值后，只要热会话预算还有空间，最近一分钟的明细就可以暂留内存。自动模式下，常规归档由维护任务负责。显式配置阈值后，会话预算仍有余量时，写入路径还会每隔至少 15 秒检查一次归档条件。两个预算同时超限且提前归档能腾出足够空间时，引擎先保存已有明细，再重新检查本批写入。迟到分类仍可更正归属。若关闭热会话驱逐且未显式设置热会话预算，贡献阈值本身成为硬上限。无法安全保存时仍可能返回 503。升级前已被裁剪的明细无法恢复。

迟到的分类信息需要修正已归档流量时，[存储引擎](../crates/storage/src/engine/mod.rs)按索引命中的行数估算空间，每批只计一份归档清单，每个受影响的网关每小时计一个输出分片。如果命中分片的总行数超过待替换的行数，[归档写入器](../crates/storage/src/cold/contrib.rs)会写入增量分片。预估值还为整片重写时需要保留的行预留了空间，因此可能高于实际写入量。

提前归档沿用现有的 checkpoint 和 Parquet 格式。旧版读取器可能跳过最近一分钟内会话的冷贡献，导致迟到分类只更新部分流量。需要降级时，请先备份数据，在新版本停止接收写入后等待最后一条流量记录超过冷却窗，再切换版本。

说明：

- 取值必须是十进制字节整数。`64M`、`64MiB` 这类带单位的写法无效，会导致本地流量引擎初始化失败，Collector 无法启动。
- 某个变量与其别名同时设置时，取较小值。
- 配置预算不会预分配资源。热贡献阈值控制何时尝试归档。
- 容器环境变量在容器创建时固定。修改 Compose 文件或环境配置后应重建容器（`docker compose up -d`），单纯执行 `docker restart` 不会生效。

## 相关开关

以下开关本身不是预算，但会影响接近预算时的处理方式：

- `NETQMON_COLD_CONTRIB` 默认启用贡献归档，仅 `false` 可关闭。关闭后明细保留在内存中，达到硬上限时写入可能失败。已有冷贡献的数据目录必须保持归档开启。
- `NETQMON_HOT_SESSION_EVICT` 默认开启空闲会话驱逐。设为 `false` 或 `0` 后关闭驱逐，只有显式配置的热会话预算仍生效。
- `NETQMON_COLD_SESSIONS`（默认启用，`false` 可关闭）：控制冷会话归档。如果数据目录中已有冷会话，设为 `false` 会导致 Collector 拒绝打开目录。
- `NETQMON_MAX_SESSION_CONTRIBUTIONS`（默认 `4096`）：持久化在流量数据目录下的 `session-contribution-limit.json` 中。环境变量值与已存值或归档中的上限不一致时，引擎会拒绝打开（`configured session contribution limit differs from the durable store limit`）。不要在调整预算时改动它。

## 预算耗尽时的表现

| `storage_error` 资源名 | 日志特征 | 行为 | 需要调高的变量 |
| :--- | :--- | :--- | :--- |
| `hot contribution` | 容量耗尽告警 | 热会话预算关闭且归档无法腾出足够空间时，贡献阈值单独作为硬上限。 | `NETQMON_HOT_CONTRIB_MAX_BYTES` |
| `hot session` | 带 `capacity exhaustion` 的遥测拒绝告警 | 在会话归档与逐出开关启用时，Collector 会尝试归档空闲热会话后重新检查；否则直接拒绝该批次。 | `NETQMON_HOT_SESSION_MAX_BYTES` |
| `merge temporary space` | `temporary space reservation rejected`，带 `temp_limit`、`cold`、`temp`、`output`、`bytes` | 现有临时占用加预估输出会超出临时空间预算。 | `NETQMON_CONTRIB_TEMP_MAX_BYTES` |
| `cold disk` | `cold disk reservation rejected`，带 `cold_limit`、`cold`、`temp`、`output`、`bytes` | 冷归档占用加临时占用会超出冷归档预算。 | `NETQMON_COLD_DISK_MAX_BYTES` |
| `filesystem free space` | 带 `capacity exhaustion` 的遥测拒绝告警 | 流量数据卷的剩余空间将低于预估写入、journal 预留与 1 MiB 余量之和。调高预算无效，应释放空间、缩短保留期或扩容数据卷。 | 无 |

## 取值方法

Collector 会周期性输出以下组成日志，可用于估算预算：

- `traffic resident composition`：`hot_session_bytes`、`hot_contribution_bytes`、`hot_contribution_target`、`cold_session_rows`、`session_parts`、`contrib_parts`、`traffic_parts`。
- `traffic hot session composition`：`sessions`、`evidence_bytes`、`attribution_bytes`、`contribution_buckets`。
- `traffic dictionary composition`：`dictionary_entries`、`dictionary_bytes`、`policy_flows`、`tombstones`。
- `process resident memory`：`rss`。

将 `hot_session_bytes` 与会话上限比较。热贡献短时超过归档阈值属于正常现象。

繁忙网关（数百客户端）可从以下值起步：

| 环境变量 | 建议起始值 | 字节数 |
| :--- | :--- | :--- |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | 自动 | 无需设置 |
| `NETQMON_HOT_SESSION_MAX_BYTES` | 256–512 MiB | `268435456`–`536870912` |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES` | 1 GiB | `1073741824` |
| `NETQMON_COLD_DISK_MAX_BYTES` | 见下文 | 见下文 |

冷盘预算取值：

- 先测量流量数据目录（`NETQMON_TRAFFIC_DATA_DIR`，默认 `<NETQMON_COLLECTOR_DATABASE_PATH>.traffic`，例如 `/data/netqmon.db.traffic`）及其所在文件系统的剩余空间（`df -h`）。
- `NETQMON_COLD_DISK_MAX_BYTES` 不应超过剩余空间减 5 GiB，同时不应低于当前冷归档占用量加 2 GiB。
- 若两个条件无法同时满足，应先回收磁盘空间或缩短保留期，再考虑调高预算。例如剩余 100 GiB、已用 3 GiB 时，最多可设为 80 GiB（`85899345920`）。
- 文件系统的剩余空间检查始终独立于冷盘预算生效。

内存预算取值：

- RSS 包括会话、字典、策略流索引和缓存。临时空间预算约束磁盘用量。
- 调高前先确认容器内存限制（`docker inspect netqmon-controller --format '{{.HostConfig.Memory}}'` 与 `docker stats`）及宿主机内存。如果容器受内存限制，应同时调高限制或缩短保留期，否则提高预算可能以 OOM 被杀结束。
- 预算不改变保留期。冷归档行数与分片数量由 Settings → Storage 中的保留期设置（`flow_sessions_days`、`dns_days`、`minute_days` 等）决定。

## 配置与验证

在 `controller` 服务的 `environment:` 列表中加入上述变量。仓库自带的 `docker-compose.yml` 只会透传列在该列表中的环境变量：

```yaml
    environment:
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
- 热会话占用保持在预算内，归档后热贡献占用回落。
- UI 中网关在线，遥测时间持续前进。
- CPU 与 RSS 稳定，RSS 低于容器内存上限。

如果批次仍被拒绝，先看 `storage_error` 指明的资源名，并在重新确认磁盘与内存余量后只调整对应的预算。回退时恢复原值并重建容器即可。

## 网络质量存储预算

网络质量不与上述流量预算共用。它使用独立的单写入者 `quality.sqlite3`（`NETQMON_QUALITY_DB_PATH`，默认位于 `NETQMON_COLLECTOR_DATABASE_PATH` 所在目录），在 `local` 与 `clickhouse` 后端部署中相同；主数据库加 `-wal`、`-shm` 的全局设计上限为 256 MiB。当前实现采用以下水位与保护：

- **192 MiB 维护水位**：执行有界淘汰（每轮最多 500 行、20 ms，客户端/应用明细桶保留期缩短为四分之一），随后执行 `PRAGMA incremental_vacuum(256)` 与 `PRAGMA wal_checkpoint(PASSIVE)`。
- **232 MiB 明细截止**：停止新的客户端/应用明细投影与更正（基础摘要在安全范围内继续；基础桶保留期减半，明细保持四分之一），尝试带短 busy timeout 的 `RESTART` checkpoint；若被固定读者阻塞则跳过本次重写，之后在仍高于 232 MiB 时删除、vacuum/`PASSIVE` 并尝试 `TRUNCATE`。状态变为 `degraded` 并带原因 `storage_pressure`。
- **248 MiB 非健康写入守卫**（或主文件预计增长达到 236 MiB）：新的非健康质量观测被拒绝并返回 `503 storage_pressure`，带 `Retry-After: 30`。仅健康批次（`observations` 为空且带健康状态）可在 252 MiB 以下绕过该守卫；配置同步与 UI 配置保存也要求存储低于 252 MiB，否则返回 `storage_pressure`。
- **约 240 MiB 主文件页上限**（`max_page_count=61440`）与 256 MiB 设计上限。SQLite 磁盘写满错误映射为同样的 `storage_pressure` 响应。

质量存储压力只会影响质量功能，不会拒绝流量遥测或策略下发；流量与策略存储独立于质量存储。在线备份使用 `netqmon-collector quality-backup SOURCE DESTINATION`（只读 schema 版本 2 源库、校验 `quick_check`、不覆盖已存在目标、权限 `0600`；不提供 HTTP 备份端点）；离线备份、恢复与回退步骤见 [网络质量使用指南](network-quality.zh-CN.md)。英文阈值、保留期与 API 行为见 [Network quality operations](network-quality.md#storage-retention-and-pressure)。

## 另见

- [Controller 配置与端口说明](controller-configuration.zh-CN.md)：完整的环境变量与端口参考。
- [架构说明](architecture.md)：Collector 与本地存储的边界。
- [网络质量使用指南](network-quality.zh-CN.md)：网络质量配置、确认、API 边界、备份/恢复与回退。
- [网络质量未发布候选说明](network-quality-release-notes.md)：默认行为、权限、升级、备份、回退与已知局限摘要。

实现位置：`crates/storage/src/engine/mod.rs`（`budget_limits`、`disk_write_reservation`、`capacity_exhausted`）和 `crates/collector/src/http_ingest.rs`（HTTP 503 映射）。

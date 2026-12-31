# NetQmon Controller 配置与端口说明

NetQmon Controller 是整个网络监控系统的核心服务端，通常通过 Docker 容器部署。它整合了以下两个核心运行时进程：
* **`netqmon-collector`**：高性能遥测数据接收与查询引擎（支持 `local` 本地 SQLite 控制面 + Journal/Parquet 流量存储以及可选 ClickHouse 后端、nDPI 深度报文解析、GeoIP 与 MAC 厂商解析），并内置 UI 监听器直接托管静态 `controller-ui` Web 控制台、Cookie 会话鉴权、`/api/*` 接口，以及由独立 `quality.sqlite3` 承载的本地网络质量服务。
* **`netqmon-classifier-manager`**：分类守护进程与组件热更新管理器。

---

## 1. 暴露端口说明

在标准部署（如 `docker-compose.yml`）中，Controller 容器默认涉及以下网络端口：

| 端口号 | 协议 | 暴露范围 | 用途说明 |
| :--- | :--- | :--- | :--- |
| **`3000`** | TCP (HTTP) | 公开 / 局域网 | **Web 控制台与鉴权 API 端口**。由 `netqmon-collector` 内置 UI 监听器直接提供（可通过 `NETQMON_UI_ADDR` 配置），管理员通过浏览器访问此端口进入 NetQmon 管理界面，包括 `/network-quality` 路由和 `/api/quality/*` 接口。 |
| **`8090`** | TCP (HTTP/Protobuf/WS) | 局域网 / 路由可达 | **Agent 遥测上报与策略推送端口**。部署在 OpenWrt 路由器上的 `netqmon-agent` 通过此端口完成初始注册、持续推送流遥测 Batch、建立 `/v1/agent/policies/stream` 策略 WebSocket 连接，以及可选的 `/v1/ingest/quality` 与 `/v1/agent/quality/config/sync` 路由。 |
| **`8091`** | TCP (HTTP/JSON) | 仅容器内部 (`127.0.0.1`) | **内部 Collector 查询 API**。供容器健康检查、内部诊断与测试脚本调用，**禁止直接暴露给公网**。 |
| **`8123`** | TCP (HTTP) | 可选（ClickHouse Profile） | ClickHouse HTTP 查询端口（仅在使用 ClickHouse 存储模式时启用）。 |
| **`9000`** | TCP (Native) | 可选（ClickHouse Profile） | ClickHouse TCP 原生协议端口（仅在使用 ClickHouse 存储模式时启用）。 |

> [!SECURITY]
> * **端口 `3000` 和 `8090`** 应仅在受信任的家庭/企业局域网内开放，若部署于公网 VPS，强烈建议配置反向代理（如 Nginx/Caddy）并启用 HTTPS/TLS 加密。
> * **端口 `8091`** 是未经外部鉴权的后端控制协议端口，仅在容器内部通过回环地址 `127.0.0.1` 监听。

---

## 2. 环境变量参考 (Environment Variables)

### 2.1 核心安全与鉴权配置（⚠️ 生产部署必改）

| 环境变量 | 默认值 | 必填 | 作用说明 |
| :--- | :--- | :---: | :--- |
| `NETQMON_COLLECTOR_ENROLLMENT_TOKEN` | `netqmon-dev-enrollment-token` | **是** | **Agent 注册令牌**。OpenWrt 路由器首次加入时需携带此令牌以换取网关密钥。生产环境必须修改为高强度随机字符串。 |
| `NETQMON_SESSION_SECRET` | *(镜像无默认值；`docker-compose.yml` 含开发占位值)* | **是（启用 UI 监听时）** | **Web 会话签名密钥**。由 `netqmon-collector` 用于签名与校验 `netqmon_session` Cookie。启用 `NETQMON_UI_ADDR` 时必须配置且长度至少为 32 字节（推荐 `openssl rand -base64 32` 生成）；缺失或不足 32 字节时 Collector 启动阶段将 fail-closed 拒绝启动。 |

### 2.2 存储与数据库配置

| 环境变量 | 默认值 | 作用说明 |
| :--- | :--- | :--- |
| `NETQMON_STORAGE_BACKEND` | `local` | 支持 `local`（SQLite 控制面 + Journal/Parquet 流量存储与 Rust 列式直查）和 `clickhouse`。 |
| `NETQMON_COLLECTOR_DATABASE_PATH` | `/data/netqmon.db` | 本地控制面 SQLite 数据库路径。 |
| `NETQMON_QUALITY_DB_PATH` | `<NETQMON_COLLECTOR_DATABASE_PATH 所在目录>/quality.sqlite3`（例如 `/data/quality.sqlite3`） | 网络质量观测与配置状态使用的独立单写入者 SQLite 数据库（API 读取使用独立只读连接，`local` 与 `clickhouse` 后端均使用）。不得指向 `netqmon.db` 或流量数据目录。 |
| `NETQMON_TRAFFIC_DATA_DIR` | `<NETQMON_COLLECTOR_DATABASE_PATH>.traffic` | 独立流量数据目录（存放 `journal-*.log`、`ingest-seal.json`、`ingest-checkpoint.json`、`ingest-batches.log`、`.traffic-writer.lock` 与 `traffic-archive/` 下的 `manifest-*.json`、`part-*.parquet`）。`NETQMON_STORAGE_BACKEND=local` 时由读写与维护路径共用。 |
| `NETQMON_HOT_SESSION_MAX_BYTES` | `67108864`（64 MiB） | 本地后端热会话的最大常驻字节数。预算耗尽时遥测写入会返回 `503 CapacityExhausted: hot session budget exceeded`，网关及其客户端会显示离线，直到会话归档或调高上限。繁忙网关可提高到 `268435456`（256 MiB）。该值只约束内存占用，不改变保留期。 |
| `NETQMON_HOT_CONTRIB_MAX_BYTES` | 自动 | 热贡献归档阈值，按每条 256 字节估算。显式设置会覆盖启动时计算的阈值。热贡献已计入热会话总预算。 |
| `NETQMON_COLD_DISK_MAX_BYTES` | `4294967296`（4 GiB） | 冷归档字节上限，超过时遥测写入返回 `503 CapacityExhausted: cold disk contribution budget exceeded`。旧别名为 `NETQMON_COLD_CONTRIB_MAX_BYTES`；两个变量同时设置时取较小值。 |
| `NETQMON_CONTRIB_TEMP_MAX_BYTES` | `268435456`（256 MiB） | 合并或重写冷归档时的临时空间上限，超过时返回 `503 CapacityExhausted: merge temporary space contribution budget exceeded`。旧别名为 `NETQMON_COMPACT_TEMP_MAX_BYTES`；两个变量同时设置时取较小值。 |
| `NETQMON_COLD_CONTRIB` | `true` | 允许将贡献明细写入冷归档。关闭时保留内存明细，无法释放足够空间时拒绝写入。 |
| `NETQMON_LICENSE_STATE_PATH` | `/data/license.json` | 持久化许可证身份与安装凭据。必须位于持久化的 `/data` 中，确保替换容器后安装实例 ID 不变。 |
| `NETQMON_ICON_CACHE_PATH` | `<NETQMON_COLLECTOR_DATABASE_PATH 所在目录>/icon-cache.db`（默认 `/data/icon-cache.db`） | 远程 favicon 磁盘持久化缓存的 SQLite 文件路径（重启不失效；设为 `memory` 或 `:memory:` 可切回纯内存模式）。 |
| `NETQMON_ICON_CACHE_MAX_BYTES` | `33554432`（32 MiB） | 图标缓存触发 LRU 淘汰前的最大总字节数上限。 |
| `NETQMON_ICON_CACHE_TTL_SECONDS` | `2592000` | 命中图标的正缓存有效期（秒，默认 30 天）。 |
| `NETQMON_ICON_NEGATIVE_TTL_SECONDS` | `3600` | 拉取失败或不存在图标的负缓存有效期（秒，默认 1 小时）。 |
| `NETQMON_ICON_MAX_OBJECT_BYTES` | `524288`（512 KiB） | 单个远程图标允许缓存的最大字节数。 |
| `NETQMON_ICON_FETCH_TIMEOUT_MS` | `3000` | 拉取单个远程图标的 HTTP 请求超时时间（毫秒）。 |
| `NETQMON_CLICKHOUSE_URL` | `http://clickhouse:8123` | ClickHouse HTTP 连接地址（当后端为 `clickhouse` 时生效）。 |
| `NETQMON_CLICKHOUSE_DATABASE` | `default` | ClickHouse 数据库名称。 |
| `NETQMON_CLICKHOUSE_USER` | `default` | ClickHouse 认证用户名（可选）。 |
| `NETQMON_CLICKHOUSE_PASSWORD` | *(空)* | ClickHouse 认证密码（可选）。 |
| `NETQMON_QUERY_TIMEOUT_MS` | `10000` | 流量查询的单请求截止时间。只有能接受更长交互延迟的主机才需要调大。 |
| `NETQMON_QUERY_HOT_SCAN_ROWS` | `2000000` | 单个请求最多遍历的内存会话条数。繁忙网关每连接一个会话，该值必须高于保留期内的会话总数，否则全量索引端点（`/internal/settings/diagnostics`、`/internal/insights`）会返回 `query_budget_exceeded`。 |
| `NETQMON_QUERY_SCAN_ROWS` | `20000000` | 单个请求最多扫描的归档行数。 |
| `NETQMON_QUERY_SCAN_BYTES` | `1073741824` | 单次扫描计入的最大字节数。 |
| `NETQMON_QUERY_SCAN_PARTS` | `1024` | 单次查询最多扫描的 Parquet part 数。应让 compaction 保持领先；仅在紧急兜底时调大。 |

热会话预算：本地后端会把活跃及刚结束的流量会话保留在内存中，上限由 `NETQMON_HOT_SESSION_MAX_BYTES` 控制（默认 64 MiB）。预算耗尽后，遥测写入会返回 `503 CapacityExhausted: hot session budget exceeded`，网关会显示离线，策略也无法对新流量分类。繁忙网关应调高该值（例如 `268435456`，即 256 MiB）并重启 Collector。该预算只约束常驻内存，不改变保留期和 Parquet 归档；可结合 `traffic resident composition` 日志中的 `hot_session_bytes` 调整。

热贡献、临时空间与冷盘预算（`NETQMON_HOT_CONTRIB_MAX_BYTES`、`NETQMON_CONTRIB_TEMP_MAX_BYTES`、`NETQMON_COLD_DISK_MAX_BYTES`）及其别名、耗尽时的行为与取值方法见 [流量存储预算](storage-budgets.zh-CN.md)。网络质量使用独立存储与压力阈值，见本文「2.9 网络质量（未发布候选）」与 [网络质量使用指南](network-quality.zh-CN.md)。

本地流量存储通过 Rust 直接查询内存流量投影和 Parquet 列。归档扫描按请求时间窗口筛选分片和行组，只读取查询所需的列。

流量 journal 记录默认使用 Zstd（level 1）逐帧压缩。读取端兼容未压缩记录，也支持在同一日志段中回放两种格式。

#### 首次启动目录布局

当以默认后端 `NETQMON_STORAGE_BACKEND=local` 在干净的数据根目录（例如 `/data/`）首次启动时，会初始化如下目录布局：

```text
<data-root>/
├── netqmon.db                 # 仅含 SQLite 控制面表（sites、gateways、gateway_public_addresses、users、auth_sessions、devices、settings、dns_observations、ingest_batches、control_plane_schema_migrations；不含 flow_sessions/traffic_* 表）
├── netqmon.db-wal             # 控制面 WAL
├── netqmon.db-shm             # 控制面 SHM
├── netqmon.db.traffic/        # 独立流量数据目录（可通过 NETQMON_TRAFFIC_DATA_DIR 显式指定）
│   ├── .traffic-writer.lock   # 单写入者排他锁
│   ├── ingest-seal.json       # Journal 与批次耐久提交边界
│   ├── ingest-checkpoint.json # 耐久去重检查点
│   ├── ingest-batches.log     # 已提交批次元数据日志
│   ├── journal-0.log          # 追加写流量 Journal
│   └── traffic-archive/       # Parquet 归档与 Manifest 发布目录
│       ├── manifest-*.json    # 原子发布的快照 Manifest
│       └── part-*.parquet     # 不可变 ZSTD Parquet 分片
├── netqmon-policies.db        # 独立策略 SQLite 库（NETQMON_COLLECTOR_POLICY_DB_PATH）
├── icon-cache.db              # 持久化远程图标缓存 SQLite 库（NETQMON_ICON_CACHE_PATH）
├── quality.sqlite3            # 独立网络质量 SQLite 库（NETQMON_QUALITY_DB_PATH；可选功能）
├── quality.sqlite3-wal        # 网络质量 SQLite WAL
├── quality.sqlite3-shm        # 网络质量 SQLite SHM
└── license.json               # 许可证状态（NETQMON_LICENSE_STATE_PATH）
```

#### 从 1.1.x 升级（控制面导入）

1.2.0 为破坏性存储格式变更，启动时不会自动迁移 1.1.x 数据库。请使用内置的 `netqmon-migrate` 工具将 1.1.x 控制面数据导入新的 1.2.0 数据库：

```sh
# 先停止所有 SQLite 写入端，再由 SQLite 对源库执行 checkpoint。
sqlite3 /data/netqmon.db "PRAGMA wal_checkpoint(TRUNCATE);"

# 只预览各表行数，不写入任何数据。
netqmon-migrate --from /data/netqmon.db --to /data/netqmon-1.2.db --dry-run

# 导入到新路径（源库以只读方式打开）。
netqmon-migrate --from /data/netqmon.db --to /data/netqmon-1.2.db
```

迁移的表：`sites`、`gateways`、`users`、`devices`（含 `display_name` 与 `device_type_override`）、`device_addresses`、`device_evidence` 和 `settings`。流量表（`traffic_*`、`flow_*`、`flow_rollup_*`）、DNS 观测、ingest 批次、登录会话以及自托管端点证据均不迁移。导入后，在启动 1.2.0 Collector 前设置 `NETQMON_STORAGE_BACKEND=local` 和 `NETQMON_COLLECTOR_DATABASE_PATH=/data/netqmon-1.2.db`。默认要求目标是新路径；`--merge` 可追加写入已有目标库，`--skip-orphans` 会跳过源库中缺失外键父行的记录，`--without-evidence` 会跳过 `device_evidence`。源库若存在非空 `-wal` 会被拒绝，请先执行 checkpoint。繁忙网关还应调高 `NETQMON_HOT_SESSION_MAX_BYTES`（见「存储与数据库配置」），避免迁移后遥测被拒绝。

`flow_sessions_days` 配置控制会话保留期：维护任务会把超出保留期且已结束的会话从投影和冷归档中淘汰，仍在归因窗口内或保留期内的会话不受影响。

读取接口在限流的阻塞任务中执行，普通页面查询可并发 2～4 个、洞察和完整诊断并发 1 个、概览和状态及许可证查询并发 2 个，三类请求分别保留容量。低核数机器上的慢诊断或洞察不会占满其他页面的执行位置。洞察结果按完整请求 URI 缓存 10 秒，相同请求并发到达时共享一次计算，失败响应不会缓存。

查询处理超过 1 秒时，Collector 会记录 `slow query handler`，包含接口路径、排队耗时和处理总耗时；不记录查询参数。这是服务端处理时间，不包括浏览器渲染和网络传输。遥测批次处理超过 2 秒时记录 `slow telemetry batch processing`，包含批次大小、流数量和处理耗时，可与 Agent 超时日志按时间对照。

### 2.3 网络监听与服务地址

| 环境变量 | 默认值 | 作用说明 |
| :--- | :--- | :--- |
| `NETQMON_UI_ADDR` | `0.0.0.0:3000` | 内置静态 Web 控制台、Cookie 会话鉴权与 `/api/*` 网关的监听地址与端口。设为空值（`""`）、`off`、`disabled` 或 `false`（不区分大小写）可禁用 `3000` 端口 UI 监听器（例如纯后端测试模式；禁用时不要求 `NETQMON_SESSION_SECRET`）。 |
| `NETQMON_UI_DIST_DIR` | `/app/ui` | UI 监听器托管的静态 `controller-ui` SPA 构建产物目录（包含 `index.html` 与 `/assets/*`）。 |
| `NETQMON_COLLECTOR_PUBLIC_ADDR` | `0.0.0.0:8090` | Collector 面向 Agent 遥测上报的监听地址与端口。 |
| `NETQMON_COLLECTOR_INTERNAL_ADDR`| `127.0.0.1:8091` | Collector 内部查询服务监听地址（仅限回环地址）。 |

### 2.4 分析与解析引擎配置

| 环境变量 | 默认值 | 作用说明 |
| :--- | :--- | :--- |
| `NETQMON_DPI_ENABLED` | `true` | 是否启用内置 nDPI 深度报文分析引擎（识别应用层协议如 TLS、WireGuard、BitTorrent 等）。 |
| `NETQMON_COLLECTOR_GEO_DIR` | `/data/geo` | MaxMind IP 地理位置与 ASN 离线库存储目录。 |
| `NETQMON_COLLECTOR_MAC_DATASET_PATH` | `/data/mac-prefixes.json` | MAC 地址前缀厂商识别库离线缓存路径。 |
| `NETQMON_SERVICE_BINDING_TTL_SECONDS` | `86400` | 局域网设备服务发现与端口绑定关系的缓存有效期（秒）。 |

当 ASN 数据库可用时，Collector 会在遥测写入期间查询每个有效的远端 IP，并将 ASN 传给本地分类器。查询结果仅在单个遥测批次或延迟 DPI 重分类批次内去重；未命中或查询失败会保持 ASN 为空，且不会阻塞流量写入或分类。

#### GeoIP 数据库运维契约

* **按需 `mmap` 读取与可回收内存**。`NETQMON_COLLECTOR_GEO_DIR`（默认 `/data/geo`）中的 `*.mmdb` 离线库始终以只读 `mmap` 加载。Collector 按需读取文件页，操作系统可以回收这些页面。
* **映射失败**。如果文件系统不支持 `mmap` 或数据库无法映射，Collector 会跳过该库并记录告警。没有 `readfile` 回退模式。
* **手动替换必须使用 `mv`（严禁原地 `cp` 覆写）**：手动替换 `/data/geo/*.mmdb` 时，必须先将新文件写入同一文件系统（例如 `/data/geo` 同目录下的临时文件），再使用 `mv` 执行原子 `rename` 替换。**严禁**使用 `cp` 或输出重定向原地覆写正在被映射的文件，否则可能破坏已建立的映射并引发 `SIGBUS`。
* **内置更新器与免重启更新**：容器内置的 GeoIP 更新器采用「分块下载 → 流式解压（若为 gzip）→ 临时文件 `sync_all` → `mmap` 校验 MMDB → 同目录 `rename` 原子替换 → 目录 `fsync`」流程，失败时自动清理临时文件，并在替换后直接在内存中重载数据库，更新期间不需要重启服务或容器。
* **并发更新**：同一 Collector 进程已有 Geo 数据库更新在执行时，内置更新器会拒绝后续并发请求。

### 2.5 分类管理器与组件升级（Classifier Manager）

| 环境变量 | 默认值 | 作用说明 |
| :--- | :--- | :--- |
| `NETQMON_CLASSIFIER_UPDATE_CHANNEL` | `stable` | 分类器组件更新通道，可选 `stable` / `beta` / `dev`。 |
| `NETQMON_CLASSIFIER_UPDATE_INTERVAL_SECONDS` | `300` | 自动检查组件更新的周期（秒，默认 5 分钟）。 |

### 2.6 日志与调试

| 环境变量 | 默认值 | 作用说明 |
| :--- | :--- | :--- |
| `RUST_LOG` | `info` | Rust 后端日志级别，支持 `error`、`warn`、`info`、`debug`、`trace`，或精细模块过滤（如 `netqmon_collector=debug`）。 |

### 2.7 未识别项上报

可选：每日匿名向 NetQMon Cloud 上报未识别域名与 nDPI 应用，用于发现分类规则覆盖缺口。

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `NETQMON_CLOUD_API_URL` | `https://netqmon.com` | Cloud API 基础地址。上报请求发往 `{base}/api/v1/recognition/reports`。 |
| `NETQMON_RECOGNITION_SCAN_TIMEOUT_MS` | `2000` | 本地未识别项扫描的最长耗时（毫秒）。超时后停止扫描并置 `coverage.truncated`，用于限制 traffic 查询锁的占用时间。 |

隐私说明：

- 默认关闭；可在 **设置 → 系统诊断 → 未识别项上报** 中开启。
- 仅上报可注册域名（eTLD+1）与 nDPI 应用名，以及聚合流量计数和版本/窗口元数据。
- 上报前会排除公共后缀列表未收录的域名（如 `.local`、`.lan`、`.internal`），以及 `home.arpa` 等 `.arpa` 域名。
- 不上报 MAC、IP、主机名、完整 URL 或报文内容。
- 自动上报会跳过最近 7 天已上报过的域名；手动上报可绕过该过滤。
- 只有实际包含在已接受上报中的条目（当前为按流量排序的前 20 个域名与前 20 个应用）才进入该 7 天去重，因此超出上传上限的条目仍可在之后的上报中出现。
- 单次上报最多 20 个域名与 20 个应用。

覆盖范围与空结果：

- 自动上报的目标窗口是上一个完整 UTC 日，并在该日结束后 0–6 小时内按本机偏移触发。
- 上报会被裁剪到会话保留区间内；`coverage.from` 与 `coverage.truncated` 描述实际扫描到的范围。目标日整体早于保留起点时，扫描以 `empty` 结束，而不是报错。
- 扫描完成但没有任何可上报项时记为 `empty`：不上传、不重试该窗口。只有达到 `NETQMON_RECOGNITION_SCAN_TIMEOUT_MS` 的扫描预算截断才会重试（最多 3 次，带退避），因为稍后重试仍可能读到同一窗口的数据。
- 手动上报使用独立的上报 ID 与最近 24 小时窗口，不会推进自动上报的检查点、占用其待上报记录或改变其重试退避，因此手动上报不会抑制当天的自动上报。
- 将 `flow_sessions_days` 设为 `1` 时，自动上报运行前上一个 UTC 日的开头已被保留策略淘汰，因此日常上报必然带部分覆盖截断。需要全天覆盖时，保持 `flow_sessions_days >= 2`（默认值为 `7`）；更长的会话保留期会增加会话归档的磁盘占用。

### 2.8 流量行为分析

可选：基于有界 10 分钟内存滑窗的公网通信行为模式观测（`tb-v2`：多节点上传、持续上传、持续下载、持续双向大流量、跨端口多节点上传）。默认关闭；启用后已确认进入 `active` 状态的行为事件会异步落库至 `behavior_episodes` 以支持 24h/7d/30d 历史回看。在 `local` 与 `clickhouse` 存储后端均支持实时遥测分析。

| 环境变量 | 默认值 | 作用说明 |
| :--- | :--- | :--- |
| `NETQMON_TRAFFIC_BEHAVIOR_ENABLED` | `false` | 显式启用开关（`true` 或 `1`）。关闭时零后台任务、零额外行为查询。 |
| `NETQMON_TRAFFIC_BEHAVIOR_RULE_VERSION` | `tb-v2` | 启用的行为规则集版本（`tb-v2` 启用全部 5 条规则，含 `sustained_bidirectional` 与 `device_multi_peer_upload`；可设为 `tb-v1` 回退至原始 3 条基线规则）。 |
| `NETQMON_TRAFFIC_BEHAVIOR_TICK_INTERVAL_SECONDS` | `60` | 评估周期（秒，范围 `1..=3600`）。 |
| `NETQMON_TRAFFIC_BEHAVIOR_TICK_DEADLINE_MS` | `200` | 单轮评估软截止时间（毫秒，范围 `1..=60000`）；超限时降级为 `partial`，绝不阻塞遥测写入。 |
| `NETQMON_TRAFFIC_BEHAVIOR_MAX_CANDIDATES_PER_TICK` | `32` | 单轮最大候选组评估数（范围 `1..=32`），带公平轮转游标防止饿死。 |
| `NETQMON_TRAFFIC_BEHAVIOR_MAX_MEMORY_BYTES` | `16777216` | 热态滑窗与缓存的内存上限（字节，默认 `16 MiB`，最高可配置至 `256 MiB`）。 |
| `NETQMON_TRAFFIC_BEHAVIOR_LATE_RECOMPUTE_MINUTES` | `2` | 迟到流量重算窗口上限（分钟，上限 `2`）。 |
| `NETQMON_TRAFFIC_BEHAVIOR_STALE_TOLERANCE_MS` | `180000` | 缓存结果标记为 `stale` 的超时阈值（毫秒）。 |
| `NETQMON_TRAFFIC_BEHAVIOR_CACHE_TTL_MS` | `1800000` | 缓存条目最大存活时间（毫秒，默认 `30` 分钟）。 |
| `NETQMON_TRAFFIC_BEHAVIOR_MAX_CACHED_ENTRIES` | `1024` | 缓存客户端/端口行为条目上限（范围 `1..=1024`）。 |
| `NETQMON_TRAFFIC_BEHAVIOR_HISTORY_DAYS` | `30` | 已确认行为事件历史（`behavior_episodes`）的落库保留天数（范围 `1..=365`）。 |

行为观测仅描述通信流量模式，不代表应用、PCDN 或恶意软件识别结论。

### 2.9 网络质量（未发布候选）

可选、纯本地运行的网络质量观测、主动探测与 Pro 门控深度分析，使用独立的单写入者 `quality.sqlite3` 存储；主动探测必须逐目标确认。使用说明、故障排查、备份/恢复与回退见 [网络质量使用指南](network-quality.zh-CN.md)，架构说明见 [design/network-quality-v1.2.2.md](design/network-quality-v1.2.2.md)，英文协议与 API 细节见 [Network quality operations](network-quality.md)。

| 组成部分 | 当前行为 |
| :--- | :--- |
| 质量数据库 | `NETQMON_QUALITY_DB_PATH`，默认 `<NETQMON_COLLECTOR_DATABASE_PATH 所在目录>/quality.sqlite3`（例如 `/data/quality.sqlite3`）。`local` 与 `clickhouse` 后端均使用；绝不与 `netqmon.db` 或流量存储共用。写入以及 `status`/`config` 读取通过质量服务串行化；其他读取使用独立只读连接（最多 6 个并发查询槽位）。 |
| 模式与保留期 | 独立 schema 版本 2。目标/网关/接口基础桶保留层级为 10 秒/1 分钟/15 分钟/1 小时，最长 90 天；客户端/应用明细最长 30 天。摄入回执 1 天。 |
| 压力行为 | 主数据库 + WAL + SHM 合并计算：192 MiB 维护水位（每轮最多 500 行、20 ms，缩短明细保留年龄，增量 vacuum，`PASSIVE`）；232 MiB 明细截止（带短 busy timeout 的 `RESTART`，被固定读者阻塞时跳过；状态 `degraded`/`storage_pressure`）；248 MiB 非健康写入拒绝守卫（HTTP `503 storage_pressure`，`Retry-After: 30`）；252 MiB 控制写入上限（仅健康批次可在 252 MiB 以下绕过 248 MiB 守卫；配置同步/PUT 共享此保留空间）；约 240 MiB SQLite 页上限与 256 MiB 设计上限。流量与策略路径保持独立。 |
| 鉴权与同步 | Agent 路由位于 `8090`：`POST /v1/ingest/quality` 与 `POST /v1/agent/quality/config/sync`（Agent bearer token，`application/x-protobuf`）。UI 路由位于 `3000`：`/api/quality/*`；内部 `/internal/quality/*` 仅在 `8091` 回环监听。 |
| 能力与凭证 | 配置同步声明基础探测能力（`tcp`、`dns`、`https`、`netlink`；仅在对应 ICMP 探测套接字可打开时加入 `icmp_v4`/`icmp_v6`；仅在被动质量可用时加入 `passive_tcp`、`passive_dns`）并报告生效设置与 ACK 状态。任何网关凭证变更都会结束当前质量会话、生成新的随机流 ID 并重新执行配置同步。 |
| 备份 | `netqmon-collector quality-backup SOURCE DESTINATION` 在 Collector 运行时创建一致性在线 SQLite 备份。`SOURCE` 以只读方式打开并禁止跟随符号链接，且必须是质量 schema 版本 2；`DESTINATION` 必须不存在且父目录必须存在。命令写入临时文件、校验 `PRAGMA quick_check`、fsync，并以不覆盖方式发布、权限 `0600`。不提供 HTTP 备份端点；在线/离线（停止 Collector）、恢复与回退步骤见 [网络质量使用指南](network-quality.zh-CN.md)。 |
| 本地优先级 | 每网关的期望设置会同步到 Agent；本地 `[network_quality]`/UCI/`NETQMON_QUALITY_*`、`locked_fields`、目标策略与 `remote_config_enabled=false` 可限制或否决期望值。Agent 报告期望与生效状态及 ACK；Controller 保存成功本身不表示已生效。当 ACK 为 `local_disabled` 时远端期望被忽略。 |
| 默认值与同意 | 受支持的 Linux Agent 在质量启用时默认开启基础被动观测。主动探测与深度/重传/拥塞默认关闭；主动目标（包括 `.invalid` 预设）必须确认；Pro 特性需要有效的 Pro 授权。 |

仓库自带的 `docker-compose.yml` 只透传其中列出的变量；如需覆盖 `/data` 下的默认质量数据库路径，请在 `controller` 服务的 `environment:` 列表中补充 `NETQMON_QUALITY_DB_PATH`。

### 2.10 流量策略

流量策略使用独立的 SQLite 数据库持久化，与 `netqmon.db`、流量存储和 `quality.sqlite3` 相互隔离，并通过鉴权 WebSocket 长连接向已接入网关推送策略快照。架构说明、策略类型、数据面后端、前置条件与紧急恢复见 [流量策略与 QoS 使用指南](traffic-policies.zh-CN.md)。

| 环境变量 | 默认值 | 作用说明 |
| :--- | :--- | :--- |
| `NETQMON_COLLECTOR_POLICY_DB_PATH` | `/data/netqmon-policies.db` | 独立策略 SQLite 数据库路径，保存流量策略定义、修订号、审计事件、网关部署状态与策略流量指标。`local` 与 `clickhouse` 存储后端均使用此路径；请保留在持久化卷中，避免重建容器后丢失策略。 |

关键运维契约与内置上限：

- **Agent 策略 WebSocket**：Agent 使用网关 bearer token 连接 `NETQMON_COLLECTOR_PUBLIC_ADDR`（默认 `8090` 端口）上的 `/v1/agent/policies/stream`。若将 `8090` 端口置于反向代理（Caddy、Nginx、Traefik）之后，请确保透传 HTTP/1.1 `Upgrade` 与 `Connection` 头以支持 `wss://` 升级。
- **Controller 路由**：Web 控制台在 `3000` 端口提供 `/api/policies/*`；仅限回环访问的内部路由位于 `8091` 端口的 `/internal/policies/*`。
- **内置边界**：单网关最多 `256` 条策略、单条策略规格最大 `8 KiB`、单网关规格总计最大 `192 KiB`、单次推送包最大 `768 KiB`、API 请求体最大 `64 KiB`，单条策略详情最多返回 `100` 条审计事件。
- **Compose 变量透传**：仓库自带的 `docker-compose.yml` 只透传其中列出的变量；如需覆盖 `/data` 下的默认策略数据库路径，请在 `controller` 服务的 `environment:` 列表中补充 `NETQMON_COLLECTOR_POLICY_DB_PATH`。

---

## 3. 典型部署配置示例

生产环境推荐使用的最小化 `docker-compose.override.yml` 或 `.env` 示例：

```yaml
# docker-compose.override.yml
services:
  controller:
    environment:
      # 请务必生成独立的随机令牌
      - NETQMON_COLLECTOR_ENROLLMENT_TOKEN=replace-with-at-least-32-random-characters-secret
      - NETQMON_SESSION_SECRET=replace-with-at-least-32-random-characters-secret
      - RUST_LOG=info
    ports:
      # 如仅允许本地通过反代访问，可绑定 127.0.0.1
      - "127.0.0.1:3000:3000"
      - "0.0.0.0:8090:8090"
```

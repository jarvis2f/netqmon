# NetQmon Controller 配置与端口说明

NetQmon Controller 是整个网络监控系统的核心服务端，通常通过 Docker 容器部署。它整合了以下两个核心运行时进程：
* **`netqmon-collector`**：高性能遥测数据接收与查询引擎（支持 SQLite 与 ClickHouse 存储、nDPI 深度报文解析、GeoIP 与 MAC 厂商解析），并内置 UI 监听器直接托管静态 `controller-ui` Web 控制台、Cookie 会话鉴权与 `/api/*` 接口。
* **`netqmon-classifier-manager`**：分类守护进程与组件热更新管理器。

---

## 1. 暴露端口说明

在标准部署（如 `docker-compose.yml`）中，Controller 容器默认涉及以下网络端口：

| 端口号 | 协议 | 暴露范围 | 用途说明 |
| :--- | :--- | :--- | :--- |
| **`3000`** | TCP (HTTP) | 公开 / 局域网 | **Web 控制台与鉴权 API 端口**。由 `netqmon-collector` 内置 UI 监听器直接提供（可通过 `NETQMON_UI_ADDR` 配置），管理员通过浏览器访问此端口进入 NetQmon 管理界面。 |
| **`8090`** | TCP (HTTP/Protobuf) | 局域网 / 路由可达 | **Agent 遥测数据上报端口**。部署在 OpenWrt 路由器上的 `netqmon-agent` 通过此端口完成初始注册并持续推送流遥测 Batch。 |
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
| `NETQMON_STORAGE_BACKEND` | `v2` | 支持 `v2`（SQLite 控制面 + V2 Journal/Parquet/DuckDB 流量引擎）、`sqlite`（`v2` 的兼容别名）和 `clickhouse`。使用 `--no-default-features` 构建的 Collector 仅支持 `clickhouse`。 |
| `NETQMON_COLLECTOR_DATABASE_PATH` | `/data/netqmon.db` | 本地 V2 控制面 SQLite 数据库路径。 |
| `NETQMON_STORAGE_V2_QUERY_DIR` | `<NETQMON_COLLECTOR_DATABASE_PATH>.v2` | V2 独立流量数据目录（存放 `journal-*.log`、`ingest-seal.json`、`ingest-checkpoint.json`、`ingest-batches.log`、`.v2-writer.lock` 与 `traffic-archive/` 下的 `manifest-*.json`、`part-*.parquet`）。`NETQMON_STORAGE_BACKEND=v2` 时由读写与维护路径共用。 |
| `NETQMON_LEGACY_PROBE_DIR` | *(系统临时目录)* | 可选，用于存放 V1 升级守卫有界只读探测副本（< 1 MiB）的临时目录。亦可通过 `--legacy-probe-dir <DIR>` 启动参数覆盖。 |
| `NETQMON_LICENSE_STATE_PATH` | `/data/license.json` | 持久化许可证身份与安装凭据。必须位于持久化的 `/data` 中，确保替换容器后安装实例 ID 不变。 |
| `NETQMON_CLICKHOUSE_URL` | `http://clickhouse:8123` | ClickHouse HTTP 连接地址（当后端为 `clickhouse` 时生效）。 |
| `NETQMON_CLICKHOUSE_DATABASE` | `default` | ClickHouse 数据库名称。 |
| `NETQMON_CLICKHOUSE_USER` | `default` | ClickHouse 认证用户名（可选）。 |
| `NETQMON_CLICKHOUSE_PASSWORD` | *(空)* | ClickHouse 认证密码（可选）。 |
| `NETQMON_QUERY_TIMEOUT_MS` | `5000` | 流量查询的单请求截止时间。只有能接受更长交互延迟的主机才需要调大。 |
| `NETQMON_QUERY_HOT_SCAN_ROWS` | `2000000` | 单个请求最多遍历的内存会话条数。繁忙网关每连接一个会话，该值必须高于保留期内的会话总数，否则全量索引端点（`/internal/settings/diagnostics`、`/internal/insights`）会返回 `query_budget_exceeded`。 |
| `NETQMON_QUERY_SCAN_ROWS` | `4000000` | 单个请求最多扫描的归档行数。 |
| `NETQMON_QUERY_SCAN_BYTES` | `1073741824` | 单次扫描计入的最大字节数。 |

V2 流量 journal 记录默认使用 Zstd（level 1）逐帧压缩。读取端兼容未压缩记录，也支持在同一日志段中回放两种格式。

#### V2 首次启动目录布局与隔离说明

`v2` 是存储引擎代号，不是版本兼容开关。

当以默认后端 `NETQMON_STORAGE_BACKEND=v2` 在干净的数据根目录（例如 `/data/v2/`）首次启动时，会初始化独立的 V2 目录布局，不与任何既有 V1 目录混用：

```text
<v2-data-root>/
├── netqmon.db                 # 仅含 SQLite 控制面表（sites、gateways、users、auth_sessions、devices、settings、dns_observations、ingest_batches、control_plane_schema_migrations；不含 flow_sessions/traffic_* 表）
├── netqmon.db-wal             # 控制面 WAL
├── netqmon.db-shm             # 控制面 SHM
├── netqmon.db.v2/             # 独立 V2 流量数据目录（可通过 NETQMON_STORAGE_V2_QUERY_DIR 显式指定）
│   ├── .v2-writer.lock        # 单写入者排他锁
│   ├── ingest-seal.json       # Journal 与批次耐久提交边界
│   ├── ingest-checkpoint.json # 耐久去重检查点
│   ├── ingest-batches.log     # 已提交批次元数据日志
│   ├── journal-0.log          # 追加写流量 Journal
│   └── traffic-archive/       # Parquet 归档与 Manifest 发布目录
│       ├── manifest-*.json    # 原子发布的快照 Manifest
│       └── part-*.parquet     # 不可变 ZSTD Parquet 分片
├── netqmon-policies.db        # 独立策略 SQLite 库（NETQMON_COLLECTOR_POLICY_DB_PATH）
└── license.json               # 许可证状态（NETQMON_LICENSE_STATE_PATH）
```

#### 从 V1 SQLite 切换

1. 停止 Collector 和其他 SQLite 写入端。将 V1 主库及现有的 `-wal`、`-shm`、`-journal` 文件一并冷备份，并逐个校验 SHA-256。保存策略、许可配置与原镜像摘要。
2. 为 V2 选择独立的干净数据目录。配置新的 `NETQMON_COLLECTOR_DATABASE_PATH` 和独立的策略、许可路径。默认流量目录为新数据库路径加 `.v2` 后缀。保留原 V1 文件组和既有 V2 目录。
3. 启动 V2 后重新创建管理员、注册网关、恢复设备别名与策略，并验证采集和查询。

V2 探测遇到 V1 schema、非空 WAL 或无法验证的库时拒绝启动，不会修改、删除旧 V1 数据库。探测临时空间小于 1 MiB。若需对已确认的控制面库重新探测，请先停用写入端，由 SQLite 执行 `PRAGMA wal_checkpoint(TRUNCATE)` 后再重试。空间不足时可通过 `NETQMON_LEGACY_PROBE_DIR`、`TMPDIR` 或 `--legacy-probe-dir` 指定具备至少 1 MiB 可用空间的目录。

#### 可选的控制面导入（V1 → V2）

V2 启动时不会自动迁移数据，但镜像内置的 `netqmon-migrate` 可以把 V1 控制面数据写入全新的 V2 数据库：

```sh
# 先停止所有 SQLite 写入端，再由 SQLite 对源库执行 checkpoint。
sqlite3 /data/netqmon.db "PRAGMA wal_checkpoint(TRUNCATE);"

# 导入到新路径（源库以只读方式打开）。
netqmon-migrate --from /data/netqmon.db --to /data/netqmon-v2.db

# 只预览各表行数，不写入任何数据。
netqmon-migrate --from /data/netqmon.db --to /data/netqmon-v2.db --dry-run
```

迁移的表：`sites`、`gateways`、`users`、`devices`（含 `display_name` 与 `device_type_override`）、`device_addresses`、`device_evidence` 和 `settings`。流量表（`traffic_*`、`flow_*`、`flow_rollup_*`）、DNS 观测、ingest 批次、登录会话以及自托管端点证据均不迁移。默认要求目标是新路径；`--merge` 可追加写入已有 V2 库，`--skip-orphans` 会跳过源库中缺失外键父行的记录，`--without-evidence` 会跳过 `device_evidence`。源库若存在非空 `-wal` 会被拒绝，请先执行 checkpoint；目标必须与源库为不同路径。`--merge` 仅用于同一次导入的重复执行/续导；不要把 V1 数据合并进已经接收过遥测的目标库——`devices` 会保留 V1 的整数 id，id 冲突时该行会被当作「已存在」跳过。

#### 回滚到 V1

V1 SQLite 与 V2 Journal/Parquet 数据不可互转。V2 从切换时起采集，旧历史保留在 V1 文件组中。

1. 停止 V2 Collector，保留 V2 数据目录。
2. 部署切换前的 V1 镜像或二进制，恢复切换前的环境配置和 V1 原卷，或使用经校验的完整冷备份。
3. 验证健康检查、登录、旧历史、网关和新批次 ACK。

V2 保存 `flow_sessions_days` 配置并实际生效：维护任务会把超出保留期且已结束的会话从投影中淘汰，并同步清理派生索引。仍在归因窗口内或保留期内的会话不受影响；已归档的 Parquet 分片按正常保留策略处理，不因本次淘汰而变化。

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

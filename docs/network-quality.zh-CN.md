# 网络质量使用指南

> **状态：Beta 发布，尚未生产就绪。** 网络质量随 v1.2.2-beta.5 作为 Beta 功能发布，尚未正式发布。协议、存储、Agent 观测/主动探测、Collector API 和控制台界面已存在于源码中，但验证仍不完整。隔离 Linux 验证覆盖真实 Agent/Collector 链路（本地与 ClickHouse 流量模式，含主动 TCP/DNS/ICMP 探测、重启与幂等批次重放）；在一组已记录的隔离 Linux 负载（15 分钟 × 3 轮中位数）下，所有已测场景均满足 Agent RSS+BPF 与 CPU 预算且无 UDP 丢包，五种架构上的静态 ELF 增长均低于 +1.5 MiB 门限（最大 991,968 字节）；Linux 2 CPU / 1 GiB / 零 swap 上的合成 Agent 24 小时长时运行通过（17,281/17,281 批次、1,149,121 条观测、零队列丢弃、1,800 秒中断积压恢复后清空、重启/配置/幂等冲突/保留期检查通过、50 个客户端、`quick_check` 为 `ok`、DB+WAL+SHM 峰值 81,748,520 字节）。路由器上的 Linux eBPF/TC 行为、峰值吞吐、真实拥塞引擎负载、多平台能力证据、在线备份/恢复失败模式以及完整硬件验收仍待完成。请勿将其视为生产就绪。
>
> 本文面向用户，说明配置、同意与隐私、公开接口、运维和恢复边界。协议、字段、错误码与运维诊断见英文 [Network quality operations](network-quality.md)；架构说明见 [design/network-quality-v1.2.2.md](design/network-quality-v1.2.2.md)。相关配置见 [Agent 命令与配置参考](agent-cli-reference.zh-CN.md)、[Controller 配置与端口说明](controller-configuration.zh-CN.md) 与 [流量存储预算](storage-budgets.zh-CN.md)。

网络质量提供每网关的本地 DNS、TCP 握手、接口健康、主动探测和拥塞观测，不改变现有流量统计与策略执行。质量功能失败只会降级或关闭质量视图，不会阻塞转发或策略执行。

## 功能、默认值与权限

| 能力 | 默认 | 授权 |
| :--- | :--- | :--- |
| 被动观测（TCP 握手、SYN 重试/重置/未完成、DNS 延迟/rcode、接口与覆盖率摘要） | 受支持的 Linux Agent 在质量启用时默认开启 | 基础能力；不要求 Pro |
| 主动探测（ICMP、TCP 连接、DNS、HTTPS） | 默认关闭；每个目标需显式启用并确认 | 基础能力；不要求 Pro，但受本地目标策略约束 |
| 客户端/应用深度明细（零窗口、ECN/ECE/CWR、客户端延迟、归因链接） | 默认关闭 | Pro |
| 重传估计与拥塞事件 | 默认关闭 | Pro |

- **Pro 功能。** 客户端/应用深度明细、重传估计与拥塞事件需要有效的 Pro 授权；Pro 不可用或未启用时这些视图回退到基础能力，不会禁用流量或策略。深度分析在本地 Collector 上完成；Agent 不执行应用层分析。
- **降级。** 若 Agent 加载带被动质量的 BPF 程序失败，会记录 `Retrying BPF load without passive quality` 并回退到普通数据面；后续被动读取器失败会记录 `Passive quality disabled`，流量与策略继续。被动观测不可用时，被动与深度质量功能保持关闭，ACK 报告 `passive_unavailable`。重传还要求软件与硬件流卸载均显式关闭；未关闭或无法确认关闭时重传能力被省略，其他质量功能继续。
- **能力声明。** 配置同步声明 `tcp`、`dns`、`https`、`netlink`；仅当对应 ICMP 探测套接字可打开时加入 `icmp_v4`/`icmp_v6`；仅当被动质量可用时加入 `passive_tcp`、`passive_dns`。

## 主动探测：必须确认的边界

主动探测会从网关发送真实网络流量，**默认关闭**，并且每网关都需要显式配置，且每个启用的目标都必须明确确认：

- 目标的 `enabled` 必须与 `confirmed = true` 成对出现；协议拒绝已启用但未确认的目标。UI 在每次修改目标时都会重置确认状态，并在所有启用目标都确认前拒绝保存主动设置。
- 选择预设只会添加目标草稿。预设不构成同意，也不会启动探测；只有在操作者确认目标、保存期望设置并且网关 ACK 该生效配置后才会运行。
- **本地 TOML/UCI 细节：** 本地目标若省略 `confirmed`，默认等于 `enabled`；需要保持禁用时请显式设置 `confirmed = false`。
- 仅探测已确认的目标。本地限制与策略仍可否决：`enabled`、`passive_enabled`、`active_enabled`、本地 `locked_fields`、`allowed_methods`、`allowed_wans`、`allowlist`、`denylist`、`allow_external_targets`、目标数量与超时。
- 每种探测发送的内容：
  - **ICMP**：24 字节回显请求报文，使用随机负载（无用户数据），并校验收到的响应地址、类型/代码、标识/序号/负载与校验和。
  - **TCP**：仅建立连接，不发送应用层载荷。
  - **DNS**：向配置的 DNS 服务器发送一次带随机事务 ID 的根 `NS` 递归查询，记录 RTT 与 rcode；当 `dns_tcp_fallback = true` 时，截断的 UDP 响应会改用 TCP 重试。
  - **HTTPS**：使用正常证书与主机名校验建立 TLS 连接，并发送带 `Host` 头的 `HEAD / HTTP/1.1` 请求；仅保留计时与解析出的状态码，不存储响应体。
- 主动探测有限速且有界：ICMP 间隔至少 2 秒，其他方式至少 10 秒，最长 86400 秒；超时 200–10000 ms；最多 8 个目标；并发 1–4（默认 4）；令牌桶容量 4、速率每秒 8 个；队列上限（默认 1 MiB）与 30 分钟最大年龄。超额工作被跳过（`skipped_budget`）或被丢弃并计数。
- `allowlist` 设置后是对解析 IP 地址的严格白名单；`denylist` 始终优先。未指定地址、组播、文档地址与特殊地址一律拒绝。对于自定义目标，回环地址需要显式 `allowlist` 条目；其他私有地址需要 `allowlist` 条目，或具有相同 ID 与 IP 的精确本地启用目标。公网目标要求 `allow_external_targets` 不为 false（默认允许）。主机名在探测时解析，所有解析地址都必须通过策略。目标 `path` 可选绑定出口设备，`source_address` 绑定源 IP。
- **动态 `.invalid` 预设**是占位符而非真实 DNS 名称：
  - `upstream-gateway.invalid` 仅接受 `icmp`。探测时调度器将其解析为所选地址族当前唯一明确的默认路由网关地址与出口路径；若不存在唯一默认路径，则报告 `local_error` 且不发送流量。自动获取的私网网关默认放行。
  - `system-dns.invalid` 仅接受端口 53 上的 `dns`。探测时读取 `/etc/resolv.conf` 中第一条匹配地址族的 `nameserver` 并查询该地址；缺少 nameserver 会产生 `local_error`；自动获取的私网和回环 DNS 地址默认放行。
  - 两个预设仍须确认，并遵守显式允许列表、拒绝列表、公网限制和特殊地址禁用规则。自定义 IP 和域名不享受预设放行。私网和回环探测结果不参与公网可用性判定。
  - 自动目标仅显示本地错误时，请检查所选地址族、默认路由、系统 DNS 和网关本地策略。本地错误不计入探测次数或丢包率。OpenWrt 的 `quality_allowlist` 是严格允许列表，设置时要包含所有仍需探测的地址，包括已有的公网目标。
- **隐私与本地数据。** 被动质量只使用流/头部派生的元数据、时间、计数、标志和 rcode，不保留报文载荷。主动探测不携带用户数据，也不向存储写入载荷。质量观测、派生数据与覆盖率都只留在本地 Collector；不存在质量上传或云端端点。既有有界报文样本匹配仍仅存在于内存，不记录日志、不持久化、不返回。质量查询与配置由本地部署的 Controller UI/API 提供；内部质量路由仅挂载于回环查询监听器，并要求 UI 转发的会话 bearer token。

## 配置与优先级

Agent 从 `agent.toml` 的 `[network_quality]`、`NETQMON_QUALITY_*` 环境变量（含 UCI 映射）以及 LuCI 高级设置页读取本地质量选项；完整选项与默认值见 [Agent 命令与配置参考](agent-cli-reference.zh-CN.md)。Collector 设置见 [Controller 配置与端口说明](controller-configuration.zh-CN.md)。

被动 TCP 握手完成期限仅属本地配置：`handshake_timeout_seconds`（3–30 秒，默认 10），可写为 TOML 的 `[network_quality]` 字段、`NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS` 或 OpenWrt 的 `quality_handshake_timeout_seconds`。越界值会使本地配置校验失败；未设置时继承 10 秒默认值。它不是 Controller 期望设置、本地锁定字段或同步 `QualitySettings` 载荷的一部分。

每个网关在 Collector 的 `quality.sqlite3` 中保存期望设置（初始为 `enabled=true`、`passive_enabled=true`，其余关闭）。Agent 向 `/v1/agent/quality/config/sync` POST 其能力、锁定字段和上一次 ACK/生效状态，并接收期望快照。质量会话使用随机 128 位流 ID，并绑定到完整网关凭证：任何凭证变更（令牌轮换或更换网关）都会结束当前会话、生成新的随机流 ID 并重新执行配置同步。

1. **期望（Desired）** 是操作者在 Controller 表达的意图。响应本身不会激活更改。
2. **生效（Effective）** 在 Agent 上计算，为本地配置、本地锁、目标/方法/地址策略、能力过滤以及 Pro 功能所需的有效 Pro 授权（仅 Pro 功能）的交集。本地显式设置（或在 `locked_fields` 中声明）的字段优先于期望值；`remote_config_enabled = false` 拒绝远端更改（`local_disabled`）。目标列表截断到 `min(max_targets, max_probe_streams)`。生效标志按以下规则屏蔽：`passive_enabled` 与 `active_enabled` 需要 `enabled`；Pro 深度、重传与拥塞标志还需要各自本地与目标前置条件以及 Pro。
3. **ACK** 报告 `applied`、`partial`（`local_limit`、`license_expired`、`passive_unavailable` 等）、`rejected`、`local_disabled` 或 `pending`，并携带生效设置与期望设置摘要。配置同步在拒绝、无效响应或可重试错误时使用带抖动的指数退避，从 30 秒基数开始、上限 900 秒；HTTP 429/503 遵循正向 `Retry-After`（上限 900 秒），404/405 等待 900 秒。Collector 仅在 ACK 的 摘要与最新期望一致且最后接收时间在 120 秒内时，才认为配置状态当前；状态为 `local_disabled` 的 ACK 也会提供当前生效设置。

UI 与 API 区分期望状态和最近一次 Agent 确认的生效状态，并显示 `ack_status`、`reasons`，以及状态 `pending`、`stale`（>120 秒）、`offline`、`disabled`、`partial`、`degraded`、`no_data`、`healthy` 或 `unavailable`。本地锁定或冲突 ACK 会禁用编辑并给出明确提示。控制台保存时会比对编辑前的设置，避免覆盖他人的修改。

**配置变更。** 生效配置变化时，Agent 重置被动观测状态（窗口、排队事件、覆盖率缺口与进行中的 TCP/DNS 跟踪）并轮换内核事件代次，切换后会出现短暂的新覆盖窗口。

## 控制台使用与公开接口边界

控制台位于 `/network-quality` 路由，标签页包括概览、连通性、客户端、应用、拥塞与事件；可查看状态、期望/生效差异、ACK、原因、存储与诊断信息，时间范围最多 90 天。设置侧栏中主动目标必须勾选确认；修改任意目标会取消确认。若设置冲突，需要先重新加载最新设置。客户端/应用明细及拥塞、事件页在无 Pro 时锁定或受限；客户端基础摘要与接口健康仍可查看。列表支持 `limit`/`page` 分页，事件使用不透明 `next_cursor` 游标。

替换主机或端口时，控制台为新端点分配独立的目标 ID。探测目标按 ID 分页，每个目标只显示一行。摘要和趋势使用时段内最近一次观测的方式、地址族和路径，设置变化不会拆分同源样本。被动观测或 WAN 存在多个来源时，可切换来源查看。接口健康按接口名汇总。详情使用 `group_by=source` 和 `path`，先按链路及队列（类型、句柄、父队列）合并，再分页。链路速率取有效样本平均值，丢包累加有效增量，队列积压和排队包数显示峰值。详情隐藏历史 `noqueue` 记录，Agent 不再采集该占位队列。监测保持开启时，修改探测设置不会重置接口计数基线。

所有 Agent 侧质量 protobuf 路由都在需网关鉴权的公开摄入监听器上（`NETQMON_COLLECTOR_PUBLIC_ADDR`，默认 `8090`），要求网关 bearer token，请求中的 `gateway_id` 必须匹配凭证：

- `POST /v1/ingest/quality`：`QualityBatch` protobuf（`application/x-protobuf`，可选 `Content-Encoding: zstd` 或 `identity`）。线上请求体上限 128 KiB，解码后上限 512 KiB，每批最多 512 条观测。身份为 `gateway_id + stream_id + sequence`；`stream_id` 为每会话随机 128 位十六进制字符串，`sequence` 从 1 单调递增。提交成功返回 protobuf `QualityAck` 与 `x-netqmon-quality-ack: 1`；相同摘要/序号的精确重试幂等；相同序号不同摘要返回 `409 quality_sequence_conflict`；高水位及以下且无保留回执的序号会被确认但不应用；高水位以上的序号缺口会被接受。响应还可能为 `400 invalid_quality_request`、`401/403`、`413`、`415`、`422`、`429`（服务级每秒 10 批的摄入限流）、`503 quality_unavailable` 或带 `Retry-After: 30` 的 `503 storage_pressure`。流量与策略端点独立，不受质量压力阻塞。
  [Collector](../crates/collector/src/quality/ingest.rs) 会跳过目标 ID 在该网关的期望配置和当前有效的已确认配置中均不存在的主动探测记录。同批的其他观测和健康报告照常处理。回执按原始批次计算，重新添加目标后重试同一批次也不会补写已跳过的记录。此前已入库的历史观测按原保留策略过期。
- `POST /v1/agent/quality/config/sync`：`QualityConfigSyncRequest` protobuf（上限 32 KiB）；响应包含期望 `QualityConfigSnapshot`（SHA-256 摘要、desired）。状态码包括 `400`、`403`、`413`、`415`、`422`、`503 quality_unavailable`。

浏览器在 UI 监听器（`3000`）使用会话 Cookie 鉴权，并对变更执行同源校验。`/api/quality/*` 由同源接口转发到仅回环的 `/internal/quality/*`，并携带会话 bearer token。资源包括 `GET /api/quality/status`、`overview`、`series`、`congestion`、`targets`、`clients`、`clients/{id}`、`interfaces`、`applications`、`applications/{id}`、`events`、`events/{id}`、`config`，以及 `PUT /api/quality/config`。请求体为 `QualitySettings` JSON，可附带编辑前的设置 `previous`，未知字段拒绝；无 Pro 时启用深度/拥塞/重传字段返回 `403`；未注册网关返回 `409 not_enrolled`；原设置与当前值不一致时返回 `409 settings_changed`。无 Pro 时 Pro 专属资源返回 `403`，基础结果也会过滤掉深度维度。质量存储缺失时除 `status` 返回 `unavailable` 对象（原因 `storage_unavailable`）外均返回 `503 quality_unavailable`。

查询过滤参数包括 `gateway_id`、`from_ms`、`to_ms`、`method`、`target_id`、`interface_id`、`direction`、`path`、`family`、`client_id`、`application_id`、`id`、`cursor`、`state`、`kind`、`group_by`、`measurements`、`limit`、`page`、`points`，值最长 256 字符，未知过滤返回 `400 invalid_quality_request`。默认最近 24 小时、`limit=100`、`page=1`、`points=720`；要求 `from_ms < to_ms`、范围最多 90 天、`to_ms` 最多超前 5 分钟、`limit` 1–100、`page` 1–10000、`points` 1–720。成功读取返回 `{"schema_version":1,"data":...,"truncated":false}`；缺失或未测量指标为 `null` 而非 0；混合来源分组会抑制同源延迟统计与百分位；`latency_p50_ms`/`p95`/`p99` 是直方图上界估计，仅在单一来源且样本数分别至少 10/20/100 时非空；`loss_pct` 仅用于 ICMP。Pro 专属资源仅在有效 Pro 授权下可用，否则返回 `403`，无 Pro 时 UI 会锁定对应标签与明细视图。查询读取限制为 6 个并发槽位，HTTP 超时 5 秒，查询内进度预算 2 秒。状态响应中的 `storage_bytes` 与 `physical_bytes` 都表示主数据库 + WAL + SHM 合并字节数，`wal_bytes` 为 WAL 边车大小，`retained_days` 为跨基础维度（Pro 时含深度桶）最旧保留桶的天数；当前流健康 `dropped_windows`/`last_report_ms` 来自最新已提交批次，非零丢弃会添加 `queue_drop` 原因。完整字段与错误码见英文 [Network quality operations](network-quality.md)。

## 存储、保留期与压力

- **独立文件。** 本地与 ClickHouse 部署都使用同一个独立 SQLite 存储 `NETQMON_QUALITY_DB_PATH`，默认 `<NETQMON_COLLECTOR_DATABASE_PATH 所在目录>/quality.sqlite3`（标准容器中为 `/data/quality.sqlite3`），绝不是 `netqmon.db` 或流量数据目录内文件。它以 `auto_vacuum=INCREMENTAL`、WAL、`synchronous=NORMAL`、4096 字节页、5 秒 busy timeout、2 MiB journal 上限、512 页自动 checkpoint、2 MiB 缓存与 `max_page_count=61440`（约 240 MiB）打开，只创建自己的 schema 版本 2。现有文件必须为 schema 版本 2 且页大小 4096 字节；不兼容文件会在更改权限或 journal 模式前被拒绝，其他无关文件被拒绝；文件以 `0600` 创建，拒绝符号链接/硬链接目标。
- **单写入者与读者。** 所有摄入、配置、拥塞与维护写入，以及 `status`/`config` 读取，都通过质量服务存储互斥锁串行化。其他 API 读取在释放写锁后打开独立只读连接（`SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NOFOLLOW`、`PRAGMA query_only=ON`、512 KiB 缓存、250 ms busy timeout），最多 6 个查询槽位并发并带 2 秒进度处理。内存存储没有独立读者，回退到串行存储。并发摄入与控制槽位各有上限 2；饱和或读者失败返回 `503 quality_unavailable`。存储维护任务每 30 秒运行一次。本地流量与策略存储独立且不受影响。
- **保留层级。** 桶宽与保留期：
  - 目标、网关与接口摘要：10 秒保留 1 天，1 分钟保留 7 天，15 分钟保留 30 天，1 小时保留 90 天；
  - 客户端/应用明细：1 分钟保留 1 天，15 分钟保留 7 天，1 小时保留 30 天（无 10 秒明细层）；
  - 摄入回执：1 天。
- **压力阈值（主数据库 + WAL + SHM 合计）。** 全局设计上限 256 MiB；当前实现执行 192 MiB 维护水位、232 MiB 明细截止、248 MiB 摄入拒绝守卫、252 MiB 控制写入上限与约 240 MiB 主文件页上限（`max_page_count=61440`）：
  - 192 MiB：维护任务执行有界淘汰（每轮最多 500 行、20 ms；明细客户端/应用桶保留期缩短为四分之一），随后 `PRAGMA incremental_vacuum(256)` 与 `PASSIVE` checkpoint；
  - 232 MiB：停止新的客户端/应用明细投影（基础摘要在安全时继续；基础桶保留年龄减半，明细保持四分之一），维护尝试带 10 ms busy timeout 的 `PRAGMA wal_checkpoint(RESTART)`；若固定读者阻塞 `RESTART`，本轮直接返回而不重写页以保护控制保留空间；删除后执行 vacuum 与 `PASSIVE`，仍高于 232 MiB 时再以短 busy timeout 尝试 `TRUNCATE`（后续周期重试）。状态变为 `degraded` 并带 `storage_pressure`；
  - 248 MiB（或预计主文件页增长达到 236 MiB，约 240 MiB 页上限的最后 4 MiB 留给控制写入）：新的非健康质量摄入返回 `503 storage_pressure` 与 `Retry-After: 30`。仅健康批次（`observations` 为空且带健康状态）可绕过该守卫，但仅在 252 MiB 以下接受；配置同步与 UI 配置保存要求存储低于 252 MiB，否则返回 `storage_pressure`；
  - 合并物理占用上限为 256 MiB；磁盘写满的 SQLite 错误映射为同样的 `storage_pressure` 响应。维护是周期性的而非阈值滞回，持续压力可能重复告警直至回收空间。质量不共享隐藏的流量或策略写入预算。
- **在线备份与恢复。** 在线备份命令、离线备份、恢复与回退步骤见下节。不提供 HTTP 备份端点。详见英文 [Backup, restore and rollback](network-quality.md#backup-restore-and-rollback) 与 [流量存储预算](storage-budgets.zh-CN.md)。

## 故障排查

**Agent 诊断**

- `netqmon-agent doctor` 输出质量行，例如 `quality methods=icmp,tcp,dns,https icmp_v4_permission=... icmp_v6_permission=... queue_max_bytes=...`、新鲜时的 `quality runtime ...` 或离线的 `quality queue_drops=unknown (offline)`，以及 `quality local ...` 和每个本地生效目标。检查 ICMP 权限；缺少 raw/datagram 权限时 ICMP 探测会以 `local_error` 结束且不计入 `attempts`。
- 运行期状态文件为 `/var/run/netqmon-quality.status`（权限 `0600`，每 15 秒刷新；超过 35 秒视为过期忽略），包含 `queue_drops` 与生效目标行。队列溢出、年龄过期或投递失败会递增丢弃/健康计数；Agent 在已提交批次中以 `QualityHealth.dropped_windows` 上报累计值。检查 `quality_queue_bytes` 与队列上限。
- 接口采样使用有界只读 netlink dump（250 ms 截止、4096 条消息；每轮最多 8 个链路与 128 个 qdisc 行）。链路观测携带 rx/tx 字节与包数、rx/tx 比特率及合计的 rx/tx 丢弃与错误；qdisc 观测报告 `backlog_bytes` 与 `qlen` 仪表及 `qdisc_drops`、`requeues`、`overlimits` 增量。链路身份/状态变化、零间隔或计数器回退会开启新代次并将区间增量置空；任一 qdisc 计数器重置会使该区间三个队列增量全部置空而仪表保留。队列句柄是独立列表行，而序列按链路代次合并且绝不把队列计数加入链路总量。dump 失败会发出 `netlink_unavailable` 覆盖原因。
- 启动日志：`Retrying BPF load without passive quality` 表示普通数据面在无被动质量下运行；`Passive quality reader unavailable` 或 `Passive quality disabled` 表示仅被动质量关闭。流量与策略继续。
- 无主动探测：确认目标已启用**且**已确认、期望 `active_enabled` 已开、Agent ACK 为 `applied`/`partial` 且生效 `active_enabled=true`、目标未被本地 `locked_fields`/`max_targets`/`max_probe_streams` 丢弃、方法属于 `allowed_methods`、`path` 属于 `allowed_wans`（设置时）、主机解析到允许地址（`allowlist` 设置时为严格白名单、`denylist` 优先、自定义私有/回环地址需要显式许可），且公网主机不被 `allow_external_targets=false` 禁止。对 `upstream-gateway.invalid` 检查对应地址族是否存在唯一明确默认路由；对 `system-dns.invalid` 检查 `/etc/resolv.conf` 是否有匹配 nameserver 且被本地策略允许。`skipped_budget` 表示并发或令牌桶限制生效；`local_error` 表示探测在发送前失败。
- 无被动数据：检查 Agent 是否为 Linux 且 BPF/TC 可用、`enabled` 未关闭、生效 `passive_enabled=true`（`passive_unavailable` ACK 原因表示被动质量未可用）并且存在真实匹配流量。`event_drop`、`wan_unknown`、`netlink_unavailable` 等覆盖原因可解释缺口。转发的 DNS 与客户端到路由器的 DNS 是不同范围（`forwarded_dns`、`client_to_router`）。
- 深度/重传缺口：深度明细与重传需要 Pro；重传还要求软件和硬件流卸载均关闭（否则重传保持关闭，其他质量功能继续）。模糊的序号/RTT 证据会被排除而非猜测，并显示为排除/覆盖，而非零丢包。

**Collector/API 诊断**

- `GET /api/quality/status` 显示 `status`、`reason_codes`、`pro`、`last_seen_ms`、`storage_bytes`、`physical_bytes`、`wal_bytes`、`retained_days`、`sampling_level`、`dropped_windows`、`last_report_ms`。`dropped_windows` 与 `queue_drop` 来自当前流最新已提交健康批次（流变化后在新批次到来前为 null/缺失）；`last_report_ms` 是该批次的接收时间而非 ACK 时间。不可用的诊断字段为 null（例如旧 Agent 或被动质量不可用时的 `sampling_level`），而不是 0。常见状态含义：
  - `no_data`：尚无 ACK/上报，检查网关注册与连通性；
  - `pending` 配置：Agent 尚未 ACK 当前设置摘要；
  - `offline`/`stale`：最近 ACK 超过 120 秒；
  - `disabled`：生效配置关闭了监测；
  - `partial`：存在 ACK/健康原因（例如 `local_limit`、`license_expired`、`passive_unavailable`、`queue_drop`）；
  - `degraded`：存储达到或超过 232 MiB，包含 `storage_pressure`；
  - `unavailable`：无法打开质量存储（`storage_unavailable`）。
- 配置或读取路由上的 `403` 表示服务器没有有效的 Pro 授权，或请求的读取为 Pro 专属。请检查 Controller 的许可证状态；Pro 状态也显示在 `status.pro`，无 Pro 时 UI 锁定 Pro 标签/设置。
- 拥塞事件与客户端/应用深度明细仅在 Pro 下可用。若 Pro 视图持续为空，请检查网关的 `status.pro` 与许可证状态、期望/生效配置及 ACK。存储压力下，Pro 视图与事件可能延迟，但网关健康上报与配置继续。
- 传输错误：`409 quality_sequence_conflict` 表示同一流同一序号以不同载荷摘要到达；Agent 以相同批次重试是幂等的。摄入重试对可重试失败按每批 1 秒到 900 秒的带抖动指数退避，且限制在 30 分钟队列年龄内。HTTP 429（摄入限流，每秒 10 批）与 503 遵循正向 `Retry-After`（上限 900 秒）；摄入 400/409/413/415/422 对该批次是终态（丢弃并计数，不重放）；404/405 等待 900 秒。HTTP 401/403 会暂停质量请求直到凭证刷新。`503 storage_pressure` 表示命中质量存储守卫或磁盘写满路径；请释放空间/放宽保留并重试。`503 quality_unavailable` 也覆盖读者打开/查询失败及查询/摄入/控制槽位耗尽。流量路径的 `503 CapacityExhausted` 语义不同。
- Collector 日志信号（用 `RUST_LOG=info` 或指定模块过滤）：`network quality unavailable`、`quality transaction failed`、`quality query failed`、`quality read failed`、`quality maintenance failed`。
- 旧 Collector 兼容性：质量端点返回 `404`/`405` 时，Agent 将其视为旧 Collector 并在重试前等待 900 秒；遥测与策略路径不受影响。质量数据库无法打开时，Collector 记录告警，质量读取/摄入降级，而流量与策略继续运行。
- UI 设置错误：`local` 表示生效设置在网关本地锁定；`conflict` 表示期望设置已变化，重试前先重新加载；`denied` 表示权限/Pro 许可或同源校验失败；`rangeError` 表示范围超过 90 天或自定义边界无效；`confirmRequired` 表示已启用目标缺少确认。

## 升级、备份、恢复与回退

**升级。** Agent 与 Collector 需要一起更新。质量协议和质量库格式均为 2，不导入旧 Beta 的设置和样本。停止 Collector 后保留旧质量库及其 WAL、SHM 文件，指定新的 `NETQMON_QUALITY_DB_PATH`，启动后重新设置探测。流量、策略和 ClickHouse 数据无需迁移。

仓库自带的 `docker-compose.yml` 只透传其中列出的变量；如需覆盖 `/data` 下的默认质量数据库路径，请在 `controller` 服务 `environment` 中加入 `NETQMON_QUALITY_DB_PATH`。

**在线备份（Collector 运行中）。** 使用内置命令获得一致性 SQLite 快照：

```sh
netqmon-collector quality-backup /path/to/quality.sqlite3 /path/to/backup/quality.sqlite3
# 标准容器中，先创建目标目录：
docker compose exec controller mkdir -p /data/backup
docker compose exec controller netqmon-collector quality-backup /data/quality.sqlite3 /data/backup/quality.sqlite3
```

`SOURCE` 以只读方式打开，必须是 schema 版本 2 且页大小 4096 字节的质量数据库；`DESTINATION` 必须不存在且父目录必须存在。命令在目标目录写入临时文件，校验 `PRAGMA quick_check` 为 `ok`，执行 fsync，以不覆盖方式发布并保持权限 `0600`。源库无效、父目录缺失或目标已存在都会失败且不替换任何内容。**切勿在 Collector 写入时直接复制正在使用的 `quality.sqlite3` 文件。**

**离线备份（停止 Collector）。** 停止 Collector（例如 `docker compose stop controller`）使所有写入者关闭；在具有 SQLite 的主机/工具上使用备份 API，例如：

```sh
sqlite3 /path/to/quality.sqlite3 ".backup '/path/to/backup/quality.sqlite3'"
sqlite3 /path/to/backup/quality.sqlite3 "PRAGMA quick_check;"
```

确认输出 `ok`。若选择在 Collector 停止后按文件复制，必须把 `quality.sqlite3` 与任何 `-wal`、`-shm` 边车作为一组一起复制；存在 WAL 数据时仅复制主文件会丢失已提交行。质量备份应与流量/Parquet/控制面快照分开保存；质量备份不包含流量事实、策略状态或许可证状态。

**恢复。** 停止 Collector，保留故障文件以便诊断，把恢复的 `quality.sqlite3` 放到 `NETQMON_QUALITY_DB_PATH`（默认 `/data/quality.sqlite3`），删除旧数据库残留的 `-wal` 与 `-shm` 边车以免 SQLite 将其重放到恢复文件，保持权限 `0600`，对恢复文件执行 `PRAGMA quick_check`，然后启动 Collector：

```sh
docker compose stop controller
sqlite3 /path/to/restored/quality.sqlite3 "PRAGMA quick_check;"
chmod 600 /path/to/quality.sqlite3
rm -f /path/to/quality.sqlite3-wal /path/to/quality.sqlite3-shm
# 将恢复文件放到 NETQMON_QUALITY_DB_PATH（容器中默认 /data/quality.sqlite3）后：
docker compose start controller
```

（请按你的数据卷调整 `/path/to/...` 与容器内路径。）质量历史回到备份点；Agent 会重新同步期望/生效配置并从新的质量流继续。若文件不是质量数据库、迁移版本不是 1 或 SQLite 页大小不是 4096 字节，Collector 会拒绝并记录 `network quality unavailable`，流量与策略继续。启动后检查 `/api/quality/status` 与 Collector 日志。

**回退 / 禁用。** 网络质量是独立增量功能：

1. 在网关上禁用质量：设置环境变量 `NETQMON_QUALITY_ENABLED=false`，或使用 UCI：

   ```sh
   uci set netqmon.main.quality_enabled='0'
   uci commit netqmon
   /etc/init.d/netqmon restart
   ```

   也可收紧本地设置，例如 `remote_config_enabled = false`、`active_enabled = false`、`deep_enabled = false`、`congestion_enabled = false`。Agent 会停止质量工作线程/读取器与被动质量 Map；流量与策略继续运行。

2. 在 Collector 上如需移除已存质量历史：停止 Collector，将 `quality.sqlite3` 及 `-wal`/`-shm` 移到别处，或把 `NETQMON_QUALITY_DB_PATH` 指向其他位置，然后重启 Collector。没有控制面/流量/ClickHouse 迁移需要撤销。质量 API 会报告无数据或不可用，而不影响流量/策略。例如在停机后按数据卷实际路径执行：

   ```sh
   docker compose stop controller
   mkdir -p /path/to/quality-rollback
   mv /path/to/quality.sqlite3 /path/to/quality-rollback/
   mv /path/to/quality.sqlite3-wal /path/to/quality-rollback/ 2>/dev/null || true
   mv /path/to/quality.sqlite3-shm /path/to/quality-rollback/ 2>/dev/null || true
   docker compose start controller
   ```

3. 回退时一并恢复匹配的 Agent、Collector 和原质量库。

## 已知局限与验证边界

- **Beta 版本，尚未生产就绪。** 验证仍不完整，**不构成硬件全面验收**。路由器上的 Linux eBPF/TC 行为、多平台能力证据、峰值吞吐与真实拥塞引擎负载仍待验证。
- Agent 侧仅支持 Linux；OpenWrt 上的实际探测还取决于内核权限与工具包（例如 ICMP 套接字权限不足时探测以 `local_error` 结束且不计入尝试）。`.invalid` 预设依赖唯一明确默认路由或 `/etc/resolv.conf` 中匹配的 nameserver，自动获取的私网网关和私网或回环 DNS 默认放行。
- 长时运行、Pro 续期、并发质量负载下的遥测 ACK 延迟以及在线备份/恢复失败模式仍未完成完整验证。
- 重传估计与拥塞事件需要 Pro；重传还要求软件和硬件流卸载均确认关闭。模糊的序号/RTT 证据会被排除而非猜测。
- 当前质量摄入接受高水位以上的序号缺口。服务级摄入限流为每秒 10 批。
- 无 Pro 时深度端点不可用。
- 不提供 HTTP 备份端点；目前尚无质量 schema 版本间迁移。恢复/回退时必须遵循上述步骤，存储压力只会降级质量功能，不应据此认为流量或策略存储安全余量增大。

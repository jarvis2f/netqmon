# Network Quality — Unreleased Candidate Release Notes / 网络质量 — 未发布候选说明

> **Status / 状态:** Target **v1.2.2-beta.3** — **unreleased beta candidate**. This note covers the candidate only; the beta build has not been released yet. Real-device data-plane validation, 24-hour real-Agent validation, and performance and network-environment validation do not block this beta. After the beta build is published, users validate it on their own networks. Those validations remain unverified and are not claimed as passed. Existing known limitations and formal-release verification requirements still apply. Do not treat it as production-ready.
>
> **目标版本 v1.2.2-beta.3 — 未发布 beta 候选。** 本说明仅描述候选范围；beta 构建尚未发布。真实设备数据面验证、24 小时真实 Agent 验证以及性能和网络环境验证不再阻断本次 beta。beta 构建发布后，由使用者在自己的网络上自行验收。上述验证仍未完成，不表述为已通过。现有已知限制与正式版验证要求继续适用。请勿视为生产就绪。
>
> User guide / 使用指南: [简体中文](network-quality.zh-CN.md) · [English operations and protocol reference](network-quality.md)

## English

### Beta status

- The target version is v1.2.2-beta.3 and has not been released yet; these notes describe a beta candidate, not a formal release.
- After the beta build is published, users validate it on their own networks. Real-device data-plane validation, 24-hour real-Agent validation, and performance and network-environment validation do not block this beta.
- Those validations have not passed and are not claimed as passed. They remain required before formal release, and the known limitations below continue to apply.

### Default behavior and public boundary

- Network quality is a separate, local-only observation stream. It does not change traffic accounting or policy enforcement, and quality failures never block forwarding or enforcement.
- When quality is enabled on a supported Linux Agent, basic passive observation (TCP handshake summary, DNS latency/rcode, interface health and coverage; no probe traffic) is on by default. Active probes (ICMP, TCP connect, DNS, HTTPS), deep client/application detail, retransmission estimates and congestion events are off by default.
- Data uses an independent single-writer `quality.sqlite3` on the local Collector (`NETQMON_QUALITY_DB_PATH`, default `<NETQMON_COLLECTOR_DATABASE_PATH directory>/quality.sqlite3`) for both `local` and `clickhouse` backends. No quality upload or cloud endpoint exists.
- Agent routes run on the public ingest listener (default `8090`): `POST /v1/ingest/quality` and `POST /v1/agent/quality/config/sync` (protobuf, gateway bearer token). UI/API routes run on `3000` at `/api/quality/*`; internal `/internal/quality/*` is loopback-only on `8091`. There is no HTTP backup endpoint.

### Permissions and consent

- Active probes are **off by default** and require explicit per-gateway configuration plus explicit confirmation of every enabled target (`enabled && confirmed`). Presets, including `upstream-gateway.invalid` and `system-dns.invalid`, only create drafts; editing a target in the UI resets confirmation. In local TOML/UCI, an omitted `confirmed` defaults to `enabled`; set `confirmed = false` explicitly to keep a target disabled.
- Local restrictions and locks win over Controller settings (`remote_config_enabled=false`, `locked_fields`, `allowed_methods`, `allowed_wans`, allowlist/denylist, `allow_external_targets`, target count and timeouts). Probes are rate-limited, carry no user data and store no payloads; passive observation retains no packet payload.
- Passive observation and active probes are basic-tier capabilities. Deep client/application detail, retransmission estimates and congestion events require an active Pro license; when Pro is unavailable or disabled they fall back to the basic tier and never disable traffic or policy. Deep analysis runs locally on the Collector; the Agent never invokes the classifier. Retransmission also requires software and hardware flow offload confirmed disabled; otherwise it stays off while other quality features continue. If passive quality cannot load, the Agent retries the normal dataplane without it and reports `passive_unavailable`.

### Upgrade and compatibility

- Additive and independent: no traffic, policy or ClickHouse migration is required. The quality database uses schema version 1 with 4096-byte (4 KiB) pages; there is no migration between quality schema versions yet.
- Older Collectors return `404`/`405` for quality routes; the newer Agent backs off quality for 900 seconds and continues telemetry/policy. Older Agents ignore quality endpoints and send no quality data. Desired snapshots expire after 24 hours, after which local defaults apply.
- The stock `docker-compose.yml` forwards only listed variables; add `NETQMON_QUALITY_DB_PATH` to the `controller` service `environment:` list if overriding the default. Back up before upgrading or changing data, and validate the candidate in an isolated environment.

### Backup and restore

Online backup while the Collector runs (destination must not exist; parent directory must exist):

```sh
netqmon-collector quality-backup /path/to/quality.sqlite3 /path/to/backup/quality.sqlite3
# stock container, after creating the destination directory:
docker compose exec controller mkdir -p /data/backup
docker compose exec controller netqmon-collector quality-backup /data/quality.sqlite3 /data/backup/quality.sqlite3
```

`SOURCE` is opened read-only and must be a schema-1 quality database with 4 KiB pages. The command writes a temporary file, verifies `PRAGMA quick_check` is `ok`, fsyncs and publishes no-clobber with mode `0600`. Never copy a live `quality.sqlite3` while the Collector is writing. Offline backup with the Collector stopped (`docker compose stop controller`) uses SQLite's backup API:

```sh
sqlite3 /path/to/quality.sqlite3 ".backup '/path/to/backup/quality.sqlite3'"
sqlite3 /path/to/backup/quality.sqlite3 "PRAGMA quick_check;"
```

If copying files with the Collector stopped, copy `quality.sqlite3` together with any `-wal` and `-shm` sidecars as one set. Quality backups do not contain traffic facts, policy state or license state. To restore: stop the Collector, keep the failed files for diagnosis, place the restored `quality.sqlite3` at `NETQMON_QUALITY_DB_PATH` (default `/data/quality.sqlite3`), remove stale `-wal`/`-shm` sidecars, keep mode `0600`, run `PRAGMA quick_check`, then start the Collector. Quality history returns to the backup point; the Agent resynchronizes config and starts a new quality stream. Incompatible schema or page size is refused while traffic and policy continue.

### Rollback and disable

Disable quality on the gateway with `NETQMON_QUALITY_ENABLED=false`, or through UCI:

```sh
uci set netqmon.main.quality_enabled='0'
uci commit netqmon
/etc/init.d/netqmon restart
```

Local tightening (`remote_config_enabled=false`, `active_enabled=false`, `deep_enabled=false`, `congestion_enabled=false`) also stops the affected work; traffic and policy keep running. On the Collector, stop it, move `quality.sqlite3` plus `-wal`/`-shm` aside or point `NETQMON_QUALITY_DB_PATH` elsewhere to remove stored quality history, then restart. There is no control-plane, traffic or ClickHouse migration to undo. Older Collector/Agent compatibility follows the upgrade notes above; no quality schema downgrade migration exists.

### Known limitations

- Unreleased candidate; validation is incomplete and **no comprehensive hardware acceptance has been completed**. Supported Agent path is Linux; router eBPF/TC behavior, multi-platform capability evidence, peak throughput and real congestion-engine load remain unverified.
- Long-duration operation, Pro renewal, telemetry ACK latency under concurrent quality load and online backup/restore failure modes remain outstanding.
- Retransmission and congestion events require Pro; retransmission requires both flow offloads confirmed disabled. Ambiguous sequence/RTT evidence is excluded rather than guessed.
- Active probes depend on kernel/socket permissions; denied or failed probes report `local_error` and are excluded from attempts. `.invalid` presets need an unambiguous default route or matching `/etc/resolv.conf` nameserver; private/loopback targets still need allowlist or exact-target permission.
- Ingest currently accepts sequence gaps above the high-water mark. Service-level ingest admission is limited to 10 batches/s.
- Congestion contributors are gateway-wide (traffic projections do not distinguish WAN paths). Without Pro, Pro-only endpoints return `403`.
- No HTTP backup endpoint and no migration between quality schema versions yet; storage pressure degrades quality only and does not increase traffic or policy storage headroom.

## 简体中文

### Beta 状态

- 目标版本为 v1.2.2-beta.3，目前尚未发布；本说明仅描述 beta 候选内容，并非正式版发布说明。
- beta 构建发布后，由使用者在自己的网络上自行验收。真实设备数据面验证、24 小时真实 Agent 验证以及性能和网络环境验证不再阻断本次 beta。
- 上述验证尚未通过，也不表述为已通过；它们仍是正式版发布前必须完成的验证要求，下方已知限制继续适用。

### 默认行为与公开边界

- 网络质量是独立的纯本地观测流，不改变流量统计与策略执行；质量功能失败不会阻塞转发或策略执行。
- 受支持的 Linux Agent 在质量启用时默认开启基础被动观测（TCP 握手摘要、DNS 延迟/rcode、接口健康与覆盖率；不发送探测流量）。主动探测（ICMP、TCP 连接、DNS、HTTPS）、客户端/应用深度明细、重传估计与拥塞事件默认关闭。
- 数据存放在本地 Collector 上独立的单写入者 `quality.sqlite3`（`NETQMON_QUALITY_DB_PATH`，默认 `<NETQMON_COLLECTOR_DATABASE_PATH 所在目录>/quality.sqlite3`），`local` 与 `clickhouse` 后端均相同。不存在质量上传或云端端点。
- Agent 路由位于需网关鉴权的公开摄入监听器（默认 `8090`）：`POST /v1/ingest/quality` 与 `POST /v1/agent/quality/config/sync`（protobuf，网关 bearer token）。UI/API 路由位于 `3000` 的 `/api/quality/*`；内部 `/internal/quality/*` 仅在 `8091` 回环监听。不提供 HTTP 备份端点。

### 权限与主动同意

- 主动探测**默认关闭**，必须按网关显式配置，并且每个启用目标都要明确确认（`enabled && confirmed`）。预设（包括 `upstream-gateway.invalid` 与 `system-dns.invalid`）只添加草稿；在 UI 中修改目标会重置确认状态。本地 TOML/UCI 若省略 `confirmed`，默认等于 `enabled`；需要保持禁用请显式写入 `confirmed = false`。
- 本地限制与锁定优先于 Controller 设置（`remote_config_enabled=false`、`locked_fields`、`allowed_methods`、`allowed_wans`、allowlist/denylist、`allow_external_targets`、目标数及超时）。探测有限速、不携带用户数据且不保存载荷；被动观测不保留报文载荷。
- 被动观测与主动探测属于基础能力。客户端/应用深度明细、重传估计与拥塞事件需要有效的 Pro 授权；Pro 不可用或未启用时回退到基础能力，绝不禁用流量或策略。深度分析在本地 Collector 上完成；Agent 从不调用分类器。重传还要求软件和硬件流卸载均确认关闭；否则重传保持关闭，其他质量功能继续。若被动质量加载失败，Agent 会回退到普通数据面并报告 `passive_unavailable`。

### 升级与兼容性

- 增量且独立：无需迁移流量、策略或 ClickHouse 状态。质量数据库使用 schema 版本 1 与 4096 字节（4 KiB）页；目前尚无质量 schema 版本间迁移。
- 旧 Collector 对质量路由返回 `404`/`405`；新 Agent 对质量退避 900 秒并继续遥测/策略。旧 Agent 忽略质量端点且不发送质量数据。期望快照在 24 小时后过期，之后应用本地默认值。
- 仓库自带的 `docker-compose.yml` 只透传列出的变量；如需覆盖默认路径，请把 `NETQMON_QUALITY_DB_PATH` 加入 `controller` 服务的 `environment:` 列表。升级或更改数据前请先备份，并在隔离环境中验证候选版本。

### 备份与恢复

Collector 运行中进行在线备份（目标文件必须不存在且父目录必须存在）：

```sh
netqmon-collector quality-backup /path/to/quality.sqlite3 /path/to/backup/quality.sqlite3
# 标准容器中，先创建目标目录：
docker compose exec controller mkdir -p /data/backup
docker compose exec controller netqmon-collector quality-backup /data/quality.sqlite3 /data/backup/quality.sqlite3
```

`SOURCE` 以只读方式打开，必须是 schema 版本 1 且页大小 4 KiB 的质量数据库。命令写入临时文件、校验 `PRAGMA quick_check` 为 `ok`、fsync，并以不覆盖方式发布、权限 `0600`。切勿在 Collector 写入时直接复制正在使用的 `quality.sqlite3`。停止 Collector（`docker compose stop controller`）后的离线备份使用 SQLite 备份 API：

```sh
sqlite3 /path/to/quality.sqlite3 ".backup '/path/to/backup/quality.sqlite3'"
sqlite3 /path/to/backup/quality.sqlite3 "PRAGMA quick_check;"
```

若停止 Collector 后按文件复制，必须把 `quality.sqlite3` 与任何 `-wal`、`-shm` 边车作为一组一起复制。质量备份不包含流量事实、策略状态或许可证状态。恢复时：停止 Collector，保留故障文件以便诊断，把恢复的 `quality.sqlite3` 放到 `NETQMON_QUALITY_DB_PATH`（默认 `/data/quality.sqlite3`），删除残留的 `-wal`/`-shm` 边车，保持权限 `0600`，执行 `PRAGMA quick_check`，然后启动 Collector。质量历史回到备份点；Agent 会重新同步配置并从新的质量流继续。不兼容的 schema 或页大小会被拒绝，而流量与策略继续运行。

### 回退与禁用

在网关上设置 `NETQMON_QUALITY_ENABLED=false`，或通过 UCI 禁用：

```sh
uci set netqmon.main.quality_enabled='0'
uci commit netqmon
/etc/init.d/netqmon restart
```

收紧本地设置（`remote_config_enabled=false`、`active_enabled=false`、`deep_enabled=false`、`congestion_enabled=false`）也会停止受影响的工作；流量与策略继续运行。在 Collector 上如需移除已存质量历史：停止 Collector，将 `quality.sqlite3` 及 `-wal`/`-shm` 移到别处，或把 `NETQMON_QUALITY_DB_PATH` 指向其他位置，然后重启。没有控制面、流量或 ClickHouse 迁移需要撤销。旧 Collector/Agent 兼容性同上述升级说明；目前不存在质量 schema 降级迁移。

### 已知局限

- 未发布候选；验证仍不完整，**尚未完成硬件全面验收**。受支持的 Agent 路径为 Linux；路由器 eBPF/TC 行为、多平台能力证据、峰值吞吐与真实拥塞引擎负载仍未验证。
- 长时运行、Pro 续期、并发质量负载下的遥测 ACK 延迟以及在线备份/恢复失败模式仍未完成验证。
- 重传与拥塞事件需要 Pro；重传要求两个流卸载均确认关闭。模糊的序号/RTT 证据会被排除而非猜测。
- 主动探测依赖内核/套接字权限；被拒绝或失败的探测报告 `local_error` 且不计入尝试。`.invalid` 预设需要唯一明确默认路由或 `/etc/resolv.conf` 中匹配的 nameserver；私有/回环目标仍需 allowlist 或精确目标许可。
- 当前摄入接受高水位以上的序号缺口。服务级摄入准入限流为每秒 10 批。
- 拥塞贡献者为网关级（流量投影不区分 WAN 路径）。无 Pro 时 Pro 专属端点返回 `403`。
- 不提供 HTTP 备份端点，目前也没有质量 schema 版本间迁移；存储压力只会降级质量功能，不会增加流量或策略存储余量。

# 流量策略与 QoS 使用指南

NetQmon 的流量策略引擎将 Controller 上的声明式规则与 Linux / OpenWrt 网关的内核级流量控制相结合。本文档介绍系统架构、支持的策略类型、Legacy 与 Priority 数据面后端差异、前置条件、排障方法与本地紧急恢复操作。

---

## 1. 架构与数据面后端

### 1.1 控制面（Collector）

Collector 将策略定义、网关部署状态、审计事件与策略流量指标持久化在独立的 SQLite 数据库中（`NETQMON_COLLECTOR_POLICY_DB_PATH`，默认 `/data/netqmon-policies.db`）。内置上限与端口说明见 [Controller 配置与端口说明](controller-configuration.zh-CN.md#210-流量策略)。

已接入的 Agent 通过 `8090` 端口的 `/v1/agent/policies/stream` 维持鉴权 WebSocket 长连接。每次策略变更都会递增网关修订号，并按四个部署阶段追踪状态：

1. **Desired（期望）** — 已在 Collector 策略数据库中校验并保存。
2. **Delivered（已发送）** — 已通过网关当前活跃的 WebSocket 会话推送。
3. **Acknowledged（已确认）** — Agent 已接收并解析策略快照。
4. **Applied（已生效）** — 已在网关的 nftables、TC eBPF 与 HTB/`fq_codel` 队列上生效（或携带明确原因码上报 `partial` / `degraded` / `unsupported`）。

### 1.2 数据面后端（Legacy 与 Priority）

Agent 提供两种互斥的策略执行后端：

| 对比维度 | Legacy 后端（默认） | Priority 后端（可选启用） |
| :--- | :--- | :--- |
| **二进制 / 软件包** | 基础包 `netqmon-agent` | 可选包 `netqmon-agent-priority`（以 `--features qos-client-priority` 构建） |
| **启用方式** | 默认启用 | 显式启用：`policy_client_total_enabled = true` / UCI `policy_client_total_enabled='1'` / `NETQMON_POLICY_CLIENT_TOTAL_ENABLED=1` |
| **客户端互联网阻断** | `nftables`（`inet netqmon_policy`） | 由 Priority 运行时支持 |
| **客户端互联网限速（`scope: "internet"`）** | `nftables` fwmark + TC HTB + `fq_codel`（支持可选 IFB 重定向） | 不支持在同一快照中混用 |
| **客户端整机总限速（`scope: "agent"`）** | 不支持 | 支持（跨 LAN 端口与 IFB 的每客户端总上下行 HTB 队列树） |
| **应用 / 分类阻断与放行** | TC eBPF `flow_verdict_map`（可选端点缓存） | TC eBPF `flow_verdict_map`（可选端点缓存） |
| **应用 / 分类限速** | TC eBPF mark + HTB + `fq_codel` 子类 | TC eBPF classid + 客户端预算下的 HTB + `fq_codel` 子类 |
| **TC 挂载模式** | `auto`（TCX 或 Netlink） | 必须使用 Netlink TC（`attach_backend != tcx`） |
| **本地状态文件** | `/etc/netqmon/policy-state.json`（及 `.shaping-journal.json`） | `/etc/netqmon/policy-state.priority-state.json`（及 `.priority-journal.json`） |

两种后端的限速整形均基于 **HTB + `fq_codel`**（及可选 **IFB** 重定向），不使用 CAKE 队列。

---

## 2. 策略类型、动作与计划调度

在 Controller Web 控制台可通过可视化表单或 YAML 编辑器编写策略（两者均通过 `POST /internal/policies/validate` 依据 `schema_version: 1` 实时校验）。

### 2.1 选择器（Selectors）

- **客户端（`selectors.clients`）**：标准 6 字节冒号分隔 **MAC 地址**（单条策略最多 `32` 个 MAC）。Controller 界面支持按已发现设备的 IP、主机名或备注名搜索并解析为对应 MAC。所有客户端策略与应用策略都至少需要指定一个客户端 MAC，不支持不指定客户端的网关全局限速。
- **应用（`selectors.applications`）**：最多 `32` 个来自 Collector 元数据的已知应用 ID。
- **分类（`selectors.categories`）**：最多 `16` 个已知应用分类 ID。
- **最低置信度（`selectors.min_application_confidence`）**：`0.80`–`1.00` 之间的浮点数（默认 `0.85`）。流在识别结果仍为 `unknown` 或低于门限时默认放行（fail open）。

### 2.2 网络范围与方向

- `network.direction`：固定为 `"both"`（但 `action` 中的上行与下行限速值可分别独立配置）。
- `network.scope`：
  - `"internet"`：客户端互联网阻断/限速以及全部应用/分类策略的默认范围，保留路由器本机与已验证的 LAN/路由内网/隧道流量。
  - `"agent"`：客户端整机总带宽限速（仅限 `action.type: "limit"` 且仅包含客户端选择器，不含应用/分类选择器），需启用 Priority 后端。

### 2.3 控制动作与优先级

- **`block`（阻断）**：丢弃匹配流量。客户端阻断通过 `nftables` 作用于互联网流量；应用/分类阻断通过 TC eBPF（`flow_verdict_map`）对已识别流执行快速丢弃。
- **`allow`（放行）**：显式应用/分类放行规则，用于覆盖优先级更低的应用阻断规则（不会绕过客户端级阻断或限速）。
- **`limit`（限速）**：分别设置 `download_bps` 和/或 `upload_bps`（单位 bit/s，范围 `64000` 到 `1000000000`，即 `64 kbps`–`1 Gbps`），至少指定一个方向。
- **优先级（`priority`）**：`0`–`1000` 整数，**数值越小优先级越高**；相同优先级按选择器精确度和策略 ID 决胜。

### 2.4 时区感知计划调度

可选的 `schedule` 字段支持指定标准 IANA 时区（例如 `Asia/Shanghai`、`UTC`）及一个或多个星期与时段窗口（`mon`–`sun`，`HH:MM` 起止时间）。计划会被编译为有界时间区间并在 Agent 本地评估，即使 Controller 短暂不可达，时间窗口切换依然正常生效。

### 2.5 实时校验与判决预览

- **实时校验**：表单与 YAML 编辑器在保存前实时检查结构、选择器合法性、速率范围与重叠限速冲突。
- **判决预览**：针对网关**当前已保存且已启用**的应用策略，输入样本客户端 MAC、应用 ID、分类 ID、置信度与时间点，结合网关当前上报的能力模拟命中的阻断/放行判决和生效限速。

---

## 3. 前置条件与部署配置

### 3.1 拓扑与流卸载要求

启用策略执行需要网关处于已验证的 **Router（主路由）** 或 **One-arm Router（旁路由）** 拓扑，并满足：

- 开启 IPv4 转发且存在默认 WAN 路由（当存在 IPv6 默认路由时，也需开启 IPv6 转发并具备已验证的 LAN IPv6 前缀；否则以仅 IPv4 的 `degraded` 模式运行）。
- **关闭软件与硬件流卸载**：OpenWrt 防火墙需配置 `flow_offloading='0'` 与 `flow_offloading_hw='0'`，且不存在活跃的 `nftables` `flowtable`。卸载流量会绕过 `nftables` 与 TC 钩子，因此在卸载开启或状态未知时 Agent 会拒绝执行策略。
- **主路由应用限速**：需在 `interfaces`（UCI `list interfaces`）中同时包含 LAN 与 WAN 接口，使 Agent 能在双向出口准确标记流元组。
- **旁路由（One-arm）限速**：需关闭 ICMP 重定向并确保外部回程路由对称（若无对称回程路由，可在 TOML 中显式设置 `policy_one_arm_return_path_verified = false` 关闭旁路由限速）。

### 3.2 运行时依赖

- **OpenWrt**：基础包 `netqmon-agent` 依赖 `kmod-sched-core`、`kmod-sched-bpf`、`kmod-sched`、`kmod-veth`、`kmod-ifb`、`ip-full`、`tc-full`、`nftables-json`、`libelf` 与 `zlib`。可选 Priority 软件包 `netqmon-agent-priority` 额外依赖 `ethtool`，且版本必须与 `netqmon-agent` 完全一致。
- **Linux / Docker**：需要 `ip` 与 `tc`（`iproute2`）、`nft`（`nftables`）、`ethtool`，以及内核对 HTB、`fq_codel`、`cls_fw`、`cls_matchall`、`act_mirred`、`ifb`、`veth`、`clsact` 与 TC BPF 的支持。官方 `deploy/docker/Dockerfile.agent` 镜像已内置上述运行时工具以及 `/netqmon-agent` 和 `/netqmon-agent-priority`。完整依赖矩阵见 [平台与架构支持矩阵](platform-support-matrix.md)。

### 3.3 接口链路容量覆盖（`policy_interface_capacity_bps`）

HTB 限速需要为每个受控接口确定链路容量上限。Agent 会自动读取物理网卡协商速率（含 2.5G/10G 多千兆网卡），并沿单一底层链路（如 VLAN）或唯一默认网关转发端口解析物理速率。

对于**多端口 `br-lan` 网桥**（无唯一物理链路）或 **Wi-Fi VAP 接口**（如 `phy0-ap0`、`wlan0`），系统无法自动探测物理速率，必须显式配置链路容量（单位 bit/s，范围 `64000`–`9007199254740991`）：

- **OpenWrt LuCI**：**服务 → NetQMon → 高级 → 策略控制 → 接口链路容量覆盖（JSON）**。
- **OpenWrt UCI**：

```sh
uci set netqmon.main.policy_interface_capacity_bps='{"br-lan":1000000000,"phy0-ap0":300000000}'
uci commit netqmon
/etc/init.d/netqmon reload
```

- **环境变量**（Linux / Docker）：

```sh
export NETQMON_POLICY_INTERFACE_CAPACITY_BPS='{"br-lan":1000000000,"phy0-ap0":300000000}'
```

- **TOML（`agent.toml`）**：

```toml
[policy_interface_capacity_bps]
br-lan = 1000000000
phy0-ap0 = 300000000
```

当物理探测速率与显式配置同时存在时，Agent 取两者中的较小值。

### 3.4 启用并切换到 Priority 后端

1. 在 OpenWrt 上安装与 `netqmon-agent` 版本一致的 `netqmon-agent-priority` 软件包（Docker 环境可通过 `--entrypoint /netqmon-agent-priority` 启动）。
2. 为无法自动探测速率的网桥端口或 Wi-Fi VAP 配置 `policy_interface_capacity_bps`（Priority 后端会检查 `br-lan` 下的每个实际出口端口）。
3. 在 LuCI（**高级 → 策略控制 → 客户端总限速后端**）或 UCI 中开启 `policy_client_total_enabled`：

```sh
uci set netqmon.main.policy_client_total_enabled='1'
uci commit netqmon
/etc/init.d/netqmon restart
```

**从 Legacy 平滑切换到 Priority**：若路由器上仍残留 Legacy 状态文件（`/etc/netqmon/policy-state.json`）、未完成整形日志（`/etc/netqmon/policy-state.shaping-journal.json`）或 Legacy `inet netqmon_policy` nftables 规则，Priority 运行时会在安全预检中拒绝接管并回退到 Legacy 后端。在 OpenWrt 上，`/etc/init.d/netqmon` 在启动 Priority 前会自动检查 `policy-state.json`：

- 若 `policy-state.json` 是无生效规则的陈旧空状态（无活跃整形、无已阻断客户端、无已启用策略、无整形日志且无 `inet netqmon_policy` 表），`init.d/netqmon` 会将其安全归档为 `/etc/netqmon/policy-state.json.legacy-migrated`，使 Priority 正常启动。
- 若仍存在生效中的 Legacy 规则、整形队列或未完成日志，`init.d/netqmon` 会保留原状态并记录告警日志，避免静默破坏现有控制。请先在 Controller 禁用或删除 Legacy 策略（或执行 `netqmon-agent policies unlock` 并清理 `/etc/netqmon/policy-state.json`）后再重启切换。

### 3.5 可选端点缓存与 OpenWrt 防火墙重载行为

- **应用端点缓存**：默认仅阻断已识别的应用流，避免误伤共用目标 IP:端口的其他应用。仅当需要在重连识别前即阻断且可接受共用端点受影响时，再显式开启 `policy_application_endpoint_cache_enabled`（LuCI、UCI、TOML 或 `NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED=1`）。
- **OpenWrt 防火墙重载**：`/etc/init.d/netqmon` **不会**注册 `firewall` 的 `procd` 重载触发器，且 `reload` 使用 `procd` 参数差异对比机制，避免日常 `fw4 reload` 无故重启 Agent、清空热态 eBPF 流表或中断 QoS 队列。若外部执行了整表清空（`fw4 restart` 或 `nft flush ruleset`）导致 `inet netqmon_policy` 被删除，请执行 `netqmon-agent policies resume` 或 `/etc/init.d/netqmon restart`（或在 Controller 点击重新下发）。

---

## 4. 监控与故障排查

### 4.1 诊断命令与 LuCI 状态页

在路由器终端执行：

```sh
netqmon-agent doctor
netqmon-agent policies status
netqmon-agent policies status --json
```

在 OpenWrt LuCI（**服务 → NetQMon → 状态**）可直观查看：

- **策略后端**：当前处于 `Legacy` 还是 `Priority`，以及因缺少 Priority 包或版本不匹配导致的回退提示。
- **Priority 软件包**：是否已安装、版本号以及是否与基础 `netqmon-agent` 版本匹配。
- **策略执行状态**：是否处于本地紧急解锁禁用状态（`/etc/netqmon/policies-disabled`）。
- **运行诊断**：使用当前选中的活跃二进制（启用且版本匹配时调用 `netqmon-agent-priority`，否则调用 `netqmon-agent`）并携带 UCI 配置的接口容量运行 `doctor`。

### 4.2 常见原因码与处理方法

| 原因码 / 现象 | 原因 | 处理建议 |
| :--- | :--- | :--- |
| `unsupported_offload` / `offload_unknown` | 软件/硬件流卸载或 nftables `flowtable` 已开启或无法确认关闭。 | 在 OpenWrt 防火墙设置中关闭软件与硬件流卸载并重启防火墙。 |
| `unsupported_interface_speed` / `priority_capacity_unknown` | 多端口网桥（`br-lan`）或 Wi-Fi VAP（`phy0-ap0`）无法自动读取物理速率。 | 在 UCI、LuCI、TOML 或 `NETQMON_POLICY_INTERFACE_CAPACITY_BPS` 中配置 `policy_interface_capacity_bps`。 |
| `priority_conflict` | 切换 Priority 时仍存在 Legacy `policy-state.json`、整形日志或 `inet netqmon_policy` 表。 | 先禁用/删除 Legacy 策略（或运行 `netqmon-agent policies unlock` 并移除 `/etc/netqmon/policy-state.json`），再重启 `netqmon`。 |
| `ifb_ownership_conflict` / `priority_tc_conflict` | 受管接口上已存在第三方 root qdisc 或 TC 过滤器（如 SQM/CAKE）。 | 清理冲突的第三方队列/过滤器，或确认已安装 IFB 重定向依赖（`kmod-ifb`、`tc-full`）。 |
| `nft_unavailable` | 缺少 `nft` 命令或执行失败。 | 安装 `nftables-json`（OpenWrt）或 `nftables`（Linux/Docker）。 |
| 应用限速部分覆盖（`partial`） | 缺少 LAN/WAN 双向观测、流别名不完整或存在本机透明代理绕过。 | 确保 `interfaces` 同时包含 LAN 与 WAN，临时开启 `log_level = "debug"` 并检查 `application shape coverage incomplete` 日志。 |

---

## 5. 紧急恢复（`unlock` 与 `resume`）

若策略误配影响正常上网，无需连接 Controller，即可在网关本地立即一键解除所有 NetQmon 策略控制。

### 5.1 命令行恢复

```sh
# 立即创建 /etc/netqmon/policies-disabled 并清理 NetQmon 自有的 nftables 规则与 qdisc 队列
netqmon-agent policies unlock

# 确认 emergency_disabled 为 true
netqmon-agent policies status --json

# 修正 Controller 中的策略后，移除禁用标记并恢复策略执行
netqmon-agent policies resume
```

### 5.2 LuCI 界面恢复

打开 **服务 → NetQMon → 状态**：

- 点击 **紧急解锁策略**（确认弹窗后）通过 `rpcd` 执行 `policies unlock`。
- 点击 **恢复策略执行** 通过 `rpcd` 执行 `policies resume`。

### 5.3 恢复行为说明

- `unlock` 会写入 `/etc/netqmon/policies-disabled`，仅移除经验证属于 NetQmon 的 nftables 规则与 TC qdisc，保留路由器原有防火墙与队列。
- 当 `/etc/netqmon/policies-disabled` 存在时，运行中的 Agent 会清空 TC eBPF 应用判决、旁路 Priority HTB 客户端限速分配，并拒绝应用后续远端策略快照。
- `resume` 会移除 `/etc/netqmon/policies-disabled` 并重新应用最近一次有效的 Legacy `policy-state.json` 快照（含应用策略的快照由运行中的 Agent 在下一个对账周期恢复）。在仅使用 Priority 后端且不存在 Legacy `policy-state.json` 的网关上，移除 `/etc/netqmon/policies-disabled` 后在 Controller 点击 **重新下发（Republish）** 或重启 Agent 即可恢复 Priority 规则。

完整策略 CLI 参数与环境变量见 [Agent 命令与配置参考](agent-cli-reference.zh-CN.md)。

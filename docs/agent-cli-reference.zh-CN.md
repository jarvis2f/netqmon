# NetQmon Agent 命令与配置参考

非特权 Incus/LXC 容器的配置与验证步骤见 [BPF token 容器部署指南](bpf-token-containers.md)。网络质量（未发布候选）的配置、主动确认与使用边界见 [网络质量使用指南](network-quality.zh-CN.md)。流量策略架构、后端差异与紧急恢复见 [流量策略与 QoS 使用指南](traffic-policies.zh-CN.md)。

`netqmon-agent` 是安装在 OpenWrt 路由器或 Linux 网关上的轻量级网络遥测采集代理。它利用 Linux 内核的 **TC eBPF** 数据面挂载点，无感知地捕获进出流量的元数据、DNS 解析事件、流生命周期与报文样本，并高效批量推送至 NetQmon Controller。

---

## 1. 命令行语法与全局选项

```bash
netqmon-agent [OPTIONS] [COMMAND]
```

### 全局选项 (Global Options)

| 参数 | 短参数 | 说明 | 示例 |
| :--- | :---: | :--- | :--- |
| `--config <PATH>` | *(无)* | 指定 TOML 配置文件路径。省略时使用 `NETQMON_CONFIG`。 | `--config /etc/netqmon/agent.toml` |
| `--interface <NAME>` | `-i` | 指定或覆盖监听的网络接口名称。**可重复指定多次**以监听多网卡（默认 `br-lan`）。 | `-i br-lan -i eth1` |
| `--help` | `-h` | 打印帮助信息。 | `-h` |
| `--version` | `-V` | 打印当前 Agent 版本号。 | `-V` |

---

## 2. 子命令详解 (Subcommands)

### 2.1 `run`（默认命令）

启动遥测代理主服务，挂载 eBPF 程序至指定网络接口并开始流采集和数据上报。直接执行 `netqmon-agent` 亦等同于 `netqmon-agent run`。

```bash
# 标准启动
netqmon-agent run

# 覆盖网卡启动
netqmon-agent run -i br-lan -i eth1
```

在 OpenWrt 生产环境中，通常由 `procd` 服务管理：
```bash
/etc/init.d/netqmon start
/etc/init.d/netqmon restart
/etc/init.d/netqmon status
```

---

### 2.2 `doctor`（环境与内核自检）

自检当前宿主机环境、内核能力、eBPF 支持度、TC 过滤挂载能力和系统资源，输出诊断报告。适合首次安装或排查启动失败时使用。

```bash
netqmon-agent doctor
```

**自检项目包含：**
* **Kernel & Architecture**：Linux 内核版本与处理器架构。
* **eBPF Capabilities**：`bpf()` 系统调用权限、BPF 文件系统挂载（`/sys/fs/bpf`）。
* **TC Filter Attach**：网卡 Traffic Control 挂载能力检测（TCX 或经典 Netlink TC 模式）。
* **Resource Limits**：`RLIMIT_MEMLOCK` 内存锁定上限配置。
* **Network & Conntrack**：网卡在线状态、IPv4/IPv6 地址分配、连接跟踪表状态。
* **网络质量**：报告质量探测能力、本地生效的探测目标与运行期状态：
  * `quality methods=icmp,tcp,dns,https icmp_v4_permission=... icmp_v6_permission=... queue_max_bytes=...`
  * `/var/run/netqmon-quality.status` 新鲜时读取 `quality runtime ...`，否则输出 `quality queue_drops=unknown (offline)`
  * `quality local enabled=... active=...` 以及每个本地生效目标的 `quality target=...` 行。本地生效目标排除未确认、已禁用或被本地策略拒绝的目标。详见 [网络质量使用指南](network-quality.zh-CN.md)。

---

诊断报告还包含策略执行资格检查。只有当 Agent 验证了 LAN/WAN 路径、链路容量、qdisc 归属、数据包标记可用性以及流卸载已关闭时，才会将客户端聚合限速报告为可用。隔离的限速特性探针需要支持 veth 设备的 `ip` 工具与内核；在 OpenWrt 上若 veth 创建失败，请检查是否安装了 `ip-full` 和 `kmod-veth`。安装缺失的探针依赖后必须重启运行中的 Agent，因为探针结果会在进程生命周期内缓存。当现有出口 root qdisc 无法安全接管时，Agent 可通过自建 IFB 整形队列重定向出口流量，而不替换原有 root qdisc。该模式需要 IFB、`matchall` 与 `mirred` 支持（OpenWrt 上为 `kmod-ifb` 与 `tc-full`）。已存在的出口分类器或未验证的 TCX 程序会被视为冲突。IFB 资源会写入日志以便在中断后恢复；Agent 仅清理能验证归属权的资源。

### 2.3 `policies`（本地策略状态与紧急恢复）

在不依赖 Controller 连接的情况下检查策略修订号与本地执行能力，或管理本地紧急禁用标记：

```bash
netqmon-agent policies status
netqmon-agent policies status --json
netqmon-agent policies unlock
netqmon-agent policies resume
```

`unlock` 会禁用后续远端策略快照并仅移除经验证属于 NetQmon 的规则与 qdisc 队列；`resume` 会移除本地禁用标记并重新应用最近一次有效的本地策略快照。包含应用规则的快照由运行中的 Agent 在下一个对账周期（eBPF 写入器可用时）恢复。`status --json` 会输出聚合限速能力、原因码，以及已保存的整形接口列表与客户端队列类数量。

出口链路容量默认根据物理网卡协商速率自动探测（支持多千兆网卡）。对于带默认网关的网桥，Agent 会通过网关邻居表与网桥转发表（FDB）定位物理端口，不会使用网桥或虚拟成员的合成速率；单底层链路（如 VLAN 父接口）会递归追踪到物理设备。不带默认网关的网桥仅在存在唯一物理端口时自动探测，多端口或无法唯一解析的路径需要显式配置容量。

当无法自动探测时，请显式配置接口链路容量（至少 `64000` bit/s，且在 JSON 安全整数范围内）：

```toml
[policy_interface_capacity_bps]
eth1 = 100000000
eth2 = 100000000
```

对应的环境变量为 `NETQMON_POLICY_INTERFACE_CAPACITY_BPS='{"eth1":100000000,"eth2":100000000}'`。当显式容量与物理探测速率同时可用时，取两者中的较小值。`policies status --json` 会报告接口容量、来源与底层物理接口。链路容量与策略中配置的应用/客户端限速值是不同概念，也不是互联网宽带测速值。

客户端总限速后端仅在使用 `--features qos-client-priority` 构建的 Agent 中可用，默认关闭。OpenWrt 可安装与 `netqmon-agent` 版本匹配的可选软件包 `netqmon-agent-priority`，再通过 LuCI 高级设置或同名 UCI 选项启用。服务会核对两个可执行文件与软件包的版本；软件包缺失或版本不匹配时继续启动普通 Agent。页面更新会在可选软件包已安装时一起更新并校验两个包；通过其他方式更新时需保持版本一致。自行编译时也可在 TOML 设置 `policy_client_total_enabled = true` 或设置环境变量 `NETQMON_POLICY_CLIENT_TOTAL_ENABLED=1`。启用时会检查实际 LAN 端口、队列归属、链路容量、硬件卸载及过滤顺序。如果预检失败且能确认没有该后端的残留资源，Agent 会保留旧后端；若存在未完成事务或归属不确定，可能阻止启动。当前后端不支持在同一策略快照中执行互联网范围的客户端限速，也不会自动迁移旧版策略、保存的状态或未完成事务。应用限速的双向流关联仍需在目标网络验证；别名覆盖不完整时会报告部分应用（`partial`）。请检查 Agent 日志和策略能力状态；交换机直接转发、未经过 Agent 挂载点的流量无法控制。

排查应用限速的部分覆盖时，可临时设置 `log_level = "debug"`；Agent 日志中的 `application shape coverage incomplete` 会区分缺失方向、队列类、未验证元组和别名覆盖问题。

应用阻止默认只作用于已识别的连接。识别完成前，新连接可能先通过少量数据，以避免把使用相同目标 IP 和端口的其他应用一并阻止。如需在识别前阻止向已知端点的重连，可在 LuCI 高级设置、TOML 的 `policy_application_endpoint_cache_enabled = true` 或环境变量 `NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED=1` 中显式开启端点缓存；开启后同一客户端访问相同目标 IP 和端口的其他应用也可能被阻止。

旁路由（One-arm）策略执行默认开启，前提是所有启用地址族的双向流量均经过 Agent。该路由需在外部配置并验证，Agent 无法在本地独立验证上游回程路径。若不具备对称回程路由，请在 TOML 中设置 `policy_one_arm_return_path_verified = false` 显式关闭旁路由限速（该选项无环境变量覆盖）。旁路由限速同时要求关闭 ICMP 重定向与流卸载；Agent 不负责配置 NAT 或上游路由。共享物理 HTB root 包含独立的上下行分支、客户端预算和应用子类；应用预算按客户端、策略和方向汇总连接，IPv4 与 IPv6 共享同一预算；未识别应用走默认类并受客户端预算约束。OpenWrt 需要 `tc-full`、HTB、`fw` 分类器与 `fq_codel` 支持。

主路由（Router）模式下进行应用限速时，请在 `interfaces` 中同时包含 LAN 与 WAN，使 Agent 能在双向精准标记出口元组；若限速接口未被观测，能力检查会拒绝应用限速。

对于客户端聚合限速，多个路由 WAN 接口在 Agent 验证它们最终指向同一以太网物理接口时可共享同一个上行队列（包括 VLAN 底层链路，以及活跃 `ubus` 状态与内核 PPPoE 会话指向同一底层设备的 OpenWrt PPPoE 会话）。Agent 为每个路由 WAN 标记流量并在公共队列上统一整形；公共队列不能同时属于受管 LAN，且其容量与 qdisc 归属必须可验证，`policies status --json` 中以 `wan_shaping_interface` 报告。应用上行限速在封装前基于已验证的 LAN 入向流元组标记，并在转发至公共 WAN 队列过程中保留；下行应用限速作用于受管 LAN 出向。本机透明代理重定向的流可能绕过 WAN 队列，检测到时会报告为 `partial`。指向不同物理网卡的多 WAN 队列目前不支持聚合限速。

---

### 2.4 `diagnostics`（运行期诊断与控制）

通过本地 Unix Domain Socket（默认 `/var/run/netqmon-agent.sock`）与正在运行中的 Agent 守护进程通信，获取或调整运行期遥测指标。

```bash
# 查看当前运行期诊断摘要（文本展示）
netqmon-agent diagnostics

# 查看 JSON 格式指标（适合自动化采集与监控集成）
netqmon-agent diagnostics --json
```

**管理操作子命令：**

| 操作子命令 | 说明 | 示例 |
| :--- | :--- | :--- |
| `enable` | 动态启用运行期诊断收集，并在配置文件中持久化。 | `netqmon-agent diagnostics enable` |
| `disable` | 动态禁用运行期诊断收集以节省开销。 | `netqmon-agent diagnostics disable` |
| `reset` | 重置运行期累积计数器（如丢失流数、重试队列、异常报文统计）。 | `netqmon-agent diagnostics reset` |

---

## 3. 配置文件规范 (`agent.toml`)

要读取 `/etc/netqmon/agent.toml`，请传入 `--config /etc/netqmon/agent.toml` 或将 `NETQMON_CONFIG` 设为该路径。

```toml
# 采集接口配置：可为单一字符串或字符串数组
interface = "br-lan"
interfaces = ["br-lan"]

# Controller 服务端地址与安全凭证
controller_url = "http://192.168.1.100:8090"
token = "your-enrollment-or-agent-token"

# 可选策略 WebSocket 地址；默认根据 controller_url 推导。
# 明文 ws:// 默认允许连接回环或 RFC 1918/ULA IP 地址。
# policy_ws_url = "wss://controller.example.net:8090/v1/agent/policies/stream"
allow_insecure_policy_ws = true

# 采集与上报周期
poll_interval_ms = 1000       # 从 eBPF Map 读取活跃流的轮询周期（毫秒）
batch_interval_ms = 1000      # 向 Controller 批量推送遥测的间隔（毫秒）
max_flows = 65536             # eBPF 流跟踪表最大容量

# 容灾与重试队列
telemetry_retry_buffer_bytes = 8388608      # 重试队列最大内存（字节，默认 8MB）
telemetry_timeout_ms = 30000                # 单次上传的总超时（毫秒），超时后重发同一批次
                                            # 应大于 Collector 最慢的单批处理耗时；
                                            # 重试间隔按 1s、2s、4s… 递增，上限 30s
                                            # 每批最多 5,000 条流；被 Collector 以 4xx 拒绝的批次
                                            # 会被丢弃并计入 dropped 指标，不再阻塞队列

# 流空闲超时判断
tcp_idle_timeout_seconds = 120              # TCP 流无报文关闭超时
udp_idle_timeout_seconds = 30               # UDP 流无报文关闭超时

# 报文流采样（用于深度协议与应用识别）
sample_enabled = true                       # 是否启用报文头采样
sample_max_packets_per_direction = 4        # 单方向最多采样报文数
sample_max_bytes_per_packet = 1024          # 单个报文最大采样深度
sample_max_bytes_per_flow = 4096            # 单条流最大采样总字节

# 日志级别：error | warn | info | debug | trace
log_level = "info"

# 运行期诊断控制
diagnostics_enabled = false

[bpf]
backend = "auto"              # TC 挂载后端: "auto", "tcx", "netlink"
tc_priority = 49152           # 经典 TC Filter 优先级
tc_handle = 1313946881        # 经典 TC Filter 句柄 (0x4e514d01)
tcx_order = "last"            # TCX 挂载顺序: "first", "last"（默认 "last"）

# 本地网络质量默认值与硬限制。远端 Controller 设置只能覆盖未在本地锁定的字段；
# 详见 docs/network-quality.zh-CN.md。
[network_quality]
enabled = true                     # false 会跳过质量工作线程与被动 BPF 阶段
passive_enabled = true             # 基础被动观测，默认开启
active_enabled = false             # 主动探测在存在已确认目标前保持关闭
deep_enabled = false               # Pro 深度明细；需要有效的 Pro 授权
retransmission_enabled = false     # 需要深度明细、Pro 且流卸载已关闭
congestion_enabled = false         # 需要已确认的主动目标与有效的 Pro 授权
remote_config_enabled = true       # false 拒绝 Controller 下发的期望值
allow_external_targets = true      # false 将探测限制在已允许/私有目标
dns_tcp_fallback = false           # 截断的 DNS 探测响应改用 TCP 重试
max_concurrent_probes = 4          # 1..=4
max_targets = 8                    # 1..=8
max_probe_streams = 16             # 1..=32；与 max_targets 共同限制可接受目标数
queue_max_bytes = 1048576          # 4096..=1048576，默认 1 MiB
timeout_ms = 2000                  # 200..=10000，默认探测超时
handshake_timeout_seconds = 10     # 3..=30，被动 TCP 握手完成期限，默认 10 秒
interface_interval_seconds = 5     # 5..=60，netlink 接口采样间隔
# source_address = "192.168.1.2"   # 可选，本地探测源 IP
# allowed_wans = ["wan1"]          # 可选，允许的出口设备名；目标 path 必须匹配
# allowed_methods = ["icmp", "tcp", "dns", "https"]
# allowlist = ["203.0.113.10"]     # 设置后为严格 allowlist；预设也受限制
# denylist = []
# locked_fields = ["active_enabled", "upload_bps"]
upload_bps = 0
download_bps = 0

[[network_quality.targets]]
id = "probe-https"
label = "Example HTTPS"
host = "example.com"
family = "ipv4"
method = "https"                   # icmp | tcp | dns | https
port = 443
path = ""                          # 可选，出口设备
interval_seconds = 30              # icmp >=2，其他 >=10，<=86400
timeout_ms = 2000                  # 200..=10000
enabled = false                    # 仅当 active_enabled 开启且 enabled && confirmed 时运行
confirmed = false                  # 显式确认；在 UI 中修改目标会重置为未确认
```

TOML/UCI 目标条目可用 `methods = ["icmp", "tcp"]` 分组（以及可选的 `<method>_interval_seconds` 字段）。每个方法会生成独立目标 ID（分组时为 `<id>-<method>`）。本地目标若省略 `confirmed`，默认等于 `enabled`；需要保持禁用时请显式写入 `confirmed = false`。`upstream-gateway.invalid`（ICMP）与 `system-dns.invalid`（DNS 端口 53）是动态预设而非真实 DNS 名称；确认后，Agent 默认放行自动获取的私网网关和私网或回环 DNS。显式允许列表和拒绝列表仍生效。在 LuCI 的“高级”页中，通过“网络质量”管理功能开关，“探测规则”设置本地限制，“质量参数”调整带宽、采样和超时。

---

## 4. 环境变量覆盖说明

所有配置项均支持通过环境变量直接覆盖，优先级高于配置文件：

| 环境变量 | 对应 TOML 字段 | 示例 |
| :--- | :--- | :--- |
| `NETQMON_INTERFACE` | `interface` | `br-lan` |
| `NETQMON_INTERFACES` | `interfaces` | `br-lan,eth1` |
| `NETQMON_CONTROLLER_URL`| `controller_url` | `http://192.168.1.100:8090` |
| `NETQMON_TOKEN` | `token` | `secret-token` |
| `NETQMON_POLICY_WS_URL` | `policy_ws_url` | `wss://controller.example.net:8090/v1/agent/policies/stream` |
| `NETQMON_ALLOW_INSECURE_POLICY_WS` | `allow_insecure_policy_ws` | `true`（仅回环或 RFC 1918/ULA IP 地址允许使用 `ws://`） |
| `NETQMON_POLICY_INTERFACE_CAPACITY_BPS` | `policy_interface_capacity_bps` | `'{"br-lan":1000000000,"phy0-ap0":300000000}'`（JSON 对象，接口名映射到链路容量 bit/s，范围 `64000`–`9007199254740991`） |
| `NETQMON_POLICY_CLIENT_TOTAL_ENABLED` | `policy_client_total_enabled` | `false`（配合 `netqmon-agent-priority` 设为 `1`/`true` 以启用客户端总限速 Priority 后端） |
| `NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED` | `policy_application_endpoint_cache_enabled` | `false`（显式开启端点缓存以在重连识别前阻断；可能影响共用同一 IP:端口的其他应用） |
| `NETQMON_POLICY_STATE_PATH` | `policy_state_path` | `/etc/netqmon/policy-state.json` |
| `NETQMON_POLICY_DISABLED_PATH` | `policy_disabled_path` | `/etc/netqmon/policies-disabled`（紧急解锁标记文件路径） |
| `NETQMON_POLL_INTERVAL_MS` | `poll_interval_ms` | `1000` |
| `NETQMON_BATCH_INTERVAL_MS`| `batch_interval_ms` | `1000` |
| `NETQMON_TELEMETRY_TIMEOUT_MS` | `telemetry_timeout_ms` | `30000` |
| `NETQMON_MAX_FLOWS` | `max_flows` | `65536` |
| `NETQMON_SAMPLE_ENABLED` | `sample_enabled` | `true` |
| `NETQMON_PUBLIC_ADDRESS_URL` | *(环境变量；OpenWrt UCI `public_address_enabled` / `public_address_url`)* | 逗号或空白分隔的多个公网地址探测端点，按顺序尝试，默认 `https://api.ipify.org, https://ifconfig.me/ip, https://icanhazip.com, https://checkip.amazonaws.com`。每小时探测一次，绕过系统代理且不跟随重定向；只有回环或私网主机允许 `http://`。用于上报网关公网地址以在地图上定位，留空即禁用（在 OpenWrt UCI/LuCI 中可关闭 `public_address_enabled`） |
| `NETQMON_LOG_LEVEL` | `log_level` | `info` |
| `NETQMON_SOCKET_PATH` | *(诊断套接字)* | `/var/run/netqmon-agent.sock` |

### 网络质量环境变量

`[network_quality]` 下每个选项也可通过 `NETQMON_QUALITY_<大写名称>` 设置（OpenWrt procd/LuCI 映射为 `quality_<name>`）。布尔值接受 `true`/`false` 或 `1`/`0`；列表使用 JSON 数组；`NETQMON_QUALITY_TARGETS` 是目标对象 JSON 数组（与 TOML/UCI 目标结构相同，支持可选的 `methods` 分组）。`NETQMON_QUALITY_SOURCE_ADDRESS` 接受 IP 地址。

| 环境变量 | 范围 / 默认值 | 说明 |
| :--- | :--- | :--- |
| `NETQMON_QUALITY_ENABLED` | 布尔；默认开启 | `false` 时跳过启动质量工作线程并最小化/禁用被动质量 Map；流量与策略不受影响。 |
| `NETQMON_QUALITY_PASSIVE_ENABLED` | 布尔；默认开启 | 基础被动观测；生效值受 `enabled` 限制。 |
| `NETQMON_QUALITY_ACTIVE_ENABLED` | 布尔；默认关闭 | 主动探测；仅 `enabled && confirmed` 的目标运行。基础能力，无需 Pro。 |
| `NETQMON_QUALITY_DEEP_ENABLED` | 布尔；默认关闭 | Pro 深度明细；需要被动观测与有效的 Pro 授权。 |
| `NETQMON_QUALITY_RETRANSMISSION_ENABLED` | 布尔；默认关闭 | Pro；需要深度明细、有效的 Pro 授权，并确认软件/硬件流卸载已关闭。 |
| `NETQMON_QUALITY_CONGESTION_ENABLED` | 布尔；默认关闭 | Pro；需要 `active_enabled`、已启用且已确认的目标以及有效的 Pro 授权。 |
| `NETQMON_QUALITY_REMOTE_CONFIG_ENABLED` | 布尔；默认开启 | `false` 拒绝 Controller 期望设置并报告 `local_disabled`。 |
| `NETQMON_QUALITY_ALLOW_EXTERNAL_TARGETS` | 布尔；默认开启 | `false` 阻止公网探测目标（自定义私有目标仍需要本地策略许可）。 |
| `NETQMON_QUALITY_DNS_TCP_FALLBACK` | 布尔；默认关闭 | 截断的 DNS 探测响应改用 TCP 重试。 |
| `NETQMON_QUALITY_UPLOAD_BPS`, `NETQMON_QUALITY_DOWNLOAD_BPS` | u64；默认 0 | 用于计算链路利用率百分比的链路容量。 |
| `NETQMON_QUALITY_MAX_CONCURRENT_PROBES` | 1–4；默认 4 | 并发主动探测数。 |
| `NETQMON_QUALITY_MAX_TARGETS` | 1–8；默认 8 | 最大目标数。 |
| `NETQMON_QUALITY_MAX_PROBE_STREAMS` | 1–32；默认 16 | 最大探测流数；目标数同时受 `min(max_targets, max_probe_streams)` 限制。 |
| `NETQMON_QUALITY_QUEUE_MAX_BYTES` | 4096–1048576；默认 1048576 | 质量上报队列；超过 30 分钟或超出上限的条目会被丢弃并计数。 |
| `NETQMON_QUALITY_TIMEOUT_MS` | 200–10000；默认 2000 | 默认目标超时；单目标生效超时会截断到此上限。 |
| `NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS` | 3–30；默认 10 | 本地被动 TCP 握手完成期限（秒）；越界值在配置加载时拒绝。仅本地配置，不是 Controller 期望字段。 |
| `NETQMON_QUALITY_INTERFACE_INTERVAL_SECONDS` | 5–60；默认 5 | 只读 netlink 接口/qdisc 采样间隔；输出链路计数/速率增量及每个 qdisc 的 backlog/qlen 仪表和丢包/requeue/overlimit 增量。 |
| `NETQMON_QUALITY_SOURCE_ADDRESS` | IP 地址 | 主动探测使用的本地源 IP。 |
| `NETQMON_QUALITY_TARGETS` | JSON 数组 | 本地目标；总计 <=8；启用目标必须已确认并满足方法/WAN/地址策略。 |
| `NETQMON_QUALITY_ALLOWED_WANS` | JSON 数组；<=8 个名称 | 允许的出口设备名；设置后目标 `path` 必须非空且属于其中。 |
| `NETQMON_QUALITY_ALLOWED_METHODS` | JSON 数组 | `icmp`、`tcp`、`dns`、`https` 的子集；未允许的方法会被强制禁用。 |
| `NETQMON_QUALITY_ALLOWLIST` | IP 的 JSON 数组 | 设置后为解析出的探测地址的严格 allowlist（含私有/回环地址）。 |
| `NETQMON_QUALITY_DENYLIST` | IP 的 JSON 数组 | 始终拒绝的解析探测地址。 |
| `NETQMON_QUALITY_LOCKED_FIELDS` | JSON 数组 | `enabled`、`passive_enabled`、`active_enabled`、`deep_enabled`、`retransmission_enabled`、`congestion_enabled`、`upload_bps`、`download_bps`、`targets` 的子集；Controller 期望设置无法覆盖这些字段。 |

主动探测会发送真实流量，且必须显式选择开启：见 [网络质量使用指南](network-quality.zh-CN.md)。本地限制/锁定优先于 Controller 设置。

配置同步声明基础探测能力（`tcp`、`dns`、`https`、`netlink`；仅在对应 ICMP 探测套接字可打开时加入 `icmp_v4`/`icmp_v6`；仅在被动质量可用时加入 `passive_tcp`/`passive_dns`）并报告生效设置与 ACK 状态。被动质量不可用时，生效的 `passive_enabled`、`deep_enabled`、`retransmission_enabled` 会被屏蔽为 false，ACK 原因包含 `passive_unavailable`；流卸载未确认关闭时重传也保持关闭。任何网关凭证变更都会结束当前质量会话、生成新的随机流 ID 并重新执行配置同步。

---

## 5. OpenWrt UCI 配置集成

在标准 OpenWrt 系统上，`netqmon-agent` 还可以通过 UCI 系统统一管理（由 `/etc/init.d/netqmon` 转换为启动参数）：

`allow_insecure_policy_ws` 默认值为 `1`。明文 `ws://` 仅允许连接回环或 RFC 1918/ULA IP 地址，且策略通道不加密；不可信网络应优先使用 WSS。设置为 `0` 可禁用明文 WebSocket 策略连接。

```bash
# 查看当前 UCI 配置
uci show netqmon

# 修改 Controller 地址并生效
uci set netqmon.main.controller_url=http://192.168.1.100:8090
uci commit netqmon
/etc/init.d/netqmon restart
```

### 流量策略 UCI 选项

`/etc/config/netqmon` 与 LuCI **高级 → 策略控制** 标签页提供以下策略配置，由 `/etc/init.d/netqmon` 与 `rpcd` 映射给 Agent：

- `policy_ws_url` / `allow_insecure_policy_ws`：策略 WebSocket 地址覆盖及内网明文 `ws://` 开关。
- `policy_interface_capacity_bps`：JSON 对象字符串，将接口名映射为显式链路容量（单位 bit/s，例如 `'{"br-lan":1000000000,"phy0-ap0":300000000}'`），适用于多端口 `br-lan` 网桥及 Wi-Fi VAP 等无法自动探测物理速率的接口。留空时不会导出到 Agent 环境变量。
- `policy_client_total_enabled`：配合版本匹配的 `netqmon-agent-priority` 软件包设为 `'1'` 时启用 Priority 后端。从 Legacy 切换到 Priority 时，`/etc/init.d/netqmon` 会将无生效规则的陈旧空 `/etc/netqmon/policy-state.json` 归档为 `policy-state.json.legacy-migrated`，同时保留包含活跃规则或未完成整形日志的状态。
- `policy_application_endpoint_cache_enabled`：显式设为 `'1'` 时缓存被阻断应用的目标 IP:端口。

在 LuCI **状态** 页面可直接查看当前活跃策略后端（`Legacy` 或 `Priority`）、`netqmon-agent-priority` 安装及版本匹配状态，并一键执行 `policies unlock`（**紧急解锁策略**）或 `policies resume`（**恢复策略执行**）。`/etc/init.d/netqmon` 不挂载 `firewall` 重载触发器，且 `reload` 采用 `procd` 参数差异对比，避免常规防火墙重载导致 Agent 重启或清空热态流表。

### 网络质量 UCI 选项

`procd` 服务与 LuCI 高级设置页会把 `/etc/config/netqmon` 中的 `main.quality_<name>` 选项映射为 `NETQMON_QUALITY_<NAME>` 环境变量（例如 `quality_enabled`、`quality_remote_config_enabled`、`quality_passive_enabled`、`quality_active_enabled`、`quality_deep_enabled`、`quality_retransmission_enabled`、`quality_congestion_enabled`、`quality_allow_external_targets`、`quality_dns_tcp_fallback`、`quality_upload_bps`、`quality_download_bps`、`quality_max_concurrent_probes`、`quality_max_targets`、`quality_max_probe_streams`、`quality_queue_max_bytes`、`quality_timeout_ms`、`quality_handshake_timeout_seconds`、`quality_interface_interval_seconds`、`quality_source_address`、`quality_targets`、`quality_allowed_wans`、`quality_allowed_methods`、`quality_allowlist`、`quality_denylist`、`quality_locked_fields`）。未设置的选项继承 Agent 默认值；LuCI 表单也提供“继承”选项。特别是 `quality_handshake_timeout_seconds` 接受 3–30 秒，缺省为 10 秒；只有 UCI 中实际存在的选项才会导出到 Agent 环境。

- `quality_remote_config_enabled='0'` 阻止 Controller 期望质量设置修改本地值；Agent 报告 `local_disabled`。
- `quality_targets` 是 JSON 目标数组；本地启用某个目标即视为允许向它发送网络请求。主动探测仍需逐目标显式 `confirmed` 状态与 `quality_active_enabled='1'` 才会运行。
- Controller UI 中的预设——包括 `upstream-gateway.invalid` 与 `system-dns.invalid`——需要显式确认并遵守本地地址策略（见 [网络质量使用指南](network-quality.zh-CN.md)）。在 OpenWrt 上，`ip-full`/`tc-full` 与内核权限决定 ICMP/TCP/DNS/HTTPS 探测和出口绑定能否运行；`netqmon-agent doctor` 会报告 ICMP 权限与本地生效的质量目标。
- 本地运行期诊断位于 `/var/run/netqmon-quality.status`（权限 `0600`，每 15 秒刷新），包含累计 `queue_drops` 与生效目标行；Collector 通过 `dropped_windows`/`last_report_ms` 暴露当前流已提交的健康状态（原因 `queue_drop`）。

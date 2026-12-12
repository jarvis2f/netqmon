# NetQmon Agent 命令与配置参考

非特权 Incus/LXC 容器的配置与验证步骤见 [BPF token 容器部署指南](bpf-token-containers.md)。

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

客户端总限速后端仅在使用 `--features qos-client-priority` 构建的 Agent 中可用，
默认关闭。OpenWrt 可安装与 `netqmon-agent` 版本匹配的可选软件包
`netqmon-agent-priority`，再通过 LuCI 高级设置或同名 UCI 选项启用。服务会核对两个
可执行文件的版本；软件包缺失或版本不匹配时继续启动普通 Agent。页面更新会在可选
软件包已安装时一起更新并校验两个包；通过其他方式更新时需保持版本一致。自行编译时
也可在 TOML 设置 `policy_client_total_enabled = true` 或设置环境变量
`NETQMON_POLICY_CLIENT_TOTAL_ENABLED=1`。
启用时会检查实际 LAN 端口、队列归属、链路容量、硬件卸载及过滤顺序。如果检查失败且
能确认没有该后端的残留资源，Agent 会保留旧后端；若存在未完成事务或无法确认安全，
可能拒绝启动。当前后端不支持在同一策略快照中执行互联网范围的客户端限速，也不会自动
迁移旧版策略、保存的状态或未完成事务。应用限速的双向流关联仍需在目标网络验证；
别名覆盖不完整时会报告部分应用。请确认 Agent 日志和策略能力状态；交换机直接转发、
未经过 Agent 挂载点的流量无法控制。

排查应用限速的部分覆盖时，可临时设置 `log_level = "debug"`；Agent 日志中的
`application shape coverage incomplete` 会区分方向、队列类、未验证元组和别名覆盖问题。

应用阻止默认只作用于已识别的连接。识别完成前，新连接可能先通过少量数据；这样可以
避免把使用相同目标 IP 和端口的其他应用一并阻止。如需在识别前阻止向已知端点的重连，
可在 LuCI 高级设置、TOML 的 `policy_application_endpoint_cache_enabled = true` 或
环境变量 `NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED=1` 中显式开启端点缓存；
开启后同一客户端访问相同目标 IP 和端口的其他应用也可能被阻止。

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

---

### 2.3 `policies`（本地策略状态与紧急恢复）

在不依赖 Controller 连接的情况下检查策略版本与本地执行能力，或管理本地紧急禁用标记：

```bash
netqmon-agent policies status
netqmon-agent policies status --json
netqmon-agent policies unlock
netqmon-agent policies resume
```

`unlock` 会禁用后续远程策略快照并仅清理经验证由 NetQmon 创建的规则与 qdisc 队列；`resume` 会移除本地禁用标记并重新应用最近一次有效的本地策略快照。链路容量可通过 `[policy_interface_capacity_bps]` 或 `NETQMON_POLICY_INTERFACE_CAPACITY_BPS` 显式配置（详见英文参考文档第 2.3 节）。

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
```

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
| `NETQMON_POLL_INTERVAL_MS` | `poll_interval_ms` | `1000` |
| `NETQMON_BATCH_INTERVAL_MS`| `batch_interval_ms` | `1000` |
| `NETQMON_TELEMETRY_TIMEOUT_MS` | `telemetry_timeout_ms` | `30000` |
| `NETQMON_MAX_FLOWS` | `max_flows` | `65536` |
| `NETQMON_SAMPLE_ENABLED` | `sample_enabled` | `true` |
| `NETQMON_PUBLIC_ADDRESS_URL` | *(环境变量专用)* | 逗号或空白分隔的多个公网地址探测端点，按顺序尝试，默认 `https://api.ipify.org, https://ifconfig.me/ip, https://icanhazip.com, https://checkip.amazonaws.com`。每小时探测一次，绕过系统代理且不跟随重定向；只有回环或私网主机允许 `http://`。用于上报网关公网地址以在地图上定位，留空即禁用 |
| `NETQMON_LOG_LEVEL` | `log_level` | `info` |
| `NETQMON_SOCKET_PATH` | *(诊断套接字)* | `/var/run/netqmon-agent.sock` |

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

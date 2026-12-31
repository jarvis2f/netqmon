# NetQmon Agent 平台与架构支持矩阵

本文档说明 NetQmon Agent 在不同 CPU 架构与平台上的支持级别、构建产物、内核依赖及验证状态。

---

## 1. 支持层级定义 (Support Tiers)

| 级别 | 定义 | 包含架构 / 平台 | 交付要求 |
| :--- | :--- | :--- | :--- |
| **Tier 1: Official** | 生产稳定、Release Blocking、完整 CI/CD 自动化构建与测试 | `x86_64`, `aarch64`, `armv7hf` (`arm_cortex-a7_neon-vfpv4` 等) | 静态 ELF、无动态依赖、Smoke test、全量 ipk/apk 发布 |
| **Tier 2: Candidate Official** | 交叉编译链已就绪、完整 static binary 验证、CI 自动化构建，非 Blocking | `riscv64` (`riscv64gc-unknown-linux-musl`) | 静态 ELF、libbpf/eBPF 兼容、CI 构建通过 |
| **Tier 3: Experimental** | 核心架构支持可用、基于通用 baseline 统一 binary，需更广泛真实硬件反馈 | `mipsel_24kc`, `mipsel_74kc` (`netqmon-agent_mipsel32r2`) | MIPS32r2 O32 soft-float static ELF、QEMU smoke pass、ipk/apk 发布 |
| **Tier 4: Compatibility Test Required** | binary 理论兼容，但硬件/系统存在 ABI 差异 (如 hard-float vs soft-float static)，需真实硬件确认 | `mipsel_24kc_24kf` (`netqmon-agent_mipsel32r2`) | 提供 ipk/apk，待硬件环境实际验证 |
| **Deferred** | 暂时移出矩阵，待后续独立阶段支持 | `armv7` soft-float (`armv7-unknown-linux-musleabi`), MIPS big-endian | 不提供预编译 binary |

---

## 2. 架构与编译目标详细映射

| 架构 / 目标平台 | Rust Target Triple | 编译产物文件名 | ABI / 浮点模型 | OpenWrt 包格式 | 状态 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **x86_64** | `x86_64-unknown-linux-musl` | `netqmon-agent_x86_64` | 64-bit Musl static | ipk, apk | **Official** |
| **aarch64** | `aarch64-unknown-linux-musl` | `netqmon-agent_aarch64` | 64-bit ARMv8 Musl static | ipk, apk | **Official** |
| **armv7hf** | `armv7-unknown-linux-musleabihf` | `netqmon-agent_armv7hf` | ARM EABI5 Hard-Float Musl static | ipk, apk | **Official** |
| **riscv64** | `riscv64gc-unknown-linux-musl` | `netqmon-agent_riscv64` | 64-bit LP64D Musl static | ipk, apk | **Candidate Official** |
| **mipsel_24kc** | `mipsel-unknown-linux-musl` | `netqmon-agent_mipsel32r2` | MIPS32r2 O32 Soft-Float static | ipk, apk | **Experimental** |
| **mipsel_74kc** | `mipsel-unknown-linux-musl` | `netqmon-agent_mipsel32r2` | MIPS32r2 O32 Soft-Float static | ipk, apk | **Experimental** |
| **mipsel_24kc_24kf** | `mipsel-unknown-linux-musl` | `netqmon-agent_mipsel32r2` | MIPS32r2 O32 Soft-Float static | ipk, apk | **Compatibility Test** |

RISC-V APK 使用 OpenWrt `25.12.6` 的官方 `d1/generic` SDK，并校验归档 SHA-256、保留
`feeds.conf.default` 中固定的 feed 提交。Snapshot SDK 的 `ucode` FFI 模块曾引用 RISC-V
libffi 不提供的复数类型，导致 Agent 二进制成功后，LuCI APK 仍然构建失败；重试同一个
snapshot 不能解决此问题。APK 的包架构为 `riscv64_generic`，24.10 IPK 仍为
`riscv64_riscv64`，清单分别记录，不能通过重命名将两者混用。固定 SDK 只影响打包环境，
不要求设备为此升级固件。

MIPS 交叉编译使用 zlib 上游 GitHub Release 归档，并在解压前校验固定 SHA-256，避免
下载端返回 HTTP 200 的 HTML 页面时继续解压。生成二进制后仍须通过静态链接、
MIPS32r2 soft-float ABI 和 QEMU 版本启动检查；实验及兼容性测试级别不因此提升。

---

## 3. 运行环境与内核依赖要求

NetQmon Agent 采用完全静态编译 (Fully Static ELF)，运行时不依赖目标系统的 `libc.so` 或动态链接器，但需要宿主 Linux 内核具备相应的 eBPF 与网络子系统特性：

### 3.1 核心内核能力要求
- **BPF Syscall**: 内核启用 `CONFIG_BPF` 与 `CONFIG_BPF_SYSCALL`
- **eBPF Map 类型**:
  - `BPF_MAP_TYPE_HASH` (路由观测索引与采样配额)
  - `BPF_MAP_TYPE_LRU_HASH` (网络流主哈希表 `flow_map`)
  - `BPF_MAP_TYPE_ARRAY` (统计计数器与丢包计数)
  - `BPF_MAP_TYPE_RINGBUF` (DNS/DHCP/Discovery/采样事件缓冲，**要求 Linux >= 5.8**)
- **Traffic Control (TC) BPF Subsystem**:
  - 内核配置 `CONFIG_NET_CLS_ACT=y`, `CONFIG_NET_CLS_BPF=m/y`, `CONFIG_NET_SCH_INGRESS=m/y`
  - OpenWrt 依赖内核模块: `kmod-sched-core`, `kmod-sched-bpf`
  - Debian / Ubuntu 依赖内核模块: `cls_bpf`, `sch_clsact`（通常随发行版默认内核或 `linux-modules-extra` 提供）
  - 若使用 TCX 模式，需要 Linux >= 6.6；低版本内核自动 fallback 至 Netlink TC 模式
- **BPF Token（可选）**：通过 `LIBBPF_BPF_TOKEN_PATH` 支持委托 bpffs 场景，要求 Linux >= 6.9。

### 3.2 通用 Linux 网关支持边界（Debian / Ubuntu）

通用 Linux 网关（Debian 12/13、Ubuntu 24.04/26.04 LTS，`x86_64` / `aarch64`）复用同一全静态 musl ELF（无 glibc 版本绑定），通过 `/etc/os-release`、Netlink `RTM_GETROUTE`、`nft list ruleset` 与可配置 DHCP 租约路径适配系统环境，不依赖 OpenWrt `/etc/config/firewall` 或 `uci`：

| 边界项 | 支持与降级语义 |
| :--- | :--- |
| **软件 / 硬件 Flow Offload** | 检测到 nftables `flowtable` 或硬件 offload 时，`doctor` 输出 `WARN`，被动 TCP 重传与策略执行显式降级/拒绝；无 flowtable 时正常启用。可通过 `[platform]` 配置显式覆盖探测结果。 |
| **TUN / WireGuard（L3 接口）** | `ARPHRD_NONE` (`65534`) 接口自动进入 L3 解析模式，支持 IPv4/IPv6 流量归因，但无源 MAC（仅按 IP 归因）；`doctor` 会显式标注 L3/TUN 模式。 |
| **802.1Q VLAN 与 Linux Bridge** | 支持挂载在 VLAN 子接口（如 `eth0.10`）、带 802.1Q tag 的 trunk 口或 Linux bridge（`br0`）；多 LAN 接口同时观测时通过 `observed_ifindexes` 防止 LAN↔LAN 双倍计数。 |
| **多 WAN 策略路由与 ECMP** | 通过 Netlink `RTM_GETROUTE` 读取主表及策略路由表（跳过 `RT_TABLE_LOCAL`）与多路径下一跳，识别多 WAN 出口；`[[topology.networks]]` 始终优先于自动探测。 |
| **Conntrack NAT 归因** | NAT 网关需可读 `/proc/net/nf_conntrack`（加载 `nf_conntrack` 且具备读取权限）以将 SNAT 后流量归因回真实 LAN 客户端；不可读时 `doctor` 输出告警。 |
| **既有防火墙 / TC 共存** | 默认仅观测、不接管网络；仅操作 NetQMon 自有 TC handle/TCX link 与 `inet netqmon_policy` 表，停止或卸载不破坏既有规则。 |

### 3.3 运行前检测诊断机制 (Doctor & Self-Probe)
Agent 在执行 `netqmon-agent run` 启动时，以及 `netqmon-agent doctor` 诊断时，会自动执行**非破坏性探测**：
1. 探测 `BPF syscall`、`Hash`、`LRU Hash`、`Array`、`Ringbuf` map 创建与即时销毁。
2. `doctor` 报告 `/sys/kernel/btf/vmlinux` 是否可读。缺少内核 BTF 只显示警告：静态 skb 子函数可在无内核 BTF 的固件上工作，不应仅因此拒绝启动。
3. `doctor` 实际加载完整 ingress/egress 程序后立即释放，不挂载到流量接口。只有完整程序通过校验器，才报告 `BPF program OK`；最小挂载探针成功不能替代这项检查。
4. 探测 TC clsact 与 BPF hook 挂载（使用高优先级 `0x7ffe` 与独立 handle `0x4e514d44`，探测结束立即安全卸载）。
5. 遇到缺少特性时输出精确报错（例如提示缺少 `kmod-sched-core` 或 Ringbuf 不支持），避免静默崩溃。

### 3.4 MIPS32 与无内核 BTF 固件的兼容性

- [#1](https://github.com/jarvis2f/netqmon/issues/1)：skb 参数必须保留上下文类型。采样和 HTTP/DNS 等 skb 辅助函数采用静态声明，避免依赖固件可能缺失的内核 BTF。原始加载故障已在 v1.0.1 修复，issue 中有 iStoreOS 启动成功及 MT7621 无内核 BTF 的实机反馈。
- [#4](https://github.com/jarvis2f/netqmon/issues/4)：`bpf_map_create_opts.sz` 使用最后一个有效字段的末端，排除 Rust 结构体尾部填充，避免 libbpf 将填充字节误判为非零扩展字段。现有 ABI 回归断言覆盖 MIPS/ARM32 的 64 字节及 64 位架构的 68 字节边界；原始问题已有 MT7621 实机确认。
- [#6](https://github.com/jarvis2f/netqmon/issues/6)：部分 MIPS32 内核的 JIT 不支持 BPF-to-BPF 子函数调用，加载成功后会退回解释器，并记录 `unknown opcode 85`。当前源码为 MIPS32 自动选择全内联的尾调用阶段，分别处理策略、观测、采样和 QoS 收尾，保留采样与识别能力，同时限制单个程序的校验复杂度。其他架构保留原有子函数布局。

集成测试会检查 MIPS32 变体不含 `BPF_PSEUDO_CALL`，并在 Linux 内核上验证无上下文 BTF 的加载及 IPv4/IPv6 策略行为。通用 Linux 内核测试和 QEMU 用户态启动不能替代目标路由器上的 JIT、吞吐量及 CPU 占用测量；MIPS32 支持层级仍为 Experimental。

---

## 4. 流量策略与 QoS 运行时依赖矩阵

在基础流量遥测之上启用流量策略与带宽限速时，网关需要额外的用户态工具与内核子系统支持。详见 [流量策略与 QoS 使用指南](traffic-policies.zh-CN.md)。

### 4.1 用户态工具与 OpenWrt / Linux 包映射

| 依赖能力 | 用途说明 | OpenWrt 软件包 | Linux / Docker 软件包 (`Dockerfile.agent`) | 适用模式 |
| :--- | :--- | :--- | :--- | :--- |
| **`tc`**（支持 `-j` JSON 输出） | 配置 HTB、`fq_codel`、`fw`/`matchall` 过滤器与 `mirred` IFB 重定向 | `tc-full` | `iproute2` / `iproute2-tc` | Legacy 限速、Priority 后端 |
| **`ip`**（支持 `veth` / `ifb` / JSON） | 限速隔离自检（`veth`）、创建与管理受管 IFB 设备 | `ip-full` | `iproute2` | Legacy 限速、Priority 后端 |
| **`nft`**（支持 `-j` JSON 规则集） | 管理 `inet netqmon_policy` 客户端阻断/标记表并检测 flowtable 卸载 | `nftables-json` | `nftables` | Legacy 后端、Priority 预检与阻断 |
| **`ethtool`** | 校验网卡 TC 硬件卸载状态（`hw-tc-offload`） | `ethtool`（`netqmon-agent-priority` 依赖） | `ethtool` | Priority 后端 |
| **`jsonfilter`** | OpenWrt `init.d/netqmon` 切换 Priority 前安全校验 `policy-state.json` 及 `rpcd` 参数解析 | OpenWrt 基础包 / `luci-app-netqmon` 依赖 | — | OpenWrt 服务与 LuCI |

### 4.2 内核模块与特性要求

| 内核特性 / Config | OpenWrt 内核模块 | 作用说明 | 适用模式 |
| :--- | :--- | :--- | :--- |
| `CONFIG_NET_CLS_ACT`, `CONFIG_NET_SCH_INGRESS` | `kmod-sched-core` | `clsact` / `ingress` 队列与 TC 过滤框架 | 遥测 + 全部策略模式 |
| `CONFIG_NET_CLS_BPF` | `kmod-sched-bpf` | TC eBPF 采集与 `flow_verdict_map` 应用阻断/标记 | 遥测 + 全部策略模式 |
| `CONFIG_NET_SCH_HTB`, `CONFIG_NET_SCH_FQ_CODEL`, `CONFIG_NET_CLS_FW`, `CONFIG_NET_CLS_MATCHALL`, `CONFIG_NET_ACT_MIRRED` | `kmod-sched`, `kmod-sched-core` | HTB 分层限速、`fq_codel` 叶队列、fwmark 分类与 `matchall`/`mirred` 镜像重定向（不使用 CAKE） | Legacy 限速、Priority 后端 |
| `CONFIG_IFB` | `kmod-ifb` | 在保留现有 root qdisc 时进行出口重定向（Legacy）或承载上行总限速队列（Priority） | Legacy IFB 回退、Priority 后端 |
| `CONFIG_VETH` | `kmod-veth` | `doctor` / 启动期隔离限速能力自检 | Legacy 限速、Priority 后端 |
| `CONFIG_NF_TABLES`, `CONFIG_NFT_CT`, `CONFIG_NFT_FIB` | OpenWrt 24.10+ `fw4` 默认内置 | `inet netqmon_policy` 表与流卸载冲突检查（必须关闭软/硬件流卸载） | 全部策略模式 |

### 4.3 后端能力与前置条件对比

| 维度 | 仅遥测 | Legacy 策略后端（默认） | Priority 策略后端（可选） |
| :--- | :--- | :--- | :--- |
| **二进制** | `netqmon-agent` | `netqmon-agent` | `netqmon-agent-priority`（`--features qos-client-priority`，版本须与基础包一致） |
| **TC 挂载模式** | `auto`（TCX 或 Netlink） | `auto`（TCX 或 Netlink） | 仅 Netlink TC（不支持 `attach_backend = "tcx"`） |
| **软件 / 硬件流卸载** | 推荐关闭以保障计数准确 | 必须确认关闭（否则拒绝执行） | 必须确认关闭（含网卡 `hw-tc-offload`） |
| **接口链路容量** | 无需配置 | 限速接口无自动速率时需配置 `policy_interface_capacity_bps`（如多端口 `br-lan`） | `br-lan` 下所有出口端口（含 Wi-Fi VAP）均需可测或显式配置 `policy_interface_capacity_bps` |
| **支持范围** | 仅观测 | 客户端互联网阻断/限速、应用/分类阻断/放行/限速 | 客户端整机总限速（`scope: "agent"`）、客户端阻断、应用/分类阻断/放行/限速 |

> 注：以上策略与 QoS 依赖矩阵在 OpenWrt 24.10+ 的 `x86_64` 与 `aarch64` 平台上经过主要测试；`riscv64` 与 `mipsel` 架构的 Priority / 高吞吐 QoS 表现尚未完成全面实机验证，仍按各自支持层级对待。

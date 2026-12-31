<p align="center">
  为 OpenWrt 提供清晰的网络可观测与流量策略治理能力，从客户端、应用到 Flow、目的地与 QoS 控制。
</p>

<p align="center">
  <a href="../README.md">English</a> · <strong>简体中文</strong> · <a href="README.ru.md">Русский</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a>
</p>

<p align="center">
  <a href="https://demo.netqmon.com" target="_blank"><img src="https://img.shields.io/badge/Live%20Demo-demo.netqmon.com-10B981?style=flat-square&logo=googlechrome&logoColor=white" alt="Live Demo"></a>
  <img src="https://img.shields.io/badge/OpenWrt-24.10%2B-00B5E2?style=flat-square&logo=openwrt&logoColor=white" alt="OpenWrt 24.10+">
  <img src="https://img.shields.io/badge/Rust-eBPF-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust + eBPF">
  <img src="https://img.shields.io/badge/Controller-Docker-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker">
  <img src="https://img.shields.io/badge/License-Apache--2.0-555555?style=flat-square" alt="Apache-2.0">
</p>

<p align="center">
  <img src="../apps/controller-ui/public/netqmon-cloud-banner-1920*400.png" width="100%" alt="NetQmon Cloud">
</p>

NetQmon 是一个面向 OpenWrt 的自托管网络可观测与流量策略管理平台。它不仅让你清晰掌握网络中“谁在使用流量、访问了什么服务、流量去向何处以及随时间的变化趋势”，还能基于应用识别与设备身份，在网关本地执行精细化的流量控制、带宽限速与分时段计划调度。

轻量级 Agent 运行在网关上，通过 TC eBPF 实现极低开销的 Flow 遥测采集与线速策略执行；Controller 负责存储、应用分类、实时监控、历史分析、策略编译与控制台管理。路由器专注于数据面执行，复杂分析与策略编译由 Controller 承载。

> NetQmon 将 **深度网络可观测** 与 **应用感知流量策略**（基于 eBPF 与 TC 的阻断、限速整形及计划调度）深度结合，在不加重路由器负担的前提下，为家庭与边缘网络提供兼具清晰度与掌控力的流量治理方案。

## 截图

<p align="center">
  <img src="./netqmon-controller-screenshot-01.png" width="49%" alt="NetQmon Controller Overview">
  <img src="./netqmon-controller-screenshot-02.png" width="49%" alt="NetQmon Controller Clients">
  <img src="./netqmon-controller-screenshot-03.png" width="49%" alt="NetQmon Controller Applications">
  <img src="./netqmon-controller-screenshot-04.png" width="49%" alt="NetQmon Controller Destinations">
  <img src="./netqmon-controller-screenshot-05.png" width="49%" alt="NetQmon Controller Traffic Policies">
</p>

## 核心能力

| | |
| --- | --- |
| **客户端** | 查看实时上传/下载、历史流量，并关联 IP、MAC、hostname 与设备识别信息。 |
| **应用识别** | 综合组织、应用、分类、域名、协议、IP/ASN 元数据以及有限 DPI 信号进行流量分类。 |
| **流量策略** | 基于应用、分类与客户端的策略引擎：支持精准阻断、双向限速整形（TC/eBPF）、优先级与时间调度。 |
| **Flow** | 查询 IPv4/IPv6 Flow，查看源/目的地址、协议、端口、流量与分类上下文。 |
| **目的地** | 从域名、国家/地区、ASN/ISP 和地理视图理解流量去向。 |
| **网络质量** | 本地被动 DNS/TCP/接口健康观测、需逐目标确认的主动探测，以及 Pro 授权的深度拥塞分析。 |
| **实时与历史** | 在同一个界面观察当前网络活动，并查询不同时间范围的历史数据。 |
| **仿真与生命周期** | 支持编辑期实时校验、针对已保存策略的样本判决预览，以及期望、发送、确认与生效（Desired → Applied）4 阶段状态追踪。 |
| **OpenWrt 原生体验** | TC eBPF 数据面、`procd` 服务、UCI 配置、诊断与紧急避险命令，以及可选的 LuCI 界面。 |
| **自托管 Controller** | 通过 Docker 部署；默认使用本地 Journal/Parquet 流量存储，也可以选择 ClickHouse 承载更大规模的数据。 |

## 工作方式

```mermaid
flowchart LR
    subgraph Gateway["OpenWrt Gateway"]
        direction TB
        BPF["TC eBPF (Flow 采集与快速阻断)"]
        TC["Linux TC / Qdisc (带宽限速与流量整形)"]
        Agent["NetQmon Agent"]
        BPF <--> Agent
        Agent --> TC
    end

    Agent -->|"Flow / DNS / 设备遥测"| Collector["Collector & 策略引擎"]
    Collector -->|"策略下发 (WebSocket)"| Agent
    Collector --> Classifier["Classifier"]
    Collector --> Storage[("Journal + Parquet / ClickHouse")]
    Collector <--> UI["Vite Web UI (监控图表与策略控制台)"]
    Cloud["NetQmon Cloud (规则与更新服务)"] -. "可选" .-> Classifier
```

Agent 专注于高效流量采集、轻量富化与内核级策略执行（eBPF / TC）。应用深度识别、策略编译与规则推导、时序聚合、历史查询与可视化等高计算量任务由 Controller 集中处理，在赋予网关强大控制力的同时，避免给路由器带来性能负担。

## 流量策略与 QoS

NetQmon 内置声明式流量策略引擎，将上层的应用识别能力与底层的内核级流量控制（eBPF、nftables 与 TC）打通，实现“看得清，管得住”（详见 [流量策略与 QoS 使用指南](traffic-policies.zh-CN.md)）：

- **多维目标匹配**：
  - **客户端**：按标准 **MAC 地址** 精确指定设备（每条策略最多 32 个 MAC；Controller 界面支持按已发现的 IP、主机名或设备名搜索并解析为对应 MAC）。客户端策略与应用策略均至少需要指定一个客户端 MAC，不支持无目标的网关全局限速。
  - **应用与分类**：支持针对已识别的具体应用（如视频流媒体、在线游戏、P2P 下载、网盘等）或应用大类配置规则。
  - **置信度门限**：可自定义应用识别最低置信度（`min_application_confidence`，范围 `0.80`–`1.00`），防止在连接初期的模糊流上误判。

- **丰富的控制动作**：
  - **阻断（Block）**：客户端互联网阻断通过受管 **nftables** 规则表（`inet netqmon_policy`）执行；应用与分类阻断通过 **TC eBPF**（`flow_verdict_map`）对已识别流快速丢弃。如需在重新识别前阻断重连，可显式开启可选的端点缓存（`policy_application_endpoint_cache_enabled`，默认关闭）。
  - **限速整形（Limit）**：支持独立的上行与下行带宽上限（单位 bit/s，范围 `64 kbps`–`1 Gbps`），底层采用 Linux Traffic Control（**HTB + `fq_codel`**，以及可选的 **IFB** 重定向）。标准（`Legacy`）后端支持互联网范围的客户端与应用限速；可选启用的 `Priority` 后端（`netqmon-agent-priority`）进一步支持客户端整机总带宽上限（`scope: "agent"`）。
  - **放行与优先级（Allow & Priority）**：支持显式应用放行规则（`allow`），并可通过优先级权重（`0`–`1000`，数值越小优先级越高）让精细化规则覆盖更宽泛的应用阻断。

- **计划调度与生效时间**：
  - 支持绑定时区的时间窗口计划（Schedule），可灵活设定生效星期（周一至周日）与具体时间段（如工作日 09:00–18:00 限速影音娱乐，深夜阻断网络游戏）。

- **可视化管理与仿真预览**：
  - **双模编辑器与实时校验**：支持可视化表单与标准 YAML 声明式定义双向切换，并提供实时字段与选择器校验。
  - **策略判决预览（仿真评估）**：提供交互式预览工具，针对网关当前已保存且启用的应用策略，输入样本客户端 MAC、应用、分类、置信度与时间点，查看命中判决与生效限速。
  - **4 阶段下发状态机**：端到端追踪策略同步生命周期：`期望（Desired）` → `已发送（Delivered）` → `已确认（Acknowledged）` → `已完整应用（Applied）`，支持降级、部分生效与错误原因透明排查。

- **可靠性与容灾保护**：
  - **接口速率探测与显式覆盖**：自动探测物理接口协商速率（支持 2.5G/10G 等多千兆速率），也可通过 `policy_interface_capacity_bps` 为多端口网桥或 Wi-Fi VAP 显式声明链路容量。
  - **能力协商与非破坏回退**：Agent 自动探测内核能力、qdisc 归属与卸载状态，不满足条件时优雅降级或回滚，保护路由器原有规则。
  - **本地紧急解锁指令**：如遇误配导致网络异常，可在 OpenWrt 终端执行 `netqmon-agent policies unlock`（或在 LuCI 状态页点击 **紧急解锁策略**）立即禁用并清理 NetQmon 策略规则与 qdisc 队列，后续可使用 `netqmon-agent policies resume` 恢复。

## 网络质量

网络质量（Beta）是独立的本地观测通道，不改变现有流量统计与策略执行；质量功能失败不会阻塞转发或策略。

- **基础被动观测** 在受支持的 Linux Agent 上默认开启（网络质量启用时）。它汇总 TCP 握手行为（SYN 重试、重置、未完成握手）、DNS 延迟/rcode、接口健康和观测覆盖率，不发送探测流量。
- **主动探测**（ICMP、TCP 连接、DNS、HTTPS）默认关闭，必须按网关逐个启用并显式确认每个目标。控制台预设（包括上游网关与系统 DNS 的动态 `.invalid` 占位符）只添加草稿，确认并保存且网关回执生效前不会发起探测；解析出的地址仍受本地 allowlist/denylist 等策略约束。探测有限速、不携带用户数据，也不保存载荷。详见 [网络质量使用指南](network-quality.zh-CN.md)。
- **Pro 深度分析**（客户端/应用明细、重传估计与拥塞事件）需要有效的 Pro 授权；Pro 不可用或未启用时回退到基础能力，绝不禁用流量或策略。深度分析在本地 Collector 上完成，Agent 从不访问分类器。
- **本地数据与存储** 使用 Controller 上独立的 `quality.sqlite3`（`local` 与 `clickhouse` 后端均相同），具有有界保留期和压力策略；写入通过单一写入者串行化，API 读取使用独立只读连接。在线一致性备份使用 `netqmon-collector quality-backup SOURCE DESTINATION`（不提供 HTTP 备份端点）。质量观测与派生数据不会上传到任何云端端点。配置、API、故障排查、备份/恢复与回退见 [网络质量使用指南](network-quality.zh-CN.md)；架构说明见 [design notes](design/network-quality-v1.2.2.md)；英文协议与运维细节见 [Network quality operations](network-quality.md)。

## 快速开始

### Controller

```bash
git clone https://github.com/jarvis2f/netqmon.git
cd netqmon
docker compose up -d
```

1. Controller 健康检查通过后，在浏览器访问 `http://localhost:3000`，按照引导完成管理员初始化设置。
2. 登录后前往 **「设置」** 页面，点击执行 **「更新地理位置与 ASN 数据库」**，以启用目标国家/地区与 ASN 归属分析。
3. 确认你在 `docker-compose.yml`（或环境变量）中配置的接入令牌（**Enrollment Token**），后续配置 OpenWrt Agent 接入时将用到此令牌。

默认使用本地 Journal/Parquet 流量存储 作为存储后端。在需要更高写入吞吐或更长数据保留期时，可以启用 ClickHouse。详细环境变量、端口与存储配置见 [Controller 配置与端口说明](controller-configuration.zh-CN.md)。

### OpenWrt Agent

NetQmon 目前优先支持运行在 **x86_64** 和 **aarch64** 架构上的 **OpenWrt 24.10+**。推荐 Linux **6.6+** 内核；在满足对应 eBPF/TC 能力时，**5.15+** 内核也可能可用。平台支持详情见 [平台支持矩阵](platform-support-matrix.md)。

先安装所需的内核模块：

```sh
opkg update
opkg install kmod-sched-core kmod-sched-bpf
```

随后从 Release 安装对应架构的 NetQmon Agent；如需要，也可以同时安装 LuCI 应用。配置 Controller 地址后，可使用下面的命令检查运行环境：

```sh
netqmon-agent doctor
```

在网关本地查看策略生效状态或执行紧急避险：

```sh
netqmon-agent policies status
netqmon-agent policies unlock   # 紧急避险：立即清空所有 NetQmon 策略规则与 qdisc 队列
netqmon-agent policies resume   # 恢复策略执行
```

完整命令行选项、策略管理、诊断工具、UCI 配置与环境变量说明见 [Agent 命令与配置参考](agent-cli-reference.zh-CN.md)。

## Community 与 Pro

Community 和 Pro 使用同一套 NetQmon 监控能力、策略框架与管理界面，两者的区别主要在于流量识别规则数据。

| 版本 | 规则数据 |
| --- | --- |
| **Community** | 面向常见应用和服务的社区规则数据集。 |
| **Pro** | 通过 NetQmon Cloud 提供规模更大、持续维护的规则数据集，以覆盖更多应用和组织。 |

Pro 扩展的是识别覆盖率，并解锁深度网络质量分析；它不会替换基础监控或策略能力。Pro 质量功能与回退行为见 [网络质量使用指南](network-quality.zh-CN.md)。

更多信息见 [netqmon.com](https://netqmon.com)。

## 隐私

NetQmon 的目标是网络可观测与受控治理，而不是内容审查。协议识别在必要时可能读取连接开始阶段少量且受限的数据样本，但不会解密 TLS。

网络质量为纯本地功能：被动观测只使用头部/流元数据与时间信息，不保留报文载荷；主动探测需逐目标显式开启、有限速且不携带用户数据；质量数据、覆盖情况和派生结果不会上传到云端端点。深度分析在本地 Collector 上完成，Agent 不会调用分类器。

标准部署方式下，Controller 与流量数据库运行在你自己管理的设备或服务器上。

具体实现与采样限制见 [Agent 采样选项](agent-cli-reference.zh-CN.md) 与 [网络质量使用指南](network-quality.zh-CN.md)。

## 项目结构

```text
bpf/                         TC eBPF 数据面与线速策略执行 Map
crates/agent/                OpenWrt userspace Agent（遥测采集与策略执行器）
crates/collector/            数据接收、DPI、策略引擎、实时与查询管线
crates/classifier-client/    分类客户端
crates/classifier-manager/   规则生命周期与更新
crates/storage/              Journal + Parquet / ClickHouse 存储
apps/controller-ui/          Vite Controller UI 与策略管理控制台
packaging/openwrt/           OpenWrt 软件包与 LuCI 应用
deploy/docker/               Controller 容器构建
docs/                        架构、部署、CLI 与协议文档
```

## 开发

后端：

```bash
cargo test --workspace
```

Controller UI：

```bash
pnpm install
pnpm lint
pnpm typecheck
pnpm build
pnpm e2e
```

## License

NetQmon 使用 [Apache License 2.0](../LICENSE)。

---

<p align="center">
  <a href="https://demo.netqmon.com">在线 Demo</a>
  ·
  <a href="https://netqmon.com">网站</a>
  ·
  <a href="https://github.com/jarvis2f/netqmon/releases">Releases</a>
</p>

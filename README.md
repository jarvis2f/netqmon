<p align="center">
  Network visibility and traffic policy engine for OpenWrt — from clients and applications to flows, destinations, and traffic control.
</p>

<p align="center">
  <strong>English</strong> · <a href="docs/README.zh-CN.md">简体中文</a> · <a href="docs/README.ru.md">Русский</a> · <a href="docs/README.fr.md">Français</a> · <a href="docs/README.de.md">Deutsch</a> · <a href="docs/README.ja.md">日本語</a> · <a href="docs/README.ko.md">한국어</a>
</p>

<p align="center">
  <a href="https://demo.netqmon.com" target="_blank"><img src="https://img.shields.io/badge/Live%20Demo-demo.netqmon.com-10B981?style=flat-square&logo=googlechrome&logoColor=white" alt="Live Demo"></a>
  <img src="https://img.shields.io/badge/OpenWrt-24.10%2B-00B5E2?style=flat-square&logo=openwrt&logoColor=white" alt="OpenWrt 24.10+">
  <img src="https://img.shields.io/badge/Rust-eBPF-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust + eBPF">
  <img src="https://img.shields.io/badge/Controller-Docker-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker">
  <img src="https://img.shields.io/badge/License-Apache--2.0-555555?style=flat-square" alt="Apache-2.0">
</p>

<p align="center">
  <img src="apps/controller-ui/public/netqmon-cloud-banner-1920*400.png" width="100%" alt="NetQmon Cloud">
</p>

NetQmon is a self-hosted network observability and traffic policy platform built for OpenWrt. It gives you complete visibility into what is using your network, where traffic is going, and how that activity changes over time — while providing granular, application-aware traffic control and bandwidth shaping directly on the gateway.

A lightweight Agent runs on the gateway, leveraging TC eBPF for zero-overhead flow telemetry and wire-speed policy enforcement. The Controller handles high-performance storage, classification, real-time analytics, visual policy management, and simulation.

> NetQmon combines **deep network observability** with **application-aware traffic policies** (rate limiting, blocking, and scheduling via eBPF & TC). It brings actionable traffic governance to home and edge networks alongside your existing firewall without turning your router into a heavy analytics appliance.

## Screenshots

<p align="center">
  <img src="docs/netqmon-controller-screenshot-01.png" width="49%" alt="NetQmon Controller Overview">
  <img src="docs/netqmon-controller-screenshot-02.png" width="49%" alt="NetQmon Controller Clients">
  <img src="docs/netqmon-controller-screenshot-03.png" width="49%" alt="NetQmon Controller Applications">
  <img src="docs/netqmon-controller-screenshot-04.png" width="49%" alt="NetQmon Controller Destinations">
  <img src="docs/netqmon-controller-screenshot-05.png" width="49%" alt="NetQmon Controller Traffic Policies">
</p>

## Highlights

|                            |                                                                                                                      |
|----------------------------|----------------------------------------------------------------------------------------------------------------------|
| **Clients**                | Realtime upload/download, traffic history, IP/MAC/hostname correlation, and device identity signals.                 |
| **Applications**           | Classify traffic by organization, application, category, domain, protocol, IP/ASN metadata, and bounded DPI signals. |
| **Traffic Policies**       | Application- and client-aware policy engine: blocking, upload/download bandwidth shaping (TC/eBPF), and schedules.   |
| **Flows**                  | Explore IPv4/IPv6 flows with source, destination, protocol, ports, bytes, and classification context.                |
| **Destinations**           | Understand where traffic goes with domain, country/region, ASN/ISP, and geographic views.                            |
| **Network Quality**        | Local-only passive DNS/TCP/interface health, opt-in active probes, and Pro-gated deep congestion analysis.           |
| **Realtime + history**     | Follow current activity and query historical ranges from the same interface.                                         |
| **Simulation & Tracking**  | Real-time policy validation, saved-policy verdict preview against sample traffic, and 4-stage synchronization tracking. |
| **OpenWrt-native**         | TC eBPF data plane, native `procd` service, UCI configuration, emergency CLI controls, and optional LuCI app.        |
| **Self-hosted Controller** | Docker deployment with local journal/Parquet traffic storage and optional ClickHouse for larger datasets.                                |

## How it works

```mermaid
flowchart LR
  subgraph Gateway["OpenWrt Gateway"]
    direction TB
    BPF["TC eBPF (Flow Telemetry & Fast Drop)"]
    TC["Linux TC / Qdisc (Bandwidth Shaping)"]
    Agent["NetQmon Agent"]
    BPF <--> Agent
    Agent --> TC
  end

  Agent -->|" Flow / DNS / Device Telemetry "| Collector["Collector & Policy Engine"]
  Collector -->|" Policy Push (WebSocket) "| Agent
  Collector --> Classifier["Classifier"]
  Collector --> Storage[("Journal + Parquet / ClickHouse")]
  Collector <--> UI["Vite Web UI (Dashboard & Policies)"]
  Cloud["NetQmon Cloud (Rule & update services)"] -. " optional " .-> Classifier
```

The Agent stays focused on capture, lightweight enrichment, and kernel-level policy enforcement. Heavy computational work — application classification, policy compilation and evaluation, aggregation, historical queries, and visualization — belongs on the Controller.

## Traffic Policies & QoS

NetQmon includes a declarative traffic policy engine that bridges high-level application classification with kernel-level traffic control (see the [Traffic Policies & QoS Guide](docs/traffic-policies.md)):

- **Targeted Selection**:
  - **Clients**: Apply rules to specific devices by canonical **MAC address** (up to 32 MACs per policy; the Controller UI lets you search by discovered IP, hostname, or device name and resolves them to MAC addresses). Every client and application policy requires at least one client MAC selector.
  - **Applications & Categories**: Target identified services (e.g., video streaming, gaming, P2P/downloads, social media) or entire application categories.
  - **Confidence Threshold**: Set a minimum application identification confidence (`min_application_confidence`, `0.80`–`1.00`) to prevent false positives on early or ambiguous flows.

- **Granular Actions**:
  - **Block**: Client Internet blocking is enforced via managed **nftables** rules (`inet netqmon_policy`), while application and category blocking drops identified flows in **TC eBPF** (`flow_verdict_map`). Optional endpoint caching (`policy_application_endpoint_cache_enabled`, off by default) can also block reconnects before re-identification.
  - **Limit (Traffic Shaping)**: Independent upload and download bandwidth caps (in bit/s, `64 kbps`–`1 Gbps`) implemented through Linux Traffic Control (**HTB + `fq_codel`**, with optional **IFB** redirection). The standard (`Legacy`) backend shapes Internet-scoped client and application traffic; the opt-in `Priority` backend (`netqmon-agent-priority`) adds whole-client total bandwidth caps (`scope: "agent"`).
  - **Allow & Priority**: Add explicit application `allow` rules and assign policy priorities (`0`–`1000`, lower number wins) to override broader application blocks.

- **Time Windows & Scheduling**:
  - Define timezone-aware schedules with recurring active windows (e.g., limit streaming bandwidth during work hours 09:00–18:00, block gaming on school nights).

- **Visual Management & Simulation**:
  - **Dual Editor & Validation**: Switch between the visual form editor and the YAML specification editor with real-time schema and selector validation.
  - **Policy Verdict Preview**: Interactive simulator to evaluate a gateway's saved enabled application policies against a sample client MAC, application, category, confidence, and timestamp.
  - **4-Stage Deployment Tracking**: Full visibility into the sync lifecycle: `Desired` (Controller) → `Delivered` (WebSocket) → `Acknowledged` (Agent received) → `Applied` (Active on kernel/interfaces), with transparent reporting of degraded or unsupported states.

- **Reliability & Fail-Safe Protection**:
  - **Hardware & Link Probing**: Automatically detects physical interface link speeds (including multi-gigabit links) or accepts explicit `policy_interface_capacity_bps` overrides for multi-port bridges and Wi-Fi VAPs.
  - **Zero-Disruption Fallback**: Non-disruptive rollbacks, qdisc ownership checks, and capability checks protect existing router rules and prevent partial breakage.
  - **Local Emergency Unlock**: If a misconfiguration occurs, run `netqmon-agent policies unlock` on the router CLI (or click **Emergency Unlock** in LuCI) to immediately disable and remove NetQmon policy rules and qdiscs without needing Controller connectivity.

## Network Quality

Network quality (Beta) is a separate, local-only observation stream that complements traffic accounting and policy enforcement. It does not change existing traffic or policy contracts, and quality failures never block forwarding or enforcement.

- **Basic passive observation** is on by default for supported Linux agents when quality is enabled. It summarizes TCP handshake behavior (SYN retries, resets, incomplete handshakes), DNS latency/rcode, interface health and observation coverage without sending probe traffic.
- **Active probes** (ICMP, TCP connect, DNS, HTTPS) are off until an operator enables and explicitly confirms each target per gateway. The Controller presets include dynamic `.invalid` placeholders for the default-route upstream gateway and the router's `/etc/resolv.conf` nameserver; like all presets they do not start traffic until confirmed, and resolved addresses remain subject to local allowlist/denylist limits. Probes are rate-limited, send no user data and keep no payloads. See [Network quality operations](docs/network-quality.md#active-probing-consent-and-privacy).
- **Pro deep analysis** (client/application detail, retransmission estimates and congestion events) requires an active Pro license. If Pro is unavailable or disabled, quality falls back to the basic tier; the Agent never accesses the classifier. Deep analysis runs locally on the Collector.
- **Local data and storage** use an independent `quality.sqlite3` on the Controller (local and ClickHouse deployments alike) with bounded retention and pressure behavior; writes serialize through one service while API reads use independent read-only connections. Consistent online backups use `netqmon-collector quality-backup SOURCE DESTINATION` (no HTTP endpoint). Quality observations and derived data are not uploaded to any cloud endpoint. See [Network quality operations](docs/network-quality.md) for configuration, API, troubleshooting, backup/restore and rollback, and the [design notes](docs/design/network-quality-v1.2.2.md).

## Quick start

### Controller

```bash
git clone https://github.com/jarvis2f/netqmon.git
cd netqmon
docker compose up -d
```

1. Open `http://localhost:3000` after the Controller becomes healthy to complete the initial administrator setup.
2. Navigate to **Settings** and click **Update GeoIP & ASN Database** to enable geographic location and ASN enrichment for destination traffic.
3. Note or configure the **Enrollment Token** (default or via environment variable) to authenticate your OpenWrt Agent.

The default local backend stores control-plane records in SQLite and traffic in a journal and Parquet files. ClickHouse can be enabled when you need higher ingest volume or longer retention.
See [Controller Configuration](docs/controller-configuration.md) for environment variables, ports, and storage options.

### OpenWrt Agent

NetQmon currently targets **OpenWrt 24.10+** on **x86_64** and **aarch64**. Linux **6.6+** is recommended; kernels **5.15+** may work when the required eBPF/TC
capabilities are available. See the [Platform Support Matrix](docs/platform-support-matrix.md) for details.

Install the required kernel modules first:

```sh
opkg update
opkg install kmod-sched-core kmod-sched-bpf
```

Then install the NetQmon Agent package and, if wanted, the LuCI app from a release. Configure the Controller address and verify the router with:

```sh
netqmon-agent doctor
```

Check policy synchronization status or manage emergency unlock directly on the router:

```sh
netqmon-agent policies status
netqmon-agent policies unlock   # Instantly remove all NetQmon policy rules and qdiscs
netqmon-agent policies resume   # Restore policy enforcement
```

See [Agent CLI Reference](docs/agent-cli-reference.md) for command-line options, policy management, diagnostics, UCI configuration, and environment variables.

## Community and Pro

NetQmon Community and Pro use the same monitoring engine, policy framework, and web interface. The difference is the classification data available to them.

| Edition       | Classification data                                                                                                          |
|---------------|------------------------------------------------------------------------------------------------------------------------------|
| **Community** | Community rule dataset suitable for common applications and services.                                                        |
| **Pro**       | A larger, continuously maintained dataset delivered through NetQmon Cloud for broader application and organization coverage. |

Pro extends recognition coverage and unlocks deep network-quality analysis. It does not unlock a different capture engine or replace the basic monitoring and policy features available in Community; Pro quality features and fallback behavior are described in [Network quality operations](docs/network-quality.md).

More information is available at [netqmon.com](https://netqmon.com).

## Privacy

NetQmon is designed for traffic metadata and network observability, not content inspection. Protocol identification may use small, bounded samples from the
beginning of a flow when needed. NetQmon does not decrypt TLS.

Network quality is local-only: passive observations use header/flow-derived metadata and timing without retaining packet payloads; active probes are explicit per-target opt-in, rate-limited and send no user data; quality data, coverage and derived results are not uploaded to a cloud endpoint. Quality deep analysis runs locally on the Collector; the Agent does not invoke the classifier.

The standard deployment keeps the Controller and traffic database on infrastructure you operate.

See [agent sampling options](docs/agent-cli-reference.md) and [network quality operations](docs/network-quality.md) for implementation details, probe limits, consent and privacy.

## Project layout

```text
bpf/                         TC eBPF data plane & fast-path policy enforcement maps
crates/agent/                OpenWrt userspace Agent (telemetry & policy executor)
crates/collector/            Ingestion, DPI, policy engine, realtime and query pipeline
crates/classifier-client/    Classification client
crates/classifier-manager/   Rule lifecycle and updates
crates/storage/              Journal + Parquet / ClickHouse storage
apps/controller-ui/          Vite Controller UI & Policy dashboard
packaging/openwrt/           OpenWrt packages and LuCI app
deploy/docker/               Controller container build
docs/                        Architecture, deployment, CLI and protocol docs
```

## Development

Backend:

```bash
cargo test --workspace
```

Controller UI:

```bash
pnpm install
pnpm lint
pnpm typecheck
pnpm build
pnpm e2e
```

## License

NetQmon is licensed under the [Apache License 2.0](LICENSE).

---

<p align="center">
  <a href="https://demo.netqmon.com">Live Demo</a>
  ·
  <a href="https://netqmon.com">Website</a>
  ·
  <a href="https://github.com/jarvis2f/netqmon/releases">Releases</a>
</p>

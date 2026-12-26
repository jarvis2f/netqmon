<p align="center">
  OpenWrt용 네트워크 가시성 및 트래픽 정책 엔진 — 클라이언트와 애플리케이션부터 플로우, 목적지, 트래픽 제어까지.
</p>

<p align="center">
  <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.ru.md">Русский</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <strong>한국어</strong>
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

NetQmon은 OpenWrt를 위해 구축된 셀프 호스팅 네트워크 가시성 및 트래픽 정책 플랫폼입니다. 네트워크를 누가 사용하고 있는지, 트래픽이 어디로 향하는지, 그리고 이러한 활동이 시간에 따라 어떻게 변하는지를 완벽하게 파악할 수 있으며, 게이트웨이에서 직접 세밀한 애플리케이션 기반 트래픽 제어와 대역폭 셰이핑을 제공합니다.

가벼운 Agent가 게이트웨이에서 실행되며, TC eBPF를 활용해 오버헤드가 거의 없는 플로우 텔레메트리와 회선 속도(wire-speed)의 정책 적용을 수행합니다. Controller는 고성능 스토리지, 분류, 실시간 분석, 시각적 정책 관리 및 시뮬레이션을 담당합니다.

> NetQmon은 **심층 네트워크 가시성**과 **애플리케이션 인식 트래픽 정책**(eBPF 및 TC 기반 속도 제한, 차단, 스케줄링)을 결합합니다. 라우터를 무거운 분석 장비로 만들지 않으면서도 기존 방화벽과 함께 가정 및 엣지 네트워크에 실용적인 트래픽 거버넌스를 제공합니다.

## 스크린샷

<p align="center">
  <img src="./netqmon-controller-screenshot-01.png" width="49%" alt="NetQmon Controller Overview">
  <img src="./netqmon-controller-screenshot-02.png" width="49%" alt="NetQmon Controller Clients">
  <img src="./netqmon-controller-screenshot-03.png" width="49%" alt="NetQmon Controller Applications">
  <img src="./netqmon-controller-screenshot-04.png" width="49%" alt="NetQmon Controller Destinations">
  <img src="./netqmon-controller-screenshot-05.png" width="49%" alt="NetQmon Controller Traffic Policies">
</p>

## 주요 기능

| | |
|---|---|
| **클라이언트** | 실시간 업로드/다운로드, 트래픽 기록, IP/MAC/호스트명 상관관계 분석 및 기기 식별 신호. |
| **애플리케이션** | 조직, 애플리케이션, 카테고리, 도메인, 프로토콜, IP/ASN 메타데이터 및 제한된 DPI 신호 기반 트래픽 분류. |
| **트래픽 정책** | 애플리케이션 및 클라이언트 인식 정책 엔진: 차단, 업로드/다운로드 대역폭 셰이핑(TC/eBPF) 및 스케줄링. |
| **플로우 (Flows)** | 출발지, 목적지, 프로토콜, 포트, 바이트 수 및 분류 컨텍스트를 포함한 IPv4/IPv6 플로우 탐색. |
| **목적지 (Destinations)** | 도메인, 국가/지역, ASN/ISP 및 지리적 뷰를 통해 트래픽의 이동 경로 파악. |
| **네트워크 품질** | 로컬 전용 패시브 DNS/TCP/인터페이스 상태 관찰, 옵트인 방식의 액티브 프로브 및 Pro 전용 심층 혼잡 분석. |
| **실시간 + 기록** | 동일한 인터페이스에서 현재 활동을 추적하고 과거 기간의 데이터를 조회. |
| **시뮬레이션 및 추적** | 배포 전 샘플 트래픽에 대한 정책 드라이런 평가 및 실시간 4단계 동기화 상태 추적. |
| **OpenWrt 네이티브** | TC eBPF 데이터 플레인, 네이티브 `procd` 서비스, UCI 설정, 긴급 CLI 제어 및 선택적 LuCI 앱. |
| **셀프 호스팅 Controller** | Docker 배포, 로컬 Journal/Parquet 트래픽 저장소 및 대규모 데이터셋을 위한 선택적 ClickHouse 지원. |

## 동작 방식

```mermaid
flowchart LR
  subgraph Gateway["OpenWrt Gateway"]
    direction TB
    BPF["TC eBPF (플로우 텔레메트리 및 고속 차단)"]
    TC["Linux TC / Qdisc (대역폭 셰이핑)"]
    Agent["NetQmon Agent"]
    BPF <--> Agent
    Agent --> TC
  end

  Agent -->|" 플로우 / DNS / 기기 텔레메트리 "| Collector["Collector 및 정책 엔진"]
  Collector -->|" 정책 푸시 (WebSocket) "| Agent
  Collector --> Classifier["Classifier"]
  Collector --> Storage[("Journal + Parquet / ClickHouse")]
  Collector <--> UI["Vite Web UI (대시보드 및 정책)"]
  Cloud["NetQmon Cloud (규칙 및 업데이트 서비스)"] -. " 선택 사항 " .-> Classifier
```

Agent는 패킷 캡처, 경량 보강 및 커널 수준 정책 적용에 집중합니다. 애플리케이션 분류, 정책 컴파일 및 평가, 집계, 이력 조회, 시각화와 같은 무거운 연산 작업은 Controller가 담당합니다.

## 트래픽 정책 및 QoS

NetQmon은 상위 수준의 애플리케이션 분류와 커널 수준의 트래픽 제어를 연결하는 선언형 트래픽 정책 엔진을 제공합니다:

- **정밀한 대상 지정**:
  - **클라이언트**: MAC 주소, IP 또는 호스트명으로 특정 기기에 규칙을 적용하거나 게이트웨이 전체에 전역 제한을 설정할 수 있습니다.
  - **애플리케이션 및 카테고리**: 식별된 서비스(예: 동영상 스트리밍, 게임, P2P/다운로드, 소셜 미디어) 또는 전체 애플리케이션 카테고리를 대상으로 지정합니다.
  - **신뢰도 임계값**: 최소 애플리케이션 식별 신뢰도(`min_application_confidence`)를 설정해 초기 또는 모호한 플로우에서의 오탐을 방지합니다.

- **세분화된 제어 동작**:
  - **Block (차단)**: TC eBPF 맵(`flow_verdict_map` 및 DNS 리스 상관관계가 적용된 동적 `endpoint_blocks`)을 통한 고속 패킷 드롭. 최소한의 게이트웨이 CPU 사용량으로 불필요한 트래픽을 회선 속도로 차단합니다.
  - **Limit (트래픽 셰이핑)**: Linux Traffic Control(`tc` / HTB / CAKE / FQ-CoDel / IFB)을 통해 독립적인 업로드 및 다운로드 대역폭 상한(bps/Mbps)을 적용합니다. 클라이언트별 총 대역폭 제한과 애플리케이션별 세밀한 셰이핑을 모두 지원합니다.
  - **Allow / Priority (허용 / 우선순위)**: 핵심 트래픽을 화이트리스트에 등록하거나 정책 우선순위(0–1000)를 지정해 광범위한 제한 규칙보다 우선 적용합니다.

- **시간대 및 스케줄링**:
  - 시간대를 인식하는 반복 활성 창을 정의할 수 있습니다(예: 근무 시간 09:00–18:00 동안 스트리밍 대역폭 제한, 평일 밤 게임 차단).

- **시각적 관리 및 시뮬레이션**:
  - **듀얼 에디터**: 직관적인 시각적 폼 에디터와 실시간 유효성 검사를 지원하는 선언형 YAML 에디터 간을 매끄럽게 전환할 수 있습니다.
  - **정책 판정 미리보기**: 네트워크에 변경 사항을 적용하기 전에 샘플 클라이언트 MAC, 애플리케이션, 카테고리에 대해 정책이 어떻게 평가되는지 대화형 드라이런 시뮬레이터로 검증할 수 있습니다.
  - **4단계 배포 추적**: `Desired`(Controller) → `Delivered`(WebSocket) → `Acknowledged`(Agent 수신) → `Applied`(커널/인터페이스 적용)로 이어지는 전체 동기화 수명 주기를 추적하며, 성능 저하(degraded)나 미지원 상태도 투명하게 보고합니다.

- **안정성 및 페일세이프 보호**:
  - **하드웨어 및 링크 프로빙**: 물리 인터페이스 속도(멀티 기가비트 링크 포함)를 자동으로 협상하거나 인터페이스 용량을 명시적으로 재정의할 수 있습니다.
  - **무중단 폴백**: 비파괴적 롤백과 기능 점검을 통해 라우터가 멈추는 상황을 방지합니다.
  - **로컬 긴급 잠금 해제**: 잘못된 설정이 발생한 경우 Controller 연결 없이도 라우터 CLI에서 `netqmon-agent policies unlock`을 실행해 활성 정책 규칙과 qdisc를 즉시 제거할 수 있습니다.

## 네트워크 품질

네트워크 품질은 트래픽 집계 및 정책 적용을 보완하는 별도의 로컬 전용 관찰 스트림입니다. 기존 트래픽 또는 정책 계약을 변경하지 않으며, 품질 기능의 오류가 패킷 전달이나 정책 적용을 차단하지 않습니다.

**현재 상태:** 품질 프로토콜, 스토리지, Agent 관찰/프로브, Collector API 및 Controller UI가 이 소스 트리에 포함되어 있으나 검증이 아직 완료되지 않았습니다. 라우터에서의 Linux eBPF/TC 동작, 리소스 예산, 멀티 플랫폼 기능 검증 및 백업/복원 장애 경로에 대한 추가 검증이 필요하므로 프로덕션 준비 완료 상태로 간주하지 마세요.

- **기본 패시브 관찰**은 품질 기능이 활성화된 지원 Linux Agent에서 기본적으로 켜져 있습니다. 프로브 트래픽을 보내지 않고 TCP 핸드셰이크 동작(SYN 재시도, 리셋, 미완료 핸드셰이크), DNS 지연 시간/rcode, 인터페이스 상태 및 관찰 커버리지를 요약합니다.
- **액티브 프로브**(ICMP, TCP 연결, DNS, HTTPS)는 운영자가 게이트웨이별로 각 대상을 활성화하고 명시적으로 확인하기 전까지 꺼져 있습니다. Controller 프리셋에는 기본 경로 상위 게이트웨이와 라우터의 `/etc/resolv.conf` 네임서버를 위한 동적 `.invalid` 플레이스홀더가 포함됩니다. 모든 프리셋과 마찬가지로 확인 전에는 트래픽을 생성하지 않으며, 해석된 주소는 로컬 allowlist/denylist 제한을 따릅니다. 프로브는 속도 제한이 적용되며 사용자 데이터를 전송하거나 페이로드를 저장하지 않습니다. 자세한 내용은 [Network quality operations](network-quality.md#active-probing-consent-and-privacy)를 참고하세요.
- **Pro 심층 분석**(클라이언트/애플리케이션 상세 정보, 재전송 추정 및 혼잡 이벤트)은 활성 Pro 라이선스가 필요합니다. Pro를 사용할 수 없거나 비활성화된 경우 기본 티어로 폴백되며, Agent는 분류기에 접근하지 않습니다. 심층 분석은 Collector에서 로컬로 실행됩니다.
- **로컬 데이터 및 스토리지**는 Controller의 독립적인 `quality.sqlite3`(로컬 및 ClickHouse 배포 모두 동일)를 사용하며 제한된 보존 기간과 부하 제어 동작을 갖습니다. 쓰기는 단일 서비스를 통해 직렬화되고 API 읽기는 독립적인 읽기 전용 연결을 사용합니다. 일관된 온라인 백업은 `netqmon-collector quality-backup SOURCE DESTINATION`을 사용합니다(HTTP 엔드포인트 없음). 품질 관찰 데이터와 파생 데이터는 어떤 클라우드 엔드포인트로도 업로드되지 않습니다. 설정, API, 문제 해결, 백업/복원 및 롤백은 [Network quality operations](network-quality.md)를, 설계 세부 사항은 [design notes](design/network-quality-v1.2.2.md)를 참고하세요.

## 빠른 시작

### Controller

```bash
git clone https://github.com/jarvis2f/netqmon.git
cd netqmon
docker compose up -d
```

1. Controller가 healthy 상태가 되면 `http://localhost:3000`에 접속해 초기 관리자 설정을 완료합니다.
2. **Settings**로 이동해 **Update GeoIP & ASN Database**를 클릭하여 목적지 트래픽에 대한 지리적 위치 및 ASN 보강을 활성화합니다.
3. OpenWrt Agent 인증에 사용할 **Enrollment Token**(기본값 또는 환경 변수로 지정)을 확인하거나 설정합니다.

기본 로컬 백엔드는 컨트롤 플레인 레코드를 SQLite에, 트래픽을 저널 및 Parquet 파일에 저장합니다. 더 높은 수집량이나 장기 보관이 필요하면 ClickHouse를 활성화할 수 있습니다.
환경 변수, 포트 및 스토리지 옵션은 [Controller Configuration](controller-configuration.md)을 참고하세요.

### OpenWrt Agent

NetQmon은 현재 **x86_64** 및 **aarch64** 아키텍처의 **OpenWrt 24.10+**를 대상으로 합니다. Linux **6.6+**를 권장하며, 필요한 eBPF/TC 기능을 갖춘 경우 **5.15+** 커널에서도 동작할 수 있습니다. 자세한 내용은 [Platform Support Matrix](platform-support-matrix.md)를 참고하세요.

먼저 필요한 커널 모듈을 설치합니다:

```sh
opkg update
opkg install kmod-sched-core kmod-sched-bpf
```

그런 다음 릴리스에서 NetQmon Agent 패키지와 필요시 LuCI 앱을 설치합니다. Controller 주소를 설정한 뒤 다음 명령으로 라우터 상태를 확인하세요:

```sh
netqmon-agent doctor
```

라우터에서 직접 정책 동기화 상태를 확인하거나 긴급 잠금 해제를 실행할 수 있습니다:

```sh
netqmon-agent policies status
netqmon-agent policies unlock   # 모든 NetQmon 정책 규칙과 qdisc 즉시 제거
netqmon-agent policies resume   # 정책 적용 재개
```

명령줄 옵션, 정책 관리, 진단, UCI 설정 및 환경 변수는 [Agent CLI Reference](agent-cli-reference.md)를 참고하세요.

## Community 및 Pro

NetQmon Community와 Pro는 동일한 모니터링 엔진, 정책 프레임워크 및 웹 인터페이스를 사용합니다. 차이는 제공되는 분류 데이터에 있습니다.

| 에디션 | 분류 데이터 |
|---|---|
| **Community** | 일반적인 애플리케이션 및 서비스에 적합한 커뮤니티 규칙 데이터셋. |
| **Pro** | 더 넓은 범위의 애플리케이션과 조직을 포괄하기 위해 NetQmon Cloud를 통해 지속적으로 유지·업데이트되는 대규모 데이터셋. |

Pro는 식별 커버리지를 확장하고 심층 네트워크 품질 분석 기능을 잠금 해제합니다. 별도의 캡처 엔진을 해제하거나 Community에서 제공하는 기본 모니터링 및 정책 기능을 대체하지 않습니다. Pro 품질 기능과 폴백 동작은 [Network quality operations](network-quality.md)에서 확인할 수 있습니다.

자세한 정보는 [netqmon.com](https://netqmon.com)에서 확인하세요.

## 개인정보 보호

NetQmon은 콘텐츠 검사가 아닌 트래픽 메타데이터와 네트워크 가시성을 위해 설계되었습니다. 프로토콜 식별을 위해 필요한 경우 플로우 시작 부분의 작고 제한된 샘플을 사용할 수 있으며, TLS를 복호화하지 않습니다.

네트워크 품질은 로컬 전용으로 동작합니다: 패시브 관찰은 패킷 페이로드를 보관하지 않고 헤더/플로우 기반 메타데이터와 타이밍 정보만 사용합니다. 액티브 프로브는 대상별 명시적 옵트인과 속도 제한이 적용되며 사용자 데이터를 전송하지 않습니다. 품질 데이터, 커버리지 및 파생 결과는 클라우드 엔드포인트로 업로드되지 않습니다. 심층 품질 분석은 Collector에서 로컬로 실행되며 Agent는 분류기를 호출하지 않습니다.

표준 배포에서는 Controller와 트래픽 데이터베이스가 사용자가 직접 운영하는 인프라에 유지됩니다.

구현 세부 사항, 프로브 제한, 동의 및 개인정보 보호에 대해서는 [agent sampling options](agent-cli-reference.md) 및 [network quality operations](network-quality.md)를 참고하세요.

## 프로젝트 구조

```text
bpf/                         TC eBPF 데이터 플레인 및 고속 정책 적용 맵
crates/agent/                OpenWrt 사용자 공간 Agent (텔레메트리 및 정책 실행기)
crates/collector/            수집, DPI, 정책 엔진, 실시간 및 쿼리 파이프라인
crates/classifier-client/    분류 클라이언트
crates/classifier-manager/   규칙 수명 주기 및 업데이트
crates/storage/              Journal + Parquet / ClickHouse 스토리지
apps/controller-ui/          Vite Controller UI 및 정책 대시보드
packaging/openwrt/           OpenWrt 패키지 및 LuCI 앱
deploy/docker/               Controller 컨테이너 빌드
docs/                        아키텍처, 배포, CLI 및 프로토콜 문서
```

## 개발

백엔드:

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

## 라이선스

NetQmon은 [Apache License 2.0](../LICENSE)에 따라 라이선스가 부여됩니다.

---

<p align="center">
  <a href="https://demo.netqmon.com">라이브 데모</a>
  ·
  <a href="https://netqmon.com">웹사이트</a>
  ·
  <a href="https://github.com/jarvis2f/netqmon/releases">릴리스</a>
</p>

<p align="center">
  Netzwerktransparenz und Traffic-Policy-Engine für OpenWrt — von Clients und Anwendungen bis zu Flows, Zielen und Traffic-Kontrolle.
</p>

<p align="center">
  <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.ru.md">Русский</a> · <a href="README.fr.md">Français</a> · <strong>Deutsch</strong> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a>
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

NetQmon ist eine selbst gehostete Plattform für Netzwerk-Observability und Traffic-Policies, die speziell für OpenWrt entwickelt wurde. Sie bietet vollständige Transparenz darüber, wer Ihr Netzwerk nutzt, wohin der Datenverkehr fließt und wie sich diese Aktivität über die Zeit verändert — und ermöglicht gleichzeitig feingranulare, anwendungsbezogene Traffic-Kontrolle und Bandbreiten-Shaping direkt auf dem Gateway.

Ein schlanker Agent läuft auf dem Gateway und nutzt TC eBPF für Flow-Telemetrie ohne spürbaren Overhead sowie Policy-Durchsetzung mit Leitungsgeschwindigkeit. Der Controller übernimmt leistungsstarke Speicherung, Klassifizierung, Echtzeit-Analysen, visuelle Policy-Verwaltung und Simulation.

> NetQmon verbindet **tiefe Netzwerk-Observability** mit **anwendungsbezogenen Traffic-Policies** (Ratenbegrenzung, Blockierung und Zeitpläne via eBPF & TC). Es bringt wirksame Traffic-Governance in Heim- und Edge-Netzwerke neben Ihrer bestehenden Firewall, ohne Ihren Router in eine schwergewichtige Analyse-Appliance zu verwandeln.

## Screenshots

<p align="center">
  <img src="./netqmon-controller-screenshot-01.png" width="49%" alt="NetQmon Controller Overview">
  <img src="./netqmon-controller-screenshot-02.png" width="49%" alt="NetQmon Controller Clients">
  <img src="./netqmon-controller-screenshot-03.png" width="49%" alt="NetQmon Controller Applications">
  <img src="./netqmon-controller-screenshot-04.png" width="49%" alt="NetQmon Controller Destinations">
  <img src="./netqmon-controller-screenshot-05.png" width="49%" alt="NetQmon Controller Traffic Policies">
</p>

## Highlights

|                               |                                                                                                                                      |
|-------------------------------|--------------------------------------------------------------------------------------------------------------------------------------|
| **Clients**                   | Echtzeit-Upload/Download, Traffic-Verlauf, IP/MAC/Hostname-Korrelation und Geräte-Identitätssignale.                                 |
| **Anwendungen**               | Klassifizierung nach Organisation, Anwendung, Kategorie, Domain, Protokoll, IP/ASN-Metadaten und begrenzten DPI-Signalen.            |
| **Traffic-Policies**          | Anwendungs- und Client-bewusste Policy-Engine: Blockieren, Upload/Download-Bandbreiten-Shaping (TC/eBPF) und Zeitpläne.              |
| **Flows**                     | Analyse von IPv4/IPv6-Flows mit Quelle, Ziel, Protokoll, Ports, Bytes und Klassifizierungskontext.                                   |
| **Ziele (Destinations)**      | Verstehen, wohin der Traffic geht, mit Ansichten nach Domain, Land/Region, ASN/ISP und Geografie.                                    |
| **Netzwerkqualität**          | Rein lokale passive DNS/TCP/Interface-Überwachung, aktive Probes per Opt-in und Pro-basierte tiefgehende Überlastungsanalyse.        |
| **Echtzeit + Verlauf**        | Aktuelle Netzwerkaktivität verfolgen und historische Zeiträume in derselben Oberfläche abfragen.                                     |
| **Simulation & Tracking**     | Dry-Run-Bewertung von Policies gegen Beispiel-Traffic vor dem Rollout, mit 4-stufiger Echtzeit-Synchronisationsverfolgung.           |
| **OpenWrt-nativ**             | TC-eBPF-Datenpfad, nativer `procd`-Dienst, UCI-Konfiguration, CLI-Notfallbefehle und optionale LuCI-App.                             |
| **Selbst gehosteter Controller** | Docker-Deployment mit lokalem Journal/Parquet-Traffic-Speicher und optionalem ClickHouse für größere Datenmengen.                 |

## Funktionsweise

```mermaid
flowchart LR
  subgraph Gateway["OpenWrt Gateway"]
    direction TB
    BPF["TC eBPF (Flow-Telemetrie & Fast Drop)"]
    TC["Linux TC / Qdisc (Bandbreiten-Shaping)"]
    Agent["NetQmon Agent"]
    BPF <--> Agent
    Agent --> TC
  end

  Agent -->|" Flow / DNS / Geräte-Telemetrie "| Collector["Collector & Policy-Engine"]
  Collector -->|" Policy-Push (WebSocket) "| Agent
  Collector --> Classifier["Classifier"]
  Collector --> Storage[("Journal + Parquet / ClickHouse")]
  Collector <--> UI["Vite Web UI (Dashboard & Policies)"]
  Cloud["NetQmon Cloud (Regeln & Updates)"] -. " optional " .-> Classifier
```

Der Agent konzentriert sich auf Erfassung, leichtgewichtige Anreicherung und Policy-Durchsetzung auf Kernel-Ebene. Rechenintensive Aufgaben — Anwendungsklassifizierung, Policy-Kompilierung und -Auswertung, Aggregation, historische Abfragen und Visualisierung — liegen beim Controller.

## Traffic-Policies & QoS

NetQmon enthält eine deklarative Traffic-Policy-Engine, die übergeordnete Anwendungsklassifizierung mit Traffic-Kontrolle auf Kernel-Ebene verbindet:

- **Gezielte Auswahl**:
  - **Clients**: Wenden Sie Regeln auf bestimmte Geräte per MAC-Adresse, IP oder Hostname an oder definieren Sie globale Gateway-weite Limits.
  - **Anwendungen & Kategorien**: Adressieren Sie erkannte Dienste (z. B. Video-Streaming, Gaming, P2P/Downloads, soziale Medien) oder ganze Anwendungskategorien.
  - **Konfidenzschwelle**: Legen Sie eine minimale Erkennungskonfidenz (`min_application_confidence`) fest, um Fehlalarme bei frühen oder mehrdeutigen Flows zu vermeiden.

- **Granulare Aktionen**:
  - **Block**: Fast-Path-Paketverwerfung über TC-eBPF-Maps (`flow_verdict_map` und dynamische `endpoint_blocks` mit DNS-Lease-Korrelation). Verwirft unerwünschten Traffic mit Leitungsgeschwindigkeit bei minimaler Gateway-CPU-Last.
  - **Limit (Traffic-Shaping)**: Unabhängige Upload- und Download-Bandbreitenbegrenzungen (in bps/Mbps) über Linux Traffic Control (`tc` / HTB / CAKE / FQ-CoDel / IFB). Unterstützt sowohl Gesamtlimits pro Client als auch feingranulares Shaping pro Anwendung.
  - **Allow / Priority**: Setzen Sie geschäftskritischen Traffic auf die Whitelist oder vergeben Sie Policy-Prioritäten (0–1000), um allgemeinere Einschränkungen zu überschreiben.

- **Zeitfenster & Zeitpläne**:
  - Definieren Sie zeitzonenbewusste Zeitpläne mit wiederkehrenden aktiven Fenstern (z. B. Streaming-Bandbreite während der Arbeitszeit 09:00–18:00 begrenzen, Gaming an Schulabenden blockieren).

- **Visuelle Verwaltung & Simulation**:
  - **Dual-Editor**: Wechseln Sie nahtlos zwischen dem intuitiven visuellen Formulareditor und dem deklarativen YAML-Editor mit Echtzeit-Validierung.
  - **Policy-Verdict-Vorschau**: Interaktiver Dry-Run-Simulator zum Testen und Prüfen, wie Policies eine Beispiel-Client-MAC, Anwendung und Kategorie bewerten, bevor Änderungen im Netzwerk angewendet werden.
  - **4-stufiges Deployment-Tracking**: Volle Transparenz über den Synchronisationszyklus: `Desired` (Controller) → `Delivered` (WebSocket) → `Acknowledged` (vom Agent empfangen) → `Applied` (auf Kernel/Schnittstellen aktiv), mit klarer Meldung von degradierten oder nicht unterstützten Zuständen.

- **Zuverlässigkeit & Fail-Safe-Schutz**:
  - **Hardware- & Link-Erkennung**: Ermittelt automatisch physische Schnittstellengeschwindigkeiten (einschließlich Multi-Gigabit-Links) oder akzeptiert explizite Vorgaben zur Schnittstellenkapazität.
  - **Unterbrechungsfreier Fallback**: Unterbrechungsfreie Rollbacks und Fähigkeitsprüfungen stellen sicher, dass Ihr Router niemals hängt.
  - **Lokales Notfall-Unlock**: Bei einer Fehlkonfiguration führen Sie `netqmon-agent policies unlock` direkt in der Router-CLI aus, um aktive Policy-Regeln und Qdiscs sofort ohne Verbindung zum Controller zu entfernen.

## Netzwerkqualität

Netzwerkqualität ist ein separater, rein lokaler Beobachtungsstrom, der Traffic-Erfassung und Policy-Durchsetzung ergänzt. Bestehende Traffic- oder Policy-Verträge werden nicht verändert, und Fehler in der Qualitätsüberwachung blockieren niemals die Weiterleitung oder Policy-Durchsetzung.

**Aktueller Status:** Qualitätsprotokoll, Speicherung, Agent-Beobachtung/-Probes, Collector-APIs und Controller-UI sind in diesem Quellbaum vorhanden, die Validierung ist jedoch noch unvollständig. Linux-eBPF/TC-Verhalten auf Routern, Ressourcenbudgets, plattformübergreifende Fähigkeitsnachweise sowie Backup-/Restore-Fehlerpfade müssen noch verifiziert werden; betrachten Sie die Funktion nicht als produktionsreif.

- **Grundlegende passive Beobachtung** ist für unterstützte Linux-Agents standardmäßig aktiv, wenn die Netzwerkqualität eingeschaltet ist. Sie fasst TCP-Handshake-Verhalten (SYN-Retries, Resets, unvollständige Handshakes), DNS-Latenz/rcode, Schnittstellenzustand und Beobachtungsabdeckung zusammen, ohne Probe-Traffic zu senden.
- **Aktive Probes** (ICMP, TCP-Connect, DNS, HTTPS) sind deaktiviert, bis ein Betreiber jedes Ziel pro Gateway aktiviert und ausdrücklich bestätigt. Die Controller-Presets enthalten dynamische `.invalid`-Platzhalter für das Upstream-Gateway der Standardroute und den `/etc/resolv.conf`-Nameserver des Routers; wie alle Presets erzeugen sie erst nach Bestätigung Traffic, und aufgelöste Adressen unterliegen weiterhin lokalen Allowlist-/Denylist-Grenzen. Probes sind ratenbegrenzt, senden keine Nutzerdaten und speichern keine Payloads. Siehe [Network quality operations](network-quality.md#active-probing-consent-and-privacy).
- **Pro-Tiefenanalyse** (Client-/Anwendungsdetails, Retransmission-Schätzungen und Überlastungsereignisse) erfordert eine aktive Pro-Lizenz. Ist Pro nicht verfügbar oder deaktiviert, fällt die Qualität auf die Basisstufe zurück; der Agent greift niemals auf den Classifier zu. Die Tiefenanalyse läuft lokal auf dem Collector.
- **Lokale Daten und Speicherung** nutzen eine eigenständige `quality.sqlite3` auf dem Controller (sowohl bei lokalen als auch bei ClickHouse-Deployments) mit begrenzter Aufbewahrung und Laststeuerung; Schreibvorgänge werden über einen Dienst serialisiert, während API-Lesezugriffe unabhängige Nur-Lese-Verbindungen nutzen. Konsistente Online-Backups erfolgen über `netqmon-collector quality-backup SOURCE DESTINATION` (kein HTTP-Endpunkt). Qualitätsbeobachtungen und abgeleitete Daten werden nicht in eine Cloud hochgeladen. Siehe [Network quality operations](network-quality.md) für Konfiguration, API, Fehlerbehebung, Backup/Restore und Rollback sowie die [design notes](design/network-quality-v1.2.2.md).

## Schnellstart

### Controller

```bash
git clone https://github.com/jarvis2f/netqmon.git
cd netqmon
docker compose up -d
```

1. Öffnen Sie `http://localhost:3000`, sobald der Controller den Status „healthy“ erreicht hat, um die anfängliche Administrator-Einrichtung abzuschließen.
2. Navigieren Sie zu **Settings** und klicken Sie auf **Update GeoIP & ASN Database**, um geografische Standort- und ASN-Anreicherung für Ziel-Traffic zu aktivieren.
3. Notieren oder konfigurieren Sie das **Enrollment Token** (Standardwert oder per Umgebungsvariable), um Ihren OpenWrt Agent zu authentifizieren.

Das lokale Standard-Backend speichert Control-Plane-Daten in SQLite und Traffic in einem Journal sowie Parquet-Dateien. ClickHouse kann aktiviert werden, wenn ein höheres Ingest-Volumen oder eine längere Aufbewahrung benötigt wird.
Siehe [Controller Configuration](controller-configuration.md) für Umgebungsvariablen, Ports und Speicheroptionen.

### OpenWrt Agent

NetQmon unterstützt derzeit **OpenWrt 24.10+** auf **x86_64** und **aarch64**. Linux **6.6+** wird empfohlen; Kernel **5.15+** können funktionieren, wenn die erforderlichen eBPF/TC-Funktionen verfügbar sind. Details finden Sie in der [Platform Support Matrix](platform-support-matrix.md).

Installieren Sie zunächst die erforderlichen Kernel-Module:

```sh
opkg update
opkg install kmod-sched-core kmod-sched-bpf
```

Installieren Sie anschließend das NetQmon-Agent-Paket und bei Bedarf die LuCI-App aus einem Release. Konfigurieren Sie die Controller-Adresse und prüfen Sie den Router mit:

```sh
netqmon-agent doctor
```

Prüfen Sie den Status der Policy-Synchronisation oder führen Sie direkt auf dem Router ein Notfall-Unlock aus:

```sh
netqmon-agent policies status
netqmon-agent policies unlock   # Alle NetQmon-Policy-Regeln und Qdiscs sofort entfernen
netqmon-agent policies resume   # Policy-Durchsetzung wiederherstellen
```

Siehe [Agent CLI Reference](agent-cli-reference.md) für Kommandozeilenoptionen, Policy-Verwaltung, Diagnose, UCI-Konfiguration und Umgebungsvariablen.

## Community und Pro

NetQmon Community und Pro nutzen dieselbe Monitoring-Engine, dasselbe Policy-Framework und dieselbe Weboberfläche. Der Unterschied liegt in den verfügbaren Klassifizierungsdaten.

| Edition       | Klassifizierungsdaten                                                                                                                      |
|---------------|--------------------------------------------------------------------------------------------------------------------------------------------|
| **Community** | Community-Regeldatensatz für gängige Anwendungen und Dienste.                                                                              |
| **Pro**       | Ein größerer, kontinuierlich gepflegter Datensatz über NetQmon Cloud für eine breitere Abdeckung von Anwendungen und Organisationen.       |

Pro erweitert die Erkennungsabdeckung und schaltet die tiefgehende Analyse der Netzwerkqualität frei. Es schaltet keine andere Capture-Engine frei und ersetzt nicht die grundlegenden Monitoring- und Policy-Funktionen aus Community; Pro-Qualitätsfunktionen und Fallback-Verhalten sind in [Network quality operations](network-quality.md) beschrieben.

Weitere Informationen finden Sie unter [netqmon.com](https://netqmon.com).

## Datenschutz

NetQmon ist für Traffic-Metadaten und Netzwerk-Observability konzipiert, nicht für Inhaltsinspektion. Für die Protokollerkennung können bei Bedarf kleine, begrenzte Stichproben vom Beginn eines Flows verwendet werden. NetQmon entschlüsselt kein TLS.

Netzwerkqualität arbeitet rein lokal: Passive Beobachtungen verwenden Header-/Flow-Metadaten und Zeitinformationen ohne Paket-Payloads zu speichern; aktive Probes erfordern ein explizites Opt-in pro Ziel, sind ratenbegrenzt und senden keine Nutzerdaten; Qualitätsdaten, Abdeckung und abgeleitete Ergebnisse werden nicht an einen Cloud-Endpunkt hochgeladen. Die Tiefenanalyse läuft lokal auf dem Collector; der Agent ruft den Classifier nicht auf.

Beim Standard-Deployment verbleiben Controller und Traffic-Datenbank auf Ihrer eigenen Infrastruktur.

Siehe [agent sampling options](agent-cli-reference.md) und [network quality operations](network-quality.md) für Implementierungsdetails, Probe-Limits, Einwilligung und Datenschutz.

## Projektstruktur

```text
bpf/                         TC-eBPF-Datenpfad & Fast-Path-Policy-Maps
crates/agent/                OpenWrt-Userspace-Agent (Telemetrie & Policy-Ausführung)
crates/collector/            Ingestion, DPI, Policy-Engine, Echtzeit- & Abfrage-Pipeline
crates/classifier-client/    Klassifizierungs-Client
crates/classifier-manager/   Regel-Lebenszyklus & Updates
crates/storage/              Journal + Parquet / ClickHouse-Speicher
apps/controller-ui/          Vite-Controller-UI & Policy-Dashboard
packaging/openwrt/           OpenWrt-Pakete & LuCI-App
deploy/docker/               Controller-Container-Build
docs/                        Architektur-, Deployment-, CLI- & Protokolldokumentation
```

## Entwicklung

Backend:

```bash
cargo test --workspace
```

Controller-UI:

```bash
pnpm install
pnpm lint
pnpm typecheck
pnpm build
pnpm e2e
```

## Lizenz

NetQmon steht unter der [Apache License 2.0](../LICENSE).

---

<p align="center">
  <a href="https://demo.netqmon.com">Live-Demo</a>
  ·
  <a href="https://netqmon.com">Website</a>
  ·
  <a href="https://github.com/jarvis2f/netqmon/releases">Releases</a>
</p>

<p align="center">
  OpenWrt 向けのネットワーク可視化・トラフィックポリシーエンジン — クライアントやアプリケーションからフロー、宛先、トラフィック制御までを一元管理。
</p>

<p align="center">
  <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.ru.md">Русский</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <strong>日本語</strong> · <a href="README.ko.md">한국어</a>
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

NetQmon は、OpenWrt 向けに構築されたセルフホスト型のネットワーク可観測性・トラフィックポリシープラットフォームです。ネットワークを誰が利用しているか、トラフィックがどこに向かっているか、その活動が時間とともにどう変化しているかを完全に可視化しつつ、ゲートウェイ上でアプリケーション単位のきめ細かなトラフィック制御と帯域シェーピングを提供します。

軽量な Agent がゲートウェイ上で動作し、TC eBPF を活用してゼロオーバーヘッドに近いフローテレメトリとワイヤースピードでのポリシー適用を実現します。Controller は高性能なストレージ、分類、リアルタイム分析、視覚的なポリシー管理およびシミュレーションを担います。

> NetQmon は、**深いネットワーク可観測性**と**アプリケーション認識型トラフィックポリシー**（eBPF & TC による帯域制限、ブロック、スケジュール制御）を統合します。ルーターを重い分析アプライアンスに変えることなく、既存のファイアウォールと並行して家庭やエッジネットワークに実用的なトラフィックガバナンスをもたらします。

## スクリーンショット

<p align="center">
  <img src="./netqmon-controller-screenshot-01.png" width="49%" alt="NetQmon Controller Overview">
  <img src="./netqmon-controller-screenshot-02.png" width="49%" alt="NetQmon Controller Clients">
  <img src="./netqmon-controller-screenshot-03.png" width="49%" alt="NetQmon Controller Applications">
  <img src="./netqmon-controller-screenshot-04.png" width="49%" alt="NetQmon Controller Destinations">
  <img src="./netqmon-controller-screenshot-05.png" width="49%" alt="NetQmon Controller Traffic Policies">
</p>

## 主な特徴

| | |
|---|---|
| **クライアント** | リアルタイムのアップロード/ダウンロード、トラフィック履歴、IP/MAC/ホスト名の相関付け、デバイス識別シグナル。 |
| **アプリケーション** | 組織、アプリケーション、カテゴリ、ドメイン、プロトコル、IP/ASN メタデータ、制限付き DPI シグナルによるトラフィック分類。 |
| **トラフィックポリシー** | アプリケーションおよびクライアント対応のポリシーエンジン：ブロック、上り/下り帯域シェーピング（TC/eBPF）、スケジュール制御。 |
| **フロー (Flows)** | 送信元、宛先、プロトコル、ポート、バイト数、分類コンテキストを含む IPv4/IPv6 フローの探索。 |
| **宛先 (Destinations)** | ドメイン、国/地域、ASN/ISP、地理ビューからトラフィックの行き先を把握。 |
| **ネットワーク品質** | ローカル完結のパッシブ DNS/TCP/インターフェース健全性監視、オプトイン方式のアクティブプローブ、Pro 限定の深い輻輳分析。 |
| **リアルタイム + 履歴** | 現在のアクティビティの追跡と履歴範囲のクエリを同一インターフェースで実行。 |
| **シミュレーションと追跡** | 適用前にサンプルトラフィックでポリシー評価をドライラン検証し、4 段階の同期状態をリアルタイムで追跡。 |
| **OpenWrt ネイティブ** | TC eBPF データプレーン、ネイティブ `procd` サービス、UCI 設定、緊急用 CLI コマンド、オプションの LuCI アプリ。 |
| **セルフホスト Controller** | Docker デプロイに対応し、ローカルの Journal/Parquet ストレージに加え、大規模データ向けに ClickHouse を選択可能。 |

## 仕組み

```mermaid
flowchart LR
  subgraph Gateway["OpenWrt Gateway"]
    direction TB
    BPF["TC eBPF (フローテレメトリ & 高速ドロップ)"]
    TC["Linux TC / Qdisc (帯域シェーピング)"]
    Agent["NetQmon Agent"]
    BPF <--> Agent
    Agent --> TC
  end

  Agent -->|" フロー / DNS / デバイステレメトリ "| Collector["Collector & ポリシーエンジン"]
  Collector -->|" ポリシー配信 (WebSocket) "| Agent
  Collector --> Classifier["Classifier"]
  Collector --> Storage[("Journal + Parquet / ClickHouse")]
  Collector <--> UI["Vite Web UI (ダッシュボード & ポリシー)"]
  Cloud["NetQmon Cloud (ルール & 更新サービス)"] -. " オプション " .-> Classifier
```

Agent はキャプチャ、軽量なエンリッチメント、カーネルレベルのポリシー適用に専念します。アプリケーション分類、ポリシーのコンパイルと評価、集計、履歴クエリ、可視化といった重い計算処理は Controller 側で実行されます。

## トラフィックポリシーと QoS

NetQmon には、高レベルのアプリケーション分類とカーネルレベルのトラフィック制御を橋渡しする宣言的トラフィックポリシーエンジンが組み込まれています：

- **ターゲット指定**:
  - **クライアント**: MAC アドレス、IP、ホスト名で特定のデバイスにルールを適用するか、ゲートウェイ全体に対するグローバル制限を設定します。
  - **アプリケーションとカテゴリ**: 識別されたサービス（動画ストリーミング、ゲーム、P2P/ダウンロード、SNS など）やアプリケーションカテゴリ全体を対象にできます。
  - **信頼度しきい値**: アプリケーション識別の最小信頼度（`min_application_confidence`）を設定し、初期段階や曖昧なフローでの誤検知を防ぎます。

- **きめ細かなアクション**:
  - **Block（ブロック）**: TC eBPF マップ（`flow_verdict_map` および DNS リースと連携する動的 `endpoint_blocks`）による高速パケットドロップ。ゲートウェイの CPU 負荷を最小限に抑えながらワイヤースピードで不要なトラフィックを遮断します。
  - **Limit（トラフィックシェーピング）**: Linux Traffic Control（`tc` / HTB / CAKE / FQ-CoDel / IFB）による独立したアップロード/ダウンロード帯域上限（bps/Mbps）。クライアント単位の合計帯域制限と、アプリケーション単位の細かなシェーピングの両方をサポートします。
  - **Allow / Priority（許可 / 優先度）**: 重要なトラフィックをホワイトリスト登録したり、ポリシー優先度（0–1000）を割り当ててより広範な制限を上書きできます。

- **時間枠とスケジュール**:
  - タイムゾーン対応の繰り返しスケジュールを定義できます（例：勤務時間 09:00–18:00 のみストリーミング帯域を制限、平日の夜間はゲームをブロック）。

- **ビジュアル管理とシミュレーション**:
  - **デュアルエディタ**: 直感的なビジュアルフォームエディタと、リアルタイム検証付きの宣言的 YAML エディタをシームレスに切り替えられます。
  - **ポリシー判定プレビュー**: ネットワークへ適用する前に、サンプルのクライアント MAC、アプリケーション、カテゴリに対してポリシーがどう評価されるかを対話的にドライラン検証できます。
  - **4 段階デプロイ追跡**: `Desired`（Controller）→ `Delivered`（WebSocket）→ `Acknowledged`（Agent 受信）→ `Applied`（カーネル/インターフェース適用済み）の同期ライフサイクルを完全に可視化し、縮退状態や未対応状態も透過的に報告します。

- **信頼性とフェイルセーフ保護**:
  - **ハードウェアとリンクの自動検出**: 物理インターフェース速度（マルチギガビットリンクを含む）を自動ネゴシエーションし、必要に応じてインターフェース容量を明示的に上書きできます。
  - **無停止フォールバック**: 通信を妨げないロールバックと機能チェックにより、ルーターのハングアップを防ぎます。
  - **ローカル緊急解除**: 設定ミスが発生した場合、Controller への接続がなくてもルーターの CLI で `netqmon-agent policies unlock` を実行するだけで、有効なポリシールールと qdisc を即座に解除できます。

## ネットワーク品質

ネットワーク品質は、トラフィック計測やポリシー適用を補完する独立したローカル専用の観測ストリームです。既存のトラフィック契約やポリシー契約を変更せず、品質機能の障害がパケット転送やポリシー適用を阻害することはありません。

**現在のステータス:** 品質プロトコル、ストレージ、Agent の観測/プローブ、Collector API、Controller UI はこのソースツリーに含まれていますが、検証はまだ完了していません。ルーター上での Linux eBPF/TC の挙動、リソース予算、マルチプラットフォームでの機能検証、バックアップ/リストアの障害経路は引き続き検証が必要であり、本番運用向けとしては扱わないでください。

- **基本パッシブ観測**は、品質機能が有効な対応 Linux Agent でデフォルト有効です。プローブトラフィックを送信せずに、TCP ハンドシェイクの挙動（SYN 再送、リセット、未完了ハンドシェイク）、DNS 遅延/rcode、インターフェース健全性、観測カバレッジを集約します。
- **アクティブプローブ**（ICMP、TCP 接続、DNS、HTTPS）は、運用者がゲートウェイごとに各ターゲットを有効化し明示的に確認するまで無効です。Controller のプリセットには、デフォルトルートの上流ゲートウェイおよびルーターの `/etc/resolv.conf` ネームサーバー用の動的 `.invalid` プレースホルダーが含まれます。他のプリセットと同様、確認されるまでトラフィックは送信されず、解決されたアドレスもローカルの allowlist/denylist 制限に従います。プローブはレート制限され、ユーザーデータを送信せず、ペイロードも保存しません。詳細は [Network quality operations](network-quality.md#active-probing-consent-and-privacy) を参照してください。
- **Pro 深度分析**（クライアント/アプリケーション別詳細、再送推定、輻輳イベント）には有効な Pro ライセンスが必要です。Pro が利用不可または無効な場合は基本ティアにフォールバックします。Agent が分類器にアクセスすることはなく、深度分析は Collector 上でローカルに実行されます。
- **ローカルデータとストレージ**は、Controller 上の独立した `quality.sqlite3`（ローカル構成および ClickHouse 構成の双方で共通）を使用し、保持期間と負荷制御が制限されています。書き込みは単一サービスで直列化され、API 読み取りは独立した読み取り専用接続を使用します。一貫性のあるオンラインバックアップは `netqmon-collector quality-backup SOURCE DESTINATION` を使用します（HTTP エンドポイントはありません）。品質観測データおよび派生データがクラウドへアップロードされることはありません。設定、API、トラブルシューティング、バックアップ/リストア、ロールバックは [Network quality operations](network-quality.md) を、設計詳細は [design notes](design/network-quality-v1.2.2.md) を参照してください。

## クイックスタート

### Controller

```bash
git clone https://github.com/jarvis2f/netqmon.git
cd netqmon
docker compose up -d
```

1. Controller が healthy になったら `http://localhost:3000` を開き、初期管理者セットアップを完了します。
2. **Settings** に移動し、**Update GeoIP & ASN Database** をクリックして、宛先トラフィックの地理情報と ASN エンリッチメントを有効化します。
3. OpenWrt Agent の認証に使用する **Enrollment Token**（デフォルト値または環境変数で設定）を確認または設定します。

デフォルトのローカルバックエンドは、コントロールプレーン記録を SQLite に、トラフィックをジャーナルおよび Parquet ファイルに保存します。より高い取り込み量や長期保持が必要な場合は ClickHouse を有効にできます。
環境変数、ポート、ストレージオプションについては [Controller Configuration](controller-configuration.md) を参照してください。

### OpenWrt Agent

NetQmon は現在、**x86_64** および **aarch64** 上の **OpenWrt 24.10+** を対象としています。Linux **6.6+** を推奨しますが、必要な eBPF/TC 機能が利用可能であれば **5.15+** カーネルでも動作する場合があります。詳細は [Platform Support Matrix](platform-support-matrix.md) を参照してください。

まず必要なカーネルモジュールをインストールします：

```sh
opkg update
opkg install kmod-sched-core kmod-sched-bpf
```

次に、リリースから NetQmon Agent パッケージ（および必要に応じて LuCI アプリ）をインストールします。Controller アドレスを設定したら、以下でルーター環境を検証します：

```sh
netqmon-agent doctor
```

ルーター上で直接ポリシー同期状態を確認したり、緊急解除を実行したりできます：

```sh
netqmon-agent policies status
netqmon-agent policies unlock   # すべての NetQmon ポリシールールと qdisc を即座に削除
netqmon-agent policies resume   # ポリシー適用を再開
```

コマンドラインオプション、ポリシー管理、診断、UCI 設定、環境変数の詳細は [Agent CLI Reference](agent-cli-reference.md) を参照してください。

## Community と Pro

NetQmon Community と Pro は同じ監視エンジン、ポリシーフレームワーク、Web インターフェースを使用します。違いは利用できる分類データにあります。

| エディション | 分類データ |
|---|---|
| **Community** | 一般的なアプリケーションやサービスに適したコミュニティルールデータセット。 |
| **Pro** | より広範なアプリケーション・組織をカバーするため、NetQmon Cloud を通じて継続的に更新される大規模データセット。 |

Pro は識別カバレッジを拡張し、深いネットワーク品質分析をアンロックします。別のキャプチャエンジンを解放したり、Community で利用可能な基本監視・ポリシー機能を置き換えたりするものではありません。Pro 品質機能とフォールバック挙動については [Network quality operations](network-quality.md) を参照してください。

詳細は [netqmon.com](https://netqmon.com) をご覧ください。

## プライバシー

NetQmon はコンテンツ検査ではなく、トラフィックメタデータとネットワーク可観測性のために設計されています。プロトコル識別のため、必要に応じてフロー冒頭の小さく制限されたサンプルを使用する場合がありますが、NetQmon は TLS を復号しません。

ネットワーク品質は完全にローカルで動作します：パッシブ観測はパケットペイロードを保持せずヘッダー/フロー由来のメタデータとタイミングのみを使用します。アクティブプローブはターゲットごとの明示的オプトインとレート制限があり、ユーザーデータを送信しません。品質データ、カバレッジ、派生結果がクラウドエンドポイントへ送信されることはありません。品質深度分析は Collector 上でローカル実行され、Agent は分類器を呼び出しません。

標準デプロイでは、Controller とトラフィックデータベースはユーザー自身が運用するインフラ上に保持されます。

実装詳細、プローブ制限、同意およびプライバシーについては、[agent sampling options](agent-cli-reference.md) と [network quality operations](network-quality.md) を参照してください。

## プロジェクト構成

```text
bpf/                         TC eBPF データプレーンと高速ポリシー適用マップ
crates/agent/                OpenWrt ユーザー空間 Agent（テレメトリとポリシー実行）
crates/collector/            取り込み、DPI、ポリシーエンジン、リアルタイムおよびクエリパイプライン
crates/classifier-client/    分類クライアント
crates/classifier-manager/   ルールライフサイクルと更新
crates/storage/              Journal + Parquet / ClickHouse ストレージ
apps/controller-ui/          Vite Controller UI とポリシーダッシュボード
packaging/openwrt/           OpenWrt パッケージと LuCI アプリ
deploy/docker/               Controller コンテナビルド
docs/                        アーキテクチャ、デプロイ、CLI およびプロトコルドキュメント
```

## 開発

バックエンド：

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

## ライセンス

NetQmon は [Apache License 2.0](../LICENSE) の下でライセンスされています。

---

<p align="center">
  <a href="https://demo.netqmon.com">ライブデモ</a>
  ·
  <a href="https://netqmon.com">ウェブサイト</a>
  ·
  <a href="https://github.com/jarvis2f/netqmon/releases">リリース</a>
</p>

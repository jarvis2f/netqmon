<p align="center">
  Visibilité réseau et moteur de politiques de trafic pour OpenWrt — des clients et applications aux flux, destinations et contrôle du trafic.
</p>

<p align="center">
  <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.ru.md">Русский</a> · <strong>Français</strong> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a>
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

NetQmon est une plateforme auto-hébergée d'observabilité réseau et de politiques de trafic conçue pour OpenWrt. Elle vous offre une visibilité complète sur ce qui utilise votre réseau, où va le trafic et comment cette activité évolue dans le temps — tout en fournissant un contrôle de trafic granulaire orienté applications et une régulation de bande passante directement sur la passerelle.

Un Agent léger s'exécute sur la passerelle en s'appuyant sur TC eBPF pour une télémétrie de flux sans surcharge et une application des politiques à la vitesse du fil. Le Controller gère le stockage haute performance, la classification, l'analytique en temps réel, la gestion visuelle des politiques et la simulation.

> NetQmon combine **observabilité réseau approfondie** et **politiques de trafic orientées applications** (limitation de débit, blocage et planification via eBPF & TC). Il apporte une gouvernance concrète du trafic aux réseaux domestiques et edge aux côtés de votre pare-feu existant, sans transformer votre routeur en un lourd équipement d'analytique.

## Captures d'écran

<p align="center">
  <img src="./netqmon-controller-screenshot-01.png" width="49%" alt="NetQmon Controller Overview">
  <img src="./netqmon-controller-screenshot-02.png" width="49%" alt="NetQmon Controller Clients">
  <img src="./netqmon-controller-screenshot-03.png" width="49%" alt="NetQmon Controller Applications">
  <img src="./netqmon-controller-screenshot-04.png" width="49%" alt="NetQmon Controller Destinations">
  <img src="./netqmon-controller-screenshot-05.png" width="49%" alt="NetQmon Controller Traffic Policies">
</p>

## Points forts

|                                |                                                                                                                                      |
|--------------------------------|--------------------------------------------------------------------------------------------------------------------------------------|
| **Clients**                    | Débit montant/descendant en temps réel, historique du trafic, corrélation IP/MAC/nom d'hôte et signaux d'identité des appareils.     |
| **Applications**               | Classification du trafic par organisation, application, catégorie, domaine, protocole, métadonnées IP/ASN et signaux DPI bornés.     |
| **Politiques de trafic**       | Moteur de politiques par application et par client : blocage, régulation de bande passante montante/descendante (TC/eBPF) et horaires.|
| **Flux (Flows)**               | Exploration des flux IPv4/IPv6 avec source, destination, protocole, ports, octets et contexte de classification.                     |
| **Destinations**               | Compréhension de la destination du trafic grâce aux vues par domaine, pays/région, ASN/FAI et géographie.                            |
| **Qualité réseau**             | Santé passive locale DNS/TCP/interface, sondes actives sur activation explicite et analyse approfondie de congestion (Pro).          |
| **Temps réel + historique**    | Suivez l'activité en cours et interrogez les plages historiques depuis la même interface.                                            |
| **Simulation et suivi**        | Évaluation à blanc (dry-run) des politiques sur un trafic d'exemple avant déploiement, avec suivi de synchronisation en 4 étapes.    |
| **Natif OpenWrt**              | Plan de données TC eBPF, service natif `procd`, configuration UCI, commandes CLI d'urgence et application LuCI optionnelle.          |
| **Controller auto-hébergé**    | Déploiement Docker avec stockage local Journal/Parquet et ClickHouse en option pour les volumes plus importants.                     |

## Fonctionnement

```mermaid
flowchart LR
  subgraph Gateway["OpenWrt Gateway"]
    direction TB
    BPF["TC eBPF (Télémétrie de flux & blocage rapide)"]
    TC["Linux TC / Qdisc (Régulation de bande passante)"]
    Agent["NetQmon Agent"]
    BPF <--> Agent
    Agent --> TC
  end

  Agent -->|" Flux / DNS / Télémétrie appareils "| Collector["Collector & moteur de politiques"]
  Collector -->|" Envoi des politiques (WebSocket) "| Agent
  Collector --> Classifier["Classifier"]
  Collector --> Storage[("Journal + Parquet / ClickHouse")]
  Collector <--> UI["Vite Web UI (Tableau de bord & politiques)"]
  Cloud["NetQmon Cloud (Règles & mises à jour)"] -. " optionnel " .-> Classifier
```

L'Agent reste focalisé sur la capture, l'enrichissement léger et l'application des politiques au niveau du noyau. Les traitements lourds — classification des applications, compilation et évaluation des politiques, agrégation, requêtes historiques et visualisation — incombent au Controller.

## Politiques de trafic et QoS

NetQmon intègre un moteur déclaratif de politiques de trafic reliant la classification applicative de haut niveau au contrôle de trafic au niveau du noyau :

- **Sélection ciblée** :
  - **Clients** : appliquez des règles à des appareils spécifiques par adresse MAC, IP ou nom d'hôte, ou appliquez des limites globales à toute la passerelle.
  - **Applications et catégories** : ciblez des services identifiés (streaming vidéo, jeux, P2P/téléchargements, réseaux sociaux, etc.) ou des catégories complètes d'applications.
  - **Seuil de confiance** : définissez un niveau minimal de confiance d'identification applicative (`min_application_confidence`) afin d'éviter les faux positifs sur les flux précoces ou ambigus.

- **Actions granulaires** :
  - **Block (Blocage)** : rejet rapide des paquets via les maps TC eBPF (`flow_verdict_map` et `endpoint_blocks` dynamiques avec corrélation des baux DNS). Rejette le trafic indésirable à la vitesse du fil avec une utilisation CPU minimale sur la passerelle.
  - **Limit (Régulation de trafic)** : plafonds indépendants en débit montant et descendant (en bps/Mbps) via Linux Traffic Control (`tc` / HTB / CAKE / FQ-CoDel / IFB). Prend en charge à la fois les limites globales par client et la régulation fine par application.
  - **Allow / Priority (Autorisation / Priorité)** : placez le trafic critique sur liste blanche ou attribuez des priorités de politique (0–1000) pour surcharger des restrictions plus larges.

- **Plages horaires et planification** :
  - Définissez des horaires tenant compte du fuseau horaire avec des fenêtres actives récurrentes (par exemple, limiter la bande passante du streaming pendant les heures de travail 09:00–18:00, bloquer les jeux les soirs d'école).

- **Gestion visuelle et simulation** :
  - **Double éditeur** : passez facilement de l'éditeur visuel par formulaire à l'éditeur déclaratif YAML avec validation en temps réel.
  - **Aperçu du verdict de politique** : simulateur dry-run interactif pour tester et vérifier l'évaluation des politiques sur une adresse MAC client, une application et une catégorie d'exemple avant d'appliquer les changements au réseau.
  - **Suivi de déploiement en 4 étapes** : visibilité complète sur le cycle de synchronisation : `Desired` (Controller) → `Delivered` (WebSocket) → `Acknowledged` (reçu par l'Agent) → `Applied` (actif sur le noyau/les interfaces), avec signalement transparent des états dégradés ou non pris en charge.

- **Fiabilité et protection fail-safe** :
  - **Détection matérielle et de lien** : négocie automatiquement la vitesse des interfaces physiques (y compris les liens multi-gigabit) ou accepte une capacité d'interface définie explicitement.
  - **Repli sans interruption** : les retours arrière non perturbatifs et les vérifications de capacités garantissent que votre routeur ne se bloque jamais.
  - **Déverrouillage d'urgence local** : en cas de mauvaise configuration, exécutez `netqmon-agent policies unlock` directement dans la CLI du routeur pour supprimer instantanément les règles de politique et qdiscs actifs sans nécessiter de connexion au Controller.

## Qualité réseau

La qualité réseau est un flux d'observation distinct, strictement local, qui complète la comptabilisation du trafic et l'application des politiques. Elle ne modifie pas les contrats existants de trafic ou de politiques, et une défaillance de qualité ne bloque jamais le routage ni l'application des règles.

**État actuel :** le protocole de qualité, le stockage, les observations/sondes de l'Agent, les API du Collector et l'interface du Controller sont présents dans cette arborescence source, mais la validation est incomplète. Le comportement Linux eBPF/TC sur les routeurs, les budgets de ressources, les preuves de capacités multi-plateformes et les chemins d'erreur de sauvegarde/restauration restent à vérifier ; ne la considérez pas comme prête pour la production.

- **L'observation passive de base** est activée par défaut sur les agents Linux pris en charge lorsque la qualité réseau est activée. Elle résume le comportement des handshakes TCP (retransmissions SYN, réinitialisations, handshakes incomplets), la latence/rcode DNS, la santé des interfaces et la couverture d'observation sans envoyer de trafic de sonde.
- **Les sondes actives** (ICMP, connexion TCP, DNS, HTTPS) sont désactivées tant qu'un opérateur n'active et ne confirme pas explicitement chaque cible par passerelle. Les préréglages du Controller incluent des espaces réservés `.invalid` dynamiques pour la passerelle amont par défaut et le serveur DNS `/etc/resolv.conf` du routeur ; comme tous les préréglages, ils ne génèrent aucun trafic avant confirmation, et les adresses résolues restent soumises aux limites locales allowlist/denylist. Les sondes sont limitées en débit, n'envoient aucune donnée utilisateur et ne conservent aucune charge utile. Voir [Network quality operations](network-quality.md#active-probing-consent-and-privacy).
- **L'analyse approfondie Pro** (détail par client/application, estimations de retransmissions et événements de congestion) nécessite une licence Pro active. Si Pro est indisponible ou désactivée, la qualité bascule sur le niveau de base ; l'Agent n'accède jamais au classificateur. L'analyse approfondie s'exécute localement sur le Collector.
- **Les données et le stockage locaux** utilisent une base indépendante `quality.sqlite3` sur le Controller (pour les déploiements locaux comme ClickHouse) avec rétention bornée et gestion de la pression ; les écritures sont sérialisées par un service unique tandis que les lectures API utilisent des connexions indépendantes en lecture seule. Les sauvegardes en ligne cohérentes utilisent `netqmon-collector quality-backup SOURCE DESTINATION` (aucun point de terminaison HTTP). Les observations de qualité et données dérivées ne sont envoyées vers aucun service cloud. Voir [Network quality operations](network-quality.md) pour la configuration, l'API, le dépannage, la sauvegarde/restauration et le retour arrière, ainsi que les [design notes](design/network-quality-v1.2.2.md).

## Démarrage rapide

### Controller

```bash
git clone https://github.com/jarvis2f/netqmon.git
cd netqmon
docker compose up -d
```

1. Ouvrez `http://localhost:3000` une fois que le Controller est sain pour terminer la configuration initiale de l'administrateur.
2. Accédez à **Settings** et cliquez sur **Update GeoIP & ASN Database** pour activer la géolocalisation et l'enrichissement ASN du trafic de destination.
3. Notez ou configurez l'**Enrollment Token** (par défaut ou via variable d'environnement) pour authentifier votre Agent OpenWrt.

Le backend local par défaut stocke les enregistrements du plan de contrôle dans SQLite et le trafic dans un journal et des fichiers Parquet. ClickHouse peut être activé si vous avez besoin d'un volume d'ingestion plus élevé ou d'une rétention plus longue.
Voir [Controller Configuration](controller-configuration.md) pour les variables d'environnement, les ports et les options de stockage.

### OpenWrt Agent

NetQmon cible actuellement **OpenWrt 24.10+** sur **x86_64** et **aarch64**. Linux **6.6+** est recommandé ; les noyaux **5.15+** peuvent fonctionner lorsque les capacités eBPF/TC requises sont disponibles. Voir la [Platform Support Matrix](platform-support-matrix.md) pour plus de détails.

Installez d'abord les modules noyau requis :

```sh
opkg update
opkg install kmod-sched-core kmod-sched-bpf
```

Installez ensuite le paquet NetQmon Agent et, si souhaité, l'application LuCI depuis une release. Configurez l'adresse du Controller et vérifiez le routeur avec :

```sh
netqmon-agent doctor
```

Vérifiez l'état de synchronisation des politiques ou gérez le déverrouillage d'urgence directement sur le routeur :

```sh
netqmon-agent policies status
netqmon-agent policies unlock   # Supprimer instantanément toutes les règles de politique et qdiscs NetQmon
netqmon-agent policies resume   # Rétablir l'application des politiques
```

Voir [Agent CLI Reference](agent-cli-reference.md) pour les options en ligne de commande, la gestion des politiques, les diagnostics, la configuration UCI et les variables d'environnement.

## Community et Pro

NetQmon Community et Pro utilisent le même moteur de surveillance, le même cadre de politiques et la même interface web. La différence réside dans les données de classification disponibles.

| Édition       | Données de classification                                                                                                                   |
|---------------|---------------------------------------------------------------------------------------------------------------------------------------------|
| **Community** | Jeu de règles communautaire adapté aux applications et services courants.                                                                   |
| **Pro**       | Jeu de données plus vaste, maintenu en continu via NetQmon Cloud pour une couverture plus large des applications et des organisations.      |

Pro étend la couverture de reconnaissance et débloque l'analyse approfondie de la qualité réseau. Il ne débloque pas un autre moteur de capture et ne remplace pas les fonctions de base de surveillance et de politiques disponibles dans Community ; les fonctionnalités de qualité Pro et le comportement de repli sont décrits dans [Network quality operations](network-quality.md).

Plus d'informations sont disponibles sur [netqmon.com](https://netqmon.com).

## Confidentialité

NetQmon est conçu pour les métadonnées de trafic et l'observabilité réseau, pas pour l'inspection de contenu. L'identification de protocole peut utiliser de petits échantillons bornés au début d'un flux si nécessaire. NetQmon ne déchiffre pas TLS.

La qualité réseau est strictement locale : les observations passives utilisent les métadonnées d'en-tête/flux et le timing sans conserver les charges utiles des paquets ; les sondes actives nécessitent un accord explicite par cible, sont limitées en débit et n'envoient aucune donnée utilisateur ; les données de qualité, la couverture et les résultats dérivés ne sont envoyés vers aucun endpoint cloud. L'analyse approfondie de qualité s'exécute localement sur le Collector ; l'Agent n'invoque pas le classificateur.

Le déploiement standard conserve le Controller et la base de données de trafic sur l'infrastructure que vous exploitez.

Voir [agent sampling options](agent-cli-reference.md) et [network quality operations](network-quality.md) pour les détails d'implémentation, les limites de sondes, le consentement et la confidentialité.

## Structure du projet

```text
bpf/                         Plan de données TC eBPF et maps d'application rapide des politiques
crates/agent/                Agent espace utilisateur OpenWrt (télémétrie et exécuteur de politiques)
crates/collector/            Ingestion, DPI, moteur de politiques, pipeline temps réel et requêtes
crates/classifier-client/    Client de classification
crates/classifier-manager/   Cycle de vie et mises à jour des règles
crates/storage/              Stockage Journal + Parquet / ClickHouse
apps/controller-ui/          Interface Controller Vite et tableau de bord des politiques
packaging/openwrt/           Paquets OpenWrt et application LuCI
deploy/docker/               Construction du conteneur Controller
docs/                        Documentation d'architecture, de déploiement, CLI et protocoles
```

## Développement

Backend :

```bash
cargo test --workspace
```

Interface Controller :

```bash
pnpm install
pnpm lint
pnpm typecheck
pnpm build
pnpm e2e
```

## Licence

NetQmon est distribué sous licence [Apache License 2.0](../LICENSE).

---

<p align="center">
  <a href="https://demo.netqmon.com">Démo en ligne</a>
  ·
  <a href="https://netqmon.com">Site web</a>
  ·
  <a href="https://github.com/jarvis2f/netqmon/releases">Releases</a>
</p>

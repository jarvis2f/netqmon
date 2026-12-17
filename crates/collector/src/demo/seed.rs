use std::net::Ipv4Addr;
use std::time::Duration;

use netqmon_protocol::PROTOCOL_VERSION;
use netqmon_protocol::v1::{
    DeviceObservation, Direction, DnsObservation, DnsRecordType, FlowDelta, FlowLifecycle,
    FlowScope, NatType, PathType, TelemetryBatch,
};
use netqmon_storage::query::{
    Dimension, QueryEngine, QueryLimits, QueryPlan, RollupProjection, TimeWindow,
};
use netqmon_storage::{
    DeviceEvidenceUpdate, DeviceIdentityUpdate, FlowAttribution, RetentionPolicy, Storage,
    StorageBackend,
};
use sha2::{Digest, Sha256};

use super::{DemoComparisonSummary, DemoEdition, hash_str, hash64, smooth_noise};
use crate::{CollectorState, unix_time_ms};

pub(crate) const DEMO_GATEWAY_ID: &str = "demo-gateway";
pub(crate) const DEMO_GATEWAY_NAME: &str = "OpenWrt Demo Gateway";
/// Documentation-range WAN address for the synthetic gateway. `DemoGeoProvider`
/// resolves it to the same Sydney location the demo map has always used.
pub(crate) const DEMO_GATEWAY_PUBLIC_ADDRESS: &str = "203.0.113.42";
pub(crate) const DEMO_BOOT_ID: &str = "demo-boot-v120";
pub(crate) const DEMO_AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const DEMO_KERNEL_VERSION: &str = "6.6.73";
pub(crate) const DEMO_OPENWRT_VERSION: &str = "24.10.0";
pub(crate) const DEMO_HISTORY_DAYS: u64 = 7;

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
const DAY_MS: u64 = 24 * HOUR_MS;
const DEMO_SEED_BASE: u64 = 0x2026_0921_CAFE_BABEu64;
const DEMO_INGEST_INTERVAL: Duration = Duration::from_secs(60);
const DEMO_RETENTION_EVERY_TICKS: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CommunityFallback {
    /// Recognized in both Community and Pro rule datasets.
    Recognized,
    /// Falls back to transport/L7 protocol only (e.g. `protocol:tls`) in Community.
    ProtocolOnly,
    /// Unidentified (`application=unknown, protocol=unknown`) in Community; recognized in Pro.
    Unknown,
}

#[derive(Clone, Copy)]
pub(crate) struct DemoDeviceSpec {
    pub display_name: &'static str,
    pub hostname: &'static str,
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub vendor: &'static str,
    pub device_type: &'static str,
    pub device_type_override: Option<&'static str>,
    pub os_family: &'static str,
    pub model: &'static str,
    pub pro_only_fingerprint: bool,
    pub traffic_weight: f64,
    pub upload_bias: f64,
    pub active_start_hour: u32,
    pub active_end_hour: u32,
    pub apps: &'static [&'static str],
}

#[derive(Clone, Copy)]
pub(crate) struct DemoAppSpec {
    pub app_id: &'static str,
    pub category_id: &'static str,
    pub organization_id: &'static str,
    pub community_fallback: CommunityFallback,
    pub protocol: u32,
    pub protocol_id: &'static str,
    pub scope: FlowScope,
    pub path_type: PathType,
    pub nat: NatType,
    pub source_segment: &'static str,
    pub destination_segment: &'static str,
    pub traffic_role: &'static str,
    pub domains: &'static [&'static str],
    pub remote_ips: &'static [Ipv4Addr],
    pub remote_port: u32,
    pub upload_ratio: f64,
    pub bytes_per_min: (u64, u64),
    pub reason: &'static str,
}

pub(crate) const DEMO_DEVICES: &[DemoDeviceSpec] = &[
    DemoDeviceSpec {
        display_name: "MacBook Pro 16",
        hostname: "demo-macbook-pro",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        ip: Ipv4Addr::new(192, 168, 50, 10),
        vendor: "Apple",
        device_type: "laptop",
        device_type_override: None,
        os_family: "macOS",
        model: "MacBookPro18,1",
        pro_only_fingerprint: false,
        traffic_weight: 2.3,
        upload_bias: 1.4,
        active_start_hour: 8,
        active_end_hour: 23,
        apps: &[
            "github",
            "openai",
            "youtube",
            "slack",
            "zoom",
            "docker-hub",
            "wireguard",
            "nas-smb",
            "cloudflare-dns",
        ],
    },
    DemoDeviceSpec {
        display_name: "iPhone 15 Pro",
        hostname: "demo-iphone-15",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        ip: Ipv4Addr::new(192, 168, 50, 11),
        vendor: "Apple",
        device_type: "phone",
        device_type_override: None,
        os_family: "iOS",
        model: "iPhone16,1",
        pro_only_fingerprint: false,
        traffic_weight: 1.4,
        upload_bias: 0.9,
        active_start_hour: 7,
        active_end_hour: 24,
        apps: &[
            "youtube",
            "bilibili",
            "wechat",
            "telegram",
            "icloud",
            "apple-music",
            "spotify",
            "cloudflare-dns",
        ],
    },
    DemoDeviceSpec {
        display_name: "ThinkPad X1 Carbon",
        hostname: "demo-thinkpad-x1",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x03],
        ip: Ipv4Addr::new(192, 168, 50, 12),
        vendor: "Lenovo",
        device_type: "laptop",
        device_type_override: None,
        os_family: "Linux",
        model: "ThinkPad X1 Carbon Gen 11",
        pro_only_fingerprint: false,
        traffic_weight: 1.8,
        upload_bias: 1.3,
        active_start_hour: 9,
        active_end_hour: 22,
        apps: &[
            "github",
            "openai",
            "microsoft-365",
            "slack",
            "tailscale",
            "ssh-lan",
            "google-dns",
        ],
    },
    DemoDeviceSpec {
        display_name: "iPad Air",
        hostname: "demo-ipad-air",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x04],
        ip: Ipv4Addr::new(192, 168, 50, 13),
        vendor: "Apple",
        device_type: "tablet",
        device_type_override: None,
        os_family: "iPadOS",
        model: "iPad14,8",
        pro_only_fingerprint: false,
        traffic_weight: 1.1,
        upload_bias: 0.5,
        active_start_hour: 10,
        active_end_hour: 23,
        apps: &["netflix", "bilibili", "youtube", "icloud", "spotify"],
    },
    DemoDeviceSpec {
        display_name: "Ubuntu Home Server",
        hostname: "demo-ubuntu-server",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x05],
        ip: Ipv4Addr::new(192, 168, 50, 14),
        vendor: "Intel",
        device_type: "server",
        device_type_override: None,
        os_family: "Linux",
        model: "NUC 13 Pro",
        pro_only_fingerprint: false,
        traffic_weight: 1.7,
        upload_bias: 2.2,
        active_start_hour: 0,
        active_end_hour: 24,
        apps: &[
            "docker-hub",
            "github",
            "bittorrent",
            "tailscale",
            "synology-dsm",
            "cloudflare-dns",
        ],
    },
    DemoDeviceSpec {
        display_name: "Synology DiskStation",
        hostname: "demo-synology-nas",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x06],
        ip: Ipv4Addr::new(192, 168, 50, 15),
        vendor: "Synology",
        device_type: "nas",
        device_type_override: None,
        os_family: "DSM",
        model: "DS923+",
        pro_only_fingerprint: true,
        traffic_weight: 1.6,
        upload_bias: 3.1,
        active_start_hour: 0,
        active_end_hour: 24,
        apps: &["cloudflare-backup", "nas-smb", "synology-dsm", "google-dns"],
    },
    DemoDeviceSpec {
        display_name: "Sony PlayStation 5",
        hostname: "demo-ps5",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x07],
        ip: Ipv4Addr::new(192, 168, 50, 16),
        vendor: "Sony",
        device_type: "gaming_console",
        device_type_override: None,
        os_family: "Orbis OS",
        model: "CFI-2000",
        pro_only_fingerprint: true,
        traffic_weight: 1.9,
        upload_bias: 0.4,
        active_start_hour: 18,
        active_end_hour: 24,
        apps: &["playstation-network", "twitch", "youtube", "discord"],
    },
    DemoDeviceSpec {
        display_name: "Nintendo Switch",
        hostname: "demo-nintendo-switch",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x08],
        ip: Ipv4Addr::new(192, 168, 50, 17),
        vendor: "Nintendo",
        device_type: "gaming_console",
        device_type_override: None,
        os_family: "Horizon OS",
        model: "Switch OLED",
        pro_only_fingerprint: true,
        traffic_weight: 0.8,
        upload_bias: 0.3,
        active_start_hour: 16,
        active_end_hour: 23,
        apps: &["nintendo-eshop", "youtube"],
    },
    DemoDeviceSpec {
        display_name: "Apple TV 4K",
        hostname: "demo-appletv",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x09],
        ip: Ipv4Addr::new(192, 168, 50, 18),
        vendor: "Apple",
        device_type: "media_player",
        device_type_override: None,
        os_family: "tvOS",
        model: "AppleTV14,1",
        pro_only_fingerprint: false,
        traffic_weight: 2.6,
        upload_bias: 0.25,
        active_start_hour: 18,
        active_end_hour: 24,
        apps: &["netflix", "youtube", "bilibili", "apple-music", "nas-smb"],
    },
    DemoDeviceSpec {
        display_name: "HomePod mini",
        hostname: "demo-homepod-mini",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x0a],
        ip: Ipv4Addr::new(192, 168, 50, 19),
        vendor: "Apple",
        device_type: "smart_speaker",
        device_type_override: None,
        os_family: "audioOS",
        model: "AudioAccessory5,1",
        pro_only_fingerprint: true,
        traffic_weight: 0.45,
        upload_bias: 0.35,
        active_start_hour: 7,
        active_end_hour: 23,
        apps: &["apple-music", "icloud", "cloudflare-dns"],
    },
    DemoDeviceSpec {
        display_name: "Aqara Smart Camera G3",
        hostname: "demo-aqara-cam",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x0b],
        ip: Ipv4Addr::new(192, 168, 50, 20),
        vendor: "Lumi United",
        device_type: "iot",
        device_type_override: None,
        os_family: "Embedded Linux",
        model: "Camera Hub G3",
        pro_only_fingerprint: true,
        traffic_weight: 0.65,
        upload_bias: 2.6,
        active_start_hour: 0,
        active_end_hour: 24,
        apps: &["aqara-cloud", "nas-smb", "google-dns"],
    },
    DemoDeviceSpec {
        display_name: "Guest Steam Deck",
        hostname: "demo-steam-deck",
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x0c],
        ip: Ipv4Addr::new(192, 168, 50, 21),
        vendor: "Valve",
        device_type: "pc",
        device_type_override: Some("gaming_console"),
        os_family: "SteamOS",
        model: "Steam Deck OLED",
        pro_only_fingerprint: true,
        traffic_weight: 1.5,
        upload_bias: 0.45,
        active_start_hour: 12,
        active_end_hour: 24,
        apps: &["steam", "discord", "youtube", "twitch"],
    },
];

pub(crate) const DEMO_APPS: &[DemoAppSpec] = &[
    DemoAppSpec {
        app_id: "youtube",
        category_id: "streaming",
        organization_id: "google",
        community_fallback: CommunityFallback::Recognized,
        protocol: 17,
        protocol_id: "quic",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "media",
        domains: &["www.youtube.com", "rr3---sn-ntqe6n7z.googlevideo.com"],
        remote_ips: &[
            Ipv4Addr::new(142, 250, 70, 206),
            Ipv4Addr::new(172, 217, 167, 78),
        ],
        remote_port: 443,
        upload_ratio: 0.04,
        bytes_per_min: (2_500_000, 14_000_000),
        reason: "sni+quic",
    },
    DemoAppSpec {
        app_id: "netflix",
        category_id: "streaming",
        organization_id: "netflix",
        community_fallback: CommunityFallback::Recognized,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "media",
        domains: &["www.netflix.com", "ipv4-c001-syd001-ix.1.oca.nflxvideo.net"],
        remote_ips: &[
            Ipv4Addr::new(54, 240, 197, 35),
            Ipv4Addr::new(23, 246, 0, 128),
        ],
        remote_port: 443,
        upload_ratio: 0.03,
        bytes_per_min: (4_000_000, 18_000_000),
        reason: "sni+asn",
    },
    DemoAppSpec {
        app_id: "bilibili",
        category_id: "streaming",
        organization_id: "bilibili",
        community_fallback: CommunityFallback::Unknown,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "media",
        domains: &["api.bilibili.com", "upos-sz-mirrorcos.bilivideo.com"],
        remote_ips: &[
            Ipv4Addr::new(119, 3, 70, 188),
            Ipv4Addr::new(47, 100, 199, 149),
        ],
        remote_port: 443,
        upload_ratio: 0.05,
        bytes_per_min: (1_800_000, 9_500_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "github",
        category_id: "development",
        organization_id: "github",
        community_fallback: CommunityFallback::Recognized,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "application",
        domains: &["github.com", "objects.githubusercontent.com"],
        remote_ips: &[
            Ipv4Addr::new(140, 82, 121, 4),
            Ipv4Addr::new(20, 205, 243, 166),
        ],
        remote_port: 443,
        upload_ratio: 0.28,
        bytes_per_min: (350_000, 4_200_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "openai",
        category_id: "ai",
        organization_id: "openai",
        community_fallback: CommunityFallback::Unknown,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "application",
        domains: &["api.openai.com", "chatgpt.com"],
        remote_ips: &[Ipv4Addr::new(104, 18, 32, 47)],
        remote_port: 443,
        upload_ratio: 0.22,
        bytes_per_min: (180_000, 1_400_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "steam",
        category_id: "gaming",
        organization_id: "valve",
        community_fallback: CommunityFallback::Unknown,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "download",
        domains: &["steampipe.akamaized.net", "store.steampowered.com"],
        remote_ips: &[
            Ipv4Addr::new(155, 133, 248, 36),
            Ipv4Addr::new(162, 254, 197, 36),
        ],
        remote_port: 443,
        upload_ratio: 0.05,
        bytes_per_min: (2_200_000, 16_000_000),
        reason: "dns+asn",
    },
    DemoAppSpec {
        app_id: "playstation-network",
        category_id: "gaming",
        organization_id: "sony",
        community_fallback: CommunityFallback::Unknown,
        protocol: 17,
        protocol_id: "udp",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "gaming",
        domains: &["gst.prod.dl.playstation.net"],
        remote_ips: &[Ipv4Addr::new(23, 62, 165, 92)],
        remote_port: 3478,
        upload_ratio: 0.09,
        bytes_per_min: (1_500_000, 11_000_000),
        reason: "dns",
    },
    DemoAppSpec {
        app_id: "nintendo-eshop",
        category_id: "gaming",
        organization_id: "nintendo",
        community_fallback: CommunityFallback::ProtocolOnly,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "gaming",
        domains: &["atum.hac.lp1.d4c.nintendo.net"],
        remote_ips: &[Ipv4Addr::new(104, 121, 93, 18)],
        remote_port: 443,
        upload_ratio: 0.06,
        bytes_per_min: (600_000, 4_500_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "spotify",
        category_id: "music",
        organization_id: "spotify",
        community_fallback: CommunityFallback::Recognized,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "media",
        domains: &["audio-fa.scdn.co", "apresolve.spotify.com"],
        remote_ips: &[Ipv4Addr::new(35, 186, 224, 25)],
        remote_port: 443,
        upload_ratio: 0.05,
        bytes_per_min: (320_000, 1_200_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "apple-music",
        category_id: "music",
        organization_id: "apple",
        community_fallback: CommunityFallback::ProtocolOnly,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "media",
        domains: &["aod.itunes.apple.com"],
        remote_ips: &[Ipv4Addr::new(17, 253, 144, 10)],
        remote_port: 443,
        upload_ratio: 0.04,
        bytes_per_min: (450_000, 1_800_000),
        reason: "sni+asn",
    },
    DemoAppSpec {
        app_id: "icloud",
        category_id: "cloud_storage",
        organization_id: "apple",
        community_fallback: CommunityFallback::ProtocolOnly,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "sync",
        domains: &["p112-ckdatabasews.icloud.com"],
        remote_ips: &[Ipv4Addr::new(17, 248, 185, 72)],
        remote_port: 443,
        upload_ratio: 0.45,
        bytes_per_min: (300_000, 2_800_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "slack",
        category_id: "communication",
        organization_id: "salesforce",
        community_fallback: CommunityFallback::Recognized,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "messaging",
        domains: &["wss-primary.slack.com", "files.slack.com"],
        remote_ips: &[Ipv4Addr::new(54, 192, 151, 42)],
        remote_port: 443,
        upload_ratio: 0.25,
        bytes_per_min: (120_000, 950_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "discord",
        category_id: "communication",
        organization_id: "discord",
        community_fallback: CommunityFallback::Recognized,
        protocol: 17,
        protocol_id: "quic",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "voice",
        domains: &["gateway.discord.gg", "cdn.discordapp.com"],
        remote_ips: &[Ipv4Addr::new(162, 159, 136, 234)],
        remote_port: 443,
        upload_ratio: 0.32,
        bytes_per_min: (200_000, 1_500_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "wechat",
        category_id: "communication",
        organization_id: "tencent",
        community_fallback: CommunityFallback::Unknown,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "messaging",
        domains: &["short.weixin.qq.com", "szextshort.weixin.qq.com"],
        remote_ips: &[Ipv4Addr::new(101, 32, 104, 41)],
        remote_port: 443,
        upload_ratio: 0.30,
        bytes_per_min: (140_000, 1_100_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "telegram",
        category_id: "communication",
        organization_id: "telegram",
        community_fallback: CommunityFallback::Unknown,
        protocol: 6,
        protocol_id: "mtproto",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "messaging",
        domains: &["venus.web.telegram.org"],
        remote_ips: &[Ipv4Addr::new(149, 154, 167, 51)],
        remote_port: 443,
        upload_ratio: 0.24,
        bytes_per_min: (160_000, 1_300_000),
        reason: "dpi+asn",
    },
    DemoAppSpec {
        app_id: "docker-hub",
        category_id: "development",
        organization_id: "docker",
        community_fallback: CommunityFallback::ProtocolOnly,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "download",
        domains: &["registry-1.docker.io"],
        remote_ips: &[Ipv4Addr::new(52, 55, 168, 20)],
        remote_port: 443,
        upload_ratio: 0.14,
        bytes_per_min: (650_000, 6_500_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "zoom",
        category_id: "communication",
        organization_id: "zoom",
        community_fallback: CommunityFallback::ProtocolOnly,
        protocol: 17,
        protocol_id: "rtp",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "conferencing",
        domains: &["au01web.zoom.us"],
        remote_ips: &[Ipv4Addr::new(170, 114, 52, 2)],
        remote_port: 8801,
        upload_ratio: 0.44,
        bytes_per_min: (750_000, 3_600_000),
        reason: "dpi+dns",
    },
    DemoAppSpec {
        app_id: "microsoft-365",
        category_id: "productivity",
        organization_id: "microsoft",
        community_fallback: CommunityFallback::ProtocolOnly,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "application",
        domains: &["outlook.office365.com", "graph.microsoft.com"],
        remote_ips: &[Ipv4Addr::new(52, 96, 165, 130)],
        remote_port: 443,
        upload_ratio: 0.28,
        bytes_per_min: (220_000, 1_800_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "twitch",
        category_id: "streaming",
        organization_id: "amazon",
        community_fallback: CommunityFallback::Recognized,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "media",
        domains: &["video-weaver.syd03.hls.ttvnw.net"],
        remote_ips: &[Ipv4Addr::new(151, 101, 194, 167)],
        remote_port: 443,
        upload_ratio: 0.03,
        bytes_per_min: (1_900_000, 8_500_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "cloudflare-backup",
        category_id: "cloud_storage",
        organization_id: "cloudflare",
        community_fallback: CommunityFallback::Unknown,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "backup",
        domains: &["backup-eu.r2.cloudflarestorage.com"],
        remote_ips: &[Ipv4Addr::new(172, 64, 148, 92)],
        remote_port: 443,
        upload_ratio: 0.91,
        bytes_per_min: (1_400_000, 8_200_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "aqara-cloud",
        category_id: "iot",
        organization_id: "lumi",
        community_fallback: CommunityFallback::Unknown,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "telemetry",
        domains: &["aiot-coap-sg.aqara.com"],
        remote_ips: &[Ipv4Addr::new(47, 74, 211, 34)],
        remote_port: 443,
        upload_ratio: 0.84,
        bytes_per_min: (240_000, 1_100_000),
        reason: "sni",
    },
    DemoAppSpec {
        app_id: "cloudflare-dns",
        category_id: "infrastructure",
        organization_id: "cloudflare",
        community_fallback: CommunityFallback::Recognized,
        protocol: 17,
        protocol_id: "dns",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "dns",
        domains: &["one.one.one.one"],
        remote_ips: &[Ipv4Addr::new(1, 1, 1, 1)],
        remote_port: 53,
        upload_ratio: 0.42,
        bytes_per_min: (18_000, 85_000),
        reason: "port+ip",
    },
    DemoAppSpec {
        app_id: "google-dns",
        category_id: "infrastructure",
        organization_id: "google",
        community_fallback: CommunityFallback::Recognized,
        protocol: 17,
        protocol_id: "dns",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "dns",
        domains: &["dns.google"],
        remote_ips: &[Ipv4Addr::new(8, 8, 8, 8)],
        remote_port: 53,
        upload_ratio: 0.40,
        bytes_per_min: (16_000, 75_000),
        reason: "port+ip",
    },
    DemoAppSpec {
        app_id: "bittorrent",
        category_id: "p2p",
        organization_id: "unknown",
        community_fallback: CommunityFallback::Recognized,
        protocol: 17,
        protocol_id: "bittorrent",
        scope: FlowScope::Internet,
        path_type: PathType::Forwarded,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wan",
        traffic_role: "p2p",
        domains: &["tracker.opentrackr.org"],
        remote_ips: &[
            Ipv4Addr::new(185, 220, 101, 45),
            Ipv4Addr::new(91, 198, 174, 192),
        ],
        remote_port: 51413,
        upload_ratio: 0.58,
        bytes_per_min: (900_000, 4_800_000),
        reason: "dpi",
    },
    // Internal LAN traffic
    DemoAppSpec {
        app_id: "nas-smb",
        category_id: "file_sharing",
        organization_id: "synology",
        community_fallback: CommunityFallback::Recognized,
        protocol: 6,
        protocol_id: "smb",
        scope: FlowScope::Internal,
        path_type: PathType::Internal,
        nat: NatType::None,
        source_segment: "lan",
        destination_segment: "lan",
        traffic_role: "storage",
        domains: &["diskstation.local"],
        remote_ips: &[Ipv4Addr::new(192, 168, 50, 15)],
        remote_port: 445,
        upload_ratio: 0.52,
        bytes_per_min: (1_200_000, 9_500_000),
        reason: "port+internal",
    },
    DemoAppSpec {
        app_id: "synology-dsm",
        category_id: "infrastructure",
        organization_id: "synology",
        community_fallback: CommunityFallback::ProtocolOnly,
        protocol: 6,
        protocol_id: "tls",
        scope: FlowScope::Internal,
        path_type: PathType::Internal,
        nat: NatType::None,
        source_segment: "lan",
        destination_segment: "lan",
        traffic_role: "management",
        domains: &["dsm.local"],
        remote_ips: &[Ipv4Addr::new(192, 168, 50, 15)],
        remote_port: 5001,
        upload_ratio: 0.22,
        bytes_per_min: (180_000, 1_400_000),
        reason: "sni+internal",
    },
    DemoAppSpec {
        app_id: "ssh-lan",
        category_id: "development",
        organization_id: "unknown",
        community_fallback: CommunityFallback::Recognized,
        protocol: 6,
        protocol_id: "ssh",
        scope: FlowScope::Internal,
        path_type: PathType::Internal,
        nat: NatType::None,
        source_segment: "lan",
        destination_segment: "lan",
        traffic_role: "management",
        domains: &["ubuntu-server.local"],
        remote_ips: &[Ipv4Addr::new(192, 168, 50, 14)],
        remote_port: 22,
        upload_ratio: 0.35,
        bytes_per_min: (90_000, 620_000),
        reason: "dpi+internal",
    },
    // Tunnel traffic (v1.2.0 tunnel scope)
    DemoAppSpec {
        app_id: "wireguard",
        category_id: "vpn",
        organization_id: "unknown",
        community_fallback: CommunityFallback::Unknown,
        protocol: 17,
        protocol_id: "wireguard",
        scope: FlowScope::Tunnel,
        path_type: PathType::Tunnel,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "wg0",
        traffic_role: "tunnel",
        domains: &["vpn-eu.example.net"],
        remote_ips: &[Ipv4Addr::new(198, 51, 100, 44)],
        remote_port: 51820,
        upload_ratio: 0.36,
        bytes_per_min: (650_000, 4_200_000),
        reason: "dpi+tunnel",
    },
    DemoAppSpec {
        app_id: "tailscale",
        category_id: "vpn",
        organization_id: "tailscale",
        community_fallback: CommunityFallback::Unknown,
        protocol: 17,
        protocol_id: "wireguard",
        scope: FlowScope::Tunnel,
        path_type: PathType::Tunnel,
        nat: NatType::Snat,
        source_segment: "lan",
        destination_segment: "tailscale0",
        traffic_role: "tunnel",
        domains: &["derp-osaka.tailscale.com"],
        remote_ips: &[Ipv4Addr::new(203, 0, 113, 88)],
        remote_port: 41641,
        upload_ratio: 0.42,
        bytes_per_min: (480_000, 3_100_000),
        reason: "dpi+tunnel",
    },
];

pub(crate) fn find_demo_app(app_id: &str) -> Option<&'static DemoAppSpec> {
    DEMO_APPS.iter().find(|app| app.app_id == app_id)
}

pub(crate) fn effective_app_for_edition(
    app: &DemoAppSpec,
    edition: DemoEdition,
) -> (&'static str, &'static str, &'static str, &'static str) {
    match (edition, app.community_fallback) {
        (DemoEdition::Pro, _) | (DemoEdition::Community, CommunityFallback::Recognized) => (
            app.app_id,
            app.category_id,
            app.organization_id,
            app.protocol_id,
        ),
        (DemoEdition::Community, CommunityFallback::ProtocolOnly) => {
            ("unknown", "unknown", "unknown", app.protocol_id)
        }
        (DemoEdition::Community, CommunityFallback::Unknown) => {
            ("unknown", "unknown", "unknown", "unknown")
        }
    }
}

fn demo_gateway_token_hash() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"netqmon-demo-gateway-token");
    hasher.finalize().into()
}

fn diurnal_factor(ts_ms: u64, start_hour: u32, end_hour: u32) -> f64 {
    // Use UTC+8 household rhythm so curves look natural across work/evening hours.
    let hour = (((ts_ms / HOUR_MS) + 8) % 24) as u32;
    let in_window = if start_hour < end_hour {
        hour >= start_hour && hour < end_hour
    } else {
        true
    };
    let wave = 0.5 + 0.5 * (((hour as f64 - 14.0) / 24.0) * std::f64::consts::TAU).cos();
    let evening_peak = if (19..=23).contains(&hour) { 1.35 } else { 1.0 };
    if in_window {
        (0.45 + 0.75 * wave) * evening_peak
    } else {
        0.08 + 0.06 * wave
    }
}

fn build_device_observations(observed_at: u64) -> Vec<DeviceObservation> {
    DEMO_DEVICES
        .iter()
        .map(|dev| DeviceObservation {
            mac: dev.mac.to_vec(),
            ip: dev.ip.octets().to_vec(),
            hostname: dev.hostname.to_owned(),
            last_seen_unix_ms: observed_at,
            dhcp: None,
        })
        .collect()
}

fn build_device_identities(observed_at: u64, edition: DemoEdition) -> Vec<DeviceIdentityUpdate> {
    DEMO_DEVICES
        .iter()
        .map(|dev| {
            if edition == DemoEdition::Community && dev.pro_only_fingerprint {
                let evidence = vec![DeviceEvidenceUpdate {
                    source: "oui".to_owned(),
                    field: "vendor".to_owned(),
                    value: dev.vendor.to_owned(),
                    confidence: 0.72,
                    observed_at,
                    metadata_json: "{}".to_owned(),
                }];
                let evidence_json = serde_json::to_string(&vec![serde_json::json!({
                    "source": "oui",
                    "field": "vendor",
                    "value": dev.vendor,
                    "confidence": 0.72,
                })])
                .unwrap_or_else(|_| "[]".to_owned());

                return DeviceIdentityUpdate {
                    mac: dev.mac.to_vec(),
                    vendor: Some(dev.vendor.to_owned()),
                    device_type: Some("unknown".to_owned()),
                    os_family: None,
                    model: None,
                    confidence: Some("low".to_owned()),
                    vendor_confidence: 0.72,
                    device_type_confidence: 0.0,
                    os_confidence: 0.0,
                    model_confidence: 0.0,
                    private_mac: false,
                    evidence_json,
                    evidence,
                };
            }

            let evidence = vec![
                DeviceEvidenceUpdate {
                    source: "dhcp".to_owned(),
                    field: "observation".to_owned(),
                    value: dev.hostname.to_owned(),
                    confidence: 0.95,
                    observed_at,
                    metadata_json: "{}".to_owned(),
                },
                DeviceEvidenceUpdate {
                    source: "oui".to_owned(),
                    field: "vendor".to_owned(),
                    value: dev.vendor.to_owned(),
                    confidence: 0.96,
                    observed_at,
                    metadata_json: "{}".to_owned(),
                },
                DeviceEvidenceUpdate {
                    source: "mdns".to_owned(),
                    field: "model".to_owned(),
                    value: dev.model.to_owned(),
                    confidence: 0.92,
                    observed_at,
                    metadata_json: "{}".to_owned(),
                },
                DeviceEvidenceUpdate {
                    source: "mdns".to_owned(),
                    field: "os_family".to_owned(),
                    value: dev.os_family.to_owned(),
                    confidence: 0.90,
                    observed_at,
                    metadata_json: "{}".to_owned(),
                },
                DeviceEvidenceUpdate {
                    source: "mdns".to_owned(),
                    field: "device_type".to_owned(),
                    value: dev.device_type.to_owned(),
                    confidence: 0.93,
                    observed_at,
                    metadata_json: "{}".to_owned(),
                },
            ];
            let evidence_json = serde_json::to_string(
                &evidence
                    .iter()
                    .map(|ev| {
                        serde_json::json!({
                            "source": ev.source,
                            "field": ev.field,
                            "value": ev.value,
                            "confidence": ev.confidence,
                        })
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| "[]".to_owned());

            DeviceIdentityUpdate {
                mac: dev.mac.to_vec(),
                vendor: Some(dev.vendor.to_owned()),
                device_type: Some(dev.device_type.to_owned()),
                os_family: Some(dev.os_family.to_owned()),
                model: Some(dev.model.to_owned()),
                confidence: Some("high".to_owned()),
                vendor_confidence: 0.96,
                device_type_confidence: 0.93,
                os_confidence: 0.90,
                model_confidence: 0.92,
                private_mac: false,
                evidence_json,
                evidence,
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn generate_slice_flows(
    ts_ms: u64,
    span_minutes: u64,
    is_recent_active: bool,
    now_ms: u64,
    edition: DemoEdition,
    flows_out: &mut Vec<FlowDelta>,
    attributions_out: &mut Vec<FlowAttribution>,
    dns_out: &mut Vec<DnsObservation>,
) {
    let t_sec = (ts_ms / 1_000) as f64;
    let bucket_idx = ts_ms / (span_minutes.max(1) * MINUTE_MS);

    for (dev_idx, dev) in DEMO_DEVICES.iter().enumerate() {
        let activity = diurnal_factor(ts_ms, dev.active_start_hour, dev.active_end_hour);

        for (app_pos, &app_id) in dev.apps.iter().enumerate() {
            let Some(app) = find_demo_app(app_id) else {
                continue;
            };
            let pair_seed =
                DEMO_SEED_BASE ^ hash64(dev_idx as u64 + 1) ^ hash_str(app.app_id).rotate_left(13);

            // Sparsify older slices slightly while keeping every device/app well represented.
            let presence = smooth_noise(pair_seed, t_sec, 1_800.0);
            if !is_recent_active && app_pos >= 2 && presence < 0.24 {
                continue;
            }

            let wave = smooth_noise(pair_seed ^ 0xA5A5_5A5A, t_sec, 900.0);
            let burst_raw = smooth_noise(pair_seed ^ 0x3C3C_C3C3, t_sec, 420.0);
            let burst = if burst_raw > 0.72 {
                1.0 + ((burst_raw - 0.72) / 0.28).powi(2) * 2.4
            } else {
                1.0
            };

            // Add a realistic recent upload spike on Synology NAS -> Cloudflare R2
            // (last 3 hours) so the Insights engine surfaces a real high-upload finding.
            let nas_backup_boost = if dev.hostname == "demo-synology-nas"
                && app.app_id == "cloudflare-backup"
                && now_ms.saturating_sub(ts_ms) <= 3 * HOUR_MS
            {
                4.2
            } else {
                1.0
            };

            let (min_bpm, max_bpm) = app.bytes_per_min;
            let base_bpm = min_bpm as f64 + (max_bpm - min_bpm) as f64 * (0.25 + 0.75 * wave);
            let total_bytes = (base_bpm
                * dev.traffic_weight
                * activity
                * burst
                * nas_backup_boost
                * span_minutes as f64)
                .round()
                .max(1_500.0) as u64;

            let up_ratio = (app.upload_ratio * dev.upload_bias).clamp(0.02, 0.94);
            let upload_bytes = ((total_bytes as f64) * up_ratio).round().max(320.0) as u64;
            let download_bytes = total_bytes.saturating_sub(upload_bytes).max(320);
            let packets = ((upload_bytes + download_bytes) / 1_120).max(4);

            let remote_idx =
                (hash64(pair_seed ^ bucket_idx) as usize) % app.remote_ips.len().max(1);
            let remote_ip = app.remote_ips[remote_idx];
            let domain_idx = (hash64(pair_seed ^ (bucket_idx >> 1)) as usize) % app.domains.len();
            let domain = app.domains[domain_idx];

            // Rotate client port slowly so flows have realistic session lifetimes (several minutes).
            let session_epoch = ts_ms / (15 * MINUTE_MS);
            let client_port = 32_768 + ((hash64(pair_seed ^ session_epoch) % 28_000) as u32);
            let session_start_ms = (session_epoch * 15 * MINUTE_MS).min(ts_ms);
            let lifecycle = if is_recent_active && now_ms.saturating_sub(ts_ms) <= 2 * MINUTE_MS {
                FlowLifecycle::Active
            } else {
                FlowLifecycle::Ended
            };
            let direction = if upload_bytes > download_bytes {
                Direction::Upload
            } else {
                Direction::Download
            };

            flows_out.push(FlowDelta {
                ip_version: 4,
                protocol: app.protocol,
                client_ip: dev.ip.octets().to_vec(),
                client_port,
                remote_ip: remote_ip.octets().to_vec(),
                remote_port: app.remote_port,
                direction: direction as i32,
                upload_bytes,
                download_bytes,
                packets,
                first_seen_unix_ms: session_start_ms,
                last_seen_unix_ms: ts_ms,
                tcp_flags: if app.protocol == 6 { 0x18 } else { 0 },
                lifecycle: lifecycle as i32,
                client_mac: dev.mac.to_vec(),
                protocol_hint: String::new(),
                scope: app.scope as i32,
                path_type: app.path_type as i32,
                nat: app.nat as i32,
                source_segment: app.source_segment.to_owned(),
                destination_segment: app.destination_segment.to_owned(),
                policy_flow_id: format!("demo-{dev_idx}-{app_pos}-{session_epoch}"),
            });

            let (eff_app, eff_cat, eff_org, eff_proto) = effective_app_for_edition(app, edition);
            let app_recognized = eff_app != "unknown";
            let proto_recognized = eff_proto != "unknown";

            attributions_out.push(FlowAttribution {
                domain: Some(domain.to_owned()),
                organization_id: eff_org.to_owned(),
                application_id: eff_app.to_owned(),
                category_id: eff_cat.to_owned(),
                traffic_role: if app_recognized {
                    app.traffic_role.to_owned()
                } else {
                    "unknown".to_owned()
                },
                protocol_id: eff_proto.to_owned(),
                organization_confidence: if eff_org == "unknown" { 0.0 } else { 0.96 },
                application_confidence: if app_recognized { 0.97 } else { 0.0 },
                protocol_confidence: if proto_recognized { 0.98 } else { 0.0 },
                confidence: if app_recognized {
                    0.97
                } else if proto_recognized {
                    0.70
                } else {
                    0.0
                },
                reason: if app_recognized {
                    app.reason.to_owned()
                } else if proto_recognized {
                    "protocol_fallback".to_owned()
                } else {
                    "unmatched".to_owned()
                },
                evidence_json: if app_recognized {
                    format!(r#"[{{"type":"{}","value":"{}"}}]"#, app.reason, domain)
                } else {
                    "[]".to_owned()
                },
            });

            if is_recent_active && dns_out.len() < 256 {
                dns_out.push(DnsObservation {
                    client_ip: dev.ip.octets().to_vec(),
                    domain: domain.to_owned(),
                    answer_ip: remote_ip.octets().to_vec(),
                    record_type: DnsRecordType::A as i32,
                    ttl_seconds: 300,
                    observed_at_unix_ms: ts_ms,
                });
            }
        }
    }
}

/// Seeds a fresh 7-day synthetic demo dataset into SQLite (control plane) and
/// the local `TrafficEngine` (journal + Parquet cold archive + projections)
/// using either `DemoEdition::Pro` or `DemoEdition::Community` recognition coverage.
///
/// Returns the next telemetry batch sequence number for ongoing runtime ticks.
pub(crate) fn seed_demo_storage(
    state: &CollectorState,
    now_ms: u64,
    edition: DemoEdition,
) -> Result<u64, String> {
    let aligned_now = (now_ms / MINUTE_MS) * MINUTE_MS;
    let start_ms = aligned_now.saturating_sub(DEMO_HISTORY_DAYS * DAY_MS);

    let mut sequence: u64 = 1;
    let device_observations = build_device_observations(aligned_now);
    let device_identities = build_device_identities(aligned_now, edition);

    let mut inner = state.lock();
    let Some(traffic_arc) = inner.traffic_store.clone() else {
        return Err("demo mode requires local traffic storage backend".to_owned());
    };
    let Storage::Sqlite(ref mut sqlite) = inner.storage else {
        return Err("demo mode requires SQLite control-plane storage".to_owned());
    };

    // 1. Register demo gateway in control-plane SQLite.
    let token_hash = demo_gateway_token_hash();
    sqlite
        .save_gateway(
            DEMO_GATEWAY_ID,
            DEMO_GATEWAY_NAME,
            DEMO_AGENT_VERSION,
            &token_hash,
            start_ms,
        )
        .map_err(|error| format!("save demo gateway: {error}"))?;
    sqlite
        .connection()
        .execute(
            "UPDATE gateways
             SET arch = ?1, kernel_version = ?2, openwrt_version = ?3,
                 status = 'online', last_seen = ?4
             WHERE id = ?5",
            rusqlite::params![
                "aarch64",
                DEMO_KERNEL_VERSION,
                DEMO_OPENWRT_VERSION,
                aligned_now as i64,
                DEMO_GATEWAY_ID
            ],
        )
        .map_err(|error| format!("update demo gateway metadata: {error}"))?;
    sqlite
        .record_gateway_public_address(DEMO_GATEWAY_ID, DEMO_GATEWAY_PUBLIC_ADDRESS, aligned_now)
        .map_err(|error| format!("record demo gateway public address: {error}"))?;

    // 2. Build compact multi-resolution batches spanning the full 7 days:
    //    - Days -7..-2 (5 days): 2-hour samples, 1 batch per day (5 batches)
    //    - Hours -48..-2 (46 hours): 30-minute samples, 1 batch per 8 hours (6 batches)
    //    - Hours -2..-0.5 (90 minutes): 2-minute samples (2 batches)
    //    - Last 30 minutes: 1-minute samples (1 batch)
    let mut windows: Vec<(u64, u64, u64, bool)> = Vec::new();
    let two_days_ago = aligned_now.saturating_sub(2 * DAY_MS);
    let two_hours_ago = aligned_now.saturating_sub(2 * HOUR_MS);
    let thirty_mins_ago = aligned_now.saturating_sub(30 * MINUTE_MS);

    let mut cursor = start_ms;
    while cursor < two_days_ago {
        let end = (cursor + DAY_MS).min(two_days_ago);
        windows.push((cursor, end, 120, false));
        cursor = end;
    }
    while cursor < two_hours_ago {
        let end = (cursor + 8 * HOUR_MS).min(two_hours_ago);
        windows.push((cursor, end, 30, false));
        cursor = end;
    }
    while cursor < thirty_mins_ago {
        let end = (cursor + 45 * MINUTE_MS).min(thirty_mins_ago);
        windows.push((cursor, end, 2, true));
        cursor = end;
    }
    if cursor < aligned_now {
        windows.push((cursor, aligned_now, 1, true));
    }

    let mut traffic = traffic_arc
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    for (win_idx, (win_start, win_end, step_min, is_recent)) in windows.into_iter().enumerate() {
        let mut flows = Vec::new();
        let mut attributions = Vec::new();
        let mut dns = Vec::new();

        let step_ms = step_min * MINUTE_MS;
        let mut ts = win_start;
        while ts < win_end {
            generate_slice_flows(
                ts,
                step_min,
                is_recent,
                aligned_now,
                edition,
                &mut flows,
                &mut attributions,
                &mut dns,
            );
            ts = ts.saturating_add(step_ms);
        }

        if flows.is_empty() {
            continue;
        }

        let include_devices = win_idx == 0 || is_recent;
        let batch = TelemetryBatch {
            gateway_id: DEMO_GATEWAY_ID.to_owned(),
            boot_id: DEMO_BOOT_ID.to_owned(),
            sequence,
            sent_at: win_end,
            agent_version: DEMO_AGENT_VERSION.to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows,
            dns_observations: dns,
            device_observations: if include_devices {
                device_observations.clone()
            } else {
                Vec::new()
            },
            health: None,
            device_discovery_observations: Vec::new(),
            probe_results: Vec::new(),
        };

        sqlite
            .persist_traffic_batch(
                &mut traffic.backend,
                &batch,
                &attributions,
                if include_devices {
                    &device_identities
                } else {
                    &[]
                },
                win_end,
            )
            .map_err(|error| format!("persist demo seed batch {sequence}: {error}"))?;
        sequence += 1;
    }

    // 3. Apply human-friendly display names, device_type_override, and realistic first_seen times.
    //    In Community mode, devices with `pro_only_fingerprint` keep generic hostname & no model/override.
    for (idx, dev) in DEMO_DEVICES.iter().enumerate() {
        let first_seen = start_ms.saturating_add((idx as u64) * 2 * HOUR_MS) as i64;
        let (display_name, device_type_override) =
            if edition == DemoEdition::Community && dev.pro_only_fingerprint {
                (None, None)
            } else {
                (Some(dev.display_name), dev.device_type_override)
            };
        sqlite
            .connection()
            .execute(
                "UPDATE devices
                 SET display_name = ?1,
                     device_type_override = ?2,
                     first_seen = MIN(first_seen, ?3),
                     last_seen = ?4
                 WHERE gateway_id = ?5 AND mac = ?6",
                rusqlite::params![
                    display_name,
                    device_type_override,
                    first_seen,
                    aligned_now as i64,
                    DEMO_GATEWAY_ID,
                    dev.mac.as_slice(),
                ],
            )
            .map_err(|error| format!("update demo device {}: {error}", dev.hostname))?;
    }

    // 4. Guarantee sensitive tables are completely empty.
    for table in ["users", "auth_sessions", "settings"] {
        let sql = format!("DELETE FROM {table}");
        sqlite
            .connection()
            .execute(&sql, [])
            .map_err(|error| format!("clear demo {table}: {error}"))?;
    }

    // 5. Declare the synthesized 7-day history as confirmed session detail.
    //    Demo traffic never goes through live eviction, so without the durable
    //    marker every window before the first maintenance tick would report
    //    unconfirmed completeness in the storage status and flow coverage.
    traffic
        .backend
        .confirm_session_detail_from(i64::try_from(start_ms).unwrap_or(i64::MAX), aligned_now)
        .map_err(|error| format!("confirm demo session detail history: {error}"))?;

    traffic
        .backend
        .flush()
        .map_err(|error| format!("flush demo traffic engine: {error}"))?;
    let _ = sqlite
        .connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

    tracing::info!(
        edition = edition.as_str(),
        batches = sequence - 1,
        devices = DEMO_DEVICES.len(),
        apps = DEMO_APPS.len(),
        history_days = DEMO_HISTORY_DAYS,
        "Demo synthetic storage initialized"
    );
    Ok(sequence)
}

/// Computes actual 24h recognized-byte percentage & identified app counts directly
/// from the seeded Pro and Community `TrafficEngine` instances.
pub(crate) fn compute_comparison_summary(
    pro_state: &CollectorState,
    community_state: &CollectorState,
    now_ms: u64,
) -> DemoComparisonSummary {
    fn measure_state(state: &CollectorState, now_ms: u64) -> (u8, usize) {
        let Some(traffic_arc) = state.traffic_queries.as_ref() else {
            return (0, 0);
        };
        let traffic = traffic_arc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(engine) = QueryEngine::new(QueryLimits::from_env()) else {
            return (0, 0);
        };
        let window = TimeWindow {
            from_ms: now_ms.saturating_sub(DAY_MS) as i64,
            to_ms: (now_ms + MINUTE_MS) as i64,
        };
        let Ok(result) = engine.execute_rollup(
            &traffic.backend,
            QueryPlan {
                window,
                tier: None,
                dimension: Dimension::ApplicationProtocol,
                limit: 1000,
                offset: 0,
            },
            RollupProjection::default(),
        ) else {
            return (0, 0);
        };
        let mut total_bytes: u128 = 0;
        let mut recognized_bytes: u128 = 0;
        let mut recognized_apps = std::collections::HashSet::new();
        for row in &result.rows {
            let bytes =
                u128::from(row.traffic.upload_bytes) + u128::from(row.traffic.download_bytes);
            total_bytes += bytes;
            if let netqmon_storage::query::FactKey::ApplicationProtocol(app_id, _) = row.traffic.key
                && let Some(app_name) = traffic.backend.resolve(
                    netqmon_storage::engine::DictionaryKind::Application,
                    app_id.0,
                )
                && !app_name.is_empty()
                && app_name != "unknown"
            {
                recognized_bytes += bytes;
                recognized_apps.insert(app_name.to_owned());
            }
        }
        let pct = if total_bytes == 0 {
            0
        } else {
            ((recognized_bytes * 100 + total_bytes / 2) / total_bytes).min(100) as u8
        };
        (pct, recognized_apps.len())
    }

    let (pro_pct, pro_apps) = measure_state(pro_state, now_ms);
    let (comm_pct, comm_apps) = measure_state(community_state, now_ms);
    let pro_devices = DEMO_DEVICES.len();
    let comm_devices = DEMO_DEVICES
        .iter()
        .filter(|d| !d.pro_only_fingerprint)
        .count();

    DemoComparisonSummary {
        pro_recognized_pct: pro_pct,
        community_recognized_pct: comm_pct,
        pro_app_count: pro_apps,
        community_app_count: comm_apps,
        pro_detailed_devices: pro_devices,
        community_detailed_devices: comm_devices,
        total_devices: DEMO_DEVICES.len(),
    }
}

/// Appends one fresh minute of synthetic traffic & DNS into SQLite + `TrafficEngine`.
pub(crate) fn ingest_demo_minute(
    state: &CollectorState,
    sequence: u64,
    now_ms: u64,
    run_retention: bool,
    edition: DemoEdition,
) -> Result<(), String> {
    let aligned_now = (now_ms / MINUTE_MS) * MINUTE_MS;
    let mut flows = Vec::new();
    let mut attributions = Vec::new();
    let mut dns = Vec::new();
    generate_slice_flows(
        aligned_now,
        1,
        true,
        aligned_now,
        edition,
        &mut flows,
        &mut attributions,
        &mut dns,
    );

    if flows.is_empty() {
        return Ok(());
    }

    let batch = TelemetryBatch {
        gateway_id: DEMO_GATEWAY_ID.to_owned(),
        boot_id: DEMO_BOOT_ID.to_owned(),
        sequence,
        sent_at: aligned_now,
        agent_version: DEMO_AGENT_VERSION.to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows,
        dns_observations: dns,
        device_observations: build_device_observations(aligned_now),
        health: None,
        device_discovery_observations: Vec::new(),
        probe_results: Vec::new(),
    };

    let mut inner = state.lock();
    let Some(traffic_arc) = inner.traffic_store.clone() else {
        return Ok(());
    };
    let Storage::Sqlite(ref mut sqlite) = inner.storage else {
        return Ok(());
    };
    let mut traffic = traffic_arc
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    sqlite
        .persist_traffic_batch(
            &mut traffic.backend,
            &batch,
            &attributions,
            &[],
            aligned_now,
        )
        .map_err(|error| format!("persist demo live minute {sequence}: {error}"))?;
    let _ = sqlite.connection().execute(
        "UPDATE gateways SET status = 'online', last_seen = ?1 WHERE id = ?2",
        rusqlite::params![aligned_now as i64, DEMO_GATEWAY_ID],
    );

    if run_retention {
        let policy = RetentionPolicy {
            flow_sessions_days: DEMO_HISTORY_DAYS as u32,
            dns_days: DEMO_HISTORY_DAYS as u32,
            minute_days: DEMO_HISTORY_DAYS as u32,
            hour_days: DEMO_HISTORY_DAYS as u32,
            day_days: DEMO_HISTORY_DAYS as u32,
        };
        if let Err(error) = traffic.apply_flow_sessions_retention(aligned_now, &policy) {
            tracing::warn!(%error, edition = edition.as_str(), "demo retention sweep failed");
        }
        let _ = sqlite.prune_dns_observations(aligned_now, DEMO_HISTORY_DAYS as u32, 2_000);
        let _ = sqlite
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }
    Ok(())
}

/// Spawns the background freshness task that appends 1 minute of synthetic
/// traffic every minute into both Pro and Community demo engines so they remain
/// byte-for-byte synchronized with bounded 7-day rolling retention.
pub(crate) fn spawn_demo_dual_ingestion_task(
    pro_state: CollectorState,
    community_state: CollectorState,
    mut next_sequence: u64,
) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(DEMO_INGEST_INTERVAL);
        ticker.tick().await;
        let mut ticks: u64 = 0;

        loop {
            ticker.tick().await;
            ticks += 1;
            let now_ms = unix_time_ms();
            let seq = next_sequence;
            next_sequence += 1;
            let run_retention = ticks % DEMO_RETENTION_EVERY_TICKS == 0;
            let pro_clone = pro_state.clone();
            let comm_clone = community_state.clone();
            match tokio::task::spawn_blocking(move || {
                let pro_res =
                    ingest_demo_minute(&pro_clone, seq, now_ms, run_retention, DemoEdition::Pro);
                let comm_res = ingest_demo_minute(
                    &comm_clone,
                    seq,
                    now_ms,
                    run_retention,
                    DemoEdition::Community,
                );
                for (edition, state) in [
                    (DemoEdition::Pro, &pro_clone),
                    (DemoEdition::Community, &comm_clone),
                ] {
                    if let Err(error) = crate::demo::behaviors::refresh(state) {
                        tracing::warn!(%error, edition = edition.as_str(), "demo behavior refresh failed");
                    }
                }
                pro_res.and(comm_res)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, seq, "demo minute ingestion failed"),
                Err(error) => tracing::warn!(%error, seq, "demo minute ingestion task panicked"),
            }
        }
    });
}

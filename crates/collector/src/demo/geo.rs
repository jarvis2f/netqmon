use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use netqmon_geo::{GeoError, GeoProvider, GeoRecord};

#[derive(Clone, Copy)]
struct GeoEntry {
    ip: Ipv4Addr,
    country_code: &'static str,
    country_en: &'static str,
    country_zh: &'static str,
    region_en: &'static str,
    region_zh: &'static str,
    city_en: &'static str,
    city_zh: &'static str,
    latitude: f64,
    longitude: f64,
    asn: u32,
    organization: &'static str,
}

const DEMO_GEO_ENTRIES: &[GeoEntry] = &[
    // Google / YouTube
    GeoEntry {
        ip: Ipv4Addr::new(142, 250, 70, 206),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "California",
        region_zh: "加利福尼亚州",
        city_en: "Mountain View",
        city_zh: "山景城",
        latitude: 37.4056,
        longitude: -122.0775,
        asn: 15169,
        organization: "Google LLC",
    },
    GeoEntry {
        ip: Ipv4Addr::new(172, 217, 167, 78),
        country_code: "AU",
        country_en: "Australia",
        country_zh: "澳大利亚",
        region_en: "New South Wales",
        region_zh: "新南威尔士州",
        city_en: "Sydney",
        city_zh: "悉尼",
        latitude: -33.8688,
        longitude: 151.2093,
        asn: 15169,
        organization: "Google LLC",
    },
    GeoEntry {
        ip: Ipv4Addr::new(8, 8, 8, 8),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "California",
        region_zh: "加利福尼亚州",
        city_en: "Mountain View",
        city_zh: "山景城",
        latitude: 37.3861,
        longitude: -122.0839,
        asn: 15169,
        organization: "Google LLC",
    },
    // Netflix
    GeoEntry {
        ip: Ipv4Addr::new(54, 240, 197, 35),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "California",
        region_zh: "加利福尼亚州",
        city_en: "Los Gatos",
        city_zh: "洛斯加托斯",
        latitude: 37.2358,
        longitude: -121.9624,
        asn: 2906,
        organization: "Netflix Streaming Services Inc.",
    },
    GeoEntry {
        ip: Ipv4Addr::new(23, 246, 0, 128),
        country_code: "SG",
        country_en: "Singapore",
        country_zh: "新加坡",
        region_en: "Central Singapore",
        region_zh: "新加坡",
        city_en: "Singapore",
        city_zh: "新加坡",
        latitude: 1.3521,
        longitude: 103.8198,
        asn: 2906,
        organization: "Netflix Streaming Services Inc.",
    },
    // Bilibili
    GeoEntry {
        ip: Ipv4Addr::new(119, 3, 70, 188),
        country_code: "CN",
        country_en: "China",
        country_zh: "中国",
        region_en: "Shanghai",
        region_zh: "上海",
        city_en: "Shanghai",
        city_zh: "上海",
        latitude: 31.2304,
        longitude: 121.4737,
        asn: 45102,
        organization: "Bilibili Inc.",
    },
    GeoEntry {
        ip: Ipv4Addr::new(47, 100, 199, 149),
        country_code: "CN",
        country_en: "China",
        country_zh: "中国",
        region_en: "Zhejiang",
        region_zh: "浙江省",
        city_en: "Hangzhou",
        city_zh: "杭州",
        latitude: 30.2741,
        longitude: 120.1551,
        asn: 37963,
        organization: "Alibaba Cloud LLC",
    },
    // GitHub
    GeoEntry {
        ip: Ipv4Addr::new(140, 82, 121, 4),
        country_code: "NL",
        country_en: "Netherlands",
        country_zh: "荷兰",
        region_en: "North Holland",
        region_zh: "北荷兰省",
        city_en: "Amsterdam",
        city_zh: "阿姆斯特丹",
        latitude: 52.3676,
        longitude: 4.9041,
        asn: 36459,
        organization: "GitHub, Inc.",
    },
    GeoEntry {
        ip: Ipv4Addr::new(20, 205, 243, 166),
        country_code: "SG",
        country_en: "Singapore",
        country_zh: "新加坡",
        region_en: "Central Singapore",
        region_zh: "新加坡",
        city_en: "Singapore",
        city_zh: "新加坡",
        latitude: 1.2897,
        longitude: 103.8501,
        asn: 8075,
        organization: "Microsoft Corporation",
    },
    // OpenAI
    GeoEntry {
        ip: Ipv4Addr::new(104, 18, 32, 47),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "California",
        region_zh: "加利福尼亚州",
        city_en: "San Francisco",
        city_zh: "旧金山",
        latitude: 37.7749,
        longitude: -122.4194,
        asn: 13335,
        organization: "Cloudflare, Inc.",
    },
    // Steam / Valve
    GeoEntry {
        ip: Ipv4Addr::new(155, 133, 248, 36),
        country_code: "JP",
        country_en: "Japan",
        country_zh: "日本",
        region_en: "Tokyo",
        region_zh: "东京都",
        city_en: "Tokyo",
        city_zh: "东京",
        latitude: 35.6762,
        longitude: 139.6503,
        asn: 32590,
        organization: "Valve Corporation",
    },
    GeoEntry {
        ip: Ipv4Addr::new(162, 254, 197, 36),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "Washington",
        region_zh: "华盛顿州",
        city_en: "Seattle",
        city_zh: "西雅图",
        latitude: 47.6062,
        longitude: -122.3321,
        asn: 32590,
        organization: "Valve Corporation",
    },
    // PlayStation Network
    GeoEntry {
        ip: Ipv4Addr::new(23, 62, 165, 92),
        country_code: "JP",
        country_en: "Japan",
        country_zh: "日本",
        region_en: "Tokyo",
        region_zh: "东京都",
        city_en: "Tokyo",
        city_zh: "东京",
        latitude: 35.6895,
        longitude: 139.6917,
        asn: 20940,
        organization: "Sony Interactive Entertainment",
    },
    // Nintendo eShop
    GeoEntry {
        ip: Ipv4Addr::new(104, 121, 93, 18),
        country_code: "JP",
        country_en: "Japan",
        country_zh: "日本",
        region_en: "Kyoto",
        region_zh: "京都府",
        city_en: "Kyoto",
        city_zh: "京都",
        latitude: 35.0116,
        longitude: 135.7681,
        asn: 16625,
        organization: "Nintendo Co., Ltd.",
    },
    // Spotify
    GeoEntry {
        ip: Ipv4Addr::new(35, 186, 224, 25),
        country_code: "SE",
        country_en: "Sweden",
        country_zh: "瑞典",
        region_en: "Stockholm",
        region_zh: "斯德哥尔摩",
        city_en: "Stockholm",
        city_zh: "斯德哥尔摩",
        latitude: 59.3293,
        longitude: 18.0686,
        asn: 15169,
        organization: "Spotify AB",
    },
    // Apple iCloud / Apple Music
    GeoEntry {
        ip: Ipv4Addr::new(17, 253, 144, 10),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "California",
        region_zh: "加利福尼亚州",
        city_en: "Cupertino",
        city_zh: "库比蒂诺",
        latitude: 37.3230,
        longitude: -122.0322,
        asn: 714,
        organization: "Apple Inc.",
    },
    GeoEntry {
        ip: Ipv4Addr::new(17, 248, 185, 72),
        country_code: "HK",
        country_en: "Hong Kong",
        country_zh: "中国香港",
        region_en: "Hong Kong",
        region_zh: "香港",
        city_en: "Hong Kong",
        city_zh: "香港",
        latitude: 22.3193,
        longitude: 114.1694,
        asn: 714,
        organization: "Apple Inc.",
    },
    // Slack / AWS
    GeoEntry {
        ip: Ipv4Addr::new(54, 192, 151, 42),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "Virginia",
        region_zh: "弗吉尼亚州",
        city_en: "Ashburn",
        city_zh: "阿什本",
        latitude: 39.0438,
        longitude: -77.4874,
        asn: 16509,
        organization: "Amazon.com, Inc.",
    },
    // Discord
    GeoEntry {
        ip: Ipv4Addr::new(162, 159, 136, 234),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "California",
        region_zh: "加利福尼亚州",
        city_en: "San Jose",
        city_zh: "圣何塞",
        latitude: 37.3382,
        longitude: -121.8863,
        asn: 13335,
        organization: "Cloudflare, Inc.",
    },
    // WeChat / Tencent
    GeoEntry {
        ip: Ipv4Addr::new(101, 32, 104, 41),
        country_code: "HK",
        country_en: "Hong Kong",
        country_zh: "中国香港",
        region_en: "Hong Kong",
        region_zh: "香港",
        city_en: "Hong Kong",
        city_zh: "香港",
        latitude: 22.2855,
        longitude: 114.1577,
        asn: 132203,
        organization: "Tencent Cloud Computing",
    },
    // Telegram
    GeoEntry {
        ip: Ipv4Addr::new(149, 154, 167, 51),
        country_code: "GB",
        country_en: "United Kingdom",
        country_zh: "英国",
        region_en: "England",
        region_zh: "英格兰",
        city_en: "London",
        city_zh: "伦敦",
        latitude: 51.5074,
        longitude: -0.1278,
        asn: 62041,
        organization: "Telegram Messenger Inc",
    },
    // Cloudflare DNS & R2 Backup
    GeoEntry {
        ip: Ipv4Addr::new(1, 1, 1, 1),
        country_code: "AU",
        country_en: "Australia",
        country_zh: "澳大利亚",
        region_en: "New South Wales",
        region_zh: "新南威尔士州",
        city_en: "Sydney",
        city_zh: "悉尼",
        latitude: -33.8688,
        longitude: 151.2093,
        asn: 13335,
        organization: "Cloudflare, Inc.",
    },
    GeoEntry {
        ip: Ipv4Addr::new(172, 64, 148, 92),
        country_code: "DE",
        country_en: "Germany",
        country_zh: "德国",
        region_en: "Hesse",
        region_zh: "黑森州",
        city_en: "Frankfurt",
        city_zh: "法兰克福",
        latitude: 50.1109,
        longitude: 8.6821,
        asn: 13335,
        organization: "Cloudflare, Inc.",
    },
    // Docker Hub
    GeoEntry {
        ip: Ipv4Addr::new(52, 55, 168, 20),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "Virginia",
        region_zh: "弗吉尼亚州",
        city_en: "Ashburn",
        city_zh: "阿什本",
        latitude: 39.0438,
        longitude: -77.4874,
        asn: 14618,
        organization: "Amazon.com, Inc.",
    },
    // Zoom
    GeoEntry {
        ip: Ipv4Addr::new(170, 114, 52, 2),
        country_code: "AU",
        country_en: "Australia",
        country_zh: "澳大利亚",
        region_en: "Victoria",
        region_zh: "维多利亚州",
        city_en: "Melbourne",
        city_zh: "墨尔本",
        latitude: -37.8136,
        longitude: 144.9631,
        asn: 30103,
        organization: "Zoom Video Communications",
    },
    // Microsoft 365
    GeoEntry {
        ip: Ipv4Addr::new(52, 96, 165, 130),
        country_code: "US",
        country_en: "United States",
        country_zh: "美国",
        region_en: "Washington",
        region_zh: "华盛顿州",
        city_en: "Redmond",
        city_zh: "雷德蒙德",
        latitude: 47.6740,
        longitude: -122.1215,
        asn: 8075,
        organization: "Microsoft Corporation",
    },
    // Twitch
    GeoEntry {
        ip: Ipv4Addr::new(151, 101, 194, 167),
        country_code: "FR",
        country_en: "France",
        country_zh: "法国",
        region_en: "Ile-de-France",
        region_zh: "法兰西岛",
        city_en: "Paris",
        city_zh: "巴黎",
        latitude: 48.8566,
        longitude: 2.3522,
        asn: 54113,
        organization: "Fastly, Inc.",
    },
    // WireGuard / Tailscale Corporate Tunnel endpoint
    GeoEntry {
        ip: Ipv4Addr::new(198, 51, 100, 44),
        country_code: "DE",
        country_en: "Germany",
        country_zh: "德国",
        region_en: "Bavaria",
        region_zh: "巴伐利亚州",
        city_en: "Munich",
        city_zh: "慕尼黑",
        latitude: 48.1351,
        longitude: 11.5820,
        asn: 24940,
        organization: "Hetzner Online GmbH",
    },
    GeoEntry {
        ip: Ipv4Addr::new(203, 0, 113, 88),
        country_code: "JP",
        country_en: "Japan",
        country_zh: "日本",
        region_en: "Osaka",
        region_zh: "大阪府",
        city_en: "Osaka",
        city_zh: "大阪",
        latitude: 34.6937,
        longitude: 135.5023,
        asn: 2516,
        organization: "KDDI Corporation",
    },
    // BitTorrent / P2P peers (trigger realistic P2P insights)
    GeoEntry {
        ip: Ipv4Addr::new(185, 220, 101, 45),
        country_code: "NL",
        country_en: "Netherlands",
        country_zh: "荷兰",
        region_en: "North Holland",
        region_zh: "北荷兰省",
        city_en: "Amsterdam",
        city_zh: "阿姆斯特丹",
        latitude: 52.3702,
        longitude: 4.8952,
        asn: 60729,
        organization: "WorldStream B.V.",
    },
    GeoEntry {
        ip: Ipv4Addr::new(91, 198, 174, 192),
        country_code: "PL",
        country_en: "Poland",
        country_zh: "波兰",
        region_en: "Masovian",
        region_zh: "马佐夫舍省",
        city_en: "Warsaw",
        city_zh: "华沙",
        latitude: 52.2297,
        longitude: 21.0122,
        asn: 43821,
        organization: "Wikimedia Foundation",
    },
    // Aqara IoT Cloud
    GeoEntry {
        ip: Ipv4Addr::new(47, 74, 211, 34),
        country_code: "SG",
        country_en: "Singapore",
        country_zh: "新加坡",
        region_en: "Central Singapore",
        region_zh: "新加坡",
        city_en: "Singapore",
        city_zh: "新加坡",
        latitude: 1.3521,
        longitude: 103.8198,
        asn: 45102,
        organization: "Alibaba Cloud Singapore",
    },
    // Synthetic gateway WAN address (RFC 5737 documentation range).
    GeoEntry {
        ip: Ipv4Addr::new(203, 0, 113, 42),
        country_code: "AU",
        country_en: "Australia",
        country_zh: "澳大利亚",
        region_en: "New South Wales",
        region_zh: "新南威尔士州",
        city_en: "Sydney",
        city_zh: "悉尼",
        latitude: -33.8688,
        longitude: 151.2093,
        asn: 1221,
        organization: "Telstra Pty Ltd",
    },
];

/// Offline deterministic GeoIP provider for all synthetic demo destinations.
pub(crate) struct DemoGeoProvider {
    entries: HashMap<IpAddr, GeoEntry>,
}

impl DemoGeoProvider {
    pub(crate) fn new() -> Self {
        let mut entries = HashMap::with_capacity(DEMO_GEO_ENTRIES.len());
        for &entry in DEMO_GEO_ENTRIES {
            entries.insert(IpAddr::V4(entry.ip), entry);
        }
        Self { entries }
    }
}

impl GeoProvider for DemoGeoProvider {
    fn lookup(&self, ip: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        self.lookup_with_lang(ip, None)
    }

    fn lookup_with_lang(
        &self,
        ip: IpAddr,
        lang: Option<&str>,
    ) -> Result<Option<GeoRecord>, GeoError> {
        let Some(entry) = self.entries.get(&ip) else {
            return Ok(None);
        };
        let is_zh = lang.is_some_and(|tag| tag.to_ascii_lowercase().starts_with("zh"));
        Ok(Some(GeoRecord {
            country_code: Some(entry.country_code.to_owned()),
            country_name: Some(
                if is_zh {
                    entry.country_zh
                } else {
                    entry.country_en
                }
                .to_owned(),
            ),
            region: Some(
                if is_zh {
                    entry.region_zh
                } else {
                    entry.region_en
                }
                .to_owned(),
            ),
            city: Some(if is_zh { entry.city_zh } else { entry.city_en }.to_owned()),
            latitude: Some(entry.latitude),
            longitude: Some(entry.longitude),
            asn: Some(entry.asn),
            organization: Some(entry.organization.to_owned()),
        }))
    }

    fn is_enabled(&self) -> bool {
        true
    }
}

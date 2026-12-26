use crate::config::{env_bool, env_number, env_string};
use anyhow::{Result, ensure};
use netqmon_protocol::{
    quality::{defaults, validate_settings},
    v1::{QualitySettings, QualityTarget},
};
use serde::{Deserialize, Deserializer, de::Error};
use std::{ffi::OsString, net::IpAddr};

const FIELDS: &[&str] = &[
    "enabled",
    "passive_enabled",
    "active_enabled",
    "deep_enabled",
    "retransmission_enabled",
    "congestion_enabled",
    "upload_bps",
    "download_bps",
    "targets",
];

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkQualityLocalConfig {
    pub enabled: Option<bool>,
    pub passive_enabled: Option<bool>,
    pub active_enabled: Option<bool>,
    pub deep_enabled: Option<bool>,
    pub retransmission_enabled: Option<bool>,
    pub congestion_enabled: Option<bool>,
    pub remote_config_enabled: Option<bool>,
    pub allow_external_targets: Option<bool>,
    pub locked_fields: Vec<String>,
    pub allowlist: Option<Vec<IpAddr>>,
    pub denylist: Vec<IpAddr>,
    pub allowed_wans: Option<Vec<String>>,
    pub allowed_methods: Option<Vec<String>>,
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
    pub max_concurrent_probes: Option<usize>,
    pub max_targets: Option<usize>,
    pub max_probe_streams: Option<usize>,
    pub queue_max_bytes: Option<usize>,
    pub timeout_ms: Option<u32>,
    pub handshake_timeout_seconds: Option<u32>,
    pub interface_interval_seconds: Option<u64>,
    #[serde(deserialize_with = "local_targets")]
    pub targets: Option<Vec<QualityTarget>>,
    pub source_address: Option<IpAddr>,
    pub dns_tcp_fallback: Option<bool>,
}
// The generated message contains only equality-preserving scalar fields.
impl Eq for NetworkQualityLocalConfig {}

// TOML and UCI may group methods by endpoint. The wire format assigns
// a stable, distinct id to each method and requires explicit confirmation.
fn local_targets<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<QualityTarget>>, D::Error> {
    let mut result = Vec::new();
    for mut fields in Vec::<serde_json::Map<String, serde_json::Value>>::deserialize(d)? {
        let grouped = fields.remove("methods");
        if grouped.is_some() && fields.contains_key("method") {
            return Err(D::Error::custom("use either method or methods"));
        }
        let methods: Vec<String> = match grouped {
            Some(value) => serde_json::from_value(value).map_err(D::Error::custom)?,
            None => vec![
                fields
                    .remove("method")
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .ok_or_else(|| D::Error::custom("missing quality method"))?,
            ],
        };
        if methods.is_empty() || methods.len() + result.len() > 8 {
            return Err(D::Error::custom("invalid quality target count"));
        }
        let mut intervals = Vec::new();
        for method in &methods {
            intervals.push(fields.remove(&format!("{method}_interval_seconds")));
        }
        let explicit = fields.contains_key("confirmed");
        let base: QualityTarget =
            serde_json::from_value(fields.into()).map_err(D::Error::custom)?;
        let multiple = methods.len() > 1;
        for (method, interval) in methods.into_iter().zip(intervals) {
            let mut target = base.clone();
            if multiple {
                target.id = format!("{}-{method}", base.id);
            }
            target.method = method;
            if let Some(value) = interval {
                target.interval_seconds =
                    serde_json::from_value(value).map_err(D::Error::custom)?;
            }
            if !explicit {
                target.confirmed = target.enabled;
            }
            result.push(target);
        }
    }
    Ok(Some(result))
}

impl NetworkQualityLocalConfig {
    pub(crate) fn apply_env(&mut self, get: &impl Fn(&str) -> Option<OsString>) -> Result<()> {
        macro_rules! fields {
            ($parse:ident, $($key:ident),+) => {
                $(
                    let name = format!("NETQMON_QUALITY_{}", stringify!($key).to_ascii_uppercase());
                    if let Some(value) = $parse(get, &name)? {
                        self.$key = Some(value);
                    }
                )+
            };
        }
        fields!(
            env_bool,
            enabled,
            passive_enabled,
            active_enabled,
            deep_enabled,
            retransmission_enabled,
            congestion_enabled,
            remote_config_enabled,
            allow_external_targets,
            dns_tcp_fallback
        );
        fields!(
            env_number,
            upload_bps,
            download_bps,
            max_concurrent_probes,
            max_targets,
            max_probe_streams,
            queue_max_bytes,
            timeout_ms,
            handshake_timeout_seconds,
            interface_interval_seconds,
            source_address
        );
        if let Some(v) = env_string(get, "NETQMON_QUALITY_TARGETS")? {
            let mut input = serde_json::Deserializer::from_str(&v);
            self.targets = local_targets(&mut input)?;
            input.end()?;
        }
        macro_rules! json {
            ($($key:ident),+) => {
                $(
                    let name = format!("NETQMON_QUALITY_{}", stringify!($key).to_ascii_uppercase());
                    if let Some(value) = env_string(get, &name)? {
                        self.$key = serde_json::from_str(&value)?;
                    }
                )+
            };
        }
        json!(
            allowed_wans,
            allowed_methods,
            allowlist,
            denylist,
            locked_fields
        );
        Ok(())
    }
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.locked_fields
                .iter()
                .all(|f| FIELDS.contains(&f.as_str())),
            "invalid quality lock"
        );
        ensure!(
            (1..=4).contains(&self.max_concurrent_probes.unwrap_or(4))
                && (1..=8).contains(&self.max_targets.unwrap_or(8))
                && (1..=32).contains(&self.max_probe_streams.unwrap_or(16))
                && (4096..=1_048_576).contains(&self.queue_max_bytes.unwrap_or(1_048_576))
                && (200..=10_000).contains(&self.timeout_ms.unwrap_or(2000))
                && (3..=30).contains(&self.handshake_timeout_seconds.unwrap_or(10))
                && (5..=60).contains(&self.interface_interval_seconds.unwrap_or(5)),
            "invalid quality limits"
        );
        ensure!(
            self.allowed_wans
                .as_ref()
                .is_none_or(|names| names.len() <= 8
                    && names
                        .iter()
                        .all(|name| name.len() <= 15 && netqmon_protocol::quality::valid_id(name))),
            "invalid quality WAN"
        );
        ensure!(
            self.allowed_methods.as_ref().is_none_or(|names| names
                .iter()
                .all(|name| matches!(name.as_str(), "tcp" | "icmp" | "dns" | "https"))),
            "invalid quality method"
        );
        let s = self.local();
        validate_settings(&s).map_err(anyhow::Error::msg)?;
        ensure!(
            s.targets.len() <= self.limit(),
            "quality target limit exceeded"
        );
        Ok(())
    }
    fn limit(&self) -> usize {
        self.max_targets
            .unwrap_or(8)
            .min(self.max_probe_streams.unwrap_or(16))
    }
    fn local(&self) -> QualitySettings {
        let mut s = defaults();
        macro_rules! overrides {
            ($($key:ident),+) => {
                $(
                    if let Some(v) = self.$key { s.$key = v; }
                )+
            };
        }
        overrides!(
            enabled,
            passive_enabled,
            active_enabled,
            deep_enabled,
            retransmission_enabled,
            congestion_enabled,
            upload_bps,
            download_bps
        );
        s.targets = self.targets.clone().unwrap_or_default();
        for t in &mut s.targets {
            if t.timeout_ms == 0 {
                t.timeout_ms = self.timeout_ms.unwrap_or(2000);
            }
            if t.interval_seconds == 0 {
                t.interval_seconds = if t.method == "icmp" { 5 } else { 30 };
            }
            if t.port == 0 {
                t.port = match t.method.as_str() {
                    "https" => 443,
                    "dns" => 53,
                    _ => 0,
                };
            }
        }
        s
    }
    #[must_use]
    pub fn locks(&self) -> Vec<String> {
        let mut locks = self.locked_fields.clone();
        macro_rules! explicit {
            ($($key:ident),+) => {
                $(
                    if self.$key.is_some() { locks.push(stringify!($key).into()); }
                )+
            };
        }
        explicit!(
            enabled,
            passive_enabled,
            active_enabled,
            deep_enabled,
            retransmission_enabled,
            congestion_enabled,
            upload_bps,
            download_bps,
            targets
        );
        locks.sort();
        locks.dedup();
        locks
    }
    #[must_use]
    pub fn effective_config(
        &self,
        desired: Option<&QualitySettings>,
        features: &[String],
    ) -> QualitySettings {
        let mut s = self.local();
        if let Some(d) = desired
            .filter(|d| self.remote_config_enabled != Some(false) && validate_settings(d).is_ok())
        {
            let locks = self.locks();
            macro_rules! merge {
                ($($key:ident),+) => {
                    $(
                        if !locks.iter().any(|v| v == stringify!($key)) { s.$key.clone_from(&d.$key); }
                    )+
                };
            }
            merge!(
                enabled,
                passive_enabled,
                active_enabled,
                deep_enabled,
                retransmission_enabled,
                congestion_enabled,
                upload_bps,
                download_bps,
                targets
            );
        }
        s.targets.truncate(self.limit());
        for t in &mut s.targets {
            t.timeout_ms = t.timeout_ms.min(self.timeout_ms.unwrap_or(10_000));
            t.enabled &= t.confirmed
                && self
                    .allowed_methods
                    .as_ref()
                    .is_none_or(|v| v.contains(&t.method))
                && self
                    .allowed_wans
                    .as_ref()
                    .is_none_or(|v| v.contains(&t.path) && !t.path.is_empty())
                && t.host.parse().map_or_else(
                    |_| {
                        matches!(
                            t.host.as_str(),
                            "upstream-gateway.invalid" | "system-dns.invalid"
                        ) || self.allow_external_targets != Some(false)
                            || self.allowlist.is_some()
                    },
                    |ip| self.permits(ip, t),
                );
        }
        s.passive_enabled &= s.enabled;
        s.active_enabled &= s.enabled;
        s.deep_enabled &= s.passive_enabled && features.iter().any(|v| v == "deep");
        s.retransmission_enabled &=
            s.deep_enabled && features.iter().any(|v| v == "retransmission");
        s.congestion_enabled &= s.active_enabled
            && s.targets.iter().any(|t| t.enabled)
            && features.iter().any(|v| v == "congestion");
        s
    }
    #[must_use]
    pub fn permits(&self, ip: IpAddr, t: &QualityTarget) -> bool {
        self.permits_address(ip, t, false)
    }
    // Only the probe executor resolves these names from local system state.
    // WAN availability and ordinary hostname resolution use strict permits().
    pub(super) fn permits_probe(&self, ip: IpAddr, t: &QualityTarget) -> bool {
        let preset = match (t.host.as_str(), t.method.as_str(), t.port) {
            ("upstream-gateway.invalid", "icmp", _) => !ip.is_loopback(),
            ("system-dns.invalid", "dns", 53) => true,
            _ => false,
        };
        self.permits_address(ip, t, preset)
    }
    fn permits_address(&self, ip: IpAddr, t: &QualityTarget, preset: bool) -> bool {
        if ip.is_ipv4() != (t.family == "ipv4")
            || self.denylist.contains(&ip)
            || ip.is_unspecified()
            || ip.is_multicast()
        {
            return false;
        }
        let listed = self.allowlist.as_ref().is_some_and(|v| v.contains(&ip));
        if self.allowlist.is_some() && !listed {
            return false;
        }
        let (private, local_endpoint) = match ip {
            IpAddr::V4(v) => {
                let [a, b, c, d] = v.octets();
                if a == 0
                    || a >= 224
                    || v.is_link_local()
                    || [a, b, c, d] == [100, 100, 100, 200]
                    || [a, b, c, d] == [168, 63, 129, 16]
                    || d == 255
                {
                    return false;
                }
                let local =
                    v.is_loopback() || v.is_private() || (a == 100 && (64..128).contains(&b));
                (
                    local
                        || v.is_documentation()
                        || (a == 198 && (18..=19).contains(&b))
                        || (a == 192 && b == 0 && c == 0),
                    local,
                )
            }
            IpAddr::V6(v) => {
                let seg = v.segments();
                if v.to_ipv4().is_some() && !v.is_loopback()
                    || v.is_unicast_link_local()
                    || seg[0] == 0x2002
                    || seg[0] == 0x64
                    || (seg[0] == 0x2001 && seg[1] == 2)
                    || seg[0] == 0x2001 && seg[1] == 0
                    || seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254]
                {
                    return false;
                }
                (
                    !(0x2000..0x4000).contains(&seg[0]) || seg[..2] == [0x2001, 0xdb8],
                    v.is_unique_local() || v.is_loopback(),
                )
            }
        };
        if private {
            listed
                || (preset && local_endpoint)
                || !ip.is_loopback()
                    && self.targets.as_ref().is_some_and(|v| {
                        v.iter()
                            .any(|x| x.enabled && x.id == t.id && x.host.parse() == Ok(ip))
                    })
        } else {
            self.allow_external_targets != Some(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NetworkQualityLocalConfig;
    use netqmon_protocol::v1::{QualitySettings, QualityTarget};
    use std::{ffi::OsString, net::IpAddr};

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn target(id: &str, host: &str, family: &str, method: &str) -> QualityTarget {
        QualityTarget {
            id: id.to_owned(),
            label: "probe".to_owned(),
            host: host.to_owned(),
            family: family.to_owned(),
            method: method.to_owned(),
            port: match method {
                "https" => 443,
                "dns" => 53,
                "tcp" => 443,
                _ => 0,
            },
            path: "wan".to_owned(),
            interval_seconds: 10,
            timeout_ms: 200,
            enabled: true,
            confirmed: true,
        }
    }

    #[test]
    fn local_presets_do_not_grant_general_address_access() {
        let mut local = NetworkQualityLocalConfig::default();
        let gateway = target("gw", "upstream-gateway.invalid", "ipv4", "icmp");
        let mut dns = target("resolver", "system-dns.invalid", "ipv4", "dns");
        for addr in ["192.168.1.1", "100.64.0.1"] {
            assert!(local.permits_probe(ip(addr), &gateway));
            assert!(local.permits_probe(ip(addr), &dns));
            assert!(!local.permits(ip(addr), &gateway));
            assert!(!local.permits_probe(ip(addr), &target("gw", addr, "ipv4", "icmp")));
            assert!(!local.permits_probe(ip(addr), &target("gw", "example.org", "ipv4", "icmp")));
        }
        assert!(local.permits_probe(ip("127.0.0.1"), &dns));
        assert!(!local.permits_probe(ip("127.0.0.1"), &gateway));
        for addr in [
            "169.254.169.254",
            "100.100.100.200",
            "192.0.2.1",
            "0.0.0.0",
            "::1",
        ] {
            assert!(!local.permits_probe(ip(addr), &dns));
        }
        dns.port = 5353;
        assert!(!local.permits_probe(ip("127.0.0.1"), &dns));
        let dns6 = target("resolver", "system-dns.invalid", "ipv6", "dns");
        assert!(local.permits_probe(ip("::1"), &dns6));
        assert!(local.permits_probe(ip("fd00::1"), &dns6));
        assert!(!local.permits_probe(ip("fd00:ec2::254"), &dns6));
        local.allow_external_targets = Some(false);
        let desired = QualitySettings {
            targets: vec![gateway.clone(), dns6.clone()],
            ..Default::default()
        };
        assert_eq!(
            local.effective_config(Some(&desired), &[]).targets,
            desired.targets
        );
        assert!(!local.permits_probe(ip("1.1.1.1"), &gateway));
        local.allowlist = Some(vec![ip("192.168.1.1")]);
        assert!(!local.permits_probe(ip("::1"), &dns6));
        assert!(local.permits_probe(ip("192.168.1.1"), &gateway));
        local.denylist.push(ip("192.168.1.1"));
        assert!(!local.permits_probe(ip("192.168.1.1"), &gateway));
    }

    fn env_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn parses_grouped_targets_and_fills_defaults() {
        let config: NetworkQualityLocalConfig = toml::from_str(
            r#"
enabled = true

[[targets]]
id = "probe"
label = "Probe"
host = "1.1.1.1"
family = "ipv4"
methods = ["icmp", "https"]
path = "wan"
enabled = true
icmp_interval_seconds = 5
https_interval_seconds = 20
"#,
        )
        .unwrap();
        let targets = config.targets.as_ref().unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].id, "probe-icmp");
        assert_eq!(targets[0].method, "icmp");
        assert_eq!(targets[0].interval_seconds, 5);
        assert!(targets[0].confirmed);
        assert_eq!(targets[1].id, "probe-https");
        assert_eq!(targets[1].method, "https");
        assert_eq!(targets[1].interval_seconds, 20);
        assert!(targets[1].confirmed);
        config.validate().unwrap();
        let local = config.local();
        assert_eq!(local.targets[0].port, 0);
        assert_eq!(local.targets[0].timeout_ms, 2000);
        assert_eq!(local.targets[1].port, 443);
        assert_eq!(local.targets[1].timeout_ms, 2000);
    }

    #[test]
    fn parses_single_target_and_requires_explicit_confirmation() {
        let config: NetworkQualityLocalConfig = toml::from_str(
            r#"
[[targets]]
id = "one"
host = "1.1.1.1"
family = "ipv4"
method = "https"
path = "wan"
enabled = true
"#,
        )
        .unwrap();
        assert_eq!(config.targets.as_ref().unwrap()[0].id, "one");
        assert!(config.targets.as_ref().unwrap()[0].confirmed);
        config.validate().unwrap();

        let unconfirmed: NetworkQualityLocalConfig = toml::from_str(
            r#"
[[targets]]
id = "one"
host = "1.1.1.1"
family = "ipv4"
method = "https"
path = "wan"
enabled = true
confirmed = false
"#,
        )
        .unwrap();
        assert!(!unconfirmed.targets.as_ref().unwrap()[0].confirmed);
        assert!(unconfirmed.validate().is_err());
        let effective = unconfirmed.effective_config(None, &[]);
        assert!(!effective.targets[0].enabled);
    }

    #[test]
    fn rejects_invalid_grouped_targets_and_unknown_fields() {
        for (table, message) in [
            (
                r#"
[[targets]]
id = "one"
host = "1.1.1.1"
family = "ipv4"
method = "https"
methods = ["https"]
"#,
                "use either method or methods",
            ),
            (
                r#"
[[targets]]
id = "one"
host = "1.1.1.1"
family = "ipv4"
"#,
                "missing quality method",
            ),
            (
                r#"
[[targets]]
id = "one"
host = "1.1.1.1"
family = "ipv4"
methods = []
"#,
                "invalid quality target count",
            ),
            (
                r#"
[[targets]]
id = "one"
host = "1.1.1.1"
family = "ipv4"
methods = ["icmp", "tcp", "dns", "https"]
[[targets]]
id = "two"
host = "1.1.1.1"
family = "ipv4"
methods = ["icmp", "tcp", "dns", "https", "https"]
"#,
                "invalid quality target count",
            ),
        ] {
            let error = toml::from_str::<NetworkQualityLocalConfig>(table)
                .unwrap_err()
                .to_string();
            assert!(error.contains(message), "{error}");
        }
        assert!(toml::from_str::<NetworkQualityLocalConfig>("unknown_field = true").is_err());
    }

    #[test]
    fn applies_environment_overrides_and_rejects_invalid_values() {
        let pairs = [
            ("NETQMON_QUALITY_ENABLED", "0"),
            ("NETQMON_QUALITY_PASSIVE_ENABLED", "false"),
            ("NETQMON_QUALITY_MAX_CONCURRENT_PROBES", "2"),
            ("NETQMON_QUALITY_TIMEOUT_MS", "500"),
            ("NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS", "15"),
            ("NETQMON_QUALITY_ALLOWED_WANS", r#"["wan"]"#),
            ("NETQMON_QUALITY_ALLOWED_METHODS", r#"["tcp"]"#),
            ("NETQMON_QUALITY_ALLOWLIST", r#"["1.1.1.1"]"#),
            ("NETQMON_QUALITY_DENYLIST", r#"["10.0.0.1"]"#),
            ("NETQMON_QUALITY_LOCKED_FIELDS", r#"["enabled"]"#),
            (
                "NETQMON_QUALITY_TARGETS",
                r#"[{"id":"t1","host":"1.1.1.1","family":"ipv4","method":"tcp","port":443,"interval_seconds":10,"timeout_ms":200,"path":"wan","enabled":true,"confirmed":true}]"#,
            ),
        ];
        let mut config = NetworkQualityLocalConfig::default();
        config.apply_env(&env_from(&pairs)).unwrap();
        assert_eq!(config.enabled, Some(false));
        assert_eq!(config.passive_enabled, Some(false));
        assert_eq!(config.max_concurrent_probes, Some(2));
        assert_eq!(config.timeout_ms, Some(500));
        assert_eq!(config.handshake_timeout_seconds, Some(15));
        assert_eq!(config.allowed_wans, Some(vec!["wan".to_owned()]));
        assert_eq!(config.allowed_methods, Some(vec!["tcp".to_owned()]));
        assert_eq!(config.allowlist, Some(vec![ip("1.1.1.1")]));
        assert_eq!(config.denylist, vec![ip("10.0.0.1")]);
        assert_eq!(config.locked_fields, vec!["enabled".to_owned()]);
        assert_eq!(config.targets.as_ref().unwrap().len(), 1);
        config.validate().unwrap();

        for (name, value) in [
            ("NETQMON_QUALITY_ENABLED", "maybe"),
            ("NETQMON_QUALITY_TIMEOUT_MS", "fast"),
            ("NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS", "fast"),
            ("NETQMON_QUALITY_ALLOWED_WANS", "not-json"),
            (
                "NETQMON_QUALITY_TARGETS",
                r#"[{"id":"t1","host":"1.1.1.1","family":"ipv4","method":"tcp"}] trailing"#,
            ),
        ] {
            let mut config = NetworkQualityLocalConfig::default();
            let pairs = [(name, value)];
            assert!(
                config.apply_env(&env_from(&pairs)).is_err(),
                "{name}={value} should fail"
            );
        }
    }

    #[test]
    fn handshake_timeout_defaults_to_ten_and_accepts_three_to_thirty() {
        let default = NetworkQualityLocalConfig::default();
        assert_eq!(default.handshake_timeout_seconds, None);
        default.validate().unwrap();

        let sparse: NetworkQualityLocalConfig = toml::from_str("").unwrap();
        assert_eq!(sparse.handshake_timeout_seconds, None);
        sparse.validate().unwrap();

        for value in [3, 10, 30] {
            let config = NetworkQualityLocalConfig {
                handshake_timeout_seconds: Some(value),
                ..Default::default()
            };
            config.validate().unwrap();
        }
        for value in [0, 2, 31, 60] {
            let config = NetworkQualityLocalConfig {
                handshake_timeout_seconds: Some(value),
                ..Default::default()
            };
            assert!(config.validate().is_err(), "{value} should fail");
        }

        let from_toml: NetworkQualityLocalConfig =
            toml::from_str("handshake_timeout_seconds = 12\n").unwrap();
        assert_eq!(from_toml.handshake_timeout_seconds, Some(12));
        from_toml.validate().unwrap();

        let pairs = [("NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS", "30")];
        let mut from_env = NetworkQualityLocalConfig::default();
        from_env.apply_env(&env_from(&pairs)).unwrap();
        assert_eq!(from_env.handshake_timeout_seconds, Some(30));
        from_env.validate().unwrap();
    }

    #[test]
    fn validates_limits_locks_methods_wans_and_target_count() {
        NetworkQualityLocalConfig::default().validate().unwrap();
        NetworkQualityLocalConfig {
            max_concurrent_probes: Some(1),
            max_targets: Some(8),
            max_probe_streams: Some(32),
            queue_max_bytes: Some(4096),
            timeout_ms: Some(200),
            interface_interval_seconds: Some(5),
            ..Default::default()
        }
        .validate()
        .unwrap();

        for config in [
            NetworkQualityLocalConfig {
                locked_fields: vec!["unknown".to_owned()],
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                max_concurrent_probes: Some(0),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                max_concurrent_probes: Some(5),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                max_targets: Some(0),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                max_targets: Some(9),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                max_probe_streams: Some(0),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                max_probe_streams: Some(33),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                queue_max_bytes: Some(4095),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                queue_max_bytes: Some(1_048_577),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                timeout_ms: Some(199),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                timeout_ms: Some(10_001),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                interface_interval_seconds: Some(4),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                interface_interval_seconds: Some(61),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                allowed_wans: Some((0..9).map(|i| format!("wan{i}")).collect()),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                allowed_wans: Some(vec!["0123456789abcdef".to_owned()]),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                allowed_wans: Some(vec!["bad/wan".to_owned()]),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                allowed_methods: Some(vec!["udp".to_owned()]),
                ..Default::default()
            },
        ] {
            assert!(config.validate().is_err(), "{config:?}");
        }
        NetworkQualityLocalConfig {
            allowed_wans: Some(vec!["wan".to_owned()]),
            allowed_methods: Some(vec![
                "icmp".to_owned(),
                "tcp".to_owned(),
                "dns".to_owned(),
                "https".to_owned(),
            ]),
            ..Default::default()
        }
        .validate()
        .unwrap();

        let targets = vec![
            target("one", "1.1.1.1", "ipv4", "tcp"),
            target("two", "1.1.1.2", "ipv4", "tcp"),
        ];
        for config in [
            NetworkQualityLocalConfig {
                max_targets: Some(1),
                targets: Some(targets.clone()),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                max_probe_streams: Some(1),
                targets: Some(targets.clone()),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                targets: Some(vec![
                    target("dup", "1.1.1.1", "ipv4", "tcp"),
                    target("dup", "8.8.8.8", "ipv4", "tcp"),
                ]),
                ..Default::default()
            },
            NetworkQualityLocalConfig {
                targets: Some(vec![QualityTarget {
                    confirmed: false,
                    ..target("unconfirmed", "1.1.1.1", "ipv4", "tcp")
                }]),
                ..Default::default()
            },
        ] {
            assert!(config.validate().is_err(), "{config:?}");
        }
    }

    #[test]
    fn locks_include_explicit_local_fields_and_sort() {
        let config = NetworkQualityLocalConfig {
            locked_fields: vec!["targets".to_owned(), "enabled".to_owned()],
            enabled: Some(true),
            download_bps: Some(10),
            upload_bps: Some(20),
            targets: Some(vec![]),
            ..Default::default()
        };
        assert_eq!(
            config.locks(),
            vec!["download_bps", "enabled", "targets", "upload_bps"]
        );
    }

    #[test]
    fn effective_config_respects_locks_remote_disable_and_invalid_desired() {
        let local = NetworkQualityLocalConfig {
            enabled: Some(false),
            upload_bps: Some(100),
            ..Default::default()
        };
        let desired = QualitySettings {
            enabled: true,
            passive_enabled: true,
            download_bps: 5000,
            upload_bps: 999,
            ..Default::default()
        };
        let effective = local.effective_config(Some(&desired), &[]);
        assert!(!effective.enabled);
        assert!(!effective.passive_enabled);
        assert_eq!(effective.upload_bps, 100);
        assert_eq!(effective.download_bps, 5000);

        let local = NetworkQualityLocalConfig {
            remote_config_enabled: Some(false),
            download_bps: Some(42),
            ..Default::default()
        };
        let desired = QualitySettings {
            enabled: false,
            passive_enabled: false,
            active_enabled: true,
            download_bps: 9999,
            targets: vec![target("pub", "1.1.1.1", "ipv4", "tcp")],
            ..Default::default()
        };
        let effective = local.effective_config(
            Some(&desired),
            &[
                "deep".to_owned(),
                "retransmission".to_owned(),
                "congestion".to_owned(),
            ],
        );
        assert!(effective.enabled);
        assert!(effective.passive_enabled);
        assert!(!effective.active_enabled);
        assert_eq!(effective.download_bps, 42);
        assert!(effective.targets.is_empty());

        let local = NetworkQualityLocalConfig::default();
        let invalid = QualitySettings {
            enabled: true,
            targets: vec![QualityTarget {
                confirmed: false,
                ..target("bad", "1.1.1.1", "ipv4", "tcp")
            }],
            ..Default::default()
        };
        assert_eq!(
            local.effective_config(Some(&invalid), &[]),
            local.effective_config(None, &[])
        );
    }

    #[test]
    fn effective_config_caps_limits_timeouts_and_filters_targets() {
        let local = NetworkQualityLocalConfig {
            timeout_ms: Some(500),
            max_targets: Some(2),
            max_probe_streams: Some(20),
            targets: Some(vec![
                QualityTarget {
                    timeout_ms: 800,
                    ..target("one", "1.1.1.1", "ipv4", "https")
                },
                target("two", "8.8.8.8", "ipv4", "tcp"),
                target("three", "9.9.9.9", "ipv4", "tcp"),
            ]),
            ..Default::default()
        };
        let effective = local.effective_config(None, &[]);
        assert_eq!(effective.targets.len(), 2);
        assert_eq!(effective.targets[0].timeout_ms, 500);
        assert_eq!(effective.targets[1].timeout_ms, 200);

        let local = NetworkQualityLocalConfig {
            targets: Some(vec![QualityTarget {
                timeout_ms: 20_000,
                ..target("slow", "1.1.1.1", "ipv4", "tcp")
            }]),
            ..Default::default()
        };
        assert_eq!(
            local.effective_config(None, &[]).targets[0].timeout_ms,
            10_000
        );

        let local = NetworkQualityLocalConfig {
            allowed_methods: Some(vec!["tcp".to_owned()]),
            allowed_wans: Some(vec!["wan".to_owned()]),
            targets: Some(vec![
                target("ok", "1.1.1.1", "ipv4", "tcp"),
                target("method", "1.1.1.2", "ipv4", "https"),
                QualityTarget {
                    path: "lan".to_owned(),
                    ..target("path", "1.1.1.3", "ipv4", "tcp")
                },
                QualityTarget {
                    path: String::new(),
                    ..target("empty-path", "1.1.1.4", "ipv4", "tcp")
                },
            ]),
            ..Default::default()
        };
        let effective = local.effective_config(None, &[]);
        assert!(effective.targets[0].enabled);
        assert!(!effective.targets[1].enabled);
        assert!(!effective.targets[2].enabled);
        assert!(!effective.targets[3].enabled);

        let external = NetworkQualityLocalConfig {
            allow_external_targets: Some(false),
            targets: Some(vec![target("dns", "example.com", "ipv4", "https")]),
            ..Default::default()
        };
        assert!(!external.effective_config(None, &[]).targets[0].enabled);
        let with_allowlist = NetworkQualityLocalConfig {
            allow_external_targets: Some(false),
            allowlist: Some(vec![ip("1.1.1.1")]),
            ..Default::default()
        };
        let effective = with_allowlist.effective_config(
            Some(&QualitySettings {
                enabled: true,
                passive_enabled: true,
                active_enabled: true,
                targets: vec![target("dns", "example.com", "ipv4", "https")],
                ..Default::default()
            }),
            &[],
        );
        assert!(effective.targets[0].enabled);

        let local = NetworkQualityLocalConfig {
            targets: Some(vec![
                target("lan", "10.0.0.5", "ipv4", "tcp"),
                target("lo", "127.0.0.1", "ipv4", "tcp"),
            ]),
            ..Default::default()
        };
        let effective = local.effective_config(None, &[]);
        assert!(effective.targets[0].enabled);
        assert!(!effective.targets[1].enabled);

        let local = NetworkQualityLocalConfig::default();
        let desired = QualitySettings {
            enabled: true,
            passive_enabled: true,
            active_enabled: true,
            targets: vec![target("remote-lan", "10.0.0.5", "ipv4", "tcp")],
            ..Default::default()
        };
        assert!(!local.effective_config(Some(&desired), &[]).targets[0].enabled);
    }

    #[test]
    fn effective_config_degrades_features_by_passive_active_and_grants() {
        let desired = QualitySettings {
            enabled: true,
            passive_enabled: true,
            active_enabled: true,
            deep_enabled: true,
            retransmission_enabled: true,
            congestion_enabled: true,
            targets: vec![target("pub", "1.1.1.1", "ipv4", "tcp")],
            ..Default::default()
        };
        let local = NetworkQualityLocalConfig::default();
        let none = local.effective_config(Some(&desired), &[]);
        assert!(none.enabled);
        assert!(none.passive_enabled);
        assert!(none.active_enabled);
        assert!(!none.deep_enabled);
        assert!(!none.retransmission_enabled);
        assert!(!none.congestion_enabled);

        let deep = local.effective_config(Some(&desired), &["deep".to_owned()]);
        assert!(deep.deep_enabled);
        assert!(!deep.retransmission_enabled);
        assert!(!deep.congestion_enabled);

        let all = local.effective_config(
            Some(&desired),
            &[
                "deep".to_owned(),
                "retransmission".to_owned(),
                "congestion".to_owned(),
            ],
        );
        assert_eq!(all, desired);

        let local = NetworkQualityLocalConfig {
            passive_enabled: Some(false),
            ..Default::default()
        };
        let degraded = local.effective_config(
            Some(&desired),
            &[
                "deep".to_owned(),
                "retransmission".to_owned(),
                "congestion".to_owned(),
            ],
        );
        assert!(!degraded.passive_enabled);
        assert!(degraded.active_enabled);
        assert!(!degraded.deep_enabled);
        assert!(!degraded.retransmission_enabled);
        assert!(degraded.congestion_enabled);

        let deep = local.effective_config(
            Some(&desired),
            &["retransmission".to_owned(), "congestion".to_owned()],
        );
        assert!(!deep.deep_enabled);
        assert!(!deep.retransmission_enabled);
        assert!(deep.congestion_enabled);
    }

    #[test]
    fn fills_target_ports_intervals_and_timeout_defaults() {
        let config = NetworkQualityLocalConfig {
            timeout_ms: Some(750),
            targets: Some(vec![
                QualityTarget {
                    id: "https".to_owned(),
                    host: "1.1.1.1".to_owned(),
                    family: "ipv4".to_owned(),
                    method: "https".to_owned(),
                    ..Default::default()
                },
                QualityTarget {
                    id: "dns".to_owned(),
                    host: "1.1.1.1".to_owned(),
                    family: "ipv4".to_owned(),
                    method: "dns".to_owned(),
                    ..Default::default()
                },
                QualityTarget {
                    id: "icmp".to_owned(),
                    host: "1.1.1.1".to_owned(),
                    family: "ipv4".to_owned(),
                    method: "icmp".to_owned(),
                    ..Default::default()
                },
                QualityTarget {
                    id: "tcp".to_owned(),
                    host: "1.1.1.1".to_owned(),
                    family: "ipv4".to_owned(),
                    method: "tcp".to_owned(),
                    port: 8443,
                    interval_seconds: 12,
                    timeout_ms: 300,
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        let settings = config.local();
        assert_eq!(settings.targets[0].port, 443);
        assert_eq!(settings.targets[0].interval_seconds, 30);
        assert_eq!(settings.targets[0].timeout_ms, 750);
        assert_eq!(settings.targets[1].port, 53);
        assert_eq!(settings.targets[1].interval_seconds, 30);
        assert_eq!(settings.targets[2].port, 0);
        assert_eq!(settings.targets[2].interval_seconds, 5);
        assert_eq!(settings.targets[3].port, 8443);
        assert_eq!(settings.targets[3].interval_seconds, 12);
        assert_eq!(settings.targets[3].timeout_ms, 300);

        let defaults = NetworkQualityLocalConfig {
            targets: Some(vec![QualityTarget {
                id: "tcp".to_owned(),
                method: "tcp".to_owned(),
                ..Default::default()
            }]),
            ..Default::default()
        }
        .local();
        assert_eq!(defaults.targets[0].timeout_ms, 2000);
    }

    #[test]
    fn permits_public_and_blocks_private_or_special_ipv4_by_default() {
        let local = NetworkQualityLocalConfig::default();
        let v4 = target("t", "1.1.1.1", "ipv4", "tcp");
        for address in ["1.1.1.1", "8.8.8.8", "93.184.216.34"] {
            assert!(local.permits(ip(address), &v4), "{address}");
        }
        for address in [
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "239.1.1.1",
            "169.254.1.1",
            "100.100.100.200",
            "168.63.129.16",
            "1.2.3.255",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.1",
        ] {
            assert!(!local.permits(ip(address), &v4), "{address}");
        }
        let v6 = target("t", "2606:4700::1111", "ipv6", "tcp");
        for address in [
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:1.1.1.1",
            "2002:0102:0304::1",
            "64:ff9b::1",
            "2001:0::1",
            "2001:2::1",
            "2001:db8::1",
            "fd00::1",
            "fc00::1",
            "fd00:0ec2::254",
        ] {
            assert!(!local.permits(ip(address), &v6), "{address}");
        }
        for address in ["2606:4700:4700::1111", "2001:4860:4860::8888"] {
            assert!(local.permits(ip(address), &v6), "{address}");
        }
        assert!(!local.permits(ip("1.1.1.1"), &v6));
        assert!(!local.permits(ip("2606:4700::1111"), &v4));
    }

    #[test]
    fn permits_allowlist_denylist_and_local_target_exceptions() {
        let v4 = target("t", "1.1.1.1", "ipv4", "tcp");
        let v6 = target("t", "2606:4700::1111", "ipv6", "tcp");
        let local = NetworkQualityLocalConfig {
            allowlist: Some(vec![
                ip("1.1.1.1"),
                ip("10.0.0.1"),
                ip("100.100.100.200"),
                ip("::1"),
            ]),
            denylist: vec![ip("1.1.1.1")],
            ..Default::default()
        };
        assert!(!local.permits(ip("1.1.1.1"), &v4));
        assert!(!local.permits(ip("8.8.8.8"), &v4));
        assert!(local.permits(ip("10.0.0.1"), &target("t", "10.0.0.1", "ipv4", "tcp")));
        assert!(!local.permits(ip("100.100.100.200"), &v4));
        assert!(local.permits(ip("::1"), &v6));

        let local = NetworkQualityLocalConfig {
            allow_external_targets: Some(false),
            ..Default::default()
        };
        assert!(!local.permits(ip("1.1.1.1"), &v4));
        let local = NetworkQualityLocalConfig {
            allow_external_targets: Some(false),
            allowlist: Some(vec![ip("1.1.1.1")]),
            ..Default::default()
        };
        assert!(!local.permits(ip("1.1.1.1"), &v4));

        let local = NetworkQualityLocalConfig {
            allowlist: Some(vec![ip("10.0.0.1")]),
            targets: Some(vec![target("t", "10.0.0.2", "ipv4", "tcp")]),
            ..Default::default()
        };
        assert!(!local.permits(ip("10.0.0.2"), &target("t", "10.0.0.2", "ipv4", "tcp")));

        let local = NetworkQualityLocalConfig {
            allow_external_targets: Some(false),
            targets: Some(vec![target("lan", "10.0.0.5", "ipv4", "tcp")]),
            ..Default::default()
        };
        assert!(local.permits(ip("10.0.0.5"), &target("lan", "10.0.0.5", "ipv4", "tcp")));
        assert!(!local.permits(ip("10.0.0.6"), &target("lan", "10.0.0.6", "ipv4", "tcp")));
        assert!(!local.permits(ip("10.0.0.5"), &target("other", "10.0.0.5", "ipv4", "tcp")));

        let local = NetworkQualityLocalConfig {
            targets: Some(vec![QualityTarget {
                enabled: false,
                ..target("lan", "10.0.0.5", "ipv4", "tcp")
            }]),
            ..Default::default()
        };
        assert!(!local.permits(ip("10.0.0.5"), &target("lan", "10.0.0.5", "ipv4", "tcp")));

        let local = NetworkQualityLocalConfig {
            targets: Some(vec![
                target("lo", "127.0.0.1", "ipv4", "tcp"),
                target("lan6", "fd00::5", "ipv6", "tcp"),
            ]),
            ..Default::default()
        };
        assert!(!local.permits(ip("127.0.0.1"), &target("lo", "127.0.0.1", "ipv4", "tcp")));
        assert!(local.permits(ip("fd00::5"), &target("lan6", "fd00::5", "ipv6", "tcp")));

        let local = NetworkQualityLocalConfig {
            allowlist: Some(vec![ip("fd00:0ec2::254")]),
            ..Default::default()
        };
        assert!(!local.permits(
            ip("fd00:0ec2::254"),
            &target("t", "fd00:0ec2::254", "ipv6", "tcp")
        ));
    }
}

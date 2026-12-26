use std::fmt;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::config::{NatOverride, PlatformConfig};
use crate::topology::NatStatus;

pub(crate) const OPENWRT_RELEASE_PATH: &str = "/etc/openwrt_release";
pub(crate) const OS_RELEASE_PATH: &str = "/etc/os-release";
pub(crate) const OPENWRT_FIREWALL_PATH: &str = "/etc/config/firewall";
const SYSTEMD_RUN_PATH: &str = "/run/systemd/system";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PlatformKind {
    OpenWrt,
    GenericLinux,
}

impl fmt::Display for PlatformKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OpenWrt => "openwrt",
            Self::GenericLinux => "linux",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InitSystem {
    Procd,
    Systemd,
    Unknown,
}

impl fmt::Display for InitSystem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Procd => "procd",
            Self::Systemd => "systemd",
            Self::Unknown => "unknown",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlatformInfo {
    pub kind: PlatformKind,
    pub os_id: String,
    pub os_version: String,
    pub pretty_name: String,
    pub init_system: InitSystem,
    /// Populated only on OpenWrt to preserve `AgentHealth.openwrt_version` wire semantics.
    pub openwrt_version: String,
}

impl PlatformInfo {
    pub(crate) fn summary(&self) -> String {
        format!(
            "{} (platform={}, id={}, init={})",
            self.pretty_name, self.kind, self.os_id, self.init_system
        )
    }
}

pub(crate) fn detect() -> PlatformInfo {
    detect_from_paths(
        Path::new(OPENWRT_RELEASE_PATH),
        Path::new(OS_RELEASE_PATH),
        Path::new(SYSTEMD_RUN_PATH),
        Path::new("/sbin/procd").exists(),
    )
}

pub(crate) fn detect_from_paths(
    openwrt_release_path: &Path,
    os_release_path: &Path,
    systemd_run_path: &Path,
    procd_exists: bool,
) -> PlatformInfo {
    if let Ok(contents) = fs::read_to_string(openwrt_release_path)
        && let Some(mut info) = parse_openwrt_release(&contents)
    {
        info.init_system = if procd_exists {
            InitSystem::Procd
        } else if systemd_run_path.exists() {
            InitSystem::Systemd
        } else {
            InitSystem::Procd
        };
        return info;
    }

    let mut info = fs::read_to_string(os_release_path)
        .ok()
        .map(|contents| parse_os_release(&contents))
        .unwrap_or_else(|| PlatformInfo {
            kind: PlatformKind::GenericLinux,
            os_id: "linux".to_owned(),
            os_version: String::new(),
            pretty_name: "Linux".to_owned(),
            init_system: InitSystem::Unknown,
            openwrt_version: String::new(),
        });
    info.init_system = if systemd_run_path.exists() {
        InitSystem::Systemd
    } else if procd_exists {
        InitSystem::Procd
    } else {
        InitSystem::Unknown
    };
    info
}

pub(crate) fn parse_openwrt_release(contents: &str) -> Option<PlatformInfo> {
    let mut id = None;
    let mut release = None;
    let mut description = None;
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let value = unquote(raw_value);
        match key.trim() {
            "DISTRIB_ID" => id = Some(value),
            "DISTRIB_RELEASE" => release = Some(value),
            "DISTRIB_DESCRIPTION" => description = Some(value),
            _ => {}
        }
    }
    let version = release.unwrap_or_default();
    if id.is_none() && version.is_empty() && description.is_none() {
        return None;
    }
    let pretty_name = description.unwrap_or_else(|| {
        if version.is_empty() {
            "OpenWrt".to_owned()
        } else {
            format!("OpenWrt {version}")
        }
    });
    Some(PlatformInfo {
        kind: PlatformKind::OpenWrt,
        os_id: id
            .map(|value| value.to_ascii_lowercase())
            .unwrap_or_else(|| "openwrt".to_owned()),
        os_version: version.clone(),
        pretty_name,
        init_system: InitSystem::Procd,
        openwrt_version: version,
    })
}

pub(crate) fn parse_os_release(contents: &str) -> PlatformInfo {
    let mut id = None;
    let mut version_id = None;
    let mut name = None;
    let mut pretty_name = None;
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let value = unquote(raw_value);
        match key.trim() {
            "ID" => id = Some(value),
            "VERSION_ID" => version_id = Some(value),
            "NAME" => name = Some(value),
            "PRETTY_NAME" => pretty_name = Some(value),
            _ => {}
        }
    }
    let os_id = id
        .map(|value| value.to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "linux".to_owned());
    let os_version = version_id.unwrap_or_default();
    let pretty = pretty_name
        .filter(|value| !value.is_empty())
        .or(name)
        .unwrap_or_else(|| {
            if os_version.is_empty() {
                os_id.clone()
            } else {
                format!("{os_id} {os_version}")
            }
        });
    let kind = if os_id == "openwrt" {
        PlatformKind::OpenWrt
    } else {
        PlatformKind::GenericLinux
    };
    let openwrt_version = if kind == PlatformKind::OpenWrt {
        os_version.clone()
    } else {
        String::new()
    };
    PlatformInfo {
        kind,
        os_id,
        os_version,
        pretty_name: pretty,
        init_system: InitSystem::Unknown,
        openwrt_version,
    }
}

fn unquote(value: &str) -> String {
    value
        .trim()
        .trim_matches(|ch| ch == '\'' || ch == '"')
        .to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OffloadSource {
    Config,
    OpenWrt,
    LinuxNft,
    Unknown,
}

impl fmt::Display for OffloadSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Config => "config",
            Self::OpenWrt => "openwrt",
            Self::LinuxNft => "linux-nft",
            Self::Unknown => "unknown",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OffloadDetection {
    pub software: Option<bool>,
    pub hardware: Option<bool>,
    pub nat: NatStatus,
    pub source: OffloadSource,
    pub detail: String,
}

pub(crate) fn detect_offload(config: &PlatformConfig) -> OffloadDetection {
    detect_offload_inner(config, true)
}

pub(crate) fn detect_offload_only(config: &PlatformConfig) -> OffloadDetection {
    detect_offload_inner(config, false)
}

fn detect_offload_inner(config: &PlatformConfig, include_nat: bool) -> OffloadDetection {
    let platform = detect();
    if !include_nat
        && config.flow_offloading.is_some()
        && (config.flow_offloading_hw.is_some() || config.flow_offloading == Some(false))
    {
        return resolve_offload_detection(
            platform.kind,
            config,
            None,
            Err("skipped due to explicit config override"),
            None,
        );
    }
    let openwrt_firewall = fs::read_to_string(OPENWRT_FIREWALL_PATH).ok();
    let nft_ruleset = read_nft_ruleset();
    let iptables_nat =
        if include_nat && matches!(config.nat, NatOverride::Auto) && openwrt_firewall.is_none() {
            read_iptables_nat()
        } else {
            None
        };
    resolve_offload_detection(
        platform.kind,
        config,
        openwrt_firewall.as_deref(),
        nft_ruleset.as_deref().map_err(String::as_str),
        iptables_nat.as_deref(),
    )
}

fn read_nft_ruleset() -> Result<String, String> {
    let output = Command::new("nft")
        .args(["list", "ruleset"])
        .output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(if stderr.is_empty() {
            format!("nft exited with status {}", output.status)
        } else {
            stderr
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn read_iptables_nat() -> Option<String> {
    let output = Command::new("iptables-save")
        .args(["-t", "nat"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

pub(crate) fn resolve_offload_detection(
    platform: PlatformKind,
    config: &PlatformConfig,
    openwrt_firewall: Option<&str>,
    nft_ruleset: Result<&str, &str>,
    iptables_nat: Option<&str>,
) -> OffloadDetection {
    let mut base = if let Some(firewall) = openwrt_firewall {
        let (mut sw, mut hw) = parse_openwrt_offloading(firewall);
        let nat = if openwrt_contains_enabled_option(firewall, "masq") {
            NatStatus::Masquerade
        } else {
            NatStatus::Disabled
        };
        let mut detail = "OpenWrt /etc/config/firewall".to_owned();
        if let Ok(ruleset) = nft_ruleset {
            let (nft_sw, nft_hw, _) = parse_nft_offload_and_nat(ruleset);
            if nft_sw {
                sw = Some(true);
                detail = "OpenWrt /etc/config/firewall + active nftables flowtable".to_owned();
            }
            if nft_hw {
                hw = Some(true);
                detail =
                    "OpenWrt /etc/config/firewall + active nftables hardware flowtable".to_owned();
            }
        }
        OffloadDetection {
            software: sw,
            hardware: hw,
            nat,
            source: OffloadSource::OpenWrt,
            detail,
        }
    } else {
        match nft_ruleset {
            Ok(ruleset) => {
                let (nft_sw, nft_hw, mut nat) = parse_nft_offload_and_nat(ruleset);
                if nat == NatStatus::Disabled
                    && let Some(ipt) = iptables_nat
                    && parse_iptables_nat(ipt) == NatStatus::Masquerade
                {
                    nat = NatStatus::Masquerade;
                }
                let detail = if nft_hw {
                    "nftables flowtable with hardware offload detected".to_owned()
                } else if nft_sw {
                    "nftables software flowtable detected".to_owned()
                } else {
                    "nftables ruleset inspected; no flowtable offload detected".to_owned()
                };
                OffloadDetection {
                    software: Some(nft_sw),
                    hardware: Some(nft_hw),
                    nat,
                    source: OffloadSource::LinuxNft,
                    detail,
                }
            }
            Err(error) => {
                let nat = iptables_nat
                    .map(parse_iptables_nat)
                    .unwrap_or(NatStatus::Unknown);
                let detail = if platform == PlatformKind::OpenWrt {
                    format!("OpenWrt firewall config unavailable; nft list ruleset failed: {error}")
                } else {
                    format!(
                        "nftables ruleset unavailable ({error}); set [platform] flow_offloading = false and flow_offloading_hw = false if flowtable offload is not used"
                    )
                };
                OffloadDetection {
                    software: None,
                    hardware: None,
                    nat,
                    source: OffloadSource::Unknown,
                    detail,
                }
            }
        }
    };

    let mut overridden = false;
    if let Some(software) = config.flow_offloading {
        base.software = Some(software);
        if !software && config.flow_offloading_hw.is_none() && base.hardware.is_none() {
            base.hardware = Some(false);
        }
        overridden = true;
    }
    if let Some(hardware) = config.flow_offloading_hw {
        base.hardware = Some(hardware);
        overridden = true;
    }
    match config.nat {
        NatOverride::Auto => {}
        NatOverride::Masquerade => {
            base.nat = NatStatus::Masquerade;
            overridden = true;
        }
        NatOverride::Disabled => {
            base.nat = NatStatus::Disabled;
            overridden = true;
        }
    }
    if overridden {
        base.source = OffloadSource::Config;
        base.detail = format!("explicit config override ({})", base.detail);
    }
    base
}

pub(crate) fn parse_nft_offload_and_nat(ruleset: &str) -> (bool, bool, NatStatus) {
    let mut in_flowtable = false;
    let mut brace_depth: usize = 0;
    let mut has_sw_offload = false;
    let mut has_hw_offload = false;
    let mut has_nat = false;

    for raw_line in ruleset.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("flowtable ") {
            has_sw_offload = true;
            in_flowtable = true;
            brace_depth = line.matches('{').count();
            brace_depth = brace_depth.saturating_sub(line.matches('}').count());
            if line_has_hw_offload_flag(line) {
                has_hw_offload = true;
            }
            if brace_depth == 0 && line.contains('}') {
                in_flowtable = false;
            }
            continue;
        }
        if in_flowtable {
            if line_has_hw_offload_flag(line) {
                has_hw_offload = true;
            }
            brace_depth = brace_depth.saturating_add(line.matches('{').count());
            brace_depth = brace_depth.saturating_sub(line.matches('}').count());
            if brace_depth == 0 {
                in_flowtable = false;
            }
            continue;
        }
        if line.contains("flow offload") || line.contains("flow add") {
            has_sw_offload = true;
        }
        if line_has_nat_action(line) {
            has_nat = true;
        }
    }

    let nat = if has_nat {
        NatStatus::Masquerade
    } else {
        NatStatus::Disabled
    };
    (has_sw_offload, has_hw_offload, nat)
}

fn line_has_hw_offload_flag(line: &str) -> bool {
    let mut tokens = line
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ';' | '{' | '}' | ','))
        .filter(|token| !token.is_empty());
    while let Some(token) = tokens.next() {
        if token == "flags" {
            for flag in tokens.by_ref() {
                if flag == "offload" {
                    return true;
                }
            }
        }
    }
    false
}

fn line_has_nat_action(line: &str) -> bool {
    line.split(|ch: char| ch.is_whitespace() || matches!(ch, ';' | '{' | '}'))
        .any(|token| matches!(token, "masquerade" | "snat"))
}

pub(crate) fn parse_iptables_nat(contents: &str) -> NatStatus {
    let mut saw_nat_table = false;
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "*nat" {
            saw_nat_table = true;
            continue;
        }
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        for window in tokens.windows(2) {
            if window[0] == "-j" && matches!(window[1], "MASQUERADE" | "SNAT") {
                return NatStatus::Masquerade;
            }
        }
    }
    if saw_nat_table {
        NatStatus::Disabled
    } else {
        NatStatus::Unknown
    }
}

pub(crate) fn parse_openwrt_offloading(contents: &str) -> (Option<bool>, Option<bool>) {
    (
        openwrt_boolean_option_or_default(contents, "flow_offloading"),
        openwrt_boolean_option_or_default(contents, "flow_offloading_hw"),
    )
}

fn openwrt_boolean_option_or_default(contents: &str, name: &str) -> Option<bool> {
    match openwrt_option_value(contents, name) {
        Some(value) => Some(value),
        None if openwrt_has_option(contents, name) => None,
        // OpenWrt firewall4 defaults both flow-offload options to disabled.
        None => Some(false),
    }
}

pub(crate) fn openwrt_contains_enabled_option(contents: &str, name: &str) -> bool {
    openwrt_option_value(contents, name) == Some(true)
}

fn openwrt_option_value(contents: &str, name: &str) -> Option<bool> {
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 3 || fields[0] != "option" || fields[1] != name {
                return None;
            }
            match fields[2]
                .trim_matches(['\'', '"'])
                .to_ascii_lowercase()
                .as_str()
            {
                "1" | "on" | "true" | "yes" | "enabled" => Some(true),
                "0" | "off" | "false" | "no" | "disabled" => Some(false),
                _ => None,
            }
        })
}

fn openwrt_has_option(contents: &str, name: &str) -> bool {
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .any(|line| {
            let mut fields = line.split_whitespace();
            matches!((fields.next(), fields.next()), (Some("option"), Some(key)) if key == name)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_openwrt_and_generic_linux_from_release_files() {
        let openwrt = parse_openwrt_release(
            "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.0'\nDISTRIB_DESCRIPTION='OpenWrt 24.10.0 r28427'\n",
        )
        .expect("openwrt release should parse");
        assert_eq!(openwrt.kind, PlatformKind::OpenWrt);
        assert_eq!(openwrt.os_id, "openwrt");
        assert_eq!(openwrt.openwrt_version, "24.10.0");

        let debian = parse_os_release(
            "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n",
        );
        assert_eq!(debian.kind, PlatformKind::GenericLinux);
        assert_eq!(debian.os_id, "debian");
        assert_eq!(debian.os_version, "12");
        assert_eq!(debian.openwrt_version, "");

        let ubuntu = parse_os_release(
            "PRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
        );
        assert_eq!(ubuntu.kind, PlatformKind::GenericLinux);
        assert_eq!(ubuntu.os_id, "ubuntu");
        assert_eq!(ubuntu.os_version, "24.04");
        assert_eq!(ubuntu.openwrt_version, "");
    }

    #[test]
    fn generic_linux_clean_nft_ruleset_confirms_offload_disabled_and_nat() {
        let ruleset = r#"
table inet filter {
    chain forward {
        type filter hook forward priority filter; policy accept;
    }
}
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth0" masquerade
    }
}
"#;
        let detected = resolve_offload_detection(
            PlatformKind::GenericLinux,
            &PlatformConfig::default(),
            None,
            Ok(ruleset),
            None,
        );
        assert_eq!(detected.software, Some(false));
        assert_eq!(detected.hardware, Some(false));
        assert_eq!(detected.nat, NatStatus::Masquerade);
        assert_eq!(detected.source, OffloadSource::LinuxNft);
    }

    #[test]
    fn generic_linux_detects_software_and_hardware_nft_flowtables() {
        let sw_ruleset = r#"
table inet fw4 {
    flowtable ft {
        hook ingress priority 0
        devices = { eth0, eth1 }
    }
    chain forward {
        ip protocol { tcp, udp } flow add @ft
    }
}
"#;
        let sw = resolve_offload_detection(
            PlatformKind::GenericLinux,
            &PlatformConfig::default(),
            None,
            Ok(sw_ruleset),
            None,
        );
        assert_eq!(sw.software, Some(true));
        assert_eq!(sw.hardware, Some(false));

        let hw_ruleset = r#"
table inet fw4 {
    flowtable ft {
        hook ingress priority 0
        devices = { eth0, eth1 }
        flags offload;
    }
}
"#;
        let hw = resolve_offload_detection(
            PlatformKind::GenericLinux,
            &PlatformConfig::default(),
            None,
            Ok(hw_ruleset),
            None,
        );
        assert_eq!(hw.software, Some(true));
        assert_eq!(hw.hardware, Some(true));
    }

    #[test]
    fn generic_linux_unavailable_nft_reports_linux_guidance_and_parses_iptables_nat() {
        let ipt = "*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -o eth0 -j MASQUERADE\nCOMMIT\n";
        let detected = resolve_offload_detection(
            PlatformKind::GenericLinux,
            &PlatformConfig::default(),
            None,
            Err("permission denied"),
            Some(ipt),
        );
        assert_eq!(detected.software, None);
        assert_eq!(detected.hardware, None);
        assert_eq!(detected.nat, NatStatus::Masquerade);
        assert_eq!(detected.source, OffloadSource::Unknown);
        assert!(!detected.detail.contains("OpenWrt"));
        assert!(detected.detail.contains("flow_offloading"));
    }

    #[test]
    fn explicit_config_overrides_automatic_detection() {
        let config = PlatformConfig {
            flow_offloading: Some(false),
            flow_offloading_hw: Some(false),
            nat: NatOverride::Disabled,
        };
        let detected = resolve_offload_detection(
            PlatformKind::GenericLinux,
            &config,
            None,
            Err("nft not found"),
            None,
        );
        assert_eq!(detected.software, Some(false));
        assert_eq!(detected.hardware, Some(false));
        assert_eq!(detected.nat, NatStatus::Disabled);
        assert_eq!(detected.source, OffloadSource::Config);
    }

    #[test]
    fn explicit_flow_offloading_false_without_nft_clears_unknown_hw_and_hw_true_overrides() {
        let sw_only_false = PlatformConfig {
            flow_offloading: Some(false),
            flow_offloading_hw: None,
            nat: NatOverride::Auto,
        };
        let detected = resolve_offload_detection(
            PlatformKind::GenericLinux,
            &sw_only_false,
            None,
            Err("nft not found"),
            None,
        );
        assert_eq!(detected.software, Some(false));
        assert_eq!(detected.hardware, Some(false));
        assert_eq!(detected.source, OffloadSource::Config);

        let hw_true = PlatformConfig {
            flow_offloading: None,
            flow_offloading_hw: Some(true),
            nat: NatOverride::Auto,
        };
        let detected_hw = resolve_offload_detection(
            PlatformKind::GenericLinux,
            &hw_true,
            None,
            Ok("table inet filter {}\n"),
            None,
        );
        assert_eq!(detected_hw.software, Some(false));
        assert_eq!(detected_hw.hardware, Some(true));
        assert_eq!(detected_hw.source, OffloadSource::Config);
    }

    #[test]
    fn unavailable_nft_guidance_mentions_both_offload_keys() {
        let detected = resolve_offload_detection(
            PlatformKind::GenericLinux,
            &PlatformConfig::default(),
            None,
            Err("not found"),
            None,
        );
        assert!(detected.detail.contains("flow_offloading = false"));
        assert!(detected.detail.contains("flow_offloading_hw = false"));
    }

    #[test]
    fn openwrt_firewall_and_nft_flowtable_override_work_together() {
        let detected = resolve_offload_detection(
            PlatformKind::OpenWrt,
            &PlatformConfig::default(),
            Some("config defaults\n\toption masq '1'\n"),
            Ok("table inet fw4 {\n\tflowtable ft {\n\t\tflags offload;\n\t}\n}\n"),
            None,
        );
        assert_eq!(detected.software, Some(true));
        assert_eq!(detected.hardware, Some(true));
        assert_eq!(detected.nat, NatStatus::Masquerade);
        assert_eq!(detected.source, OffloadSource::OpenWrt);
    }
}

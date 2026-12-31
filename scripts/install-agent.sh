#!/bin/sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
NETQMON_DEFAULT_RELEASE_TAG="${NETQMON_DEFAULT_RELEASE_TAG:-}"

# Dispatch Debian / Ubuntu Linux gateways to the systemd + .deb installer
# while preserving the OpenWrt path untouched.
if [ ! -f /etc/openwrt_release ] && ! command -v opkg >/dev/null 2>&1 && ! command -v apk >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1; then
    if [ -x "${SCRIPT_DIR}/install-linux-agent.sh" ]; then
        exec "${SCRIPT_DIR}/install-linux-agent.sh" "$@"
    fi
    if [ -f "${SCRIPT_DIR}/install-linux-agent.sh" ]; then
        exec sh "${SCRIPT_DIR}/install-linux-agent.sh" "$@"
    fi
    echo "Error: detected Debian/Ubuntu host (dpkg), but ${SCRIPT_DIR}/install-linux-agent.sh was not found." >&2
    echo "Refusing to fall back to the OpenWrt installer." >&2
    echo "Download and run the Linux gateway installer directly:" >&2
    echo "  curl -fsSL https://raw.githubusercontent.com/jarvis2f/netqmon/main/scripts/install-linux-agent.sh -o install-linux-agent.sh && sudo sh install-linux-agent.sh" >&2
    exit 1
fi

echo "=== NetQMon OpenWrt Agent Standalone Installer ==="

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: this installer must be run as root." >&2
    exit 1
fi

if command -v opkg >/dev/null 2>&1; then
    PACKAGE_MANAGER=opkg
    PACKAGE_FORMAT=ipk
    TARGET_ARCH="$(opkg print-architecture 2>/dev/null | awk '
        NF >= 3 && $2 != "all" && $2 != "noarch" && $3 >= best {
            arch = $2
            best = $3
        }
        END { print arch }
    ')"
elif command -v apk >/dev/null 2>&1; then
    PACKAGE_MANAGER=apk
    PACKAGE_FORMAT=apk
    TARGET_ARCH="$(apk --print-arch 2>/dev/null)"
else
    PACKAGE_MANAGER=
    PACKAGE_FORMAT=
    ARCH="$(uname -m)"
    case "$ARCH" in
        x86_64|amd64) TARGET_ARCH="x86_64" ;;
        aarch64|arm64) TARGET_ARCH="aarch64" ;;
        *)
            echo "Warning: unverified architecture: $ARCH (assuming $ARCH)"
            TARGET_ARCH="$ARCH"
            ;;
    esac
fi
echo "Detected architecture: ${TARGET_ARCH}"

check_and_install_deps() {
    local missing=""
    if [ -f /proc/modules ]; then
        grep -q "cls_bpf" /proc/modules || missing="$missing kmod-sched-bpf"
        grep -Eq "sch_ingress|sch_clsact" /proc/modules || missing="$missing kmod-sched-core"
    fi

    if [ -n "$missing" ]; then
        echo "Missing required kernel modules:$missing"
        if command -v opkg >/dev/null 2>&1; then
            echo "Attempting to install via opkg..."
            opkg update || true
            # shellcheck disable=SC2086
            opkg install $missing || true
        elif command -v apk >/dev/null 2>&1; then
            echo "Attempting to install via apk..."
            apk update || true
            # shellcheck disable=SC2086
            apk add $missing || true
        else
            echo "Please manually install the following packages:$missing"
        fi
    else
        echo "Kernel module dependencies satisfied."
    fi
}
check_and_install_deps

download_file() {
    local url="$1"
    local output="$2"
    if command -v wget >/dev/null 2>&1; then
        if [ -n "${NETQMON_GITHUB_TOKEN:-}" ]; then
            wget -q --header="Authorization: Bearer ${NETQMON_GITHUB_TOKEN}" -O "$output" "$url"
        else
            wget -q -O "$output" "$url"
        fi
    elif command -v curl >/dev/null 2>&1; then
        if [ -n "${NETQMON_GITHUB_TOKEN:-}" ]; then
            curl -fsSL -H "Authorization: Bearer ${NETQMON_GITHUB_TOKEN}" "$url" -o "$output"
        else
            curl -fsSL "$url" -o "$output"
        fi
    else
        return 1
    fi
}

sha256_file() {
    sha256sum "$1" | awk '{print $1}'
}

first_existing_file() {
    local pattern file
    for pattern in "$@"; do
        for file in $pattern; do
            [ -f "$file" ] || continue
            printf '%s' "$file"
            return 0
        done
    done
    return 1
}

release_download_base_url() {
    local tag="${NETQMON_RELEASE_TAG:-$NETQMON_DEFAULT_RELEASE_TAG}"
    if [ -n "$tag" ]; then
        printf 'https://github.com/jarvis2f/netqmon/releases/download/%s' "$tag"
    else
        printf 'https://github.com/jarvis2f/netqmon/releases/latest/download'
    fi
}

install_openwrt_packages() {
    [ "${NETQMON_INSTALL_IPK:-1}" = "1" ] || return 1
    [ -n "$PACKAGE_MANAGER" ] || return 1

    local tmp_dir base_url manifest manifest_channel tag stable_version beta_version agent_pkg luci_pkg agent_url luci_url agent_sha luci_sha actual luci_arch supported_archs
    tmp_dir="${TMPDIR:-/tmp}/netqmon-install"
    base_url="${NETQMON_RELEASE_BASE_URL:-$(release_download_base_url)}"
    mkdir -p "$tmp_dir"

    agent_pkg="$(first_existing_file \
        "${SCRIPT_DIR}/netqmon-agent-"*"_${TARGET_ARCH}.${PACKAGE_FORMAT}" \
        "${SCRIPT_DIR}/netqmon-agent_"*"_${TARGET_ARCH}.ipk" \
        "${SCRIPT_DIR}/netqmon-agent_${TARGET_ARCH}.${PACKAGE_FORMAT}" \
        "${SCRIPT_DIR}/dist/netqmon-agent-"*"_${TARGET_ARCH}.${PACKAGE_FORMAT}" \
        "${SCRIPT_DIR}/dist/netqmon-agent_"*"_${TARGET_ARCH}.ipk" \
        "${SCRIPT_DIR}/dist/netqmon-agent_${TARGET_ARCH}.${PACKAGE_FORMAT}" 2>/dev/null || true)"
    if [ "$PACKAGE_FORMAT" = "ipk" ]; then
        luci_arch=all
    else
        luci_arch="$TARGET_ARCH"
    fi
    luci_pkg="$(first_existing_file \
        "${SCRIPT_DIR}/luci-app-netqmon-"*"_${TARGET_ARCH}.${PACKAGE_FORMAT}" \
        "${SCRIPT_DIR}/luci-app-netqmon_"*"_all.ipk" \
        "${SCRIPT_DIR}/luci-app-netqmon_${luci_arch}.${PACKAGE_FORMAT}" \
        "${SCRIPT_DIR}/dist/luci-app-netqmon-"*"_${TARGET_ARCH}.${PACKAGE_FORMAT}" \
        "${SCRIPT_DIR}/dist/luci-app-netqmon_"*"_all.ipk" \
        "${SCRIPT_DIR}/dist/luci-app-netqmon_${luci_arch}.${PACKAGE_FORMAT}" 2>/dev/null || true)"

    if [ -z "$agent_pkg" ] || [ -z "$luci_pkg" ]; then
        manifest="$tmp_dir/openwrt-agent-manifest.json"
        echo "Downloading release manifest from ${base_url}/openwrt-agent-manifest.json..."
        download_file "${base_url}/openwrt-agent-manifest.json" "$manifest" || {
            echo "Error: failed to download release manifest from ${base_url}/openwrt-agent-manifest.json." >&2
            return 1
        }

        if ! command -v jsonfilter >/dev/null 2>&1; then
            echo "Error: jsonfilter is required to parse the OpenWrt release manifest." >&2
            return 1
        fi

        tag="${NETQMON_RELEASE_TAG:-${NETQMON_DEFAULT_RELEASE_TAG:-}}"
        stable_version="$(jsonfilter -i "$manifest" -e '@.channels.stable.version' 2>/dev/null | head -n 1)"
        beta_version="$(jsonfilter -i "$manifest" -e '@.channels.beta.version' 2>/dev/null | head -n 1)"
        case "$tag" in
            *-*) manifest_channel=beta ;;
            ?*) manifest_channel=stable ;;
            *)
                manifest_channel=stable
                [ -n "$stable_version" ] || manifest_channel=beta
                ;;
        esac
        case "$manifest_channel" in
            stable) [ -n "$stable_version" ] || {
                echo "Error: release manifest has no stable channel entry." >&2
                return 1
            } ;;
            beta) [ -n "$beta_version" ] || {
                echo "Error: release manifest has no beta channel entry." >&2
                return 1
            } ;;
        esac
        agent_url="$(jsonfilter -i "$manifest" -e "@.channels.${manifest_channel}.packages[@.name='netqmon-agent' && @.openwrt_arch='${TARGET_ARCH}' && @.package_format='${PACKAGE_FORMAT}'].url" 2>/dev/null | head -n 1)"
        agent_sha="$(jsonfilter -i "$manifest" -e "@.channels.${manifest_channel}.packages[@.name='netqmon-agent' && @.openwrt_arch='${TARGET_ARCH}' && @.package_format='${PACKAGE_FORMAT}'].sha256" 2>/dev/null | head -n 1)"
        luci_url="$(jsonfilter -i "$manifest" -e "@.channels.${manifest_channel}.packages[@.name='luci-app-netqmon' && @.openwrt_arch='${luci_arch}' && @.package_format='${PACKAGE_FORMAT}'].url" 2>/dev/null | head -n 1)"
        luci_sha="$(jsonfilter -i "$manifest" -e "@.channels.${manifest_channel}.packages[@.name='luci-app-netqmon' && @.openwrt_arch='${luci_arch}' && @.package_format='${PACKAGE_FORMAT}'].sha256" 2>/dev/null | head -n 1)"

        if [ -z "${agent_url:-}" ]; then
            echo "Error: no prebuilt netqmon-agent ${PACKAGE_FORMAT} package found for architecture '${TARGET_ARCH}'." >&2
            supported_archs="$(jsonfilter -i "$manifest" -e "@.channels.${manifest_channel}.packages[@.name='netqmon-agent' && @.package_format='${PACKAGE_FORMAT}'].openwrt_arch" 2>/dev/null | awk 'NF && !seen[$0]++ { out = (out ? out " " : "") $0 } END { print out }')"
            if [ -n "${supported_archs:-}" ]; then
                echo "Available ${PACKAGE_FORMAT} architectures in this release: ${supported_archs}" >&2
            fi
            return 1
        fi
        if [ -z "${luci_url:-}" ]; then
            echo "Error: no prebuilt luci-app-netqmon ${PACKAGE_FORMAT} package found for architecture '${luci_arch}'." >&2
            return 1
        fi
        agent_pkg="$tmp_dir/netqmon-agent_${TARGET_ARCH}.${PACKAGE_FORMAT}"
        luci_pkg="$tmp_dir/luci-app-netqmon_${luci_arch}.${PACKAGE_FORMAT}"

        echo "Downloading netqmon-agent package..."
        download_file "$agent_url" "$agent_pkg" || {
            echo "Error: failed to download netqmon-agent package from ${agent_url}." >&2
            return 1
        }
        echo "Downloading luci-app-netqmon package..."
        download_file "$luci_url" "$luci_pkg" || {
            echo "Error: failed to download luci-app-netqmon package from ${luci_url}." >&2
            return 1
        }

        if [ -n "${agent_sha:-}" ]; then
            actual="$(sha256_file "$agent_pkg")"
            [ "$actual" = "$agent_sha" ] || {
                echo "Error: netqmon-agent package checksum mismatch." >&2
                return 1
            }
        fi
        if [ -n "${luci_sha:-}" ]; then
            actual="$(sha256_file "$luci_pkg")"
            [ "$actual" = "$luci_sha" ] || {
                echo "Error: luci-app-netqmon package checksum mismatch." >&2
                return 1
            }
        fi
    fi

    echo "Installing OpenWrt packages..."
    if [ "$PACKAGE_MANAGER" = "opkg" ]; then
        opkg install "$agent_pkg" "$luci_pkg"
    else
        apk add --allow-untrusted "$agent_pkg" "$luci_pkg"
    fi

    if [ -x /etc/init.d/rpcd ]; then
        /etc/init.d/rpcd restart || true
    fi
    if [ -x /etc/init.d/uhttpd ]; then
        /etc/init.d/uhttpd reload 2>/dev/null || /etc/init.d/uhttpd restart || true
    fi
    if [ -x /etc/init.d/netqmon ]; then
        /etc/init.d/netqmon enable
        /etc/init.d/netqmon restart
    fi

    echo "=== NetQMon Agent and LuCI app successfully installed ==="
    echo "LuCI path: Services -> NetQMon"
    echo "Check status with: ubus call netqmon status"
    return 0
}

if install_openwrt_packages; then
    exit 0
fi

if [ -n "$PACKAGE_MANAGER" ] && [ "${NETQMON_INSTALL_IPK:-1}" = "1" ]; then
    echo "Error: OpenWrt package installation failed." >&2
    echo "Set NETQMON_INSTALL_IPK=0 to use the standalone binary fallback." >&2
    exit 1
fi

BINARY_SOURCE=""
if [ -f "${SCRIPT_DIR}/netqmon-agent" ]; then
    BINARY_SOURCE="${SCRIPT_DIR}/netqmon-agent"
elif [ -f "${SCRIPT_DIR}/netqmon-agent_${TARGET_ARCH}" ]; then
    BINARY_SOURCE="${SCRIPT_DIR}/netqmon-agent_${TARGET_ARCH}"
elif [ -f "${SCRIPT_DIR}/bin/netqmon-agent" ]; then
    BINARY_SOURCE="${SCRIPT_DIR}/bin/netqmon-agent"
elif [ -f "/usr/bin/netqmon-agent" ]; then
    echo "netqmon-agent binary already present in /usr/bin."
    BINARY_SOURCE="/usr/bin/netqmon-agent"
fi

if [ -n "$BINARY_SOURCE" ] && [ "$BINARY_SOURCE" != "/usr/bin/netqmon-agent" ]; then
    echo "Installing binary to /usr/bin/netqmon-agent..."
    cp "$BINARY_SOURCE" /usr/bin/netqmon-agent
    chmod 0755 /usr/bin/netqmon-agent
fi

if [ ! -x /usr/bin/netqmon-agent ]; then
    echo "Error: /usr/bin/netqmon-agent not found or not executable." >&2
    exit 1
fi

mkdir -p /etc/config
if [ -f /etc/config/netqmon ]; then
    echo "Preserving existing configuration at /etc/config/netqmon"
else
    echo "Installing default configuration to /etc/config/netqmon..."
    if [ -f "${SCRIPT_DIR}/netqmon.config" ]; then
        cp "${SCRIPT_DIR}/netqmon.config" /etc/config/netqmon
    elif [ -f "${SCRIPT_DIR}/../packaging/openwrt/files/etc/config/netqmon" ]; then
        cp "${SCRIPT_DIR}/../packaging/openwrt/files/etc/config/netqmon" /etc/config/netqmon
    else
        cat << 'EOF' > /etc/config/netqmon
config agent 'main'
    option enabled '1'
    option interface 'br-lan'
    list interfaces 'br-lan'
    option controller_url 'http://127.0.0.1:8090'
    option policy_ws_url ''
    option policy_client_total_enabled '0'
    option policy_application_endpoint_cache_enabled '0'
    option allow_insecure_policy_ws '1'
    option token ''
    option poll_interval_ms '1000'
    option batch_interval_ms '1000'
    option max_flows '65536'
    option telemetry_retry_buffer_bytes '8388608'
    option tcp_idle_timeout_seconds '120'
    option udp_idle_timeout_seconds '30'
    option sample_enabled '1'
    option sample_max_packets_per_direction '4'
    option sample_max_bytes_per_packet '1024'
    option sample_max_bytes_per_flow '4096'
    option interface_counter_sanity_enabled '1'
    option interface_counter_min_bytes '65536'
    option interface_counter_max_unaccounted_ratio '4'
    option log_level 'info'
    option diagnostics_enabled '0'
    option update_channel 'stable'
EOF
    fi
    chmod 0644 /etc/config/netqmon
fi

mkdir -p /etc/init.d
echo "Installing init script to /etc/init.d/netqmon..."
if [ -f "${SCRIPT_DIR}/netqmon.init" ]; then
    cp "${SCRIPT_DIR}/netqmon.init" /etc/init.d/netqmon
elif [ -f "${SCRIPT_DIR}/../packaging/openwrt/files/etc/init.d/netqmon" ]; then
    cp "${SCRIPT_DIR}/../packaging/openwrt/files/etc/init.d/netqmon" /etc/init.d/netqmon
else
    cat << 'EOF' > /etc/init.d/netqmon
#!/bin/sh /etc/rc.common

USE_PROCD=1
START=99
STOP=10

PROG=/usr/bin/netqmon-agent
PRIORITY_PROG=/usr/bin/netqmon-agent-priority

priority_package_versions_match() {
    local base_package priority_package
    if command -v opkg >/dev/null 2>&1; then
        base_package="$(opkg list-installed netqmon-agent 2>/dev/null | awk '$1 == "netqmon-agent" {print $3; exit}')"
        priority_package="$(opkg list-installed netqmon-agent-priority 2>/dev/null | awk '$1 == "netqmon-agent-priority" {print $3; exit}')"
    elif command -v apk >/dev/null 2>&1; then
        base_package="$(apk info -v netqmon-agent 2>/dev/null | awk 'NR == 1 {sub(/^netqmon-agent-/, ""); print; exit}')"
        priority_package="$(apk info -v netqmon-agent-priority 2>/dev/null | awk 'NR == 1 {sub(/^netqmon-agent-priority-/, ""); print; exit}')"
    else
        return 0
    fi
    [ -n "$base_package" ] && [ "$base_package" = "$priority_package" ]
}

append_capture_interface() {
    [ -z "$interfaces" ] || interfaces="${interfaces},"
    interfaces="${interfaces}$1"
}

start_service() {
    config_load netqmon

    local enabled
    config_get_bool enabled main enabled 1
    [ "$enabled" -eq 1 ] || return 0

    local interface interfaces controller_url token policy_ws_url policy_client_total_enabled allow_insecure_policy_ws allow_insecure_policy_ws_bool poll_interval_ms batch_interval_ms max_flows telemetry_retry_buffer_bytes tcp_idle_timeout_seconds udp_idle_timeout_seconds sample_enabled sample_bool sample_max_packets_per_direction sample_max_bytes_per_packet sample_max_bytes_per_flow interface_counter_sanity_enabled interface_counter_sanity_bool interface_counter_min_bytes interface_counter_max_unaccounted_ratio log_level diagnostics_enabled diagnostics_bool
    config_get interface main interface "br-lan"
    interfaces=
    config_list_foreach main interfaces append_capture_interface
    [ -n "$interfaces" ] || interfaces="$interface"
    config_get controller_url main controller_url "http://127.0.0.1:8090"
    config_get policy_ws_url main policy_ws_url ""
    config_get_bool policy_client_total_enabled main policy_client_total_enabled 0
    local policy_application_endpoint_cache_enabled
    config_get_bool policy_application_endpoint_cache_enabled main policy_application_endpoint_cache_enabled 0
    local agent_prog base_version priority_version
    agent_prog="$PROG"
    if [ "$policy_client_total_enabled" -eq 1 ]; then
        if [ -x "$PRIORITY_PROG" ]; then
            base_version="$("$PROG" --version 2>/dev/null)"
            priority_version="$("$PRIORITY_PROG" --version 2>/dev/null)"
            if [ -n "$base_version" ] && [ "$base_version" = "$priority_version" ] && priority_package_versions_match; then
                agent_prog="$PRIORITY_PROG"
            else
                logger -t netqmon "client-total backend unavailable: priority package does not match the installed Agent version"
            fi
        else
            logger -t netqmon "client-total backend unavailable: install the matching netqmon-agent-priority package"
        fi
    fi
    config_get allow_insecure_policy_ws main allow_insecure_policy_ws 1
    config_get token main token ""
    [ -n "$token" ] || {
        logger -t netqmon "netqmon-agent not started: token is not configured in /etc/config/netqmon"
        return 0
    }
    config_get poll_interval_ms main poll_interval_ms 1000
    config_get batch_interval_ms main batch_interval_ms 1000
    config_get max_flows main max_flows 65536
    config_get telemetry_retry_buffer_bytes main telemetry_retry_buffer_bytes 8388608
    config_get tcp_idle_timeout_seconds main tcp_idle_timeout_seconds 120
    config_get udp_idle_timeout_seconds main udp_idle_timeout_seconds 30
    config_get sample_enabled main sample_enabled 1
    config_get sample_max_packets_per_direction main sample_max_packets_per_direction 4
    config_get sample_max_bytes_per_packet main sample_max_bytes_per_packet 1024
    config_get sample_max_bytes_per_flow main sample_max_bytes_per_flow 4096
    config_get interface_counter_sanity_enabled main interface_counter_sanity_enabled 1
    config_get interface_counter_min_bytes main interface_counter_min_bytes 65536
    config_get interface_counter_max_unaccounted_ratio main interface_counter_max_unaccounted_ratio 4
    config_get log_level main log_level info
    config_get diagnostics_enabled main diagnostics_enabled 0

    case "$sample_enabled" in
        1|true|TRUE|on|ON|yes|YES) sample_bool=true ;;
        0|false|FALSE|off|OFF|no|NO) sample_bool=false ;;
        *) sample_bool="$sample_enabled" ;;
    esac
    case "$interface_counter_sanity_enabled" in
        1|true|TRUE|on|ON|yes|YES) interface_counter_sanity_bool=true ;;
        0|false|FALSE|off|OFF|no|NO) interface_counter_sanity_bool=false ;;
        *) interface_counter_sanity_bool="$interface_counter_sanity_enabled" ;;
    esac
    case "$diagnostics_enabled" in
        1|true|TRUE|on|ON|yes|YES) diagnostics_bool=true ;;
        0|false|FALSE|off|OFF|no|NO) diagnostics_bool=false ;;
        *) diagnostics_bool="$diagnostics_enabled" ;;
    esac
    case "$allow_insecure_policy_ws" in
        1|true|TRUE|on|ON|yes|YES) allow_insecure_policy_ws_bool=true ;;
        0|false|FALSE|off|OFF|no|NO) allow_insecure_policy_ws_bool=false ;;
        *) allow_insecure_policy_ws_bool="$allow_insecure_policy_ws" ;;
    esac

    procd_open_instance
    procd_set_param command "$agent_prog" run
    procd_set_param env \
        NETQMON_INTERFACE="$interface" \
        NETQMON_INTERFACES="$interfaces" \
        NETQMON_CONTROLLER_URL="$controller_url" \
        NETQMON_ALLOW_INSECURE_POLICY_WS="$allow_insecure_policy_ws_bool" \
        NETQMON_POLICY_CLIENT_TOTAL_ENABLED="$policy_client_total_enabled" \
        NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED="$policy_application_endpoint_cache_enabled" \
        NETQMON_TOKEN="$token" \
        NETQMON_POLL_INTERVAL_MS="$poll_interval_ms" \
        NETQMON_BATCH_INTERVAL_MS="$batch_interval_ms" \
        NETQMON_MAX_FLOWS="$max_flows" \
        NETQMON_TELEMETRY_RETRY_BUFFER_BYTES="$telemetry_retry_buffer_bytes" \
        NETQMON_TCP_IDLE_TIMEOUT_SECONDS="$tcp_idle_timeout_seconds" \
        NETQMON_UDP_IDLE_TIMEOUT_SECONDS="$udp_idle_timeout_seconds" \
        NETQMON_SAMPLE_ENABLED="$sample_bool" \
        NETQMON_SAMPLE_MAX_PACKETS_PER_DIRECTION="$sample_max_packets_per_direction" \
        NETQMON_SAMPLE_MAX_BYTES_PER_PACKET="$sample_max_bytes_per_packet" \
        NETQMON_SAMPLE_MAX_BYTES_PER_FLOW="$sample_max_bytes_per_flow" \
        NETQMON_INTERFACE_COUNTER_SANITY_ENABLED="$interface_counter_sanity_bool" \
        NETQMON_INTERFACE_COUNTER_MIN_BYTES="$interface_counter_min_bytes" \
        NETQMON_INTERFACE_COUNTER_MAX_UNACCOUNTED_RATIO="$interface_counter_max_unaccounted_ratio" \
        NETQMON_LOG_LEVEL="$log_level" \
        NETQMON_DIAGNOSTICS_ENABLED="$diagnostics_bool"
    [ -z "$policy_ws_url" ] || procd_append_param env NETQMON_POLICY_WS_URL="$policy_ws_url"
    procd_set_param respawn 3600 5 0
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}

reload_service() {
    stop
    start
}

service_triggers() {
    procd_add_reload_trigger "netqmon"
    procd_add_reload_trigger "firewall"
}
EOF
fi
chmod 0755 /etc/init.d/netqmon

echo "Enabling and starting netqmon service..."
/etc/init.d/netqmon enable
/etc/init.d/netqmon restart

echo "=== NetQMon Agent successfully installed and started ==="
echo "Check status with: /etc/init.d/netqmon status"
echo "View logs with: logread -e netqmon"

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
UCI_CONFIG="${ROOT_DIR}/packaging/openwrt/files/etc/config/netqmon"
INIT_SCRIPT="${ROOT_DIR}/packaging/openwrt/files/etc/init.d/netqmon"
LUCI_DIR="${ROOT_DIR}/packaging/openwrt/luci-app-netqmon"
ADVANCED_JS="${LUCI_DIR}/root/www/luci-static/resources/view/netqmon/advanced.js"
GENERAL_JS="${LUCI_DIR}/root/www/luci-static/resources/view/netqmon/general.js"
STATUS_JS="${LUCI_DIR}/root/www/luci-static/resources/view/netqmon/status.js"
UPDATE_JS="${LUCI_DIR}/root/www/luci-static/resources/view/netqmon/update.js"
RPC_PLUGIN="${LUCI_DIR}/root/usr/libexec/rpcd/netqmon"
UPDATE_HELPER="${LUCI_DIR}/root/usr/libexec/netqmon/update-agent"
MENU_JSON="${LUCI_DIR}/root/usr/share/luci/menu.d/luci-app-netqmon.json"
ACL_JSON="${LUCI_DIR}/root/usr/share/rpcd/acl.d/luci-app-netqmon.json"
BUILD_SCRIPT="${ROOT_DIR}/packaging/openwrt/build-ipk.sh"
INSTALLER="${ROOT_DIR}/scripts/install-agent.sh"
OPENWRT_WORKFLOW="${ROOT_DIR}/.github/workflows/openwrt.yml"
MANIFEST_GENERATOR="${ROOT_DIR}/scripts/release/generate_openwrt_manifest.py"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

assert_file() {
    [[ -f "$1" ]] || fail "missing file $1"
}

assert_contains() {
    local file="$1"
    local pattern="$2"
    grep -Eq "$pattern" "$file" || fail "$file does not contain pattern: $pattern"
}

uci_options() {
    awk '$1 == "option" { print $2 }' "$UCI_CONFIG" | sort
}

assert_luci_option() {
    local option="$1"
    grep -R "['\"]${option}['\"]" "$GENERAL_JS" "$ADVANCED_JS" >/dev/null ||
        fail "LuCI forms do not expose UCI option ${option}"
}

assert_env_bridge() {
    local option="$1"
    local env_name="$2"
    assert_contains "$INIT_SCRIPT" "config_get(_bool)? [^ ]+ main ${option}"
    assert_contains "$INIT_SCRIPT" "${env_name}="
}

assert_file "$MENU_JSON"
assert_file "$ACL_JSON"
assert_file "$GENERAL_JS"
assert_file "$ADVANCED_JS"
assert_file "$STATUS_JS"
assert_file "$UPDATE_JS"
assert_file "$RPC_PLUGIN"
assert_file "$UPDATE_HELPER"
assert_file "$INSTALLER"
assert_file "$OPENWRT_WORKFLOW"
assert_file "$MANIFEST_GENERATOR"

for page in status general advanced update; do
    assert_contains "$MENU_JSON" "netqmon/${page}"
done

for method in status doctor service policy_status policy_action update_status update_check update_apply; do
    assert_contains "$ACL_JSON" "\"${method}\""
    assert_contains "$RPC_PLUGIN" "${method}"
done

for option in $(uci_options); do
    case "$option" in
        update_channel) assert_luci_option "$option" ;;
        *) assert_luci_option "$option" ;;
    esac
done

assert_env_bridge interface NETQMON_INTERFACE
assert_contains "$INIT_SCRIPT" "config_list_foreach main interfaces"
assert_contains "$INIT_SCRIPT" "NETQMON_INTERFACES="
assert_env_bridge controller_url NETQMON_CONTROLLER_URL
assert_env_bridge policy_ws_url NETQMON_POLICY_WS_URL
assert_env_bridge policy_interface_capacity_bps NETQMON_POLICY_INTERFACE_CAPACITY_BPS
assert_env_bridge allow_insecure_policy_ws NETQMON_ALLOW_INSECURE_POLICY_WS
assert_env_bridge policy_client_total_enabled NETQMON_POLICY_CLIENT_TOTAL_ENABLED
assert_env_bridge policy_application_endpoint_cache_enabled NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED
assert_env_bridge token NETQMON_TOKEN
assert_env_bridge poll_interval_ms NETQMON_POLL_INTERVAL_MS
assert_env_bridge batch_interval_ms NETQMON_BATCH_INTERVAL_MS
assert_env_bridge max_flows NETQMON_MAX_FLOWS
assert_env_bridge telemetry_retry_buffer_bytes NETQMON_TELEMETRY_RETRY_BUFFER_BYTES
assert_env_bridge tcp_idle_timeout_seconds NETQMON_TCP_IDLE_TIMEOUT_SECONDS
assert_env_bridge udp_idle_timeout_seconds NETQMON_UDP_IDLE_TIMEOUT_SECONDS
assert_env_bridge public_address_enabled NETQMON_PUBLIC_ADDRESS_URL
assert_env_bridge public_address_url NETQMON_PUBLIC_ADDRESS_URL
assert_env_bridge sample_enabled NETQMON_SAMPLE_ENABLED
assert_env_bridge sample_max_packets_per_direction NETQMON_SAMPLE_MAX_PACKETS_PER_DIRECTION
assert_env_bridge sample_max_bytes_per_packet NETQMON_SAMPLE_MAX_BYTES_PER_PACKET
assert_env_bridge sample_max_bytes_per_flow NETQMON_SAMPLE_MAX_BYTES_PER_FLOW
assert_env_bridge interface_counter_sanity_enabled NETQMON_INTERFACE_COUNTER_SANITY_ENABLED
assert_env_bridge interface_counter_min_bytes NETQMON_INTERFACE_COUNTER_MIN_BYTES
assert_env_bridge interface_counter_max_unaccounted_ratio NETQMON_INTERFACE_COUNTER_MAX_UNACCOUNTED_RATIO

assert_contains "$RPC_PLUGIN" "netqmon-agent"
assert_contains "$RPC_PLUGIN" "doctor"
assert_contains "$GENERAL_JS" 'form.DynamicList, "interfaces"'
assert_contains "$GENERAL_JS" "callNetworkDevices"
assert_contains "$GENERAL_JS" 'uci.get.*"interface"'
assert_contains "$GENERAL_JS" 'uci.set.*"interfaces".*interfaces'
assert_contains "$GENERAL_JS" 'uci.set.*"interface".*interfaces\[0\]'
assert_contains "$GENERAL_JS" "interfaces.length < 1 \|\| interfaces.length > 32"
assert_contains "$GENERAL_JS" "o.isValid.*function"
assert_contains "$RPC_PLUGIN" "config_list_foreach main interfaces"
assert_contains "$RPC_PLUGIN" '"interfaces":\['
assert_contains "$RPC_PLUGIN" '"policy_backend":'
assert_contains "$RPC_PLUGIN" '"priority_installed":'
assert_contains "$RPC_PLUGIN" '"priority_version_match":'
assert_contains "$RPC_PLUGIN" '"policy_emergency_disabled":'
assert_contains "$STATUS_JS" "formatInterfaces"
assert_contains "$STATUS_JS" "formatPolicyBackend"
assert_contains "$STATUS_JS" "formatPriorityPackage"
assert_contains "$STATUS_JS" "callPolicyAction"
assert_contains "$STATUS_JS" '"unlock"'
assert_contains "$STATUS_JS" '"resume"'
assert_contains "$ADVANCED_JS" 'policy_interface_capacity_bps'
assert_contains "$ACL_JSON" '"luci-rpc"'
assert_contains "$INIT_SCRIPT" 'quality_option handshake_timeout_seconds HANDSHAKE_TIMEOUT_SECONDS'
assert_contains "$RPC_PLUGIN" 'quality_option handshake_timeout_seconds HANDSHAKE_TIMEOUT_SECONDS'
assert_contains "$ADVANCED_JS" 'quality_handshake_timeout_seconds'
assert_contains "$ADVANCED_JS" 'range\(3,30\)'
assert_contains "$ADVANCED_JS" 'Follow Controller \(default\)'
assert_contains "$ADVANCED_JS" 'Default \(Enabled\)'
assert_contains "$ADVANCED_JS" 'Default \(Disabled\)'
assert_contains "$UPDATE_HELPER" "validate_package_url"
assert_contains "$UPDATE_HELPER" "sha256sum"
assert_contains "$UPDATE_HELPER" "opkg install"
assert_contains "$UPDATE_HELPER" "apk add --allow-untrusted"
assert_contains "$UPDATE_HELPER" "package_format"
assert_contains "$UPDATE_HELPER" "github.com/jarvis2f/netqmon/releases/download/.*/netqmon-agent_.*\\.ipk"
assert_contains "$UPDATE_HELPER" "github.com/jarvis2f/netqmon/releases/download/.*/netqmon-agent-.*\\.apk"
assert_contains "$UPDATE_HELPER" "unsupported update channel"
assert_contains "$UPDATE_HELPER" "api.github.com/repos/jarvis2f/netqmon/releases"
assert_contains "$UPDATE_HELPER" "prerelease"
assert_contains "$UPDATE_HELPER" "no newer package is available"
assert_contains "$OPENWRT_WORKFLOW" "generate_openwrt_manifest.py"
assert_contains "$OPENWRT_WORKFLOW" "publish-release-assets"
assert_contains "$MANIFEST_GENERATOR" "openwrt_arch"
assert_contains "$MANIFEST_GENERATOR" "package_format"
assert_contains "$MANIFEST_GENERATOR" "sha256"
assert_contains "$BUILD_SCRIPT" "luci-app-netqmon_"
assert_contains "$BUILD_SCRIPT" "Package: luci-app-netqmon"
assert_contains "$INSTALLER" "openwrt-agent-manifest\\.json"
assert_contains "$INSTALLER" "luci-app-netqmon"
assert_contains "$INSTALLER" 'opkg install "\$agent_pkg" "\$luci_pkg"'
assert_contains "$INSTALLER" 'apk add --allow-untrusted "\$agent_pkg" "\$luci_pkg"'

work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

cat > "${work_dir}/mock-agent" <<'SH'
#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "netqmon-agent ${MOCK_BASE_VERSION:-1.2.2}"
    exit 0
fi
{
    printf 'binary=base\n'
    printf 'args=%s\n' "$*"
    printf 'NETQMON_INTERFACE=%s\n' "${NETQMON_INTERFACE:-}"
    printf 'NETQMON_INTERFACES=%s\n' "${NETQMON_INTERFACES:-}"
    printf 'NETQMON_MAX_FLOWS=%s\n' "${NETQMON_MAX_FLOWS:-}"
    printf 'NETQMON_SAMPLE_ENABLED=%s\n' "${NETQMON_SAMPLE_ENABLED:-}"
    printf 'NETQMON_SAMPLE_MAX_PACKETS_PER_DIRECTION=%s\n' "${NETQMON_SAMPLE_MAX_PACKETS_PER_DIRECTION:-}"
    printf 'NETQMON_SAMPLE_MAX_BYTES_PER_PACKET=%s\n' "${NETQMON_SAMPLE_MAX_BYTES_PER_PACKET:-}"
    printf 'NETQMON_SAMPLE_MAX_BYTES_PER_FLOW=%s\n' "${NETQMON_SAMPLE_MAX_BYTES_PER_FLOW:-}"
    printf 'NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS=%s\n' "${NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS:-}"
    printf 'NETQMON_POLICY_INTERFACE_CAPACITY_BPS=%s\n' "${NETQMON_POLICY_INTERFACE_CAPACITY_BPS:-}"
    printf 'NETQMON_POLICY_CLIENT_TOTAL_ENABLED=%s\n' "${NETQMON_POLICY_CLIENT_TOTAL_ENABLED:-}"
} > "$MOCK_ENV_FILE"
cat "$MOCK_ENV_FILE"
SH
chmod +x "${work_dir}/mock-agent"

cat > "${work_dir}/mock-priority-agent" <<'SH'
#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "netqmon-agent ${MOCK_PRIORITY_VERSION:-1.2.2}"
    exit 0
fi
{
    printf 'binary=priority\n'
    printf 'args=%s\n' "$*"
    printf 'NETQMON_INTERFACE=%s\n' "${NETQMON_INTERFACE:-}"
    printf 'NETQMON_INTERFACES=%s\n' "${NETQMON_INTERFACES:-}"
    printf 'NETQMON_POLICY_INTERFACE_CAPACITY_BPS=%s\n' "${NETQMON_POLICY_INTERFACE_CAPACITY_BPS:-}"
    printf 'NETQMON_POLICY_CLIENT_TOTAL_ENABLED=%s\n' "${NETQMON_POLICY_CLIENT_TOTAL_ENABLED:-}"
} > "$MOCK_ENV_FILE"
cat "$MOCK_ENV_FILE"
SH
chmod +x "${work_dir}/mock-priority-agent"

assert_exact_line() {
    local file="$1"
    local expected="$2"
    grep -Fx -- "$expected" "$file" >/dev/null ||
        fail "expected exact line '$expected' in $file, got: $(cat "$file")"
}

doctor_multi_output="$(
    MOCK_ENV_FILE="${work_dir}/multi.env" sh -c '
        . "$1"
        AGENT="$2"
        config_load() { :; }
        config_get() {
            case "$3" in
                interface) eval "$1=\"br-lan\"" ;;
                max_flows) eval "$1=\"32768\"" ;;
                sample_enabled) eval "$1=\"0\"" ;;
                sample_max_packets_per_direction) eval "$1=\"8\"" ;;
                sample_max_bytes_per_packet) eval "$1=\"512\"" ;;
                sample_max_bytes_per_flow) eval "$1=\"2048\"" ;;
                quality_handshake_timeout_seconds) eval "$1=\"12\"" ;;
                *) eval "$1=\"${4:-}\"" ;;
            esac
        }
        config_list_foreach() {
            local cb="$3"
            if [ "$2" = "interfaces" ]; then
                for iface in "" eth1 eth2 eth3 eth4 ""; do
                    "$cb" "$iface"
                done
            fi
        }
        doctor_call
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-agent" 2>"${work_dir}/multi.err"
)"
grep -Fq '"ok":true,"exit_code":0,"output":' <<<"$doctor_multi_output" ||
    fail "doctor_call did not return ok JSON: $doctor_multi_output"
assert_exact_line "${work_dir}/multi.env" 'args=doctor'
assert_exact_line "${work_dir}/multi.env" 'NETQMON_INTERFACE=eth1'
assert_exact_line "${work_dir}/multi.env" 'NETQMON_INTERFACES=eth1,eth2,eth3,eth4'
assert_exact_line "${work_dir}/multi.env" 'NETQMON_MAX_FLOWS=32768'
assert_exact_line "${work_dir}/multi.env" 'NETQMON_SAMPLE_ENABLED=false'
assert_exact_line "${work_dir}/multi.env" 'NETQMON_SAMPLE_MAX_PACKETS_PER_DIRECTION=8'
assert_exact_line "${work_dir}/multi.env" 'NETQMON_SAMPLE_MAX_BYTES_PER_PACKET=512'
assert_exact_line "${work_dir}/multi.env" 'NETQMON_SAMPLE_MAX_BYTES_PER_FLOW=2048'
assert_exact_line "${work_dir}/multi.env" 'NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS=12'

doctor_legacy_output="$(
    MOCK_ENV_FILE="${work_dir}/legacy.env" sh -c '
        . "$1"
        AGENT="$2"
        config_load() { :; }
        config_get() {
            case "$3" in
                interface) eval "$1=\"eth2\"" ;;
                *) eval "$1=\"${4:-}\"" ;;
            esac
        }
        config_list_foreach() { :; }
        doctor_call
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-agent" 2>"${work_dir}/legacy.err"
)"
grep -Fq '"ok":true,"exit_code":0,"output":' <<<"$doctor_legacy_output" ||
    fail "legacy doctor_call did not return ok JSON: $doctor_legacy_output"
assert_exact_line "${work_dir}/legacy.env" 'args=doctor'
assert_exact_line "${work_dir}/legacy.env" 'NETQMON_INTERFACE=eth2'
assert_exact_line "${work_dir}/legacy.env" 'NETQMON_INTERFACES=eth2'
assert_exact_line "${work_dir}/legacy.env" 'NETQMON_MAX_FLOWS=65536'
assert_exact_line "${work_dir}/legacy.env" 'NETQMON_SAMPLE_ENABLED=true'
assert_exact_line "${work_dir}/legacy.env" 'NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS='

doctor_nouci_output="$(
    MOCK_ENV_FILE="${work_dir}/nouci.env" sh -c '
        . "$1"
        unset -f config_load config_get config_list_foreach 2>/dev/null || true
        AGENT="$2"
        doctor_call
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-agent" 2>"${work_dir}/nouci.err"
)"
grep -Fq '"ok":true,"exit_code":0,"output":' <<<"$doctor_nouci_output" ||
    fail "missing-UCI doctor_call did not return ok JSON: $doctor_nouci_output"
if grep -Eq 'config_(load|get|list_foreach)' "${work_dir}/nouci.err"; then
    fail "missing-UCI doctor_call emitted UCI command errors: $(cat "${work_dir}/nouci.err")"
fi
assert_exact_line "${work_dir}/nouci.env" 'args=doctor'
assert_exact_line "${work_dir}/nouci.env" 'NETQMON_INTERFACE=br-lan'
assert_exact_line "${work_dir}/nouci.env" 'NETQMON_INTERFACES=br-lan'
assert_exact_line "${work_dir}/nouci.env" 'NETQMON_MAX_FLOWS=65536'
assert_exact_line "${work_dir}/nouci.env" 'NETQMON_SAMPLE_ENABLED=true'
assert_exact_line "${work_dir}/nouci.env" 'NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS='

assert_sparse_init_quality() {
    local capture="$1"
    local enabled="$2"
    local handshake="$3"
    : > "$capture"
    CAPTURE="$capture" SPARSE_QUALITY_ENABLED="$enabled" SPARSE_HANDSHAKE_TIMEOUT="$handshake" sh -c '
        . "$1"
        config_load() { :; }
        config_get_bool() {
            local value="${4:-0}"
            eval "$1=\"\$value\""
        }
        config_get() {
            local name="$1" value="${4:-}"
            case "$3" in
                token) value="sparse-token" ;;
                quality_enabled) value="${SPARSE_QUALITY_ENABLED:-}" ;;
                quality_handshake_timeout_seconds) value="${SPARSE_HANDSHAKE_TIMEOUT:-}" ;;
            esac
            eval "$name=\"\$value\""
        }
        config_list_foreach() { :; }
        logger() { :; }
        procd_open_instance() { :; }
        procd_close_instance() { :; }
        procd_set_param() {
            if [ "$1" = "env" ]; then
                shift
                for item in "$@"; do printf "%s\n" "$item" >> "$CAPTURE"; done
            fi
        }
        procd_append_param() {
            if [ "$1" = "env" ]; then printf "%s\n" "$2" >> "$CAPTURE"; fi
        }
        start_service
    ' -- "$INIT_SCRIPT"
}

assert_sparse_init_quality "${work_dir}/sparse-quality-disabled.env" "1" ""
assert_exact_line "${work_dir}/sparse-quality-disabled.env" 'NETQMON_QUALITY_ENABLED=1'
if grep -Fq 'NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS' "${work_dir}/sparse-quality-disabled.env"; then
    fail "sparse UCI exported an unset handshake timeout: $(cat "${work_dir}/sparse-quality-disabled.env")"
fi
if grep -Eq 'NETQMON_QUALITY_[A-Z_]+=$' "${work_dir}/sparse-quality-disabled.env"; then
    fail "sparse UCI exported an empty quality option: $(cat "${work_dir}/sparse-quality-disabled.env")"
fi

assert_sparse_init_quality "${work_dir}/sparse-handshake.env" "" "12"
assert_exact_line "${work_dir}/sparse-handshake.env" 'NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS=12'
if grep -Fq 'NETQMON_QUALITY_ENABLED' "${work_dir}/sparse-handshake.env"; then
    fail "sparse UCI exported an unset quality option: $(cat "${work_dir}/sparse-handshake.env")"
fi
if grep -Eq 'NETQMON_QUALITY_[A-Z_]+=$' "${work_dir}/sparse-handshake.env"; then
    fail "sparse UCI exported an empty quality option: $(cat "${work_dir}/sparse-handshake.env")"
fi

assert_sparse_init_public_address() {
    local capture="$1"
    local enabled="$2"
    local url="$3"
    : > "$capture"
    CAPTURE="$capture" SPARSE_PUBLIC_ADDRESS_ENABLED="$enabled" SPARSE_PUBLIC_ADDRESS_URL="$url" sh -c '
        . "$1"
        config_load() { :; }
        config_get_bool() {
            local value="${4:-0}"
            case "$3" in
                enabled) value="1" ;;
                public_address_enabled) value="${SPARSE_PUBLIC_ADDRESS_ENABLED:-1}" ;;
            esac
            eval "$1=\"\$value\""
        }
        config_get() {
            local name="$1" value="${4:-}"
            case "$3" in
                token) value="sparse-token" ;;
                public_address_url) value="${SPARSE_PUBLIC_ADDRESS_URL:-}" ;;
            esac
            eval "$name=\"\$value\""
        }
        config_list_foreach() { :; }
        logger() { :; }
        procd_open_instance() { :; }
        procd_close_instance() { :; }
        procd_set_param() {
            if [ "$1" = "env" ]; then
                shift
                for item in "$@"; do printf "%s\n" "$item" >> "$CAPTURE"; done
            fi
        }
        procd_append_param() {
            if [ "$1" = "env" ]; then printf "%s\n" "$2" >> "$CAPTURE"; fi
        }
        start_service
    ' -- "$INIT_SCRIPT"
}

assert_sparse_init_public_address "${work_dir}/public-address-default.env" "1" "   "
if grep -Fq 'NETQMON_PUBLIC_ADDRESS_URL' "${work_dir}/public-address-default.env"; then
    fail "default public_address_enabled=1 with blank url should not export NETQMON_PUBLIC_ADDRESS_URL: $(cat "${work_dir}/public-address-default.env")"
fi

assert_sparse_init_public_address "${work_dir}/public-address-disabled.env" "0" "https://api.ipify.org"
assert_exact_line "${work_dir}/public-address-disabled.env" 'NETQMON_PUBLIC_ADDRESS_URL='

assert_sparse_init_public_address "${work_dir}/public-address-custom.env" "1" "https://a.example/ip, https://b.example/ip"
assert_exact_line "${work_dir}/public-address-custom.env" 'NETQMON_PUBLIC_ADDRESS_URL=https://a.example/ip, https://b.example/ip'

# Verify policy_interface_capacity_bps bridging in init.d/netqmon
assert_init_policy_capacity() {
    local capture="$1"
    local capacity="$2"
    : > "$capture"
    CAPTURE="$capture" TEST_POLICY_CAPACITY="$capacity" sh -c '
        . "$1"
        config_load() { :; }
        config_get_bool() {
            local value="${4:-0}"
            case "$3" in
                enabled) value="1" ;;
            esac
            eval "$1=\"\$value\""
        }
        config_get() {
            local name="$1" value="${4:-}"
            case "$3" in
                token) value="sparse-token" ;;
                policy_interface_capacity_bps) value="${TEST_POLICY_CAPACITY:-}" ;;
            esac
            eval "$name=\"\$value\""
        }
        config_list_foreach() { :; }
        logger() { :; }
        procd_open_instance() { :; }
        procd_close_instance() { :; }
        procd_set_param() {
            if [ "$1" = "env" ]; then
                shift
                for item in "$@"; do printf "%s\n" "$item" >> "$CAPTURE"; done
            fi
        }
        procd_append_param() {
            if [ "$1" = "env" ]; then printf "%s\n" "$2" >> "$CAPTURE"; fi
        }
        start_service
    ' -- "$INIT_SCRIPT"
}

assert_init_policy_capacity "${work_dir}/capacity-empty.env" "   "
if grep -Fq 'NETQMON_POLICY_INTERFACE_CAPACITY_BPS' "${work_dir}/capacity-empty.env"; then
    fail "blank policy_interface_capacity_bps should not export NETQMON_POLICY_INTERFACE_CAPACITY_BPS"
fi
assert_init_policy_capacity "${work_dir}/capacity-set.env" '{"br-lan":1000000000,"phy0-ap0":300000000}'
assert_exact_line "${work_dir}/capacity-set.env" 'NETQMON_POLICY_INTERFACE_CAPACITY_BPS={"br-lan":1000000000,"phy0-ap0":300000000}'

# Verify rpcd doctor selects priority binary when enabled + version-matched, and passes capacity
doctor_priority_output="$(
    MOCK_ENV_FILE="${work_dir}/doctor-priority.env" sh -c '
        . "$1"
        AGENT="$2"
        PRIORITY_AGENT="$3"
        config_load() { :; }
        config_get_bool() {
            case "$3" in
                policy_client_total_enabled) eval "$1=1" ;;
                *) eval "$1=\"${4:-0}\"" ;;
            esac
        }
        config_get() {
            case "$3" in
                policy_interface_capacity_bps) eval "$1='\''{\"br-lan\":1000000000,\"phy0-ap0\":300000000}'\''" ;;
                *) eval "$1=\"${4:-}\"" ;;
            esac
        }
        config_list_foreach() { :; }
        doctor_call
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-agent" "${work_dir}/mock-priority-agent"
)"
grep -Fq '"ok":true,"exit_code":0,"output":' <<<"$doctor_priority_output" ||
    fail "priority doctor_call failed: $doctor_priority_output"
assert_exact_line "${work_dir}/doctor-priority.env" 'binary=priority'
assert_exact_line "${work_dir}/doctor-priority.env" 'args=doctor'
assert_exact_line "${work_dir}/doctor-priority.env" 'NETQMON_POLICY_CLIENT_TOTAL_ENABLED=1'
assert_exact_line "${work_dir}/doctor-priority.env" 'NETQMON_POLICY_INTERFACE_CAPACITY_BPS={"br-lan":1000000000,"phy0-ap0":300000000}'

# Verify rpcd doctor falls back to base binary on priority version mismatch
doctor_mismatch_output="$(
    MOCK_ENV_FILE="${work_dir}/doctor-mismatch.env" MOCK_PRIORITY_VERSION="9.9.9" sh -c '
        . "$1"
        AGENT="$2"
        PRIORITY_AGENT="$3"
        config_load() { :; }
        config_get_bool() {
            case "$3" in
                policy_client_total_enabled) eval "$1=1" ;;
                *) eval "$1=\"${4:-0}\"" ;;
            esac
        }
        config_get() { eval "$1=\"${4:-}\""; }
        config_list_foreach() { :; }
        doctor_call
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-agent" "${work_dir}/mock-priority-agent"
)"
grep -Fq '"ok":true,"exit_code":0,"output":' <<<"$doctor_mismatch_output" ||
    fail "mismatch doctor_call failed: $doctor_mismatch_output"
assert_exact_line "${work_dir}/doctor-mismatch.env" 'binary=base'

# Verify rpcd status reports priority installation, version match, backend, and emergency disable state
touch "${work_dir}/policies-disabled"
status_priority_json="$(
    sh -c '
        . "$1"
        AGENT="$2"
        PRIORITY_AGENT="$3"
        POLICY_DISABLED_PATH="$4"
        running_agent_info() { :; }
        last_error() { :; }
        config_load() { :; }
        config_get_bool() {
            case "$3" in
                policy_client_total_enabled) eval "$1=1" ;;
                enabled) eval "$1=1" ;;
                *) eval "$1=\"${4:-0}\"" ;;
            esac
        }
        config_get() { eval "$1=\"${4:-}\""; }
        config_list_foreach() { :; }
        status_call
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-agent" "${work_dir}/mock-priority-agent" "${work_dir}/policies-disabled"
)"
grep -Fq '"priority_installed":true' <<<"$status_priority_json" || fail "missing priority_installed:true in $status_priority_json"
grep -Fq '"priority_version":"1.2.2"' <<<"$status_priority_json" || fail "missing priority_version in $status_priority_json"
grep -Fq '"priority_version_match":true' <<<"$status_priority_json" || fail "missing priority_version_match:true in $status_priority_json"
grep -Fq '"policy_backend":"priority"' <<<"$status_priority_json" || fail "missing policy_backend:priority in $status_priority_json"
grep -Fq '"policy_emergency_disabled":true' <<<"$status_priority_json" || fail "missing policy_emergency_disabled:true in $status_priority_json"

# Verify rpcd policy_action dispatches unlock/resume and rejects invalid actions
policy_unlock_output="$(
    MOCK_ENV_FILE="${work_dir}/policy-unlock.env" sh -c '
        . "$1"
        AGENT="$2"
        PRIORITY_AGENT="$3"
        read_action() { printf "%s" "$1"; }
        config_load() { :; }
        config_get_bool() { eval "$1=\"${4:-0}\""; }
        config_get() { eval "$1=\"${4:-}\""; }
        config_list_foreach() { :; }
        policy_action_call unlock
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-agent" "${work_dir}/mock-priority-agent"
)"
grep -Fq '"ok":true,"exit_code":0,"output":' <<<"$policy_unlock_output" || fail "policy unlock failed: $policy_unlock_output"
assert_exact_line "${work_dir}/policy-unlock.env" 'args=policies unlock'

policy_invalid_output="$(
    sh -c '
        . "$1"
        read_action() { printf "%s" "$1"; }
        policy_action_call bogus
    ' -- "$RPC_PLUGIN"
)"
grep -Fq '"ok":false,"error":"invalid action"' <<<"$policy_invalid_output" || fail "invalid policy action was not rejected: $policy_invalid_output"

# Verify policy_action resume clears emergency disable marker when no legacy local snapshot exists
cat >"${work_dir}/mock-no-snapshot-agent" <<'EOF'
#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "netqmon-agent 1.2.2"
    exit 0
fi
if [ "$1" = "policies" ] && [ "$2" = "resume" ]; then
    echo "no valid local policy snapshot is available" >&2
    exit 1
fi
exit 0
EOF
chmod +x "${work_dir}/mock-no-snapshot-agent"
touch "${work_dir}/resume-disabled-marker"
policy_resume_fallback="$(
    sh -c '
        . "$1"
        AGENT="$2"
        PRIORITY_AGENT="$2"
        POLICY_DISABLED_PATH="$3"
        read_action() { printf "%s" "$1"; }
        config_load() { :; }
        config_get_bool() {
            case "$3" in
                policy_client_total_enabled) eval "$1=1" ;;
                *) eval "$1=\"${4:-0}\"" ;;
            esac
        }
        config_get() { eval "$1=\"${4:-}\""; }
        config_list_foreach() { :; }
        policy_action_call resume
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-no-snapshot-agent" "${work_dir}/resume-disabled-marker"
)"
grep -Fq '"ok":true,"exit_code":0,"output":' <<<"$policy_resume_fallback" ||
    fail "policy resume fallback failed: $policy_resume_fallback"
[[ ! -e "${work_dir}/resume-disabled-marker" ]] ||
    fail "policy resume fallback should have removed emergency disable marker"

# Verify stale/unreadable config_file is not exported as NETQMON_CONFIG in doctor or policy_action
stale_doctor_output="$(
    MOCK_ENV_FILE="${work_dir}/stale-doctor.env" sh -c '
        . "$1"
        AGENT="$2"
        PRIORITY_AGENT="$3"
        config_load() { :; }
        config_get_bool() { eval "$1=\"${4:-0}\""; }
        config_get() {
            case "$3" in
                config_file) eval "$1='\''/nonexistent/netqmon-agent.toml'\''" ;;
                *) eval "$1=\"${4:-}\"" ;;
            esac
        }
        config_list_foreach() { :; }
        doctor_call
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-agent" "${work_dir}/mock-priority-agent"
)"
grep -Fq '"ok":true,"exit_code":0,"output":' <<<"$stale_doctor_output" ||
    fail "stale config doctor_call failed: $stale_doctor_output"
if grep -Fq 'NETQMON_CONFIG=' "${work_dir}/stale-doctor.env"; then
    fail "stale config_file should not export NETQMON_CONFIG in doctor_call"
fi

stale_unlock_output="$(
    MOCK_ENV_FILE="${work_dir}/stale-unlock.env" sh -c '
        . "$1"
        AGENT="$2"
        PRIORITY_AGENT="$3"
        read_action() { printf "%s" "$1"; }
        config_load() { :; }
        config_get_bool() { eval "$1=\"${4:-0}\""; }
        config_get() {
            case "$3" in
                config_file) eval "$1='\''/nonexistent/netqmon-agent.toml'\''" ;;
                *) eval "$1=\"${4:-}\"" ;;
            esac
        }
        config_list_foreach() { :; }
        policy_action_call unlock
    ' -- "$RPC_PLUGIN" "${work_dir}/mock-agent" "${work_dir}/mock-priority-agent"
)"
grep -Fq '"ok":true,"exit_code":0,"output":' <<<"$stale_unlock_output" ||
    fail "stale config policy unlock failed: $stale_unlock_output"
if grep -Fq 'NETQMON_CONFIG=' "${work_dir}/stale-unlock.env"; then
    fail "stale config_file should not export NETQMON_CONFIG in policy_action_call"
fi

diff -u "${ROOT_DIR}/packaging/openwrt/files/etc/config/netqmon" "${ROOT_DIR}/packaging/openwrt/netqmon/files/etc/config/netqmon" ||
    fail "OpenWrt UCI config copies drifted"
diff -u "${ROOT_DIR}/packaging/openwrt/files/etc/init.d/netqmon" "${ROOT_DIR}/packaging/openwrt/netqmon/files/etc/init.d/netqmon" ||
    fail "OpenWrt init script copies drifted"

mkdir -p "${work_dir}/installer-bin"
cat > "${work_dir}/installer-bin/jsonfilter" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
expr=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -e) expr="$2"; shift 2 ;;
        -i) shift 2 ;;
        *) shift ;;
    esac
done
case "$expr" in
    '@.channels.stable.version')
        if [[ "${MOCK_HAS_STABLE:-1}" = "1" ]]; then
            printf '1.2.2\n'
        fi
        ;;
    '@.channels.beta.version')
        printf '1.2.2-beta.1\n'
        ;;
    "@.channels.stable.packages[@.name='netqmon-agent' && @.package_format='apk'].openwrt_arch")
        printf 'aarch64_cortex-a53\nmipsel_24kc\naarch64_cortex-a53\n'
        ;;
    "@.channels.stable.packages[@.name='netqmon-agent' && @.openwrt_arch='aarch64_cortex-a53' && @.package_format='apk'].url")
        printf 'https://example.invalid/agent.apk\n'
        ;;
    *)
        ;;
esac
EOF
chmod +x "${work_dir}/installer-bin/jsonfilter"
sed -n '/^install_openwrt_packages() {/,/^}/p' "$INSTALLER" > "${work_dir}/install-function.sh"

if PATH="${work_dir}/installer-bin:${PATH}" TMPDIR="${work_dir}/tmp" sh -c '
    . "$1"
    first_existing_file() { return 1; }
    download_file() { : > "$2"; }
    release_download_base_url() { printf "https://example.invalid"; }
    SCRIPT_DIR="$2/none"
    PACKAGE_MANAGER=apk
    PACKAGE_FORMAT=apk
    TARGET_ARCH=mips
    install_openwrt_packages
' -- "${work_dir}/install-function.sh" "${work_dir}" >"${work_dir}/installer-arch.out" 2>"${work_dir}/installer-arch.err"; then
    fail "install_openwrt_packages unexpectedly succeeded for unsupported architecture mips"
fi
grep -Fq "Error: no prebuilt netqmon-agent apk package found for architecture 'mips'." "${work_dir}/installer-arch.err" ||
    fail "missing unsupported-architecture error: $(cat "${work_dir}/installer-arch.err")"
grep -Fq "Available apk architectures in this release: aarch64_cortex-a53 mipsel_24kc" "${work_dir}/installer-arch.err" ||
    fail "missing available architectures list: $(cat "${work_dir}/installer-arch.err")"

if PATH="${work_dir}/installer-bin:${PATH}" TMPDIR="${work_dir}/tmp" MOCK_HAS_STABLE=0 sh -c '
    . "$1"
    first_existing_file() { return 1; }
    download_file() { : > "$2"; }
    release_download_base_url() { printf "https://example.invalid"; }
    SCRIPT_DIR="$2/none"
    PACKAGE_MANAGER=apk
    PACKAGE_FORMAT=apk
    TARGET_ARCH=aarch64_cortex-a53
    NETQMON_RELEASE_TAG=v1.2.2
    install_openwrt_packages
' -- "${work_dir}/install-function.sh" "${work_dir}" >"${work_dir}/installer-channel.out" 2>"${work_dir}/installer-channel.err"; then
    fail "install_openwrt_packages unexpectedly succeeded when stable channel is missing"
fi
grep -Fq "Error: release manifest has no stable channel entry." "${work_dir}/installer-channel.err" ||
    fail "missing channel error: $(cat "${work_dir}/installer-channel.err")"

if PATH="${work_dir}/installer-bin:${PATH}" TMPDIR="${work_dir}/tmp" sh -c '
    . "$1"
    first_existing_file() { return 1; }
    download_file() { : > "$2"; }
    release_download_base_url() { printf "https://example.invalid"; }
    SCRIPT_DIR="$2/none"
    PACKAGE_MANAGER=apk
    PACKAGE_FORMAT=apk
    TARGET_ARCH=aarch64_cortex-a53
    install_openwrt_packages
' -- "${work_dir}/install-function.sh" "${work_dir}" >"${work_dir}/installer-luci.out" 2>"${work_dir}/installer-luci.err"; then
    fail "install_openwrt_packages unexpectedly succeeded when luci package is missing"
fi
grep -Fq "Error: no prebuilt luci-app-netqmon apk package found for architecture 'aarch64_cortex-a53'." "${work_dir}/installer-luci.err" ||
    fail "missing luci package error: $(cat "${work_dir}/installer-luci.err")"

echo "OpenWrt LuCI packaging checks passed."

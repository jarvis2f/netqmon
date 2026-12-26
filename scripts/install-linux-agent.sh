#!/bin/sh
set -eu

# NetQMon Linux Gateway Agent Installer (Debian / Ubuntu .deb + systemd)
# Does not modify existing firewall, routing, or QoS rules.

ACTION="install"
CONTROLLER_URL="${NETQMON_CONTROLLER_URL:-}"
TOKEN="${NETQMON_TOKEN:-}"
INTERFACES="${NETQMON_INTERFACES:-}"
VERSION="${NETQMON_RELEASE_TAG:-}"
LOCAL_DEB=""
PURGE=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: install-linux-agent.sh [options]

Options:
  --controller-url URL   Collector / Controller HTTP(S) URL
  --token TOKEN          Gateway enrollment/telemetry token (saved to /etc/netqmon/agent.env, 0600)
  --interface NAME       Capture interface (repeatable, or comma-separated)
  --version TAG          Release tag to install or roll back to (e.g. v1.2.2)
  --rollback TAG         Alias for --version TAG (installs and restarts previous package version)
  --deb PATH             Install from a local .deb package instead of downloading
  --uninstall            Remove netqmon-agent (preserves /etc/netqmon/ for rollback; keeps nft/tc rules)
  --purge                With --uninstall, also remove /etc/netqmon/ and /var/lib/netqmon/
  --dry-run              Validate arguments and print planned actions without changing the system
  -h, --help             Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --controller-url)
            [ $# -ge 2 ] || { echo "Error: --controller-url requires a value" >&2; exit 2; }
            CONTROLLER_URL="$2"
            shift 2
            ;;
        --token)
            [ $# -ge 2 ] || { echo "Error: --token requires a value" >&2; exit 2; }
            TOKEN="$2"
            shift 2
            ;;
        --interface)
            [ $# -ge 2 ] || { echo "Error: --interface requires a value" >&2; exit 2; }
            if [ -z "$INTERFACES" ]; then
                INTERFACES="$2"
            else
                INTERFACES="${INTERFACES},$2"
            fi
            shift 2
            ;;
        --version|--rollback)
            [ $# -ge 2 ] || { echo "Error: $1 requires a version tag" >&2; exit 2; }
            VERSION="$2"
            shift 2
            ;;
        --deb)
            [ $# -ge 2 ] || { echo "Error: --deb requires a file path" >&2; exit 2; }
            LOCAL_DEB="$2"
            shift 2
            ;;
        --uninstall)
            ACTION="uninstall"
            shift
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

detect_deb_arch() {
    if command -v dpkg >/dev/null 2>&1; then
        dpkg --print-architecture
        return 0
    fi
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *)
            echo "Error: unsupported Linux gateway architecture: $(uname -m)" >&2
            exit 1
            ;;
    esac
}

download_file() {
    url="$1"
    output="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$output"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$output" "$url"
    else
        echo "Error: curl or wget is required to download release artifacts." >&2
        return 1
    fi
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "Error: sha256sum is required to verify package integrity." >&2
        return 1
    fi
}

release_base_url() {
    if [ -n "${NETQMON_RELEASE_BASE_URL:-}" ]; then
        printf '%s' "${NETQMON_RELEASE_BASE_URL%/}"
    elif [ -n "$VERSION" ]; then
        printf 'https://github.com/jarvis2f/netqmon/releases/download/%s' "$VERSION"
    else
        printf 'https://github.com/jarvis2f/netqmon/releases/latest/download'
    fi
}

if [ "$DRY_RUN" = "1" ]; then
    DEB_ARCH="$(detect_deb_arch)"
    echo "dry-run: action=${ACTION} arch=${DEB_ARCH} version=${VERSION:-latest} deb=${LOCAL_DEB:-download} purge=${PURGE}"
    exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: this installer must be run as root (use sudo)." >&2
    exit 1
fi

if [ "$ACTION" = "uninstall" ]; then
    echo "=== Uninstalling NetQMon Linux Gateway Agent ==="
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop netqmon-agent.service 2>/dev/null || true
        systemctl disable netqmon-agent.service 2>/dev/null || true
    fi
    if [ "$PURGE" = "1" ]; then
        dpkg --purge netqmon-agent
    else
        dpkg --remove netqmon-agent
        echo "Configuration preserved in /etc/netqmon/ for easy reinstall or rollback."
    fi
    echo "NetQMon uninstalled. Existing firewall and TC rules were not modified."
    exit 0
fi

echo "=== NetQMon Linux Gateway Agent Installer ==="
DEB_ARCH="$(detect_deb_arch)"
case "$DEB_ARCH" in
    amd64|arm64) ;;
    *)
        echo "Error: unsupported architecture '${DEB_ARCH}' (supported: amd64, arm64)" >&2
        exit 1
        ;;
esac
echo "Detected Debian/Ubuntu architecture: ${DEB_ARCH}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

DEB_FILE=""
if [ -n "$LOCAL_DEB" ]; then
    [ -f "$LOCAL_DEB" ] || { echo "Error: local .deb not found at ${LOCAL_DEB}" >&2; exit 1; }
    DEB_FILE="$LOCAL_DEB"
else
    BASE_URL="$(release_base_url)"
    SUMS_FILE="${TMP_DIR}/linux-deb-SHA256SUMS"
    echo "Fetching checksum manifest from ${BASE_URL}/linux-deb-SHA256SUMS..."
    download_file "${BASE_URL}/linux-deb-SHA256SUMS" "$SUMS_FILE"
    DEB_NAME="$(awk -v arch="_${DEB_ARCH}.deb" '$2 ~ /^netqmon-agent_/ && substr($2, length($2)-length(arch)+1) == arch { print $2; exit }' "$SUMS_FILE")"
    EXPECTED_SHA="$(awk -v name="$DEB_NAME" '$2 == name { print $1; exit }' "$SUMS_FILE")"
    if [ -z "$DEB_NAME" ] || [ -z "$EXPECTED_SHA" ]; then
        echo "Error: could not find netqmon-agent .deb entry for ${DEB_ARCH} in linux-deb-SHA256SUMS." >&2
        exit 1
    fi
    DEB_FILE="${TMP_DIR}/${DEB_NAME}"
    echo "Downloading ${DEB_NAME}..."
    download_file "${BASE_URL}/${DEB_NAME}" "$DEB_FILE"
    ACTUAL_SHA="$(sha256_file "$DEB_FILE")"
    if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
        echo "Error: SHA-256 checksum mismatch for ${DEB_NAME} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
        exit 1
    fi
    echo "SHA-256 verified: ${ACTUAL_SHA}"
fi

upsert_agent_toml() {
    toml_path="$1"
    interfaces_csv="$2"
    controller_url="$3"
    tmp_toml="${toml_path}.tmp.$$"

    if command -v python3 >/dev/null 2>&1; then
        python3 - "$toml_path" "$tmp_toml" "$interfaces_csv" "$controller_url" <<'PY'
import json
import sys
from pathlib import Path

src_path = Path(sys.argv[1])
tmp_path = Path(sys.argv[2])
interfaces_csv = sys.argv[3]
controller_url = sys.argv[4]

existing = src_path.read_text(encoding="utf-8") if src_path.exists() else ""

updates = {}
if interfaces_csv:
    items = [item.strip() for item in interfaces_csv.split(",") if item.strip()]
    updates["interfaces"] = f"interfaces = {json.dumps(items)}"
if controller_url:
    updates["controller_url"] = f"controller_url = {json.dumps(controller_url)}"

lines = existing.splitlines()
out = []
seen = set()
in_top_level = True
insert_at = None

for line in lines:
    stripped = line.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        if in_top_level and insert_at is None:
            insert_at = len(out)
        in_top_level = False
    if in_top_level and "=" in stripped and not stripped.startswith("#"):
        key = stripped.split("=", 1)[0].strip()
        if key in updates:
            out.append(updates[key])
            seen.add(key)
            continue
    out.append(line)

missing = [updates[k] for k in ("interfaces", "controller_url") if k in updates and k not in seen]
if missing:
    if insert_at is not None:
        out[insert_at:insert_at] = missing
    else:
        out.extend(missing)

tmp_path.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
    else
        awk -v if_csv="$interfaces_csv" -v url="$controller_url" '
            function toml_escape(s) {
                gsub(/\\/, "\\\\", s)
                gsub(/"/, "\\\"", s)
                return "\"" s "\""
            }
            function format_ifaces(csv,    n, i, arr, out, item) {
                n = split(csv, arr, ",")
                out = "["
                for (i = 1; i <= n; i++) {
                    item = arr[i]
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", item)
                    if (item == "") continue
                    if (out != "[") out = out ", "
                    out = out toml_escape(item)
                }
                return out "]"
            }
            BEGIN {
                in_top = 1
                inserted = 0
                seen_if = 0
                seen_url = 0
                if (if_csv != "") if_line = "interfaces = " format_ifaces(if_csv)
                if (url != "") url_line = "controller_url = " toml_escape(url)
            }
            {
                trimmed = $0
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", trimmed)
                if (in_top && trimmed ~ /^\[.*\]$/) {
                    if (if_csv != "" && !seen_if) { print if_line; seen_if = 1 }
                    if (url != "" && !seen_url) { print url_line; seen_url = 1 }
                    in_top = 0
                    inserted = 1
                }
                if (in_top && if_csv != "" && trimmed ~ /^interfaces[[:space:]]*=/) {
                    print if_line
                    seen_if = 1
                    next
                }
                if (in_top && url != "" && trimmed ~ /^controller_url[[:space:]]*=/) {
                    print url_line
                    seen_url = 1
                    next
                }
                print $0
            }
            END {
                if (!inserted) {
                    if (if_csv != "" && !seen_if) print if_line
                    if (url != "" && !seen_url) print url_line
                }
            }
        ' "$toml_path" > "$tmp_toml" 2>/dev/null || {
            : > "$tmp_toml"
            [ -n "$interfaces_csv" ] && awk -v csv="$interfaces_csv" 'BEGIN {
                n = split(csv, arr, ","); printf "interfaces = ["
                first = 1
                for (i = 1; i <= n; i++) {
                    item = arr[i]; gsub(/^[[:space:]]+|[[:space:]]+$/, "", item)
                    if (item == "") continue
                    gsub(/\\/, "\\\\", item); gsub(/"/, "\\\"", item)
                    if (!first) printf ", "; printf "\"%s\"", item; first = 0
                }
                print "]"
            }' >> "$tmp_toml"
            [ -n "$controller_url" ] && awk -v u="$controller_url" 'BEGIN {
                gsub(/\\/, "\\\\", u); gsub(/"/, "\\\"", u)
                printf "controller_url = \"%s\"\n", u
            }' >> "$tmp_toml"
        }
    fi

    mv "$tmp_toml" "$toml_path"
    chown root:netqmon "$toml_path" 2>/dev/null || true
    chmod 0640 "$toml_path"
}

upsert_agent_env() {
    env_path="$1"
    token_val="$2"
    tmp_env="${env_path}.tmp.$$"
    umask 077
    if [ -f "$env_path" ]; then
        awk -v tok="$token_val" '
            BEGIN { replaced = 0 }
            /^[[:space:]]*NETQMON_TOKEN=/ {
                print "NETQMON_TOKEN=" tok
                replaced = 1
                next
            }
            { print $0 }
            END {
                if (!replaced) print "NETQMON_TOKEN=" tok
            }
        ' "$env_path" > "$tmp_env"
    else
        printf 'NETQMON_TOKEN=%s\n' "$token_val" > "$tmp_env"
    fi
    mv "$tmp_env" "$env_path"
    chown root:root "$env_path" 2>/dev/null || true
    chmod 0600 "$env_path"
}

echo "Installing ${DEB_FILE}..."
DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold -i "$DEB_FILE"

if [ -n "$CONTROLLER_URL" ] || [ -n "$INTERFACES" ]; then
    mkdir -p /etc/netqmon
    upsert_agent_toml "/etc/netqmon/agent.toml" "$INTERFACES" "$CONTROLLER_URL"
fi

if [ -n "$TOKEN" ]; then
    mkdir -p /etc/netqmon
    upsert_agent_env "/etc/netqmon/agent.env" "$TOKEN"
fi

echo "Running pre-flight diagnostics (netqmon-agent doctor)..."
if ! /usr/bin/netqmon-agent doctor --config /etc/netqmon/agent.toml; then
    echo "" >&2
    echo "Doctor check failed. The service was NOT started to avoid a broken capture setup." >&2
    echo "1. Review the failed check above and update /etc/netqmon/agent.toml (interfaces / controller_url)." >&2
    echo "2. Set NETQMON_TOKEN in /etc/netqmon/agent.env (chmod 0600)." >&2
    echo "3. Re-run: netqmon-agent doctor --config /etc/netqmon/agent.toml" >&2
    echo "4. Start service: systemctl enable --now netqmon-agent" >&2
    exit 1
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl enable --now netqmon-agent.service
    systemctl restart netqmon-agent.service
    echo "=== NetQMon Linux Gateway Agent installed and running ==="
    echo "Check status: systemctl status netqmon-agent"
    echo "View logs:    journalctl -u netqmon-agent -f"
else
    echo "=== NetQMon Linux Gateway Agent installed (systemd not active) ==="
    echo "Run manually: netqmon-agent run --config /etc/netqmon/agent.toml"
fi

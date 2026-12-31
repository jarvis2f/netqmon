#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cat > "$work/agent" <<'SH'
#!/bin/sh
echo 'netqmon-agent 1.2.3'
SH
cat > "$work/priority" <<'SH'
#!/bin/sh
echo "netqmon-agent ${PRIORITY_VERSION:-1.2.3}"
SH
chmod +x "$work/agent" "$work/priority"
mkdir -p "$work/bin"
cat > "$work/bin/opkg" <<'SH'
#!/bin/sh
case "$2" in
    netqmon-agent) echo "netqmon-agent - ${BASE_PACKAGE_VERSION:-1.2.3-r1}" ;;
    netqmon-agent-priority) echo "netqmon-agent-priority - ${PRIORITY_PACKAGE_VERSION:-1.2.3-r1}" ;;
esac
SH
chmod +x "$work/bin/opkg"
export PATH="$work/bin:$PATH"

source "$root_dir/packaging/openwrt/files/etc/init.d/netqmon"
PROG="$work/agent"
PRIORITY_PROG="$work/priority"
config_load() { :; }
config_list_foreach() { :; }
config_get_bool() {
    local value="${4:-0}"
    [[ "$3" != policy_client_total_enabled ]] || value="$case_enabled"
    printf -v "$1" '%s' "$value"
}
config_get() {
    local value="${4:-}"
    [[ "$3" != token ]] || value="test-token"
    [[ "$3" != config_file ]] || value="${case_config_file:-}"
    printf -v "$1" '%s' "$value"
}
logger() { logged_message="$*"; }
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_append_param() {
    if [[ "$1" == command ]]; then
        command_options=("${@:2}")
    fi
}
procd_set_param() { [[ "$1" != command ]] || chosen="$2"; return 0; }

case_enabled=0
chosen=
command_options=()
start_service
[[ "$chosen" == "$PROG" ]]
[[ "${#command_options[@]}" -eq 0 ]]
case_config_file="$work/topology override.toml"
logged_message=
start_service
[[ "${#command_options[@]}" -eq 0 ]]
[[ "$logged_message" == *"using UCI settings"* ]]
touch "$case_config_file"
start_service
[[ "${#command_options[@]}" -eq 2 ]]
[[ "${command_options[0]}" == --config && "${command_options[1]}" == "$case_config_file" ]]
unset case_config_file
case_enabled=1
chosen=
start_service
[[ "$chosen" == "$PRIORITY_PROG" ]]
export PRIORITY_VERSION=1.2.4
chosen=
start_service
[[ "$chosen" == "$PROG" ]]
unset PRIORITY_VERSION
export PRIORITY_PACKAGE_VERSION=1.2.3-r2
chosen=
start_service
[[ "$chosen" == "$PROG" ]]
unset PRIORITY_PACKAGE_VERSION
chosen=
start_service
[[ "$chosen" == "$PRIORITY_PROG" ]]
rm "$work/bin/opkg"
cat > "$work/bin/apk" <<'SH'
#!/bin/sh
case "$3" in
    netqmon-agent) echo "netqmon-agent-${BASE_PACKAGE_VERSION:-1.2.3-r1}" ;;
    netqmon-agent-priority) echo "netqmon-agent-priority-${PRIORITY_PACKAGE_VERSION:-1.2.3-r1}" ;;
esac
SH
chmod +x "$work/bin/apk"
chosen=
start_service
[[ "$chosen" == "$PRIORITY_PROG" ]]
export PRIORITY_PACKAGE_VERSION=1.2.3-r2
chosen=
start_service
[[ "$chosen" == "$PROG" ]]
unset PRIORITY_PACKAGE_VERSION
rm "$PRIORITY_PROG"
chosen=
start_service
[[ "$chosen" == "$PROG" ]]

# Verify reload_service uses start (procd diffing) without stop, and service_triggers excludes firewall
reload_calls=()
stop() { reload_calls+=("stop"); }
start() { reload_calls+=("start"); }
reload_service
[[ "${#reload_calls[@]}" -eq 1 && "${reload_calls[0]}" == "start" ]]

triggers=()
procd_add_reload_trigger() { triggers+=("$1"); }
service_triggers
[[ "${#triggers[@]}" -eq 1 && "${triggers[0]}" == "netqmon" ]]

# Verify prepare_priority_backend_state archives stale empty legacy state and preserves active/journaled/malformed/nft-blocked state
cp "$PROG" "$PRIORITY_PROG"
cat > "$work/bin/nft" <<'SH'
#!/bin/sh
if [ "${MOCK_NFT_FAIL:-0}" = "1" ]; then
    exit 1
fi
if [ "$1" = "list" ] && [ "$2" = "tables" ]; then
    printf '%s\n' "${MOCK_NFT_TABLES:-table inet fw4}"
    exit 0
fi
exit 1
SH
chmod +x "$work/bin/nft"

cat > "$work/bin/jsonfilter" <<'SH'
#!/bin/sh
file=""
mode=""
expr=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -i) file="$2"; shift 2 ;;
        -e) mode="e"; expr="$2"; shift 2 ;;
        -t) mode="t"; expr="$2"; shift 2 ;;
        *) shift ;;
    esac
done
if [ "${MOCK_JSONFILTER_FAIL_EXPR:-}" = "$expr" ]; then
    exit 1
fi
python3 - "$file" "$mode" "$expr" <<'PY'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
mode, expr = sys.argv[2], sys.argv[3]

def jtype(val):
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "double"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return ""

if mode == "t":
    if expr == "@.blocked_clients_v4" and "blocked_clients_v4" in data:
        print(jtype(data["blocked_clients_v4"]))
    elif expr == "@.blocked_clients_v6" and "blocked_clients_v6" in data:
        print(jtype(data["blocked_clients_v6"]))
    elif expr == "@.snapshot.policies" and isinstance(data.get("snapshot"), dict) and "policies" in data["snapshot"]:
        print(jtype(data["snapshot"]["policies"]))
    elif expr == "@.shaping_state" and "shaping_state" in data:
        print(jtype(data["shaping_state"]))
    elif expr == "@.shaping_marks" and "shaping_marks" in data:
        print(jtype(data["shaping_marks"]))
    else:
        sys.exit(1)
elif expr == "@.schema_version":
    v = data.get("schema_version")
    if v is None:
        sys.exit(1)
    print(v)
elif expr == "@.snapshot.type":
    snap = data.get("snapshot")
    if not isinstance(snap, dict) or "type" not in snap or snap["type"] is None:
        sys.exit(1)
    print(snap["type"])
elif expr == "@.shaping_state":
    v = data.get("shaping_state")
    if v is not None:
        print(json.dumps(v))
elif expr == "@.shaping_marks[0]":
    arr = data.get("shaping_marks")
    if isinstance(arr, list) and arr:
        print(json.dumps(arr[0]))
elif expr == "@.blocked_clients_v4[0]":
    arr = data.get("blocked_clients_v4")
    if isinstance(arr, list) and arr:
        print(arr[0])
elif expr == "@.blocked_clients_v6[0]":
    arr = data.get("blocked_clients_v6")
    if isinstance(arr, list) and arr:
        print(arr[0])
elif expr == "@.snapshot.policies[0]":
    arr = (data.get("snapshot") or {}).get("policies")
    if isinstance(arr, list) and arr:
        print(json.dumps(arr[0]))
elif expr == "@.snapshot.policies[*].spec.enabled":
    arr = (data.get("snapshot") or {}).get("policies")
    if not isinstance(arr, list):
        sys.exit(1)
    found = False
    for p in arr:
        if isinstance(p, dict) and isinstance(p.get("spec"), dict) and "enabled" in p["spec"]:
            val = p["spec"]["enabled"]
            if isinstance(val, bool):
                print("true" if val else "false")
                found = True
    if not found:
        sys.exit(1)
PY
SH
chmod +x "$work/bin/jsonfilter"

POLICY_STATE_PATH="$work/policy-state.json"
# 1. Stale empty legacy state -> archived to .legacy-migrated
cat > "$POLICY_STATE_PATH" <<'JSON'
{"schema_version":1,"shaping_state":null,"shaping_marks":[],"blocked_clients_v4":[],"blocked_clients_v6":[],"snapshot":{"type":"policy_snapshot","policies":[{"id":"p1","spec":{"enabled":false}}]}}
JSON
logged_message=
prepare_priority_backend_state
[[ ! -e "$POLICY_STATE_PATH" ]]
[[ -f "${POLICY_STATE_PATH}.legacy-migrated" ]]
[[ "$logged_message" == *"archived stale empty legacy policy state"* ]]

# 2. Active legacy state (enabled policy) -> left intact
rm -f "${POLICY_STATE_PATH}.legacy-migrated"
cat > "$POLICY_STATE_PATH" <<'JSON'
{"schema_version":1,"shaping_state":null,"shaping_marks":[],"blocked_clients_v4":[],"blocked_clients_v6":[],"snapshot":{"type":"policy_snapshot","policies":[{"id":"p1","spec":{"enabled":true}}]}}
JSON
logged_message=
prepare_priority_backend_state
[[ -f "$POLICY_STATE_PATH" ]]
[[ ! -e "${POLICY_STATE_PATH}.legacy-migrated" ]]
[[ "$logged_message" == *"contains active rules or shaping"* ]]

# 3. Shaping journal present -> left intact even when state is empty
cat > "$POLICY_STATE_PATH" <<'JSON'
{"schema_version":1,"shaping_state":null,"shaping_marks":[],"blocked_clients_v4":[],"blocked_clients_v6":[],"snapshot":{"type":"policy_snapshot","policies":[]}}
JSON
touch "${POLICY_STATE_PATH%.json}.shaping-journal.json"
logged_message=
prepare_priority_backend_state
[[ -f "$POLICY_STATE_PATH" ]]
[[ "$logged_message" == *"legacy shaping journal exists"* ]]
rm -f "${POLICY_STATE_PATH%.json}.shaping-journal.json"

# 4. nft fails -> fail closed and leave state intact
export MOCK_NFT_FAIL=1
logged_message=
prepare_priority_backend_state
[[ -f "$POLICY_STATE_PATH" ]]
[[ "$logged_message" == *"failed to query nftables"* ]]
unset MOCK_NFT_FAIL

# 5. nft reports active netqmon_policy table -> fail closed and leave state intact
export MOCK_NFT_TABLES=$'table inet fw4\ntable inet netqmon_policy'
logged_message=
prepare_priority_backend_state
[[ -f "$POLICY_STATE_PATH" ]]
[[ "$logged_message" == *"active legacy nftables table"* ]]
unset MOCK_NFT_TABLES

# 6. Malformed/incomplete snapshot (missing snapshot or wrong snapshot.type) -> fail closed
cat > "$POLICY_STATE_PATH" <<'JSON'
{"schema_version":1}
JSON
logged_message=
prepare_priority_backend_state
[[ -f "$POLICY_STATE_PATH" ]]
[[ "$logged_message" == *"missing or unexpected snapshot type"* ]]

cat > "$POLICY_STATE_PATH" <<'JSON'
{"schema_version":1,"shaping_state":null,"shaping_marks":[],"blocked_clients_v4":[],"blocked_clients_v6":[],"snapshot":{"type":"unexpected","policies":[]}}
JSON
logged_message=
prepare_priority_backend_state
[[ -f "$POLICY_STATE_PATH" ]]
[[ "$logged_message" == *"missing or unexpected snapshot type"* ]]

# 7. jsonfilter fails on policy enabled check -> fail closed
cat > "$POLICY_STATE_PATH" <<'JSON'
{"schema_version":1,"shaping_state":null,"shaping_marks":[],"blocked_clients_v4":[],"blocked_clients_v6":[],"snapshot":{"type":"policy_snapshot","policies":[{"id":"p1","spec":{"enabled":false}}]}}
JSON
export MOCK_JSONFILTER_FAIL_EXPR='@.snapshot.policies[*].spec.enabled'
logged_message=
prepare_priority_backend_state
[[ -f "$POLICY_STATE_PATH" ]]
[[ "$logged_message" == *"contains active rules or shaping"* ]]
unset MOCK_JSONFILTER_FAIL_EXPR

# 8. Missing token aborts start_service BEFORE migrating legacy state
token_value=""
config_get() {
    case "$3" in
        token) eval "$1=\"\$token_value\"" ;;
        interface) eval "$1=br-lan" ;;
        controller_url) eval "$1=http://127.0.0.1:8090" ;;
        *) eval "$1=\"${4:-}\"" ;;
    esac
}
chosen=
start_service
[[ -z "$chosen" ]]
[[ -f "$POLICY_STATE_PATH" ]]
[[ ! -e "${POLICY_STATE_PATH}.legacy-migrated" ]]
rm -f "$POLICY_STATE_PATH"

cmp "$root_dir/packaging/openwrt/files/etc/init.d/netqmon" \
    "$root_dir/packaging/openwrt/netqmon/files/etc/init.d/netqmon"
cmp "$root_dir/packaging/openwrt/files/etc/netqmon/topology.toml" \
    "$root_dir/packaging/openwrt/netqmon/files/etc/netqmon/topology.toml"
NETQMON_PRIORITY_BINARY_PATH="$PRIORITY_PROG" \
    bash "$root_dir/packaging/openwrt/build-ipk.sh" "$PROG" x86_64 1.2.3 "$work/packages" >/dev/null
python3 - "$work/packages" <<'PY'
import io
import sys
import tarfile
from pathlib import Path

root = Path(sys.argv[1])
with tarfile.open(root / "netqmon-agent_1.2.3_x86_64.ipk", "r:gz") as outer:
    with tarfile.open(fileobj=io.BytesIO(outer.extractfile("./control.tar.gz").read()), mode="r:gz") as control:
        assert "/etc/netqmon/topology.toml" in control.extractfile("./conffiles").read().decode().splitlines()
    with tarfile.open(fileobj=io.BytesIO(outer.extractfile("./data.tar.gz").read()), mode="r:gz") as data:
        assert data.getmember("./etc/netqmon/topology.toml").isfile()
with tarfile.open(root / "netqmon-agent-priority_1.2.3_x86_64.ipk", "r:gz") as outer:
    with tarfile.open(fileobj=io.BytesIO(outer.extractfile("./control.tar.gz").read()), mode="r:gz") as control:
        metadata = control.extractfile("./control").read().decode()
        assert "Package: netqmon-agent-priority\n" in metadata
        assert "Depends: netqmon-agent, ethtool\n" in metadata
    with tarfile.open(fileobj=io.BytesIO(outer.extractfile("./data.tar.gz").read()), mode="r:gz") as data:
        assert data.getmember("./usr/bin/netqmon-agent-priority").isfile()
PY
echo 'OpenWrt priority service selection passed.'

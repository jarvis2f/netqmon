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

# Verify prepare_priority_backend_state archives stale empty legacy state and preserves active/journaled state
cp "$PROG" "$PRIORITY_PROG"
cat > "$work/bin/jsonfilter" <<'SH'
#!/bin/sh
file=""
expr=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -i) file="$2"; shift 2 ;;
        -e) expr="$2"; shift 2 ;;
        *) shift ;;
    esac
done
python3 - "$file" "$expr" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
expr = sys.argv[2]
if expr == "@.schema_version":
    v = data.get("schema_version")
    if v is not None:
        print(v)
elif expr == "@.shaping_state":
    v = data.get("shaping_state")
    if v is not None:
        print(json.dumps(v))
elif expr == "@.shaping_marks[0]":
    arr = data.get("shaping_marks") or []
    if arr:
        print(json.dumps(arr[0]))
elif expr == "@.blocked_clients_v4[0]":
    arr = data.get("blocked_clients_v4") or []
    if arr:
        print(arr[0])
elif expr == "@.blocked_clients_v6[0]":
    arr = data.get("blocked_clients_v6") or []
    if arr:
        print(arr[0])
elif expr == "@.snapshot.policies[*].spec.enabled":
    for p in (data.get("snapshot") or {}).get("policies") or []:
        val = (p.get("spec") or {}).get("enabled")
        if isinstance(val, bool):
            print("true" if val else "false")
PY
SH
chmod +x "$work/bin/jsonfilter"

POLICY_STATE_PATH="$work/policy-state.json"
# 1. Stale empty legacy state -> archived to .legacy-migrated
cat > "$POLICY_STATE_PATH" <<'JSON'
{"schema_version":1,"shaping_state":null,"shaping_marks":[],"blocked_clients_v4":[],"blocked_clients_v6":[],"snapshot":{"policies":[{"id":"p1","spec":{"enabled":false}}]}}
JSON
logged_message=
prepare_priority_backend_state
[[ ! -e "$POLICY_STATE_PATH" ]]
[[ -f "${POLICY_STATE_PATH}.legacy-migrated" ]]
[[ "$logged_message" == *"archived stale empty legacy policy state"* ]]

# 2. Active legacy state (enabled policy) -> left intact
rm -f "${POLICY_STATE_PATH}.legacy-migrated"
cat > "$POLICY_STATE_PATH" <<'JSON'
{"schema_version":1,"shaping_state":null,"shaping_marks":[],"blocked_clients_v4":[],"blocked_clients_v6":[],"snapshot":{"policies":[{"id":"p1","spec":{"enabled":true}}]}}
JSON
logged_message=
prepare_priority_backend_state
[[ -f "$POLICY_STATE_PATH" ]]
[[ ! -e "${POLICY_STATE_PATH}.legacy-migrated" ]]
[[ "$logged_message" == *"contains active rules or shaping"* ]]

# 3. Shaping journal present -> left intact even when state is empty
cat > "$POLICY_STATE_PATH" <<'JSON'
{"schema_version":1,"shaping_state":null,"shaping_marks":[],"blocked_clients_v4":[],"blocked_clients_v6":[],"snapshot":{"policies":[]}}
JSON
touch "${POLICY_STATE_PATH%.json}.shaping-journal.json"
logged_message=
prepare_priority_backend_state
[[ -f "$POLICY_STATE_PATH" ]]
[[ "$logged_message" == *"legacy shaping journal exists"* ]]
rm -f "${POLICY_STATE_PATH%.json}.shaping-journal.json" "$POLICY_STATE_PATH"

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

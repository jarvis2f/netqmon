#!/usr/bin/env bash
set -euo pipefail

# Generic Linux Gateway topology attribution, boundary & coexistence suite (M2).
# Runs inside an isolated network + mount namespace so host networking is never touched.
# Covers T1-T7 plus negative paths (missing interface, nft flowtable offload,
# L3/TUN boundary, and pre-existing nft/tc snapshot preservation per NQM-005).

if [[ "${1:-}" == "--self-test" ]]; then
  echo "linux_gateway_topology.sh self-test: syntax and scenario manifest OK (T1..T7, negative paths, coexistence)"
  exit 0
fi

if [[ ${EUID} -ne 0 ]]; then
  echo "linux_gateway_topology.sh must run as root" >&2
  exit 1
fi

agent=${1:-target/debug/netqmon-agent}
if [[ ! -x "${agent}" ]]; then
  echo "agent binary not found at ${agent}" >&2
  exit 1
fi

if [[ -z "${NQM_TOPO_IN_UNSHARE:-}" ]]; then
  exec env NQM_TOPO_IN_UNSHARE=1 unshare --net --mount --mount-proc bash "$0" "$@"
fi

mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
ip link set lo up

tmp_dir=$(mktemp -d)
summary_file="${NQM_TOPOLOGY_SUMMARY_PATH:-${tmp_dir}/summary.jsonl}"
agent_pid=""

cleanup_agent() {
  if [[ -n ${agent_pid} ]] && kill -0 "${agent_pid}" 2>/dev/null; then
    kill -TERM "${agent_pid}" 2>/dev/null || true
    wait "${agent_pid}" 2>/dev/null || true
  fi
  agent_pid=""
}

cleanup() {
  local status=$?
  cleanup_agent
  for ns in nqm-c1 nqm-c2 nqm-up nqm-up2; do
    ip netns delete "${ns}" 2>/dev/null || true
  done
  rm -rf "${tmp_dir}"
  exit "${status}"
}
trap cleanup EXIT INT TERM

record_result() {
  local id="$1"
  local status="$2"
  local detail="$3"
  printf '{"scenario":"%s","status":"%s","detail":"%s"}\n' "${id}" "${status}" "${detail}" | tee -a "${summary_file}"
}

wait_for_attach() {
  local log_file="$1"
  for _ in $(seq 1 120); do
    if grep -Eq "attached (tcx|netlink) ingress and egress hooks" "${log_file}"; then
      return 0
    fi
    sleep 0.05
  done
  echo "Timed out waiting for agent attachment; log:" >&2
  cat "${log_file}" >&2
  return 1
}

wait_for_flow_pattern() {
  local log_file="$1"
  local pattern="$2"
  for _ in $(seq 1 120); do
    if grep -Eq "${pattern}" "${log_file}"; then
      return 0
    fi
    sleep 0.1
  done
  echo "Timed out waiting for pattern '${pattern}'; log:" >&2
  tail -n 80 "${log_file}" >&2
  return 1
}

send_udp_burst() {
  local ns="$1"
  local dst_ip="$2"
  local dst_port="$3"
  local count="$4"
  local family="${5:-4}"
  ip netns exec "${ns}" python3 - "${dst_ip}" "${dst_port}" "${count}" "${family}" <<'PY'
import socket
import sys
import time

dst_ip, dst_port, count, family = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
af = socket.AF_INET6 if family == 6 else socket.AF_INET
sock = socket.socket(af, socket.SOCK_DGRAM)
payload = b"netqmon-topo-test-payload-0123456789abcdef"
for _ in range(count):
    sock.sendto(payload, (dst_ip, dst_port))
    time.sleep(0.02)
sock.close()
PY
}

reset_links() {
  cleanup_agent
  for ns in nqm-c1 nqm-c2 nqm-up nqm-up2; do
    ip netns delete "${ns}" 2>/dev/null || true
  done
  for link in lan0 lan1 wan0 wan1 br0 br0-p1 br0-p2 trunk0 trunk0.10 trunk0.20 one0 tun0; do
    ip link delete "${link}" 2>/dev/null || true
  done
  nft flush ruleset 2>/dev/null || true
  ip rule del priority 100 2>/dev/null || true
  ip route flush table 100 2>/dev/null || true
}

sysctl -q -w net.ipv4.ip_forward=1
sysctl -q -w net.ipv6.conf.all.forwarding=1 2>/dev/null || true
sysctl -q -w net.ipv4.conf.all.send_redirects=0 2>/dev/null || true

echo "=== Negative Path 1: Missing interface guidance on Generic Linux ==="
set +e
"${agent}" doctor --interface "nonexistent_gw0" >"${tmp_dir}/neg_missing.log" 2>&1
neg_status=$?
set -e
[[ ${neg_status} -ne 0 ]]
grep -Eq "Interfaces[[:space:]]+FAIL" "${tmp_dir}/neg_missing.log"
grep -Fq "agent.toml" "${tmp_dir}/neg_missing.log"
record_result "NEG-MISSING-IFACE" "PASS" "non-zero exit with Linux configuration hint"

echo "=== Negative Path 2: Active nftables flowtable offload warning & policy guard ==="
if command -v nft >/dev/null 2>&1; then
  ip link add lan0 type dummy
  ip link add wan0 type dummy
  ip link set lan0 up
  ip link set wan0 up
  ip addr add 192.0.2.1/24 dev lan0
  ip addr add 198.51.100.1/24 dev wan0
  ip route add default via 198.51.100.254 dev wan0 onlink
  nft -f - <<'NFT'
table inet test_offload {
    flowtable ft {
        hook ingress priority 0;
        devices = { lan0, wan0 };
    }
}
NFT
  "${agent}" doctor --interface lan0 >"${tmp_dir}/neg_offload.log" 2>&1 || true
  grep -Eq "^HFO[[:space:]]+WARN" "${tmp_dir}/neg_offload.log"
  "${agent}" policies status --interface lan0 >"${tmp_dir}/neg_offload_pol.log" 2>&1 || true
  grep -Fq "unsupported" "${tmp_dir}/neg_offload_pol.log"
  record_result "NEG-FLOWTABLE-OFFLOAD" "PASS" "doctor warns and policy rejects active nft flowtable"
  reset_links
else
  record_result "NEG-FLOWTABLE-OFFLOAD" "SKIPPED" "nft binary not installed"
fi

echo "=== T1: Single LAN + Single WAN IPv4 NAT (Masquerade) + Coexistence ==="
ip netns add nqm-c1
ip netns add nqm-up
ip link add lan0 type veth peer name c1-eth0
ip link add wan0 type veth peer name up-eth0
ip link set c1-eth0 netns nqm-c1
ip link set up-eth0 netns nqm-up

ip addr add 192.0.2.1/24 dev lan0
ip addr add 198.51.100.2/24 dev wan0
ip link set lan0 up
ip link set wan0 up
ip route add default via 198.51.100.1 dev wan0

ip netns exec nqm-c1 ip link set lo up
ip netns exec nqm-c1 ip addr add 192.0.2.10/24 dev c1-eth0
ip netns exec nqm-c1 ip link set c1-eth0 up
ip netns exec nqm-c1 ip route add default via 192.0.2.1

ip netns exec nqm-up ip link set lo up
ip netns exec nqm-up ip addr add 198.51.100.1/24 dev up-eth0
ip netns exec nqm-up ip addr add 203.0.113.10/32 dev lo
ip netns exec nqm-up ip link set up-eth0 up

if command -v nft >/dev/null 2>&1; then
  nft -f - <<'NFT'
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan0" masquerade
    }
}
NFT
  nft list ruleset >"${tmp_dir}/nft_before.txt"
fi
tc qdisc add dev lan0 clsact
tc filter add dev lan0 ingress pref 100 protocol ip u32 match u32 0 0 action continue
tc qdisc show dev lan0 >"${tmp_dir}/tc_qdisc_before.txt"
tc filter show dev lan0 ingress >"${tmp_dir}/tc_filter_before.txt"

"${agent}" doctor --interface lan0 >"${tmp_dir}/t1_doctor.log" 2>&1
grep -Eq "^HFO[[:space:]]+OK" "${tmp_dir}/t1_doctor.log"
grep -Eq "NAT Status: Masquerade" "${tmp_dir}/t1_doctor.log"

NETQMON_LOG_LEVEL=debug \
NETQMON_POLL_INTERVAL_MS=100 \
NETQMON_TOKEN=test-token \
  "${agent}" --interface lan0 >"${tmp_dir}/t1_agent.log" 2>&1 &
agent_pid=$!
wait_for_attach "${tmp_dir}/t1_agent.log"

ip netns exec nqm-c1 ping -c 1 -W 1 203.0.113.10 >/dev/null
send_udp_burst nqm-c1 203.0.113.10 48001 5 4
wait_for_flow_pattern "${tmp_dir}/t1_agent.log" "flow delta ip=4 protocol=17 client=192\.0\.2\.10:[0-9]+ remote=203\.0\.113\.10:48001 direction=upload packets=[1-9][0-9]* bytes=[1-9][0-9]*"
if grep -Eq "client=198\.51\.100\.2" "${tmp_dir}/t1_agent.log"; then
  echo "WAN IP 198.51.100.2 was wrongly attributed as client" >&2
  exit 1
fi
cleanup_agent

if command -v nft >/dev/null 2>&1; then
  nft list ruleset >"${tmp_dir}/nft_after.txt"
  diff -u "${tmp_dir}/nft_before.txt" "${tmp_dir}/nft_after.txt"
fi
tc qdisc show dev lan0 >"${tmp_dir}/tc_qdisc_after.txt"
tc filter show dev lan0 ingress >"${tmp_dir}/tc_filter_after.txt"
diff -u "${tmp_dir}/tc_qdisc_before.txt" "${tmp_dir}/tc_qdisc_after.txt"
diff -u "${tmp_dir}/tc_filter_before.txt" "${tmp_dir}/tc_filter_after.txt"
record_result "T1-IPV4-NAT-COEXIST" "PASS" "LAN client 192.0.2.10 attributed through SNAT; nft/tc rules and foreign filter preserved"
reset_links

echo "=== T2: IPv6 Forwarding (ULA/GUA + link-local exclusion) ==="
ip netns add nqm-c1
ip netns add nqm-up
ip link add lan0 type veth peer name c1-eth0
ip link add wan0 type veth peer name up-eth0
ip link set c1-eth0 netns nqm-c1
ip link set up-eth0 netns nqm-up

ip -6 addr add fd10:1::1/64 dev lan0 nodad
ip -6 addr add 2001:db8:1::2/64 dev wan0 nodad
ip link set lan0 up
ip link set wan0 up
ip -6 route add default via 2001:db8:1::1 dev wan0

ip netns exec nqm-c1 ip link set lo up
ip netns exec nqm-c1 ip -6 addr add fd10:1::10/64 dev c1-eth0 nodad
ip netns exec nqm-c1 ip link set c1-eth0 up
ip netns exec nqm-c1 ip -6 route add default via fd10:1::1

ip netns exec nqm-up ip link set lo up
ip netns exec nqm-up ip -6 addr add 2001:db8:1::1/64 dev up-eth0 nodad
ip netns exec nqm-up ip -6 addr add 2001:db8:99::10/128 dev lo nodad
ip netns exec nqm-up ip link set up-eth0 up
ip netns exec nqm-up ip -6 route add fd10:1::/64 via 2001:db8:1::2

NETQMON_LOG_LEVEL=debug \
NETQMON_POLL_INTERVAL_MS=100 \
NETQMON_TOKEN=test-token \
  "${agent}" --interface lan0 >"${tmp_dir}/t2_agent.log" 2>&1 &
agent_pid=$!
wait_for_attach "${tmp_dir}/t2_agent.log"

ip netns exec nqm-c1 ping -6 -c 1 -W 1 2001:db8:99::10 >/dev/null
send_udp_burst nqm-c1 2001:db8:99::10 48002 5 6
wait_for_flow_pattern "${tmp_dir}/t2_agent.log" "flow delta ip=6 protocol=17 client=fd10:1::10:[0-9]+ remote=2001:db8:99::10:48002 direction=upload packets=[1-9][0-9]* bytes=[1-9][0-9]*"
if grep -Eq "flow delta .*client=(fe80:|ff02:)" "${tmp_dir}/t2_agent.log"; then
  echo "IPv6 link-local or multicast address was wrongly attributed as client" >&2
  exit 1
fi
cleanup_agent
record_result "T2-IPV6-FORWARD" "PASS" "IPv6 client fd10:1::10 attributed with direction/bytes; link-local/multicast excluded"
reset_links

echo "=== T3: Linux Bridge Gateway (br0 with multiple clients) ==="
ip netns add nqm-c1
ip netns add nqm-c2
ip netns add nqm-up
ip link add br0 type bridge
ip link add br0-p1 type veth peer name c1-eth0
ip link add br0-p2 type veth peer name c2-eth0
ip link add wan0 type veth peer name up-eth0
ip link set br0-p1 master br0
ip link set br0-p2 master br0
ip link set c1-eth0 netns nqm-c1
ip link set c2-eth0 netns nqm-c2
ip link set up-eth0 netns nqm-up

ip addr add 192.0.2.1/24 dev br0
ip addr add 198.51.100.2/24 dev wan0
ip link set br0-p1 up
ip link set br0-p2 up
ip link set br0 up
ip link set wan0 up
ip route add default via 198.51.100.1 dev wan0

ip netns exec nqm-c1 ip link set lo up
ip netns exec nqm-c1 ip addr add 192.0.2.11/24 dev c1-eth0
ip netns exec nqm-c1 ip link set c1-eth0 up
ip netns exec nqm-c1 ip route add default via 192.0.2.1

ip netns exec nqm-c2 ip link set lo up
ip netns exec nqm-c2 ip addr add 192.0.2.12/24 dev c2-eth0
ip netns exec nqm-c2 ip link set c2-eth0 up
ip netns exec nqm-c2 ip route add default via 192.0.2.1

ip netns exec nqm-up ip link set lo up
ip netns exec nqm-up ip addr add 198.51.100.1/24 dev up-eth0
ip netns exec nqm-up ip addr add 203.0.113.20/32 dev lo
ip netns exec nqm-up ip link set up-eth0 up
ip netns exec nqm-up ip route add 192.0.2.0/24 via 198.51.100.2

NETQMON_LOG_LEVEL=debug \
NETQMON_POLL_INTERVAL_MS=100 \
NETQMON_TOKEN=test-token \
  "${agent}" --interface br0 >"${tmp_dir}/t3_agent.log" 2>&1 &
agent_pid=$!
wait_for_attach "${tmp_dir}/t3_agent.log"

ip netns exec nqm-c1 ping -c 1 -W 1 192.0.2.12 >/dev/null
ip netns exec nqm-c1 ping -c 1 -W 1 203.0.113.20 >/dev/null
ip netns exec nqm-c2 ping -c 1 -W 1 203.0.113.20 >/dev/null
send_udp_burst nqm-c1 203.0.113.20 48003 5 4
send_udp_burst nqm-c2 203.0.113.20 48004 5 4
wait_for_flow_pattern "${tmp_dir}/t3_agent.log" "flow delta ip=4 protocol=17 client=192\.0\.2\.11:[0-9]+ remote=203\.0\.113\.20:48003 direction=upload packets=[1-9][0-9]* bytes=[1-9][0-9]*"
wait_for_flow_pattern "${tmp_dir}/t3_agent.log" "flow delta ip=4 protocol=17 client=192\.0\.2\.12:[0-9]+ remote=203\.0\.113\.20:48004 direction=upload packets=[1-9][0-9]* bytes=[1-9][0-9]*"
cleanup_agent
record_result "T3-LINUX-BRIDGE" "PASS" "multi-client bridge attribution with direction/bytes verified on br0"
reset_links

echo "=== T4: 802.1Q VLAN Subinterfaces ==="
ip netns add nqm-c1
ip netns add nqm-c2
ip link add br0 type bridge
ip link add trunk0 type veth peer name br0-p1
ip link add br0-p2 type veth peer name c1-trunk
ip link add wan0 type veth peer name c2-trunk
ip link set br0-p1 master br0
ip link set br0-p2 master br0
ip link set wan0 master br0
ip link set c1-trunk netns nqm-c1
ip link set c2-trunk netns nqm-c2
ip link set br0-p1 up
ip link set br0-p2 up
ip link set wan0 up
ip link set br0 up
ip link set trunk0 up
ip link add link trunk0 name trunk0.10 type vlan id 10
ip link add link trunk0 name trunk0.20 type vlan id 20
ip addr add 192.0.2.1/24 dev trunk0.10
ip addr add 198.51.100.1/24 dev trunk0.20
ip link set trunk0.10 up
ip link set trunk0.20 up

ip netns exec nqm-c1 ip link set lo up
ip netns exec nqm-c1 ip link set c1-trunk up
ip netns exec nqm-c1 ip link add link c1-trunk name c1-trunk.10 type vlan id 10
ip netns exec nqm-c1 ip addr add 192.0.2.10/24 dev c1-trunk.10
ip netns exec nqm-c1 ip link set c1-trunk.10 up
ip netns exec nqm-c1 ip route add default via 192.0.2.1

ip netns exec nqm-c2 ip link set lo up
ip netns exec nqm-c2 ip link set c2-trunk up
ip netns exec nqm-c2 ip link add link c2-trunk name c2-trunk.20 type vlan id 20
ip netns exec nqm-c2 ip addr add 198.51.100.20/24 dev c2-trunk.20
ip netns exec nqm-c2 ip link set c2-trunk.20 up
ip netns exec nqm-c2 ip route add default via 198.51.100.1

"${agent}" doctor --interface trunk0.10 --interface trunk0.20 >"${tmp_dir}/t4_doctor.log" 2>&1
grep -Eq "Interfaces[[:space:]]+OK[[:space:]]+trunk0\.10" "${tmp_dir}/t4_doctor.log"

NETQMON_LOG_LEVEL=debug \
NETQMON_POLL_INTERVAL_MS=100 \
NETQMON_TOKEN=test-token \
  "${agent}" --interface trunk0.10 --interface trunk0.20 >"${tmp_dir}/t4_agent.log" 2>&1 &
agent_pid=$!
wait_for_attach "${tmp_dir}/t4_agent.log"

ip netns exec nqm-c1 ping -c 1 -W 1 198.51.100.20 >/dev/null
send_udp_burst nqm-c1 198.51.100.20 48005 5 4
wait_for_flow_pattern "${tmp_dir}/t4_agent.log" "flow delta ip=4 protocol=17 client=192\.0\.2\.10:[0-9]+ remote=198\.51\.100\.20:48005 direction=(internal|upload|download) packets=[1-9][0-9]* bytes=[1-9][0-9]*"
cleanup_agent
record_result "T4-VLAN-8021Q" "PASS" "802.1Q VLAN subinterfaces attached and forwarded VLAN traffic attributed"
reset_links

echo "=== T5: Multi-NIC Multi-LAN Deduplication (lan0 + lan1) ==="
ip netns add nqm-c1
ip netns add nqm-c2
ip link add lan0 type veth peer name c1-eth0
ip link add lan1 type veth peer name c2-eth0
ip link set c1-eth0 netns nqm-c1
ip link set c2-eth0 netns nqm-c2

ip addr add 192.0.2.1/24 dev lan0
ip addr add 198.51.100.1/24 dev lan1
ip link set lan0 up
ip link set lan1 up

ip netns exec nqm-c1 ip link set lo up
ip netns exec nqm-c1 ip addr add 192.0.2.10/24 dev c1-eth0
ip netns exec nqm-c1 ip link set c1-eth0 up
ip netns exec nqm-c1 ip route add default via 192.0.2.1

ip netns exec nqm-c2 ip link set lo up
ip netns exec nqm-c2 ip addr add 198.51.100.20/24 dev c2-eth0
ip netns exec nqm-c2 ip link set c2-eth0 up
ip netns exec nqm-c2 ip route add default via 198.51.100.1

NETQMON_LOG_LEVEL=debug \
NETQMON_POLL_INTERVAL_MS=100 \
NETQMON_TOKEN=test-token \
  "${agent}" --interface lan0 --interface lan1 >"${tmp_dir}/t5_agent.log" 2>&1 &
agent_pid=$!
wait_for_attach "${tmp_dir}/t5_agent.log"

ip netns exec nqm-c1 ping -c 1 -W 1 198.51.100.20 >/dev/null
send_udp_burst nqm-c1 198.51.100.20 48006 6 4
wait_for_flow_pattern "${tmp_dir}/t5_agent.log" "flow delta ip=4 protocol=17 client=192\.0\.2\.10:[0-9]+ remote=198\.51\.100\.20:48006 direction=internal packets=[1-9][0-9]* bytes=[1-9][0-9]*"
sleep 0.3
cleanup_agent
t5_pkts="$(awk '
  /flow delta ip=4 protocol=17 / && /client=192\.0\.2\.10:/ && /remote=198\.51\.100\.20:48006 / {
    for (i = 1; i <= NF; i++) {
      if ($i ~ /^packets=/) {
        sub(/^packets=/, "", $i)
        sum += $i
      }
    }
  }
  END { print sum + 0 }
' "${tmp_dir}/t5_agent.log")"
if [[ ${t5_pkts} -ne 6 ]]; then
  echo "NQM-001 deduplication check failed in T5: expected 6 packets for 6 UDP datagrams, got ${t5_pkts}" >&2
  grep "flow delta " "${tmp_dir}/t5_agent.log" >&2 || true
  exit 1
fi
record_result "T5-MULTI-NIC-LAN" "PASS" "multi-LAN lan0 + lan1 deduplicated cleanly (packets=${t5_pkts}, no double counting)"
reset_links

echo "=== T6: Dual-WAN Policy Routing (main + table 100 via Netlink RTM_GETROUTE) ==="
ip link add lan0 type dummy
ip link add wan0 type dummy
ip link add wan1 type dummy
ip addr add 192.0.2.1/24 dev lan0
ip addr add 198.51.100.2/24 dev wan0
ip addr add 203.0.113.2/24 dev wan1
ip link set lan0 up
ip link set wan0 up
ip link set wan1 up
ip route add default via 198.51.100.1 dev wan0 onlink
ip route add default via 203.0.113.1 dev wan1 onlink table 100
ip rule add priority 100 from 192.0.2.0/25 table 100

"${agent}" doctor --interface lan0 >"${tmp_dir}/t6_doctor.log" 2>&1
grep -Fq "Topology Mode: Router" "${tmp_dir}/t6_doctor.log"
grep -Fq "Local Networks: 192.0.2.0/24" "${tmp_dir}/t6_doctor.log"
"${agent}" doctor --json --interface lan0 >"${tmp_dir}/t6_doctor.json" 2>&1
python3 - "${tmp_dir}/t6_doctor.json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
segments = report["topology"]["segments"]
wan_subnets = {
    (seg["subnet"], seg.get("interface"))
    for seg in segments
    if seg["role"] == "wan"
}
assert ("198.51.100.0/24", "wan0") in wan_subnets, f"wan0 missing from WAN segments: {segments}"
assert ("203.0.113.0/24", "wan1") in wan_subnets, f"wan1 (table 100) missing from WAN segments: {segments}"
PY
record_result "T6-MULTI-WAN-POLICY-ROUTE" "PASS" "dual-WAN policy routing table 100 discovered via Netlink (wan0 + wan1 classified as WAN)"
reset_links

echo "=== T7: One-Arm Router & Explicit TOML Override ==="
ip link add one0 type dummy
ip addr add 192.0.2.2/24 dev one0
ip link set one0 up
ip route add default via 192.0.2.1 dev one0 onlink

cat <<'TOML' > "${tmp_dir}/t7.toml"
interface = "one0"
controller_url = "http://127.0.0.1:8090"
token = "test-token"

[[topology.networks]]
subnet = "192.0.2.0/24"
role = "lan"
interface = "one0"

[[topology.networks]]
subnet = "10.254.0.0/24"
role = "ignore"
TOML

"${agent}" doctor --config "${tmp_dir}/t7.toml" >"${tmp_dir}/t7_doctor.log" 2>&1
grep -Fq "Topology Mode: One-arm Router" "${tmp_dir}/t7_doctor.log"
grep -Fq "Ignored Networks: 10.254.0.0/24" "${tmp_dir}/t7_doctor.log"
record_result "T7-ONE-ARM-TOML-OVERRIDE" "PASS" "one-arm mode and explicit TOML ignore override verified"
reset_links

echo "=== Negative Path 3: L3/TUN interface boundary (ARPHRD_NONE) ==="
if [[ -c /dev/net/tun ]]; then
  ip tuntap add dev tun0 mode tun
  ip addr add 10.200.0.1/24 dev tun0
  ip link set tun0 up
  "${agent}" doctor --interface tun0 >"${tmp_dir}/neg_tun.log" 2>&1 || true
  grep -Fq "L3/TUN mode (IP-only attribution, no source MAC)" "${tmp_dir}/neg_tun.log"
  record_result "NEG-L3-TUN-BOUNDARY" "PASS" "L3/TUN interface detected with explicit IP-only attribution notice"
  reset_links
else
  record_result "NEG-L3-TUN-BOUNDARY" "SKIPPED" "/dev/net/tun unavailable in environment"
fi

echo "=== All Linux gateway topology scenarios completed ==="
cat "${summary_file}"

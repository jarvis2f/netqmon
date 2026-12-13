#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "flow_lifecycle_forward.sh must run as root" >&2
  exit 1
fi

agent=${1:-target/debug/netqmon-agent}
router=nqm-fwd-router
client=nqm-fwd-client
wan=nqm-fwd-wan
lan=nqm-fwd-lan
client_if=nqm-fwd-lan0
wan_if=nqm-fwd-wan
wan_peer=nqm-fwd-wan0
port=18080
agent_pid=
server_pid=
output_file=$(mktemp)
server_log=$(mktemp)

cleanup() {
  status=$?
  if [[ -n ${agent_pid} ]] && kill -0 "${agent_pid}" 2>/dev/null; then
    kill -TERM "${agent_pid}" 2>/dev/null || true
    wait "${agent_pid}" 2>/dev/null || true
  fi
  if [[ -n ${server_pid} ]] && kill -0 "${server_pid}" 2>/dev/null; then
    kill -TERM "${server_pid}" 2>/dev/null || true
    wait "${server_pid}" 2>/dev/null || true
  fi
  if [[ ${status} -ne 0 ]]; then
    echo "netqmon-agent output from failed forwarded lifecycle test:" >&2
    sed -n '1,240p' "${output_file}" >&2 || true
    echo "tcp server output:" >&2
    sed -n '1,80p' "${server_log}" >&2 || true
  fi
  for namespace in "${client}" "${wan}" "${router}"; do
    ip netns delete "${namespace}" 2>/dev/null || true
  done
  for link in "${lan}" "${client_if}" "${wan_if}" "${wan_peer}"; do
    ip link delete "${link}" 2>/dev/null || true
  done
  rm -f "${output_file}" "${server_log}"
  return "${status}"
}
trap cleanup EXIT INT TERM

for namespace in "${client}" "${wan}" "${router}"; do
  ip netns delete "${namespace}" 2>/dev/null || true
done
for link in "${lan}" "${client_if}" "${wan_if}" "${wan_peer}"; do
  ip link delete "${link}" 2>/dev/null || true
done

ip netns add "${router}"
ip netns add "${client}"
ip netns add "${wan}"
ip link add "${lan}" type veth peer name "${client_if}"
ip link add "${wan_if}" type veth peer name "${wan_peer}"
ip link set "${lan}" netns "${router}"
ip link set "${client_if}" netns "${client}"
ip link set "${wan_if}" netns "${router}"
ip link set "${wan_peer}" netns "${wan}"

for namespace in "${router}" "${client}" "${wan}"; do
  ip netns exec "${namespace}" ip link set lo up
done
ip netns exec "${router}" ip addr add 192.168.50.1/24 dev "${lan}"
ip netns exec "${router}" ip addr add 198.51.100.1/24 dev "${wan_if}"
ip netns exec "${client}" ip addr add 192.168.50.2/24 dev "${client_if}"
ip netns exec "${wan}" ip addr add 198.51.100.2/24 dev "${wan_peer}"
ip netns exec "${router}" ip link set "${lan}" up
ip netns exec "${router}" ip link set "${wan_if}" up
ip netns exec "${client}" ip link set "${client_if}" up
ip netns exec "${wan}" ip link set "${wan_peer}" up

# The default route marks wan_if as the WAN segment; the connected route still
# carries the peer's on-link traffic.
ip netns exec "${router}" ip route add default via 198.51.100.2
ip netns exec "${client}" ip route add default via 192.168.50.1
ip netns exec "${wan}" ip route add 192.168.50.0/24 via 198.51.100.1
ip netns exec "${router}" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "${router}" sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec "${router}" sysctl -qw net.ipv4.conf.default.rp_filter=0

ip netns exec "${wan}" \
  python3 tests/integration/tcp_forward_traffic.py serve --port "${port}" \
  >"${server_log}" 2>&1 &
server_pid=$!

NETQMON_LOG_LEVEL=debug \
NETQMON_POLL_INTERVAL_MS=100 \
NETQMON_TOKEN=forward-lifecycle-test-token \
NETQMON_TCP_IDLE_TIMEOUT_SECONDS=120 \
NETQMON_INTERFACES="${lan},${wan_if}" \
  ip netns exec "${router}" "${agent}" >"${output_file}" 2>&1 &
agent_pid=$!

for _ in $(seq 1 100); do
  if grep -Eq "attached (tcx|netlink) ingress and egress hooks" "${output_file}"; then
    break
  fi
  sleep 0.05
done
grep -Eq "attached (tcx|netlink) ingress and egress hooks" "${output_file}"

lan_ifindex=$(ip netns exec "${router}" cat "/sys/class/net/${lan}/ifindex")
wan_ifindex=$(ip netns exec "${router}" cat "/sys/class/net/${wan_if}/ifindex")

ip netns exec "${client}" \
  python3 tests/integration/tcp_forward_traffic.py connect \
  --host 198.51.100.2 --port "${port}" --payload netqmon-forward >/dev/null

# TCP idle expiry stays at 120 s, so these ends must come from the FIN packets
# on the accounted ingress keys, not from timeout. Both egress hooks are
# policy-only because the packet entered the other observed interface.
upload_end=
download_end=
for _ in $(seq 1 150); do
  upload_end=$(grep -F "flow lifecycle state=end protocol=6" "${output_file}" \
    | grep -F " hook=1 ifindex=${lan_ifindex} " \
    | grep -F "direction=upload" | head -1 || true)
  download_end=$(grep -F "flow lifecycle state=end protocol=6" "${output_file}" \
    | grep -F " hook=1 ifindex=${wan_ifindex} " \
    | grep -F "direction=download" | head -1 || true)
  if [[ -n ${upload_end} && -n ${download_end} ]]; then
    break
  fi
  sleep 0.1
done
if [[ -z ${upload_end} ]]; then
  echo "missing upload end on accounted ${lan} ingress" >&2
  exit 1
fi
if [[ -z ${download_end} ]]; then
  echo "missing download end on accounted ${wan_if} ingress" >&2
  exit 1
fi

kill -TERM "${agent_pid}"
wait "${agent_pid}"
agent_pid=

echo "forwarded TCP FIN ended accounted ingress directions (upload=${lan}, download=${wan_if})"

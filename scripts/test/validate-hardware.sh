#!/bin/sh
# On an approved, idle OpenWrt test router with an enrolled test configuration.
set -eu
: "${NQM_INTERFACE:?select an isolated test interface}"
[ "${NQM_HARDWARE_APPROVED:-}" = 1 ] || { echo 'Hardware approval required' >&2; exit 2; }
agent=${1:-netqmon-agent}
uname -a
cat /etc/openwrt_release
"$agent" --version
"$agent" doctor --interface "$NQM_INTERFACE"
"$agent" run --interface "$NQM_INTERFACE" &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || : ' EXIT
trap 'exit 1' INT TERM
sleep 5
# An early exit (even zero) fails. Require a graceful shutdown after the probe.
kill -TERM "$pid"
remaining=10
while kill -0 "$pid" 2>/dev/null; do
    if [ "$remaining" -eq 0 ]; then
        kill -KILL "$pid"
        echo "Smoke process did not stop after SIGTERM" >&2
        exit 1
    fi
    remaining=$((remaining - 1))
    sleep 1
done
wait "$pid"
trap - EXIT INT TERM
echo 'Agent survived the smoke interval and shut down successfully.'

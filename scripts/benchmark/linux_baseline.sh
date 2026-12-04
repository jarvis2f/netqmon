#!/usr/bin/env bash
set -euo pipefail

# Official Linux x86_64 baseline benchmark runner (validated on Debian 12).
# Wraps the full Controller inside systemd-run cgroup limits (2 CPU, 1 GiB RAM, 0 swap),
# guarantees single-run exclusivity via flock, checks idle load via uptime / /proc/loadavg,
# replays a synthetic CSV via netqmon-loadgen, probes internal query endpoints, and writes
# unified metrics JSON (with no null Linux process/disk/cgroup fields) to --output-dir.

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "${SCRIPT_DIR}/../.." && pwd)

OUTPUT_DIR=""
INPUT_CSV=""
MODE="rate"
RATE="200"
MAX_LOAD="1.00"
LOCK_FILE="${NETQMON_BENCH_LOCK:-/var/lock/netqmon-bench.lock}"
DATA_DIR=""
COLLECTOR_BIN="${NETQMON_COLLECTOR_BIN:-}"
LOADGEN_BIN="${NETQMON_LOADGEN_BIN:-}"
CLASSIFIER_MGR_BIN="${NETQMON_CLASSIFIER_MANAGER_BIN:-}"
MOCK_CLASSIFIER_BIN="${NETQMON_MOCK_CLASSIFIER_BIN:-}"
UI_SERVER_JS="${NETQMON_UI_SERVER_JS:-}"
USE_MOCK_CLASSIFIER=0
PUBLIC_ADDR="${NETQMON_BENCH_PUBLIC_ADDR:-127.0.0.1:18090}"
INTERNAL_ADDR="${NETQMON_BENCH_INTERNAL_ADDR:-127.0.0.1:18091}"
ENROLLMENT_TOKEN="${NETQMON_BENCH_TOKEN:-benchmark-baseline-token}"
SAMPLE_INTERVAL="${NETQMON_BENCH_SAMPLE_INTERVAL:-0.2}"
DPI_ENABLED="${NETQMON_DPI_ENABLED:-false}"
WAIT_LOCK_SECONDS=0

usage() {
  cat <<'EOF'
Usage: linux_baseline.sh --output-dir DIR [options]

Options:
  --output-dir DIR          Directory for metrics.json, loadgen.json, logs, and metadata (required)
  --input CSV               Input synthetic CSV path (if omitted, generates Small 100k dataset)
  --mode rate|saturate      Loadgen mode (default: rate)
  --rate N                  Deltas per second when --mode rate (default: 200)
  --max-load FLOAT          Maximum 1-min load average allowed before starting (default: 1.00)
  --lock-file PATH          flock path for exclusive execution (default: /var/lock/netqmon-bench.lock)
  --wait-lock SECONDS       Wait up to N seconds for flock instead of failing immediately (default: 0)
  --data-dir DIR            Controller SQLite/state directory (default: <output-dir>/controller-data)
  --collector-bin PATH      Path to netqmon-collector binary
  --loadgen-bin PATH        Path to netqmon-loadgen binary
  --classifier-mgr-bin PATH Path to netqmon-classifier-manager binary
  --mock-classifier-bin PATH Path to mock-classifierd binary (requires --use-mock-classifier)
  --use-mock-classifier     Use mock-classifierd instead of netqmon-classifier-manager
  --ui-server-js PATH       Path to controller-ui server.js (optional)
  --dpi-enabled true|false  NETQMON_DPI_ENABLED value (default: false)
  --sample-interval SEC     Metrics polling interval (default: 0.2)
  -h, --help                Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --input) INPUT_CSV="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --rate) RATE="$2"; shift 2 ;;
    --max-load) MAX_LOAD="$2"; shift 2 ;;
    --lock-file) LOCK_FILE="$2"; shift 2 ;;
    --wait-lock) WAIT_LOCK_SECONDS="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --collector-bin) COLLECTOR_BIN="$2"; shift 2 ;;
    --loadgen-bin) LOADGEN_BIN="$2"; shift 2 ;;
    --classifier-mgr-bin) CLASSIFIER_MGR_BIN="$2"; shift 2 ;;
    --mock-classifier-bin) MOCK_CLASSIFIER_BIN="$2"; shift 2 ;;
    --use-mock-classifier) USE_MOCK_CLASSIFIER=1; shift ;;
    --ui-server-js) UI_SERVER_JS="$2"; shift 2 ;;
    --dpi-enabled) DPI_ENABLED="$2"; shift 2 ;;
    --sample-interval) SAMPLE_INTERVAL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "${OUTPUT_DIR}" ]]; then
  echo "ERROR: --output-dir is required" >&2
  usage >&2
  exit 2
fi

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: linux_baseline.sh must run on Linux (Debian 12 / x86_64), got $(uname -s)" >&2
  exit 1
fi

for cmd in systemd-run flock uptime awk curl python3; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: required command '${cmd}' not found" >&2
    exit 1
  fi
done

mkdir -p "${OUTPUT_DIR}"
OUTPUT_DIR=$(cd "${OUTPUT_DIR}" && pwd)
DATA_DIR="${DATA_DIR:-${OUTPUT_DIR}/controller-data}"
mkdir -p "${DATA_DIR}" "${DATA_DIR}/geo" "${DATA_DIR}/backups" "${DATA_DIR}/components/classifierd"

TARGET_ROOT="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
resolve_bin() {
  local explicit="$1"
  local rel="$2"
  if [[ -n "${explicit}" ]]; then
    echo "${explicit}"
    return 0
  fi
  if [[ -x "${TARGET_ROOT}/release/${rel}" ]]; then
    echo "${TARGET_ROOT}/release/${rel}"
    return 0
  fi
  if command -v "${rel}" >/dev/null 2>&1; then
    command -v "${rel}"
    return 0
  fi
  echo ""
}

COLLECTOR_BIN=$(resolve_bin "${COLLECTOR_BIN}" "netqmon-collector")
LOADGEN_BIN=$(resolve_bin "${LOADGEN_BIN}" "netqmon-loadgen")
CLASSIFIER_MGR_BIN=$(resolve_bin "${CLASSIFIER_MGR_BIN}" "netqmon-classifier-manager")
if [[ -z "${MOCK_CLASSIFIER_BIN}" && -x "${TARGET_ROOT}/release/examples/mock-classifierd" ]]; then
  MOCK_CLASSIFIER_BIN="${TARGET_ROOT}/release/examples/mock-classifierd"
fi
if [[ -z "${UI_SERVER_JS}" && -f "${REPO_ROOT}/apps/controller-ui/.next/standalone/apps/controller-ui/server.js" ]]; then
  UI_SERVER_JS="${REPO_ROOT}/apps/controller-ui/.next/standalone/apps/controller-ui/server.js"
elif [[ -z "${UI_SERVER_JS}" && -f "/app/apps/controller-ui/server.js" ]]; then
  UI_SERVER_JS="/app/apps/controller-ui/server.js"
fi

if [[ -z "${COLLECTOR_BIN}" || ! -x "${COLLECTOR_BIN}" ]]; then
  echo "ERROR: netqmon-collector binary not found (set --collector-bin or CARGO_TARGET_DIR)" >&2
  exit 1
fi
if [[ -z "${LOADGEN_BIN}" || ! -x "${LOADGEN_BIN}" ]]; then
  echo "ERROR: netqmon-loadgen binary not found (set --loadgen-bin or CARGO_TARGET_DIR)" >&2
  exit 1
fi
if [[ "${USE_MOCK_CLASSIFIER}" -eq 1 ]]; then
  if [[ -z "${MOCK_CLASSIFIER_BIN}" || ! -x "${MOCK_CLASSIFIER_BIN}" ]]; then
    echo "ERROR: mock-classifierd binary not found (set --mock-classifier-bin)" >&2
    exit 1
  fi
else
  if [[ -z "${CLASSIFIER_MGR_BIN}" || ! -x "${CLASSIFIER_MGR_BIN}" ]]; then
    echo "ERROR: netqmon-classifier-manager binary not found (or pass --use-mock-classifier)" >&2
    exit 1
  fi
fi

# 1. Exclusive lock via flock
mkdir -p "$(dirname "${LOCK_FILE}")" 2>/dev/null || LOCK_FILE="/tmp/netqmon-bench.lock"
exec 9>"${LOCK_FILE}"
if [[ "${WAIT_LOCK_SECONDS}" -gt 0 ]]; then
  if ! flock -w "${WAIT_LOCK_SECONDS}" 9; then
    echo "ERROR: failed to acquire exclusive benchmark lock ${LOCK_FILE} within ${WAIT_LOCK_SECONDS}s" >&2
    exit 1
  fi
else
  if ! flock -n 9; then
    echo "ERROR: another benchmark holds ${LOCK_FILE}; concurrent benchmarks are forbidden" >&2
    exit 1
  fi
fi

# 2. Check uptime load before running
UPTIME_STR=$(uptime)
LOAD_1M=$(awk '{print $1}' /proc/loadavg)
echo "Pre-flight uptime: ${UPTIME_STR}" | tee "${OUTPUT_DIR}/preflight.txt"
if ! awk -v cur="${LOAD_1M}" -v lim="${MAX_LOAD}" 'BEGIN { exit !(cur <= lim) }'; then
  echo "ERROR: host load average 1m=${LOAD_1M} exceeds max allowed ${MAX_LOAD}; aborting" >&2
  exit 1
fi

{
  echo "arch=$(uname -m)"
  echo "kernel=$(uname -r)"
  echo "git_sha=$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "collector_bin=${COLLECTOR_BIN}"
  echo "loadgen_bin=${LOADGEN_BIN}"
  echo "storage_backend=local"
  echo "traffic_storage_root=${DATA_DIR}/netqmon.db.traffic"
  echo "use_mock_classifier=${USE_MOCK_CLASSIFIER}"
  echo "ui_server_js=${UI_SERVER_JS:-none}"
  free -m || true
  df -h "${OUTPUT_DIR}" "${DATA_DIR}" || true
} >> "${OUTPUT_DIR}/preflight.txt"

# 3. Prepare synthetic Small dataset if --input not provided
if [[ -z "${INPUT_CSV}" ]]; then
  INPUT_CSV="${OUTPUT_DIR}/small.csv"
  python3 "${SCRIPT_DIR}/synthetic_dataset.py" \
    --seed 20261129 \
    --sessions 100000 \
    --devices 20 \
    --output "${INPUT_CSV}" > "${OUTPUT_DIR}/dataset.json"
fi
if [[ ! -f "${INPUT_CSV}" ]]; then
  echo "ERROR: input CSV not found: ${INPUT_CSV}" >&2
  exit 1
fi
DELTAS_COUNT=$(awk 'NR > 1 && $0 != "" { n++ } END { print n + 0 }' "${INPUT_CSV}")

# 4. Launch full Controller inside systemd-run cgroup (2 CPU, 1 GiB RAM, 0 swap)
RUN_TMP=$(mktemp -d "${OUTPUT_DIR}/run-state.XXXXXX")
PIDS_FILE="${RUN_TMP}/controller.pids"
CGROUP_FILE="${RUN_TMP}/cgroup.path"
STOP_CTRL_FILE="${RUN_TMP}/stop-controller"
STOP_METRICS_FILE="${RUN_TMP}/stop-metrics"
CLASSIFIER_SOCK="${RUN_TMP}/classifierd.sock"
UNIT_NAME="netqmon-bench-$$-$(date +%s)"
SCOPE_PID=""
METRICS_PID=""

cleanup() {
  touch "${STOP_METRICS_FILE}" "${STOP_CTRL_FILE}" 2>/dev/null || true
  if [[ -n "${METRICS_PID}" ]] && kill -0 "${METRICS_PID}" 2>/dev/null; then
    wait "${METRICS_PID}" 2>/dev/null || true
  fi
  if [[ -n "${SCOPE_PID}" ]] && kill -0 "${SCOPE_PID}" 2>/dev/null; then
    wait "${SCOPE_PID}" 2>/dev/null || true
  fi
  systemctl stop "${UNIT_NAME}.scope" >/dev/null 2>&1 || true
  rm -rf "${RUN_TMP}"
}
trap cleanup EXIT INT TERM

SCOPE_RUNNER="${RUN_TMP}/controller-scope.sh"
cat > "${SCOPE_RUNNER}" <<'RUNNER_EOF'
#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="$1"
OUTPUT_DIR="$2"
RUN_TMP="$3"
PIDS_FILE="$4"
CGROUP_FILE="$5"
STOP_CTRL_FILE="$6"
CLASSIFIER_SOCK="$7"
COLLECTOR_BIN="$8"
USE_MOCK_CLASSIFIER="$9"
CLASSIFIER_MGR_BIN="${10}"
MOCK_CLASSIFIER_BIN="${11}"
UI_SERVER_JS="${12}"
PUBLIC_ADDR="${13}"
INTERNAL_ADDR="${14}"
ENROLLMENT_TOKEN="${15}"
DPI_ENABLED="${16}"

rel_cg=$(awk -F: '$1 == "0" { print $3; exit }' /proc/self/cgroup)
echo "/sys/fs/cgroup${rel_cg}" > "${CGROUP_FILE}"

child_pids=()
stop_children() {
  for p in "${child_pids[@]}"; do
    if kill -0 "${p}" 2>/dev/null; then
      kill -TERM "${p}" 2>/dev/null || true
    fi
  done
  for p in "${child_pids[@]}"; do
    wait "${p}" 2>/dev/null || true
  done
}
trap stop_children EXIT INT TERM

: > "${PIDS_FILE}"
if [[ "${USE_MOCK_CLASSIFIER}" -eq 1 ]]; then
  "${MOCK_CLASSIFIER_BIN}" --socket "${CLASSIFIER_SOCK}" > "${OUTPUT_DIR}/classifier.log" 2>&1 &
  p=$!; child_pids+=("$p"); echo "$p" >> "${PIDS_FILE}"
  for _ in $(seq 1 50); do
    [[ -S "${CLASSIFIER_SOCK}" ]] && break
    sleep 0.1
  done
else
  NETQMON_CLASSIFIER_SOCKET="${CLASSIFIER_SOCK}" \
  NETQMON_DATA_DIR="${DATA_DIR}" \
    "${CLASSIFIER_MGR_BIN}" > "${OUTPUT_DIR}/classifier-manager.log" 2>&1 &
  p=$!; child_pids+=("$p"); echo "$p" >> "${PIDS_FILE}"
fi

NETQMON_STORAGE_BACKEND=local \
NETQMON_TRAFFIC_DATA_DIR="${DATA_DIR}/netqmon.db.traffic" \
NETQMON_COLLECTOR_PUBLIC_ADDR="${PUBLIC_ADDR}" \
NETQMON_COLLECTOR_INTERNAL_ADDR="${INTERNAL_ADDR}" \
NETQMON_COLLECTOR_ENROLLMENT_TOKEN="${ENROLLMENT_TOKEN}" \
NETQMON_COLLECTOR_DATABASE_PATH="${DATA_DIR}/netqmon.db" \
NETQMON_COLLECTOR_POLICY_DB_PATH="${DATA_DIR}/netqmon-policies.db" \
NETQMON_CLASSIFIER_SOCKET="${CLASSIFIER_SOCK}" \
NETQMON_LICENSE_STATE_PATH="${DATA_DIR}/license.json" \
NETQMON_DPI_ENABLED="${DPI_ENABLED}" \
  "${COLLECTOR_BIN}" > "${OUTPUT_DIR}/collector.log" 2>&1 &
p=$!; child_pids+=("$p"); echo "$p" >> "${PIDS_FILE}"

if [[ -n "${UI_SERVER_JS}" && -f "${UI_SERVER_JS}" ]] && command -v node >/dev/null 2>&1; then
  PORT="${NETQMON_UI_PORT:-13000}" \
  HOSTNAME="127.0.0.1" \
  NETQMON_COLLECTOR_INTERNAL_URL="http://${INTERNAL_ADDR}" \
    node "${UI_SERVER_JS}" > "${OUTPUT_DIR}/controller-ui.log" 2>&1 &
  p=$!; child_pids+=("$p"); echo "$p" >> "${PIDS_FILE}"
fi

while [[ ! -f "${STOP_CTRL_FILE}" ]]; do
  sleep 0.2
done
stop_children
RUNNER_EOF
chmod +x "${SCOPE_RUNNER}"

systemd-run \
  --scope \
  --unit="${UNIT_NAME}" \
  -p CPUQuota=200% \
  -p MemoryMax=1G \
  -p MemorySwapMax=0 \
  -- bash "${SCOPE_RUNNER}" \
    "${DATA_DIR}" "${OUTPUT_DIR}" "${RUN_TMP}" "${PIDS_FILE}" "${CGROUP_FILE}" "${STOP_CTRL_FILE}" \
    "${CLASSIFIER_SOCK}" "${COLLECTOR_BIN}" "${USE_MOCK_CLASSIFIER}" "${CLASSIFIER_MGR_BIN}" \
    "${MOCK_CLASSIFIER_BIN}" "${UI_SERVER_JS}" "${PUBLIC_ADDR}" "${INTERNAL_ADDR}" \
    "${ENROLLMENT_TOKEN}" "${DPI_ENABLED}" &
SCOPE_PID=$!

for _ in $(seq 1 100); do
  if [[ -f "${CGROUP_FILE}" && -s "${PIDS_FILE}" ]] && \
     curl --fail --silent "http://${PUBLIC_ADDR}/health" >/dev/null 2>&1 && \
     curl --fail --silent "http://${INTERNAL_ADDR}/internal/health" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "${SCOPE_PID}" 2>/dev/null; then
    echo "ERROR: controller scope exited prematurely" >&2
    cat "${OUTPUT_DIR}/collector.log" >&2 || true
    exit 1
  fi
  sleep 0.1
done

curl --fail --silent "http://${PUBLIC_ADDR}/health" >/dev/null
curl --fail --silent "http://${INTERNAL_ADDR}/internal/health" >/dev/null
CGROUP_DIR=$(cat "${CGROUP_FILE}")

# 5. Sample controller PIDs, cgroup, the full data root, and the traffic directory.
# SQLite metrics describe control-plane and policy databases.
python3 "${SCRIPT_DIR}/collect_metrics.py" \
  --output "${OUTPUT_DIR}/metrics.json" \
  --storage-root "${DATA_DIR}" \
  --storage-root "${DATA_DIR}/netqmon.db.traffic" \
  --sqlite-db "${DATA_DIR}/netqmon.db" \
  --pid-file "${PIDS_FILE}" \
  --cgroup-path "${CGROUP_DIR}" \
  --loadgen-json "${OUTPUT_DIR}/loadgen.json" \
  --query-latencies-jsonl "${OUTPUT_DIR}/query-latencies.jsonl" \
  --deltas-count "${DELTAS_COUNT}" \
  --sample-interval "${SAMPLE_INTERVAL}" \
  --stop-file "${STOP_METRICS_FILE}" \
  --label "official: Linux $(uname -m), systemd CPUQuota=200% MemoryMax=1G MemorySwapMax=0" \
  > "${OUTPUT_DIR}/metrics-collector.stdout.json" &
METRICS_PID=$!

# 6. Replay synthetic dataset via netqmon-loadgen
LOADGEN_ARGS=("${PUBLIC_ADDR}" "${ENROLLMENT_TOKEN}" --scenario replay --input "${INPUT_CSV}" --out "${OUTPUT_DIR}/loadgen.json")
if [[ "${MODE}" == "saturate" ]]; then
  LOADGEN_ARGS+=(--saturate)
elif [[ "${MODE}" == "rate" ]]; then
  LOADGEN_ARGS+=(--rate "${RATE}")
else
  echo "ERROR: --mode must be 'rate' or 'saturate', got ${MODE}" >&2
  exit 2
fi
"${LOADGEN_BIN}" "${LOADGEN_ARGS[@]}" > "${OUTPUT_DIR}/loadgen.stdout.log" 2>&1

# 7. Probe unified internal query endpoints to collect query_latency_ms
python3 - "${INTERNAL_ADDR}" "${OUTPUT_DIR}/query-latencies.jsonl" <<'PY'
import json
import sys
import time
import urllib.request

base = f"http://{sys.argv[1]}"
out_path = sys.argv[2]
endpoints = [
    "/internal/overview?limit=10&offset=0",
    "/internal/traffic?from=0&to=9223372036854775807&limit=10&offset=0",
    "/internal/clients?limit=50&offset=0",
    "/internal/applications?limit=50&offset=0",
    "/internal/organizations?limit=50&offset=0",
    "/internal/domains?limit=50&offset=0",
    "/internal/destinations?limit=50&offset=0",
    "/internal/flows?limit=50",
]
with open(out_path, "w") as f:
    for _ in range(3):
        for ep in endpoints:
            t0 = time.monotonic()
            with urllib.request.urlopen(base + ep, timeout=5) as resp:
                resp.read()
            ms = (time.monotonic() - t0) * 1000.0
            f.write(json.dumps({"endpoint": ep, "latency_ms": ms}) + "\n")
PY

# Allow one more sampling cycle so WAL/disk/cgroup reflect post-replay state while cgroup is alive
sleep 0.5
touch "${STOP_METRICS_FILE}"
wait "${METRICS_PID}"
METRICS_PID=""

# Gracefully stop controller scope
touch "${STOP_CTRL_FILE}"
wait "${SCOPE_PID}" || true
SCOPE_PID=""

# 8. Assert zero null required Linux metrics
python3 - "${OUTPUT_DIR}/metrics.json" "${DATA_DIR}/netqmon.db.traffic" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1]))
required_paths = [
    ("cpu_core_seconds", data.get("cpu_core_seconds")),
    ("rss_bytes", data.get("rss_bytes")),
    ("peak_sampled_rss_bytes", data.get("peak_sampled_rss_bytes")),
    ("pss_bytes", data.get("pss_bytes")),
    ("peak_pss_bytes", data.get("peak_pss_bytes")),
    ("process_write_bytes", data.get("process_write_bytes")),
    ("cgroup_memory_current_bytes", data.get("cgroup_memory_current_bytes")),
    ("cgroup_memory_peak_bytes", data.get("cgroup_memory_peak_bytes")),
    ("cgroup_swap_bytes", data.get("cgroup_swap_bytes")),
    ("disk.total_allocated_bytes", data.get("disk", {}).get("total_allocated_bytes")),
    ("disk.sqlite_main_actual_bytes", data.get("disk", {}).get("sqlite_main_actual_bytes")),
    ("disk.sqlite_wal_actual_bytes", data.get("disk", {}).get("sqlite_wal_actual_bytes")),
    ("disk.sqlite_logical_bytes", data.get("disk", {}).get("sqlite_logical_bytes")),
    ("ingest_latency_ms.p95", data.get("ingest_latency_ms", {}).get("p95")),
    ("query_latency_ms.p95", data.get("query_latency_ms", {}).get("p95")),
]
traffic_root = next(
    (root for root in data["disk"]["storage_roots"] if root["path"] == sys.argv[2]),
    None,
)
if not traffic_root or traffic_root["total_logical_bytes"] <= 0:
    sys.exit("ERROR: missing traffic filesystem metrics")
missing = [name for name, val in required_paths if val is None]
if missing:
    print(f"ERROR: Linux baseline metrics contain null values: {missing}", file=sys.stderr)
    sys.exit(1)
print(f"Baseline metrics verified non-null: {len(required_paths)} checks passed")
PY

echo "linux baseline run complete: ${OUTPUT_DIR}/metrics.json"

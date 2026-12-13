#!/usr/bin/env bash
# Client detail latency benchmark: seed a synthetic dataset, force a cold
# session archive, then hammer the client detail endpoints while a second
# loadgen run keeps ingest busy.
#
# Requires a Linux host (collector binaries, cgroups) and the repository
# benchmark helpers; it is not meant to run on macOS.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "${SCRIPT_DIR}/../.." && pwd)

PUBLIC_ADDR=""
INTERNAL_ADDR=""
ENROLLMENT_TOKEN=""
COLLECTOR_BIN=""
LOADGEN_BIN=""
CLASSIFIER_MGR_BIN=""
MOCK_CLASSIFIER_BIN=""
OUTPUT_DIR=""
DATA_DIR=""
SESSIONS=200000
DEVICES=200
RATE=200
DURATION_SECS=30
BASE_TS=""
QUERY_TOKEN="${NETQMON_QUERY_TOKEN:-}"
RETENTION_TIMEOUT_SECS="${NETQMON_BENCH_RETENTION_TIMEOUT:-120}"
QUERY_TIMEOUT_SECS=30
SPAN_MS=72000000
FLOW_BATCH=100
INCLUDE_BEHAVIORS=false
COLLECTOR_ENV=()

usage() {
  cat <<'EOF'
Usage: client_detail_load.sh --public-addr HOST:PORT --internal-addr HOST:PORT \
         --enrollment-token TOKEN --collector-bin PATH --loadgen-bin PATH \
         --classifier-mgr-bin PATH --output-dir DIR --data-dir DIR [options]

         Pass --mock-classifier-bin to use mock-classifierd instead of the
         managed classifier (recommended for isolated benchmarks).

Two-phase client detail benchmark:
  1. seed a synthetic replay dataset (200k sessions by default),
  2. force retention so sessions move to cold Parquet archives,
  3. query client detail endpoints while a second replay keeps ingest busy.

Options:
  --public-addr HOST:PORT      Collector public (ingest) listen address (required)
  --internal-addr HOST:PORT    Collector internal (query API) listen address (required)
  --enrollment-token TOKEN     Collector enrollment token (required)
  --collector-bin PATH         netqmon-collector binary (required)
  --loadgen-bin PATH           netqmon-loadgen binary (required)
  --classifier-mgr-bin PATH    netqmon-classifier-manager binary (required unless a mock is given)
  --mock-classifier-bin PATH   mock-classifierd binary; replaces the managed classifier
  --output-dir DIR             Directory for logs, dataset, CSVs and summary.json (required)
  --data-dir DIR               Collector state/data directory (required)
  --sessions N                 Synthetic sessions to generate/seed (default: 200000)
  --devices N                  Synthetic devices in the dataset (default: 200)
  --rate N                     Replay rate in flows/sec during phase 2 (default: 200)
  --duration-secs N            Length of the concurrent query phase (default: 30)
  --base-ts UNIX_MS            First session anchor (default: now - 23h)
  --query-token TOKEN          Bearer token for the internal API
                               (default: $NETQMON_QUERY_TOKEN)
  --include-behaviors          Also query /internal/clients/{id}/behaviors
                               (default: false for clean main baselines)
  --collector-env KEY=VAL      Pass an extra environment variable to
                               netqmon-collector (repeatable; e.g. A/B flags)
  -h, --help                   Show help

Outputs (under --output-dir):
  sessions.csv                 synthetic replay dataset
  dataset.json                 generator report
  collector.log                collector stdout/stderr
  classifier-manager.log       classifier manager stdout/stderr
  agent.json                   credentials reused by the phase 2 loadgen
  seed.json / loadgen.json     loadgen reports
  diagnostics.json             /internal/settings/diagnostics snapshot
  retention.json               spart file count + data.session_records
  clients.json                 /internal/clients?limit=5 snapshot
  applications.json            client applications non-empty assertion
  queries.jsonl                {"endpoint","time_total","http_code"} per request
  summary.json                 per-endpoint P50/P95/P99, non-2xx and slow-path counts

Notes:
  * The phase 2 loadgen replays the whole dataset at --rate, which normally
    outlasts --duration-secs; the script terminates it and sets
    "loadgen_terminated_by_script" in summary.json.
  * Env overrides: NETQMON_BENCH_RETENTION_TIMEOUT (seconds, default 120).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --public-addr) PUBLIC_ADDR="$2"; shift 2 ;;
    --internal-addr) INTERNAL_ADDR="$2"; shift 2 ;;
    --enrollment-token) ENROLLMENT_TOKEN="$2"; shift 2 ;;
    --collector-bin) COLLECTOR_BIN="$2"; shift 2 ;;
    --loadgen-bin) LOADGEN_BIN="$2"; shift 2 ;;
    --classifier-mgr-bin) CLASSIFIER_MGR_BIN="$2"; shift 2 ;;
    --mock-classifier-bin) MOCK_CLASSIFIER_BIN="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --sessions) SESSIONS="$2"; shift 2 ;;
    --devices) DEVICES="$2"; shift 2 ;;
    --rate) RATE="$2"; shift 2 ;;
    --duration-secs) DURATION_SECS="$2"; shift 2 ;;
    --base-ts) BASE_TS="$2"; shift 2 ;;
    --query-token) QUERY_TOKEN="$2"; shift 2 ;;
    --include-behaviors) INCLUDE_BEHAVIORS=true; shift ;;
    --collector-env)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --collector-env requires KEY=VAL" >&2
        usage >&2
        exit 2
      fi
      if ! [[ "$2" =~ ^[A-Za-z_][A-Za-z0-9_]*=.*$ ]]; then
        echo "ERROR: --collector-env must be KEY=VAL with a valid variable name, got '$2'" >&2
        exit 2
      fi
      COLLECTOR_ENV+=("$2")
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

require_value() {
  local name="$1" value="$2"
  if [[ -z "${value}" ]]; then
    echo "ERROR: ${name} is required" >&2
    usage >&2
    exit 2
  fi
}

require_value --public-addr "${PUBLIC_ADDR}"
require_value --internal-addr "${INTERNAL_ADDR}"
require_value --enrollment-token "${ENROLLMENT_TOKEN}"
require_value --collector-bin "${COLLECTOR_BIN}"
require_value --loadgen-bin "${LOADGEN_BIN}"
if [[ -z "${MOCK_CLASSIFIER_BIN}" ]]; then
  require_value --classifier-mgr-bin "${CLASSIFIER_MGR_BIN}"
fi
require_value --output-dir "${OUTPUT_DIR}"
require_value --data-dir "${DATA_DIR}"

positive_int() {
  local name="$1" value="$2"
  if ! [[ "${value}" =~ ^[0-9]+$ ]] || [[ "${value}" -le 0 ]]; then
    echo "ERROR: ${name} must be a positive integer, got '${value}'" >&2
    exit 2
  fi
}

positive_int --sessions "${SESSIONS}"
positive_int --devices "${DEVICES}"
positive_int --rate "${RATE}"
positive_int --duration-secs "${DURATION_SECS}"

if [[ -n "${BASE_TS}" ]]; then
  if ! [[ "${BASE_TS}" =~ ^[0-9]+$ ]]; then
    echo "ERROR: --base-ts must be unix milliseconds, got '${BASE_TS}'" >&2
    exit 2
  fi
else
  BASE_TS=$(( $(date +%s) * 1000 - 82800000 ))
fi

for cmd in curl find python3; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: required command '${cmd}' not found" >&2
    exit 1
  fi
done

for pair in "collector:${COLLECTOR_BIN}" "loadgen:${LOADGEN_BIN}"; do
  name="${pair%%:*}"
  path="${pair#*:}"
  if [[ ! -x "${path}" ]]; then
    echo "ERROR: ${name} binary is not executable: ${path}" >&2
    exit 1
  fi
done
if [[ -n "${MOCK_CLASSIFIER_BIN}" ]] && [[ ! -x "${MOCK_CLASSIFIER_BIN}" ]]; then
  echo "ERROR: mock classifier binary is not executable: ${MOCK_CLASSIFIER_BIN}" >&2
  exit 1
fi

mkdir -p "${OUTPUT_DIR}"
OUTPUT_DIR=$(cd "${OUTPUT_DIR}" && pwd)
mkdir -p "${DATA_DIR}/netqmon.db.traffic" "${DATA_DIR}/geo" "${DATA_DIR}/backups"
DATA_DIR=$(cd "${DATA_DIR}" && pwd)

CSV_PATH="${OUTPUT_DIR}/sessions.csv"
DATASET_JSON="${OUTPUT_DIR}/dataset.json"
COLLECTOR_LOG="${OUTPUT_DIR}/collector.log"
CLASSIFIER_LOG="${OUTPUT_DIR}/classifier-manager.log"
AGENT_JSON="${OUTPUT_DIR}/agent.json"
QUERIES_JSONL="${OUTPUT_DIR}/queries.jsonl"
SUMMARY_JSON="${OUTPUT_DIR}/summary.json"
RUN_TMP=$(mktemp -d "${OUTPUT_DIR}/run-state.XXXXXX")
CLASSIFIER_SOCK="${RUN_TMP}/classifierd.sock"
STOP_METRICS_FILE="${RUN_TMP}/stop-metrics"
CURL_CONFIG="${RUN_TMP}/curl.cfg"
: > "${CURL_CONFIG}"
if [[ -n "${QUERY_TOKEN}" ]]; then
  printf 'header = "Authorization: Bearer %s"\n' "${QUERY_TOKEN}" > "${CURL_CONFIG}"
  chmod 600 "${CURL_CONFIG}"
fi

COLLECTOR_PID=""
CLASSIFIER_PID=""
METRICS_PID=""
LOADGEN_PID=""

cleanup() {
  set +e
  touch "${STOP_METRICS_FILE}"
  if [[ -n "${LOADGEN_PID}" ]] && kill -0 "${LOADGEN_PID}" 2>/dev/null; then
    kill -TERM "${LOADGEN_PID}" 2>/dev/null
  fi
  if [[ -n "${LOADGEN_PID}" ]]; then
    wait "${LOADGEN_PID}" 2>/dev/null
  fi
  if [[ -n "${METRICS_PID}" ]]; then
    wait "${METRICS_PID}" 2>/dev/null
  fi
  for pid in "${COLLECTOR_PID}" "${CLASSIFIER_PID}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null
    fi
  done
  for pid in "${COLLECTOR_PID}" "${CLASSIFIER_PID}"; do
    if [[ -n "${pid}" ]]; then
      wait "${pid}" 2>/dev/null
    fi
  done
  rm -rf "${RUN_TMP}"
}
trap cleanup EXIT INT TERM

echo "== phase 1: generating ${SESSIONS} sessions across ${DEVICES} devices"
python3 "${SCRIPT_DIR}/synthetic_dataset.py" \
  --sessions "${SESSIONS}" \
  --devices "${DEVICES}" \
  --base-ts "${BASE_TS}" \
  --span-ms "${SPAN_MS}" \
  --output "${CSV_PATH}" > "${DATASET_JSON}"

echo "== starting classifier and collector"
if [[ -n "${MOCK_CLASSIFIER_BIN}" ]]; then
  "${MOCK_CLASSIFIER_BIN}" --socket "${CLASSIFIER_SOCK}" > "${CLASSIFIER_LOG}" 2>&1 &
  CLASSIFIER_PID=$!
  for _ in $(seq 1 50); do
    [[ -S "${CLASSIFIER_SOCK}" ]] && break
    sleep 0.1
  done
else
  NETQMON_CLASSIFIER_SOCKET="${CLASSIFIER_SOCK}" \
  NETQMON_DATA_DIR="${DATA_DIR}" \
    "${CLASSIFIER_MGR_BIN}" > "${CLASSIFIER_LOG}" 2>&1 &
  CLASSIFIER_PID=$!
fi

env \
  NETQMON_UI_ADDR=off \
  NETQMON_STORAGE_BACKEND=local \
  NETQMON_TRAFFIC_DATA_DIR="${DATA_DIR}/netqmon.db.traffic" \
  NETQMON_COLLECTOR_PUBLIC_ADDR="${PUBLIC_ADDR}" \
  NETQMON_COLLECTOR_INTERNAL_ADDR="${INTERNAL_ADDR}" \
  NETQMON_COLLECTOR_ENROLLMENT_TOKEN="${ENROLLMENT_TOKEN}" \
  NETQMON_COLLECTOR_DATABASE_PATH="${DATA_DIR}/netqmon.db" \
  NETQMON_COLLECTOR_POLICY_DB_PATH="${DATA_DIR}/netqmon-policies.db" \
  NETQMON_CLASSIFIER_SOCKET="${CLASSIFIER_SOCK}" \
  NETQMON_LICENSE_STATE_PATH="${DATA_DIR}/license.json" \
  ${COLLECTOR_ENV[@]+"${COLLECTOR_ENV[@]}"} \
  "${COLLECTOR_BIN}" > "${COLLECTOR_LOG}" 2>&1 &
COLLECTOR_PID=$!

STATUS_READY=0
for _ in $(seq 1 300); do
  if curl --fail -sS -K "${CURL_CONFIG}" -o /dev/null \
      "http://${INTERNAL_ADDR}/internal/overview/status" 2>/dev/null; then
    STATUS_READY=1
    break
  fi
  if ! kill -0 "${COLLECTOR_PID}" 2>/dev/null; then
    echo "ERROR: collector exited before /internal/overview/status was ready" >&2
    tail -n 40 "${COLLECTOR_LOG}" >&2 || true
    exit 1
  fi
  sleep 0.2
done
if [[ "${STATUS_READY}" -ne 1 ]]; then
  echo "ERROR: /internal/overview/status did not become ready in 60s" >&2
  tail -n 40 "${COLLECTOR_LOG}" >&2 || true
  exit 1
fi

python3 "${SCRIPT_DIR}/collect_metrics.py" \
  --output "${OUTPUT_DIR}/metrics.json" \
  --storage-root "${DATA_DIR}" \
  --storage-root "${DATA_DIR}/netqmon.db.traffic" \
  --sqlite-db "${DATA_DIR}/netqmon.db" \
  --pid "${COLLECTOR_PID}" \
  --sample-interval 0.5 \
  --stop-file "${STOP_METRICS_FILE}" \
  --label "non-official: client detail concurrency probe" \
  > "${OUTPUT_DIR}/metrics-collector.stdout.json" \
  2> "${OUTPUT_DIR}/metrics-collector.stderr.log" &
METRICS_PID=$!

echo "== seeding ${SESSIONS} sessions (saturate, flow-batch ${FLOW_BATCH})"
"${LOADGEN_BIN}" "${PUBLIC_ADDR}" "${ENROLLMENT_TOKEN}" \
  --scenario replay \
  --input "${CSV_PATH}" \
  --saturate \
  --flow-batch "${FLOW_BATCH}" \
  --identified-devices \
  --credential-out "${AGENT_JSON}" \
  --out "${OUTPUT_DIR}/seed.json" > "${OUTPUT_DIR}/seed.stdout.log" 2>&1
if [[ ! -s "${AGENT_JSON}" ]]; then
  echo "ERROR: loadgen did not write credentials to ${AGENT_JSON}" >&2
  exit 1
fi
chmod 600 "${AGENT_JSON}"

echo "== triggering retention and waiting for a cold session archive"
RETENTION_HTTP=$(curl -sS -K "${CURL_CONFIG}" -X POST \
  -o "${OUTPUT_DIR}/retention-run.json" -w '%{http_code}' \
  "http://${INTERNAL_ADDR}/internal/settings/retention/run") || RETENTION_HTTP="000"
if [[ ! "${RETENTION_HTTP}" =~ ^2 ]]; then
  echo "ERROR: retention run returned HTTP ${RETENTION_HTTP}" >&2
  cat "${OUTPUT_DIR}/retention-run.json" >&2 || true
  exit 1
fi

SPART_COUNT=0
SPART_DEADLINE=$((SECONDS + RETENTION_TIMEOUT_SECS))
while [[ "${SECONDS}" -lt "${SPART_DEADLINE}" ]]; do
  SPART_COUNT=$(find "${DATA_DIR}" -type f -path '*sessions-archive/spart-*.parquet' 2>/dev/null | wc -l | tr -d ' ' || true)
  SPART_COUNT=${SPART_COUNT:-0}
  if [[ "${SPART_COUNT}" -ge 1 ]]; then
    break
  fi
  if ! kill -0 "${COLLECTOR_PID}" 2>/dev/null; then
    echo "ERROR: collector exited while waiting for a session archive" >&2
    tail -n 40 "${COLLECTOR_LOG}" >&2 || true
    exit 1
  fi
  sleep 1
done
if [[ "${SPART_COUNT}" -lt 1 ]]; then
  echo "ERROR: no sessions-archive/spart-*.parquet under ${DATA_DIR} after ${RETENTION_TIMEOUT_SECS}s" >&2
  exit 1
fi

curl -sS -K "${CURL_CONFIG}" -o "${OUTPUT_DIR}/diagnostics.json" \
  "http://${INTERNAL_ADDR}/internal/settings/diagnostics"
python3 - "${SPART_COUNT}" "${OUTPUT_DIR}/diagnostics.json" "${OUTPUT_DIR}/retention.json" <<'PY'
import json
import sys

spart_files = int(sys.argv[1])
with open(sys.argv[2], encoding="utf-8") as handle:
    diagnostics = json.load(handle)
records = (diagnostics.get("data") or {}).get("session_records")
with open(sys.argv[3], "w", encoding="utf-8") as handle:
    json.dump(
        {"spart_files": spart_files, "session_records": records},
        handle,
        indent=2,
        sort_keys=True,
    )
    handle.write("\n")
print(f"retention: {spart_files} spart file(s), session_records={records}")
PY

echo "== selecting a client with non-empty applications"
CLIENTS_FROM=$((BASE_TS + SPAN_MS - 3600000))
CLIENTS_TO=$((BASE_TS + SPAN_MS - 1))
curl -sS -K "${CURL_CONFIG}" -o "${OUTPUT_DIR}/clients.json" \
  "http://${INTERNAL_ADDR}/internal/clients?limit=5&from=${CLIENTS_FROM}&to=${CLIENTS_TO}" || true
CLIENT_ID=""
for candidate in 1 2 3 4 5 6 7 8 9 10; do
  curl -sS -K "${CURL_CONFIG}" -o "${OUTPUT_DIR}/applications-${candidate}.json" \
    "http://${INTERNAL_ADDR}/internal/clients/${candidate}/applications?limit=1&scope=all&from=${CLIENTS_FROM}&to=${CLIENTS_TO}" || true
  if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("data") else 1)' \
      "${OUTPUT_DIR}/applications-${candidate}.json"; then
    CLIENT_ID="${candidate}"
    break
  fi
done
if [[ -z "${CLIENT_ID}" ]]; then
  echo "ERROR: no client with non-empty applications in the benchmark window" >&2
  exit 1
fi
echo "selected client ${CLIENT_ID}"
curl -sS -K "${CURL_CONFIG}" -o "${OUTPUT_DIR}/applications.json" \
  "http://${INTERNAL_ADDR}/internal/clients/${CLIENT_ID}/applications?limit=100&scope=all&from=${CLIENTS_FROM}&to=${CLIENTS_TO}"
python3 - "${OUTPUT_DIR}/applications.json" "${CLIENT_ID}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    payload = json.load(handle)
items = payload.get("data") or []
if not items:
    sys.exit(f"ERROR: client {sys.argv[2]} has no applications; cannot benchmark client detail")
print(f"client {sys.argv[2]}: {len(items)} application(s)")
PY

echo "== phase 2: concurrent ingest at ${RATE} flows/s with ${DURATION_SECS}s of queries"
"${LOADGEN_BIN}" "${PUBLIC_ADDR}" "${ENROLLMENT_TOKEN}" \
  --scenario replay \
  --input "${CSV_PATH}" \
  --credential-in "${AGENT_JSON}" \
  --rate "${RATE}" \
  --flow-batch "${FLOW_BATCH}" \
  --identified-devices \
  --out "${OUTPUT_DIR}/loadgen.json" > "${OUTPUT_DIR}/loadgen.stdout.log" 2>&1 &
LOADGEN_PID=$!

: > "${QUERIES_JSONL}"
ENDPOINTS=(
  "/internal/clients/${CLIENT_ID}"
  "/internal/clients/${CLIENT_ID}/traffic?limit=100&from=${CLIENTS_FROM}&to=${CLIENTS_TO}"
  "/internal/clients/${CLIENT_ID}/applications?limit=100&scope=all&from=${CLIENTS_FROM}&to=${CLIENTS_TO}"
  "/internal/clients/${CLIENT_ID}/domains?limit=100&scope=all&from=${CLIENTS_FROM}&to=${CLIENTS_TO}"
  "/internal/clients/${CLIENT_ID}/destinations?limit=100&scope=all&from=${CLIENTS_FROM}&to=${CLIENTS_TO}"
  "/internal/clients/${CLIENT_ID}/flows?limit=100&scope=all&from=${CLIENTS_FROM}&to=${CLIENTS_TO}"
  "/internal/clients/${CLIENT_ID}/associations/v2?limit=100&scope=all&from=${CLIENTS_FROM}&to=${CLIENTS_TO}"
  "/internal/clients/${CLIENT_ID}/flows/v2?limit=100&scope=all&from=${CLIENTS_FROM}&to=${CLIENTS_TO}"
)
if [[ "${INCLUDE_BEHAVIORS}" == "true" ]]; then
  ENDPOINTS+=("/internal/clients/${CLIENT_ID}/behaviors")
fi
query_once() {
  local path="$1" result time_total http_code
  if result=$(curl -sS -K "${CURL_CONFIG}" -o /dev/null \
      -w '%{time_total} %{http_code}' \
      --max-time "${QUERY_TIMEOUT_SECS}" \
      "http://${INTERNAL_ADDR}${path}" 2>/dev/null); then
    time_total="${result%% *}"
    http_code="${result##* }"
  else
    time_total="0"
    http_code="000"
  fi
  printf '{"endpoint":"%s","time_total":%s,"http_code":%s}\n' \
    "${path}" "${time_total}" "${http_code}" >> "${QUERIES_JSONL}"
}

QUERY_DEADLINE=$((SECONDS + DURATION_SECS))
while [[ "${SECONDS}" -lt "${QUERY_DEADLINE}" ]]; do
  for path in "${ENDPOINTS[@]}"; do
    query_once "${path}"
    if ! kill -0 "${LOADGEN_PID}" 2>/dev/null; then
      break 2
    fi
  done
done

LOADGEN_TERMINATED=false
if kill -0 "${LOADGEN_PID}" 2>/dev/null; then
  LOADGEN_TERMINATED=true
  kill -TERM "${LOADGEN_PID}" 2>/dev/null || true
fi
wait "${LOADGEN_PID}" 2>/dev/null || true
LOADGEN_PID=""

touch "${STOP_METRICS_FILE}"
wait "${METRICS_PID}" 2>/dev/null || true
METRICS_PID=""

echo "== summarising queries and collector log"
python3 - "${QUERIES_JSONL}" "${COLLECTOR_LOG}" "${SUMMARY_JSON}" \
  "${CLIENT_ID}" "${DURATION_SECS}" "${RATE}" "${LOADGEN_TERMINATED}" "${INCLUDE_BEHAVIORS}" <<'PY'
import json
import os
import re
import sys

queries_path, log_path, summary_path = sys.argv[1:4]
client_id, duration_secs, rate, loadgen_terminated, include_behaviors = sys.argv[4:9]
out_dir = os.path.dirname(os.path.abspath(summary_path))

records = []
with open(queries_path, encoding="utf-8") as handle:
    for line in handle:
        line = line.strip()
        if line:
            records.append(json.loads(line))

by_endpoint = {}
for record in records:
    by_endpoint.setdefault(record["endpoint"], []).append(record)

def percentile(sorted_values, fraction):
    if not sorted_values:
        return None
    index = min(len(sorted_values) - 1, int((len(sorted_values) - 1) * fraction))
    return round(sorted_values[index], 3)

endpoints = {}
for endpoint, items in sorted(by_endpoint.items()):
    # Transport failures (code 0) have no meaningful latency sample.
    latencies = sorted(
        item["time_total"] * 1000.0
        for item in items
        if int(item["http_code"]) != 0
    )
    endpoints[endpoint] = {
        "count": len(items),
        "samples": len(latencies),
        "p50_ms": percentile(latencies, 0.50),
        "p95_ms": percentile(latencies, 0.95),
        "p99_ms": percentile(latencies, 0.99),
        "max_ms": round(latencies[-1], 3) if latencies else None,
        "non_2xx": sum(
            1 for item in items if not 200 <= int(item["http_code"]) < 300
        ),
        "status_counts": {
            str(code): sum(1 for item in items if str(item["http_code"]) == str(code))
            for code in sorted({item["http_code"] for item in items})
        },
    }

with open(log_path, encoding="utf-8", errors="replace") as handle:
    log_text = handle.read()
log_counts = {
    "slow_query_handler": log_text.count("slow query handler"),
    "slow_telemetry_batch_processing": log_text.count("slow telemetry batch processing"),
    "wal_busy": len(re.findall(r"WAL[^\n]*busy", log_text)),
}

retention = {}
retention_path = os.path.join(out_dir, "retention.json")
if os.path.exists(retention_path):
    with open(retention_path, encoding="utf-8") as handle:
        retention = json.load(handle)

summary = {
    "label": "non-official: client detail concurrency probe",
    "client_id": int(client_id),
    "duration_secs": int(duration_secs),
    "rate": int(rate),
    "include_behaviors": include_behaviors == "true",
    "query_count": len(records),
    "loadgen_terminated_by_script": loadgen_terminated == "true",
    "endpoints": endpoints,
    "log_counts": log_counts,
    "retention": retention,
}
with open(summary_path, "w", encoding="utf-8") as handle:
    json.dump(summary, handle, indent=2, sort_keys=True)
    handle.write("\n")
print(json.dumps({"endpoints": len(endpoints), "queries": len(records), "log_counts": log_counts}, sort_keys=True))
PY

echo "client detail benchmark complete: ${SUMMARY_JSON}"

#!/bin/sh
set -eu

mkdir -p /data/geo /run/netqmon

# mimalloc (the Rust global allocator): purge freed pages promptly and avoid
# 2 MiB transparent huge page retention across checkpoint/Parquet buffers.
: "${MIMALLOC_ALLOW_THP:=0}"
: "${MIMALLOC_PURGE_DELAY:=100}"
export MIMALLOC_ALLOW_THP MIMALLOC_PURGE_DELAY

export NETQMON_DEMO_MODE=true
export NETQMON_STORAGE_BACKEND=local
export NETQMON_UI_ADDR="${NETQMON_UI_ADDR:-0.0.0.0:3000}"
export NETQMON_UI_DIST_DIR="${NETQMON_UI_DIST_DIR:-/app/ui}"
export NETQMON_COLLECTOR_INTERNAL_ADDR="${NETQMON_COLLECTOR_INTERNAL_ADDR:-127.0.0.1:8091}"
export NETQMON_COLLECTOR_DATABASE_PATH="${NETQMON_COLLECTOR_DATABASE_PATH:-/data/netqmon-demo.db}"
export NETQMON_TRAFFIC_DATA_DIR="${NETQMON_TRAFFIC_DATA_DIR:-/data/traffic}"

echo "[INFO] Starting netqmon-collector in DEMO MODE (UI=${NETQMON_UI_ADDR}, internal=${NETQMON_COLLECTOR_INTERNAL_ADDR})..."
exec netqmon-collector

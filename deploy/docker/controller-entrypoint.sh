#!/bin/sh
set -eu

mkdir -p /data/geo /data/backups /data/components/classifierd /run/netqmon

# mimalloc (the Rust global allocator): purge freed pages promptly and keep
# transparent huge pages from making the purge granularity 2 MiB, which would
# retain most of the freed multi-megabyte checkpoint/Parquet buffers. Explicit
# operator settings win.
: "${MIMALLOC_ALLOW_THP:=0}"
: "${MIMALLOC_PURGE_DELAY:=100}"
export MIMALLOC_ALLOW_THP MIMALLOC_PURGE_DELAY

start_classifier_manager() {
  netqmon-classifier-manager &
  classifier_manager_pid="$!"
}

shutdown() {
  terminating=1
  trap - INT TERM
  if [ -n "${collector_pid:-}" ] && kill -0 "$collector_pid" 2>/dev/null; then
    kill -TERM "$collector_pid" 2>/dev/null || true
  fi
  if [ -n "${classifier_manager_pid:-}" ] && kill -0 "$classifier_manager_pid" 2>/dev/null; then
    kill -TERM "$classifier_manager_pid" 2>/dev/null || true
  fi
}

trap shutdown INT TERM
terminating=0
classifier_manager_restart_delay=1

start_classifier_manager
netqmon-collector &
collector_pid="$!"

while :; do
  if ! kill -0 "$classifier_manager_pid" 2>/dev/null; then
    wait "$classifier_manager_pid" || true
    if [ "$terminating" -eq 1 ]; then
      wait "$collector_pid" || true
      exit 0
    fi
    sleep "$classifier_manager_restart_delay"
    if [ "$classifier_manager_restart_delay" -lt 30 ]; then
      classifier_manager_restart_delay=$((classifier_manager_restart_delay * 2))
    fi
    start_classifier_manager
  else
    classifier_manager_restart_delay=1
  fi
  if ! kill -0 "$collector_pid" 2>/dev/null; then
    if [ "$terminating" -eq 1 ]; then
      wait "$collector_pid" || true
      wait "$classifier_manager_pid" || true
      exit 0
    fi
    collector_status=0
    wait "$collector_pid" || collector_status=$?
    if [ "$collector_status" -eq 0 ]; then
      collector_status=1
    fi
    if [ -n "${classifier_manager_pid:-}" ] && kill -0 "$classifier_manager_pid" 2>/dev/null; then
      kill -TERM "$classifier_manager_pid" 2>/dev/null || true
      wait "$classifier_manager_pid" || true
    fi
    exit "$collector_status"
  fi
  sleep 1
done

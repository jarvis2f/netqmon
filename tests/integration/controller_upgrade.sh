#!/bin/sh
set -eu

image_old="${NETQMON_UPGRADE_OLD_IMAGE:?set this to the previous V1 image digest or tag}"
image_new="${NETQMON_UPGRADE_NEW_IMAGE:-netqmon-controller:phase21}"
old_backend="${NETQMON_UPGRADE_V1_BACKEND:-sqlite}"
token="netqmon-upgrade-test-token"
work=$(mktemp -d)
container="netqmon-upgrade-$(basename "$work")"
mkdir "$work/v1" "$work/v2"

cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

start_controller() {
  image=$1
  data=$2
  backend=$3
  docker run -d --name "$container" \
    -e NETQMON_STORAGE_BACKEND="$backend" \
    -e NETQMON_COLLECTOR_ENROLLMENT_TOKEN="$token" \
    -e NETQMON_COLLECTOR_DATABASE_PATH=/data/netqmon.db \
    -e NETQMON_COLLECTOR_POLICY_DB_PATH=/data/netqmon-policies.db \
    -v "$data":/data "$image" >/dev/null
}

wait_for_health() {
  for _ in $(seq 1 30); do
    if docker exec "$container" wget -q -O - http://127.0.0.1:8091/internal/health | grep -q '^ok$'; then
      return 0
    fi
    [ "$(docker inspect -f '{{.State.Running}}' "$container")" = true ] || break
    sleep 1
  done
  docker logs "$container" >&2
  return 1
}

snapshot() (
  cd "$1"
  find . -maxdepth 1 -type f -name 'netqmon.db*' -print0 | sort -z | xargs -0 -r sha256sum
)

start_controller "$image_old" "$work/v1" "$old_backend"
wait_for_health
docker stop "$container" >/dev/null
docker rm "$container" >/dev/null
test -s "$work/v1/netqmon.db"
cp -a "$work/v1" "$work/v1-backup"
snapshot "$work/v1-backup" >"$work/before"
snapshot "$work/v1" >"$work/current"
cmp "$work/before" "$work/current"

start_controller "$image_new" "$work/v1" v2
for _ in $(seq 1 30); do
  [ "$(docker inspect -f '{{.State.Running}}' "$container")" = true ] || break
  sleep 1
done
test "$(docker inspect -f '{{.State.Running}}' "$container")" = false
test "$(docker inspect -f '{{.State.ExitCode}}' "$container")" -ne 0
docker logs "$container" >"$work/refusal.log" 2>&1
grep -E 'refusing to start storage-v2.*(legacy V1 SQLite database|WAL sidecar)' "$work/refusal.log"
test ! -e "$work/v1/netqmon.db.v2"
snapshot "$work/v1" >"$work/current"
cmp "$work/before" "$work/current"
docker rm "$container" >/dev/null

start_controller "$image_new" "$work/v2" v2
wait_for_health
test -s "$work/v2/netqmon.db"
test -f "$work/v2/netqmon.db.v2/ingest-seal.json"
docker stop "$container" >/dev/null
docker rm "$container" >/dev/null

start_controller "$image_old" "$work/v1" "$old_backend"
wait_for_health

echo "Verified V1 refusal, original database and backup, V2 cold start, and V1 rollback"

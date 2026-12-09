#!/bin/sh
set -eu

image_old="${NETQMON_UPGRADE_OLD_IMAGE:?set this to the 1.1.x image digest or tag}"
image_new="${NETQMON_UPGRADE_NEW_IMAGE:-netqmon-controller:phase21}"
old_backend="${NETQMON_UPGRADE_OLD_BACKEND:-sqlite}"
token="netqmon-upgrade-test-token"
work=$(mktemp -d)
container="netqmon-upgrade-$(basename "$work")"
mkdir "$work/source" "$work/target"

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
    -e NETQMON_UI_ADDR=off \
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

start_controller "$image_old" "$work/source" "$old_backend"
wait_for_health
docker stop "$container" >/dev/null
docker rm "$container" >/dev/null
test -s "$work/source/netqmon.db"
sqlite3 "$work/source/netqmon.db" "
  INSERT INTO settings (key, value, updated_at) VALUES ('upgrade-test', 'migrated', 1);
  PRAGMA wal_checkpoint(TRUNCATE);
"
test ! -s "$work/source/netqmon.db-wal"
sha256sum "$work/source/netqmon.db" >"$work/before"

# SQLite may create temporary WAL sidecars even when opening the database read-only.
docker run --rm --entrypoint /usr/local/bin/netqmon-migrate \
  -v "$work/source":/source -v "$work/target":/target "$image_new" \
  --from /source/netqmon.db --to /target/netqmon.db
sha256sum -c "$work/before"
test ! -s "$work/source/netqmon.db-wal"
test "$(sqlite3 "$work/target/netqmon.db" "SELECT value FROM settings WHERE key = 'upgrade-test';")" = migrated

start_controller "$image_new" "$work/target" local
wait_for_health
test -s "$work/target/netqmon.db"
test -f "$work/target/netqmon.db.traffic/ingest-seal.json"
echo "Verified control-plane import, source preservation, and local Collector startup"

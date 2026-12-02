#!/usr/bin/env bash
set -euo pipefail

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
fixture_directory=$(mktemp -d)
trap 'rm -rf "$fixture_directory"' EXIT

printf 'test mmdb payload\n' > "$fixture_directory/source.mmdb"
if command -v sha256sum >/dev/null 2>&1; then
  checksum=$(sha256sum "$fixture_directory/source.mmdb" | awk '{print $1}')
else
  checksum=$(shasum -a 256 "$fixture_directory/source.mmdb" | awk '{print $1}')
fi
printf 'Test-Country.mmdb file://%s %s\n' "$fixture_directory/source.mmdb" "$checksum" > "$fixture_directory/sources.conf"

NETQMON_GEO_SOURCES_FILE="$fixture_directory/sources.conf" \
NETQMON_GEO_DIRECTORY="$fixture_directory/output" \
  sh "$repository_root/scripts/geo/update.sh"

cmp "$fixture_directory/source.mmdb" "$fixture_directory/output/Test-Country.mmdb"
permissions=$(stat -c '%a' "$fixture_directory/output/Test-Country.mmdb" 2>/dev/null || stat -f '%Lp' "$fixture_directory/output/Test-Country.mmdb")
case "$permissions" in
  644|100644) ;;
  *) echo "unexpected Geo database permissions: $permissions" >&2; exit 1 ;;
esac

# Test gzip decompression support
gzip -c "$fixture_directory/source.mmdb" > "$fixture_directory/source.mmdb.gz"
printf 'Test-Gzip.mmdb file://%s -\n' "$fixture_directory/source.mmdb.gz" > "$fixture_directory/sources_gz.conf"
NETQMON_GEO_SOURCES_FILE="$fixture_directory/sources_gz.conf" \
NETQMON_GEO_DIRECTORY="$fixture_directory/output" \
  sh "$repository_root/scripts/geo/update.sh"
cmp "$fixture_directory/source.mmdb" "$fixture_directory/output/Test-Gzip.mmdb"

# Test atomic replacement semantics (inode preservation for active mmap readers)
target_db="$fixture_directory/output/Test-Country.mmdb"
printf 'updated mmdb payload v2\n' > "$fixture_directory/source_v2.mmdb"
stage_tmp="$fixture_directory/output/.netqmon-Test-Country.mmdb.stage.tmp"

exec 3< "$target_db"
cp "$fixture_directory/source_v2.mmdb" "$stage_tmp"
mv -f "$stage_tmp" "$target_db"
cat <&3 > "$fixture_directory/fd3_old_manual.mmdb"
exec 3<&-

cmp "$fixture_directory/source.mmdb" "$fixture_directory/fd3_old_manual.mmdb"
cmp "$fixture_directory/source_v2.mmdb" "$target_db"

# Also verify scripts/geo/update.sh replaces an existing file atomically
printf 'updated mmdb payload v3\n' > "$fixture_directory/source_v3.mmdb"
if command -v sha256sum >/dev/null 2>&1; then
  checksum_v3=$(sha256sum "$fixture_directory/source_v3.mmdb" | awk '{print $1}')
else
  checksum_v3=$(shasum -a 256 "$fixture_directory/source_v3.mmdb" | awk '{print $1}')
fi
printf 'Test-Country.mmdb file://%s %s\n' "$fixture_directory/source_v3.mmdb" "$checksum_v3" > "$fixture_directory/sources_v3.conf"

exec 3< "$target_db"
NETQMON_GEO_SOURCES_FILE="$fixture_directory/sources_v3.conf" \
NETQMON_GEO_DIRECTORY="$fixture_directory/output" \
  sh "$repository_root/scripts/geo/update.sh"
cat <&3 > "$fixture_directory/fd3_old_updater.mmdb"
exec 3<&-

cmp "$fixture_directory/source_v2.mmdb" "$fixture_directory/fd3_old_updater.mmdb"
cmp "$fixture_directory/source_v3.mmdb" "$target_db"

leftover_temps=$(find "$fixture_directory/output" -maxdepth 1 \( -name '.netqmon-*' -o -name '*.tmp' \) -print)
if [ -n "$leftover_temps" ]; then
  echo "unexpected leftover temporary files: $leftover_temps" >&2
  exit 1
fi

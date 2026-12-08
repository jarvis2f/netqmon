#!/usr/bin/env bash
# Fetch, verify, and unpack a pinned OpenWrt SDK, then build the NetQMon packages.
#
# Every download is retried and resumed, and the archive digest is checked
# against the pinned value in scripts/release/openwrt-sdk-matrix.json. The
# archive is expected to be restored from the Actions cache first; when it is
# present the download is skipped entirely, so an OpenWrt mirror outage only
# affects targets that are not cached yet.
set -euo pipefail

sdk_version=""
target=""
subtarget=""
archive=""
sha256=""
package_format=""
feed_dir=""
artifact_dir=""
work_dir="${OPENWRT_SDK_WORK_DIR:-${RUNNER_TEMP:-/tmp}/openwrt-sdk-build}"
base_url="${OPENWRT_SDK_BASE_URL:-https://downloads.openwrt.org/releases}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --sdk-version) sdk_version="$2"; shift 2 ;;
    --target) target="$2"; shift 2 ;;
    --subtarget) subtarget="$2"; shift 2 ;;
    --archive) archive="$2"; shift 2 ;;
    --sha256) sha256="$2"; shift 2 ;;
    --format) package_format="$2"; shift 2 ;;
    --feed) feed_dir="$2"; shift 2 ;;
    --artifacts) artifact_dir="$2"; shift 2 ;;
    --work) work_dir="$2"; shift 2 ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

for value in sdk_version target subtarget archive sha256 package_format feed_dir artifact_dir; do
  if [ -z "${!value}" ]; then
    echo "Missing required value: ${value}" >&2
    exit 2
  fi
done

mkdir -p "$work_dir"
archive_path="$work_dir/$archive"

if [ ! -f "$archive_path" ]; then
  url="${base_url%/}/${sdk_version}/targets/${target}/${subtarget}/${archive}"
  echo "Downloading ${url}"
  # A stalled mirror connection must fail and retry instead of hanging the job.
  curl -fL --retry 5 --retry-connrefused --retry-delay 5 \
    --speed-limit 1024 --speed-time 60 \
    --connect-timeout 15 --continue-at - -o "$archive_path" "$url"
fi

printf '%s  %s\n' "$sha256" "$archive_path" | sha256sum -c -

sdk_dir="$work_dir/sdk"
rm -rf "$sdk_dir"
mkdir -p "$sdk_dir"
tar --zstd -xf "$archive_path" -C "$sdk_dir" --strip-components=1

# Feeds are identical for every target of one SDK release, so the restored
# directory turns the full clone into a small incremental fetch.
if [ -n "${OPENWRT_FEEDS_DIR:-}" ]; then
  mkdir -p "$OPENWRT_FEEDS_DIR"
  rm -rf "$sdk_dir/feeds"
  ln -s "$OPENWRT_FEEDS_DIR" "$sdk_dir/feeds"
fi

bash "$(dirname "$0")/build-openwrt-sdk.sh" \
  "$sdk_dir" "$feed_dir" "$artifact_dir" "$package_format"

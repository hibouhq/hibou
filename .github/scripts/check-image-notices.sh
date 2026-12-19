#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 RUNTIME_IMAGE@sha256:DIGEST WORKLOAD_IMAGE@sha256:DIGEST" >&2
  exit 2
fi
for image in "$@"; do
  if [[ ! "$image" =~ @sha256:[0-9a-f]{64}$ ]]; then
    echo "image must be pinned by sha256 digest: $image" >&2
    exit 2
  fi
done

temp_dir=$(mktemp -d)
container_id=""
cleanup() {
  if [ -n "$container_id" ]; then
    docker rm -f "$container_id" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$temp_dir"
}
trap cleanup EXIT

check_image() {
  local image=$1 platform=$2 kind=$3 notice
  docker pull --platform "$platform" "$image" >/dev/null
  container_id=$(docker create --platform "$platform" "$image")
  local -a notices=(
    /usr/local/share/licenses/hibou/LICENSE
    /usr/local/share/licenses/hibou/THIRD_PARTY_NOTICES.md
  )
  if [ "$kind" = runtime ]; then
    notices+=(
      /usr/local/share/licenses/fouine/LICENSE
      /usr/local/share/licenses/fouine/RULES_LICENSE
      /usr/local/share/licenses/fouine/THIRD_PARTY_NOTICES.md
    )
  fi
  for notice in "${notices[@]}"; do
    rm -f -- "$temp_dir/notice"
    docker cp "$container_id:$notice" "$temp_dir/notice"
    if [ -L "$temp_dir/notice" ] || [ ! -f "$temp_dir/notice" ] || [ ! -s "$temp_dir/notice" ]; then
      echo "missing, linked or empty notice in $image ($platform): $notice" >&2
      return 1
    fi
  done
  docker rm -f "$container_id" >/dev/null
  container_id=""
}

for platform in linux/amd64 linux/arm64; do
  check_image "$1" "$platform" runtime
  check_image "$2" "$platform" workload
done

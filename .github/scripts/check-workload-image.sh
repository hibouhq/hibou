#!/usr/bin/env bash
set -euo pipefail

image="${1:?usage: check-workload-image.sh IMAGE}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

for platform in linux/amd64 linux/arm64; do
  for tool in /usr/bin/node /usr/bin/npm; do
    docker run --rm --platform "${platform}" --network none --read-only \
      --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 256m \
      --user 65532:65532 --env PATH=/usr/bin:/bin --entrypoint "${tool}" \
      "${image}" --version
  done
  docker run --rm -i --platform "${platform}" --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 256m \
    --user 65532:65532 --tmpfs /scratch:rw,nosuid,nodev,size=16m,uid=65532,gid=65532 \
    --workdir /scratch --env PATH=/usr/bin:/bin --env HOME=/scratch --env TMPDIR=/scratch \
    --entrypoint /usr/bin/node "${image}" - < "${script_dir}/check-workload-npm.cjs"
done

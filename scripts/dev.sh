#!/usr/bin/env bash
set -euo pipefail

local_login=false
case "${1:-}" in
  '') ;;
  --local) local_login=true ;;
  *) printf 'Usage: bash scripts/dev.sh [--local]\n' >&2; exit 2 ;;
esac
if (( $# > 1 )); then
  printf 'Usage: bash scripts/dev.sh [--local]\n' >&2
  exit 2
fi

workspace_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$workspace_dir"

set -a
if [[ -f .env ]]; then
  source .env
fi
set +a

export HIBOU_DEVELOPMENT=true
export HIBOU_ARTIFACT_PATH=tmp/artifacts
frontend_host=0.0.0.0
if [[ "$local_login" == true ]]; then
  export HIBOU_FORGE_0_TYPE=''
  # Dev Login signs in as admin@localhost (internal/auth DevLoginHandler);
  # make it an instance admin so the Instance settings are reachable.
  export HIBOU_INSTANCE_ADMINS="${HIBOU_INSTANCE_ADMINS:+$HIBOU_INSTANCE_ADMINS,}admin@localhost"
  frontend_host=127.0.0.1
  printf 'Local Dev Login enabled. Keep this instance private.\n'
  docker compose up -d --wait --wait-timeout 600 postgres trivy
else
  docker compose up -d --wait --wait-timeout 600 postgres forgejo trivy
fi

child_pids=()
cleanup() {
  if (( ${#child_pids[@]} > 0 )); then
    kill "${child_pids[@]}" 2>/dev/null || true
    wait "${child_pids[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Prevent transitive osv-scalibr/lipgloss init() from racing on OSC 11 TTY queries.
if [[ "$local_login" != true && "${HIBOU_REMEDIATION_ENABLED:-false}" == "true" && "${HIBOU_WORKLOAD_RUNNER:-}" == "local" ]]; then
  printf 'Local managed remediation controller enabled (runner=local).\n'
  TERM=dumb tmp/dev/hibou-server workload-controller &
  child_pids+=("$!")
fi

TERM=dumb tmp/dev/hibou-server serve &
child_pids+=("$!")
cd site
./node_modules/.bin/vite --host "$frontend_host" &
child_pids+=("$!")
wait -n "${child_pids[@]}"

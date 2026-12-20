#!/usr/bin/env bash
#
# deploy.sh — Wait for a release's CI to publish, then upgrade the dogfood cluster.
#
# CI publishes the image and the chart at the same version, so this waits on the
# release run, confirms the chart is actually resolvable in GHCR, then upgrades.
#
# Usage:
#   ./deploy.sh                    # newest GitHub release
#   ./deploy.sh 0.1.0-alpha.45     # explicit version (leading "v" ok)
#   ./deploy.sh --no-wait          # chart is already published, just deploy
#   ./deploy.sh -n                 # dry run: print the helm command only
#   HIBOU_DOGFOOD_REMEDIATION_VALUES=/path/to/values.yaml ./deploy.sh
#
# Env tuning:
#   HIBOU_CI_ETA_SECONDS=1300      # override CI countdown baseline (seconds)
#   HIBOU_CI_POLL_SECONDS=15       # CI status poll interval (seconds)
#   HIBOU_CI_SLOWER_WARN_PCT=20    # warn when CI exceeds baseline by this %
#
# A pod of the release that crash-loops or cannot pull its image cancels the
# upgrade early and prints its logs and events instead of waiting for the
# helm timeout.
#
set -euo pipefail

REPO=hibouhq/hibou
NAMESPACE=hibou
CHART=oci://ghcr.io/hibouhq/charts/hibou
# Dogfooding: after a successful rollout the deployment is recorded in Hibou
# itself via `hibou release deploy`. Auth comes from `hibou login` state or
# the HIBOU_TOKEN env var (HIBOU_API_TOKEN accepted as an alias); skipped
# with a warning when neither is available.
export HIBOU_SERVER="${HIBOU_SERVER:-https://dogfood.hibouhq.com}"
export HIBOU_ORG="${HIBOU_ORG:-github/hibouhq}"
HIBOU_REPO_SLUG="${HIBOU_REPO_SLUG:-hibou}"
HIBOU_CLIENT_SLUG="${HIBOU_CLIENT_SLUG:-internal}"
HIBOU_ENVIRONMENT="${HIBOU_ENVIRONMENT:-production}"
[ -n "${HIBOU_API_TOKEN:-}" ] && export HIBOU_TOKEN="${HIBOU_TOKEN:-$HIBOU_API_TOKEN}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VALUES="${ROOT}/infra/dogfood/values-dogfood.yaml"
REMEDIATION_VALUES="${HIBOU_DOGFOOD_REMEDIATION_VALUES:-}"
: "${KUBECONFIG:=${ROOT}/infra/scaleway/kubeconfig.yaml}"
export KUBECONFIG

VERSION=""
WAIT=1
DRY=0
SCRIPT_START="$(date +%s)"

while [ $# -gt 0 ]; do
  case "$1" in
    --no-wait)    WAIT=0; shift;;
    -n|--dry-run) DRY=1; shift;;
    -h|--help)    sed -n '2,18p' "$0" | sed 's/^#\{1,\} \{0,1\}//'; exit 0;;
    -*)           echo "unknown option: $1" >&2; exit 1;;
    *)            VERSION="$1"; shift;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }

TTY=0
[ -t 2 ] && TTY=1

fmt_dur() {
  local s=$1 sign=""
  if [ "$s" -lt 0 ]; then
    sign="-"
    s=$(( -s ))
  fi
  printf '%s%d:%02d' "$sign" $((s / 60)) $((s % 60))
}

# Status line on stderr: rewrites in place on a TTY, plain lines otherwise.
status_line() {
  if [ "$TTY" -eq 1 ]; then
    printf '\r\033[K%s' "$1" >&2
  else
    printf '%s\n' "$1" >&2
  fi
}

ci_baseline() { # $1 = current run id (excluded)
  local row
  BASE_SECS=""
  BASE_LABEL=""
  if [ -n "${HIBOU_CI_ETA_SECONDS:-}" ]; then
    BASE_SECS="$HIBOU_CI_ETA_SECONDS"
    BASE_LABEL="HIBOU_CI_ETA_SECONDS"
    return
  fi
  row="$(gh run list -R "$REPO" --workflow CI --event release --status success --limit 5 \
    --json databaseId,headBranch,createdAt,updatedAt --jq \
    "[.[] | select(.databaseId != $1)][0] // empty | [((.updatedAt|fromdateiso8601) - (.createdAt|fromdateiso8601) | tostring), .headBranch] | @tsv" \
    2>/dev/null </dev/null || true)"
  if [ -n "$row" ]; then
    IFS=$'\t' read -r BASE_SECS BASE_LABEL <<<"$row"
    return
  fi
  # No successful release on record: fall back to last green main push (no publish steps → underestimates).
  row="$(gh run list -R "$REPO" --workflow CI --branch main --event push --status success --limit 1 \
    --json createdAt,updatedAt --jq '.[0] // empty | (.updatedAt|fromdateiso8601) - (.createdAt|fromdateiso8601)' \
    2>/dev/null </dev/null || true)"
  if [ -n "$row" ]; then
    BASE_SECS="$row"
    BASE_LABEL="last green main push (approx)"
    return
  fi
  BASE_SECS=1500
  BASE_LABEL="default"
}

watch_run() {
  local id="$1"
  local poll="${HIBOU_CI_POLL_SECONDS:-15}"
  local warn_pct="${HIBOU_CI_SLOWER_WARN_PCT:-20}"
  local st="" concl="" created=0 updated=0 total=0 done_n=0 current="-" failed="-"
  local err_count=0 last_sig="" next_poll=0 now elapsed remaining left_txt
  local filled empty bar step_txt row dur delta pct dsign psign

  ci_baseline "$id"
  info "Watching run ${id} — baseline $(fmt_dur "$BASE_SECS") (${BASE_LABEL}) — https://github.com/${REPO}/actions/runs/${id}"

  while :; do
    now="$(date +%s)"
    if [ "$now" -ge "$next_poll" ]; then
      if row="$(gh run view "$id" -R "$REPO" --json status,conclusion,createdAt,updatedAt,jobs --jq '
        [.jobs[].steps[] | select(.name | startswith("Post ") | not)] as $s
        | [ .status,
            (.conclusion // "" | if . == "" then "-" else . end),
            (.createdAt|fromdateiso8601|floor|tostring),
            (.updatedAt|fromdateiso8601|floor|tostring),
            ($s|length|tostring),
            ([$s[] | select(.status=="completed")] | length | tostring),
            ([$s[] | select(.status=="in_progress") | .name] | join(", ") | if . == "" then "-" else . end),
            ([$s[] | select(.conclusion=="failure") | .name] | join(", ") | if . == "" then "-" else . end)
          ] | @tsv' 2>/dev/null </dev/null)"; then
        IFS=$'\t' read -r st concl created updated total done_n current failed <<<"$row"
        err_count=0
      else
        err_count=$(( err_count + 1 ))
        if [ "$err_count" -ge 5 ]; then
          [ "$TTY" -eq 1 ] && echo >&2
          die "failed to query CI run ${id} ${err_count} times in a row"
        fi
        status_line "gh error (${err_count}/5), retrying in ${poll}s..."
        sleep "$poll"
        continue
      fi
      next_poll=$(( now + poll ))
    fi

    if [ "$st" = "completed" ] && [ "$updated" -ge "$created" ]; then
      elapsed=$(( updated - created ))
    else
      elapsed=$(( now - created ))
    fi
    [ "$elapsed" -lt 0 ] && elapsed=0

    if [ "$failed" != "-" ]; then
      [ "$TTY" -eq 1 ] && echo >&2
      die "CI step failed: ${failed} (after $(fmt_dur "$elapsed")) — nothing will be published. Logs: gh run view ${id} -R ${REPO} --log-failed"
    fi

    if [ "$st" = "completed" ]; then
      [ "$TTY" -eq 1 ] && echo >&2
      if [ "$concl" = "success" ]; then
        dur=$(( updated - created ))
        [ "$dur" -lt 0 ] && dur="$elapsed"
        if [ "$BASE_LABEL" != "default" ] && [ "$BASE_SECS" -gt 0 ]; then
          delta=$(( dur - BASE_SECS ))
          pct=$(( delta * 100 / BASE_SECS ))
          dsign=""; [ "$delta" -ge 0 ] && dsign="+"
          psign=""; [ "$pct" -ge 0 ] && psign="+"
          info "CI passed in $(fmt_dur "$dur") (${dsign}$(fmt_dur "$delta"), ${psign}${pct}% vs ${BASE_LABEL} $(fmt_dur "$BASE_SECS"))"
          if [ "$pct" -ge "$warn_pct" ]; then
            echo "warn: release CI is ${pct}% slower than ${BASE_LABEL}" >&2
          fi
        else
          info "CI passed in $(fmt_dur "$dur")"
        fi
        return 0
      fi
      die "release CI finished with '${concl}' (after $(fmt_dur "$elapsed")) — nothing was published, see: gh run view ${id} -R ${REPO} --log-failed"
    fi

    local sig="${done_n}/${total}|${current}"
    if [ "$TTY" -eq 1 ] || [ "$sig" != "$last_sig" ]; then
      filled=0
      if [ "$total" -gt 0 ]; then
        filled=$(( done_n * 20 / total ))
        [ "$filled" -gt 20 ] && filled=20
      fi
      empty=$(( 20 - filled ))
      bar="$(printf '%*s' "$filled" '' | tr ' ' '#')$(printf '%*s' "$empty" '' | tr ' ' '.')"

      remaining=$(( BASE_SECS - elapsed ))
      if [ "$remaining" -ge 0 ]; then
        left_txt="~$(fmt_dur "$remaining") left"
      else
        left_txt="+$(fmt_dur "$((-remaining))") over baseline"
      fi

      step_txt="$current"
      if [ "$TTY" -eq 1 ] && [ "${#step_txt}" -gt 60 ]; then
        step_txt="${step_txt:0:57}..."
      fi
      status_line "[${bar}] ${done_n}/${total} steps · $(fmt_dur "$elapsed") elapsed · ${left_txt} · ${step_txt}"
      last_sig="$sig"
    fi

    if [ "$TTY" -eq 1 ]; then
      sleep 1
    else
      sleep "$poll"
    fi
  done
}

command -v gh >/dev/null || die "gh not found"
command -v helm >/dev/null || die "helm not found"
[ -f "$VALUES" ] || die "values file not found: $VALUES"
[ -z "$REMEDIATION_VALUES" ] || [ -f "$REMEDIATION_VALUES" ] \
  || die "remediation values file not found: $REMEDIATION_VALUES"

if [ -z "$VERSION" ]; then
  VERSION="$(gh release list -R "$REPO" -L 1 --json tagName --jq '.[0].tagName')"
  [ -n "$VERSION" ] || die "no releases found in $REPO"
  info "Newest release: $VERSION"
fi
VERSION="${VERSION#v}"
TAG="v${VERSION}"
IS_PREVIEW=0
case "$VERSION" in
  0.0.0-pr.*)
    IMAGE_TAG="pr-${VERSION#0.0.0-pr.}"
    IS_PREVIEW=1
    ;;
  0.0.0-sha-*)
    IMAGE_TAG="sha-${VERSION#0.0.0-sha-}"
    IS_PREVIEW=1
    ;;
  0.0.0-main)
    IMAGE_TAG="main"
    IS_PREVIEW=1
    ;;
  *)
    IMAGE_TAG="$VERSION"
    ;;
esac

if [ "$WAIT" -eq 1 ]; then
  # The release-triggered run reports the tag as its head branch.
  info "Looking for the CI run for $TAG"
  RUN_ID=""
  for _ in $(seq 1 30); do
    RUN_ID="$(gh run list -R "$REPO" --event release --limit 20 \
      --json databaseId,headBranch \
      --jq "[.[] | select(.headBranch == \"${TAG}\")] | .[0].databaseId // empty")"
    [ -n "$RUN_ID" ] && break
    sleep 10
  done
  [ -n "$RUN_ID" ] || die "no release run found for $TAG (was the release published?)"

  watch_run "$RUN_ID"

  # CI green is not the same as the registry serving the new tag.
  info "Waiting for chart ${VERSION} in GHCR (up to 5m)"
  for i in $(seq 1 30); do
    # Keep the last helm error: "not found" and "unauthorized" need different
    # fixes, and swallowing it made every failure look like a hang.
    if CHART_ERR="$(helm show chart "$CHART" --version "$VERSION" 2>&1 >/dev/null)"; then
      break
    fi
    if [ "$i" -eq 30 ]; then
      [ "$TTY" -eq 1 ] && echo >&2
      echo "helm: ${CHART_ERR}" >&2
      die "chart ${VERSION} never appeared (if unauthorized: helm registry login ghcr.io)"
    fi
    status_line "Waiting for chart ${VERSION} in GHCR — attempt ${i}/30, ~$(fmt_dur $(( (30 - i) * 10 ))) left"
    sleep 10
  done
  [ "$TTY" -eq 1 ] && echo >&2
fi

kubectl version --request-timeout=5s >/dev/null 2>&1 \
  || die "cluster unreachable (KUBECONFIG=${KUBECONFIG})"

if [ -z "$REMEDIATION_VALUES" ]; then
  MANAGED_ENABLED="$(kubectl get configmap hibou -n "$NAMESPACE" --ignore-not-found \
    -o 'jsonpath={.data.HIBOU_REMEDIATION_ENABLED}')" \
    || die "could not read the current managed remediation setting"
  [ "$MANAGED_ENABLED" != "true" ] \
    || die "deployment would disable managed remediation; set HIBOU_DOGFOOD_REMEDIATION_VALUES to its values file"
fi

HELM_ARGS=(
  upgrade --install hibou "$CHART"
  --version "$VERSION"
  --namespace "$NAMESPACE"
  --values "$VALUES"
)
[ -z "$REMEDIATION_VALUES" ] || HELM_ARGS+=(--values "$REMEDIATION_VALUES")
HELM_ARGS+=(
  --set-string "hibou.image.tag=${IMAGE_TAG}"
  # Not in values-dogfood.yaml; drop these and the image reverts on charts
  # published before the default was fixed. Keep the tag in the digest-pinned
  # form of chart/hibou/values.yaml (seaweedfs.image.tag), or the pin is lost.
  --set seaweedfs.image.repository=chrislusf/seaweedfs
  --set-string "seaweedfs.image.tag=4.34@sha256:6620371e8af8282056685c652d4637265698c9e2c2d59f9594e6ac333ad6c634"
  --wait --timeout 6m
)

if [ "$DRY" -eq 1 ]; then
  info "dry run"
  printf 'helm'; printf ' %q' "${HELM_ARGS[@]}"; echo
  exit 0
fi

# Pods of this release created since DEPLOY_START that cannot start, as
# "name<TAB>reason" lines. A crash loop or image pull backoff never heals
# within the helm --wait timeout, so there is no point waiting for it.
failing_pods() {
  kubectl get pods -n "$NAMESPACE" -l app.kubernetes.io/instance=hibou -o \
    'jsonpath={range .items[*]}{.metadata.name}{"\t"}{.metadata.creationTimestamp}{"\t"}{range .status.initContainerStatuses[*]}{.state.waiting.reason}{" "}{end}{range .status.containerStatuses[*]}{.state.waiting.reason}{" "}{end}{"\n"}{end}' \
    2>/dev/null | awk -F'\t' -v since="$DEPLOY_START" '
      $2 >= since && match($3, /CrashLoopBackOff|ImagePullBackOff|InvalidImageName|CreateContainerConfigError|CreateContainerError|RunContainerError/) {
        print $1 "\t" substr($3, RSTART, RLENGTH)
      }'
}

explain_pod() {
  local pod="$1" reason="$2"
  echo >&2
  echo "---- pod ${pod}: ${reason}" >&2
  # The previous container's output holds the startup error of a crash loop;
  # right after a restart it can be missing, so fall back to the current one.
  local logs
  logs="$(kubectl logs -n "$NAMESPACE" "$pod" --all-containers --previous --tail=30 2>/dev/null)" || logs=""
  [ -n "$logs" ] || logs="$(kubectl logs -n "$NAMESPACE" "$pod" --all-containers --tail=30 2>/dev/null)" || logs=""
  echo "${logs:-(no container output)}" >&2
  kubectl get events -n "$NAMESPACE" --field-selector "involvedObject.name=${pod},type=Warning" \
    --sort-by=.lastTimestamp 2>/dev/null | tail -n 5 >&2 || true
  case "$pod" in
    *workload-controller*)
      echo "hint: the workload controller validates the managed remediation settings at startup;" >&2
      echo "      fix ${REMEDIATION_VALUES:-the remediation values file} and deploy again." >&2
      ;;
  esac
}

explain_failure() {
  local found=0 pod reason
  while IFS=$'\t' read -r pod reason; do
    [ -n "$pod" ] || continue
    found=1
    explain_pod "$pod" "$reason"
  done < <(failing_pods)
  if [ "$found" -eq 0 ]; then
    echo >&2
    echo "---- pods of this release that are not ready" >&2
    kubectl get pods -n "$NAMESPACE" -l app.kubernetes.io/instance=hibou 2>/dev/null \
      | awk 'NR == 1 || ($3 != "Running" && $3 != "Completed") || $2 ~ /^0\//' >&2 || true
    echo "---- recent warning events" >&2
    kubectl get events -n "$NAMESPACE" --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null \
      | tail -n 10 >&2 || true
  fi
  echo >&2
  echo "Release status: $(helm status hibou -n "$NAMESPACE" -o json 2>/dev/null \
    | sed -n 's/.*"status":"\([a-z-]*\)".*/\1/p' | head -n 1)" >&2
  echo "To restore the previous revision: helm history hibou -n ${NAMESPACE}" >&2
  echo "                                   helm rollback hibou <revision> -n ${NAMESPACE} --wait" >&2
}

info "Deploying ${VERSION}"
info "helm upgrade (waits up to 6m for rollout)"
DEPLOY_START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
helm "${HELM_ARGS[@]}" &
HELM_PID=$!
ABORTED=""
while kill -0 "$HELM_PID" 2>/dev/null; do
  sleep 10
  ABORTED="$(failing_pods | head -n 1)" || ABORTED=""
  if [ -n "$ABORTED" ]; then
    echo >&2
    echo "error: pod ${ABORTED%%$'\t'*} is in ${ABORTED#*$'\t'}; cancelling the helm upgrade" >&2
    # On SIGTERM helm cancels its wait and marks the release failed rather
    # than leaving it pending-upgrade, so the next deploy is not blocked.
    # (SIGINT is ignored by background jobs of a non-interactive shell.)
    kill -TERM "$HELM_PID" 2>/dev/null || true
    break
  fi
done
HELM_STATUS=0
wait "$HELM_PID" || HELM_STATUS=$?
if [ -n "$ABORTED" ] || [ "$HELM_STATUS" -ne 0 ]; then
  explain_failure
  die "deployment of ${VERSION} failed"
fi

info "Verifying"
kubectl rollout status "deploy/hibou" -n "$NAMESPACE" --timeout=180s
kubectl get deploy hibou -n "$NAMESPACE" -o jsonpath='{.spec.template.spec.containers[*].image}{"\n"}'
code="$(curl -sS -o /dev/null -w '%{http_code}' https://dogfood.hibouhq.com/ || true)"
echo "https://dogfood.hibouhq.com -> ${code}"
[ "$code" = "200" ] || die "site returned ${code}"

# Record the deployment in Hibou (assign the release to the dogfood client).
# Best-effort: the rollout already succeeded, so failures warn and never fail
# the deploy. The release row is derived from the tag's snapshot, which may
# still be finishing artifact processing — hence the retry loop.
# Resolve a hibou CLI built or installed locally. It runs on the operator
# workstation next to the kubeconfig and gh credentials, so it is never
# downloaded from the Hibou server (a compromised server would otherwise get
# code execution here). Order: $HIBOU_CLI_BIN, a hibou on PATH, else a build
# from this checkout. Sets HIBOU_CLI (command array); returns non-zero when
# no CLI can be had.
ensure_hibou_cli() {
  local out
  if [ -n "${HIBOU_CLI_BIN:-}" ]; then
    [ -x "${HIBOU_CLI_BIN}" ] || { echo "warn: HIBOU_CLI_BIN=${HIBOU_CLI_BIN} is not executable" >&2; return 1; }
    HIBOU_CLI=("${HIBOU_CLI_BIN}")
    return 0
  fi
  if command -v hibou >/dev/null; then
    HIBOU_CLI=("$(command -v hibou)")
    return 0
  fi
  if command -v go >/dev/null; then
    out="$(mktemp -d)/hibou"
    info "Building hibou CLI from ${ROOT}"
    if (cd "$ROOT" && go build -o "$out" .); then
      HIBOU_CLI=("$out")
      return 0
    fi
    echo "warn: go build of the hibou CLI failed" >&2
    return 1
  fi
  echo "warn: no hibou on PATH, no HIBOU_CLI_BIN, no go toolchain" >&2
  return 1
}

record_deployment() {
  if ! ensure_hibou_cli; then
    echo "warn: no usable hibou CLI — deployment not recorded" >&2
    return 0
  fi
  local hibou_cli=("${HIBOU_CLI[@]}")

  info "Recording deployment of ${TAG} in Hibou (${HIBOU_CLIENT_SLUG}/${HIBOU_ENVIRONMENT})"
  local output
  for i in $(seq 1 10); do
    if output="$("${hibou_cli[@]}" release deploy \
      --repo "$HIBOU_REPO_SLUG" \
      --version "$TAG" \
      --client "$HIBOU_CLIENT_SLUG" \
      --env "$HIBOU_ENVIRONMENT" \
      --notes "deploy.sh by $(whoami)@$(hostname)" 2>&1)"; then
      info "$output"
      return 0
    fi
    # The release is derived from the tag's snapshot; keep waiting while the
    # server has not materialized it yet. Anything else is a real failure.
    case "$output" in
      *"not found"*)
        [ "$i" -eq 10 ] && break
        sleep 15
        ;;
      *)
        break
        ;;
    esac
  done
  echo "warn: deployment not recorded: ${output}" >&2
}
if [ "$IS_PREVIEW" -eq 0 ]; then
  record_deployment
else
  info "Skipping release deployment recording for preview ${VERSION}"
fi

info "Done: ${VERSION} (total $(fmt_dur $(( $(date +%s) - SCRIPT_START ))))"

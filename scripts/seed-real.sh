#!/usr/bin/env bash
set -euo pipefail

FORGEJO_URL="${FORGEJO_URL:-http://localhost:3030}"
HIBOU_URL="${HIBOU_URL:-http://localhost:8585}"
FORGEJO_ADMIN_USER="${FORGEJO_ADMIN_USER:-hibou-admin}"
FORGEJO_ADMIN_PASS="${FORGEJO_ADMIN_PASS:-hibou-admin}"
FORGEJO_OWNER="${FORGEJO_OWNER:-$FORGEJO_ADMIN_USER}"
TMPDIR_BASE=""

FORGEJO_TOKEN=""
API_KEY=""
API_KEY_ID=""
HIBOU_PID=""
COOKIE_JAR=""
SKIP_UPLOADS=""
K9S_RELEASES=("v0.50.14" "v0.50.15" "v0.50.16" "v0.50.17" "v0.50.18")
UPLOADED_REFS=()

cleanup() {
  local exit_code=$?

  if [[ -n "$API_KEY_ID" ]] && [[ -n "$HIBOU_PID" ]] && kill -0 "$HIBOU_PID" 2>/dev/null; then
    curl -sf -b "$COOKIE_JAR" \
      -X DELETE "$HIBOU_URL/api/v1/users/me/api-keys/$API_KEY_ID" >/dev/null 2>&1 || true
  fi

  if [[ -n "$HIBOU_PID" ]]; then
    kill "$HIBOU_PID" 2>/dev/null || true
    wait "$HIBOU_PID" 2>/dev/null || true
  fi

  if [[ -n "$FORGEJO_TOKEN" ]]; then
    curl -sf "$FORGEJO_URL/api/v1/users/$FORGEJO_ADMIN_USER/tokens/seed-real" \
      -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" \
      -X DELETE >/dev/null 2>&1 || true
  fi

  if [[ -n "$TMPDIR_BASE" ]]; then
    rm -rf "$TMPDIR_BASE"
  fi
  exit "$exit_code"
}

wait_for_forgejo() {
  echo "==> Waiting for Forgejo to be ready..."
  for _ in $(seq 1 30); do
    if curl -fsSo /dev/null "$FORGEJO_URL/api/v1/version" 2>/dev/null; then
      echo "    Forgejo is ready at $FORGEJO_URL"
      return
    fi
    sleep 2
  done

  echo "ERROR: Forgejo did not become ready in time" >&2
  exit 1
}

wait_for_hibou() {
  echo "==> Waiting for Hibou to be ready..."
  for _ in $(seq 1 30); do
    if curl -fsSo /dev/null "$HIBOU_URL/api/v1/health" 2>/dev/null; then
      echo "    Hibou is ready at $HIBOU_URL"
      return
    fi
    sleep 2
  done

  echo "ERROR: Hibou did not become ready in time" >&2
  exit 1
}

wait_for_snapshots_processed() {
  echo "==> Waiting for uploaded snapshots to finish processing..."

  local attempt
  for attempt in $(seq 1 30); do
    if (( ${#UPLOADED_REFS[@]} == 0 )); then
      return 0
    fi

    local unfinished_total=0
    local has_unknown="false"
    local entry=""
    for entry in "${UPLOADED_REFS[@]+"${UPLOADED_REFS[@]}"}"; do
      local entry_repo="${entry%%|*}"
      local ref_name="${entry#*|}"
      if [[ "$entry" != *"|"* ]]; then
        entry_repo="k9s"
      fi
      local encoded_ref=""
      encoded_ref=$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$ref_name" 2>/dev/null || echo "")

      if [[ -z "$encoded_ref" ]]; then
        has_unknown="true"
        continue
      fi

      local ref_pending_count=""
      ref_pending_count=$(curl -sf -b "$COOKIE_JAR" "$HIBOU_URL/api/v1/orgs/forgejo/devtools/repos/$entry_repo/snapshots?per_page=100&ref=$encoded_ref" 2>/dev/null | \
        python3 -c 'import json,sys; data=json.load(sys.stdin).get("data", []); print(sum(1 for snapshot in data if not snapshot.get("artifact_processing_finished_at")))' 2>/dev/null || echo "unknown")

      if [[ "$ref_pending_count" == "unknown" ]]; then
        has_unknown="true"
        continue
      fi

      unfinished_total=$((unfinished_total + ref_pending_count))
    done

    if [[ "$has_unknown" != "true" ]] && (( unfinished_total == 0 )); then
      return 0
    fi

    if [[ "$has_unknown" == "true" ]]; then
      echo "    waiting for snapshots to finish processing..."
    else
      echo "    waiting for $unfinished_total snapshot(s) to finish processing..."
    fi

    sleep 2
  done

  echo "WARNING: Timed out waiting for uploaded snapshots to finish processing" >&2
  return 0
}

generate_admin_token() {
  echo "==> Generating Forgejo admin token..."

  curl -sf "$FORGEJO_URL/api/v1/users/$FORGEJO_ADMIN_USER/tokens/seed-real" \
    -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" \
    -X DELETE >/dev/null 2>&1 || true

  local token_response
  token_response=$(curl -sf "$FORGEJO_URL/api/v1/users/$FORGEJO_ADMIN_USER/tokens" \
    -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" \
    -H "Content-Type: application/json" \
    -d '{"name":"seed-real","scopes":["all"]}')

  FORGEJO_TOKEN=$(printf '%s' "$token_response" | python3 -c 'import json,sys; data=json.load(sys.stdin); print(data.get("token") or data.get("sha1") or "")')
  if [[ -z "$FORGEJO_TOKEN" ]]; then
    echo "ERROR: Failed to get Forgejo admin token" >&2
    exit 1
  fi
}

mirror_k9s_repo() {
  local repo="k9s"
  local repo_url="$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/$repo"

  if curl -fsSo /dev/null -H "Authorization: token $FORGEJO_TOKEN" "$repo_url" 2>/dev/null; then
    echo "    k9s repo already exists in Forgejo"
    return
  fi

  echo "    Migrating derailed/k9s from GitHub via Forgejo API..."
  curl -sf "$FORGEJO_URL/api/v1/repos/migrate" \
    -H "Authorization: token $FORGEJO_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"clone_addr":"https://github.com/derailed/k9s.git","repo_name":"k9s","service":"github"}' \
    >/dev/null
  echo "    Migration complete"
}

download_release_sbom() {
  local tag=$1
  local output_file=$2
  local sbom_url="https://github.com/derailed/k9s/releases/download/${tag}/k9s_Linux_amd64.tar.gz.sbom.json"

  if ! curl -sfL -o "$output_file" "$sbom_url"; then
    echo "ERROR: Failed to download SBOM for $tag" >&2
    return 1
  fi
}

get_tag_commit_sha() {
  local repo=$1
  local tag=$2
  local attempt response sha

  for attempt in $(seq 1 5); do
    response=$(curl -sf \
      -H "Authorization: token $FORGEJO_TOKEN" \
      "$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/$repo/tags/$tag" 2>/dev/null || true)
    sha=$(printf '%s' "$response" | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("commit") or {}).get("sha") or "")' 2>/dev/null || true)
    if [[ -n "$sha" ]]; then
      printf '%s\n' "$sha"
      return 0
    fi
    sleep 1
  done

  echo "ERROR: Timed out resolving tag $tag SHA for $repo" >&2
  return 1
}

get_branch_commit_sha() {
  local repo=$1
  local branch=$2
  local attempt response sha

  for attempt in $(seq 1 5); do
    response=$(curl -sf \
      -H "Authorization: token $FORGEJO_TOKEN" \
      "$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/$repo/branches/$branch" 2>/dev/null || true)
    sha=$(printf '%s' "$response" | python3 -c 'import json,sys; print((json.load(sys.stdin).get("commit") or {}).get("id") or "")' 2>/dev/null || true)
    if [[ -n "$sha" ]]; then
      printf '%s\n' "$sha"
      return 0
    fi
    sleep 1
  done

  echo "ERROR: Timed out resolving branch $branch SHA for $repo" >&2
  return 1
}

upload_sbom() {
  local repo=$1
  local ref_name=$2
  local commit_sha=$3
  local sbom_file=$4
  local artifact_filename=${5:-k9s_Linux_amd64.tar.gz.sbom.json}

  local payload_file="$TMPDIR_BASE/${repo}-${ref_name//\//_}-sbom-payload.json"
  SBOM_FILE="$sbom_file" REPO="$repo" REF_NAME="$ref_name" COMMIT_SHA="$commit_sha" ARTIFACT_FILENAME="$artifact_filename" PAYLOAD_FILE="$payload_file" python3 - <<'PY'
import base64
import json
import os

with open(os.environ["SBOM_FILE"], "rb") as fh:
    content_b64 = base64.b64encode(fh.read()).decode()

payload = {
    "provider": "forgejo",
    "org": "devtools",
    "repo": os.environ["REPO"],
    "ref": os.environ["REF_NAME"],
    "commit_sha": os.environ["COMMIT_SHA"],
    "complete": True,
    "artifact": {
        "filename": os.environ["ARTIFACT_FILENAME"],
        "content_base64": content_b64,
    },
}

with open(os.environ["PAYLOAD_FILE"], "w", encoding="utf-8") as fh:
    json.dump(payload, fh)
PY

  curl -sf "$HIBOU_URL/api/v1/upload" \
    -H "Authorization: Bearer $API_KEY" \
    -H "Content-Type: application/json" \
    --data @"$payload_file" >/dev/null

  UPLOADED_REFS+=("$repo|$ref_name")
}

seed_hibou_data() {
  echo "==> Starting Hibou and seeding local data..."
  go build -o "$TMPDIR_BASE/hibou-server" .

  # Kill any stale Hibou process on our port
  local stale_pid
  stale_pid=$(lsof -ti :${HIBOU_URL##*:} 2>/dev/null || true)
  if [[ -n "$stale_pid" ]]; then
    echo "    Killing stale process on port ${HIBOU_URL##*:} (PID $stale_pid)"
    kill "$stale_pid" 2>/dev/null || true
    sleep 1
  fi

  env \
    HIBOU_DEVELOPMENT=true \
    HIBOU_ARTIFACT_PATH=tmp/artifacts \
    HIBOU_FORGE_0_TYPE= \
    HIBOU_FORGE_0_ID= \
    HIBOU_FORGE_0_URL= \
    HIBOU_FORGE_0_CLIENT_ID= \
    HIBOU_FORGE_0_CLIENT_SECRET= \
    HIBOU_FORGE_0_WEBHOOK_SECRET= \
    "$TMPDIR_BASE/hibou-server" serve >"$TMPDIR_BASE/hibou-seed-real.log" 2>&1 &
  HIBOU_PID=$!

  # Give the server a moment to crash if port is still busy
  sleep 1
  if ! kill -0 "$HIBOU_PID" 2>/dev/null; then
    echo "ERROR: Hibou failed to start. Log:" >&2
    tail -5 "$TMPDIR_BASE/hibou-seed-real.log" >&2
    exit 1
  fi

  wait_for_hibou

  echo "==> Running hibou seed command..."
  "$TMPDIR_BASE/hibou-server" seed >/dev/null

  # Fix provider for devtools org if seeded before the forgejo switch,
  # ensure k9s repo exists, fix default_branch, pre-create the Forgejo admin
  # user, and add all Forgejo users to orgs/teams so OAuth login sees them.
  local forgejo_admin_id forgejo_admin_user_sql
  forgejo_admin_id=$(curl -sf "$FORGEJO_URL/api/v1/user" \
    -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" | \
    python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
  forgejo_admin_user_sql="${FORGEJO_ADMIN_USER//\'/\'\'}"

  docker compose exec -T postgres psql -U hibou -d hibou -tAc "
    UPDATE organizations SET provider = 'forgejo' WHERE slug = 'devtools' AND provider != 'forgejo';
    INSERT INTO repositories (org_id, team_id, name, slug, provider, provider_id, default_branch, sync_state)
      SELECT o.id, t.id, 'k9s', 'k9s', 'forgejo', 'hibou-admin/k9s', 'master', 'synced'
      FROM organizations o
      JOIN teams t ON t.org_id = o.id AND t.slug = 'platform'
      WHERE o.slug = 'devtools'
        AND NOT EXISTS (SELECT 1 FROM repositories r WHERE r.org_id = o.id AND r.slug = 'k9s');
    UPDATE repositories SET default_branch = 'master'
      WHERE slug = 'k9s' AND default_branch = 'main'
        AND org_id = (SELECT id FROM organizations WHERE slug = 'devtools');
    -- Pre-create the Forgejo admin user so org membership works before first OAuth login
    INSERT INTO users (email, display_name, provider, provider_id)
      VALUES ('${forgejo_admin_user_sql}@hibou.local', '${forgejo_admin_user_sql}', 'forgejo', '$forgejo_admin_id')
      ON CONFLICT (provider, provider_id) DO NOTHING;
    -- Add all Forgejo users to every org as admin (for dev convenience)
    INSERT INTO org_members (org_id, user_id, role)
      SELECT o.id, u.id, 'admin'
      FROM organizations o
      CROSS JOIN users u
      WHERE u.provider = 'forgejo'
        AND NOT EXISTS (
          SELECT 1 FROM org_members om WHERE om.org_id = o.id AND om.user_id = u.id
        );
    -- Add all Forgejo users to every team as admin
    INSERT INTO team_members (team_id, user_id, role)
      SELECT t.id, u.id, 'admin'
      FROM teams t
      CROSS JOIN users u
      WHERE u.provider = 'forgejo'
        AND NOT EXISTS (
          SELECT 1 FROM team_members tm WHERE tm.team_id = t.id AND tm.user_id = u.id
        );
  " >/dev/null 2>&1 || true

  echo "==> Authenticating with Hibou dev login..."
  curl -sf -c "$COOKIE_JAR" -X POST "$HIBOU_URL/api/v1/auth/dev-login" >/dev/null

  local existing_count
  existing_count=$(curl -sf -b "$COOKIE_JAR" "$HIBOU_URL/api/v1/orgs/forgejo/devtools/repos/k9s/releases?per_page=1" 2>/dev/null | \
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d.get("data",[])))' 2>/dev/null || echo "0")
  if [[ "$existing_count" != "0" ]]; then
    echo "    Real data already seeded, skipping uploads."
    SKIP_UPLOADS="true"
  fi

  echo "==> Creating Hibou upload API key..."
  # Scoped tokens (ADR-020): a mint needs an org, a repo selection, at least one
  # capability, and a bounded expiry — the old {"scopes":["upload"]} string list
  # no longer parses. The seed's key is only ever sent to POST /api/v1/upload,
  # so uploads:write is its whole authority, and repos.mode=all because an
  # upload may enroll a repository that does not exist yet.
  local key_payload
  key_payload=$(python3 - <<'PY'
import datetime
import json

expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)

print(json.dumps({
    "name": "seed-real",
    "expires_at": expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
    "scopes": {
        "org": "devtools",
        "repos": {"mode": "all"},
        "permissions": {"uploads": "write"},
    },
}))
PY
)

  local key_response
  key_response=$(curl -s -b "$COOKIE_JAR" "$HIBOU_URL/api/v1/users/me/api-keys" \
    -H "Content-Type: application/json" \
    -d "$key_payload")
  API_KEY=$(printf '%s' "$key_response" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["key"])' 2>/dev/null || true)
  API_KEY_ID=$(printf '%s' "$key_response" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["api_key"]["id"])' 2>/dev/null || true)
  if [[ -z "$API_KEY" ]]; then
    echo "ERROR: failed to mint upload API key: $key_response" >&2
    exit 1
  fi
}

create_prs() {
  echo "==> Creating pull requests in Forgejo..."

  local branches=("deps/update-go-modules" "fix/resolve-cve-2024")
  local titles=("chore(deps): bump Go module dependencies" "fix: resolve CVE-2024 vulnerabilities")
  local bodies=(
    "Bumps several Go module dependencies to their latest versions.\n\n- Updated golang.org/x/net\n- Updated golang.org/x/crypto\n- Updated google.golang.org/grpc"
    "Resolves CVE-2024 vulnerabilities by removing affected packages.\n\n- Removed vulnerable dependency\n- Updated indirect dependencies"
  )

  local i
  for i in "${!branches[@]}"; do
    local branch="${branches[$i]}"
    local title="${titles[$i]}"
    local body="${bodies[$i]}"

    if curl -fsSo /dev/null -H "Authorization: token $FORGEJO_TOKEN" \
      "$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/k9s/branches/$branch" 2>/dev/null; then
      echo "    Branch $branch already exists, skipping"
      continue
    fi

    curl -sf "$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/k9s/branches" \
      -H "Authorization: token $FORGEJO_TOKEN" \
      -H "Content-Type: application/json" \
      -d "{\"new_branch_name\":\"$branch\",\"old_branch_name\":\"master\"}" >/dev/null

    local pr_payload
    pr_payload=$(BRANCH="$branch" TITLE="$title" BODY="$body" python3 - <<'PYEOF'
import json
import os

print(json.dumps({
    "title": os.environ["TITLE"],
    "body": os.environ["BODY"].encode("utf-8").decode("unicode_escape"),
    "head": os.environ["BRANCH"],
    "base": "master",
}))
PYEOF
)

    local pr_response
    pr_response=$(curl -sf "$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/k9s/pulls" \
      -H "Authorization: token $FORGEJO_TOKEN" \
      -H "Content-Type: application/json" \
      -d "$pr_payload")

    local pr_number
    pr_number=$(printf '%s' "$pr_response" | python3 -c 'import json,sys; print(json.load(sys.stdin)["number"])')
    echo "    Created PR #$pr_number: $title"
  done
}

upload_pr_sboms() {
  echo "==> Uploading real release SBOMs for pull requests..."

  local prs
  prs=$(curl -sf \
    -H "Authorization: token $FORGEJO_TOKEN" \
    "$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/k9s/pulls?state=open&limit=10")

  local pr_count
  pr_count=$(printf '%s' "$prs" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
  if (( pr_count == 0 )); then
    echo "    No open PRs found"
    return
  fi

  local idx
  for idx in $(seq 0 $((pr_count - 1))); do
    local pr_number pr_head_branch pr_head_sha
    pr_number=$(printf '%s' "$prs" | python3 -c "import json,sys; print(json.load(sys.stdin)[$idx]['number'])")
    pr_head_branch=$(printf '%s' "$prs" | python3 -c "import json,sys; head=json.load(sys.stdin)[$idx]['head']; print(head.get('label') or head.get('ref') or '')")
    pr_head_sha=$(printf '%s' "$prs" | python3 -c "import json,sys; print(json.load(sys.stdin)[$idx]['head']['sha'])")

    local release_tag
    if [[ "$pr_head_branch" == *"deps"* ]] || [[ "$pr_head_branch" == *"deps/"* ]]; then
      release_tag="${K9S_RELEASES[0]}"
    else
      release_tag="${K9S_RELEASES[2]}"
    fi

    local real_sbom="$TMPDIR_BASE/k9s-${release_tag}.sbom.json"
    if [[ ! -f "$real_sbom" ]]; then
      download_release_sbom "$release_tag" "$real_sbom"
    fi

    upload_sbom "k9s" "refs/pull/$pr_number/head" "$pr_head_sha" "$real_sbom"
    echo "    PR #$pr_number ($pr_head_branch): real SBOM $release_tag uploaded"
  done
}

forgejo_repo_git_url() {
  local repo=$1
  echo "${FORGEJO_URL%/}/$FORGEJO_OWNER/$repo.git"
}

forgejo_git_askpass() {
  local askpass="$TMPDIR_BASE/git-askpass.sh"
  cat > "$askpass" <<'ASK_EOF'
#!/usr/bin/env bash
case "$1" in
  *Username*) printf '%s\n' "$FORGEJO_ADMIN_USER" ;;
  *Password*) printf '%s\n' "$FORGEJO_TOKEN" ;;
esac
ASK_EOF
  chmod 0700 "$askpass"
  echo "$askpass"
}

ensure_forgejo_repo() {
  local repo=$1
  local default_branch=${2:-main}
  local repo_url="$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/$repo"

  if curl -fsSo /dev/null -H "Authorization: token $FORGEJO_TOKEN" "$repo_url" 2>/dev/null; then
    echo "    $repo already exists in Forgejo"
    return
  fi

  echo "    Creating $FORGEJO_OWNER/$repo in Forgejo..."
  curl -sf "$FORGEJO_URL/api/v1/user/repos" \
    -H "Authorization: token $FORGEJO_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"name\":\"$repo\",\"auto_init\":false,\"default_branch\":\"$default_branch\",\"private\":false}" >/dev/null
}

enroll_repo_in_db() {
  local repo=$1
  local default_branch=${2:-main}
  local sql_stmt
  sql_stmt=$(REPO_SLUG="$repo" OWNER="$FORGEJO_OWNER" DEF_BRANCH="$default_branch" python3 - <<'PY'
import os

def q(s):
    return "'" + str(s).replace("'", "''") + "'"

repo = os.environ["REPO_SLUG"]
owner = os.environ["OWNER"]
branch = os.environ["DEF_BRANCH"]
print(f"""
INSERT INTO repositories (org_id, team_id, name, slug, provider, provider_id, default_branch, sync_state)
  SELECT o.id, t.id, {q(repo)}, {q(repo)}, 'forgejo', {q(owner + '/' + repo)}, {q(branch)}, 'synced'
  FROM organizations o
  JOIN teams t ON t.org_id = o.id AND t.slug = 'platform'
  WHERE o.slug = 'devtools'
    AND NOT EXISTS (SELECT 1 FROM repositories r WHERE r.org_id = o.id AND r.slug = {q(repo)});
""")
PY
)
  docker compose exec -T postgres psql -U hibou -d hibou -v ON_ERROR_STOP=1 -tAc "$sql_stmt" >/dev/null
}

bind_forgejo_repo_in_db() {
  local repo=$1
  local repo_json
  repo_json=$(curl -sf -H "Authorization: token $FORGEJO_TOKEN" \
    "$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/$repo" 2>/dev/null || true)
  if [[ -z "$repo_json" ]]; then
    return 0
  fi

  local sql_stmt
  sql_stmt=$(REPO_SLUG="$repo" REPO_JSON="$repo_json" python3 - <<'PY'
import json
import os

d = json.loads(os.environ["REPO_JSON"])
def q(s):
    return "'" + str(s).replace("'", "''") + "'"

repo_slug = os.environ["REPO_SLUG"]
repo_id = str(d.get("id") or "")
owner = d.get("owner") or {}
owner_id = str(owner.get("id") or "")
owner_login = str(owner.get("login") or "")
name = str(d.get("name") or repo_slug)
full_name = str(d.get("full_name") or f"{owner_login}/{name}")
default_branch = str(d.get("default_branch") or "main")
html_url = str(d.get("html_url") or "")
private_sql = "TRUE" if d.get("private") else "FALSE"

if not repo_id or not owner_id or not owner_login:
    raise SystemExit(0)

print(f"""
UPDATE organizations
SET forge_account_id = {q(owner_id)}, forge_account_login = {q(owner_login)}, updated_at = NOW()
WHERE slug = 'devtools' AND provider = 'forgejo';

INSERT INTO forge_repositories (
  provider, provider_repo_id, account_id, account_login, owner, name, full_name, provider_key, private, default_branch, html_url, archived
)
VALUES (
  'forgejo', {q(repo_id)}, {q(owner_id)}, {q(owner_login)}, {q(owner_login)}, {q(name)}, {q(full_name)}, {q(full_name)}, {private_sql}, {q(default_branch)}, {q(html_url)}, FALSE
)
ON CONFLICT (provider, provider_key) DO UPDATE SET
  provider_repo_id = EXCLUDED.provider_repo_id,
  account_id = EXCLUDED.account_id,
  account_login = EXCLUDED.account_login,
  owner = EXCLUDED.owner,
  name = EXCLUDED.name,
  full_name = EXCLUDED.full_name,
  private = EXCLUDED.private,
  default_branch = EXCLUDED.default_branch,
  html_url = EXCLUDED.html_url,
  archived = FALSE,
  removed_at = NULL,
  updated_at = NOW();

INSERT INTO forge_repository_bindings (repo_id, provider, account_id, repository_id)
SELECT r.id, 'forgejo', {q(owner_id)}, {q(repo_id)}
FROM repositories r
JOIN organizations o ON o.id = r.org_id
WHERE o.slug = 'devtools' AND r.slug = {q(repo_slug)}
ON CONFLICT (repo_id) DO UPDATE SET
  provider = EXCLUDED.provider,
  account_id = EXCLUDED.account_id,
  repository_id = EXCLUDED.repository_id;
""")
PY
)
  if [[ -n "$sql_stmt" ]]; then
    docker compose exec -T postgres psql -U hibou -d hibou -v ON_ERROR_STOP=1 -tAc "$sql_stmt" >/dev/null
  fi
}

enable_devtools_remediation_settings() {
  docker compose exec -T postgres psql -U hibou -d hibou -v ON_ERROR_STOP=1 -tAc "
    UPDATE organizations
    SET settings = COALESCE(settings, '{}'::jsonb) || '{
      \"managed_remediation_pr_consent\": true,
      \"managed_remediation_targets\": {
        \"allow_creation\": true,
        \"mappings\": [
          {\"id\": \"support-line\", \"tag_pattern\": \"v*\", \"target_template\": \"support/{major}.{minor}\"},
          {\"id\": \"release-line\", \"tag_pattern\": \"v*\", \"target_template\": \"release/{major}.{minor}\"}
        ]
      }
    }'::jsonb,
    updated_at = NOW()
    WHERE slug = 'devtools' AND provider = 'forgejo';
  " >/dev/null
}

seed_remediation_demo_repo() {
  local repo="remediation-demo"
  echo "==> Seeding $repo (npm + Maven + Python) in Forgejo and Hibou..."
  ensure_forgejo_repo "$repo" "main"

  if ! curl -fsSo /dev/null -H "Authorization: token $FORGEJO_TOKEN" \
    "$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/$repo/branches/main" 2>/dev/null; then
    local workdir="$TMPDIR_BASE/remediation-demo-src"
    rm -rf "$workdir"
    mkdir -p "$workdir/web" "$workdir/api" "$workdir/worker"

    cat > "$workdir/README.md" <<'EOF'
# Hibou Remediation Demo

Polyglot demo repository containing vulnerable dependencies for managed remediation across:
- **npm** (`web/package.json` + `web/package-lock.json`)
- **Maven** (`api/pom.xml`)
- **Python** (`worker/requirements.txt`)
EOF

    cat > "$workdir/web/package.json" <<'EOF'
{
  "name": "remediation-demo-web",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "axios": "^1.6.2",
    "lodash": "^4.17.20"
  }
}
EOF

    cat > "$workdir/web/package-lock.json" <<'EOF'
{
  "name": "remediation-demo-web",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "remediation-demo-web",
      "version": "1.0.0",
      "dependencies": {
        "axios": "^1.6.2",
        "lodash": "^4.17.20"
      }
    },
    "node_modules/axios": {
      "version": "1.6.2",
      "resolved": "https://registry.npmjs.org/axios/-/axios-1.6.2.tgz",
      "integrity": "sha512-1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef123456=="
    },
    "node_modules/lodash": {
      "version": "4.17.20",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
      "integrity": "sha512-fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321fedcba=="
    }
  }
}
EOF
    if command -v npm >/dev/null 2>&1; then
      if ! (
        cd "$workdir/web"
        cp package-lock.json package-lock.json.bak
        rm -f package-lock.json
        if npm install --package-lock-only --ignore-scripts --no-audit --no-fund axios@1.6.2 lodash@4.17.20 --save-exact >/dev/null 2>&1; then
          node -e '
            const fs=require("fs");
            const p=JSON.parse(fs.readFileSync("package.json","utf8"));
            p.dependencies={axios:"^1.6.2",lodash:"^4.17.20"};
            fs.writeFileSync("package.json",JSON.stringify(p,null,2)+"\n");
            const l=JSON.parse(fs.readFileSync("package-lock.json","utf8"));
            if(l.packages&&l.packages[""])l.packages[""].dependencies={axios:"^1.6.2",lodash:"^4.17.20"};
            fs.writeFileSync("package-lock.json",JSON.stringify(l,null,2)+"\n");
          '
          rm -f package-lock.json.bak
        else
          mv package-lock.json.bak package-lock.json
          exit 1
        fi
      ); then
        rm -f "$workdir/web/package-lock.json.bak"
        echo "    WARNING: npm install fallback used for $repo lockfile (offline mode)" >&2
      fi
    fi

    cat > "$workdir/api/pom.xml" <<'EOF'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>remediation-demo-api</artifactId>
  <version>1.0.0</version>
  <properties>
    <jackson.version>2.15.2</jackson.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-compress</artifactId>
      <version>1.24.0</version>
    </dependency>
  </dependencies>
</project>
EOF

    cat > "$workdir/worker/requirements.txt" <<'EOF'
urllib3==2.0.6
requests==2.31.0
EOF

    local repo_url askpass
    repo_url=$(forgejo_repo_git_url "$repo")
    askpass=$(forgejo_git_askpass)
    git -C "$workdir" init -q -b main
    git -C "$workdir" add .
    git -C "$workdir" -c user.name="Hibou Seed" -c user.email="seed@hibou.local" \
      commit -q -m "feat: seed polyglot remediation demo manifests"
    git -C "$workdir" tag -a v1.0.0 -m "v1.0.0"
    GIT_TERMINAL_PROMPT=0 GIT_ASKPASS="$askpass" FORGEJO_ADMIN_USER="$FORGEJO_ADMIN_USER" FORGEJO_TOKEN="$FORGEJO_TOKEN" \
      git -C "$workdir" push -q "$repo_url" refs/heads/main refs/tags/v1.0.0
    echo "    Pushed main + v1.0.0 to $FORGEJO_OWNER/$repo"
  fi

  enroll_repo_in_db "$repo" "main"
  bind_forgejo_repo_in_db "$repo"

  local existing_releases
  existing_releases=$(curl -sf -b "$COOKIE_JAR" "$HIBOU_URL/api/v1/orgs/forgejo/devtools/repos/$repo/releases?per_page=1" 2>/dev/null | \
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d.get("data",[])))' 2>/dev/null || echo "0")
  if [[ "$existing_releases" != "0" ]]; then
    echo "    $repo already has releases in Hibou, skipping SBOM upload"
    return
  fi

  local sbom_file="$TMPDIR_BASE/remediation-demo-sbom.cdx.json"
  SBOM_OUT="$sbom_file" python3 - <<'PY'
import json
import os
import uuid

components = [
    {"type": "library", "name": "axios", "version": "1.6.2", "purl": "pkg:npm/axios@1.6.2"},
    {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
    {"type": "library", "group": "com.fasterxml.jackson.core", "name": "jackson-databind", "version": "2.15.2", "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2"},
    {"type": "library", "group": "org.apache.commons", "name": "commons-compress", "version": "1.24.0", "purl": "pkg:maven/org.apache.commons/commons-compress@1.24.0"},
    {"type": "library", "name": "urllib3", "version": "2.0.6", "purl": "pkg:pypi/urllib3@2.0.6"},
    {"type": "library", "name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"},
]

doc = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "version": 1,
    "metadata": {
        "component": {"type": "application", "name": "remediation-demo", "version": "1.0.0"},
    },
    "components": [{**c, "bom-ref": c["purl"]} for c in components],
}

with open(os.environ["SBOM_OUT"], "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
PY

  local tag_sha branch_sha
  tag_sha=$(get_tag_commit_sha "$repo" "v1.0.0")
  branch_sha=$(get_branch_commit_sha "$repo" "main")
  upload_sbom "$repo" "refs/tags/v1.0.0" "$tag_sha" "$sbom_file" "remediation-demo-sbom.cdx.json"
  upload_sbom "$repo" "refs/heads/main" "$branch_sha" "$sbom_file" "remediation-demo-sbom.cdx.json"
  echo "    Uploaded SBOMs for $repo (v1.0.0 and main)"
}

seed_hibou_repo() {
  local repo="hibou"
  echo "==> Seeding $repo in Forgejo and Hibou..."
  ensure_forgejo_repo "$repo" "main"

  local repo_root
  repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

  if ! curl -fsSo /dev/null -H "Authorization: token $FORGEJO_TOKEN" \
    "$FORGEJO_URL/api/v1/repos/$FORGEJO_OWNER/$repo/branches/main" 2>/dev/null; then
    local repo_url askpass
    repo_url=$(forgejo_repo_git_url "$repo")
    askpass=$(forgejo_git_askpass)
    GIT_TERMINAL_PROMPT=0 GIT_ASKPASS="$askpass" FORGEJO_ADMIN_USER="$FORGEJO_ADMIN_USER" FORGEJO_TOKEN="$FORGEJO_TOKEN" \
      git -C "$repo_root" push -q "$repo_url" HEAD:refs/heads/main HEAD:refs/tags/v0.1.0-dev
    echo "    Pushed HEAD -> main + v0.1.0-dev in $FORGEJO_OWNER/$repo"
  fi

  enroll_repo_in_db "$repo" "main"
  bind_forgejo_repo_in_db "$repo"

  local existing_releases
  existing_releases=$(curl -sf -b "$COOKIE_JAR" "$HIBOU_URL/api/v1/orgs/forgejo/devtools/repos/$repo/releases?per_page=1" 2>/dev/null | \
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d.get("data",[])))' 2>/dev/null || echo "0")
  if [[ "$existing_releases" != "0" ]]; then
    echo "    $repo already has releases in Hibou, skipping SBOM upload"
    return
  fi

  local sbom_file="$TMPDIR_BASE/hibou-sbom.cdx.json"
  REPO_ROOT="$repo_root" SBOM_OUT="$sbom_file" python3 - <<'PY'
import json
import os
import re
import urllib.parse
import uuid

repo_root = os.environ["REPO_ROOT"]
components = []
seen = set()

def add_component(name, version, purl, group=None):
    if not purl or purl in seen:
        return
    seen.add(purl)
    item = {"type": "library", "name": name, "version": version, "purl": purl, "bom-ref": purl}
    if group:
        item["group"] = group
    components.append(item)

go_mod = os.path.join(repo_root, "go.mod")
if os.path.isfile(go_mod):
    with open(go_mod, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.split("//", 1)[0].strip()
            m = re.match(r"^([A-Za-z0-9._~/-]+)\s+(v[0-9]+\.[0-9]+\.[0-9]+[^\s]*)$", line)
            if m:
                mod, ver = m.group(1), m.group(2)
                if "/" in mod:
                    ns, pkg = mod.rsplit("/", 1)
                    purl = f"pkg:golang/{ns}/{pkg}@{ver}"
                else:
                    purl = f"pkg:golang/{mod}@{ver}"
                add_component(mod, ver, purl)
                if len(components) >= 60:
                    break

site_lock = os.path.join(repo_root, "site", "package-lock.json")
if os.path.isfile(site_lock):
    with open(site_lock, "r", encoding="utf-8") as fh:
        lock = json.load(fh)
    npm_added = 0
    for key, info in (lock.get("packages") or {}).items():
        if not key.startswith("node_modules/") or not isinstance(info, dict):
            continue
        ver = info.get("version")
        if not ver:
            continue
        pkg = key.split("node_modules/")[-1]
        if pkg.startswith("@") and "/" in pkg:
            scope, name = pkg.split("/", 1)
            purl = f"pkg:npm/{urllib.parse.quote(scope, safe='')}/{name}@{ver}"
        else:
            purl = f"pkg:npm/{pkg}@{ver}"
        add_component(pkg, ver, purl)
        npm_added += 1
        if npm_added >= 40:
            break

if not components:
    add_component("github.com/hibouhq/hibou", "v0.1.0-dev", "pkg:golang/github.com/hibouhq/hibou@v0.1.0-dev")

doc = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "version": 1,
    "metadata": {
        "component": {"type": "application", "name": "hibou", "version": "0.1.0-dev"},
    },
    "components": components,
}

with open(os.environ["SBOM_OUT"], "w", encoding="utf-8") as fh:
    json.dump(doc, fh)
PY

  local tag_sha branch_sha
  tag_sha=$(get_tag_commit_sha "$repo" "v0.1.0-dev")
  branch_sha=$(get_branch_commit_sha "$repo" "main")
  upload_sbom "$repo" "refs/tags/v0.1.0-dev" "$tag_sha" "$sbom_file" "hibou-sbom.cdx.json"
  upload_sbom "$repo" "refs/heads/main" "$branch_sha" "$sbom_file" "hibou-sbom.cdx.json"
  echo "    Uploaded SBOMs for $repo (v0.1.0-dev and main)"
}

main() {
  TMPDIR_BASE="$(mktemp -d)"
  COOKIE_JAR="$TMPDIR_BASE/cookies.txt"

  wait_for_forgejo
  generate_admin_token

  echo "==> Mirroring k9s repository to Forgejo..."
  mirror_k9s_repo

  seed_hibou_data

  if [[ "$SKIP_UPLOADS" != "true" ]]; then
    echo "==> Downloading and uploading k9s SBOMs..."
    local tag
    for tag in "${K9S_RELEASES[@]}"; do
      echo "    Processing $tag..."
      local sbom_file="$TMPDIR_BASE/k9s-${tag}.sbom.json"
      local commit_sha
      download_release_sbom "$tag" "$sbom_file"
      commit_sha=$(get_tag_commit_sha "k9s" "$tag")
      upload_sbom "k9s" "refs/tags/$tag" "$commit_sha" "$sbom_file"
    done

    echo "==> Uploading SBOM for master branch..."
    local master_sha
    master_sha=$(get_branch_commit_sha "k9s" "master")
    local latest_sbom="$TMPDIR_BASE/k9s-${K9S_RELEASES[${#K9S_RELEASES[@]}-1]}.sbom.json"
    upload_sbom "k9s" "refs/heads/master" "$master_sha" "$latest_sbom"
    echo "    master branch SBOM uploaded"
  fi

  create_prs
  upload_pr_sboms
  bind_forgejo_repo_in_db "k9s"
  enable_devtools_remediation_settings
  seed_remediation_demo_repo
  seed_hibou_repo
  wait_for_snapshots_processed

  echo "==> Real seed data complete."
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  trap cleanup EXIT
  main "$@"
fi

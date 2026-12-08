#!/usr/bin/env bash
# scripts/setup-dev.sh — Bootstrap local development environment.
# Creates the Forgejo admin user and OAuth2 application automatically.
set -euo pipefail

FORGEJO_URL="${FORGEJO_URL:-http://localhost:3030}"
FORGEJO_ADMIN_USER="${FORGEJO_ADMIN_USER:-hibou-admin}"
FORGEJO_ADMIN_PASS="${FORGEJO_ADMIN_PASS:-hibou-admin}"
FORGEJO_ADMIN_EMAIL="${FORGEJO_ADMIN_EMAIL:-admin@localhost}"
HIBOU_CALLBACK_URL="${HIBOU_CALLBACK_URL:-http://localhost:8585/api/v1/auth/callback?provider=forgejo}"
HIBOU_CALLBACK_URL_VITE="${HIBOU_CALLBACK_URL_VITE:-http://localhost:8586/api/v1/auth/callback?provider=forgejo}"
WEBHOOK_SECRET="${WEBHOOK_SECRET:-hibou-webhook-dev-secret}"
WEBHOOK_URL="${WEBHOOK_URL:-http://host.docker.internal:8585/api/v1/webhooks/forgejo}"

# When first startup, Forgejo will return an error page for the API endpoints until the initial setup is complete. During this time, we can detect that it's a fresh instance and trigger the setup flow automatically.
install_forgejo_if_needed() {
  local api_status app_url

  echo "==> Waiting for Forgejo HTTP server..."
  for i in $(seq 1 30); do
    if curl -sSo /dev/null "$FORGEJO_URL/" 2>/dev/null; then
      break
    fi
    sleep 2
  done

  if ! curl -sSo /dev/null "$FORGEJO_URL/" 2>/dev/null; then
    echo "ERROR: Forgejo HTTP server did not become reachable in time"
    exit 1
  fi

  api_status=$(curl -sS -o /dev/null -w "%{http_code}" "$FORGEJO_URL/api/v1/version" 2>/dev/null || true)
  if [ "$api_status" != "404" ]; then
    return
  fi

  echo "==> Forgejo in install mode. Bootstrapping fresh instance..."
  app_url="${FORGEJO_URL%/}/"

  curl -sS -o /dev/null -X POST "$FORGEJO_URL/" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data "db_type=sqlite3" \
    --data "db_path=/data/gitea/gitea.db" \
    --data "app_name=Forgejo" \
    --data "repo_root_path=/data/git/repositories" \
    --data "lfs_root_path=/data/git/lfs" \
    --data "run_user=git" \
    --data "domain=localhost" \
    --data "ssh_port=22" \
    --data "http_port=3000" \
    --data-urlencode "app_url=$app_url" \
    --data "log_root_path=/data/gitea/log" \
    --data "admin_name=$FORGEJO_ADMIN_USER" \
    --data "admin_passwd=$FORGEJO_ADMIN_PASS" \
    --data "admin_confirm_passwd=$FORGEJO_ADMIN_PASS" \
    --data "admin_email=$FORGEJO_ADMIN_EMAIL"

  sleep 5
}

wait_for_forgejo() {
  echo "==> Waiting for Forgejo to be ready..."
  for i in $(seq 1 30); do
    if curl -fsSo /dev/null "$FORGEJO_URL/api/v1/version" 2>/dev/null; then
      echo "    Forgejo is ready at $FORGEJO_URL"
      return
    fi
    sleep 2
  done
  echo "ERROR: Forgejo did not become ready in time"
  exit 1
}

create_admin_user() {
  echo "==> Creating Forgejo admin user '$FORGEJO_ADMIN_USER'..."
  docker compose exec -T -u git forgejo forgejo admin user create \
    --admin \
    --username "$FORGEJO_ADMIN_USER" \
    --password "$FORGEJO_ADMIN_PASS" \
    --email "$FORGEJO_ADMIN_EMAIL" \
    --must-change-password=false 2>/dev/null || echo "    (user already exists)"
}

generate_admin_token() {
  echo "==> Generating admin API token..."
  local token_response
  token_response=$(curl -sf "$FORGEJO_URL/api/v1/users/$FORGEJO_ADMIN_USER/tokens" \
    -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" \
    -H "Content-Type: application/json" \
    -d '{"name":"hibou-setup","scopes":["all"]}' 2>/dev/null || true)

  if [ -z "$token_response" ]; then
    curl -sf "$FORGEJO_URL/api/v1/users/$FORGEJO_ADMIN_USER/tokens/hibou-setup" \
      -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" \
      -X DELETE 2>/dev/null || true
    token_response=$(curl -sf "$FORGEJO_URL/api/v1/users/$FORGEJO_ADMIN_USER/tokens" \
      -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" \
      -H "Content-Type: application/json" \
      -d '{"name":"hibou-setup","scopes":["all"]}')
  fi

  ADMIN_TOKEN=$(echo "$token_response" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('token', d.get('sha1', '')))")
  if [ -z "$ADMIN_TOKEN" ]; then
    echo "ERROR: Failed to get admin token"
    exit 1
  fi
}

# The setup token above is deleted when this script exits. The server needs its
# own durable credential: Forgejo answers "token is required" to any API call
# that arrives without one, so commit statuses and PR comments are dropped
# silently without it. Recreated each run because Forgejo returns a token's
# secret only at creation.
generate_server_token() {
  echo "==> Generating Hibou server API token..."
  curl -sf "$FORGEJO_URL/api/v1/users/$FORGEJO_ADMIN_USER/tokens/hibou-server" \
    -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" \
    -X DELETE >/dev/null 2>&1 || true

  local response
  response=$(curl -sf "$FORGEJO_URL/api/v1/users/$FORGEJO_ADMIN_USER/tokens" \
    -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" \
    -H "Content-Type: application/json" \
    -d '{"name":"hibou-server","scopes":["write:repository","write:issue","read:user"]}')

  SERVER_TOKEN=$(echo "$response" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('sha1', d.get('token','')))")
  if [ -z "$SERVER_TOKEN" ]; then
    echo "ERROR: Failed to create Hibou server token: $response" >&2
    exit 1
  fi
}

create_oauth_app() {
  echo "==> Creating OAuth2 application 'hibou'..."
  local existing_app
  existing_app=$(curl -sf "$FORGEJO_URL/api/v1/user/applications/oauth2" \
    -H "Authorization: token $ADMIN_TOKEN" | grep -o '"name":"hibou"' || true)

  if [ -n "$existing_app" ]; then
    echo "    OAuth2 app 'hibou' already exists, fetching credentials..."
    APP_JSON=$(curl -sf "$FORGEJO_URL/api/v1/user/applications/oauth2" \
      -H "Authorization: token $ADMIN_TOKEN" | python3 -c "
import sys, json
apps = json.load(sys.stdin)
for app in apps:
    if app['name'] == 'hibou':
        print(json.dumps(app))
        break
")
    local app_id has_uris
    app_id=$(printf '%s' "$APP_JSON" | python3 -c "import sys,json; print(json.load(sys.stdin).get('id',''))")
    has_uris=$(printf '%s' "$APP_JSON" | CB1="$HIBOU_CALLBACK_URL" CB2="$HIBOU_CALLBACK_URL_VITE" python3 -c "import os,sys,json; uris=set(json.load(sys.stdin).get('redirect_uris') or []); print('1' if os.environ['CB1'] in uris and os.environ['CB2'] in uris else '0')")
    if [ "$has_uris" != "1" ] && [ -n "$app_id" ]; then
      echo "    Updating OAuth2 app 'hibou' redirect URIs..."
      APP_JSON=$(curl -sf -X PATCH "$FORGEJO_URL/api/v1/user/applications/oauth2/$app_id" \
        -H "Authorization: token $ADMIN_TOKEN" \
        -H "Content-Type: application/json" \
        -d "{
          \"name\": \"hibou\",
          \"confidential_client\": true,
          \"redirect_uris\": [\"$HIBOU_CALLBACK_URL\", \"$HIBOU_CALLBACK_URL_VITE\"]
        }")
    fi
  else
    APP_JSON=$(curl -sf "$FORGEJO_URL/api/v1/user/applications/oauth2" \
      -H "Authorization: token $ADMIN_TOKEN" \
      -H "Content-Type: application/json" \
      -d "{
        \"name\": \"hibou\",
        \"confidential_client\": true,
        \"redirect_uris\": [\"$HIBOU_CALLBACK_URL\", \"$HIBOU_CALLBACK_URL_VITE\"]
      }")
  fi
}

setup_webhooks() {
  echo "==> Configuring Forgejo webhooks..."

  local repos_json repo_lines
  repos_json=$(curl -sf "$FORGEJO_URL/api/v1/user/repos?limit=100" \
    -H "Authorization: token $ADMIN_TOKEN")
  repo_lines=$(printf '%s' "$repos_json" | python3 -c '
import json
import sys

for repo in json.load(sys.stdin):
    owner = (repo.get("owner") or {}).get("login") or ""
    name = repo.get("name") or ""
    if owner and name:
        print(f"{owner}\t{name}")
')

  if [ -z "$repo_lines" ]; then
    echo "    No repositories found for webhook setup"
    return
  fi

  while IFS=$'\t' read -r owner repo; do
    [ -n "$owner" ] || continue
    [ -n "$repo" ] || continue

    local hooks_json existing_hook
    hooks_json=$(curl -sf "$FORGEJO_URL/api/v1/repos/$owner/$repo/hooks?limit=100" \
      -H "Authorization: token $ADMIN_TOKEN")
    existing_hook=$(printf '%s' "$hooks_json" | TARGET_URL="$WEBHOOK_URL" python3 -c '
import json
import os
import sys

target_url = os.environ["TARGET_URL"]
for hook in json.load(sys.stdin):
    config = hook.get("config") or {}
    if config.get("url") == target_url:
        print("found")
        break
')

    if [ "$existing_hook" = "found" ]; then
      echo "    $owner/$repo: webhook already configured"
      continue
    fi

    curl -sf "$FORGEJO_URL/api/v1/repos/$owner/$repo/hooks" \
      -H "Authorization: token $ADMIN_TOKEN" \
      -H "Content-Type: application/json" \
      -d "{
        \"type\": \"forgejo\",
        \"active\": true,
        \"config\": {
          \"url\": \"$WEBHOOK_URL\",
          \"content_type\": \"json\",
          \"secret\": \"$WEBHOOK_SECRET\"
        },
        \"events\": [\"push\", \"pull_request\", \"create\", \"delete\"]
      }" >/dev/null
    echo "    $owner/$repo: webhook created"
  done <<< "$repo_lines"
}

print_credentials() {
  local client_id client_secret
  client_id=$(echo "$APP_JSON" | python3 -c "import sys,json; print(json.load(sys.stdin)['client_id'])")
  client_secret=$(echo "$APP_JSON" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('client_secret',''))")

  echo ""
  echo "==> Setup complete!"
  echo ""
  echo "Add the following to your .env file:"
  echo ""
  echo "  HIBOU_DEVELOPMENT=true"
  echo "  HIBOU_FORGE_0_TYPE=forgejo"
  echo "  HIBOU_FORGE_0_ID=forgejo"
  echo "  HIBOU_FORGE_0_URL=$FORGEJO_URL"
  echo "  HIBOU_FORGE_0_CLIENT_ID=$client_id"
  if [ -n "$client_secret" ]; then
    echo "  HIBOU_FORGE_0_CLIENT_SECRET=$client_secret"
  else
    echo "  HIBOU_FORGE_0_CLIENT_SECRET=(already set — kept from .env)"
  fi
  echo "  HIBOU_FORGE_0_WEBHOOK_SECRET=$WEBHOOK_SECRET"
  echo "  HIBOU_FORGE_0_TOKEN=$SERVER_TOKEN"
  echo ""
  echo "Forgejo admin login: $FORGEJO_URL"
  echo "  Username: $FORGEJO_ADMIN_USER"
  echo "  Password: $FORGEJO_ADMIN_PASS"
  echo "Webhook secret: $WEBHOOK_SECRET"
  echo ""

  if [ -f .env ]; then
    echo "==> Auto-updating .env..."
    grep -q "^HIBOU_DEVELOPMENT=" .env && sed -i "s|^HIBOU_DEVELOPMENT=.*|HIBOU_DEVELOPMENT=true|" .env
    grep -q "^HIBOU_FORGE_0_TYPE=" .env && sed -i "s|^HIBOU_FORGE_0_TYPE=.*|HIBOU_FORGE_0_TYPE=forgejo|" .env
    grep -q "^HIBOU_FORGE_0_ID=" .env && sed -i "s|^HIBOU_FORGE_0_ID=.*|HIBOU_FORGE_0_ID=forgejo|" .env
    grep -q "^HIBOU_FORGE_0_URL=" .env && sed -i "s|^HIBOU_FORGE_0_URL=.*|HIBOU_FORGE_0_URL=$FORGEJO_URL|" .env
    grep -q "^HIBOU_FORGE_0_CLIENT_ID=" .env && sed -i "s|^HIBOU_FORGE_0_CLIENT_ID=.*|HIBOU_FORGE_0_CLIENT_ID=$client_id|" .env
    # Only update client secret if we got a new one (Forgejo doesn't return it for existing apps)
    if [ -n "$client_secret" ] && [ "$client_secret" != "(already created — check .env)" ]; then
      grep -q "^HIBOU_FORGE_0_CLIENT_SECRET=" .env && sed -i "s|^HIBOU_FORGE_0_CLIENT_SECRET=.*|HIBOU_FORGE_0_CLIENT_SECRET=$client_secret|" .env
    fi
    grep -q "^HIBOU_FORGE_0_WEBHOOK_SECRET=" .env && sed -i "s|^HIBOU_FORGE_0_WEBHOOK_SECRET=.*|HIBOU_FORGE_0_WEBHOOK_SECRET=$WEBHOOK_SECRET|" .env
    if ! grep -q "^HIBOU_FORGE_0_WEBHOOK_SECRET=" .env; then
      echo "HIBOU_FORGE_0_WEBHOOK_SECRET=$WEBHOOK_SECRET" >> .env
    fi
    grep -q "^HIBOU_FORGE_0_TOKEN=" .env && sed -i "s|^HIBOU_FORGE_0_TOKEN=.*|HIBOU_FORGE_0_TOKEN=$SERVER_TOKEN|" .env
    if ! grep -q "^HIBOU_FORGE_0_TOKEN=" .env; then
      echo "HIBOU_FORGE_0_TOKEN=$SERVER_TOKEN" >> .env
    fi
    if ! grep -q "^HIBOU_DEVELOPMENT=" .env; then
      echo "HIBOU_DEVELOPMENT=true" >> .env
    fi
    echo "    .env updated."
  fi

  if ! grep -q "^HIBOU_FORGE_0_TYPE=" .env 2>/dev/null; then
    (
      umask 077
      cat >> .env <<FORGE_EOF

# Local Hibou development mode
HIBOU_DEVELOPMENT=true

# Forge: local Forgejo
HIBOU_FORGE_0_TYPE=forgejo
HIBOU_FORGE_0_ID=forgejo
HIBOU_FORGE_0_URL=$FORGEJO_URL
HIBOU_FORGE_0_CLIENT_ID=$client_id
HIBOU_FORGE_0_CLIENT_SECRET=$client_secret
HIBOU_FORGE_0_WEBHOOK_SECRET=$WEBHOOK_SECRET
HIBOU_FORGE_0_TOKEN=$SERVER_TOKEN
FORGE_EOF
      chmod 600 .env
    )
    echo "    Forge config appended to .env"
  else
    chmod 600 .env 2>/dev/null || true
    echo "    Forge config already in .env"
  fi
}

ensure_local_remediation_env() {
  local workspace_dir env_file
  workspace_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
  env_file="$workspace_dir/.env"
  if [ ! -f "$env_file" ]; then
    return
  fi
  if grep -q "^HIBOU_REMEDIATION_ENABLED=" "$env_file" 2>/dev/null; then
    echo "    Local remediation config already in .env"
    return
  fi
  if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
    echo "    node/npm not found; skipping local managed remediation auto-config in .env"
    return
  fi

  local node_path npm_path node_ver npm_ver profiles_json
  node_path=$(command -v node)
  npm_path=$(command -v npm)
  node_ver=$("$node_path" --version)
  npm_ver=$("$npm_path" --version)

  profiles_json=$(NODE_PATH_ENV="$node_path" NODE_VER_ENV="$node_ver" NPM_PATH_ENV="$npm_path" NPM_VER_ENV="$npm_ver" python3 - <<'PY'
import json
import os
import re

node_path = os.environ["NODE_PATH_ENV"]
node_ver = os.environ["NODE_VER_ENV"]
npm_path = os.environ["NPM_PATH_ENV"]
npm_ver = os.environ["NPM_VER_ENV"]

major_match = re.match(r"^v?([0-9]+)", node_ver)
npm_match = re.match(r"^([0-9]+)", npm_ver)
profile_id = f"node{major_match.group(1) if major_match else 'dev'}-npm{npm_match.group(1) if npm_match else 'dev'}"

dirs = []
for d in (os.path.dirname(node_path), os.path.dirname(npm_path), "/usr/local/bin", "/usr/bin", "/bin"):
    if d and d not in dirs:
        dirs.append(d)

print(json.dumps([{
    "id": profile_id,
    "image": "mirror.local/hibou-workload@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "npmPath": npm_path,
    "npmVersion": npm_ver,
    "nodePath": node_path,
    "nodeVersion": node_ver,
    "toolPath": ":".join(dirs),
}], separators=(",", ":")))
PY
)

  local profiles_json_escaped
  profiles_json_escaped="${profiles_json//\'/\'\\\'\'}"

  local registries_json_escaped
  registries_json_escaped="$(python3 -c 'import json,sys; print(json.dumps([{"id":"dev-npm","type":"npm","url":"https://127.0.0.1:18443","caFile":sys.argv[1]}], separators=(",", ":")))' "$workspace_dir/tmp/dev/remediation-tls/mirror-ca.pem")"
  registries_json_escaped="${registries_json_escaped//\'/\'\\\'\'}"

  (
    umask 077
    cat >> "$env_file" <<REM_EOF

# Local managed remediation (zero-mock subprocess runner + loopback npm mirror)
HIBOU_REMEDIATION_ENABLED=true
HIBOU_REMEDIATION_REGISTRIES='$registries_json_escaped'
HIBOU_REMEDIATION_PROFILES='$profiles_json_escaped'
HIBOU_REMEDIATION_MAINTENANCE_BRANCH_ALLOWLIST=release/*,support/*
HIBOU_WORKLOAD_RUNNER=local
HIBOU_REMEDIATION_DEV_MIRROR=true
REM_EOF
    chmod 600 "$env_file"
  )
  echo "    Local remediation config appended to .env"
}

cleanup_token() {
  curl -sf "$FORGEJO_URL/api/v1/users/$FORGEJO_ADMIN_USER/tokens/hibou-setup" \
    -u "$FORGEJO_ADMIN_USER:$FORGEJO_ADMIN_PASS" \
    -X DELETE 2>/dev/null || true
}

main() {
  install_forgejo_if_needed
  wait_for_forgejo
  create_admin_user
  generate_admin_token
  generate_server_token
  create_oauth_app
  setup_webhooks
  print_credentials
  ensure_local_remediation_env
  cleanup_token
}

main "$@"

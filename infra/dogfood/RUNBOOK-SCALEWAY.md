# Hibou Dogfood Runbook (Scaleway)

This runbook deploys Hibou v0.1.0 onto the single-node Scaleway k3s host in `infra/scaleway/`, then wires the `hibouhq/hibou` repository back into that deployment for dogfooding.

Set these shell variables first and reuse them through the runbook:

```bash
export HIBOU_VERSION=v0.1.0
export HIBOU_DOMAIN=hibou.example.com
export HIBOU_NAMESPACE=hibou
```

## Phase 1: Generate Release

1. Create the first release from `main`:

```bash
gh release create v0.1.0 --generate-notes --target main
```

2. What CI does automatically after the release is published:
   - Runs the main `CI` workflow because `.github/workflows/ci.yml` triggers on the `release` event with type `published`.
   - Builds and tests in the devcontainer.
   - Generates binaries under `dist/hibou-*`.
   - Updates the existing GitHub Release with those binaries.
   - Builds and pushes a multi-arch image to `ghcr.io/hibouhq/hibou:0.1.0`, `ghcr.io/hibouhq/hibou:0.1`, and `ghcr.io/hibouhq/hibou:sha-<short>`.
   - Publishes the Helm chart to `oci://ghcr.io/hibouhq/charts/hibou` with OCI annotations, tagged `0.1.0`.
   - Signs pushed image tags with `cosign`.
   - Generates image SBOM and Trivy scan output.

   Note: CI also publishes images on every push to `main` with `sha-<short>` tags and charts with `0.0.0-sha-<short>`.

3. Verify the release succeeded:

```bash
gh run list --workflow CI --limit 5
gh release view v0.1.0
docker manifest inspect ghcr.io/hibouhq/hibou:0.1.0 >/dev/null
```

Check that the GitHub Release contains the `dist/hibou-*` artifacts and the image tag exists in GHCR.

## Phase 2: Scaleway Account Setup

1. Create a Scaleway account at https://console.scaleway.com/.
2. Create an API key in IAM -> API Keys. You need:
   - Access Key (`SCW_ACCESS_KEY`)
   - Secret Key (`SCW_SECRET_KEY`)
   - Default Project ID (from Organization -> Settings)
3. Generate a dedicated SSH keypair if needed:

```bash
ssh-keygen -t ed25519 -C "hibou-dogfood" -f ~/.ssh/id_ed25519_hibou
```

4. Keep these ready:
   - Access Key
   - Secret Key
   - Project ID
   - SSH public key path, for example `~/.ssh/id_ed25519_hibou.pub`
   - Domain name that will point at the server

## Phase 3: Provision Server

1. Prepare Terraform variables:

```bash
cd "$(git rev-parse --show-toplevel)/infra/scaleway"
cp terraform.tfvars.example terraform.tfvars
```

2. Edit `terraform.tfvars` and fill at least:
   - `scw_access_key`
   - `scw_secret_key`
   - `scw_project_id`
   - `ssh_public_key_path`
   - `server_name`
   - `zone`
   - `ssh_allowed_ips`
   - `enable_k8s_api_access = true`

`enable_k8s_api_access = true` is the simplest option for remote `kubectl`. Restrict `ssh_allowed_ips` to your trusted source CIDRs before enabling it.

3. Provision the server:

```bash
make deploy
```

4. Fetch kubeconfig:

```bash
make kubeconfig
export KUBECONFIG=$PWD/kubeconfig.yaml
```

5. Verify the server and k3s:

```bash
terraform output -raw server_ip
kubectl get nodes -o wide
kubectl get pods -A
```

6. Point DNS at the server IP:
   - Create an `A` record for `$HIBOU_DOMAIN`
   - Set it to the `server_ip` Terraform output
   - Add DNS `CAA` records restricting certificate issuance to Let's Encrypt:
     - `0 issue "letsencrypt.org"`
     - `0 issuewild ";"` *(or `"letsencrypt.org"` for wildcard certificates)*
     - *(optional)* `0 iodef "mailto:security@example.com"`
   - Since your domain is on Scaleway, you can create the A and CAA records directly in the Scaleway DNS console.
   - Check scaleway DNS return the right IP `dig +short "$HIBOU_DOMAIN" @ns0.dom.scw.cloud`
   - Wait until `dig +short "$HIBOU_DOMAIN"` returns the server IP

## Phase 4: Deploy Hibou

1. Install cert-manager:

```bash
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.17.2/cert-manager.yaml
kubectl rollout status deploy/cert-manager -n cert-manager --timeout=180s
kubectl rollout status deploy/cert-manager-webhook -n cert-manager --timeout=180s
kubectl rollout status deploy/cert-manager-cainjector -n cert-manager --timeout=180s
```

2. Apply the ClusterIssuer after replacing the hostname placeholder email:

```bash
sed "s/HIBOU_DOMAIN/${HIBOU_DOMAIN}/g" "$(git rev-parse --show-toplevel)/infra/dogfood/cluster-issuer.yaml" | kubectl apply -f -
kubectl get clusterissuer letsencrypt-prod
```

3. Create namespace and secrets:

```bash
kubectl create namespace "$HIBOU_NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -

export HIBOU_SESSION_SECRET="$(openssl rand -hex 32)"

kubectl create secret generic hibou-session \
  -n "$HIBOU_NAMESPACE" \
  --from-literal=HIBOU_SESSION_SECRET="$HIBOU_SESSION_SECRET" \
  --dry-run=client -o yaml | kubectl apply -f -

export HIBOU_DB_PASSWORD="$(openssl rand -hex 24)"

kubectl create secret generic hibou-db-url \
   -n "$HIBOU_NAMESPACE" \
   --from-literal=password="$HIBOU_DB_PASSWORD" \
   --from-literal=url="postgres://hibou:${HIBOU_DB_PASSWORD}@hibou-postgresql:5432/hibou?sslmode=disable" \
   --dry-run=client -o yaml | kubectl apply -f -
```

4. Install or upgrade Hibou:

```bash
sed "s/HIBOU_DOMAIN/${HIBOU_DOMAIN}/g" "$(git rev-parse --show-toplevel)/infra/dogfood/values-dogfood.yaml" > /tmp/hibou-values-dogfood.yaml

helm upgrade --install hibou "$(git rev-parse --show-toplevel)/chart/hibou" \
  -n "$HIBOU_NAMESPACE" \
   -f /tmp/hibou-values-dogfood.yaml
```

Dogfood expects a pre-created `hibou-db-url` Secret with both `url` and `password` keys. Helm uses that secret for the application database URL and, when bundled PostgreSQL is enabled, the PostgreSQL StatefulSet also reads `POSTGRES_PASSWORD` from the same secret. That keeps the password out of Git while still letting Argo CD render from `infra/dogfood/values-dogfood.yaml` after bootstrap.

5. Verify workloads:

```bash
kubectl get pods -n "$HIBOU_NAMESPACE"
kubectl get svc,ingress -n "$HIBOU_NAMESPACE"
kubectl rollout status deploy/hibou -n "$HIBOU_NAMESPACE" --timeout=180s
kubectl rollout status statefulset/hibou-postgresql -n "$HIBOU_NAMESPACE" --timeout=180s
```

6. Verify TLS:

```bash
kubectl get certificate -n "$HIBOU_NAMESPACE"
kubectl describe certificate hibou-tls -n "$HIBOU_NAMESPACE"
curl -I "https://${HIBOU_DOMAIN}"
```

## Phase 4.5: Recommended Argo CD Control Loop

After the first bootstrap, prefer Argo CD for ongoing dogfood deploys from `main`.

Recommended control loop:

- Argo CD tracks Git `main` from `https://github.com/hibouhq/hibou.git` for `chart/hibou` and `infra/dogfood/values-dogfood.yaml`. Template changes, chart dependency changes, and committed dogfood values changes reconcile from Git.
- Argo CD Image Updater tracks `ghcr.io/hibouhq/hibou`, selects the newest allowed `sha-<short>` tag built from `main`, and writes that tag back to the Argo CD `Application` object with an Argo CD parameter override.
- Keep Git as the source of truth for chart/templates and baseline dogfood values on `main`. In this setup, `infra/dogfood/values-dogfood.yaml` is not mutated automatically when the running image tag changes.
- OCI charts in `oci://ghcr.io/hibouhq/charts/hibou` remain appropriate for immutable releases such as `v0.1.0`, but they should not be the primary dogfood source for `main` because dogfood needs the mutable branch chart/templates.

Example `Application`:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
   name: hibou-dogfood
   namespace: argocd
   annotations:
      argocd-image-updater.argoproj.io/image-list: hibou=ghcr.io/hibouhq/hibou
      argocd-image-updater.argoproj.io/write-back-method: argocd
      argocd-image-updater.argoproj.io/hibou.allow-tags: regexp:^sha-[0-9a-f]{7}$
      argocd-image-updater.argoproj.io/hibou.update-strategy: newest-build
      argocd-image-updater.argoproj.io/hibou.helm.image-tag: hibou.image.tag
spec:
   project: default
   source:
      repoURL: https://github.com/hibouhq/hibou.git
      targetRevision: main
      path: chart/hibou
      helm:
         valueFiles:
            - ../../infra/dogfood/values-dogfood.yaml
   destination:
      server: https://kubernetes.default.svc
      namespace: hibou
   syncPolicy:
      automated:
         prune: true
         selfHeal: true
      syncOptions:
         - CreateNamespace=true
```

   With `argocd-image-updater.argoproj.io/write-back-method: argocd`, Image Updater patches the live `Application` resource instead of committing a new `hibou.image.tag` into `infra/dogfood/values-dogfood.yaml` on `main`.

This removes the old Argo CD password-injection blocker without committing the password: bootstrap creates `hibou-db-url` once, then Argo CD can render and sync from Git plus that pre-created secret. Dogfood is intended to run with persistent PostgreSQL storage enabled; durability still depends on the selected Kubernetes `StorageClass`.

Important: set `postgresql.persistence.storageClass` and `seaweedfs.storage.storageClass` in `infra/dogfood/values-dogfood.yaml` to a retained CSI/block-backed class for the cluster instead of relying on the default local-path storage. If those values stay empty, a single-node rebuild can still wipe both the database and stored artifacts.

## Phase 4.6: Enable Managed Remediation (ADR-056)

Managed remediation is disabled by default until the cluster runtime, broker
PKI, and digest-pinned workload image are in place:

1. **Qualify the cluster runtime:** verify k3s is Kubernetes 1.33+ and
   install/qualify a sandbox `RuntimeClass`. Dogfood uses gVisor (RuntimeClass
   `gvisor`, handler `runsc`, configured in the containerd `config-v3.toml.tmpl`)
   with `workload.isolation.mode: gvisor`. runsc cannot yet start
   `hostUsers: false` pods
   ([gvisor/gvisor#13303](https://github.com/gvisor/gvisor/issues/13303)), so
   that mode runs jobs with `hostUsers: true`. Switch back to `userNamespace`
   once a runsc release passes the `hostUsers: false` qualification. Back up
   the database, artifact volumes, and k3s datastore before upgrading the
   single-node host; qualify admission, filesystem, and network-policy
   enforcement on the actual cluster before setting `runtimeValidated: true`.
   The Scaleway `k3s_version` default still pins 1.31.4. Update the IaC pin
   after qualification and review the plan carefully: changing cloud-init may
   replace the stateful server.
2. **Provision the internal broker PKI (ECDSA P-384):**

```bash
kubectl apply -f "$(git rev-parse --show-toplevel)/infra/dogfood/workload-broker-tls.yaml"
kubectl wait --for=condition=Ready certificate/hibou-workload-tls -n "$HIBOU_NAMESPACE" --timeout=120s
kubectl get secret hibou-workload-ca -n "$HIBOU_NAMESPACE" -o jsonpath='{.data.ca\.crt}' | base64 -d
```

3. **Inspect the published workload image digest and exact tool versions:**

```bash
docker pull ghcr.io/hibouhq/hibou-workload-node22:main
docker inspect --format='{{index .RepoDigests 0}}' ghcr.io/hibouhq/hibou-workload-node22:main
docker run --rm --entrypoint /usr/bin/node ghcr.io/hibouhq/hibou-workload-node22:main --version
docker run --rm --entrypoint /usr/bin/npm ghcr.io/hibouhq/hibou-workload-node22:main --version
```

Both commands must succeed. Earlier workload images can report the Node version
but fail to start npm because `/usr/bin/env` is missing; rebuild and publish the
fixed image and pin its new digest rather than reusing one of those images.

4. **Apply the managed remediation overlay:** copy
   `infra/dogfood/values-managed-remediation.example.yaml`, fill in
   `workload.runtimeClassName`, `workload.caBundle`, and the exact image digest
   and Node/npm versions from step 3, then pass it alongside
   `values-dogfood.yaml` in `helm upgrade` or your Argo CD `Application`.
   When using `infra/dogfood/deploy.sh`, pass the overlay on every rollout:

```bash
HIBOU_DOGFOOD_REMEDIATION_VALUES=/path/to/remediation-values.yaml \
  ./infra/dogfood/deploy.sh --no-wait <chart-version>
```

The script refuses to omit the overlay when managed remediation is already
enabled. To disable it intentionally, pass a values file setting
`managedRemediation.enabled: false`.

5. **Enable publication separately:** restrict the GitHub App to the intended
   repositories and apply the `hibou/*` confinement rules described in
   [deployment guidance](../../docs/DEPLOYMENT.md). Configure its forge entry
   with `tier: propose`, confirm contents and pull-request write permissions,
   and have an organization-wide administrator grant remediation consent.
   Generation and PR publication have separate authorization checks.

## Phase 5: GitHub Login and App Setup

Hibou uses a single GitHub App for both login and repository operations. You do not need a separate OAuth App. GitHub Apps ignore OAuth scopes, so login never requests broad `repo` access; the user-to-server token is governed by the App's declared permissions.

1. Generate the webhook secret locally once:

```bash
export GITHUB_APP_WEBHOOK_SECRET="$(openssl rand -hex 32)"
printf '%s\n' "$GITHUB_APP_WEBHOOK_SECRET"
```

   Reachability note:
   - `https://$HIBOU_DOMAIN/api/v1/webhooks/github` must be reachable from the public internet on TCP `443` because GitHub sends webhook deliveries from GitHub infrastructure.
   - `https://$HIBOU_DOMAIN/api/v1/auth/callback?provider=github` must be reachable from end-user browsers on TCP `443` because GitHub redirects the user's browser there after login.
   - Your current firewall shape is correct for that: SSH `22` and k3s API `6443` can stay restricted, but HTTPS `443` must stay open publicly.

2. Create a GitHub App at https://github.com/settings/apps/new with:
   - App name: `hibou-dogfood`
   - Homepage URL: `https://$HIBOU_DOMAIN/`
   - Callback URL: `https://$HIBOU_DOMAIN/api/v1/auth/callback?provider=github`
      - This is the user login callback. Leave device flow disabled/off.
   - Webhook URL: `https://$HIBOU_DOMAIN/api/v1/webhooks/github`
   - Webhook secret: reuse `$GITHUB_APP_WEBHOOK_SECRET`

3. Grant account permissions (required for login):
   - Email addresses: Read-only

   Grant organization permissions:
   - Members: Read-only (required: the sign-in allowlist `hibou.auth.allowedOrgs`
     checks membership with the App's token; without it every sign-in is
     refused with "not allowed"). After adding it, an org owner must accept the
     updated permissions on the installation.

   This lets login read the signing-in user's email via `/user/emails`. Without it, the callback fails with `Resource not accessible by integration`.

4. Grant repository permissions (for app-mode operations):
   - Metadata: Read-only
   - Contents: Read and write
   - Pull requests: Read and write
   - Commit statuses: Read and write
   - Checks: Read and write (quality-gate check runs + line annotations; without it the "Hibou - Quality Gate" check never appears on PRs)

5. Subscribe to webhook events:
   - Push
   - Pull request

   Login note:
   - The signing-in GitHub account must have at least one verified email address. GitHub often leaves the `/user` email field empty when the account email is private; Hibou falls back to `/user/emails`, which is why the `Email addresses` account permission is required.

6. Generate and save these GitHub App credentials:
   - App ID
   - Client ID (starts with `Iv23...`)
   - A generated Client secret
   - Private key PEM (downloaded `.pem`)
   - Webhook secret (`$GITHUB_APP_WEBHOOK_SECRET`)

7. Create the forge secret expected by the Helm chart. `CLIENT_ID`/`CLIENT_SECRET` are the GitHub App's client credentials (from the App's General page):

```bash
export GITHUB_APP_ID="<app-id>"
export GITHUB_APP_CLIENT_ID="<github-app-client-id>"          # Iv23...
export GITHUB_APP_CLIENT_SECRET="<github-app-client-secret>"
export GITHUB_APP_WEBHOOK_SECRET="${GITHUB_APP_WEBHOOK_SECRET:?set the value generated above}"

kubectl create secret generic hibou-forge-github \
  -n "$HIBOU_NAMESPACE" \
  --from-literal=HIBOU_FORGE_0_TYPE=github \
  --from-literal=HIBOU_FORGE_0_ID=github \
  --from-literal=HIBOU_FORGE_0_CLIENT_ID="$GITHUB_APP_CLIENT_ID" \
  --from-literal=HIBOU_FORGE_0_CLIENT_SECRET="$GITHUB_APP_CLIENT_SECRET" \
  --from-literal=HIBOU_FORGE_0_WEBHOOK_SECRET="$GITHUB_APP_WEBHOOK_SECRET" \
  --from-literal=HIBOU_FORGE_0_APP_ID="$GITHUB_APP_ID" \
  --from-file=HIBOU_FORGE_0_PRIVATE_KEY=./hibou-dogfood.private-key.pem \
  --from-literal=HIBOU_FORGE_0_IP_ALLOWLIST=true \
  --dry-run=client -o yaml | kubectl apply -f -
```

   Notes:
   - `HIBOU_FORGE_0_CLIENT_ID` and `HIBOU_FORGE_0_CLIENT_SECRET` are the GitHub App's client credentials, not an OAuth App's.
   - `GITHUB_APP_WEBHOOK_SECRET` is not the client secret.
   - `--from-file=HIBOU_FORGE_0_PRIVATE_KEY=...` must point to the `.pem` file you downloaded from the GitHub App page.

8. Confirm the forge config in the Helm values:
   - `infra/dogfood/values-dogfood.yaml` already enables `hibou.forges`
   - Keep `existingSecret: hibou-forge-github`

9. Re-run the Helm upgrade:

```bash
sed "s/HIBOU_DOMAIN/${HIBOU_DOMAIN}/g" "$(git rev-parse --show-toplevel)/infra/dogfood/values-dogfood.yaml" > /tmp/hibou-values-dogfood.yaml

helm upgrade --install hibou "$(git rev-parse --show-toplevel)/chart/hibou" \
  -n "$HIBOU_NAMESPACE" \
   -f /tmp/hibou-values-dogfood.yaml
```

   Secret changes do not restart running pods. If you updated the secret on an existing deployment, force a rollout:

```bash
kubectl rollout restart deploy/hibou -n "$HIBOU_NAMESPACE"
```

10. Open `https://$HIBOU_DOMAIN/`, sign in with GitHub, and install the GitHub App on `hibouhq/hibou`.

   Troubleshooting:
   - If the login page still shows `Dev Login (no OAuth configured)`, inspect the live Deployment and confirm `hibou-forge-github` appears under `envFrom.secretRef`.
   - If the callback fails with `Resource not accessible by integration` on `/user/emails`, the GitHub App is missing the `Email addresses: Read-only` account permission. Add it, then sign in again.
   - If the callback fails with `provider user info missing email`, the GitHub account used for login has no verified email available to the app. Add or verify an email on that GitHub account, then try again.
   - After changing the secret, force a pod restart with `kubectl rollout restart deploy/hibou -n "$HIBOU_NAMESPACE"`.

## Phase 6: Enable Dogfooding Loop

1. In the Hibou UI, sign in as an admin user and create an API token.
2. In the `hibouhq/hibou` repository settings, add these Actions secrets:
   - `HIBOU_SERVER_URL=https://$HIBOU_DOMAIN`
   - `HIBOU_API_TOKEN=<token from Hibou UI>`

3. Trigger CI to verify uploads work. Either rerun the latest main branch workflow or push an empty commit:

```bash
gh workflow run ci.yml --ref main
```

Or:

```bash
git checkout main
git pull --ff-only origin main
git commit --allow-empty -m "test: verify hibou dogfood upload"
git push origin main
```

4. Watch the workflow and confirm the `Upload to Hibou` step runs instead of being skipped.

## Phase 7: Verify

1. Open the Hibou UI and confirm the `hibouhq/hibou` repository appears.
2. Open the latest snapshot and verify these artifact types are present:
   - Go coverage (`coverage.out`)
   - Frontend coverage (`site/coverage/lcov.info`)
   - SARIF (`gosec.sarif`, `trivy-fs.sarif`)
   - SBOM (`go-sbom.cdx.json`, `frontend-sbom.cdx.json`)
3. Confirm repository pages show imported findings and associated repo metadata.
4. Confirm HTTPS works without browser warnings and the ingress presents a Let's Encrypt certificate.

## Cluster Hardening

New servers get these from `cloud-init.yaml.tpl`. Servers provisioned before
the change need them once, by hand. Take a backup first (Phase 4 database
backup, and `k3s etcd-snapshot save` or a copy of `/var/lib/rancher/k3s/server/db`).

> Changing `cloud-init.yaml.tpl` changes the instance user data: check
> `terraform plan` before any apply, it may want to replace the server.

1. Kubeconfig readable by root only (it is cluster-admin):

   ```bash
   ssh root@<server-ip>
   chmod 600 /etc/rancher/k3s/k3s.yaml
   # Persist across k3s restarts: the installer flag is in the unit file.
   sed -i 's/--write-kubeconfig-mode[ =]644/--write-kubeconfig-mode 600/' /etc/systemd/system/k3s.service
   ```

2. Encrypt Secrets at rest:

   ```bash
   # still on the server
   k3s secrets-encrypt enable
   # add --secrets-encryption to ExecStart in /etc/systemd/system/k3s.service, then:
   systemctl daemon-reload && systemctl restart k3s
   k3s secrets-encrypt reencrypt
   k3s secrets-encrypt status   # expect "Encryption Status: Enabled"
   ```

3. Traefik timeouts, client IP preservation, and TLS 1.2+ AEAD-only `TLSOption`
   ([`traefik-config.yaml`](traefik-config.yaml)):

   ```bash
   kubectl apply -f infra/dogfood/traefik-config.yaml
   kubectl -n kube-system rollout status deploy/traefik
   kubectl -n kube-system get tlsoptions.traefik.io default
   kubectl -n kube-system get svc traefik -o jsonpath='{.spec.externalTrafficPolicy}'   # Local
   ```

4. Hibou pods run with a default-deny NetworkPolicy on dogfood
   (`hibou.networkPolicy.enabled` in `values-dogfood.yaml`). After a deploy,
   check the app still reaches its dependencies:

   ```bash
   kubectl -n hibou get networkpolicy
   kubectl -n hibou logs deploy/hibou --since=10m | grep -iE 'timeout|refused|no such host' || true
   ```

   Email notification integrations need their SMTP port added to
   `hibou.networkPolicy.externalPorts`; a Prometheus scraper needs
   `hibou.metrics.networkPolicy`.

## Operational Notes

- Release image tag for this deployment: `ghcr.io/hibouhq/hibou:0.1.0`
- k3s ingress class expected by this setup: `traefik`
- The public API callback path is `/api/v1/auth/callback`
- The public webhook path is `/api/v1/webhooks/github`

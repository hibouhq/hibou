# Dependency remediation: local and Kubernetes execution

## Current status

**Managed execution is opt-in and disabled by default.** Do not install a nested
container runtime or add a runtime socket to a Hibou pod. The Kubernetes controller
uses the cluster's native Job API; the API pod has no Job authority and never
executes package managers.

[ADR-056](adr/056-secure-kubernetes-workload-execution.md) records the shared Job,
controller, user-namespace and transport design. The initial adapter supports
independent npm package-lock v3 modules through an approved internal mirror.
The [threat model](THREAT-MODEL.md) describes the implemented boundaries, residual
risks and required cluster qualification. Fake API/native fixture/chart tests do
not prove live admission, CNI or runtime enforcement.

Capabilities remain unavailable and preparation/generation return HTTP 503
unless an enabled installation has a live controller for its exact approved
toolchain catalog and mirror. Historical runtime-controller heartbeats do not
count. Source SHA and catalog are bound to drafts; changing the catalog requires
new preparation. Existing artifact read, cancellation and publication retain their
state, verification, expiry and authorization checks independently.

The controller performs committed-data discovery without native tools, then
selects a compatible approved profile for each module, then launches generation
and a fresh verification Job using that profile. Inputs are bounded dependency
files over an authenticated HTTPS attempt broker, not controller bind mounts or
Git credentials. The controller independently reconstructs candidate patches and
rechecks source hashes, versions and advisory/policy decisions before storing a
ready artifact. A worker's `verified` flags do not authorize a patch or PR.
Multi-module batches may use different images/versions. Every selected module
must pass; only then are independently checked patches combined into one
verified artifact. No partial batch is published as successful.

## Repository-driven toolchain selection

The pinned repository commit declares requirements; installation configuration
only defines which toolchains are approved and available. Each supported module
gets a deterministic profile ID, fingerprint and exact Node/npm versions in its
draft and artifact summary. Clients cannot supply executable paths, images or
an arbitrary profile through generation requests.

The initial selector intersects `package.json`'s exact npm `packageManager`,
Node/npm `engines`, supported `volta` and `devEngines` declarations, plus the nearest
applicable `.nvmrc`, `.node-version` and `.tool-versions` files. Each pin-file kind
is searched from the module directory to the repository root; all applicable
constraints must agree. `.tool-versions` currently supports explicit Node/npm
entries only. Dynamic aliases such as `lts/*`, external configuration inheritance,
other managers, install expressions and unsupported platform constraints fail
explicitly. No repository file is executed to discover versions.

Selection chooses the highest compatible **approved stable** Node version, then
npm version, then lexical profile ID to break ties. Without declarations, this
same explicit policy chooses the highest approved stable pair; it does not
contact upstream for `latest` or claim to reproduce an unknown historical
toolchain. Review the selected versions before generating. Exact pins/ranges
are never relaxed to fit the installed tools.

Conflicting requirements or an absent compatible profile mark that module
unavailable with a reason; the operator must provision/approve a compatible
image rather than the Job installing tools. Source hashes include applicable
ancestor pin files, which are transferred as read-only inputs. A moved pin,
changed catalog or rebuilt/removed selected profile invalidates the draft.
Each generation and independent verification attempt uses the same pinned
image/profile; the generic runner and admission independently reject images
outside the approved catalog.

## Local IDE execution

Local-first VS Code remediation remains available through the shared CLI/LSP
engine after workspace trust and execution consent. The qualified initial
adapter supports independent public npm modules with committed `package.json`
and package-lock v3 inputs. It uses preinstalled Node/npm, temporary workspaces,
automatic/exact/Gossip choices, strict dependency-file verification and a
reviewed patch/apply step. It never silently installs tools, uploads source,
stages changes, commits or pushes.

Custom registries, private namespaces, aliases, workspaces, repository npmrc,
unqualified runtime pins and fully offline resolver closure remain unsupported
by that initial local profile. They fail explicitly, not by using another
manager or leaving a stale lockfile. Builds/application tests are not run.

A failed baseline check, relock, advisory/policy lookup or final verification
produces no ready patch. Managed regeneration from the IDE uses the same server
capabilities and separately reviewed publication flow as the website; it never
falls back to API-pod execution or uploads a local patch.

## Disconnected deployments

The Kubernetes mirror profile supports environments with **no public
Internet access**, using internal OCI registries and approved package mirrors
such as Artifactory/Nexus. The local IDE public-registry profile is unchanged;
it does not automatically inherit installation registry credentials.

Prepare exact-version toolchain images and their runtime layers ahead of jobs.
Also mirror the version/dependency metadata, archives, checksums, parent/plugin/
build-backend dependencies and advisory/policy evidence needed to resolve and
verify the selected changes. An executable image or tarball cache alone is not
an offline dependency closure.

Mirror-only means internal services are reachable; fully zero-network execution
requires a separate validated staging/collection profile. Both must fail on
missing data, unsupported profiles, failed integrity or stale mandatory evidence.
The implemented mirror profile never falls back to public registries, executable installers, live Gossip,
image tags or external signature services. See ADR-056 for trust, egress,
credentials, freshness and negative-test requirements.

The initial adapter supports public npm package identities acquired internally,
including approved mirror locations in lockfiles. Private namespaces, repository
registry overrides, workspaces/aliases and zero-network execution need separate
qualified adapters. Import complete advisory/package-signal evidence ahead of
time; missing/stale required approvals fail generation rather than call public
policy providers. Cached fresh Gossip recommendations may be used, but no live
Gossip lookup is performed by managed execution.

## Helm interface and installation

The chart follows existing release labels, resource and Secret conventions.
`managedRemediation.enabled` (default `false`) enables the managed remediation
execution facility and workload admission/namespace scaffolding:

```yaml
workload:
  namespace:
    create: true
    name: "" # default: release-derived dedicated execution namespace
  admission:
    create: true # cluster-scoped ValidatingAdmissionPolicy; set false for namespace-scoped GitOps
  imagePullSecrets:
    - name: internal-oci-auth
  runtimeClassName: your-qualified-userns-compatible-runtime
  runtimeValidated: true # only after the actual cluster qualification
  isolation:
    mode: userNamespace # or gvisor / unsandboxed, see "Isolation modes"
  tls:
    existingSecret: hibou-workload-tls
  caBundle: |
    <public PEM CA bundle for the broker certificate>
managedRemediation:
  enabled: true
  registries:
    - id: corp-npm
      type: npm
      url: https://artifactory.internal/artifactory/api/npm/packages
      existingSecret: hibou-remediation-npm
      tokenEnabled: true
      caEnabled: true
    - id: corp-maven
      type: maven
      url: https://nexus.internal/repository/maven-public
    - id: corp-pypi
      type: pypi
      url: https://artifactory.internal/artifactory/api/pypi/pypi-virtual/simple
  profiles:
    - id: node20-npm10
      image: registry.internal/hibou-node20@sha256:<approved-64-hex-digest>
      npmPath: /usr/local/bin/npm
      npmVersion: "10.8.2"
      nodePath: /usr/local/bin/node
      nodeVersion: "v20.19.0"
      toolPath: /usr/local/bin:/usr/bin:/bin
    - id: node22-npm10
      image: registry.internal/hibou-node22@sha256:<approved-64-hex-digest>
      npmPath: /usr/local/bin/npm
      npmVersion: "10.9.4"
      nodePath: /usr/local/bin/node
      nodeVersion: "v22.16.0"
      toolPath: /usr/local/bin:/usr/bin:/bin
```

The versions above illustrate distinct profiles, not recommended current
versions. Supply maintained, operator-qualified images and their actual exact
`npm --version` / `node --version` output. For Maven/Python-only deployments, a
base profile may omit the five Node/npm fields (`npmPath`, `npmVersion`,
`nodePath`, `nodeVersion`, `toolPath`). The catalog is bounded to 32 entries
with unique IDs; no profile is approved implicitly.

For non-Helm deployments, configure `HIBOU_REMEDIATION_ENABLED=true`,
`HIBOU_REMEDIATION_PROFILES` (the JSON catalog above, from which the controller
derives its approved image allowlist), `HIBOU_REMEDIATION_REGISTRIES` (JSON array
of operator-approved `npm`, `maven`, and `pypi` registries),
`HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES=true` (optional: automatically permits
canonical `https://registry.npmjs.org`, `https://repo.maven.apache.org/maven2`,
and `https://pypi.org/simple`),
and on the controller
`HIBOU_WORKLOAD_NAMESPACE`, `HIBOU_WORKLOAD_CONTROLLER_NAMESPACE`,
`HIBOU_WORKLOAD_RUNTIME_CLASS`, `HIBOU_WORKLOAD_RUNTIME_VALIDATED=true`,
`HIBOU_WORKLOAD_ISOLATION` (`userNamespace`, `gvisor` or `unsandboxed`;
`unsandboxed` also needs
`HIBOU_WORKLOAD_ISOLATION_ACCEPT_RISK=jobs-share-host-kernel`),
`HIBOU_WORKLOAD_SERVICE_ACCOUNT`, `HIBOU_WORKLOAD_BROKER_URL`,
`HIBOU_WORKLOAD_CA`, `HIBOU_WORKLOAD_TLS_CERT_FILE`, and
`HIBOU_WORKLOAD_TLS_KEY_FILE` (plus optional `HIBOU_WORKLOAD_IMAGE_PULL_SECRETS`,
`HIBOU_WORKLOAD_DEADLINE_SECONDS`, `HIBOU_WORKLOAD_MAX_CONCURRENT`, and
`HIBOU_WORKLOAD_{CPU,MEMORY,STORAGE}_{REQUEST,LIMIT}`).
Existing first-draft jobs must be prepared again: the readiness/catalog
fingerprint is versioned to prevent reuse of old single-profile heartbeats.

Use normal values files/`helm upgrade --install`, not plaintext credentials in
`--set`, arbitrary Pod templates or runtime security-context overrides. Each
entry in `managedRemediation.registries` maps its own `existingSecret` (using
`token` and `ca.crt` keys by default, configurable through `tokenKey`/`caKey`)
and mounts only on the controller under `/etc/hibou/registries/<id>`; disable
`tokenEnabled`/`caEnabled` when a mirror needs neither bearer auth nor a
private CA. Every repository automatically matches an operator-approved registry
from its committed lockfile/manifest (`package-lock.json` or plain
`registry=<approved>` `.npmrc`, Maven `<repositories>`, Python `--index-url`)
without rewriting lockfile origins (`fetch origin === lockfile origin`); optional
manual `fallback_registries` on `POST /prepare` only disambiguates unpinned
manifests/empty lockfiles when multiple mirrors exist.
The TLS Secret uses `tls.crt`/`tls.key` in the application namespace and must
cover the controller Service DNS name. Supply it through the installation PKI
or certificate manager; the chart does not silently generate ephemeral trust.

`workload.imagePullSecrets` names existing pull credentials in the **execution
namespace**, not the application namespace. They are approved kubelet pull
references, never workload credential mounts or controller Secret-read authority.
Omit that list when no pull credential is needed. Internal OCI registry CA trust
must also be configured on the node/container runtime; the broker CA and npm
mirror CA do not configure image-pull trust.

For an existing execution namespace, set `workload.namespace.create: false`
and its explicit `name`. It must be dedicated, distinct from the application
namespace and have operator-managed restricted PSA labels. This is one execution
namespace per installation, not one per repository; Helm still manages the
release's scoped policies. Cluster-scoped native admission policy installation
requires appropriate installer rights, not additional controller rights.

Jobs require `hostUsers: false` with a fixed non-root UID, dropped capabilities,
read-only rootfs and no privilege escalation. There is no automatic host-user/root
fallback.

### Isolation modes

`workload.isolation.mode` selects the execution boundary explicitly. See the
ADR-056 isolation modes amendment.

| Mode | `hostUsers` | RuntimeClass | Use when |
|---|---|---|---|
| `userNamespace` (default) | `false` | Required | A sandbox runtime that supports pod user namespaces is qualified. |
| `gvisor` | `true` | Required. The controller refuses to start unless its handler is `runsc` | gVisor is the sandbox. runsc cannot yet join pod user namespaces ([gvisor/gvisor#13303](https://github.com/gvisor/gvisor/issues/13303)); the gVisor Sentry is the user boundary. |
| `unsandboxed` | `false` | Optional | Only trusted repositories are remediated, or jobs are pinned to a separately justified node boundary. Requires `acceptRisk: jobs-share-host-kernel`. |

> [!WARNING]
> `unsandboxed` runs untrusted repository code on the shared host kernel
> without a sandbox runtime. A kernel or container-runtime escape compromises
> the node, the cluster and every secret it can reach. Only use it with
> trusted repositories. The chart refuses to render it without the exact
> acknowledgement; Helm NOTES and the controller startup log repeat the warning.

Qualify Linux kernel, idmapped volume filesystems, CRI/OCI runtime, RuntimeClass,
CNI and Kubernetes version as described in ADR-056. Tune bounded class resources
under `workload.job.resources`, controller resources under
`workload.controller.resources`, `workload.deadlineSeconds`, namespace job/pod
quotas and the explicit DNS policy; do not broaden workload egress to fix a
mirror or TLS error.

The controller needs the same private artifact backend as the API. Prefer the
existing S3 configuration/Secret interface; filesystem mode needs the supported
shared RWX PVC and matching safe mount path. Controller failures, cleanup backlog,
quota exhaustion and missing mirrored images/packages must be observable.
Helm lint/template validation does not replace the live negative tests in ADR-056.
The initial broker uses one controller replica with non-overlapping replacement,
exposes `/readyz` on its health port, and reloads mounted TLS certificates when
their file mtime changes; do not attach an HPA or manually scale that Deployment.
Restart recovery uses durable leases and attempt fencing, not shared in-memory sessions.

Build the workload image ahead of jobs using
[Dockerfile.workload](../Dockerfile.workload) and an approved internal toolchain
base containing Git, Node and npm. Import the resulting digest, SBOM and required
layers into the internal registry. Neither image execution nor this recipe
bootstraps tools at job runtime.

## Preserved managed API contract

Paths are below
`/api/v1/orgs/{provider}/{slug}/repos/{repoSlug}/remediation`.
These interfaces use installation-managed execution, not per-repository CI.

* `GET /capabilities`: explicit catalog/controller readiness, operator-approved
  registry IDs/types/URLs (`approved_registries`, without secret paths), caller
  permissions, maintenance settings and publication conditions.
* `POST /prepare`: returns 202 when ready, or **503 after authorization with no
  enqueue** when unavailable. The
  source contract has optional release, existing target branch, explicit
  maintenance mode, canonical advisory IDs, optional `fallback_registries` (map
  of ecosystem to approved registry ID/URL for unpinned repositories), and branch
  `expected_head_sha`.
  Future activation must retain immutable-source and stale-head rejection.
* `GET /{id}`: authorized draft phase/summary; expired objects are not ready.
* `GET /{id}/versions`: bounded safe/available candidate versions for a prepared
  unit/package, returning `warning` rather than querying public registries in
  production unless `HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES=true`.
* `POST /{id}/generate`: returns 202 when ready (or when retrying a `failed`
  generation without losing prepared modules), or **503 after authorization with
  no enqueue** when unavailable. The selection contract uses a revision,
  server-owned unit IDs, permitted upgrade ceilings and exact/Gossip version
  targets.
* `POST /{id}/cancel`: revoke a claim, terminate/fence active work and schedule
  private cleanup. The controller reconciles expiry and cleanup every 30 seconds.
* `GET /{id}/patch`: current authorized, verified, unexpired artifact only.
* `POST /{id}/publish`: separately authorized current-revision branch/PR
  publication for a ready verified artifact, never arbitrary client patches.

Organization-wide admin settings live under `/api/v1/orgs/{provider}/{slug}/remediation`:

* `PUT /consent`: organization-wide admin-only branch/PR consent. Consent
  does not enable an execution backend.
* `GET/PUT /maintenance-settings`: organization-wide admin-only release-tag
  mapping configuration (see below).

Migration `00090_managed_remediation` persists job/artifact/event state and immutable
fenced Job/Pod identities. A matching live heartbeat is readiness evidence, not
permission to bypass caller authorization or a proof of node isolation.

## Branch and pull request boundary

Publication requires current repository admin authorization and mutation
capability, explicit organization consent, a GitHub App propose-tier installation
with contents/PR write permissions, live immutable repository identity and an
unchanged target head. Exact-release source must not silently rebase.

The proposal branch uses `hibou/fix-<target>-<digest>` with one slash.
Publication creates a complete Git tree/commit and an atomic ref, without
file-by-file partial commits, force updates or overwriting user work. Intents
and outcomes are audited; retries reconcile deterministic refs/PRs. No
automatic merge, release tag, package/image or release publishing occurs.
Local artifact upload is not an implemented publication path.

## Maintenance mappings and creation

Organization-wide administrators may configure explicit release-tag mappings
through `GET/PUT /api/v1/orgs/{provider}/{slug}/remediation/maintenance-settings`:

```json
{
  "allow_creation": true,
  "mappings": [
    {
      "id": "line-1-2",
      "tag_pattern": "v1.2.*",
      "target_template": "support/{major}.{minor}"
    }
  ]
}
```

These are not dependency-inventory branch patterns. Suggestions from
`GET /maintenance-targets?release_id=<UUID>` include source tag/SHA, matching
mapping, current target and ancestry evidence. Unverified evidence requires
explicit choice; selecting a suggestion does not execute a workload.

Maintenance creation remains disabled by default. The operator's independent
`HIBOU_REMEDIATION_MAINTENANCE_BRANCH_ALLOWLIST`, or Helm
`managedRemediation.maintenanceBranchAllowlist`, must allow the new name.
This only permits a confirmed create operation, never general writes outside
`hibou/`. Organization creation consent, branch/PR consent, caller permission,
App permission and exact release/snapshot/tag identity are all rechecked.

`POST /maintenance-targets` takes `release_id`, `mapping_id`, `target_branch`,
`source_tag` and `source_sha`. Names/tag sources are confirmed; existing branches
are not repointed and moved/missing tags fail. Durable creation intents allow
safe reconciliation only at the same exact source SHA. This forge operation
is independent of package-manager execution and does not start generation.

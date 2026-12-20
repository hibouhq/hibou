# ADR-066: Zero-CI Server-Side Fouine SAST/IaC Execution and Seamless CI Coexistence

## Status

Proposed (2026-12-12). Extends [ADR-035](035-bundled-scanners-and-coverage-policy.md)
(catalog and coverage policy), [ADR-036](036-automatic-scan-planning-and-verification.md)
(automatic scan planning — lifting the pre-Fouine "Hibou does not execute CI"
constraint), [ADR-056](056-secure-kubernetes-workload-execution.md) (workload
isolation taxonomy), and [ADR-062](062-ide-fouine-integration-and-ux.md) (Fouine
IDE & `.rpack` integration). Aligns server-side SAST/IaC execution with
[ADR-045](045-built-in-dependency-inventory.md) (zero-CI dependency extraction),
[ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md) (zero-CI
bare-mirror Kingfisher secret scanning), and
[ADR-065](065-connected-client-push-notifications-in-poll-mode.md) (Connected
Mode push hints in `poll` deployments), while preserving [ADR-052](052-forge-write-access-least-privilege.md)
least-privilege forge access and [ADR-018](018-forge-native-quality-gate-checks.md)
quality-gate checks.

---

## Context

Hibou already delivers **two** security pillars without requiring any customer
workflow file edits:

- **Zero-CI Dependency Inventory / SCA ([ADR-045](045-built-in-dependency-inventory.md)):**
  [`internal/server/dep_extraction.go`](../../internal/server/dep_extraction.go)
  extracts lockfiles and manifests from immutable repository commits without
  running builds or repo code, producing CycloneDX artifacts and advisory/license
  scans automatically.
- **Zero-CI Secret Scanning ([ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md)):**
  [`internal/server/secret_scan_processing.go`](../../internal/server/secret_scan_processing.go)
  maintains bare Git mirrors, runs Kingfisher + `hibou-token`, and exposes live
  validation, blast-radius, and revocation workflows on every onboarded repo.

**Code SAST and IaC are currently the missing third leg.** Today, SAST only
reaches Hibou if each repository manually maintains `.github/workflows` or
`.gitlab-ci.yml` invoking `hibou scan` or uploading external SARIF (`ADR-036`).
In organizations with hundreds or thousands of repositories, per-repo CI adoption
stalls on three friction points:

1. Teams must open and merge workflow PRs across hundreds of repositories.
2. Repo maintainers can accidentally edit, skip, or disable the workflow step.
3. With `fouine` (`~15 MB` static `#![forbid(unsafe_code)]` Rust binary, source-only
   cross-file taint + Helm/K8s/Terraform/Dockerfile graph analysis, deterministic
   `.fpack` CAS — zero compilers, `mvn`, `npm`, `helm`, or `terraform` execution),
   requiring a full CI VM boot just to analyze source text wastes `15–45 s` of
   runner cold-start per commit.

Before committing to an architecture, we must critically evaluate the execution
models — including **"Hibou-forced on-the-fly CI workflows"**, **per-scan
Kubernetes `batch/v1` Jobs**, **stateless `hibou-worker` Deployments backed by
`objstore` `.fpack` CAS and bounded `emptyDir` LRU scratch**, and **user CI
coexistence UX** — because existing industry tools (notably SonarCloud's
Automatic Analysis vs. CI mode conflict) suffer from well-known UX traps.

---

## Decision

### 1. Critical Evaluation of Execution Models

| Candidate Model | Mechanism | Verdict | Why |
|---|---|---|---|
| **A. Hibou-forced "on-the-fly" CI in user repos** *(auto-creating/modifying forge workflows without user files)* | Hibou App creates `.github/workflows/*` or injects hidden CI pipelines inside the customer's forge runner fleet | **Rejected** | No major forge API executes arbitrary CI on a repo without a workflow definition unless Hibou holds `workflows: write` + `contents: write` — which equals **unrestricted RCE against customer CI runners & deploy secrets**, breaking [ADR-052](052-forge-write-access-least-privilege.md) and failing enterprise App reviews. (Note: even SonarCloud "Automatic Analysis" runs on **Sonar's own workers**, not inside ephemeral GitHub Actions workflows.) Org-wide **GitHub Required Workflows / Rulesets** and **GitLab Scan Execution Policies** are great customer-managed options, but are enterprise-tier-only (absent on GitHub Free/Team, GitLab CE/Premium, Forgejo, Codeberg) and still incur `15–45 s` VM cold boots. |
| **B. Per-scan Kubernetes `batch/v1` Job ([ADR-056](056-secure-kubernetes-workload-execution.md))** | Spawn an ephemeral hardened Pod via the workload controller per push/PR | **Rejected as default for Fouine** *(reserved strictly for code-executing tasks)* | Adds `3–15 s` Kubernetes pod scheduling latency per commit and **destroys warm bare Git mirrors (`ADR-063`) and warm `.fpack` Merkle/Stat caches**, turning a `~300 ms` incremental SAST scan into a cold clone + cold parse. `ADR-056` intentionally restricts K8s `batch/v1` Jobs to untrusted build/package-manager execution (`npm`, `mvn`, lockfile relocking), not bounded read-only AST/CST parsing. |
| **C. Stateless `hibou-worker` `Deployment` Pool (Existing Worker Pod Model)** | Dedicated stateless background worker `Deployment` ([`hibou-worker-deployment.yaml`](../../chart/hibou/templates/hibou-worker-deployment.yaml), `hibou serve` with `HIBOU_FOUINE_SCAN_ENABLED=true` and `HIBOU_BACKGROUND_FOUINE_SCAN_ENABLED=true`), backed by `objstore` `.fpack` CAS + bounded `emptyDir` LRU scratch | **Accepted Default ("Automatic Analysis")** | Fits Hibou's existing stateless `Deployment` + `HPA` + `RollingUpdate` model with **zero `StatefulSet` PVCs or RWX locks**. Reuses one shared `internal/gitmirror` (`flock` + in-process mutex) per pod for Secrets, SCA, and Fouine; deletes unpacked checkouts immediately after each scan; hydrates compact `.fpack` CAS (`~5–25 MB`) from S3/SeaweedFS `objstore` so any stateless pod warms in `~15 ms`; and isolates `~1–2 GiB` CPU/RAM from `hibou-api`. |
| **D. Optional User CI (`hibou scan` or customer Org Required Workflow)** | Repository's own CI (or central org ruleset) runs `hibou scan` | **Accepted Opt-In / Enhancement** | Essential when repositories generate source code at build time (`protoc`, `openapi-generator`, annotation processors), fetch unvendored `terraform init` / Helm subcharts, require SCIP compiler indexes, or upload CI-only coverage / container SBOM / SpotBugs/CodeQL SARIF. |

*(For single-node Docker Compose / `all-in-one` deployments, the `hibou-worker`
scan loops run inside the single server process exactly as `secret_scan` and
`dep_extraction` do today; in [`chart/hibou/`](../../chart/hibou/values.yaml),
`hibou-worker-deployment.yaml` stays a pure stateless `Deployment` with `emptyDir`
`scratch` and `ReadOnlyRootFilesystem: true`, isolating clone/scan CPU/RAM and
HPA scaling cleanly from `hibou-api`.)*

---

### 2. Unified `hibou-worker` Pipeline: One Mirror, Three Engines

```mermaid
flowchart LR
    Trigger["Webhook (ADR-054)<br/>or Client Push Hint (ADR-065)<br/>or Manual / Enrollment"] --> Queue["SQL Queues (org-fair, 2-lane)<br/>- secret_scan_jobs (ADR-063)<br/>- dep_extraction_jobs (ADR-045)<br/>- fouine_scan_jobs (ADR-066)"]
    Queue --> Worker["Stateless hibou-worker Deployment<br/>(isolated from hibou-api, emptyDir LRU)"]
    Worker --> Mirror["Shared internal/gitmirror (flock + mutex)<br/>ensureBareMirror + fetchMirrorCommit<br/>(local, hookless core.hooksPath=/dev/null)"]
    Mirror --> K["Kingfisher + hibou-token<br/>(Secrets + live validate)"]
    Mirror --> D["depinventory<br/>(CycloneDX -> Advisories + Licenses)"]
    Mirror --> F["fouine scan --managed<br/>(ephemeral checkout -> immediate cleanup;<br/>objstore .fpack CAS sync)"]
    K & D & F --> DB["PostgreSQL Snapshot + ADR-034 producer_runs"]
    DB --> UI["IDE (hibou lsp / fouine lsp)<br/>+ PR Check Gate (ADR-018)"]
```

#### Server-Side `fouine_scan_jobs` Execution Model

1. **Parallel two-phase `internal/gitmirror` locking, zero repository code execution & `emptyDir` protection:**
   - Extract [the mirror cache](../../internal/secretscan/git_mirror.go) into
     `internal/gitmirror`. A mirror belongs to one organization, repository
     and verified forge binding. Use a stable lock file outside the evictable
     directory. Each reader holds a shared lock (`LOCK_SH`) on its own open
     descriptor for the whole time it needs mirror objects.
   - Verify the requested immutable commit and required objects under that
     lock. On a miss, release it and acquire `LOCK_EX`. Recheck before
     fetching. Release the exclusive lock, acquire `LOCK_SH` and verify
     again before returning a reader. Treat conversion as non-atomic.
     Retry a lost entry within the job deadline. Cancellation releases all
     acquired resources without invalidating another reader.
   - Process-local `singleflight` coalesces identical requests. File locks
     coordinate processes sharing a volume. Different commits may require
     additional fetches. Other pods have independent mirrors. A cache hit
     proves object availability only. ADR-065 still requires forge verification.
   - Serialize fetch, pin expiry, garbage collection and eviction under
     `LOCK_EX`. Skip busy entries during eviction. If no space can be freed,
     defer the job. Stream dependency manifests with `git ls-tree` and
     `cat-file` from a full-blob mirror without another checkout. A partial
     mirror must materialize missing objects under the writer lock.
   - The worker streams a strictly read-only, hookless checkout (`core.hooksPath=/dev/null`, `core.symlinks=false`, `GIT_LFS_SKIP_SMUDGE=1`, **no submodules** initialized, rejecting special tar/tree entries like FIFOs/hardlinks/devices, skipping blobs exceeding Fouine's per-file byte ceiling or excluded by default-branch `.fouine.yaml`, and enforcing streaming `max_checkout_bytes` / `max_files` caps *before* disk writes complete) into an ephemeral `0700` scratch slot, runs `fouine scan --managed`, and **immediately `RemoveAll`s the unpacked tree on completion**.
   - Between jobs, each stateless pod retains only compact bare mirrors (pruning `refs/hibou/commits/*` pins older than `7 days` before `git gc --auto`) and `.fpack` CAS slices under an **LRU byte budget (`<= 75%` of `hibou.worker.scratch.sizeLimit`)**, reducing the risk of kubelet `DiskPressure` evictions while `objstore` persists `.fpack` `SummaryPack`s across pods (measure hydration latency separately).
   - **Subprocess credential & process-group isolation:** `fouine` runs as an unprivileged networkless subprocess (`fouine scan --managed`, with all `.rpack` and `.fpack` inputs pre-staged on local `0700` scratch by the Go worker so `fouine` never performs outbound OCI/HTTP calls), a **strictly scrubbed `cmd.Env` allowlist (`PATH`, `HOME`, `TMPDIR` only — zero `HIBOU_*`, `AWS_*`, DB, S3, or forge private-key environment variables inherited!)**, `SysProcAttr{Setpgid: true}` process-group termination on job timeout/cancel so no child process can outlive its lease, `--rpack` pinned by org policy, `--max-memory`, `--jobs`, and `FuelLimits` — never executing build scripts, `helm template` plugins, or `terraform init`.
2. **PR config trust boundary (`default_branch` `.fouine.yaml`, `.fouineignore` & `.fouine/` governance):**
   - Running with `--managed` prevents an unmerged PR's `.fouine.yaml` from setting `rules.default: false`, `ignore:`, `exclude:`, or unapproved OCI `packs:` pins to disable SAST checks.
   - Equally critical, when scanning an untrusted PR head commit (`head_sha`), `hibou-worker` enforces `.fouineignore` path exclusions and any `.fouine/models/` or `.fouine/rules/` custom taint models/sanitizers strictly from the **PR target/default branch** (passing `--no-repo-rules` or staging target-branch `.fouine/` only) — preventing a PR author or coding agent from adding `src/**` to `.fouineignore` or injecting a custom taint `sanitizer` in `.fouine/models/` to self-suppress findings! Whenever a PR modifies `.fouine.yaml`, `.fouineignore`, or `.fouine/`, Hibou surfaces the [ADR-068 §3](068-unified-forge-pr-gate-and-comment-ux.md) reviewer callout on the PR check/comment.
3. **Boundary honesty ([ADR-034](034-absence-is-not-resolution.md)):**
   - Missing dependencies, malformed inputs and unresolved selectors produce
     `fouine.boundary.*`. Keep positive findings. Record partial coverage even
     when the referencing file parsed successfully. A boundary can affect
     another file. Until evidence identifies the complete dependency set
     for each finding, the run cannot prove absence across the workspace.
   - Operators see an explicit prompt explaining *why* that boundary exists and
     can either vendor dependencies or enable `hibou scan` in CI for those
     specific repos.
4. **1-scan deterministic resolution ([`internal/presence/presence.go`](../../internal/presence/presence.go)):**
   - Require a successful full-scope scan, mode `full` or
     `incremental-equivalent`, matching driver and manifest rulepack digests
     and no exclusions, skipped files or unresolved coverage. Respect narrower
     uploader or repository scope. Compare engine, pack and supplied config
     identity to the original reporting snapshot, including after repeated
     carries. Keep findings open when the proof is missing or changed.
     The server batches historical lookups by ref. Digest equality identifies
     a claimed configuration. Producer authentication remains separate.
5. **Queue & operational parity with `secret_scan_jobs` & `dep_extraction_jobs`:**
   - `fouine_scan_jobs` uses the exact hardened SQL queue shape: two-lane priority
     (PRs, default-branch pushes, and `ADR-065` `push_hint`s ahead of initial
     enrollment backfills), org round-robin fairness, partial unique index on
     `(repo_id, ref_name) WHERE status = 'pending'`, collision-safe
     `ReleaseFouineScanJobClaims` refunding interrupted claims on shutdown, and
     `FailExhaustedFouineScanJobs` reaping stuck jobs while writing failed
     `producer_runs` + metrics.

---

#### Shared worker capacity

Use one pod-wide resource budget across Secrets, SCA and Fouine. Before
claiming a job, reserve a slot for its estimated CPU, peak memory and
temporary disk usage, including child processes. Release it after cleanup
or a failed claim. Tune estimates from measured peaks and retain headroom
for the worker runtime and Git operations. The 75% cache limit is an upper
bound. Account for active checkouts, downloads and in-flight reservations
when computing free space. A job that cannot fit on any configured worker
needs an explicit capacity error to avoid endless deferrals.

Prefer a warm mirror when available without pinning a job indefinitely to
one pod. Bound parallel CAS transfers and share concurrent downloads for
the same tenant-scoped object. Record queue wait, lock wait, fetch bytes,
cache hit rate, engine runtime, peak resident memory and scratch high-water
mark. Use engine and lane labels. Keep commit IDs and paths out of metrics.

### 3. Critical UX Critique: Why Dual Worker + CI Modes Fail Elsewhere — and How Hibou Solves Them

Running SAST on Hibou workers **and** optionally in user CI introduces three
notorious UX failures if designed naively (all seen in SonarCloud/GitLab/Semgrep
rollouts):

#### Failure Mode 1 — The "Hard Error Lockout" Trap (SonarCloud UX bug)
SonarCloud enables Automatic Analysis by default, then **fails the customer's CI
build with an error** as soon as the customer adds a CI workflow calling
`sonar-scanner`, forcing an admin to manually click into Project Settings to turn
Automatic Analysis off first.
- **Why this is terrible UX:** Adopting deeper CI analysis (for build codegen,
  coverage, or `terraform init`) breaks green pipelines at the exact moment a
  team levels up its security posture.

#### Failure Mode 2 — Silent Double-Work & Conflicting Results
Running `fouine` on `hibou-worker` **and** in user CI for the same commit wastes
compute and risks non-identical boundary behavior (`terraform init` present in CI
vs missing on worker), making the UI flip findings back and forth depending on
which job finishes last.

#### Failure Mode 3 — PR Quality-Gate Flicker ([ADR-018](018-forge-native-quality-gate-checks.md))
Suppose a repository has CI tests + coverage upload (`6 minutes`), while
`hibou-worker` finishes Fouine + Kingfisher + SCA in `3 seconds`:
- If `hibou-worker` immediately marks the single GitHub Check **`Hibou / Quality Gate`**
  as **Success ✅** at `t = 3s`, PR auto-merge (or a human reviewer) can merge
  the PR before CI uploads coverage or CodeQL/build-SAST findings at `t = 6m` —
  or watch the check mysteriously flip from ✅ to ❌ minutes later!
- Conversely, if the repo has **zero CI**, leaving `Hibou / Quality Gate`
  perpetually `Pending` waiting for CI uploads makes PRs unmergeable forever
  (`completeScanOnlySnapshot` in [`secret_scan_processing.go`](../../internal/server/secret_scan_processing.go)
  already distinguishes scan-only repos from upload-active repos).

---

### 4. Hibou's Per-Repo SAST Execution Policy & Seamless Coexistence Design

Each repository exposes `sast_mode` (inheriting org default **`auto`**):

| `sast_mode` | Behavior on Push / PR / Client Hint | Coexistence When User CI Uploads |
|---|---|---|
| **`auto`** *(Default)* | Schedule eligible worker scans by trigger class. Track default-branch and PR CI activity separately. Pause redundant scans only in the class with active Fouine CI. | Merge independent producers. Apply scoped precedence below. Surface stale CI coverage under ADR-034 and offer a worker resume control. |
| **`worker`** | **Always** runs `fouine` on `hibou-worker`; ignores or rejects unpinned repo-level CI `fouine` overrides (`ci` SARIF may be recorded as supplementary diagnostic or rejected under org lock). | **Best for strict governance:** guarantees repo maintainers cannot weaken SAST rules, exclusions, or rulepack versions via `.github/workflows` edits. |
| **`ci`** | **Never** schedules `fouine_scan_jobs` on `hibou-worker`; expects `hibou scan` via per-repo workflow or Org Required Workflow / GitLab Scan Execution Policy. | Standard CI upload path (`ADR-036`), keeping worker CPU zero for build-heavy repos where source-only scans are insufficient. |
| **`disabled`** | Disables SAST/IaC scanning for the repository (audit-logged). | Only explicit manual external SARIF uploads (if permitted) apply. |

#### Strict Separation Between Zero-CI Monitoring and Forge PR Checks (275-PR Monorepo Guard)

On large monorepos (e.g., 250+ open PRs) enrolled solely for security monitoring,
neither enabling Zero-CI server-side Fouine nor running a single experimental
`hibou upload` in one sub-pipeline may accidentally wake up `hibou/security`
forge checks across every open pull request:

1. **In-Process Server-Origin Ingestion (`received_uploads` Stays `0`):**
   - `hibou-worker` (`fouine_scan_jobs`) ingests Fouine SARIF directly
     in-process with `Origin = ArtifactOriginServer` (`"hibou"`), recording
     `fouine_scan_runs` + `producer_runs` (`sast:fouine` / `iac:fouine`) and
     calling `completeScanOnlySnapshot` — **never** routing through `/api/v1/upload*`
     and **never** incrementing `snapshots.received_uploads`.
   - `.fpack` CAS hydration/writes (`objstore` or `--cache-remote`) and
     Connected-IDE push hints ([ADR-065](065-connected-client-push-notifications-in-poll-mode.md))
     never create upload artifacts or increment `snapshots.received_uploads`.
   - Enrolling a repository or running Zero-CI Fouine therefore keeps the
     repository strictly in **`Monitored`** mode (`RepositoryReportingEnabled == false`):
     findings populate the Hibou Web UI, Connected IDEs (`hibou lsp`), and warm
     `.fpack` CAS while publishing **zero `hibou/security` checks and zero sticky
     PR comments** (enforced by `TestFouineWorkerScanDoesNotEnablePRReporting`,
     mirroring [`TestSCAIntegrationRequiresUploadsNotServerInventory`](../../internal/server/sca_evidence_test.go#L80-L104)).
2. **No 275-PR Worker SAST Backlog Storm When PR Reporting Is Off:**
   - When `RepositoryReportingEnabled(repo.ID) == false`, `hibou-worker` eagerly
     schedules `fouine_scan_jobs` **only on `default_branch` and release tags**
     (plus on-demand when a user opens a PR in Hibou UI or sends a Connected-IDE
     branch push hint via `ADR-065`), and **does not** eagerly enqueue Fouine
     scans across all observed open PR heads during `pull_requests` reconciliation.
3. **Explicit `pr_checks_mode` Switch & Removal of the `received_uploads > 0` Latching Footgun ([ADR-018 §0](018-forge-native-quality-gate-checks.md)):**
   - Previously ([`HasGateIntegration`](../../internal/forge/gate_reporting.go#L92-L107)),
     a single `hibou upload` on *any* branch permanently set `received_uploads > 0`
     (`RepoHasUploadActivity == true`), irreversibly switching `hibou/security`
     on for all 275 open PRs and freezing unrelated zero-CI PR snapshots in
     `"Waiting for analysis"`.
   - Remove `RepoHasUploadActivity` from `HasGateIntegration` and expose an
     explicit per-repository **`pr_checks_mode`** switch in Repo Settings:
     - **`auto` *(Default)*:** Publishes `hibou/security` checks **only** when
       explicit gate intent exists (`quality_gates:` merged into `.hibou.yaml`
       on `default_branch`, or an enabled repo-scoped `quality_gates` row in
       Hibou). An ad-hoc or branch `hibou upload` **never** opts a repository
       into PR checks.
     - **`enabled`:** Explicitly enables `hibou/security` PR checks in 1 click —
       letting 100% Zero-CI repositories gate PRs with `hibou-worker` (`fouine` +
       SCA + Secrets) without requiring a `.hibou.yaml` file.
     - `disabled` suppresses publication and permits only the pending-check
       cleanup defined in ADR-018 §0.
   - **Admin-only RBAC, org-policy floor & audit trail:** Mutating `sast_mode` or
     `pr_checks_mode` (or triggering manual open-PR backfill) requires
     `CapAdmin: AccessWrite` (org/repo admin), respects any org-level governance
     lock (e.g., org-mandated `sast_mode = worker` or `pr_checks_mode = enabled`
     cannot be downgraded at repo level), and writes an immutable `audit_logs`
     record (`repo.sast_mode.updated` / `repo.pr_checks_mode.updated`).
4. **Forward-only activation.** [ADR-018 §0](018-forge-native-quality-gate-checks.md)
   defines the baseline, migration and head eligibility rules. Apply them
   before eager PR scans as well as publication. An automatic recompute
   cannot enroll a dormant PR. On-demand UI scans can still run privately.

#### Producer precedence and gate transitions

Use the repository, PR or ref, head SHA and selected snapshot as the evaluation
identity. Bind uploads to their build run and attempt. In `auto`, prefer a
successful `ci_build` result over `worker_source` only for the same producer
and overlapping scope in that evaluation. Retain both records and disjoint
coverage. Failed, partial or unrelated builds cannot erase worker findings.
An older attempt cannot supersede a newer selected attempt. Apply ADR-034
presence rules only within comparable coverage.

Persist deadlines and the selected build identity across restarts. Determine
required CI producers from policy, including `sast_mode: ci` for Fouine.
Check publication independently of snapshot completion. Monitoring continues
with reporting disabled.

| State | Transition |
|---|---|
| Scanning | Wait for enabled worker jobs to finish or reach their timeout. Surface failed or missing coverage. |
| Discovering CI | For an upload-active trigger class, allow a bounded discovery window from first head observation. Recheck matching runs at expiry. With no CI expectation or history, skip discovery. |
| Waiting for CI | Wait for explicitly required uploads even if no run is visible. Track matching queued or running builds until completion or the configured build deadline. An unrelated run cannot extend the wait. |
| Evaluating | When optional discovery ends without a run, evaluate available coverage. Honor ADR-064 enrichment deadlines. Missing required evidence at timeout yields an incomplete verdict, failing a blocking gate. |
| Published | Recompute on accepted late evidence for the current eligible head. Update the same check and comment. Keep superseded heads historical. |

Use a proposed 30-second discovery window capped by the build deadline.
A missing or unsupported provider signal cannot satisfy a required producer.
Optional CI may appear after publication and change a verdict. Repositories
that require a CI result before passing must declare it explicitly. Test a
worker finishing at 2 seconds, a run appearing at 8 seconds, a skipped
workflow, a required upload timing out and a late retry of a prior attempt.

---

### 5. Shared `.fpack` CAS Flywheel & Cache-Poisoning Boundaries

Because `hibou-worker` populates and persists `BLAKE3`-verified `.fpack`
`SummaryPack` blobs in `objstore` (Fouine ADR-006, Merkle packfile cache and distributed workers)
on default/protected branches, even repositories with **zero CI files**:

- Give developers opening the repo in **VS Code / JetBrains** (`hibou lsp` →
  `fouine lsp`) a target of under one second for summary availability on a warm cache hit.
- Let terminal `hibou scan` / pre-push hooks diff incrementally against the
  warm server CAS rather than cold-parsing an entire monorepo on laptop battery.
- Schedule eligible engines when a Connected Mode client sends a push hint
  ([ADR-065](065-connected-client-push-notifications-in-poll-mode.md)): waking
  Secrets (`secret_scan_jobs`), Eager SCA (`dep_extraction_jobs`), and Fouine
  SAST/IaC (`fouine_scan_jobs`) concurrently when capacity permits.

**Strict `.fpack` tenant & write-authority boundary (anti-cache-poisoning & anti-bomb):**
- `objstore` keys are strictly isolated by `(org_id, repo_id, engine_blake3, rulepack_blake3)` with hex-only `^[0-9a-f]{64}$` BLAKE3 digest validation (zero user-controlled path segments in `objstore` keys) — never shared across organizations or repositories.
- **Write authority prevents same-repo PR CI spoofing:** When `sast_mode` is `auto` or `worker`, **`hibou-worker` itself is the sole `.fpack` CAS writer** (external tokens have zero `.fpack` write access). When `sast_mode` is `ci`, a `CapUpload` CI run may write `.fpack` **only after Hibou verifies against `forge.Provider` / `refs.latest_commit_sha` that the uploaded `commit_sha` is actually the live head of `default_branch` (or a forge-protected branch)** — never trusting a client-asserted `ref: "refs/heads/main"` field from a same-repo PR build! Untrusted pull requests, fork builds, and developer IDE/CLI tokens (`PresetReadOnly`, `PresetTriage`, `PresetCLI`) receive **strictly read-only** `.fpack` access, with streaming `max_fpack_bytes`, zstd decompressed byte/record ceilings (`PackLimits`), and `BLAKE3` verification enforced on every read and write.

---

## Fouine Release Selection

Hibou embeds no Fouine binary and maintains no separate OCI installer image.
Instead, `internal/fouinerelease` downloads the selected stable Fouine release
(`X.Y.Z`, defaulting to `0.5.0`) directly from
`https://github.com/hibouhq/fouine/releases/download/v<version>/` before the
server accepts requests or claims scan jobs. Repository and scan configuration
cannot select the version or source.

Before storing or executing any asset, Hibou verifies `SHA256SUMS` against
`SHA256SUMS.sigstore.json` using the embedded Sigstore Public Good trusted
root (`sigstore-trusted-root.json`) and an exact GitHub OIDC identity bound to
`hibouhq/fouine/.github/workflows/release.yml@refs/tags/v<version>` on a
`github-hosted` runner (with transparency log, SCT, and observer timestamp
checks). Every release file (notices, `.rpack`, and platform binaries) is
SHA-256 verified while streaming into a private temporary file, installed
atomically (`0500` for binaries, `0400` for rules and notices), and re-verified
on open. Cached manifests and signatures are re-verified on every startup,
including in offline mode.

Server-side scans and the `/api/v1/bin/fouine/{os}/{arch}` download route use
the same verified release snapshot within each pod. Platform binaries for
connected clients are fetched on demand with `singleflight` deduplication so a
disconnected client does not cancel a shared cold download. Connected IDE
(`hibou lsp`) and CLI (`hibou diff`) clients fetch Fouine exclusively from the
Hibou server via `internal/fouineclient`, verifying the SHA-256 reported by
`/api/v1/bin/version` and caching under
`<UserCacheDir>/hibou/bin/fouine/<sha256>/` without falling back to GitHub.

Helm exposes `hibou.fouine.{version,offline,existingClaim}` with a `1Gi`
`emptyDir` default (or an operator-provided PVC for offline/shared caches) and
a `startupProbe` covering cold-start downloads. Changing `hibou.fouine.version`
upgrades or rolls back independently of Hibou; clearing it restores the
default. Explicit local paths (`HIBOU_FOUINE_SCAN_BINARY_PATH` and
`HIBOU_FOUINE_SCAN_RULE_PACK_PATH`) remain available for scans only and cannot
be combined with `HIBOU_FOUINE_SCAN_VERSION`. See the
[deployment guide](../DEPLOYMENT.md#upgrade-fouine-independently) for the
operator workflow.

---

## Phased Implementation Roadmap

1. **Phase 1 — Worker Loop, `internal/gitmirror` & Queue (`hibou`):**
   - Add `fouine_scan_jobs` table + partial unique index + queue queries
     (mirroring hardened `secret_scan_jobs` / `dep_extraction_jobs` with
     `Release*Claims` unique-index safety and `FailExhausted*Jobs` reaping).
   - Extract `internal/gitmirror` (`flock` + mutex) shared across Secrets, SCA
     (`dep_extraction.go`), and `internal/server/fouine_scan_processing.go`, with
     immediate checkout cleanup, `75%` `emptyDir` LRU eviction, bomb guards
     (`core.symlinks=false`, `GIT_LFS_SKIP_SMUDGE=1`), and `objstore` `.fpack` CAS sync.
   - Split `HIBOU_FOUINE_SCAN_ENABLED` (feature/enqueue, shared via configmap)
     from `HIBOU_BACKGROUND_FOUINE_SCAN_ENABLED` (loop execution, enabled on
     the stateless Helm worker [`Deployment`](../../chart/hibou/templates/hibou-worker-deployment.yaml)
     or opt-in on combined pods via `hibou.background.fouineScan`) so scan
     workloads stay isolated from `hibou-api` with zero `StatefulSet` PVCs.
2. **Phase 2 — Coexistence Policy, Explicit PR-Check Opt-In & Anti-Flicker Gate:**
   - Reuse the ADR-018 opt-in and activation baseline. Add per-repo
     `sast_mode`, scoped producer precedence, bounded CI discovery and
     controls for the automatic CI override in Repo Settings.
   - Implement in-process `ArtifactOriginServer` SARIF ingestion (`received_uploads = 0`),
     `fouine.boundary.*` / `fouine.info.*` parsing (`evidence.go`), 1-scan
     deterministic resolution (`presence.go`), and upload-aware `in_progress`
     gating in `gate_publisher.go`.
3. **Phase 3 — Push-Hint Integration ([ADR-065](065-connected-client-push-notifications-in-poll-mode.md)) & Read-Scoped `.fpack` Streaming Proxy:**
   - Wire `POST /api/v1/repos/{repo_id}/push-hints` to enqueue all three
     zero-CI engines (`secret_scan_jobs`, eager `dep_extraction_jobs`,
     `fouine_scan_jobs`) and expose tenant-isolated `.fpack` streaming proxy
     routes (`fouine-cache/`, read-only for PRs/IDEs, write-restricted to
     `hibou-worker` and protected-branch `CapUpload` CI).

---

## Consequences

- **Positive:**
  - **1-click full-stack onboarding (Secrets + SCA + SAST/IaC)** across GitHub,
    GHES, GitLab, Codeberg, and Forgejo without touching a single `.github/workflows`
    or `.gitlab-ci.yml` file — and without asking for dangerous `workflows: write`
    App permissions.
  - Warm mirrors and shared summary packs reduce repeated work. Measure
    cold and warm runs separately. Late CI can revise an optional verdict.
- **Negative / Costs:**
  - Stateless `hibou-worker` `Deployment` pods keep bare mirrors + `.fpack` CAS
    within a bounded `75%` `emptyDir` LRU budget (`objstore` backs CAS across
    restarts) and allocate `~1–2 GiB` RAM per Fouine concurrency slot.
  - Repositories that generate substantial un-committed source code during builds
    (`protobuf`, codegen) or rely on unvendored external Terraform/Helm registries
    still get fuller SAST coverage by running `hibou scan` in CI (`sast_mode: ci`
    or `auto` CI override); worker mode makes those boundaries explicit rather
    than hiding them.

---

## Success Criteria

1. Enrolling a GitHub/GitLab/Forgejo repository (including a 250+ PR monorepo)
   with zero CI workflows produces Kingfisher Secrets, CycloneDX/advisory SCA,
   and Fouine SAST/IaC findings on the default branch automatically without
   modifying the repository — while publishing **zero `hibou/security` PR checks
   or PR comments** and queuing **zero eager open-PR SAST backlogs** until PR
   reporting is explicitly opted into (`pr_checks_mode = enabled`, repo
   `quality_gates` row, or default-branch `.hibou.yaml` `quality_gates:`), and
   never retroactively spamming pre-existing dormant open PRs on activation.
2. In `auto`, verify that accepted CI results supersede only matching
   coverage. Unrelated producers, scopes and build attempts remain intact.
3. Exercise the transitions in §4. A required upload cannot be bypassed by
   a fast worker result or an empty provider response.
4. Sending a Connected Mode push hint (`ADR-065`) on an `event_mode: poll`
   repository runs Secrets, Eager SCA (even on feature branches), and Fouine
   SAST/IaC when enabled, subject to ADR-065 admission and backoff.
5. On one volume, race readers for the same and different commits with
   fetch, eviction and cancellation. Verify a single successful cold fetch
   for identical concurrent requests without eviction, no pruning during a
   read and revalidation after lock changes. Repeat across independent pods
   without expecting a shared cache.
6. Mix all three engines on one resource-limited worker, then repeat with
   cold mirrors and a second pod. Measure p95 queue and execution times
   separately. Confirm scratch reservations prevent overcommit and that
   a busy repository cannot block another indefinitely.

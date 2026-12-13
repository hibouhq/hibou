# ADR-063: Scalable Monorepo Secret Scanning with Kingfisher, Automated API Verification, and Controlled Revocation

## Status

Accepted and implemented (2026-12-08): Kingfisher-only engine (with
`gitleaks`, `betterleaks`, and `trufflehog` deleted), persistent bare-mirror
cache with `merge-base` new-branch delta scanning, SQL-level two-lane
scheduling, pre-baked `KF_RULE_CACHE_DIR`, ephemeral-extract `validate` /
`blast-radius` / user-confirmed `revoke` API + UI controls, and
`fouine rules import-kingfisher` + IDE secret rules. Extended by
[ADR-065](065-connected-client-push-notifications-in-poll-mode.md) (push hints
for `poll` deployments) and
[ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md) (shared
`internal/gitmirror` bare-mirror cache on stateless `hibou-worker` pods).
Extends [ADR-010](010-secret-scanning.md) and complements
[ADR-062](062-ide-fouine-integration-and-ux.md).

## Context

In [ADR-010](010-secret-scanning.md), Hibou standardized secret scanning around
`SecretScanProvider`, normalized `secret_findings` (never storing raw secrets),
and push-time checks (`hibou secret-scan`). That model works on small
repositories, but **breaks down systematically on large (1–2 GB+) monorepos with
high-velocity branch creation**, producing `signal: killed` (OOM) failures, `1h`
job timeouts, and multi-day queue backlogs across the worker fleet.

Auditing Hibou's current secret-scanning pipeline surfaces **five concrete root
causes**:

1. **New-branch full-history storm ([`secret_scan_processing.go`](../../internal/server/secret_scan_processing.go)):**
   `maybeEnqueueSecretScan` switches to `SecretScanModeFull` whenever
   `event.Before` is empty or the zero SHA (`0000…`). Every newly created
   feature branch or reconciliation-discovered branch therefore triggers a
   full-history scan starting from commit #1, even when 99.99% of its history
   is identical to an already-scanned default branch.
2. **Fresh uncached full `git clone` per job (`internal/secretscan/gitleaks.go`, deleted):**
   `cloneRepositoryOptions` clones into a throwaway temp directory with
   `depth = 0` on every full scan (and `depth = 1000` on incremental scans).
   On 1–2 GB repositories, dozens of branch jobs repeatedly transfer gigabytes
   of packfiles over the network and thrash worker ephemeral storage.
3. **Unbounded `git log -p` diff replay and retry amplification:**
   Scanning multi-year commit diffs commit-by-commit through Go `regexp`-based
   CLI subprocesses (`gitleaks`, `betterleaks`, `trufflehog`) triggers Linux
   cgroup OOM kills (`signal: killed`) or hits `secret_scan.timeout` (`1h`).
   Because `processClaimedSecretScanJob` retries non-timeout errors up to
   `secret_scan.max_attempts` (3×), OOM-killed jobs immediately re-consume
   worker slots and repeat the same crash loop.
4. **Unfair global FIFO queue and stale-branch buildup ([`00005_secret_scan_jobs.up.sql`](../../internal/store/migrations/00005_secret_scan_jobs.up.sql)):**
   `ClaimNextSecretScanJob` claims strictly by `(created_at, id)` with no
   per-repository concurrency cap, no fast/bulk lane separation, and no
   pre-claim pruning of deleted or superseded branches. One busy monorepo can
   saturate all workers and create multi-day queue waits for every other
   repository on the instance.
5. **Multi-scanner bloat, incomplete verification, and zero revocation:**
   Maintaining three separate third-party Go CLIs (`gitleaks`, `betterleaks`,
   `trufflehog` — one of which is `AGPL-3.0`) creates redundant wrapper code,
   inconsistent findings, high container image bloat, and zero centralized
   revocation or blast-radius workflow. Meanwhile, IDE secret checks ([ADR-062](062-ide-fouine-integration-and-ux.md))
   have historically been manual and unable to block commits or pushes.

---

## Decision

### Part 1 — Standardize Server Scanning on `Kingfisher` & Remove Legacy Scanners

Hibou standardizes its built-in secret scanning engine on **`Kingfisher`**
(`Apache-2.0`, statically linked Rust + Vectorscan + `tree-sitter`) and
**completely removes `gitleaks`, `betterleaks`, and `trufflehog`**:

1. **Delete legacy scanner code and binaries completely (no dead code):**
   - Remove `internal/secretscan/gitleaks.go`, `betterleaks.go`,
     `trufflehog.go`, their JSON report parsers, provider-registration switches,
     and unit tests.
   - Remove `gitleaks`, `betterleaks`, and `trufflehog` binaries from Hibou's
     container builds (`Dockerfile` / `apko*.yaml`) and configuration schemas.
   - Keep `KingfisherProvider` as the single built-in scanning/validation/revocation
     engine (alongside optional forge-native alert ingestion such as
     `GitHubProvider` and Hibou's own token pattern authored as a custom
     Kingfisher YAML rule).
2. **IDE `< 2 ms` keystroke squiggles & offline Git hooks via `fouine` (zero rule maintenance):**
   - Spawning `kingfisher` on every editor keystroke is impractical (`~700 ms` /
     `~238 MiB` per run plus a `~10 s` one-time Vectorscan compile cache).
   - Instead, `fouine` ([ADR-062](062-ide-fouine-integration-and-ux.md))
     compiles `Kingfisher`'s upstream `Apache-2.0` YAML rules (and `MIT`
     Betterleaks rules bundled in `Kingfisher`, stripping the `validation:` HTTP
     sections) directly into `fouine`'s signed `.rpack` (`fouine rules import-kingfisher`).
   - This gives **zero rule list to maintain**, **100% rule-ID parity**
     between Hibou server (`Kingfisher`) and developer laptops (`fouine lsp` +
     Git `pre-commit`/`pre-push` hooks), and **one binary (`fouine`)** on laptops.

#### Benchmark Evidence (Anonymized)

All benchmarks were executed on clean bare/shared clones with live validation and
update checks disabled (`--no-validate`, `--no-update-check`, `--redact`).

##### A. Clean-Clone OSS Benchmarks (20-core host, `19 GiB` RAM)

| Target | Scanner | Wall Time | CPU Time | Peak RSS | Findings |
|---|---|---:|---:|---:|---:|
| Small Go repo (`254` commits, `15 MB` `.git`) | `kingfisher 2.22.0 (-j 4)` | **0.91 s** | **1.76 s** | 303 MiB | 10 |
| Small Go repo (`254` commits, `15 MB` `.git`) | `betterleaks 1.7.1` | 2.40 s | 5.07 s | 122 MiB | 2 |
| Small Go repo (`254` commits, `15 MB` `.git`) | `trufflehog 3.96.0` | 4.11 s | 10.51 s | 315 MiB | 28 |
| Small Go repo (`254` commits, `15 MB` `.git`) | `gitleaks 8.30.1` | 5.31 s | 13.27 s | 136 MiB | 9 |
| Medium Go repo (`4,231` commits, `182 MB` `.git`) | `kingfisher 2.22.0 (-j 20)` | **3.31 s** | 31.13 s | 1,380 MiB | 106 |
| Medium Go repo (`4,231` commits, `182 MB` `.git`) | `kingfisher 2.22.0 (-j 4)` | 4.38 s | **12.83 s** | 874 MiB | 106 |
| Medium Go repo (`4,231` commits, `182 MB` `.git`) | `betterleaks 1.7.1` | 4.83 s | 13.98 s | 316 MiB | 450 |
| Medium Go repo (`4,231` commits, `182 MB` `.git`) | `gitleaks 8.30.1` | 6.51 s | 28.68 s | 316 MiB | 488 |
| Medium Go repo (`4,231` commits, `182 MB` `.git`) | `trufflehog 3.96.0` | 24.72 s | 132.51 s | 542 MiB | 257 |

##### B. Production 1.6 GB Monorepo Benchmark (`117,000` commits, `1.6 GB` `.git`)

| Case | Wall Time | CPU Time | Peak RSS | Findings | Notes |
|---|---:|---:|---:|---:|---|
| Prior `gitleaks` full-history job | `> 3,600 s` | — | OOM (`SIGKILL`) | — | Hit `1h` timeout or Linux OOM kill |
| `kingfisher 2.22.0` cold Vectorscan compile (1×) | 10.79 s | — | 144 MiB | — | Eliminated completely by pre-baking `KF_RULE_CACHE_DIR` |
| `kingfisher 2.22.0 (-j 2)` full history | 101.19 s | 183.84 s | 2,285 MiB | 39 | Clean low-FP Tree-sitter filtering |
| `kingfisher 2.22.0 (-j 4)` full history | **68.51 s** | 226.60 s | 2,482 MiB | 39 | **> 52× faster** than `> 3,600 s` timeout |
| `kingfisher 2.22.0 (-j 4 --turbo)` full history | **45.62 s** | 184.81 s | 2,260 MiB | 37 | Skips base64/language parsing when speed is critical |
| `kingfisher 2.22.0 (-j 4 --since-commit HEAD~50)` *(without `--branch`)* | 31.42 s | 87.38 s | 1,890 MiB | 31 | Without `--branch`, `--since-commit` walks all refs; fast lane must scope to `--branch` or materialized diff |

#### Operational Sizing Rules Derived From Benchmarks
1. **Pre-bake the Vectorscan rule cache:** Run `kingfisher rules compile-cache`
   at container build time into a read-only `KF_RULE_CACHE_DIR` baked into the
   worker image, eliminating the `8–11 s` cold startup penalty per pod.
2. **Thread & memory governance:** Default `kingfisher` to **`-j 4`** (or
   `-j 2` on constrained workers) rather than letting it spawn `nproc`
   Vectorscan scratch buffers (`-j 20` spiked RSS to `1,380 MiB` on a `182 MB`
   repo). Provision **bulk-lane workers** with **`3–4 GiB` RAM** for multi-GB
   full-history baselines.
3. **Always scope fast-lane deltas:** Never pass `--since-commit` alone without
   `--branch <ref>`; for single-commit/push PR deltas, pass `--branch <ref> --since-commit <base>`
   or scan the materialized `git diff` directory (`< 1 s`, `< 100 MiB`).

---

### Part 2 — Scheduler, Bare Mirror Cache, and Fair Queueing Fixes

Switching the binary alone does not eliminate redundant branch baselines or queue
starvation. Hibou fixes four scheduler behaviors alongside `KingfisherProvider`:

1. **Scanned-Commit Watermark & New-Branch Delta Scanning:**
   - Maintain a per-repository `scanned_commits` / baseline watermark table
     recording commits whose reachable history has been scanned under a given
     rulepack digest.
   - When a branch is created or reconciled (`FromCommit == ""` or `0000…`),
     **never enqueue `SecretScanModeFull` if the repository already has a
     baseline**. Instead, resolve the merge-base / scanned ancestor on the
     worker mirror and run `kingfisher` scoped strictly to `--branch <ref> --since-commit <base>`
     (or materialized `git diff`), turning a 1-hour storm into a `< 2 s` job.
   - Reserve full-history scans strictly for initial enrollment and explicit
     admin rescans.
2. **Worker mirror reuse.** The proposed [ADR-066 §2](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md)
   shares a bounded pod-local bare mirror with dependency extraction and
   Fouine. Measure cold and warm runs separately. A pod restart may require
   a fresh fetch. Durable job progress must survive local cache eviction.
3. **Two-Lane Fair Queueing & Per-Repo Concurrency Caps:**
   - **Two lanes:** Claim **`fast`** jobs (incremental pushes & new-branch
     deltas) ahead of **`bulk`** jobs (initial baselines & manual full
     rescans), using fair round-robin across `repo_id` so one monorepo cannot
     starve smaller repositories.
   - **Per-repo concurrency cap.** Default to one active bulk job and two
     active fast jobs per repository across workers. Enforce limits during
     the database claim. Account for expired leases and apply the shared
     worker resource budget in ADR-066 before claiming.
   - Track oldest queued age by lane. Under sustained fast traffic, give
     an aging bulk job a turn when capacity permits. Test a busy monorepo
     alongside a small repository and verify both lanes make progress.
   - **Deleted-branch commit fallback & queue exhaustion reaping:** When a queued
     branch is deleted before claim (for example after a squash-merged PR),
     workers do **not** drop or skip the job; cancelling deleted branches hides
     unscanned secrets left on forge-retained commits (`refs/pull/*/head` or
     uncollected objects). Instead, `resolveBranchScanTarget` and `ScanDiff`
     fall back to fetching `LastKnownCommit` (`to_commit` or the ref's last
     recorded head) by SHA and pinning it under `refs/hibou/commits/<sha>`,
     returning `ErrBranchNotFound` (terminal on first attempt, with a failed
     producer run) only when no commit is recorded or the forge no longer serves
     it. `ExtractSecretAtCommit` likewise fetches missing SHAs on demand so UI
     `validate`, `revoke`, and `blast-radius` succeed across replicas. On the
     queue itself, `FailExhaustedSecretScanJobs` (and sibling
     `FailExhaustedDepExtractionJobs`) reaps unfinished rows whose attempts
     exhausted without a live lease, while `ReleaseSecretScanJobClaims` (and
     `ReleaseDepExtractionJobClaims`) refunds interrupted claims without
     colliding with partial unique indexes on `status = 'pending'`.
4. **OOM (`SIGKILL`) & Timeout Circuit Breaker:**
   - Classify `signal: killed` and `DeadlineExceeded` as `resource_limit`
     rather than transient errors. Never blindly retry a full scan 3× on the
     same memory ceiling; automatically step concurrency down (`-j 4 → -j 2`)
     or fail fast with an actionable `resource_limit` error.

#### Coverage Limits & Operational Trade-offs

Operators and security responders rely on the following documented boundaries
for server-side secret scanning:

1. **Force-push coverage is best effort.** A poll can miss an intermediate
   head. A webhook or [ADR-065](065-connected-client-push-notifications-in-poll-mode.md)
   hint can preserve its identity for a later scan if the forge still serves
   the commit. A hint alone proves neither branch membership nor scan completion.
   Post-push processing cannot prevent the original push.
2. **Branches without a pull request can be collected before scan.** Once a
   forge garbage-collects an unreferenced branch commit, the queued job ends
   terminally with `ErrBranchNotFound` ("not scanned") so the coverage gap
   remains explicit rather than silently dropped.
3. **Poll mode can miss short-lived branches.** With `eventMode: poll`, a branch
   created and deleted between two poll ticks without an associated pull request
   or webhook delivery produces no queued job unless a Connected Mode client sends
   a push hint ([ADR-065](065-connected-client-push-notifications-in-poll-mode.md)).
4. **By-SHA fetch depends on forge server policy.** GitHub serves unreferenced
   commits by SHA, whereas some self-hosted forges disallow fetching
   unadvertised OIDs unless `uploadpack.allowAnySHA1InWant` or
   `uploadpack.allowReachableSHA1InWant` is enabled; refused fetches surface as
   `ErrBranchNotFound`.
5. **Queued jobs without a recorded commit cannot use the fallback.** Manual or
   enrolment scans queued before any `refs` head or `to_commit` exists fail
   with `ErrBranchNotFound` if the branch disappears beforehand.
6. **Pinned fallback commits live in local worker mirror storage.** Fetched SHAs
   are pinned locally under `refs/hibou/commits/<sha>` so multi-provider scans
   and retries do not lose them to `fetch --prune`, and `ExtractSecretAtCommit`
   fetches missing SHAs by OID during on-demand UI validation/revocation;
   ephemeral worker pods without object-store mirror persistence still re-clone
   the mirror on restart unless external storage is configured.
7. **Queue backlog widens every deletion and GC window.** The longer jobs wait
   in PostgreSQL, the more branches are deleted or garbage-collected upstream;
   queue age is therefore a coverage signal as well as a latency metric.
8. **Detection is not remediation.** A secret that reached the forge is exposed
   even if the branch was deleted or squash-merged; findings reported against a
   deleted branch's commit still require credential rotation.

---

### Part 3 — Automated API Validation, Controlled Revocation, and Blast-Radius Integration

`Kingfisher` ships native `validate`, `revoke`, and `blast-radius` subcommands
with built-in SSRF protection (`--allow-internal-ips` off by default), strict
TLS (`--tls-mode strict`), per-rule rate limiting (`--validation-rps`), and
self-hosted endpoint overrides (`--endpoint <PROVIDER=URL>` / `--endpoint-config`).
Hibou orchestrates these cleanly outside the scan hot path:

```text
┌──────────────────────────┐        ephemeral candidates (if org validation enabled)
│ Scan Worker              │        (zeroized immediately after handoff)
│ kingfisher scan          ├───────────────────────────────────────────────┐
│ --no-validate            │                                               ▼
└───────────┬──────────────┘                                ┌──────────────────────────────┐
            │ secret_hash + (blob_oid, span, rule_id)       │ Verification / Response      │
            ▼                                               │ - Org egress policy check    │
┌──────────────────────────┐                                │ - kingfisher validate (stdin)│
│ PostgreSQL               │◄── verdict + safe metadata ────┤ - kingfisher revoke   (stdin)│
│ secret_findings          │    (NEVER stores raw secret!)  │ - kingfisher blast-radius    │
│ (secret_hash ONLY)       │                                └──────────────┬───────────────┘
└───────────┬──────────────┘                                               │ HTTPS (strict TLS,
            │ scheduled re-check OR explicit admin                         │ SSRF-blocked, pinned
            │ "Revoke" / "Verify" action                                   ▼ endpoints)
            └─────────► transient blob read (verify sha256) ──► [Vendor & Internal APIs]
```

#### 1. Zero-Persistence Raw-Secret Handling (Preserving ADR-010 Invariant)
- **PostgreSQL never stores raw secret values.** Only `secret_hash` (SHA-256),
  `blob_oid`, `byte_span`, `file_path`, `line`, `rule_id`,
  `verification_status`, and safe attribution metadata (`identity`, `scopes`,
  `expires_at`) are persisted.
- **Transient extraction for re-verification & revocation:** When Hibou needs
  to re-check whether an `active` secret was rotated — or when an org admin
  triggers revocation — the worker transiently reads `(blob_oid, byte_span)`
  from the repository mirror, asserts `sha256(bytes) == secret_hash`, pipes
  the value to `kingfisher` **over `stdin` (`-`)** (never argv or env), and
  zeroizes memory immediately.

#### 2. Automated API Validation (`kingfisher validate --rule <ID> -`)
- **Decoupled from scanning:** `kingfisher scan` runs with `--no-validate` so
  large history scans stay fast, predictable, and free of HTTP rate-limit stalls.
- **Centralized validation policy:** A dedicated verification pass runs
  `kingfisher validate --rule <RULE_ID> -` once per unique `secret_hash` (within
  a TTL), governed by org-level egress settings:
  - `disabled` (air-gapped default),
  - `internal-only` (only custom rules/endpoints explicitly allowlisted by an org admin via `--endpoint-config` + `--enable-internal-ips-for`),
  - `allowlisted-vendors`, or `all-builtin`.
- **Four-state lifecycle:**
  - `active`: API confirmed credential is live → escalate to `critical`, attach safe attribution, open/update incident ([ADR-053](053-incidents.md)), fail PR gate.
  - `revoked`: API rejected credential (`401`/`403`/explicit invalid) → demote severity, mark `verified_revoked`, auto-close active rotation task while retaining git-history record.
  - `rate_limited` / `transient`: backoff retry; never misclassified as `revoked`.
  - `unverified`: no validator or disabled by org policy.
- **Scheduled revocation check:** `active` findings are periodically re-validated
  via transient blob reads so Hibou automatically closes rotation tasks once a
  developer revokes the token.

#### 3. Controlled Credential Revocation (`kingfisher revoke --rule <ID> -`)
Hibou **supports Kingfisher's revocation feature as an explicit, audited
remediation action** — never automatically during scans:
- **Explicit RBAC & confirmation gate:** Only org admins / authorized incident
  responders can trigger `POST /api/v1/orgs/{provider}/{slug}/secrets/{id}/revoke`
  (gated by `sessionOnlyRoute` or explicit elevated org-admin scope, with a
  confirmation dialog showing provider, rule ID, and impact).
- **Reversible-first safety:** Uses `kingfisher revoke --rule <ID> --format json -`
  with `--retries 0` (never retry HTTP mutations), defaulting AWS keys to
  `--aws-action deactivate` unless permanent `delete` is explicitly requested,
  and passing separately authorized cloud profiles/credentials only when
  configured by the org.
- **Immutable audit log:** Every revocation attempt records `secret.revoke`
  (actor, finding ID, rule ID, provider outcome) in the org audit log, then
  re-runs `validate` to confirm `active → revoked`.

#### 4. Optional Blast-Radius Inspection (`kingfisher blast-radius`)
For `active` incident findings, admins can trigger an on-demand
`kingfisher blast-radius --format json` inspection to surface the credential's
identity, granted IAM/OAuth permissions, and accessible resources directly in
the incident view ([ADR-053](053-incidents.md)).

---

## Phased Implementation Roadmap

1. **Phase 1 — Replace Legacy Scanners with `Kingfisher` & Fix Monorepo Scheduling:**
   - Add `KingfisherProvider` (pre-baked `KF_RULE_CACHE_DIR`, `-j 4`, `--no-validate --no-update-check --redact --format json`).
   - **Delete** `gitleaks`, `betterleaks`, and `trufflehog` providers, parsers, tests, config flags, and image binaries completely.
   - Implement `scanned_commits` watermark + new-branch `--branch <ref> --since-commit <base>` delta scanning, worker bare-repo mirror cache (`git fetch --prune`), two-lane (`fast` / `bulk`) fair queueing with per-repo concurrency caps, deleted/superseded branch pruning, and `SIGKILL` circuit breakers.
2. **Phase 2 — Decoupled Validation, Revocation & Blast Radius:**
   - Implement `secret_hash`-deduped `kingfisher validate` worker with org egress policies, `--endpoint-config` support for self-hosted GitLab/Gitea/Jira/Artifactory/custom YAML rules, and scheduled `active → revoked` re-checks via transient `(blob_oid, span)` reads.
   - Add org-admin `kingfisher revoke` API/UI action (audited, reversible-first) and on-demand `kingfisher blast-radius` inspection.
3. **Phase 3 — Unified IDE & Git Hook Secret Guard (`fouine`):**
   - Implement `fouine rules import-kingfisher` to compile `Kingfisher`'s `Apache-2.0` / `MIT` rules into signed `.rpack` bundles and wire `< 2 ms` keystroke squiggles + `< 30 ms` offline `pre-commit`/`pre-push` hooks in `fouine` and `hibou-ide` ([ADR-062](062-ide-fouine-integration-and-ux.md)).

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| **Keep `gitleaks` / `betterleaks` / `trufflehog` alongside `Kingfisher`** | Maintaining 4 scanner wrappers, 3 parser dialects, and an `AGPL-3.0` binary duplicates effort, bloats worker images, and creates conflicting finding rules/IDs. Standardizing on `Apache-2.0` `Kingfisher` keeps the codebase lean. |
| **Enable `kingfisher` auto-revocation inside `scan`** | Never safe: automatic mutation on a false-positive or test-fixture pattern during a background push scan could cause production outages. Revocation must be an explicit, RBAC-gated, audited responder action. |
| **Store encrypted raw secrets in PostgreSQL for re-validation/revocation** | Violates [ADR-010](010-secret-scanning.md)'s core invariant ("Hibou never stores the raw secret value"). Transient mirror reads by `(blob_oid, byte_span)` verified against `secret_hash` support both without creating a credential vault. |

## Consequences

- **Positive:**
  - Deletes three legacy scanner integrations (`gitleaks`, `betterleaks`, `trufflehog`) and removes `AGPL-3.0` TruffleHog from the stack.
  - Cuts 1.6 GB / 117k-commit full-history baselines from `> 1h` OOM/timeouts down to `~45–68 s`, and new-branch deltas to seconds.
  - Gains SSRF-hardened live validation, self-hosted `--endpoint` overrides, audited credential revocation, and blast-radius mapping out of the box.
- **Negative / Costs:**
  - Bulk-lane worker pods must budget **`3–4 GiB` RAM** when scanning multi-GB full histories (`-j 4`) and bake `KF_RULE_CACHE_DIR` into the container image (~15–30 MB cache).
  - Requires keeping a lightweight `Kingfisher` YAML-to-`.rpack` importer in `fouine` so IDE keystrokes stay `< 2 ms` without spawning `kingfisher` per edit.

## Success Criteria

1. **Multi-GB full history:** Full-history baseline of a 1.6 GB / 117k-commit monorepo completes in **`< 90 s`** with `-j 4` under a `4 GiB` bulk-lane cap (down from `1h` timeouts / `SIGKILL`).
2. **New-branch fast lane:** Creating and pushing a new feature branch on a 1.6 GB monorepo scans only delta commits (`--branch <ref> --since-commit <base>`) in **`< 15 s`** with zero cross-repo queue starvation.
3. **Lean codebase:** Zero remaining references or binaries for `gitleaks`, `betterleaks`, and `trufflehog`.
4. **Zero raw secrets in DB + automated lifecycle:** Rotating or revoking an `active` finding via Hibou's UI/API transitions it to `revoked` with zero raw secrets persisted in PostgreSQL.
5. **100% IDE/server rule parity:** `fouine` compiles `Kingfisher`'s upstream rules into `.rpack` for `< 2 ms` editor squiggles and `< 30 ms` offline Git hooks.

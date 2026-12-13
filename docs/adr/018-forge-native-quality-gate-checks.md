# ADR-018: Forge-native, non-blocking quality gate checks

## Status
Accepted

## Context

Classic Sonar-style quality gates break the CI build by having a scanner/CLI exit
non-zero. That is painful — and worse on a false positive, where a red build blocks
a merge until CI is re-run, even after the finding has been triaged away.

Hibou already evaluates the quality gate **server-side** (`internal/delta/gate.go`,
`GateResult{Passed, Reasons}`) and, on scan completion for a PR snapshot, posts a
commit status (`hibou/security`) to the forge via `forge.Annotator`
(`internal/forge/annotator.go`). The CLI (`hibou upload`) is already fire-and-forget
— it never exits non-zero on a gate result. Commit statuses are implemented for all
three forges (GitHub `github.go`, GitLab `gitlab.go`, Forgejo/Gitea `forgejo.go`).

What was missing:

1. The gate outcome was **never persisted**, so the forge post could not be updated
   idempotently or retried, and the UI/CLI had nothing durable to read.
2. The check only refreshed on **scan completion** — a false-positive dismissal
   (VEX), a manual override, or an advisory re-evaluation did not re-post it, so a
   red check stayed red until CI ran again.
3. GitHub's richer **Check Run** (markdown summary, annotations, re-run) was unused,
   even though the GitHub client already supports App mode (which can mint
   `checks:write` installation tokens).
4. There was no explicit **advisory vs. blocking** policy — and no first-class,
   opt-in way for a team that *wants* a hard CI failure to get one.

### Forge capability reality (verified)

All three forges surface a PR "Checks" panel that branch protection can mark
**Required** — but it is rendered from the **Commit Status API**, not a separate
check-runs API:

| Forge | Commit Status API | Requirable PR check | Rich check-run (md summary + annotations + re-run) |
|-------|-------------------|---------------------|-----------------------------------------------------|
| GitHub | ✅ | ✅ | ✅ Checks API (needs App `checks:write`) |
| GitLab | ✅ | ✅ | ⚠️ only via Ultimate "External Status Checks" |
| Forgejo/Gitea | ✅ | ✅ | ❌ (commit status only) |

So the **commit status is the portable, requirable check on every forge**; the
GitHub Check Run is a presentation upgrade, not a requirement.

## Decision

### 0. Monitoring enrollment and ad-hoc uploads are not PR-reporting consent

Discovery, server-side secret scanning ([ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md)),
dependency extraction and advisory matching ([ADR-045](045-built-in-dependency-inventory.md)),
Zero-CI server-side Fouine SAST/IaC ([ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md)),
Connected-Mode push hints ([ADR-065](065-connected-client-push-notifications-in-poll-mode.md)),
non-gate `.hibou.yaml` sections (`products`, `distribution`, `licenses`,
`dependencies`, `notices` under [ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md)),
and ad-hoc/branch `hibou upload` runs **never** themselves enable PR checks or
comments.

#### Activation and migration (proposed with ADR-066 §4)

Remove `RepoHasUploadActivity` from `HasGateIntegration`. Resolve the effective
setting before scheduling or publishing any PR report.

| `repositories.pr_checks_mode` | Effective consent |
|---|---|
| `auto` (default) | An enabled repository gate row or explicit `quality_gates:` on the default branch. Organization defaults alone grant no consent. |
| `enabled` | Explicit opt-in, including a repository with no config file. |
| `disabled` | Suppress publication. The only permitted cleanup is pending-check retirement below. |

Require `CapAdmin: AccessWrite`, respect organization locks and write an
immutable `audit_logs` entry for mode changes and manual backfills. Upgrade
existing repositories to `auto`. Preserve reporting for explicitly integrated
repositories and their already tracked PRs. For upload-only repositories,
stop publishing and retire pending checks. Report lookup errors and retry
without publishing, retiring or changing consent on an uncertain read.

On every effective off-to-on transition, including a config change in `auto`,
capture a complete forge baseline of open PR numbers and head SHAs. Persist
it with `pr_checks_enabled_at` as a new activation generation. Hold writes
until the baseline succeeds. Reconcile again after capture to detect changes
during pagination. If the forge cannot establish event timing, treat the first
complete observation as the baseline and expose manual backfill for missed PRs.
Changing modes while already enabled preserves the generation.

- Admit a PR opened after activation, a verified change to a tracked head SHA,
  or an authorized manual evaluation of the current head. An edit, reopen,
  generic `UpdatedAt` change, scan completion or automatic recompute alone
  cannot admit a dormant PR. Keep admission per PR and head, even when two
  PRs share a commit. Forge statuses themselves may be commit-scoped.
- Apply the same decision to webhooks, polling, scans and §4 recomputes.
  Recheck consent, generation and current head before publishing queued work.
  Disabling invalidates that generation. Re-enabling captures a fresh baseline.
- Test activation with 275 dormant PRs, a title edit, one new head, a new PR,
  manual backfill and a stale queued event after disable/re-enable.

Normal PR reconciliation retires pre-existing pending GitHub checks on
unintegrated repositories without creating new checks. Native checks belonging
to this App become `neutral` with an explicit "not configured" explanation;
completed verdicts and other Apps' checks are untouched. Commit-status-only
GitHub has no neutral state, so an existing pending status becomes non-blocking
`success` with "Not evaluated: PR reporting is not configured". Cleanup errors
are surfaced for retry. A read-only tier cannot retire old checks; cleanup
requires report permissions. Other forges must implement pending-check
retirement or the reconciliation error explicitly identifies the unsupported
cleanup operation.

### 1. Hibou never breaks the build; enforcement is the forge's + admin's choice
The CLI never influences the CI exit code by default. The forge check is the signal;
whether it blocks a merge is decided by the repo admin via branch protection /
required checks — not by Hibou.

### 2. Advisory by default, blocking opt-in — per branch pattern
A new `.hibou.yaml` gate field `enforcement: advisory|blocking` (default `advisory`,
`internal/repoconfig`). Mapping (`forge.gateForgeStatus`):

- **advisory** — informational, must never block. GitHub Check Run → `neutral`
  conclusion; commit-status-only forges → post `success` with the verdict in the
  description (no `neutral` state exists there).
- **blocking** — post a real `failure` so a *required* check blocks the merge.

The bus event (`gate.passed` / `gate.failed`) always reflects the **real** pass/fail
(so notifications fire regardless of advisory display).

### 3. Persist the outcome (`pr_checks`) for idempotent, live updates
Migration `00022_pr_checks`, keyed `(repo_id, head_sha, context)`: `state`,
`conclusion`, `enforcement`, `passed`, `reasons`, `external_id` (GitHub check-run
id), `target_url`, `forge_synced_at`, `last_error`. Idempotent upsert → re-posts
update in place; unsynced rows drive a retry loop (`Annotator.ReconcileUnsynced`).

### 4. Re-publish eligible heads on gate-affecting changes (live update, no CI re-run)
`Annotator.PublishGateForRef(refID)` re-evaluates + re-posts a PR's head. It is
driven by:
- `events.ScanCompleted` (existing), and
- a new `events.GateRecomputeRequested` (payload `ref_id` | `repo_id` | `org_id`),
  published by **VEX create/update/delete** (`suppressions.go`) — the false-positive
  path. A dismissal can change the verdict for an eligible head.

Each replica subscribes to its process-local event bus (ADR-015). Recompute
on the publishing replica and make retries idempotent. Broadcast `gate.updated`
through the existing WebSocket fanout and PostgreSQL LISTEN/NOTIFY for UI
refreshes. Reopen and synchronize events still pass the eligibility test in §0.

#### Recompute cost on large repositories

Filter open PRs by target, activation generation and head before loading
snapshots. Read eligible heads and pending checks in pages. Load repository
settings once per page and reuse a successful configuration read for each
distinct trusted revision within the run. Fetch a changed revision afresh.
For retirement, select known pending publications first. Page any recovery
inventory separately when historical records are incomplete.

Coalesce repeated requests for the same repository, PR, head and generation.
Record new inputs arriving during evaluation so one follow-up uses the latest
state. Use bounded workers and fair scheduling across repositories for org
recomputes and manual backfills. Release database transactions before forge
calls. Apply the same model to retries and recheck eligibility before writing.

With 275 dormant PRs, activation may page the forge listing but must start
zero head evaluations and issue zero per-PR publication lookups or writes.
After one head changes, only that PR becomes eligible. Measure SQL calls,
configuration reads and forge requests separately for each case.

### 5. Forge publication and ownership

The proposed [ADR-068 §6](068-unified-forge-pr-gate-and-comment-ux.md)
amendment retains the `hibou/security` context. Use the same ownership
checks for updates and retirement.

| Provider | Publication contract |
|---|---|
| GitHub App | Match a Check Run by head SHA, name and this App's ID. Update the owned run or create one after a successful lookup. Use a summary, up to 50 annotations per request and an App-owned sticky comment. |
| GitHub OAuth | Publish a commit status only. |
| GitLab and Forgejo | Publish a commit status and maintain a comment owned by the authenticated bot. |

The sticky marker `<!-- hibou:quality-gate -->` identifies the comment's
purpose. Verify the author independently. Ignore other authors and retry
failed identity or listing requests before creating another comment.
Use ADR-068 for rendering, the 140-character status budget, producer coverage
and untrusted display text.

### 6. Deep link to triage
The commit status `target_url` / check-run `details_url` point at the SPA PR gate
page (`/orgs/:provider/:slug/repos/:repoSlug/pulls/:pr`), where a user can see the
reasons and dismiss / add a VEX statement — which triggers §4 and flips the check.

### 7. Read endpoint
`GET /{provider}/{slug}/repos/{repoSlug}/pulls/{pr}/gate` (`handleGetPRGate`) returns
the persisted `pr_checks` row, falling back to an on-demand computation when nothing
has been posted yet. Read-only; never affects a build.

### 8. CLI build-break is an opt-in escape hatch (default OFF)
`hibou gate` (opt-in `--fail-on-gate`, default false) polls the read endpoint and
exits non-zero only when explicitly asked to. It exists for environments without the
server↔forge loop (no App/OAuth configured, air-gapped CI), **not** because any forge
lacks a requirable check. Default and unset → always exit 0.

## Consequences

- Dismissing a false positive requests a fresh verdict without rerunning CI.
  Other outstanding findings can still block the gate.
- The commit status remains the portable mechanism; GitHub gets a richer check when
  App mode is configured; nothing regresses for GitLab/Forgejo.
- Gate results are now durable (`pr_checks`), enabling idempotent updates, a retry
  loop, and a UI/CLI read model.
- Manual gate **override** (admin/`release_manager`) is implemented:
  `POST .../pulls/{pr}/gate/override` persists to `pr_checks` override columns, and
  `GatePublisher.applyGateOverride` forces the published outcome so the check flips
  live (audit-logged `gate.override`).
- The concurrent DB refactor squashed all migrations into `00001_initial_schema`;
  `pr_checks` and its override columns live there — there is no separate migration
  file for this feature.
- Live UI: a `gate.updated` WebSocket broadcast pushes gate changes to the PR page
  (cross-replica via the WS fanout's Postgres LISTEN/NOTIFY bridge); the UI poll is
  now a fallback. The PR webhook triggers recompute on a new head.
- **Still deferred:** a check-run `requested_action` re-run button; server-handler
  tests that need a test Postgres.

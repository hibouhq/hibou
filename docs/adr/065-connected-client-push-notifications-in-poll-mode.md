# ADR-065: Connected-Client Push Notifications ("Push Hints") for Outbound-Only (`poll`) Deployments & Secret Scanning

## Status

Proposed (2026-12-12). Extends [ADR-054](054-github-without-webhooks.md)
(`event_mode: poll` / `hybrid` reconciliation),
[ADR-062](062-ide-fouine-integration-and-ux.md) (Connected Mode IDE & `hibou lsp`),
and [ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md)
(Kingfisher bare-mirror secret scanning & deleted-branch commit fallback), and
[ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md) (zero-CI
server-side Fouine SAST/IaC & CI coexistence).
Complements [ADR-010](010-secret-scanning.md) (secret scanning & push blocking),
[ADR-018](018-forge-native-quality-gate-checks.md) (forge quality gates),
[ADR-042](042-ide-extensions.md) (`hibou lsp` protocol),
[ADR-043](043-cli-browser-login-device-flow.md) (API token presets), and
[ADR-045](045-built-in-dependency-inventory.md) (built-in dependency inventory).

## Context

In air-gapped, private-network, VPN-only, or policy-restricted installations
(`event_mode: poll` under [ADR-054](054-github-without-webhooks.md)), the forge
(GitHub, GHES, GitLab, Forgejo) cannot initiate inbound HTTP webhook connections
to the Hibou server. Instead, Hibou polls the forge outbound on fixed timers:
every `5 minutes` for `pull_requests`/`builds` and every `30 minutes` for
`refs`/`releases`/inventory.

At the same time, developers and local coding agents running **Connected Mode**
(`hibou lsp` in VS Code / JetBrains, the `hibou` CLI, or local Git hooks) **already**
maintain outbound authenticated HTTPS connectivity to the Hibou server using
API tokens (`PresetReadOnly`, `PresetTriage`, or `PresetCLI` in
[`internal/apitoken/presets.go`](../../internal/apitoken/presets.go)) and observe
`git push` events immediately on developer workstations.

Relying exclusively on `ADR-054`'s periodic polling creates four concrete gaps
for latency and secret scanning:

1. **Up to 30-minute post-push feedback stall:** After `git push`, server-side
   **Fouine SAST/IaC ([ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md))**,
   **Kingfisher secret scans ([ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md))**,
   **dependency extraction / advisory SCA ([ADR-045](045-built-in-dependency-inventory.md))**,
   PR quality gate evaluations, and `hibou lsp` server snapshots sit idle until
   the next `refs` or `pull_requests` reconciliation sweep — and today `ADR-045 §4.1.1`
   defers non-default branches (`DepExtractionReasonLazy`) even after reconciliation,
   leaving feature-branch SCA blind until someone opens the Web UI.
2. **Secret-scanning blind spots between polls ([ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md) Limits #1 & #3):**
   Periodic `refs` polling only snapshots current branch heads at poll time and
   cannot reconstruct intermediate `before..after` push ranges. A secret pushed
   to a branch at `t = 0` and either overwritten by a force-push (`git push --force`)
   or deleted before the next 30-minute poll (`t = 2m`) is never seen or queued
   for server-side Kingfisher scanning and live API validation.
3. **Loss of exact `from_commit..to_commit` incremental ranges:** Without the
   client's `old_sha..new_sha` push transition, a poll interval spanning multiple
   pushes or rebases falls back to coarse head diffs or `merge-base` scans.
4. **Provider breadth for low-latency wakeups:** Full paginated org-wide
   reconciliation is heavyweight (and currently GitHub/GHES-only under
   `ADR-054`), whereas waking a single enrolled repository for one hinted branch
   and commit range uses minimal API calls and maps cleanly across GitHub,
   GitLab, and Forgejo.

---

## Decision

Introduce **Connected-Client Push Notifications ("Push Hints")**: an additive,
zero-config mechanism by which Connected Mode clients (`hibou lsp` automatically,
plus explicit `hibou notify-push` CLI / `pre-push` hook support) notify the Hibou
server immediately when the user finishes pushing commits to an enrolled remote
repository.

Because outbound polling (`poll`) remains the authority for repository state, a
push hint acts purely as an **untrusted wakeup and commit-range hint** — never an
unverified shortcut that writes authoritative forge state.

```mermaid
sequenceDiagram
    autonumber
    participant Dev as Developer / Agent
    participant Pre as fouine / secret-scan check
    participant Git as Local Git + Forge Remote
    participant LSP as hibou lsp (Connected Mode)
    participant API as Hibou Server (/push-hints)
    participant Worker as Reconciliation + Kingfisher Worker

    Dev->>Pre: git push (pre-commit / pre-push optional guard)
    Pre-->>Dev: clean (or block secret locally before push)
    Dev->>Git: git push origin feat/x
    Git-->>Dev: push succeeds (Git logs "update by push" in refs/remotes/origin/feat/x)
    LSP->>LSP: Detects remote-tracking ref advance + reflog "update by push"
    LSP->>API: POST /api/v1/repos/{id}/push-hints {ref, from_commit, to_commit}
    API-->>LSP: 202 Accepted {delivery_mode, woken, queued_*_scans}
    API->>Worker: Wake forge_reconciliation (refs, pull_requests) + queue SAST, Eager SCA & Secrets
    Worker->>Git: Verify branch/to_commit on trustedCloneURL (GetBranch / fetchMirrorCommit)
    Worker->>Worker: Run Fouine SAST (ADR-066) + Eager SCA/Advisories (ADR-045) + Kingfisher (ADR-063)
    LSP->>API: Status-driven refresh while scan_status != complete (bounded up to 3m)
    API-->>LSP: Updated snapshot, SAST/SCA/Secret findings, & PR gate status in IDE
```

---

### 1. Core Security Invariant: "Untrusted Hint, Forge-Verified Truth"

A push hint is authenticated with a **developer's personal API token**
(`Bearer hibou_pat_...`), never a forge-signed HMAC webhook secret. Accordingly:

1. **Hints NEVER directly mutate authoritative forge state:**
   - A push hint must **never** unconditionally insert or overwrite
     `refs.latest_commit_sha`, `pull_requests` head/target/state, release rows,
     or quality-gate commits.
   - All authoritative ref/PR/release updates in PostgreSQL continue to flow
     exclusively from `forge_reconciliation` outbound API reads (or validated
     webhooks) using the server's bound forge installation credentials
     (`trustedCloneURL` and `forge_repository_bindings`).
2. **Targeted reconciliation wakeup (`forge_reconciliation` + single-ref fallback for GitLab/Forgejo):**
   - Upon accepting a valid push hint for an enrolled repository on a `poll` or
     `hybrid` forge, the server wakes that repository's reconciliation scopes
     (`refs`, `pull_requests`, and `releases` when `ref` starts with
     `refs/tags/`) by extending `RequestRepositoryReconciliation` in
     [`internal/store/forge_reconciliation.go`](../../internal/store/forge_reconciliation.go#L177-L182)
     (currently restricted to `pull_requests` and `builds`): adding `'refs'`
     and optional `'releases'`, setting `requested = true` and
     `next_due_at = LEAST(next_due_at, GREATEST(NOW(), next_wakeup_at))` only when
     `last_error = ''` (and honoring `GREATEST(NOW(), next_wakeup_at)` in
     `FinishForgeReconciliation` so §3's durable 10-second per-repository wakeup
     cooldown holds across replicas).
   - For providers where `forge_reconciliation` has `0` rows for `repo_id`
     (such as GitLab or Forgejo today), the push-hint handler invokes a
     targeted single-ref `forge.Provider.GetBranch` / `GetTag` verification
     during the worker claim instead of silently no-oping on `UPDATE`!
   - Hints are best effort. A `202` acknowledges admission only. A lost
     hint, an unavailable provider or a cooldown must leave normal polling
     intact. Preserve provider backoff and `Retry-After` on all replicas.
     See §3 for the cluster-wide budgets.
3. **Targeted SAST, Eager SCA & Secret Scanning Enqueue (`fouine_scan_jobs`, `dep_extraction_jobs`, `secret_scan_jobs`):**
   - A non-deletion hint can enqueue each enabled engine. Jobs scheduled
     on the same worker volume can share a bare mirror under ADR-066 §2.
     1. **Fouine SAST & IaC ([ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md)):**
        Enqueues `fouine_scan_jobs` for `(ref_name, to_commit)` whenever the
        repository's `sast_mode` runs on `hibou-worker` (`auto` without an
        active CI override, or `worker`), updating `.fpack` CAS summaries in
        `objstore` to reduce snapshot and IDE refresh latency.
     2. **Eager SCA / Advisory & License Analysis ([ADR-045](045-built-in-dependency-inventory.md)):**
        Explicitly overrides `ADR-045 §4.1.1`'s default-branch-only eagerness by
        enqueuing `dep_extraction_jobs` (`reason = "push_hint"`, even on feature
        branches) whenever `dep_inventory.enabled` is active. Because a
        Connected Mode developer actively pushed that branch, CycloneDX
        extraction and downstream `advisory_scan` / license checks run
        immediately rather than staying lazy.
     3. **Secret Scanning ([ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md) & [ADR-010](010-secret-scanning.md)):**
        - *Layer 1 — Preventative pre-push check (before secrets leave laptop):*
          `fouine` (`.rpack` with 602 embedded Kingfisher rules, target `< 30 ms` offline)
          or `hibou secret-scan --range <remote>..<local>`
          (`POST /api/v1/secret-scan/check` via [`cmd/secretscan.go`](../../cmd/secretscan.go))
          blocks secrets prior to push without persisting raw diffs.
        - *Layer 2 — Post-push server scan & verification (including force-push
          and fast branch-deletion races):* When `secret_scan.enabled && secret_scan.on_push`
          is active, the server validates `from_commit`/`to_commit` format
          (`validCommitSHA` / zero SHA) and enqueues `secret_scan_jobs`
          (`incremental` over `from_commit..to_commit`, or `full` merge-base
          delta when `from_commit` is empty / `0000…`).
   - **Forge-verified commit guard before DB snapshot/ref creation (applies to SAST, SCA & Secrets):**
     When a worker claims a hint-initiated `fouine_scan_jobs`, `dep_extraction_jobs`,
     or `secret_scan_jobs` row and `refs` reconciliation has not yet observed
     `to_commit`, the worker **must verify via `trustedCloneURL` / `forge.Provider`**
     that the remote actually serves `to_commit` before scanning or attaching
     findings:
     - **Case A — Current branch or tag.** Verify the named branch head or
       peeled tag commit against the bound forge. Only an exact match permits
       normal processing. Deletions only request reconciliation. A missing
       branch alone cannot distinguish Case B from Case C.
     - **Case B — Commit is no longer the branch tip (force-pushed or deleted
       within seconds of pushing):** Rate-limited (`max 3/min/repo` for
       unreferenced by-SHA fetches) `fetchMirrorCommit` fetches `to_commit` by
       SHA from `trustedCloneURL` and pins it under `refs/hibou/commits/<sha>`
       **strictly inside `hibou-worker`'s pod-local `emptyDir` bare mirror cache**
       (**never** pushed to or created on the user's remote forge repository —
       Hibou uses a read-only clone credential and never runs `git push` — and
       **never** created in the developer's local `.git`; see
       [`internal/secretscan/git_mirror.go`](../../internal/secretscan/git_mirror.go),
       extracted to shared `internal/gitmirror` under [ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md))
       with a **`7-day` TTL** (pruned automatically before local `git gc --auto`
       so unreferenced objects never accumulate unboundedly on worker disks) and
       without overwriting `refs.latest_commit_sha`.
       - Because shared Git object storage on multi-tenant forges (such as GitHub
         public-fork object networks) can serve commits belonging to a sibling
         public fork when queried solely by OID, **secret** findings scanned from
         an unreferenced `fetchMirrorCommit` SHA record provenance
         `source = "client_push_hint"` and **never advance branch head pointers,
         PR gates, or release statuses** — catching secrets pushed and force-pushed
         away for Kingfisher `validate`, `blast-radius`, and `revoke` without
         enabling cross-fork branch spoofing. SAST and SCA runs for an already
         disappeared non-branch commit simply resolve cleanly once `to_commit`
         is no longer a live ref tip (since branch head scans already cover live state).
     - **Case C — The forge cannot serve the requested commit.**
       Record a definitive negative as `unverified_hint` without creating
       refs, snapshots or gate state. Retry transient provider errors within
       the job budget. A timeout cannot establish absence.

---

### 2. Client Detection & Delivery (Zero-Config `hibou lsp` + CLI / Hooks)

No developer should have to edit `.git/hooks` manually to benefit from
Connected Mode push hints. Two complementary emitters share one server contract:

#### A. Zero-Config Watcher in `hibou lsp` (VS Code & JetBrains)

Whenever a user runs `git push` from **any** interface — integrated terminal,
VS Code Source Control view, JetBrains Push dialog, or external Git GUI — Git
updates local remote-tracking state inside `.git/refs/remotes/<remote>/<branch>`,
`.git/packed-refs`, and `.git/logs/refs/remotes/<remote>/<branch>`.

1. **Snapshot & FS/HEAD watcher in `workspace.go`:**
   For each primary repository (and eligible workspace roots tracked by
   [`internal/lsp/workspace.go`](../../internal/lsp/workspace.go)), `hibou lsp`
   records the map of `(remote_name, branch_name) -> sha` initialized via
   [`gitctx.go`](../../internal/lsp/gitctx.go) (`LocalOnly: true`,
   `core.fsmonitor=false`) and re-evaluates on `300 ms`-debounced
   `.git/refs/remotes` / `.git/packed-refs` changes.
2. **Distinguishing `git push` from `git fetch` / `git pull` with zero `git` subprocesses (plus `libgit2`, `jj`, and `--delete`):**
   Watching `refs/remotes/*` alone would trigger false notifications from
   hundreds of developers every time anyone runs `git fetch` or `git pull`, and
   spawning a `git log -g` subprocess per changed ref during a 50-branch
   `git fetch` on Windows (`~40 ms` per `git.exe` spawn) would cause `~2s` IDE
   stalls. Because `.git/logs/refs/remotes/<remote>/<branch>` is a plain-text
   append-only reflog (`<old> <new> <ident> <ts> <tz>\t<reason>\n`), when a
   tracked remote ref changes `old_sha -> new_sha`, `hibou lsp` verifies via
   `os.Lstat` + `filepath.Rel` that the path is a regular file (`mode.IsRegular()`,
   rejecting symlinks, FIFOs, and device nodes in untrusted clones) strictly
   inside `.git/logs/refs/remotes/`, reads the **last `1 KiB` directly in pure
   Go** (`os.Open` + `Seek`, target `< 20 µs`, **zero `git` subprocesses**), and parses
   the tab-delimited `<reason>` of the final line:
   - Accept entries whose reflog `<reason>` begins with **`update by push`**
     (standard `git push`) **or `push`** (used by several `libgit2`-based
     GUIs and Jujutsu `jj git push`), emitting `from_commit = old_sha`,
     `to_commit = new_sha`.
   - Ref advances from `fetch`, `pull`, or `remote prune` are ignored client-side
     in microseconds.
   - **Deleted branches (`git push --delete`):** Because Git deletes both the
     ref and its reflog file (`.git/logs/refs/remotes/<remote>/<branch>`), when
     an individual remote-tracking ref disappears in the `300 ms`-debounced
     snapshot diff outside a multi-ref `fetch --prune` batch (and `.git/FETCH_HEAD`
     mtime was not touched within the debounce window), `hibou lsp` emits a
     ref-deletion push hint (`to_commit = "0000..."`) to wake
     `forge_reconciliation` (`refs` & `pull_requests`) cleanly without queuing a
     scan job or spawning `git`.
3. **Remote matching & privacy checks:**
   - Only fires when the user is signed in (`stateReady` / `stateNoSnapshot`
     with resolved `ws.repoInfo.ID`), `hibou.mode == "connected"`, and the
     pushed remote URL matches the Hibou repository's bound forge host/owner/repo
     via [`parseRemote`](../../internal/lsp/gitctx.go#L137-L165).
   - **Never fires in Local Mode (`hibou.mode == "local"`)**, never sends raw
     source code, file paths, or diffs, and exposes a user setting
     `hibou.notifyPush` (boolean, default `true` in Connected Mode) for full opt-out.
4. **Status-driven bounded IDE refresh (`scan_status`):**
   Fixed timers (e.g., stopping after `25s`) give up before `45–90s` cold
   monorepo scans finish. When `POST /api/v1/repos/{id}/push-hints` returns
   `woken: true` or any `queued_* > 0`:
   - Derive `scan_status` for the repository, ref and commit with indexed
     lookups across enabled engine queues and recorded outcomes. Return a
     compact status without loading inventory or contacting the forge.
     Absence of a queued job alone cannot establish successful completion.
   - Share one refresh loop per watched head per client process. Poll after
     2, 4 and 8 seconds, then every 12 seconds with jitter. Honor longer
     server retry delays. Stop at completion, terminal failure, head change,
     workspace closure or three minutes total. Fetch full results only on
     change. A client timeout leaves server work intact.

#### B. CLI & Autonomous Agent Support (`hibou notify-push` & `pre-push` Helper)

Terminal-only developers, CI scripts, and headless coding agents often push
without an open IDE / `hibou lsp` process:

- **Explicit command:** `hibou notify-push [--remote origin] [--ref refs/heads/feat/x --from <sha> --to <sha>]`
  resolves the current branch/tracking ref and posts to `/api/v1/repos/{id}/push-hints`.
- **Git `pre-push` hook caveat & detached post-push confirm:** Git does not provide
  a native client-side `post-push` hook — `pre-push` executes *before* packfiles
  are sent (`local_ref local_sha remote_ref remote_sha` on stdin). Telling the
  server *before* `git push` completes would race with object upload (`ErrBranchNotFound`).
  Therefore, when installed as a `pre-push` companion, Hibou runs the synchronous
  gate (`fouine` / `hibou secret-scan --range <remote>..<local>`) inline and, if
  clean, forks a detached short-lived `hibou notify-push --wait-remote-ref` helper
  with **`stdin`/`stdout`/`stderr` bound strictly to `/dev/null` and a detached
  session/process group** (critical on Windows and MSYS2 Git so `git push` never
  hangs waiting for inherited hook pipe EOF!), monitoring parent `git` PID exit
  and polling local `.git/refs/remotes/<remote>/<branch>` for up to `30s` until
  `<remote_ref>` reaches `<local_sha>` before sending the hint. If the push is
  rejected or aborted, no hint is sent.

---

### 3. HTTP API Contract, Authorization & Mode Matrix

#### Endpoint

`POST /api/v1/repos/{repo_id}/push-hints`

- **Authorization:** Requires a valid authenticated user or API token authorized
  for repository `repo_id` with read access (`CapCoverage: AccessRead` or
  `CapSecrets: AccessRead`). All three existing device-login presets (`PresetCLI`,
  `PresetReadOnly`, `PresetTriage` in
  [`internal/apitoken/presets.go`](../../internal/apitoken/presets.go#L24-L56))
  already satisfy this requirement — **no token re-issuance or new elevated scope
  is required for Connected Mode users.**
- **Request schema (strictly bounded metadata only, max `16 KiB` body):**
  ```json
  {
    "source": "lsp",
    "updates": [
      {
        "ref": "refs/heads/feature/auth",
        "from_commit": "2b1c9e4f00000000000000000000000000000001",
        "to_commit": "8a4d7c1200000000000000000000000000000002"
      }
    ]
  }
  ```
  Rules: `1..8` updates per request; `ref` strictly validated (`^refs/(heads|tags)/[A-Za-z0-9._/-]+$`,
  rejecting leading `-`, `..`, `@{`, trailing `.lock`, and control chars) and
  normalized via `normalizeStoredRefName`; `from_commit` optional or lowercase
  hex SHA-1/SHA-256 (`^[0-9a-f]{40}([0-9a-f]{24})?$`) / `0000…`; `to_commit`
  lowercase hex SHA-1/SHA-256 (or empty/`0000…` for ref deletion), with `--`
  end-of-options enforced on all worker `git` calls to prevent Git flag
  injection. Requests containing unknown large blobs or invalid refs/SHAs return
  `400 Bad Request`.
- **Response (`202 Accepted`):**
  ```json
  {
    "delivery_mode": "poll",
    "woken": true,
    "queued_fouine_scans": 1,
    "queued_dep_extractions": 1,
    "queued_secret_scans": 1,
    "cooldown_seconds": 10
  }
  ```
- **Per-`event_mode` behavior (keeps clients config-agnostic):**
  | Forge `event_mode` | Server Action on `POST /push-hints` | Rationale |
  |---|---|---|
  | `poll` | Wakes `forge_reconciliation` scopes (cooldown `10s`) + queues forge-verified `fouine_scan_jobs`, eager `dep_extraction_jobs`, and `secret_scan_jobs` for `from_commit..to_commit` | Reduces polling lag and can recover intermediate pushes |
  | `hybrid` | Same wakeup/enqueue, coalescing cleanly via `fouine_scan_jobs_pending_key`, `dep_extraction_jobs_pending_key`, `secret_scan_jobs_pending_key`, and `lockForgeDelivery` | Masks webhook firewall drops or delayed deliveries using idempotent jobs |
  | `webhook` | Records audit metric & returns `202` with `delivery_mode: "webhook"`, `woken: false` (unless an operator opts in via fallback flag) | Avoids redundant forge API traffic when webhooks already deliver pushes |

- **Rate limiting and deduplication.**
  - Serialize admission per repository in PostgreSQL. Use database time and
    a durable next-wakeup timestamp. At most one wakeup per repository every
    10 seconds across replicas. Coalesce additional requested scopes into a
    pending wakeup at the earliest permitted time. Respect later provider
    backoff. A local timer can reduce contention but cannot grant admission.
  - Count Case B fetch attempts separately. Reserve at most three per
    repository in a rolling 60-second window under the same repository lock.
    Persist reservations before network I/O and count failed attempts. A
    restart cannot reset either budget. Defer excess attempts within the job
    deadline and surface incomplete coverage on expiry. Apply user limits
    separately. Test concurrent callers on two replicas and restart one.
  - Bound queued work per repository and tenant independently of the
    wakeup cooldown. Deduplicate before testing available capacity. If a
    request would exceed capacity, reject the whole request before enqueue
    with `429` and `Retry-After`. Clients must not retry superseded heads.
    Release admission locks before any network call.
  - Share an in-flight verification for identical repository binding, ref
    and commit across the three queues. A worker can consume the verified
    observation for that hint. Recheck authoritative state before publishing
    and never treat an old verification as proof of the current head.
  - A suppressed wakeup must not discard a distinct eligible scan. Deduplicate
    by repository, ref, commit and engine. Preserve distinct non-linear
    ranges when coalescing jobs. Client deduplication is local to each process.
    Return actual enqueue counts and set `woken` only for an immediate wakeup.

---

### 4. Security & Privacy Threat Model

| Threat / Edge Case | Mitigation |
|---|---|
| **Fabricated commit SHA / spam requests** | Hint is rate-limited per user + cooldown per repo; worker verifies `to_commit` exists on `trustedCloneURL` before creating any `refs` or `snapshots` rows (`unverified_hint` drops otherwise). |
| **Cross-fork SHA spoofing & mirror disk bloat (GitHub shared object pool)** | `refs.latest_commit_sha`, PR heads, and quality gates are updated **only** from `forge.Provider` API reconciliation (`ADR-054`), never from `client_push_hint`; unreferenced Case-B fetches are rate-capped at `3/min/repo` and `refs/hibou/commits/*` pins expire after `7 days` before `git gc --auto`. |
| **200-developer `git fetch` thundering herd & Windows `git.exe` spawn storm** | `hibou lsp` tails the last `1 KiB` of `.git/logs/refs/remotes/<remote>/<branch>` directly in pure Go (target `< 20 µs`, zero `git` subprocesses) after a `300 ms` debounce and accepts only `update by push` / `push`; ordinary fetches/pulls spawn zero processes and generate zero HTTP requests. |
| **Exhausting GitHub/GitLab API rate limits** | Reconciliation wakeup obeys existing `forge_reconciliation_backoff` + `Retry-After` timers and `10s` per-repo cooldown; hints cannot force API retries during backoff. |
| **Client leaks unpushed local branches/commits or Bearer token on redirect** | `hibou lsp` watches `.git/refs/remotes/<remote>/*` + `update by push`, so only refs that already reached the tracked remote are hinted; zero code/diffs leave the machine unless user explicitly enables `hibou.secretCheck`; client HTTP transport enforces `https://` (except explicit localhost dev) and refuses cross-origin redirects so `Authorization: Bearer` never leaks. |
| **Branch deleted or force-pushed right after push** | Attempt Case B only for a captured head within the shared budget. Record unavailable coverage if retrieval fails. |

---

## Phased Implementation Roadmap

1. **Phase 1 — Server Endpoint, Reconciliation Wakeup & Forge-Verified Enqueue (`hibou`):**
   - Add `POST /api/v1/repos/{repo_id}/push-hints` handler, request validation,
     per-repo cooldown, and `event_mode` dispatch.
   - Extend `RequestRepositoryReconciliation` to wake `refs`, `pull_requests`,
     and optional `releases` scopes for `repo_id`.
   - Enqueue `fouine_scan_jobs` ([ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md)),
     eager `dep_extraction_jobs` (`reason = "push_hint"` -> advisory/license SCA),
     and `secret_scan_jobs` for `poll`/`hybrid` mode with forge commit
     verification prior to creating `refs`/`snapshots` rows (`client_push_hint`
     provenance tracking + `unverified_hint` safe exit).
   - Add PostgreSQL-backed API, concurrency, and spoofed-SHA tests.
2. **Phase 2 — Zero-Config `hibou lsp` Push Watcher & Status-Driven IDE Refresh (`hibou` + `hibou-ide`):**
   - Implement `.git/refs/remotes/**` + `update by push` / `push` reflog (and
     ref-deletion) detection inside `internal/lsp/`, client-side dedup,
     `hibou.notifyPush` opt-out, and `scan_status`-driven coalesced refresh
     (capped at `3m`) after `202` response.
3. **Phase 3 — CLI & `pre-push` Companion (`hibou notify-push`):**
   - Add `hibou notify-push` (direct flags and `--wait-remote-ref` detached
     companion for `pre-push` hooks and coding agents) and document alongside
     [ADR-054](054-github-without-webhooks.md) deployment guides.

---

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| **Trust client `from..to` payloads directly to update `refs`, PRs, and gates** | Allows any authenticated read-level user or compromised laptop token to spoof arbitrary branch heads or gate commits without forge verification. |
| **Send raw git bundles / source patches from the IDE on every push** | Breaks the zero-persistence invariant (`ADR-010`, `ADR-062`), duplicates upload bandwidth over VPN links, and bypasses forge-verified provenance. |
| **Fire push hints whenever `.git/refs/remotes/*` changes (without checking `update by push`)** | Every `git fetch`/`git pull` across a large team would spam Hibou and wake reconciliation for already-known commits. |
| **Require a new `push:write` capability on API tokens** | Breaks zero-config upgrades for existing Connected Mode users (`PresetCLI`, `PresetReadOnly`, `PresetTriage`); read-scoped repo membership plus forge-side verification is strictly stronger and needs no token rotation. |
| **Do nothing and rely solely on `30m` polling + `pre-push` hooks** | Leaves un-hooked IDE/terminal pushes waiting up to 30 minutes and leaves intermediate force-pushed/deleted secrets blind whenever developers don't install local hooks. |

---

## Consequences

- **Positive:**
  - Targets lower latency for connected clients on poll deployments without
    opening inbound ports. Captured ranges can recover intermediate pushes
    when the forge still serves the commits.
  - Zero mandatory developer setup in Connected Mode (`hibou lsp` detects
    `git push` across terminal, VS Code, IntelliJ, and agent sessions using
    existing API tokens).
- **Negative / Costs:**
  - Pushes performed solely from a forge's web UI or unconfigured external bots
    (with no `hibou lsp`, CLI, or hook involved) still fall back to `ADR-054`'s
    `5m`/`30m` periodic reconciliation cycle.
  - Adds a small `Client -> Hibou` HTTP hint + targeted `Hibou -> Forge` ref/commit
    lookup for admitted work. The wakeup cooldown is independent of scan traffic.

---

## Success Criteria

1. **Latency target.** Measure push-to-visible findings for each enabled
   engine on warm and cold mirrors. Report median and p95, queue delay and
   provider backoff separately. Target seconds on a warm, idle worker.
2. **Intermediate pushes.** Exercise a captured head replaced before polling
   with the commit both available and unavailable. Verify scan provenance in
   the first case and explicit incomplete coverage in the second. Dropping
   all hints must still allow the next poll to converge on the current head.
3. **Zero spoofed repository state:** Sending a fabricated SHA or unreachable
   commit to `/api/v1/repos/{id}/push-hints` creates zero `refs`, `snapshots`,
   or gate state rows in PostgreSQL.
4. **Burst load.** Replay the same hint from 200 clients across two
   replicas, then send distinct heads past the configured queue limit.
   Count verification calls, accepted jobs, throttles, oldest job age and
   status reads. Check that duplicate in-flight work coalesces, the other
   repository keeps progressing and backoff survives replica restart.
5. **Zero `git fetch` noise:** Running `git fetch` or `git pull` on 100 connected
   workstations emits `0` `/push-hints` requests.

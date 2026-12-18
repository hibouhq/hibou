# ADR-069: IDE Pre-Commit Change Review UX — Added & Fixed Security Delta Across VS Code and IntelliJ

## Status

Proposed (2026-12-17). Extends [ADR-042](042-ide-extensions.md),
[ADR-046](046-dependency-cli.md), and
[ADR-062](062-ide-fouine-integration-and-ux.md). Aligns with
[ADR-034](034-absence-is-not-resolution.md) (absence is not resolution),
[ADR-045](045-built-in-dependency-inventory.md) (built-in dependency inventory),
[ADR-048](048-depsdev-gossip-signals.md) (cooldown and package policy),
[ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md) (Kingfisher-in-Fouine secrets),
[ADR-064](064-multi-source-license-enrichment-and-precedence.md) (license enrichment and precedence),
[ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md) (distribution profiles and relicensing alerts),
and [ADR-068](068-unified-forge-pr-gate-and-comment-ux.md) (unified 4-domain PR scorecard and worst-verdict package icons),
complements [ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md)
(target-branch config precedence), and extends [`hibou-ide/PROTOCOL.md`](../../hibou-ide/PROTOCOL.md) additively
within `protocol: 1`.

---

## Context

Developers using `hibou-ide` today get live diagnostics and a workspace
Findings panel, yet answering the most frequent pre-commit question — *"what
did my current changes add or fix before I commit?"* — remains awkward across
all three repositories (`hibou`, `fouine`, and `hibou-ide`):

1. **Baseline noise in the Findings panel (`panel.ts` / `panel.js` / `Ui.kt`):**
   - Both the VS Code sidebar (`hibou.findings`) and the IntelliJ tool window
     (`HibouToolWindowFactory`) display the entire repository's findings mixed
     together. Even with `Current File` enabled, developers see long-standing
     baseline issues alongside new ones and have no dedicated view of what
     their working tree or staged diff **added** or **fixed**.
2. **Commit-time visibility gap:**
   - **VS Code:** Developers review diffs and write commit messages in the
     built-in **Source Control (`scm`)** sidebar, not the Hibou Activity Bar
     container. After retiring the manual `scm/title` key button in
     [ADR-062 §5.5](062-ide-fouine-integration-and-ux.md), Hibou has zero
     presence on the commit surface.
   - **IntelliJ / JetBrains:** Developers commit from the **Commit** tool
     window (`Cmd/Ctrl+K`), where [`HibouSecretCheckinHandler`](../../hibou-ide/jetbrains/src/main/kotlin/com/hibouhq/hibou/ide/SecretCheckinHandler.kt)
     only pops up a modal dialog when local/cached secret findings exist on
     ticked files. It surfaces zero inline pre-commit summary, zero SAST/IaC
     regressions, and zero feedback on baseline issues fixed by the change.
3. **No trustworthy delta engine:**
   - `internal/lsp/features.go` (`mergeServerAndLocalPanelFindings`) merges
     local `fouine` diagnostics with the latest server snapshot and annotates
     edited server lines with `"code changed since the scan; may already be fixed"`,
     while [ADR-062 §3](062-ide-fouine-integration-and-ux.md) clears a local
     SAST/IaC squiggle when `fouine` no longer emits it. Neither `hibou lsp`
     nor standalone `fouine lsp` computes a structured baseline-vs-target delta
     (`added`, `fixed`, `unverified`) across `uncommitted`, `staged`, or
     `branch` scopes.
4. **Zero pre-commit feedback on manifest and lockfile edits:**
   - Adding or bumping a dependency in `package-lock.json`, `go.mod`/`go.sum`,
     `Cargo.lock`, `pom.xml`, or `requirements*.txt` gives no pre-commit
     signal on cooldown holds, known-exploited CVEs, or profile-denied
     relicensing until after `git push` and CI.
5. **No local working-tree or staged diff in the CLI (terminal users, AI coding agents, and git hooks):**
   - [`hibou deps diff BASE HEAD`](../../cmd/deps_read.go) only compares two
     already-uploaded server snapshots' component lists, [`hibou deps check`](../../cmd/deps_tools.go)
     checks the whole tree without a baseline delta, `fouine rules diff` diffs
     `.rpack` bundles rather than repository changes, and `hibou secret-scan
     --staged` uploads the raw staged patch to the server. Developers in
     terminal editors (Neovim, Helix, Zed, SSH/tmux), AI coding agents
     verifying edits before committing, and git hooks have no fast local
     `+ Added / ✓ Fixed` diff command.

---

## Decision

Introduce a **single Change Delta Engine** exposed identically across **VS Code**,
**IntelliJ**, and the **CLI (`fouine diff` / `hibou diff`)** — surfacing a
**commit-time surface** right where IDE users commit, a **`Changes` scope** in
the Hibou panel / tool window for deeper inspection, and **first-class CLI
commands** sharing the exact same engine, `.fpack` CAS cache, and
`ChangesResult` JSON contract outside IDEs — while strictly preserving
[ADR-034](034-absence-is-not-resolution.md) honesty and zero uncommitted code
upload.

---

### 1. Dual-Surface UX Architecture (One Delta Engine, Two Native Surfaces)

#### Surface A — Commit-Time Surface (Zero-Click, Right Where You Commit)

##### VS Code: Native `hibou.preCommit` `TreeView` in Source Control (`views.scm`)

Contribute a compact **native `TreeView` (`TreeDataProvider`)** (`id: "hibou.preCommit"`,
`name: "Hibou · Pre-Commit"`) under `contributes.views.scm` in
[`hibou-ide/vscode/package.json`](../../hibou-ide/vscode/package.json) (not a
`webview`, which in VS Code's `scm` container claims fixed split-pane height
even when clean), appearing directly below *Changes* / *Staged Changes* inside
the built-in Source Control sidebar. Surface B (`hibou.findings`) remains the
rich webview.

A native `TreeView` integrates cleanly into the SCM accordion: it renders
`TreeView.description` (`"Uncommitted · ✓3 fixed"`) and `TreeView.badge` (`+N`
added count) directly in the header even while collapsed, displays a 1-line
`TreeView.message` when clean, incurs zero iframe overhead, and supports native
`view/title` scope switching plus inline `view/item/context` actions.

- **Clean state (collapsed or 1-line `TreeView.message`):**

```text
▾ HIBOU · PRE-COMMIT   Uncommitted · ✓3 fixed   [Scope ▾] [↗]
  ✓ 0 new issues across 4 changed files · 3 fixed locally
```

- **Attention state (`TreeView.badge = 2`, auto-expanded `+ Added`):**

```text
▾ HIBOU · PRE-COMMIT  [2]  Uncommitted · +2 · ✓3  [Scope ▾] [↗]
  ▾ + Added (2)
      🔴 Live AWS Secret Key · deploy/env.yaml:14       [Diff] [Suppress]
      🟠 SQL Injection (H-GO-002) · users.go:84          [Diff] [Suppress]
  ▸ ✓ Fixed locally (3)
  ▸ ~ Changed, unverified until CI (1)
```

- **Interactions & platform constraints:**
  - **Scope selector (`view/title`):** 1-click QuickPick/command toggle between
    `Uncommitted` (default), `Staged`, and `Branch`.
  - **Ordering:** `+ Added` items follow [ADR-068 §3](068-unified-forge-pr-gate-and-comment-ux.md)
    priority: *Secrets → Critical/High Code & IaC → Blocking Dependency/License
    issues → Medium/Low*. `✓ Fixed locally` starts collapsed when `added > 0`
    (or shows a single clean summary line when `added == 0` and `fixed <= 5`).
  - **Diff-first click behavior (zero temp files):**
    - Clicking an **`+ Added`** row opens the editable target file at `range.start`
      (with an inline `Open Diff` action comparing `<baseRef>:<oldPath>` vs target).
    - Clicking a **`✓ Fixed locally`** row opens a read-only **before/after diff
      view** anchored at `baselineRange` (`<baseRef>:<oldPath>` vs target),
      because the removed vulnerable lines no longer exist in the target buffer.
    - Diffs open through native IDE primitives with zero temporary files on
      disk: `vscode.git` `toGitUri(uri, baseCommit)` + `vscode.diff` (with a
      read-only `hibou-base:` `TextDocumentContentProvider` fallback when
      `vscode.git` is unavailable) in VS Code, and `DiffManager` with `Git4Idea`
      `ContentRevision` / `DiffContentFactory` in IntelliJ.
    - Inline actions trigger `hibou.suppress` or `Open in hibou` (when a server
      match exists), and the header `[↗]` action opens the full Hibou panel on
      the `Changes` scope.
  - **No fake commit veto in VS Code:** `vscode.git` provides no synchronous
    pre-commit veto API. The SCM view therefore acts as a **live pre-flight
    checklist**, paired with:
    1. **Status-bar composition ([ADR-062 §2](062-ide-fouine-integration-and-ux.md)):**
       When `changedFiles == 0` (or `added == 0 && fixed == 0`), the status bar
       stays identical to ADR-062 §2. When a delta exists, append a compact
       suffix (`· Δ +N`, `· Δ +N · ✓K`, or `· Δ ✓K`), applying warning
       background **only** on a failed PR gate or when `added` matches
       `hibou.preCommit.blockOn`, and
    2. An explicit, opt-in **`Install Pre-Commit Guard`** command deferred to
       **Phase 3** (wrapping `fouine diff --staged --fail-on secret` /
       `hibou diff --staged --fail-on secret` in `cmd/`, reusing the exact same
       diff engine; Phase 1 remains strictly zero-hook).

##### IntelliJ / JetBrains: Native Commit Tool Window Integration

Evolve [`SecretCheckinHandler.kt`](../../hibou-ide/jetbrains/src/main/kotlin/com/hibouhq/hibou/ide/SecretCheckinHandler.kt)
into `PreCommitCheckinHandler.kt` (registered in
[`hibou-vcs.xml`](../../hibou-ide/jetbrains/src/main/resources/META-INF/hibou-vcs.xml)
via `CheckinHandlerFactory`, compatible with `sinceBuild` 242 across both the
non-modal Commit tool window and the modal Commit dialog; adopting the
asynchronous `CommitCheck` API where platform build supports it):

- **Commit-mode awareness (Changelists vs Git Staging Area):**
  1. **Changelist mode (IntelliJ default):** Flushes/syncs unsaved
     `FileDocumentManager` buffers to the LSP first and queries `hibou/changes`
     (`fouine/changes`) with `scope: "uncommitted"` and `paths` set to
     `panel.virtualFiles` (evaluated at full-file granularity when partial
     changelist chunks are ticked).
  2. **Git Staging Area mode:** Queries `scope: "staged"` with the ticked staged
     paths so unstaged working-tree edits are ignored.
- **Live summary strip in the Commit tool window (`getBeforeCheckinConfigurationPanel()`):**
  - Renders `"Check changes with hibou"` (checked by default) alongside a live
    inline status scoped strictly to `panel.virtualFiles`, e.g.:
    - `✓ 0 new · 2 fixed`
    - `⚠ 1 secret, 1 high added · 2 fixed` + clickable **`Review`** link
      (opens the `hibou` tool window directly on the `Changes` scope).
- **Commit-time behavior (`beforeCheckin()`):**
  - Controlled by `hibou.preCommit.blockOn` (`"secrets"` [default] |
    `"secrets-and-critical"` | `"off"`):
    - **Clean or advisory-only:** Commits silently (`ReturnResult.COMMIT`) with
      zero modal interruption (optionally emitting a subtle non-blocking
      balloon when baseline findings were fixed).
    - **Matching blocking category:** Pauses the commit with a focused 3-option
      `Messages.showDialog` showing the Added vs Fixed summary and up to 6 top
      blocking items: **`Review in hibou`** (`defaultOptionIndex = 0`, cancels
      commit and opens the `hibou` tool window filtered to the commit's delta),
      **`Cancel`** (mapped to `Esc`), and **`Commit Anyway`** (never default or
      `Esc`-bound, avoiding `showYesNoDialog` button-index pitfalls).

#### Surface B — Hibou Panel / Tool Window (`Changes` Scope Mode)

Extend the main Hibou panel in both VS Code ([`panel.ts`](../../hibou-ide/vscode/src/panel.ts) /
[`panel.js`](../../hibou-ide/vscode/media/panel.js)) and IntelliJ
([`Ui.kt`](../../hibou-ide/jetbrains/src/main/kotlin/com/hibouhq/hibou/ide/Ui.kt))
with a top-level **Scope switcher** (named distinctly from the `All | Code | IaC | Deps | Secrets`
domain tabs directly below it):

- **`Changes`** *(with sub-selector: `Uncommitted` [default] | `Staged` | `Branch`)*
- **`Workspace`** *(existing repository-wide view)*
- **`Current File`** *(folds the existing `Current File` checkbox cleanly into
  the scope control)*

Inside `Changes` scope, both IDEs render:
1. A compact **4-Domain Scorecard** reusing [ADR-068 §2](068-unified-forge-pr-gate-and-comment-ux.md)'s
   domain names and verdict vocabulary (*Code & IaC*, *Secrets*, *Dependencies*,
   *Licenses*), showing `Added`, `Fixed`, and explicit domain state (`Clean`,
   `Added`, `Fixed`, `Not evaluated`, `Stale`).
2. Grouped **`+ Added`**, **`✓ Fixed locally`**, and **`~ Unverified (changed)`**
   sections preserving full panel capabilities: multi-hop taint `codeFlow`
   traces, CVSS/EPSS scores, `Group by: File | Severity | Rule`, search/preset
   filtering, native suppression (`hibou.suppress`), server triage
   (`hibou.triage`), and `Auto` / `Manual` rescan controls.

##### Cross-IDE State Matrix (VS Code SCM / IntelliJ Commit + Hibou Panel)

| Workspace / Delta State | VS Code SCM View & Status Bar | IntelliJ Commit Strip & `beforeCheckin` | Hibou Panel (`Changes` Scope) |
|---|---|---|---|
| **No changes in scope (`changedFiles == 0`)** | When `scope == "staged"` & `unstagedFiles > 0`: neutral `"Nothing staged yet (N unstaged files)"` (never green `✓ Clean`); else `"No local changes in scope"` | No ticked files / nothing staged · commits normally | `"No changes in this scope"` (or `"Nothing staged yet — N unstaged files"` + `[Switch to Uncommitted]`) |
| **Clean (`changedFiles > 0`, `0 added, 0 fixed`)** | 1-line `✓ Clean — 0 new issues across N files` · neutral bar | `✓ 0 new` · commits silently | `No new or fixed findings in current changes.` |
| **Clean with fixes (`0 added, K fixed`)** | `✓ Clean · K fixed locally` (collapsed or 1-line summary) · neutral bar | `✓ 0 new · K fixed` · commits silently | Scorecard + `✓ Fixed locally (K)` list |
| **New advisory findings (`added > 0`, none matching `blockOn`)** | Auto-expands `+ Added (N)` · neutral status bar `hibou: +N new` | `⚠ N new (advisory)` · commits silently | Scorecard + `+ Added` & `✓ Fixed` lists |
| **New blocking findings (matches `blockOn`)** | Auto-expands with `🔴` / `🚫` badge · warning status bar | `⚠ N blocking` · pauses commit (`Review in hibou` / `Commit Anyway` / `Cancel`) | Scorecard + prioritized `+ Added` items |
| **Manual mode stale (`rescanStale`)** | `Outdated — files changed` + `[Rescan]` button | Runs bounded on-demand scan (≤ 3 s) on `beforeCheckin` | `Outdated` pill + primary `[Rescan]` button |
| **Large diff (`> 200 changed files`)** | `Showing first 200 files (N skipped)` note | Same truncation banner; `beforeCheckin` scopes to ticked files first | `Truncated` banner + `[Run hibou diff --all-files]` hint |
| **Untrusted workspace** | Collapsed trust card (`Trust workspace to check changes`) | Skips local execution (`Trust project`) | Trust notice card ([ADR-062 §4.3](062-ide-fouine-integration-and-ux.md)) |
| **Non-git folder / no `HEAD` yet** | No-`HEAD` scans changed files against empty baseline (`fixed = 0`); non-git shows calm empty state | No-`HEAD` treats all ticked-file findings as `added` | Clean baseline-free `Changes` list or calm empty card |

---

### 2. Diff Scopes & Git Baseline Semantics (`uncommitted` | `staged` | `branch`)

Git invocations in `hibou lsp` run through [`internal/gitexec`](../../internal/gitexec/git.go),
while standalone/child `fouine-lsp` uses an equivalent hardened Rust `git_safe`
runner enforcing the exact same flag and environment contract (`--no-optional-locks`,
`-c core.fsmonitor=false`, `-c core.hooksPath=/dev/null`,
`-c core.attributesFile=/dev/null`, `-c diff.external=`,
`-c protocol.ext.allow=never`, `--no-textconv` on `git diff`,
`GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`, and
`LANG=C`) so neither server ever prompts, runs repo hooks, or takes optional
index locks:

1. **`uncommitted` (default):**
   - **Baseline:** `HEAD` blobs (streamed via `git cat-file --batch-check` +
     `git cat-file --batch`).
   - **Target:** Current working-tree files on disk, overlaid with unsaved
     in-memory editor buffers for open documents.
   - **Changed-file discovery:** `git status --porcelain=v1 -z -unormal` plus
     bounded `.gitignore`-aware traversal of untracked directories (reusing
     `fouine-worker`'s ignore walker and stopping at the 200-file interactive
     cap unless `--all-files` is set in CLI mode), avoiding `-uall` stalls on
     large untracked trees.
2. **`staged` (exact commit payload):**
   - **Baseline:** `HEAD` blobs.
   - **Target:** Strictly git index blobs (`:<newPath>`) discovered via
     `git diff --cached --name-status -M -z HEAD` (or `git ls-files --cached -z`
     when `HEAD` does not exist yet), streamed in one `git cat-file --batch-check`
     + `git cat-file --batch` pass per side (skipping blobs `> 8 MiB` before
     reading bytes) rather than spawning per-file subprocesses.
   - **Partial-staging invariant (`git add -p`):** `staged` MUST analyze the
     index blob, **never** the working-tree file or unsaved editor buffer. That
     guarantees unstaged edits neither hide a staged secret nor raise false
     alarms on clean staged hunks.
3. **`branch` (pre-push PR preview):**
   - **Baseline:** `merge-base(HEAD, <targetBranch>)` blobs, where
     `<targetBranch>` comes from the Connected Mode repository's configured
     default branch when known, falling back locally to `refs/remotes/origin/HEAD`
     → `main` → `master`.
   - **Target:** Working tree (+ unsaved open buffers), giving an early preview
     of the [ADR-068](068-unified-forge-pr-gate-and-comment-ux.md) PR delta
     before pushing.

#### Git Edge Cases

- **Initial repository (no `HEAD`):** Baseline is empty; every finding in
  changed/staged files is reported as `added` (`fixed = 0`).
- **Renamed files (`-M`):** `oldPath -> newPath` pairs are tracked explicitly
  so moving a file with an existing finding maps baseline `(ruleId, oldPath)`
  to target `(ruleId, newPath)` via `lineMap` instead of producing spurious
  `+N added / ✓N fixed` churn.
- **Deleted files:** Baseline findings in deleted files are credited as `fixed`
  (`resolution: "removed"`) for SAST/IaC/file-scoped secrets, **except**
  git-history secrets (`history: true`), which remain unfixed until rotated.
- **Detached `HEAD`:** `uncommitted` and `staged` work identically against
  `HEAD`; `branch` falls back to `origin/HEAD` / `main` / `master` or reports
  `baselineUnavailable` if no merge-base exists.
- **Monorepo subdirectory workspaces:** Resolve `git rev-parse --show-toplevel`
  and `--show-prefix` so opening a subdirectory of a git repository maps
  git-toplevel blob paths (`<prefix><relPath>`) cleanly onto workspace-relative
  `RepoPath`s and scopes results to the opened workspace root.

---

### 3. Honest "Added" vs "Fixed" vs "Unverified" Delta Engine (ADR-034 Compliance)

#### A. Single-Scanner Local Delta Engine (`fouine-lsp` Only — Used in Both Modes)

`fouine-lsp` is already the **single local code, IaC, and secret scanner**
in both standalone Local Mode and supervised Connected Mode
([ADR-062 §3](062-ide-fouine-integration-and-ux.md)). `hibou lsp` **never**
duplicates local scanning or runs a second SAST/secret analyzer; instead,
`hibou/changes` delegates code/IaC/secret delta computation to `fouine/changes`
over `fouineBridge` (`internal/lsp/fouine_bridge.go`) and layers Connected-Mode
server context on top:

- **Reuse live target findings (`uncommitted` / `branch`) with strict Tier-A / Tier-B separation:**
  `fouine-lsp` reuses live `self.last_findings` for the working-tree/open-buffer
  target side of `uncommitted` and `branch`, requiring **zero duplicate scan**
  while preserving [Fouine ADR-009](../../fouine/docs/adr/009-incremental-salsa-lsp-and-ide-integration.md)'s
  two-speed analysis boundary:
  - **While typing unsaved buffers (`didChange`, Tier-A):** Fast (`< 10 ms`)
    per-buffer CST, secret, and intra-file multi-function taint findings—plus
    existing cross-file findings carried forward with line-shifted ranges and
    live suppression checks—update `Changes` immediately without blocking the
    single-threaded stdio JSON-RPC loop.
  - **On save (`didSave`), git stage (`staged`), JetBrains commit (`saveAllDocuments()`), and CLI (`fouine diff` / `hibou diff`, Tier-B):**
    Incremental workspace `SymbolGraph` and SCC taint propagation solve new
    cross-file flows (re-solving only affected SCCs with
    `CallableSummary::semantic_digest()` early cutoff).
  - **Why `fouine/changes` does not rebuild the cross-file graph on unsaved keystrokes:**
    Rebuilding the workspace `SymbolGraph` and running `stitch_findings` inside
    a pull query on every keystroke causes head-of-line blocking on `fouine
    lsp`'s single-threaded stdio loop (stalling hovers and Quick Fixes on
    half-typed ASTs), wastes CPU/battery, and would desynchronize `Changes`
    counts from editor squiggles (since read-only pull queries must not emit
    `textDocument/publishDiagnostics`). Git staging and commits operate on saved
    files anyway, and JetBrains explicitly flushes `saveAllDocuments()` before
    running pre-commit checks.
- **Changed-file-only baseline scratch overlay (`fouine/changes`):**
  Scanning a single baseline file in isolation breaks multi-file IaC rules
  (`evaluate_iac_graph_rules` across Helm `Chart.yaml` + `values.yaml` +
  templates, or Terraform `variables.tf` + `main.tf`) and cross-file taint
  (`solve_taint_summaries`). Inside `fouine/changes`, `fouine-lsp` evaluates
  the baseline (and staged index blobs when `staged` differs from the buffer)
  in a non-mutating scratch overlay (without overwriting live
  `cached_summaries`) by substituting changed files' `<baseRef>` blobs —
  re-inserting deleted files and omitting newly added files — over the
  workspace's unchanged `UnitFacts`, IaC buffers, and `.fpack` CAS
  `CallableSummary` graph.
- **Cross-file taint sink attribution:** On both baseline and target, include
  every workspace finding whose primary `path` **or any `codeFlow` hop**
  touches a changed file, so introducing a taint source in `api/users.go` that
  flows into an unchanged sink in `store/users.go` still surfaces in `+ Added`.
- **Baseline blob cache & algorithmic fast paths (`O(|changed_files|)`):**
  1. **Blob & overlay cache:** Unchanged baseline overlays and per-blob
     secret/CST results are cached in memory keyed by `(baseBlobSHA, rulePackDigest)`
     (and overlay tree digest), making live typing in `uncommitted` mode fast on
     the baseline side.
  2. **`CallableSummary` semantic-digest early cutoff:** Compare baseline vs
     target `CallableSummary::semantic_digest()` for changed code files. When
     exported callable summaries do not change (~95% of function-body edits),
     skip cross-file reverse-caller SCC cone solving entirely; when an exported
     summary changes, hydrate untouched callers lazily from the shared on-disk
     `.fpack` CAS without parsing untouched source files.
  3. **Zero-IaC fast skip & enclosing-module scoping:** Skip
     `analyze_iac_workspace` / `evaluate_iac_graph_rules` completely when zero
     IaC files changed (`0 ms`); when IaC files changed, load sibling IaC files
     only from the enclosing chart/module root (`Chart.yaml`,
     `kustomization.yaml`, or Terraform module directory) rather than unrelated
     IaC directories across a monorepo.
- **Identity matching & line-drift cancellation** (mirroring
  `internal/delta/delta.go` `cancelIdentityPairs` / `cancelLineDriftPairs` and
  `internal/lsp/linemap.go`):
  1. **Exact match:** Same `(ruleId, matchBasedId)` across baseline and target
     (accounting for renames) → `unchanged`.
  2. **Line-drift cancellation:** Same `(ruleId, mappedPath)` where
     `lineMap.mapRange(start, end)` maps the baseline range to the target range
     with `edited == false` → `unchanged` (eliminating false `+1 added / ✓1 fixed`
     when lines are inserted or removed above an existing finding).
  3. **Added:** Present in target only, not suppressed by an in-source
     directive (`#nosec`, `nosemgrep`, `fouine-ignore`), and not suppressed/accepted
     on the Hibou server → `added`.
  4. **Fixed (`confidence: "verified_local"`):** Present in baseline only when
     `fouine` cleanly parsed and analyzed the target file (or when a valid
     in-source suppression directive now covers that range → `resolution: "suppressed"`).
  5. **Parse/budget failure guard:** If the target buffer fails to parse or
     hits an analysis budget limit, baseline findings in that file MUST be
     classified as **`unverified`** (`confidence: "unverified"`), **never** `fixed`.
  6. **Policy & scanner config modification honesty ([ADR-066 §2](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md),
     [ADR-068 §3.5](068-unified-forge-pr-gate-and-comment-ux.md)):** When
     `.hibou.yaml`, `.fouine.yaml`, `.fouineignore`, or `.fouine/` is modified
     in the diff, `ChangesResult.configModified` is `true` (rendering an
     advisory callout: *"Policy or scanner config modified — PR gate enforces
     target-branch config"*), and any baseline finding that disappeared solely
     because a modified `.fouineignore` excluded its path is classified as
     **`unverified`** (`reason: "excluded_by_modified_config"`), **never** as
     `✓ Fixed locally`.

#### B. Connected Mode Server Enrichment (`hibou lsp` via `fouineBridge`)

In Connected Mode, `hibou lsp` calls `fouine/changes` on its supervised
`fouineBridge` child (or reports `code`/`iac` as `not_evaluated` if local
`fouine` is disabled or unavailable) and enriches the result with server
snapshot state (`ws.findings`):

- **Triage & suppression masking:** Server `accepted` / `false_positive` /
  `suppressed` decisions mask matching local findings so accepted baseline
  items do not reappear as regressions.
- **Unpushed-commit alignment (`snap.Commit` vs `HEAD`):** Server findings map
  via `findingCommit(f, snap.Commit)` (`internal/lsp/features.go`). When `HEAD`
  is ahead of `pickedSnapshot.Commit` (`snap.AtHead == false`), `uncommitted`
  and `staged` scopes classify a non-Fouine server finding as `unverified`
  **only** if its mapped lines in `HEAD` were further modified in the target
  (`HEAD -> target`), preventing already-committed edits in `snap.Commit..HEAD`
  from repeating as uncommitted churn on every subsequent commit (those
  edits appear in `branch` scope instead).
- **Shared Fouine / rule-mapped findings (in-place enrichment, no double counting):**
  When a `fouine/changes` row (`added` or `fixed`) matches a `ws.findings`
  server snapshot row by `(ruleId, matchBasedId)` or `(ruleId, path, baselineLine ± 3)`,
  `hibou lsp` enriches that single row **in place** (`origin: "merged"`,
  attaching `fingerprint`, `webUrl`, `cvss`/`epss`, or dropping/dimming it when
  server triage is `accepted` / `false_positive`) rather than emitting a second
  duplicate entry.
- **Non-Fouine CI findings ([ADR-034](034-absence-is-not-resolution.md) strict guard):**
  If a server-only third-party finding (e.g., Semgrep, Gosec, Bandit, Trivy)
  sits on lines edited in the active scope (`lineMap.edited == true`), `hibou lsp`
  classifies it as **`unverified`** (`"Code changed — re-checked on next CI scan"`),
  **never** as `✓ Fixed`.
- **Git-history secrets (`history: true`):** Deleting or editing a line in the
  working tree does not scrub git history; these remain flagged as persistent
  history warnings (`rotate / rewrite history`), never `✓ Fixed`.

#### C. Explicit Domain Coverage Honesty

Each domain in `ChangesResult.domains` (`code`, `iac`, `secrets`, `dependencies`,
`licenses`) carries an explicit status:
`clean | added | fixed | not_evaluated | stale`, plus an optional `note`
(e.g., `"Dependencies & licenses checked in Phase 2 / CI"` in Local Mode or when
no manifest changed). Unevaluated domains **never** display a green `✓`.

---

### 4. Phase 2 — Pre-Commit Dependency & License Preview (Connected Mode, Stateless)

When a change touches supported dependency manifests or lockfiles
(`package-lock.json`, `go.mod`, `go.sum`, `Cargo.lock`, `pom.xml`,
`requirements*.txt`, `pyproject.toml`, etc.) and `hibou.preCommit.checkDependencies`
is `true`:

1. **Local manifest/lockfile diff with registry-config overlay in `hibou lsp`:**
   - Runs `internal/depinventory` in memory over the baseline and target blobs
     (zero builds, zero `npm`/`mvn`/`pip` execution) to extract `(name, version,
     purl, binding, shippedHint, scopes)` tuples and compute structured
     per-manifest dependency transitions (`op: "added" | "updated" | "removed"`,
     `path`, `extractor`, `purl?`, `previousPurl?`, `scopes?`, `binding?`,
     `localLicenses?`, `previousLocalLicenses?`) per producer class.
   - The baseline/target scan overlay MUST include sibling registry and policy
     configuration files (`.npmrc`, `.yarnrc*`, `.cargo/config*`, `pip.conf`,
     `nuget.config`, `settings.xml`, `.hibou.yaml`) so `registryOverride`
     ([`internal/depinventory/artifact_checksums.go`](../../internal/depinventory/artifact_checksums.go))
     detects internal registry overrides and tags `Registry: "private"` /
     `Origin: "private"` locally rather than misclassifying internal packages as public.
   - **Lockfile & policy memoization:** Cache `internal/depinventory` extraction
     by `(manifestContentSHA256, registryConfigDigest)` and memoize
     `/precommit/dependencies` responses by `(repoID, transitionsDigest)` (5-minute
     TTL, cleared on `hibou/refresh`) so editing source files alongside an
     unchanged modified lockfile incurs zero lockfile re-parses and zero HTTP
     requests.
2. **Two-tier privacy-preserving stateless server check:**
   - **Tier 1 (local in `hibou lsp`):** Exclude any transition whose `purl` or
     `previousPurl` has `Origin == "private"`, local/git bindings, or matches
     local `.hibou.yaml` `dependencies.private_namespaces` **before** any
     network call (reporting them locally as `not_evaluated`).
   - **Tier 2 (authenticated Hibou server):** Sends only remaining public-candidate
     `transitions` (capped at `500` transitions per request) to a new stateless,
     read-only **repo-scoped** endpoint:
     `POST /api/v1/orgs/{provider}/{slug}/repos/{repoSlug}/precommit/dependencies`
     (authorized with repo-scoped `needs(apitoken.CapComponents, apitoken.AccessRead)`,
     compatible with `PresetReadOnly`, `PresetTriage`, `PresetCLI`, and
     repo-scoped tokens; persists **zero** rows or snapshots). Sending
     structured `added` / `updated` (`previousPurl -> purl`) / `removed`
     transitions with `path` and `scopes` allows the server to:
     - Compute both newly introduced CVEs (`+ Added`) and CVEs resolved by an
       upgrade or removal (`✓ Fixed`, producer-scoped and verifying that no
       other manifest in the workspace still retains the vulnerable PURL),
     - Detect exact version-to-version upgrade relicensing (`previousPurl` vs
       `purl`, e.g., `Apache-2.0 → BUSL-1.1`), and
     - Apply the repository's `.hibou.yaml` `shipped` / `not_shipped` and
       [ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md)
       product distribution-profile rules after enforcing organization-wide
       `private_namespaces` (`s.policyFor(org, cfg)` /
       `licenseresolve.Eligible`) before consulting cached `deps.dev` / upstream
       metadata.
3. **Evaluated signals & ADR-068 parity:**
   - **Package policy & cooldown** (`internal/packagepolicy`, [ADR-048](048-depsdev-gossip-signals.md)):
     reports cooldown holds (`⏳` + fixed UTC expiry) and malicious/unpublished holds (`🚫`).
   - **Vulnerabilities & KEV:** reports known CVEs/KEV status and minimum safe
     fix version (`≥ X.Y.Z`).
   - **Distribution-profile license & relicensing alerts** ([ADR-064](064-multi-source-license-enrichment-and-precedence.md),
     [ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md)):
     highlights version upgrades that change a package's license into a
     profile-denied license (`Apache-2.0 → BUSL-1.1`).
   - **Rendering rules ([ADR-068 §4](068-unified-forge-pr-gate-and-comment-ux.md)):**
     Worst-verdict package icons (`🚫` > `🔴`/`🟠` > `⏳` > `⚠️` > `✓`),
     static `⚠ deprecated upstream` badge only (never raw registry prose), and
     producer-scoped fix credit (a vulnerability is marked `✓ Fixed` only when
     comparing the same lockfile/manifest producer on both sides).

---

### 5. First-Class CLI Parity Outside IDEs (`fouine diff` & `hibou diff`)

IDE surfaces cannot help developers working in terminal editors (Neovim, Helix,
Zed, SSH/tmux), AI coding agents verifying changes before committing, CI/local
git hooks, or huge refactors that exceed the 200-file interactive cap. Both
CLIs therefore expose the **exact same delta engine and `ChangesResult` JSON
schema** (§6):

1. **`fouine diff` (100% offline, zero Hibou account, Rust):**
   ```text
   fouine diff [--uncommitted | --staged | --branch [<base>]]
               [--path <glob>...] [--all-files]
               [--format text | json | sarif]
               [--fail-on secret | critical | high | any]
   ```
   - Calls the exact same Rust delta core as `fouine/changes` and reads/populates
     the shared on-disk `.fpack` CAS (`~/.cache/fouine` / `~/.cache/hibou/fouine-cache`),
     so cold CLI invocations hydrate precomputed summaries from the IDE (and vice
     versa) without parsing untouched files.
   - Ideal for offline laptops, Neovim/Helix/Zed terminal workflows, and hard
     git `pre-commit` hooks (`fouine diff --staged --fail-on secret`).

2. **`hibou diff` (Connected Mode 4-domain diff with `--offline` fallback, Go):**
   ```text
   hibou diff [--uncommitted | --staged | --branch [<base>]]
              [--path <glob>...] [--all-files] [--offline]
              [--format text | json | markdown]
              [--fail-on secret | critical | high | hold | deny]
   ```
   - Shares an `internal/changes` Go package with `hibou lsp`: invokes `fouine
     diff --format json` for local Code/IaC/Secrets (when `fouine` is
     installed/cached), layers server snapshot triage + [ADR-034](034-absence-is-not-resolution.md)
     `unverified` third-party findings, and runs Phase 2 `depinventory`
     transition diffing against `POST .../precommit/dependencies` (falling
     back cleanly to local-only evaluation when `--offline` or server is
     unreachable).
   - **Relationship to existing CLI commands ([ADR-046](046-dependency-cli.md)):**
     `hibou deps diff BASE HEAD` ([`cmd/deps_read.go`](../../cmd/deps_read.go))
     remains the command for comparing two already-stored server
     snapshots/releases, and `hibou deps check` ([`cmd/deps_tools.go`](../../cmd/deps_tools.go))
     remains the whole-tree pre-install policy gate for CI. `hibou diff` is
     specifically the local `uncommitted` / `staged` / `branch` pre-commit and
     pre-push diff.

3. **Unified output formats & exit codes:**
   - `--format text`: compact 4-domain ANSI scorecard + `+ Added` / `✓ Fixed` /
     `~ Unverified` rows with `file:line`.
   - `--format json`: emits the **exact `ChangesResult` JSON schema** (§6),
     giving AI coding agents, scripts, and external editors one stable contract.
   - `--format markdown` (`hibou diff`): renders an [ADR-068](068-unified-forge-pr-gate-and-comment-ux.md)-compatible
     Markdown scorecard for local PR previews (`hibou diff --branch`).
   - Exit codes matching [ADR-046](046-dependency-cli.md): `0` when clean or
     below `--fail-on`, `1` when any `+ Added` item matches `--fail-on`, `2` on
     usage/config/runtime errors.

---

### 6. Protocol & Settings Extensions (`hibou-ide/PROTOCOL.md`)

All additions remain backward-compatible under `capabilities.experimental.hibou.protocol = 1`
and `capabilities.experimental.fouine.protocol = 1`.

#### A. Connected Mode (`hibou/*`)

- **Capability advertisement:** Add `"hibou/changes"` to
  `capabilities.experimental.hibou.requests`.
- **Request `hibou/changes`:**
  - Params: `{ root?: string, scope?: "uncommitted" | "staged" | "branch", paths?: string[], defaultBranch?: string, includeUnchangedCount?: boolean }`
    (`paths` allows IntelliJ `CheckinProjectPanel` to scope strictly to ticked
    files; `defaultBranch` passes Connected Mode's configured target branch to
    `fouine/changes` for `branch` scope).
  - Result (`ChangesResult`):
    ```jsonc
    {
      "root": "/path/to/repo",
      "scope": "uncommitted",                // "uncommitted" | "staged" | "branch"
      "baseRef": "HEAD",                     // or merge-base SHA / "(initial)"
      "baseCommit": "a1b2c3d4...",           // omitted on initial repo
      "headCommit": "a1b2c3d4...",
      "changedFiles": 4,
      "unstagedFiles": 0,                    // non-zero when scope=="staged" and unstaged edits exist
      "configModified": false,               // true when .hibou.yaml / .fouine* changed
      "truncated": false,
      "stale": false,                        // true when client manual mode has unrescanned edits
      "domains": [
        { "domain": "code",         "state": "added",         "added": 1, "fixed": 2 },
        { "domain": "iac",          "state": "clean",         "added": 0, "fixed": 0 },
        { "domain": "secrets",      "state": "added",         "added": 1, "fixed": 0 },
        { "domain": "dependencies", "state": "not_evaluated", "added": 0, "fixed": 0, "note": "No manifest changes" },
        { "domain": "licenses",     "state": "not_evaluated", "added": 0, "fixed": 0 }
      ],
      "added": [ /* ChangeFinding[] */ ],
      "fixed": [ /* ChangeFinding[] */ ],
      "unverified": [ /* ChangeFinding[] */ ],
      "unchangedCount": 14,
      "error": ""
    }
    ```
  - **`ChangeFinding` normalized wire fields & deterministic ordering:**
    Extends `PanelFinding` with `origin: "local" | "server" | "merged"`
    (normalizing `internal/lsp/features.go`'s `provenance` drift), 0-based
    `range`, optional `baselinePath` + `baselineRange` (enabling diff-anchored
    navigation on `Fixed` items), `delta: "added" | "fixed" | "unverified"`,
    `confidence: "verified_local" | "manifest_diff" | "unverified"`,
    `resolution?: "removed" | "suppressed"`, `reason?` (e.g.
    `"excluded_by_modified_config"`), `blocking?: boolean`, `previousVersion?`,
    `fixedByVersion?`, `licenseTransition?`, and `cooldownUntil?`.
    Arrays (`added`, `fixed`, `unverified`) MUST be sorted by the canonical
    total key `(blocking DESC, severity_rank ASC, domain_order ASC, path ASC, start_line ASC, rule_id ASC, fingerprint ASC)`
    (aligned with [ADR-068 §6.3](068-unified-forge-pr-gate-and-comment-ux.md))
    so rows never jump across refreshes.

#### B. Standalone Local Mode (`fouine/*`)

- **Capability advertisement:** Add `"fouine/changes"` to
  `capabilities.experimental.fouine.requests`.
- **`fouine/changes`:** Accepts `{ root?, scope?, paths?, defaultBranch?, includeUnchangedCount? }`
  and returns the exact same `ChangesResult` shape (with `dependencies` and
  `licenses` reporting `state: "not_evaluated"`). Both VS Code and JetBrains
  reuse one UI renderer across Local and Connected modes, and `hibou lsp` calls
  `fouine/changes` directly via `fouineBridge` in Connected Mode.

#### C. Graceful Degradation on Older Servers

If `hibou lsp` does not advertise `"hibou/changes"` in `requests`:
- VS Code hides the `hibou.preCommit` SCM view cleanly (no false
  `"your hibou server is too old"` warning).
- IntelliJ falls back to the existing `SecretCheckinHandler` behavior.

#### D. Settings

| Setting (VS Code / JetBrains) | Type / Enum | Default | Scope | Purpose |
|---|---|---|---|---|
| `hibou.preCommit.enabled` | `boolean` | `true` | User / Project | Show the VS Code SCM view and IntelliJ Commit summary |
| `hibou.preCommit.defaultScope` | `"uncommitted" \| "staged" \| "branch"` | `"uncommitted"` | User / Project | Default diff scope on startup |
| `hibou.preCommit.blockOn` | `"secrets" \| "secrets-and-critical" \| "off"` | `"secrets"` | Machine / App | Controls IntelliJ commit veto & VS Code status-bar warning highlight |
| `hibou.preCommit.checkDependencies` | `boolean` | `true` | User / Project | Enable Phase 2 stateless dependency & license preview on manifest changes |

---

### 7. Performance Budgets, Optimizations, Freshness & Multi-Repo Ergonomics

- **Latency targets:**
  - Warm LSP delta recompute (`≤ 20` changed files, cached baseline blobs): **`< 100 ms` p95** (typical `< 30 ms` when summaries are unchanged).
  - Cold baseline scan / cold CLI (`fouine diff` / `hibou diff`, `≤ 20` changed files, warm `.fpack` CAS): **`< 250 ms` p95** (`< 500 ms` cold CAS).
  - IntelliJ `beforeCheckin()` hard timeout: **`3 s`** (if exceeded, warns
    non-blockingly or lets the user commit rather than hanging the IDE).
- **Why both LSP and CLI stay fast (no `O(repo)` regressions):**
  - Single `git cat-file --batch-check` + `--batch` stream per pass (zero per-file
    git subprocesses) and bounded `-unormal` + `.gitignore`-aware untracked walk.
  - `CallableSummary::semantic_digest()` early cutoff + lazy `.fpack` CAS
    hydration for untouched callers, and zero-IaC skip / enclosing-module
    scoping for IaC rules.
  - `(manifestContentSHA256, registryConfigDigest)` + `(repoID, transitionsDigest)`
    memoization for Phase 2 dependency checks.
- **Scale & memory caps:** Cap interactive IDE changed-file analysis at **200 files**
  and **8 MiB per blob** (matching `internal/lsp/gitctx.go` `maxShowBytes`).
  Prioritise manifest/lockfiles, then currently open editor buffers, then
  lexicographic paths, and surface `truncated: true` with a hint to run
  `hibou diff --all-files` / `fouine diff --all-files` (where `--all-files`
  lifts the 200-file cap intentionally for batch CLI runs).
- **Pull-based refresh from existing IDE VCS hooks (no backend `.git/index` watchers):**
  Neither `fouine-lsp` nor `hibou lsp` adds a `.git/index` or `.git/HEAD`
  filesystem watcher. Both IDEs already expose native VCS change signals:
  - **VS Code:** `vscode.git` (`repo.state.onDidChange`, already wired in
    [`extension.ts`](../../hibou-ide/vscode/src/extension.ts)) and
    `vscode.languages.onDidChangeDiagnostics` trigger a debounced (`200 ms`)
    `hibou/changes` or `fouine/changes` pull **only** while the `hibou.preCommit`
    SCM tree or `Changes` panel scope is visible (plus a lightweight status-bar
    refresh on save or index change when enabled).
  - **IntelliJ:** `CheckinProjectPanel` (`RefreshableOnComponent.refresh()`)
    and `ChangeListListener` trigger a debounced pull while the Commit tool
    window or `Changes` scope is visible, and query synchronously (≤ 3 s
    timeout) inside `beforeCheckin()`.
- **Cancellation & in-flight coalescing (`$/cancelRequest`):** When a newer
  debounced VCS or diagnostic event fires while a `hibou/changes` or
  `fouine/changes` call is still running, the client cancels the superseded
  request via standard LSP `$/cancelRequest` and both servers abort between git
  and overlay steps so at most one delta runs per workspace and stale responses
  never overwrite newer UI state.
- **`Auto` vs `Manual` rescan parity:** Because both VS Code (`lspMiddleware` in
  [`extension.ts`](../../hibou-ide/vscode/src/extension.ts)) and JetBrains
  (`GATED_MANUAL_METHODS` in [`LanguageServer.kt`](../../hibou-ide/jetbrains/src/main/kotlin/com/hibouhq/hibou/ide/LanguageServer.kt))
  already track `manualDirty` on the client side, no new rescan-mode RPC is
  needed: in `manual` mode the client simply marks the Pre-Commit / `Changes`
  UI `Outdated` without querying `*/changes` until the user clicks `Rescan`
  or commits (calling `syncOpenDocuments()` / flushing buffers first).
- **Multi-repo & sidebar ergonomics ([ADR-062 §5.3](062-ide-fouine-integration-and-ux.md)):**
  - Follows the active editor's primary workspace repository (excluding
    ephemeral agent worktrees such as `.claude/worktrees/` or `.worktrees/`
    unless `hibou.includeWorktrees` is `true`).
  - Designed to render cleanly at `280 px` VS Code sidebar width with
    compact counts and zero horizontal clipping.

---

### 8. Security & Privacy Invariants

1. **Zero uncommitted code upload:** Phase 1 runs 100% locally in `fouine lsp`
   and `hibou lsp`. Phase 2 sends **only** non-private changed/added PURLs and
   license binding digests to a stateless read-only endpoint — never source
   files, patches, or lockfile contents, and stores nothing in PostgreSQL.
2. **Workspace trust enforcement:** Neither `git`, `fouine`, nor `.fouine.yaml` /
   `.fouine/rules` execution occurs in untrusted workspaces
   (`untrustedWorkspaces.supported: false` in VS Code;
   `TrustedProjects.isProjectTrusted(project)` in IntelliJ).
3. **Safe git execution:** `hibou lsp` uses
   [`internal/gitexec`](../../internal/gitexec/git.go) and `fouine-lsp` uses an
   equivalent hardened Rust `git_safe` runner enforcing the same flags
   (`--no-optional-locks`, `-c core.fsmonitor=false`,
   `-c core.hooksPath=/dev/null`, `-c core.attributesFile=/dev/null`,
   `-c diff.external=`, `-c protocol.ext.allow=never`, `--no-textconv`) and
   sanitized environment (`GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`,
   `GIT_CONFIG_NOSYSTEM=1`, `LANG=C`).
4. **Zero raw secret exposure:** Secret findings carry detector/rule ID,
   masked/category label, and `file:line` only — never matched secret text in
   LSP payloads, tooltips, logs, SCM rows, or IntelliJ commit dialogs.
5. **Zero silent `.git/hooks/` mutation:** Pre-commit UI checks never write to
   `.git/hooks/`. CLI git hooks remain strictly explicit user opt-in via
   `hibou hooks install` (wrapping `fouine diff --staged --fail-on secret` /
   `hibou diff --staged --fail-on secret`).

---

### 9. Phased Implementation Plan

1. **Phase 1 — Shared Single-Scanner Delta Engine, IDE Surfaces & Local CLI (`fouine`, `hibou`, `hibou-ide`):**
   - **`hibouhq/fouine` (`crates/fouine-core/`, `crates/fouine-lsp/`, `crates/fouine-cli/`):**
     Implement the shared Rust delta engine (`--batch-check`/`--batch` `git_safe`
     streaming, non-mutating scratch-overlay baseline evaluation,
     `CallableSummary::semantic_digest()` early cutoff, zero-IaC skip /
     enclosing-module IaC scoping, blob-SHA baseline cache, rename-aware
     `lineMap` drift cancellation, cross-file hop attribution, and
     `ChangesResult` serialization), wire `fouine/changes` into `fouine-lsp`,
     and expose **`fouine diff`** in `fouine-cli`.
   - **`hibouhq/hibou` (`internal/changes/`, `internal/lsp/`, `cmd/diff.go`):**
     Extract shared `internal/changes` enrichment (delegating local
     code/IaC/secret diffing to `fouine/changes` via `fouineBridge` in LSP or
     `fouine diff --format json` in CLI, layering server triage masking,
     `snap.Commit..HEAD` alignment, ADR-034 `unverified` third-party findings,
     and `history: true` warnings), register `hibou/changes` in `server.go`, and
     add **`hibou diff`** in `cmd/diff.go` (zero duplicate scanner, zero
     `.git/index` watchers).
   - **`hibouhq/hibou-ide` (`vscode/`):** Add native `views.scm` `hibou.preCommit`
     `TreeView` (`package.json`, `preCommitTree.ts`), add the
     `Changes | Workspace | Current File` scope switcher to `panel.ts` / `panel.js`,
     drive debounced pulls from `vscode.git` / `onDidChangeDiagnostics`, and add
     the compact status-bar delta suffix.
   - **`hibouhq/hibou-ide` (`jetbrains/`):** Evolve `SecretCheckinHandler.kt`
     into `PreCommitCheckinHandler.kt` (`hibou-vcs.xml`) with changelist vs
     staging-area handling, live Commit tool window summary, and safe 3-button
     `Review in hibou` / `Cancel` / `Commit Anyway` dialog, and add the
     `Changes` scope + `Added` / `Fixed` / `Unverified` grouping to `Ui.kt`.
   - **`hibouhq/hibou-ide` (`PROTOCOL.md`, `scripts/compat.mjs`):** Document
     `hibou/changes` and `fouine/changes`, and add handshake assertions.
2. **Phase 2 — Connected Mode Dependency & License Preview (`hibou`, `hibou-ide`):**
   - Implement stateless repo-scoped
     `POST /api/v1/orgs/{provider}/{slug}/repos/{repoSlug}/precommit/dependencies`
     in `internal/server/`, local `internal/depinventory` transition diffing
     with registry-config overlay + content/response memoization in
     `internal/changes` (serving both `hibou/changes` and `hibou diff`), and
     worst-verdict package + relicensing rows in VS Code, JetBrains, and CLI.
3. **Phase 3 — Quality-Gate Preview & Hook Ergonomics:**
   - Optional `.hibou.yaml` threshold preview badge (`"Would fail PR gate"`) in
     Connected Mode and 1-click opt-in `Install Pre-Commit Guard` (`hibou hooks
     install` in `cmd/` wrapping `fouine diff --staged --fail-on secret` /
     `hibou diff --staged --fail-on secret`) chaining safely with Husky /
     Lefthook / `core.hooksPath`.

---

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| **Webview inside VS Code `views.scm` instead of a native `TreeView`** | VS Code `scm` webviews reserve fixed split-pane height even when clean, lack native collapsed `TreeView.badge` / `TreeView.description` header pills, and add iframe overhead for what is primarily a compact status tree. |
| **Hibou sidebar / tool window only (no SCM / Commit integration)** | Developers rarely switch Activity Bar tabs right before committing. Without a view in VS Code Source Control and the IntelliJ Commit tool window, regressions are only discovered after pushing. |
| **Commit surface only (no `Changes` scope in Hibou panel)** | The SCM sidebar (~280 px) and IntelliJ Commit strip lack space for multi-hop taint traces, CVSS/EPSS context, search presets, and triage/suppression workflows. |
| **Upload uncommitted working tree to Hibou server for delta computation** | Violates [ADR-042](042-ide-extensions.md) and [ADR-062](062-ide-fouine-integration-and-ux.md) privacy invariants ("uncommitted local work must never be persisted server-side") and breaks offline workflows. |
| **Scan working tree instead of git index for `staged` scope** | Breaks partial staging (`git add -p`): unstaged edits in the same file would either hide a staged secret or emit false-positive warnings on clean staged hunks. |
| **Mark all edited server-only findings as `✓ Fixed`** | Violates [ADR-034](034-absence-is-not-resolution.md): local `fouine` cannot prove a third-party CI finding (e.g., Trivy or external SAST rule) is resolved without re-running that analyzer. |
| **Re-solve full cross-file `SymbolGraph` inside `fouine/changes` on unsaved `didChange` keystrokes** | Causes head-of-line blocking on `fouine lsp`'s single-threaded stdio loop, burns CPU on incomplete mid-edit ASTs, and desynchronizes `Changes` counts from editor squiggles (which update cross-file flows on `didSave`). Git staging/commits require saved files anyway, and JetBrains flushes `saveAllDocuments()` before checking. |

---

## Consequences

- **Positive:**
  - Developers see **what their changes added or fixed** in under 2 seconds
    right inside VS Code's Source Control view and IntelliJ's Commit tool window.
  - Eliminates noisy baseline findings when reviewing pre-commit changes while
    surfacing positive reinforcement (`✓ Fixed locally`) alongside regressions.
  - Keeps delta logic once across `fouine diff`, `hibou diff`, `fouine lsp`, and
    `hibou lsp` (and reuses the shared `.fpack` CAS), ensuring identical counts
    and ADR-034 semantics across VS Code, Cursor, IntelliJ IDEA, terminal
    editors, CI hooks, and AI coding agents.
- **Negative / Costs:**
  - Adds on-demand baseline/staged blob overlay evaluation in `fouine-lsp` (the
    single local scanner; reused by `hibou lsp` via `fouineBridge`), bounded by
    the `(baseBlobSHA, rulePackDigest)` cache and 200-file / 8 MiB caps — with
    zero duplicate scanner in `hibou lsp` and zero backend `.git/index` watchers.
  - Requires UI additions in both `hibou-ide/vscode` (`views.scm` `TreeView` +
    panel scope bar) and `hibou-ide/jetbrains` (`PreCommitCheckinHandler` +
    tool window `Changes` view).

---

## Success Criteria

- Editing a file to fix an existing Fouine finding and introduce a new one
  displays `+1 added · ✓1 fixed` within `< 300 ms` in both VS Code's Source
  Control `Hibou · Pre-Commit` view and IntelliJ's Commit tool window.
- Running `fouine diff --format json` (Local Mode) or `hibou diff --format json`
  (Connected Mode) produces identical `added`, `fixed`, and `unverified` counts
  and fingerprints to `fouine/changes` and `hibou/changes` on the same working
  tree and staged index, finishing in `< 250 ms` p95 for `≤ 20` changed files
  with a warm `.fpack` CAS.
- Inserting or deleting lines above an existing finding produces `0 added, 0 fixed`
  (zero line-drift churn) in both `uncommitted` and `staged` scopes.
- Partially staging a clean hunk (`git add -p`) while leaving a secret in an
  unstaged hunk reports `Clean` in `staged` scope and `+1 secret` in
  `uncommitted` scope.
- Editing lines of a non-Fouine server-only finding classifies it as
  `Unverified` (never `Fixed`), verifiable via unit tests in `internal/lsp/`.
- Zero uncommitted source code or private PURLs leave the machine in Phase 1
  or Phase 2.

---

## Open Questions

1. **Default collapse threshold for `Fixed locally` in VS Code SCM:** Should
   `✓ Fixed locally` stay expanded up to e.g. 3 items when `added == 0`, or
   always start as a single expandable summary row to keep Source Control ultra-compact?
2. **Offline `branch` base target:** When Connected Mode is offline and no local
   `origin/HEAD` ref is configured, should `branch` scope compare against
   `main`/`master` heuristically or prompt the user to choose the base branch?
3. **JetBrains async `CommitCheck` adoption:** Should `PreCommitCheckinHandler`
   use `CheckinHandlerFactory` uniformly from `sinceBuild` 242, or add a
   version-guarded `CommitCheck` wrapper for non-blocking background progress
   in newer IntelliJ builds?

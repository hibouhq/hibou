# ADR-062: IDE Fouine Integration, Two-Mode Onboarding, and Cross-IDE UX Overhaul

## Status

Accepted and implemented (2026-12-08) across `fouine`, `hibou`, and `hibou-ide`
(`Dockerfile` `fouine` release binary pinning awaits the first tagged `fouine`
release). Extends [ADR-042](042-ide-extensions.md) (lifting its
"Local scanning engine in the IDE" non-goal now that first-party `fouine` exists)
and [ADR-033](033-shared-search-presets.md) (IDE preset management across tiers),
complements [ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md)
(Kingfisher rules compiled into `.rpack` / YAML rules for preventative IDE secret guards),
[Fouine ADR-009](../../fouine/docs/adr/009-incremental-salsa-lsp-and-ide-integration.md),
and [Fouine ADR-014](../../fouine/docs/adr/014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md),
and extends [`hibou-ide/PROTOCOL.md`](../../hibou-ide/PROTOCOL.md) additively
within `protocol: 1`.

## Context

[ADR-042](042-ide-extensions.md) intentionally kept `hibou lsp` server-only:
running `hibou scan` from the editor uploaded snapshots to the Hibou server,
and uncommitted local work must never be persisted server-side. That left two
major usability barriers:

1. **No zero-setup local story.** A developer installing the VS Code or
   JetBrains extension without an active Hibou instance, account, or enrolled
   repository gets **zero diagnostics** and hits dead-end `"Set server"` /
   `"Sign in"` / `"Not tracked"` walls — or worse, startup errors.
2. **Stale feedback loop.** Even for enrolled repositories, developers wait for
   `git push` and CI before seeing SAST/IaC findings on newly written code,
   while `hibou lsp` only maps previous commit snapshots onto working-tree
   edits.

With **`fouine`** (`~15 MB` static Rust binary, `#![forbid(unsafe_code)]`,
`MPL-2.0` engine + `Apache-2.0` embedded 123-rule `default.rpack`, source-only
cross-file taint + Helm/K8s/Terraform/Dockerfile graph analysis, read-only
`.fpack` CAS), Hibou now has a first-party local engine that runs sub-second
without executing builds or sending uncommitted source code over the network.

### Concrete UX and Implementation Defects Found Across All Three Repositories

An audit of `hibouhq/hibou` (`internal/lsp`), `hibouhq/hibou-ide` (`vscode/`,
`jetbrains/`), and `hibouhq/fouine` (`crates/fouine-lsp/`, `crates/fouine-cli/`)
surfaced specific defects that explain the "nothing found" / warning friction
and must be fixed alongside Fouine integration:

#### JetBrains (`hibou-ide/jetbrains`)
- **Unhandled startup exception when unconfigured:** `HibouConnectionProvider.start()`
  (`LanguageServer.kt`) throws `IllegalStateException("Set the hibou server URL in Settings › Tools › hibou.")`
  directly into LSP4IJ whenever a matching file is opened before configuration.
- **`"Nothing to show"` everywhere:** `HibouToolWindowFactory` (`Ui.kt`) is a
  bare `JBList` whose default Swing empty text reads `"Nothing to show"`
  identically for unconfigured, signed-out, untracked, no-scan, offline/error,
  and clean-zero-findings states — with zero onboarding or recovery actions.
- **Broken status bar popup menu:** `HibouStatusWidget.getClickConsumer()`
  (`Ui.kt`) creates the popup with `DataContext.EMPTY_CONTEXT`, while every
  action in `hibou.Menu` (`Actions.kt`) starts with `e.project ?: return`, so
  clicking any menu item in the popup silently does nothing.
- **Null-server `CompletableFuture` NPEs:** `server().thenCompose { it?.findings(...) }`
  and sibling calls in `Ui.kt` / `Actions.kt` pass `null` into `thenCompose`,
  throwing `NullPointerException` when the LSP is not running.
- **Missing workspace trust check:** Unlike VS Code, JetBrains does not check
  `TrustedProjects.isProjectTrusted(project)` before launching `hibou lsp`
  (which executes `git`).
- **Narrow hardcoded file patterns:** `plugin.xml` `<fileNamePatternMapping>`
  lists ~50 exact patterns and misses `Dockerfile*`, `*.tfvars`,
  `requirements*.txt`, `.env.*`, `*.tpl`, `Makefile`, `Jenkinsfile`,
  `*.lock`, and other targets that VS Code (`scheme: "file"`) covers.
- **Stale coverage gutter & missing IDE hooks:** `HibouCoverage` (`Ui.kt`)
  only renders on `fileOpened`, `ToggleCoverageAction`, and settings `apply()`,
  never refreshing on `hibou/statusChanged` or document edits; `hibou/repositories`
  is not sent; `capabilities.experimental.hibou.requests` is not inspected;
  `pasteToken` omits `reloadStatus()`; binary download up to 200 MB has no
  progress indicator.

#### VS Code (`hibou-ide/vscode`)
- **Warning-yellow noise on normal `signedOut`:** `format.ts` sets
  `warning: true` on `signedOut`, painting a yellow warning background in the
  status bar of every window before the developer even decides to sign in.
- **`hibou.signIn` aborts silently when unconfigured:** `signIn()` calls
  `await this.setServer()`, which updates `hibou.server` and returns before
  `onDidChangeConfiguration` triggers `restart()`. `this.server` is still
  `undefined` when `signIn()` checks it next, so login never starts.
- **Misleading `"your hibou server is too old"` warning:** `supports(req)` checks
  `serverRequests.has(req)`. When unconfigured, stopped, or offline,
  `serverRequests` is empty, so clicking the SCM key icon (`Check Staged Changes for Secrets`)
  or remediation commands displays `"your hibou server is too old for this feature. Upgrade hibou to use it."`.
- **Perpetual `"Starting…"` state:** Opening a non-git folder (empty `statuses`)
  or hitting a thrown `client.start()` leaves `this.current()` undefined,
  rendering `"hibou is starting"` in the status bar and a spinning
  `"Starting…"` loader in the Findings panel indefinitely.
- **Duplicate toolbar buttons:** `package.json` (`view/title`) and `panel.js`
  (`.repo-line`) both render `Refresh` and `Open in hibou` icon buttons right
  next to each other.
- **Multi-repo masking bug:** With the default `root: "*"` (`All repositories`),
  if `statuses[0]` or the active editor's repo is `untracked`/`noSnapshot`/`error`,
  `panel.js` renders `emptyState(st)` and hides the entire panel **including
  the repo picker**, blocking access to other `ready` repos in the workspace.
- **Unused `hibou.state` context key & dead `ViewState.tab`:** `extension.ts`
  sets `hibou.state` on every render, but `package.json` never references it
  in Command Palette `when` clauses. `ViewState.tab` defaults to `"code"` and is
  persisted but unused; tabs toggle `type:` query terms, leaving all 3 tabs
  unselected by default with no explicit `"All"` state.
- **Other VS Code hygiene issues:** `hibou.showMenu` lacks coverage ON/OFF
  status, `Restart`, and `Check Staged Changes for Secrets`;
  `remediation-plan.js` `formatToolchain()` hardcodes `"npm "` / `"Node "` for
  Maven and Python repos; `shareGitRepositories()` pushes new `vscode.git`
  listeners onto `context.subscriptions` on every `restart()` without disposing
  old ones.
- **Worktree proliferation & identical repo labels:** `extension.ts`
  `shareGitRepositories()` forwards every repository discovered by `vscode.git`
  (including linked git worktrees inside `.claude/worktrees/*`, `.worktrees/*`,
  etc.) to `hibou/repositories`. Because `panel.ts` labels every checkout solely
  by `org/repo` and defaults to `All repositories (*)`, four worktrees of
  `hibouhq/hibou` render as four identical `hibouhq/hibou` rows with no
  indication which is the primary workspace checkout and inflate overview counts
  4×.
- **Sidebar horizontal clipping & truncation:** At standard sidebar widths
  (~280–320 px), the tabs row clips `"Secrets"` off the right edge
  (`Code 291 | Dependencies 1023 | Secr`), and repeating a shared `org/` prefix
  beside 4–5 severity pills truncates repo names down to unreadable stubs
  (`hibouhq/...`, `hibouhq/hibo...`).
- **Misplaced `CVSS | EPSS` header & raw UUID sublines:** `panel.js` renders
  the `CVSS | EPSS` column header even when every repository section is
  collapsed, and dependency rows whose `advisoryId` is absent or opaque
  display truncated UUIDs (`e12956b2-9e75-4...`) instead of human-readable
  CVE/GHSA/OSV identifiers.
- **Read-only, bare presets `<select>`:** `panel.js` renders presets as a
  flat `<select>` with no built-in presets, no scope grouping (Built-in vs
  Team/Org vs Personal vs Local per [ADR-033](033-shared-search-presets.md)),
  no way to create, replace, or delete presets from the IDE (because server
  `POST`/`PUT`/`DELETE /api/v1/users/me/search-presets` are currently
  `sessionOnlyRoute()`), and no preset support in Local Mode or JetBrains.
- **Worktree proliferation & identical repo labels:** `extension.ts`
  `shareGitRepositories()` forwards every repository discovered by `vscode.git`
  (including linked git worktrees inside `.claude/worktrees/*`, `.worktrees/*`,
  etc.) to `hibou/repositories`. Because `panel.ts` labels every checkout solely
  by `org/repo` and defaults to `All repositories (*)`, four worktrees of
  `hibouhq/hibou` render as four identical `hibouhq/hibou` rows with no
  indication which is the primary workspace checkout and inflate overview counts
  4×.
- **Sidebar horizontal clipping & truncation:** At standard sidebar widths
  (~280–320 px), the tabs row clips `"Secrets"` off the right edge
  (`Code 291 | Dependencies 1023 | Secr`), and repeating a shared `org/` prefix
  beside 4–5 severity pills truncates repo names down to unreadable stubs
  (`hibouhq/...`, `hibouhq/hibo...`).
- **Misplaced `CVSS | EPSS` header & raw UUID sublines:** `panel.js` renders
  the `CVSS | EPSS` column header even when every repository section is
  collapsed, and dependency rows whose `advisoryId` is absent or opaque
  display truncated UUIDs (`e12956b2-9e75-4...`) instead of human-readable
  CVE/GHSA/OSV identifiers.
- **Read-only, bare presets `<select>`:** `panel.js` renders presets as a
  flat `<select>` with no built-in presets, no scope grouping (Built-in vs
  Team/Org vs Personal vs Local per [ADR-033](033-shared-search-presets.md)),
  no way to create, replace, or delete presets from the IDE (because server
  `POST`/`PUT`/`DELETE /api/v1/users/me/search-presets` are currently
  `sessionOnlyRoute()`), and no preset support in Local Mode or JetBrains.

#### Shared Binary Resolution (`hibou-ide` VS Code & JetBrains)
- **Offline startup failure despite cached binary:** Both `binary.ts` and
  `Binary.kt` unconditionally fetch `GET <server>/api/v1/bin/version` before
  checking cached binaries on disk. When a developer goes offline (on a plane,
  VPN off), the IDE refuses to start `hibou lsp` even though a verified binary
  is already cached in IDE storage.

#### `hibou lsp` (`hibou/internal/lsp`)
- **No `fouine` directive or scanner support:** `directives.go`
  (`directiveFor`, `suppressedInSource`) and `features.go` (`scannerLabel`)
  handle `gosec`, `semgrep`/`opengrep`, `eslint`, `bandit`, and `gitleaks`, but
  not `fouine`.
- **No `fouine lsp` child supervision:** `internal/lsp/` has no subprocess
  manager or diagnostic merger for `fouine lsp`.
- **No linked-worktree detection or filtering:** `internal/lsp/nested.go`
  (`nestedRepos` and `trackRepositories`) treats every `.git` file/directory
  equally without checking whether a checkout is a linked worktree (`git-common-dir`
  differs from `git-dir`), nor does it filter ephemeral agent worktree
  directories (`.claude/worktrees/`, `.worktrees/`, `.kilo/worktrees/`,
  `.cursor/worktrees/`).
- **Stale panel findings when offline:** `hibou/findings` (`features.go`) checks
  `repo == nil || snap == nil` rather than `ws.state == stateReady`, so after
  going offline (`publishDiagnostics` cleared the editor), the panel still
  receives stale cached findings.

#### `fouine-lsp` (`fouine/crates/fouine-lsp` & `fouine-cli`)
- **~62 CST rules and dynamic taint rules never fire:** `fouine-lsp` calls
  `solve_taint_summaries` + `stitch_findings` + `evaluate_iac_graph_rules`,
  but never calls `pack.match_cst_rules(...)` or `pack.match_dynamic_taint_rules(...)`.
- **No workspace disk hydration or CAS integration:** `fouine-cache` is not in
  `fouine-lsp/Cargo.toml`; `cache_dir` is an unused field; untouched files are
  never loaded from disk or hydrated from `SummaryPack`. Cross-file taint only
  sees explicitly opened tabs, and the Findings panel cannot show workspace-wide
  local findings.
- **Protocol & editor correctness gaps:** Unknown JSON-RPC requests with an
  `id` are silently dropped (`_ => {}`) instead of returning `-32601` (hanging
  clients that call `hover` or custom methods); `textDocument/didClose` is not
  handled; `workspaceFolders` is ignored (only `rootUri` is read);
  `resolved.exclude_paths` and `resolved.ignores` from `.fouine.yaml` are
  dropped in `fouine-cli`; positions use byte/char `saturating_sub(1)` rather
  than UTF-16 code units; `suppression_code_action` emits literal `${1:reason}`
  into plain `edit.changes` instead of LSP 3.18 `SnippetTextEdit` and emits
  invalid `// #nosec` for `Dockerfile`.
- **Missing Hibou merge & panel contracts:** Diagnostic `data` omits
  `matchBasedId`, and standalone `fouine/{status,findings,rescan}` endpoints do
  not yet exist.

## Decision

### 1. Two-Mode Product Model & Welcome Onboarding (`Connect to Hibou` vs `Scan Locally`)

The extension operates in an explicit user-level mode stored in IDE settings
(`hibou.mode`: `"unset" | "local" | "connected"`):

- **Automatic migration for existing users:** If `hibou.mode` is `"unset"` at
  activation, and `hibou.server`, `HIBOU_SERVER`, or the CLI `config.yaml`
  already contains a server URL, the client treats the effective mode as
  `"connected"` without interrupting the user.
- **Clean Welcome state when unconfigured (`mode === "unset"` and no server):**
  Neither VS Code nor JetBrains throws an error, opens a popup, or paints a
  warning badge on startup. Instead, the Findings panel / tool window shows a
  calm Welcome card with two primary choices:

```text
┌───────────────────────────────────────────────────────────┐
│  [Shield]  hibou                                          │
│                                                           │
│  Live SAST & IaC analysis powered by Fouine, plus         │
│  dependency, secret, and PR gate insights from Hibou.     │
│                                                           │
│  [ Connect to Hibou ]    [ Scan Locally ]                 │
│                                                           │
│  Local mode runs 100% offline with zero account needed.   │
└───────────────────────────────────────────────────────────┘
```

  1. **`Connect to Hibou`** (primary action):
     - Prompts for the Hibou server URL (pre-filling CLI config if found,
       verifying reachability with HTTPS enforcement), persists `hibou.mode = "connected"`,
       starts `hibou lsp`, **waits until the client is ready**, and immediately
       chains into the browser device sign-in flow (`hibou/login/start` →
       `hibou/login/wait`) in one seamless flow.
  2. **`Scan Locally`** (secondary action):
     - Persists `hibou.mode = "local"` at user/application scope (never prompting
       for a server URL or login) and immediately starts standalone `fouine lsp`
       with the embedded 123-rule `Apache-2.0` pack (plus repo `.fouine.yaml` /
       `.fouine/` local config when trusted).
     - Keeps a quiet **`Connect to Hibou`** link/action available in the panel
       header, status bar menu, and command palette so upgrading to Connected
       Mode later is one click.
- **Quiet startup in non-project windows:** If no folder/workspace is open (or
  no supported files/git checkout exist and `mode === "unset"`), the status bar
  stays compact (`$(shield) hibou` with no warning highlight) rather than
  advertising `"set server"` in every scratch window.

### 2. Calm Local Fallback in Connected Mode & Unified State UX

In Connected Mode, **`hibou.localAnalysis.enabled` defaults to `true`**. When
the user is signed out, offline, or working in an untracked or not-yet-scanned
repository, **local Fouine analysis remains active** and publishes live SAST +
IaC diagnostics and panel findings. Instead of hiding the workspace behind a
dead empty state or warning-yellow chrome, the UI renders a slim, calm top
banner above the live local findings:

- **Banner copy (Connected Mode, server unavailable/unready):**
  - `signedOut`: `"Local analysis active · Sign in to sync dependencies, secrets & triage"` + `[Sign in]` `[Switch to Local]`
  - `untracked`: `"Local analysis active · Repository not tracked by Hibou"` + `[Set org/repo]`
  - `noSnapshot`: `"Local analysis active · No server scan for this commit yet"` + `[Open in hibou]` `[Refresh]`
  - `offline` / `error`: `"Local analysis active · Hibou server unreachable"` + `[Retry]` `[Set server]` `[Show logs]`
- **Status bar chrome:** Never uses warning-yellow (`statusBarItem.warningBackground`)
  for `unset`, `local`, `signedOut`, `untracked`, or `noSnapshot`. Warning
  highlight is reserved strictly for actionable failures (`error` when no local
  engine can run) and failed PR quality gates (`gate failed`).

#### Complete State Matrix (VS Code & JetBrains Parity)

| Mode & State | Status Bar | Status Bar Accent | Panel / Tool Window Header & Banner | Panel Body | Primary Contextual Actions |
|---|---|---|---|---|---|
| `unset` (Welcome) | `hibou: choose mode` | Neutral | Welcome card (no toolbar clutter) | Two-button onboarding card | `Connect to Hibou`, `Scan Locally` |
| `local` (`starting` / `indexing`) | `hibou (local): scanning…` | Neutral | `Local · Fouine vX · N rules` | Progress shimmer or partial findings | `Connect to Hibou`, `Rescan` |
| `local` (`ready`, findings > 0) | `hibou (local): 2 high · 1 medium` | Neutral | `Local · Fouine vX · N rules` | Overview + severity bar + Code/IaC tabs + grouped findings | `Rescan`, `Connect to Hibou` |
| `local` (`ready`, 0 findings) | `hibou (local): no open findings` | Neutral | `Local · Fouine vX · N rules` | Green check: `"No open findings in this workspace."` | `Rescan`, `Connect to Hibou` |
| `local` (`error`, binary missing / `autoDownload: false`) | `hibou (local): setup needed` | Neutral/Info | Calm setup card | Explains why binary wasn't fetched & how to configure path | `Set Fouine Path`, `Connect to Hibou`, `Retry` |
| `connected` (`signedOut`, local active) | `hibou: 2 high (local) · sign in` | Neutral | Calm banner: `"Local analysis · Sign in to sync with Hibou"` | Live local findings + overview | `Sign in`, `Set server`, `Use Local Mode` |
| `connected` (`untracked` / `noSnapshot` / `offline`, local active) | `hibou: 2 high (local)` | Neutral | Calm banner explaining server status | Live local findings + overview | Contextual (`Set org/repo` / `Retry` / `Open in hibou`) |
| `connected` (`ready`, findings > 0) | `hibou: 1 critical · 3 high [· gate ✓/✗]` | Warning only if gate failed | Repo picker + branch + scan recency + PR gate pill | Overview + Code/IaC/Dependencies/Secrets + provenance tags | `Open in hibou`, `Refresh`, `Prepare fixes`, `Suppress` / `Triage` |
| `connected` (`ready`, 0 findings) | `hibou: no open findings [· gate ✓]` | Neutral | Repo picker + scan recency + PR gate pill | Green check: `"No open findings."` (distinct from `"Nothing matches the filter."` + `[Clear filter]`) | `Open in hibou`, `Refresh` |
| `connected` (`error`, both server & local failed) | `hibou: unavailable` | Warning | Error card with exact diagnostic reason | Actionable error details (never `"Starting…"`) | `Retry`, `Show Logs`, `Set server`, `Scan Locally` |
| Untrusted workspace | `hibou: untrusted` | Neutral | Trust notice card | Explains no `git` or local rules run until trusted | `Manage Workspace Trust` |
| No folder / non-repo in `local` or `connected` | `hibou` | Neutral | Calm empty card | `"Open a folder or file to analyze."` (never perpetual `"Starting…"`) | `Open Folder` |

### 3. Hosting Topology (`fouine lsp` Standalone vs `hibou lsp` Supervised)

To preserve ADR-042's single-client architecture while supporting server-free
Local Mode, the IDE talks to **one** LSP process at a time depending on mode:

```text
LOCAL MODE (no Hibou account/server required; 100% offline capable)
┌──────────────────────────────────┐
│ VS Code / JetBrains (hibou-ide)  │
└────────────────┬─────────────────┘
                 │ stdio LSP 3.18 + fouine/*
                 ▼
┌──────────────────────────────────┐
│ fouine lsp --stdio               │  123 Apache-2.0 rules + .fouine.yaml
│ (local CAS only; zero network)   │  cross-file taint + Helm/K8s/TF/Docker
└──────────────────────────────────┘

CONNECTED MODE (Hibou server configured; local fallback always available)
┌──────────────────────────────────┐
│ VS Code / JetBrains (hibou-ide)  │
└────────────────┬─────────────────┘
                 │ stdio LSP 3.18 + hibou/* (protocol: 1)
                 ▼
┌──────────────────────────────────┐
│ hibou lsp (Go)                   │  Server snapshots, SCA, secrets,
│  ├── REST client (Hibou API)     │  PR gates, triage, remediation,
│  ├── Diagnostic merger & dedup   │  line mapping, suppression edits
│  └── Child supervisor ───────────┼──► fouine lsp --stdio --managed
└──────────────────────────────────┘      (org-pinned .rpack + read-only
                                           hibou:// CAS when signed in;
                                           embedded default.rpack + local CAS
                                           when signed out / offline / untracked)
```

- **Why single-connection supervision in Connected Mode?** Merging
  server-triaged state (`accepted`, `false_positive`, `suppressed`) with live
  local `fouine` diagnostics happens once in Go (`internal/lsp`), preventing
  duplicate squiggles for the same finding in both VS Code and JetBrains:
  - Diagnostics are matched by `(ruleId, matchBasedId/v1)` (and line-mapped
    fallback when `matchBasedId` is absent on older server snapshots).
  - Server triage wins on suppression/acceptance metadata (`accepted` /
    `false_positive` findings are dimmed to `Hint` or hidden per `showSuppressed`).
  - When `fouine lsp` verifies locally that a previously reported SAST/IaC
    finding is gone on an edited buffer (with clean cross-file context),
    `hibou lsp` immediately clears the stale server squiggle in the editor and
    tags the panel item `"Fixed locally (pending push)"` instead of waiting for CI.
  - Dependency (SCA) and Secret findings continue to originate from Hibou
    server snapshots (and opt-in `hibou/secretCheck`), tagged with provenance
    badges (`Local`, `Server`, `Verified`).
- **Backward compatibility with older Hibou servers:** If `hibou lsp` does not
  advertise `capabilities.experimental.hibou.localEngine: "fouine"`, Connected
  Mode continues operating cleanly with server-only findings and never shows a
  false `"server is too old"` toast.

### 4. Binary Acquisition, Offline-First Cache, and Enterprise Air-Gap Policy

Binary acquisition follows two distinct, strict provenance rules by mode:

1. **Connected Mode (`hibou` + `fouine` both from the Hibou instance):**
   - **Never fetches from `github.com`.** Both `hibou` and `fouine` (plus
     org-pinned `.rpack` rulepacks) come exclusively from the configured Hibou
     server (`/api/v1/bin/{os}/{arch}` and Hibou's `scanrun.Fetcher` cache,
     honoring `ADR-035`'s `upstream-enabled` / `mirror-only` / `offline` bundle
     settings).
   - **Offline-first cache fallback (fixes existing offline bug):** Before
     failing on a network error from `GET /api/v1/bin/version`, both VS Code
     and JetBrains check for the most recently verified cached `hibou` binary in
     IDE global storage. If present, they launch `hibou lsp` using the cached
     binary and surface an `"offline"` / `"server unreachable"` status while
     keeping local `fouine` analysis running.
   - The connected Go LSP downloads Fouine from
     `/api/v1/bin/fouine/{os}/{arch}` and verifies it against the platform
     SHA-256 from `/api/v1/bin/version`. [ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md#fouine-release-selection)
     allows Fouine upgrades independent of Hibou. The LSP therefore installs
     each verified binary atomically under
     `<UserCacheDir>/hibou/bin/fouine/<sha256>/`. Offline lookup rechecks
     the bytes and skips legacy version-only directories. Connect once after
     upgrading to populate this cache before going offline. A checksum
     mismatch stops resolution even if another cached copy is available.
   - Machine/app-level overrides: `hibou.path` (for `hibou`) and
     `hibou.fouine.path` (forwarded via `initializationOptions.fouinePath`).

2. **Local Mode (`fouine` resolution chain & enterprise opt-out):**
   1. **Explicit path override:** `hibou.fouine.path` (read from user/machine
      `globalValue` in VS Code and application-level `HibouSettings` in
      JetBrains — never workspace-level). If set and invalid/missing, fail fast
      with a clear error rather than silently falling back.
   2. **`$PATH` lookup:** Search system `PATH` for `fouine` (`fouine.exe` on
      Windows), skipping relative/`.` entries, and verify with `fouine lsp --help`
      (10 s timeout).
   3. **Verified IDE cache:** Check `<globalStorage>/bin/fouine/<version>/fouine[.exe]`
      (selecting the newest cached version matching its recorded SHA-256). Enables
      100% offline startup after first download.
   4. **Verified GitHub Release auto-download (opt-outable):** Only if
      `hibou.fouine.autoDownload` is `true` (default `true`, machine/app-level),
      fetch the pinned/latest `hibouhq/fouine` release metadata, download
      `SHA256SUMS` + platform archive, verify the SHA-256 digest before extracting
      to a temp file, `chmod 0755`, atomically rename into `<globalStorage>/bin/fouine/<version>/`,
      and prune older cached versions — with visible progress UI in both IDEs.
   - **Enterprise air-gapped control (`hibou.fouine.autoDownload: false`):**
     Enterprises can disable external fetches to `github.com` via MDM/user
     settings (`hibou.fouine.autoDownload = false`). When `autoDownload` is
     `false` and steps 1–3 find no binary, the IDE makes **zero outbound network
     requests** and shows a calm setup card with `[Set Fouine Binary Path]`,
     `[Connect to Hibou]`, and `[Retry]`.

3. **Workspace trust & privacy invariants:**
   - Both VS Code (`untrustedWorkspaces.supported: false`) and JetBrains
     (`TrustedProjects.isProjectTrusted(project)`) refuse to execute `hibou`,
     `fouine`, `git`, or load repo `.fouine.yaml` / `.fouine/rules` in untrusted
     workspaces, displaying a clear `"Trust this workspace to enable security analysis"`
     state instead of silently doing nothing or failing.
   - `fouine-lsp` always runs in strict read-only remote mode (`RemoteAccess::ReadOnly`):
     uncommitted code, ASTs, taint summaries, and local diagnostics never leave
     the developer's machine.

### 5. Cross-IDE Visual & Interaction Overhaul (VS Code + JetBrains Parity)

1. **JetBrains Tool Window & Widget Overhaul:**
   - Replace the bare `JBList` in `HibouToolWindowFactory` with a `CardLayout`
     panel containing:
     - **Welcome Card** (`Connect to Hibou` / `Scan Locally`),
     - **Setup/Error/Untrusted Card** with exact message and contextual action buttons,
     - **Findings View** with:
       - Top status/mode banner (only when in local fallback or warning condition),
       - Overview header (mode/repo, branch/commit or `Fouine vX · N rules`, proportional severity bar, `Refresh` / `Open in hibou` / `Connect` actions),
       - Filter toolbar (text search / query input, `All` / `Code` / `IaC` / `Dependencies` / `Secrets` filter pills, `Group by: File | Severity | Rule`, `Current File` toggle),
       - Grouped collapsible tree/list showing severity icon, provenance badge (`Local` / `Server` / `Fixed locally`), CWE/rule badge, file:line, and expandable multi-hop taint-flow / Helm provenance steps (clickable to jump to source/sink/intermediate hops!).
   - Fix `HibouStatusWidget` click popup to pass a valid project `DataContext`
     (e.g. `SimpleDataContext.getProjectContext(project)`), making all status-bar
     menu actions work reliably.
   - Fix `CompletableFuture.thenCompose` null-server NPEs, add `HibouCoverage`
     refresh on `hibou/statusChanged` and document edits, send `hibou/repositories`,
     read `capabilities.experimental.hibou.requests`, add binary download progress
     via `ProgressManager`, reload statuses after `pasteToken`, and broaden
     `plugin.xml` `<fileNamePatternMapping>` (or use `LSPIJ` file matching covering
     `Dockerfile*`, `*.tfvars`, `requirements*.txt`, `.env.*`, `*.tpl`, `Makefile`,
     `Jenkinsfile`, `*.lock`, etc.).
2. **VS Code Polish & Parity Fixes:**
   - Deduplicate `Refresh` and `Open in hibou` buttons (keep them in `view/title`
     or panel header — not both; place mode/status indicator cleanly in `.repo-line`
     and keep `view/title` for primary toolbar actions).
   - Add an explicit **`All`** tab alongside `Code`, `IaC` (or `Code & IaC` with
     `category:iac` filter chip), `Dependencies`, `Secrets`, and fix `ViewState.tab`
     so tab state persists cleanly.
   - Render clickable multi-hop `codeFlow` traces directly inside expanded/detail
     rows in `panel.js` (in addition to editor `DiagnosticRelatedInformation`).
   - Fix `hibou.signIn()` so `setServer()` awaits `restart()` / `this.ready` before
     calling `hibou/login/start`.
   - Fix `this.supports()` so unconfigured/stopped/offline states report the real
     state (`"Connect to Hibou or start Local Mode first"`) instead of
     `"your hibou server is too old"`.
   - Fix `client.start()` failure and empty-workspace handling so the UI never
     freezes on `"Starting…"`.
   - Fix multi-repo `panel.js` rendering so an `untracked`/`noSnapshot` repo in
     `All repositories` mode shows a per-repo banner rather than masking the
     repo picker and hiding other `ready` repos.
   - Wire `hibou.state` context key in `package.json` `when` clauses (hiding
     `Sign Out` when signed out, `Open Repository` when untracked, etc.).
   - Improve `hibou.showMenu` QuickPick: non-selectable separator for status note,
     explicit `Coverage Gutter: On/Off` state, `Switch Mode`, `Restart Language Server`,
     and `Install Secret Guard (Git Hooks)`.
   - Fix `remediation-plan.js` `formatToolchain()` (use server-provided manager/runtime
     names instead of hardcoding `npm`/`Node` for Maven/Python) and dispose
     `vscode.git` listeners cleanly across restarts.
3. **Worktree Filtering, Primary Repo Primacy, and Sidebar Readability:**
   - **Detect linked worktrees & exclude ephemeral worktrees by default:**
     `hibou lsp` (and `fouine lsp` in Local Mode) distinguishes primary
     checkouts from linked git worktrees (`git rev-parse --git-dir` vs
     `--git-common-dir`) and records `isPrimary`, `isWorktree`, `mainRoot`, and
     `relPath` on `Status`. Linked worktrees under hidden/agent worktree
     directories (`.claude/worktrees/`, `.worktrees/`, `.kilo/worktrees/`,
     `.cursor/worktrees/`) are excluded by default unless explicitly opened as a
     top-level workspace folder or opted in via `hibou.includeWorktrees`
     (default `false`).
   - **Primary-first sorting & disambiguated labels:** Primary workspace
     folders sort first and carry a clear `workspace` badge (while linked
     worktrees show a `worktree` badge when included). Whenever multiple
     tracked checkouts share the same `org/repo`, both the repo picker and
     section headers disambiguate them with `<branch>` and `<relPath>`
     (showing full filesystem path in the tooltip). In multi-repo lists where
     all repositories belong to one org, omit the redundant `org/` prefix from
     compact row headers (keeping full `org/repo` in tooltips and the overview)
     so repo names remain readable alongside severity pills.
   - **No double-counting worktrees:** Linked worktrees are never summed into
     main-repo totals in `"All repositories"` view. Multi-repo workspaces
     default to the primary workspace root (or follow active editor) rather
     than blindly aggregating nested checkouts/worktrees.
   - **Responsive sidebar layout & cleaner dependency rows:** Keep the tab
     bar (`All` / `Code` / `Deps` / `Secrets`) compact/wrappable with abbreviated
     counts (`1.0k`) so tabs never clip horizontally at ~280 px sidebar width;
     render the `CVSS | EPSS` column header only when at least one expanded
     finding row displays risk metrics; and prefer human-readable CVE/GHSA/OSV
     advisory IDs (or `package@version`) over raw internal UUIDs in dependency
     sublines.
4. **Multi-Tier Filter Presets (Create, Replace, Delete across Local & Connected Modes):**
   - **Four tiers aligned with [ADR-033](033-shared-search-presets.md):**
     1. **Built-in** (read-only, always present): *Open risk* and *Exploited open risk* in Connected Mode; *High & Critical* and *IaC* in Local Mode.
     2. **Team / Org (`scope: "org"`):** Connected Mode, forward-compatible with ADR-033 once org-shared presets ship on the server. Shown in a **Team** section, prefixed `Team · <name>` when active; readable by org members and writable only by org admins when `canWriteOrg` is advertised.
     3. **Personal (`scope: "user"`):** Connected Mode, synced across the web UI, VS Code, and JetBrains. Users can create, replace (on name collision), and delete their own presets directly from the IDE. On the Hibou server, `POST`/`PUT`/`DELETE /api/v1/users/me/search-presets` are relaxed from `sessionOnlyRoute()` to `selfRoute()` (still rejecting service principals and enforcing the existing 100-preset, 2,000-character, and `filterquery` validation limits; personal UI filter strings carry no triage/gate/repo side-effects). On older servers that do not advertise `hibou/presetSave` / `hibou/presetDelete`, the IDE falls back gracefully to IDE-local presets or a subtle `"Manage in browser"` link.
     4. **Local IDE (`scope: "local"`):** Always available in Local Mode (and offline fallback), persisted in user-level IDE storage (VS Code `globalState` / JetBrains `HibouSettings`), supporting full create, replace, and delete offline.
   - **Presets popover UX (VS Code & JetBrains):** Replace the bare `<select>` with a structured **Presets** dropdown/popover matching ADR-033:
     - Grouped sections (`Built-in`, `Team`, `Mine` / `Local`) with an active checkmark, a **`Reset filter`** action when a preset is active, and a per-row **`Delete`** button (with confirmation) shown strictly on editable presets (never on Built-in or non-admin Team rows).
     - Bottom **`+ Save current filter…`** action (enabled when the filter bar holds a valid non-empty query): prompts for a name, warns and offers **`Replace`** if that name already exists in the target tier, and shows an optional `"Share with org"` toggle only when Connected Mode advertises `canWriteOrg: true`.
5. **Preventative Secret Protection (Replacing the Manual SCM Key Button):**
   - **Retire the manual `scm/title` key button:** Manual staged-secret scanning (`hibou.checkStagedSecrets`) requires explicit user clicks and cannot stop a commit or push. Remove it from the SCM toolbar.
   - **`< 2 ms` live secret squiggles via `fouine lsp` ([ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md)):** Compile `Kingfisher`'s upstream `Apache-2.0` YAML / `MIT` rules directly into `fouine`'s `.rpack` so developers see immediate local diagnostics as soon as a secret is pasted — zero rule maintenance, zero second binary on laptops, zero network egress, and 100% rule-ID parity with Hibou server's `Kingfisher` engine.
   - **Commit & push blocking:**
     - **JetBrains:** Native `CheckinHandlerFactory` (`"Check for secrets"` in the Commit tool window, enabled by default) vetoes `Commit` / `Commit and Push` if staged files match a secret.
     - **VS Code + Terminal + AI Agents:** Offer a 1-click **`Install Secret Guard (Git Hooks)`** action (`hibou hooks install`) installing fast offline `pre-commit` / `pre-push` hooks (`fouine secrets --staged`, chaining safely with Husky / Lefthook / `core.hooksPath`), backed by passive `vscode.git` staged-change diagnostics in VS Code. Server-side `pre-receive` (`hibou secret-scan --stdin`) remains the unbypassable backstop.

### 6. Protocol Extensions (`hibou-ide/PROTOCOL.md`)

All additions keep `capabilities.experimental.hibou.protocol = 1` backward-compatible:

- **Connected Mode (`hibou/*`) additive extensions:**
  - `capabilities.experimental.hibou.localEngine?: "fouine"`
  - `initializationOptions.localAnalysis?: boolean`, `initializationOptions.fouinePath?: string`, `initializationOptions.includeWorktrees?: boolean`
  - `Status` optional worktree/primacy metadata: `isPrimary?: boolean`, `isWorktree?: boolean`, `mainRoot?: string`, `relPath?: string`
  - `Status.local?: { state, engine, version?, ruleCount?, indexedFiles?, lastScanMs?, message?, counts? }`
  - `PanelFinding` optional fields: `root?`, `origin?: "server" | "local" | "merged"`, `category?: "sast" | "iac" | "dependency" | "secret"`, `matchBasedId?`, `codeFlow?: [{uri, path, line, column?, message}]`, `cvss?`, `cvssVersion?`, `epss?`, `epssPercentile?`
  - `hibou/rescanLocal` request (`{root?}` → `Status[]`)
  - `hibou/presets` additive `{root?}` param + response metadata (`scope?`, `editable?`, `canWriteUser?`, `canWriteOrg?`), plus `hibou/presetSave` and `hibou/presetDelete` requests
  - Document `preset?` on `hibou/login/wait` response (already returned by `internal/lsp/login.go`)
- **Standalone Local Mode (`fouine/*`) contract:**
  - `capabilities.experimental.fouine`: `{ protocol: 1, requests: ["fouine/status", "fouine/findings", "fouine/rescan"], engineVersion, ruleCount }`
  - `fouine/status` → `LocalStatus`
  - `fouine/findings` (`{uri?, query?}`) → `{findings: PanelFinding[], error?}` (sharing the exact same `PanelFinding` model with `origin: "local"`)
  - `fouine/rescan` → `LocalStatus`
  - `fouine/statusChanged` notification → `LocalStatus`
  - Diagnostic `data`: `{ ruleId, matchBasedId, category, cwe?, suppressed? }`

### 7. Phased Implementation Plan

1. **Phase 1 — Harden `fouine-lsp` (`hibouhq/fouine`):**
   - Wire `pack.match_cst_rules` and `pack.match_dynamic_taint_rules` into
     `LspServerState` (fixing the ~62 missing CST rules).
   - Add background/incremental workspace disk loading + read-only `LocalCas` /
     `RemoteCasClient` hydration (`fouine-cache`), respecting `.fouine.yaml`
     `excludePaths` and `ignore`.
   - Implement `workspaceFolders`, `textDocument/didClose`, UTF-16 position
     encoding, `-32601` for unknown requests, `textDocument/hover`, `Dockerfile`
     + LSP 3.18 `SnippetTextEdit` code actions, debounced `didChange` cancellation,
     diagnostic `data.matchBasedId`, and `fouine/{status,findings,rescan}` +
     `fouine/statusChanged`.
   - Add `--remote-cache` / `--cas-from-hibou-env` and `--exclude` flags to
     `fouine lsp` CLI.
2. **Phase 2 — `hibou-ide` Local Mode & Cross-IDE UX Overhaul (`hibouhq/hibou-ide`):**
   - Implement two-mode onboarding (`Connect to Hibou` / `Scan Locally`),
     offline-first cached `hibou` binary resolution, `fouine` resolution chain
     (`hibou.fouine.path` → `$PATH` → cache → verified GitHub Release when
     `autoDownload: true`), and enterprise `autoDownload: false` enforcement.
   - Ship the VS Code UX fixes and the JetBrains `CardLayout` tool window,
     working status-bar popup, workspace trust check, coverage refresh, and
     broadened file matching.
   - Ship worktree filtering (`hibou.includeWorktrees`), primary-first sorting
     and `<branch>`/`<relPath>` disambiguation, responsive non-clipping tabs,
     scoped `CVSS | EPSS` headers, human-readable advisory IDs, and the
     multi-tier Presets popover (Built-in / Team / Personal / Local with
     create, replace, delete, and user-level Local Mode storage).
   - Ship worktree filtering (`hibou.includeWorktrees`), primary-first sorting
     and `<branch>`/`<relPath>` disambiguation, responsive non-clipping tabs,
     scoped `CVSS | EPSS` headers, human-readable advisory IDs, and the
     multi-tier Presets popover (Built-in / Team / Personal / Local with
     create, replace, delete, and user-level Local Mode storage).
3. **Phase 3 — `hibou lsp` Supervision & Connected Mode Merging (`hibouhq/hibou`):**
   - Add `fouine` directive handling in `internal/lsp/directives.go` and
     `scannerLabel` in `features.go`.
   - Implement `hibou/presetSave` and `hibou/presetDelete` (plus `scope`/`editable`/`canWriteUser`/`canWriteOrg` on `hibou/presets`) and relax personal `POST`/`PUT`/`DELETE /api/v1/users/me/search-presets` from `sessionOnlyRoute()` to `selfRoute()`.
   - Implement linked-worktree detection (`git-dir` vs `git-common-dir`),
     ephemeral worktree filtering (`includeWorktrees`), and `isPrimary` /
     `isWorktree` / `mainRoot` / `relPath` status metadata in `internal/lsp/`.
   - Implement supervised `fouine lsp --stdio --managed` lifecycle in
     `internal/lsp/`, passing org `.rpack` pins + read-only `FOUINE_CACHE_READ_TOKEN`
     when connected (falling back to embedded `default.rpack` + local CAS when
     signed out / untracked / offline), merging diagnostics by `(ruleId, matchBasedId/v1)`,
     publishing `Status.local` + `hibou/rescanLocal`, and gating `hibou/findings`
     properly when offline.
   - Serve `fouine` binaries from Hibou's binary distribution endpoint when
     connected so Connected Mode requires zero `github.com` access.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| **Two separate IDE plugins or two simultaneous LSP connections in Connected Mode** | Running `hibou lsp` and `fouine lsp` side by side directly from VS Code/Kotlin would force both clients to duplicate diagnostic deduplication, triage suppression masking, and local-fix clearing in TypeScript and Kotlin. Supervising `fouine lsp` inside `hibou lsp` keeps merge logic in one Go codebase while standalone `fouine lsp` serves Local Mode cleanly. |
| **Bundle `fouine` binaries inside platform-specific VSIX / JetBrains ZIPs** | Multiplies release artifacts across 5 OS/arch targets on Open VSX, VS Marketplace, and JetBrains Marketplace and locks rule/engine updates to store review latency. Path → `$PATH` → cache → verified GitHub Release (or Hibou instance in Connected Mode) keeps one universal extension package while honoring air-gapped policies (`autoDownload: false`). |
| **Pause local scanning whenever Connected Mode is signed out or offline** | Recreates the exact "nothing found" dead-end UX users hit today on fresh installs, offline travel, or unscanned branches. Keeping local Fouine active under a calm banner preserves immediate value without nagging. |

## Security & Privacy Invariants

1. **Zero unintended data egress:** In Local Mode, zero source code, ASTs,
   findings, or telemetry ever leave the developer's machine. In Connected Mode,
   `fouine lsp` runs with `RemoteAccess::ReadOnly` CAS access only; uncommitted
   buffers never leave the workstation (`hibou/secretCheck` remains strictly
   opt-in via user-level setting).
2. **Air-gap guarantee:** Setting `hibou.fouine.autoDownload = false` disables
   all GitHub Release network requests; Connected Mode never contacts `github.com`
   at all, relying solely on the configured Hibou instance.
3. **Untrusted workspace protection:** A repository's `.vscode/settings.json`,
   `.idea/`, `.fouine.yaml`, or `.git/config` cannot override `hibou.server`,
   `hibou.path`, `hibou.fouine.path`, `hibou.fouine.autoDownload`, or
   `hibou.secretCheck.enabled`, and neither IDE spawns `hibou`, `fouine`, or
   `git` in untrusted workspaces.
4. **Integrity verification:** Every downloaded `hibou` or `fouine` binary is
   SHA-256 verified against the server manifest or release `SHA256SUMS` before
   atomic installation.

## Consequences

- **Positive:**
  - Developers get sub-second cross-file SAST and IaC diagnostics from minute
    zero via **Scan Locally**, even with no Hibou account, no git remote, or no
    internet connection.
  - Developers who **Connect to Hibou** get a unified view combining live local
    SAST/IaC with SCA, secrets, PR quality gates, triage, and guided remediation
    — and never hit a dead screen when signed out or offline.
  - JetBrains reaches feature and UX parity with VS Code, eliminating `"Nothing to show"`,
    startup exceptions, and broken status-bar actions.
- **Negative / Costs:**
  - Adds a standalone `fouine/*` LSP adapter surface in `hibou-ide` alongside
    `hibou/*` (mitigated by sharing the exact same `PanelFinding` schema and
    status/list UI components).
  - Requires completing Phase 1 hardening in `fouine-lsp` (CST rules, disk/CAS
    hydration, UTF-16 positions, `-32601` error replies) before enabling it by
    default in `hibou-ide`.

## Success Criteria

1. **Zero-to-findings in < 10 seconds locally:** Installing the extension in an
   unconfigured VS Code or IntelliJ window shows the two-button Welcome card with
   zero error toasts/exceptions; clicking **`Scan Locally`** produces live
   SAST/IaC diagnostics and populated Findings panel entries without login or
   network upload.
2. **Seamless Connected onboarding:** Clicking **`Connect to Hibou`** on a
   fresh install completes server selection and device login in a single flow
   without silently aborting on LSP restart.
3. **Zero `"Nothing to show"` / false `"server is too old"` / stuck `"Starting…"` states:**
   Every non-ready and zero-finding state across VS Code and JetBrains renders
   accurate, calm state copy and working recovery buttons.
4. **Offline resilience:** Starting either IDE offline with a cached binary
   succeeds and keeps local Fouine findings active; setting
   `hibou.fouine.autoDownload = false` produces zero requests to `github.com`.
5. **Cross-IDE parity:** Clicking any item in the JetBrains status bar popup
   executes the expected action, and JetBrains displays overview, filtering,
   provenance, and clickable multi-hop taint traces matching VS Code.
6. **Unambiguous repo & worktree UX:** Primary workspace repositories are
   distinguishable at a glance from nested checkouts and linked worktrees
   (no 4× duplicated `hibouhq/hibou` rows or inflated totals), and sidebar tabs
   and repository names remain unclipped at ~280 px width.

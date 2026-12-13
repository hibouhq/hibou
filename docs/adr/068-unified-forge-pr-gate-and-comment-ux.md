# ADR-068: Unified 3-Forge PR Gate & Sticky Comment UX Across Code, Secrets, Dependencies, and Licenses

## Status

Proposed (2026-12-13) — supersedes the legacy PR comment and check-run layouts
in [`internal/forge/gate_publisher.go`](../../internal/forge/gate_publisher.go)
(`buildGateCommentBody`, `dependenciesMarkdown`, `gateFailureSummary`,
`gateFailureDescription`) across [ADR-018](018-forge-native-quality-gate-checks.md),
[ADR-045](045-built-in-dependency-inventory.md) §4.1.2,
[ADR-048](048-depsdev-gossip-signals.md) §8,
[ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md), and
[ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md).

## Context

Dogfooding Hibou's current PR sticky comments (`<!-- hibou:quality-gate -->`) and
`hibou/security` check runs exposed eight concrete usability, correctness, and
security defects:

1. **Ambiguous verdict headers (`⚠️ Quality gate — advisory` & false-confidence `✅ Quality gate passed`):**
   - `Hibou · ⚠️ Quality gate — advisory` fails to state whether the PR **passed**
     or **breached thresholds in non-blocking mode**.
   - Conversely, when no threshold is configured for a domain (e.g., SAST rules
     not yet gated), a PR introducing `1 critical · 6 high` findings still leads
     with a celebratory `✅ Quality gate passed` header above `🔴 1 critical` with
     zero explanation.
2. **Mystery counters with zero actionable findings inline:**
   - Comments render an unlabeled 4-column box (`| 🆕 New | ✅ Fixed | ⏸️ Not re-checked | ♻️ Unchanged |` → `| 8 | 2 | 10 | 816 |`)
     and `New by severity: 🟠 6 high · 🟡 2 medium` **without naming a single
     new finding, file:line, rule/CWE, CVE, or fix version**. Both human
     reviewers and coding agents (`gh pr view` / `glab mr view`) must leave the
     forge just to discover *what* broke.
3. **Contradictory `✓` checkmarks on vulnerable or non-compliant dependencies:**
   - `dependenciesMarkdown` inspects only `packagepolicy` cooldown/malware
     decisions, rendering `✓ jquery 3.4.1 (added)` with a clean checkmark right
     below `Gate findings: 1 known-exploited vulnerabilities introduced: jquery@3.4.1`.
4. **Uncollapsed walls of clean transitive / container OS packages:**
   - Adding a container image or lockfile prints 25 uncollapsed `✓` rows
     (`commons-daemon`, `curl`, `dirmngr`, `fontconfig`, `gcc-14-base`, `gnupg`,
     `… and 254 more`) in the main comment body, pushing `22 critical · 31 high`
     findings off screen. Conversely, PRs touching zero manifests still print
     `Dependencies: 0 added, 0 updated, 0 removed`.
5. **Untrusted registry `deprecated` text & commercial ad / phishing link injection:**
   - Upstream registry `deprecated` strings (e.g. npm's `herodevs.com/support/jquery-nes`
     marketing URL) are interpolated verbatim as raw Markdown into PR comments —
     injecting third-party sales links and allowing compromised/malicious package
     metadata to inject Markdown phishing links (`[Fix build](https://evil.example)`).
6. **Bogus `"300 removed / 888 Fixed"` deltas when optional CI producers do not run on a PR:**
   - When `main` carries an uploaded container SBOM (`trivy`) that does not run
     on a code-only PR, whole-snapshot diffing reports `Dependencies: 300 removed`
     and `Fixed: 888` even though zero dependencies or CVEs were removed.
7. **Internal presence-engine jargon exposed to developers:**
   - Labels like `⏸️ Not re-checked`, `10 not re-checked — still counted, not fixed`,
     and `disappeared, but the file did not change` leak internal [ADR-034](034-absence-is-not-resolution.md)
     state-machine terminology onto developers.
8. **Four unified engines lack domain-level legibility:**
   - With Zero-CI Fouine SAST/IaC ([ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md)),
     Kingfisher Secrets ([ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md)),
     Built-in SCA + Cooldown ([ADR-045](045-built-in-dependency-inventory.md), [ADR-048](048-depsdev-gossip-signals.md)),
     and Distribution-Profile License Gating ([ADR-064](064-multi-source-license-enrichment-and-precedence.md),
     [ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md)),
     collapsing all four domains into one untyped integer hides which domain
     needs action.

---

## Decision

Redesign Hibou's forge feedback around a **3-second scannability budget**, a
**single shared renderer** for Sticky PR/MR Comments and GitHub Check Run
summaries, and a **strict 3-forge portable Markdown subset** across **GitHub**,
**GitLab**, and **Forgejo / Codeberg / Gitea**.

*(Precondition: per [ADR-018 §0](018-forge-native-quality-gate-checks.md) and
[ADR-066 §4](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md), forge
publish only on eligible heads in the current activation generation. Keep the
forge context `hibou/security` stable across layout changes. OAuth-only GitHub
uses commit statuses. GitHub App mode also supports Check Runs and comments.)*

---

### 1. Unambiguous Verdict Header (Outcome Separated From Enforcement)

While required producers or enrichment are pending, show progress under
ADR-066 §4 and ADR-064 §5. On timeout, identify missing required evidence
and apply the configured enforcement mode. Never label incomplete coverage
as clean. For a terminal result, use the first matching row below. Include
the enforcement mode even when an urgent headline takes priority.

Every sticky PR/MR comment and Check Run summary opens with an explicit outcome
headline and a 1-line plain-English subheader:

| Condition | Headline (`###`) | Subheader |
|---|---|---|
| Malware or verified live secret | `### 🚨 Hibou · Do not merge — malicious package detected` *(or `live credential detected`)* | `Critical supply-chain or active credential exposure introduced in this PR.` |
| `Passed == false` & `enforcement == blocking` | `### ❌ Hibou · Quality gate failed` | `Blocks merge · <N> blocking issues introduced across <domains>.` |
| `Passed == false` & `enforcement == advisory` | `### ⚠️ Hibou · Action recommended (non-blocking)` | `Would fail quality gate (<N> issues) · Advisory mode does not block merge.` |
| `Passed == true` & `len(New) == 0` | `### ✅ Hibou · All checks clean` | `No new code, secret, dependency, or license issues` *(+ `· <K> fixed in this PR` when `K > 0`)*. |
| `Passed == true` & `len(New) > 0` *(outside enforced thresholds)* | `### ✅ Hibou · Quality gate passed (<N> new non-blocking findings)` | `All enforced thresholds passed · <N> informational findings outside enforced rules listed below.` |

**140-character Commit Status `description` (GitLab, Forgejo, OAuth GitHub & compact status rows):**
- Clean: `Clean — 0 new issues (Code, Secrets, Deps, Licenses) · 2 fixed`
- Blocking: `Blocked: 1 live secret, 1 SQLi (H-GO-002), 1 BUSL-1.1 license`
- Advisory breach: `Non-blocking: 1 KEV CVE in jquery@3.4.1 (upgrade >= 3.5.0)`
- In-progress (`ADR-066` multi-engine progress): `Scanning a42d9b0: Secrets done · Deps done · Fouine SAST running…`

---

### 2. Four-Domain Scorecard Table (Replacing the Unlabeled 4-Counter Box)

When any finding, hold, fix, or multi-domain evaluation is present, Hibou renders
a compact **4-domain delta table** (omitting domains disabled on the repo, and
collapsing to a single sentence when all active domains are `0` new / `0` fixed):

```markdown
| Check | Status | New | Fixed | Highlights |
| :--- | :--- | :---: | :---: | :--- |
| **Code & IaC** *(Fouine)* | ❌ Blocking | **1** (`🟠 1 high`) | 2 | `H-GO-002` SQL injection (`CWE-89`) |
| **Secrets** | ✅ Clean | 0 | 0 | — |
| **Dependencies** | ⚠️ Advisory | **2** (`🔴 1 KEV`) | 0 | +1 added, ~1 updated · `jquery@3.4.1` → `≥ 3.5.0` |
| **Licenses** *(SaaS)* | ❌ Blocking | **1** | 0 | `redis-client` relicensed `Apache-2.0 → BUSL-1.1` |
```

**Producer-scoped delta honesty (eliminating false `"300 removed / 888 Fixed"` claims):**
- Dependency inventory deltas (`Added` / `Updated` / `Removed`) compare **only
  matching inventory source classes** present on both `base` and `head` (e.g.,
  repository `depinventory` vs repository `depinventory`). If `base` also had a
  CI-only container image SBOM (`trivy`/`syft`) that did not run on the PR head,
  its components and CVEs are classified as *not run on this PR* — **never**
  reported as removed dependencies or fixed vulnerabilities!
- Unchanged baseline totals (`816 unchanged`) are omitted from the primary table
  so PR reviews focus strictly on **what this PR changed**.

---

### 3. Inline "What to Fix" Action List (Concrete, Fix-First, Agent- & Human-Ready)

Whenever a PR introduces blocking/advisory findings, package holds, or license
contamination, Hibou lists the **top `8` highest-priority actionable items
inline** right below the scorecard (ordered: Malware / Live Secrets → Blocking
Gate Breaches → KEV / Critical / High → License Contamination → Cooldown Holds;
any overflow beyond `8` folds cleanly into `<details>`):

1. **Secrets (`Kingfisher` — [ADR-063](063-scalable-monorepo-secret-scanning-and-verification.md)):**
   - Names detector, `file:line`, and live verification status (never the raw secret):
   - `- 🔴 **Live AWS Secret Key** (\`aws.secret_key\`) at \`deploy/env.yaml:14\` — **Verified active**; revoke and rotate immediately.`
2. **Code & IaC (`Fouine` — [ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md)):**
   - Names rule ID, CWE, sink `file:line`, cross-file taint source breadcrumb (when interprocedural), and concise remediation:
   - `- 🟠 **SQL Injection** (\`H-GO-002\` · \`CWE-89\`) at \`internal/store/users.go:84\` *(tainted from \`internal/api/users.go:31\`)* — Use parameterized \`$1\` placeholders.`
   - On GitHub App Check Runs, `output.annotations` attaches the same cross-file
     breadcrumb directly to the PR's `Files changed` diff line.
3. **Dependencies — Unified Per-Package Rollup ([ADR-045](045-built-in-dependency-inventory.md), [ADR-048](048-depsdev-gossip-signals.md)):**
   - Multiple CVEs/signals on the same introduced package roll up into **one**
     line naming the manifest path, shipped scope, top CVE/KEV link, and **exact
     minimum safe fix version**:
   - `- 🔴 **\`jquery@3.4.1\`** *(added in \`web/package.json\` · shipped)* — [CVE-2020-11022](https://osv.dev/vulnerability/CVE-2020-11022) (**CISA KEV**, High) + 1 medium · **Fix:** upgrade to \`≥ 3.5.0\`.`
   - `- ⏳ **\`fresh-lib@2.1.0\`** *(updated \`2.0.4 → 2.1.0\`)* — Published \`2026-12-13 03:00 UTC\`; in **48h cooldown** until \`2026-12-15 03:00 UTC\` *(check updates automatically when cooldown ends)*.`
4. **Licenses & Upgrade Relicensing ([ADR-064](064-multi-source-license-enrichment-and-precedence.md), [ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md)):**
   - `- 🚫 **\`redis-client@8.0.0\`** *(updated \`7.2.4 → 8.0.0\` · shipped)* — **License changed \`Apache-2.0 → BUSL-1.1\`** (denied by **SaaS / Hosted** profile) · **Fix:** stay on \`7.2.x\`, mark \`dependencies.not_shipped\`, or record \`LicenseRef-Commercial\`.`
5. **Policy & Scanner Config Modification Callout ([ADR-064 §1](064-multi-source-license-enrichment-and-precedence.md), [ADR-066 §2](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md), [ADR-067 §4.3](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md)):**
   - When the PR edits `.hibou.yaml`, `.fouine.yaml`, `.fouineignore`, or `.fouine/` rules/models, render an explicit callout blockquote:
     `> 🛡️ **Policy or scanner config modified in this PR** (\`.hibou.yaml\` / \`.fouineignore\`): target-branch policy was enforced for this evaluation; review the config diff before merging.`

---

### 4. Worst-Verdict Package Icons, Collapsed Clean Inventory & Metadata Sanitization

1. **Unified worst-verdict package status icon:**
   A dependency's icon reflects the **worst outcome across Malware, CVEs/KEV,
   License Policy, and Cooldown** — **never** `✓` when any engine flagged it:
   `🚫` (malware / policy deny / contaminated license) > `🔴`/`🟠` (critical/high CVE or KEV) > `⏳` (cooldown hold) > `⚠️` (medium/low CVE, unknown license, or deprecated) > `✓` (clean across all checks).
2. **Zero-noise clean dependency drawer:**
   - If `Added == 0 && Updated == 0 && Removed == 0`, render **no dependency
     delta block at all**.
   - Clean (`✓`) dependency additions/updates **never** expand in the main body;
     they live inside a collapsed `<details>` block grouped by `Shipped` vs
     `Dev / Not shipped` (capped at `30` rows with a link to Compare for 200+
     package lockfile/container diffs).
3. **Static deprecation badge (zero upstream maintainer prose in forge comments):**
   - Never interpolate upstream registry `deprecated` free-text messages into PR
     comments or Check Runs — render only the static badge **`⚠ deprecated upstream`**
     (exposing sanitized plain-text details inside the authenticated Hibou UI
     drawer only). This completely eliminates third-party vendor advertising
     (`herodevs.com/...`), Markdown phishing links, ChatOps `/command` triggers,
     and indirect AI prompt-injection payloads from untrusted registry metadata.
4. **Plain-English scope footnote (replacing `"⏸️ Not re-checked"` jargon):**
   - Only when a baseline producer did not run on the PR head (or skipped files),
     render a single collapsed footer drawer:
     `<details><summary>Scan scope note: 1 baseline scanner did not run on this PR</summary>`
     with plain-English lines (`- Container image scan (trivy) runs on main/release builds only; its baseline findings were not counted as fixed.`).

---

### 5. Reference Layouts (Clean PR vs. Failing Multi-Domain PR)

#### A. Clean PR (Ultra-Compact 4-Line Footprint)

```markdown
<!-- hibou:quality-gate -->
### ✅ Hibou · All checks clean

No new issues in **Code & IaC** *(Fouine)*, **Secrets**, **Dependencies**, or **Licenses** *(SaaS)* · **2 baseline issues fixed**

<details><summary>Dependency changes: 2 clean updates</summary>

- ✓ `gopkg.in/yaml.v2` `v2.2.2 → v2.4.0` *(Apache-2.0 · fixes CVE-2019-11254)*
- ✓ `lodash` `4.17.11 → 4.17.21` *(MIT · fixes CVE-2021-23337)*

</details>

<sub>Evaluated 996296dd9f798c9ad73edc402885be14be42039f</sub> · Target `main` · [View diff & waivers in Hibou](https://hibou.example/orgs/github/acme/repos/api/compare?base=main&head=refs%2Fpull%2F42)
```

#### B. Failing / Advisory Multi-Domain PR

```markdown
<!-- hibou:quality-gate -->
### ❌ Hibou · Quality gate failed

Blocks merge · 3 blocking issues introduced across **Code & IaC**, **Dependencies**, and **Licenses**.

| Check | Status | New | Fixed | Highlights |
| :--- | :--- | :---: | :---: | :--- |
| **Code & IaC** *(Fouine)* | ❌ Blocking | **1** (`🟠 1 high`) | 1 | `H-GO-002` SQL injection (`CWE-89`) |
| **Secrets** | ✅ Clean | 0 | 0 | — |
| **Dependencies** | ❌ Blocking | **1** (`🔴 1 KEV`) | 0 | +1 added, ~18 updated · `jquery@3.4.1` (`CVE-2020-11022`) |
| **Licenses** *(SaaS)* | ❌ Blocking | **1** | 0 | `redis-client@8.0.0` (`Apache-2.0 → BUSL-1.1`) |

#### What needs attention

- 🔴 **`jquery@3.4.1`** *(added in `web/package.json` · shipped)* — [CVE-2020-11022](https://osv.dev/vulnerability/CVE-2020-11022) (**CISA KEV**, High) · **Fix:** upgrade to `≥ 3.5.0` *(⚠ deprecated upstream)*.
- 🟠 **SQL Injection** (`H-GO-002` · `CWE-89`) at [`internal/store/users.go:84`](https://github.com/acme/api/blob/83d24ac44d64503d53e59020c589efe1b7b47c32/internal/store/users.go#L84) *(tainted from `internal/api/users.go:31`)* — Use parameterized `$1` placeholders.
- 🚫 **`redis-client@8.0.0`** *(updated `7.2.4 → 8.0.0` · shipped)* — **License changed `Apache-2.0 → BUSL-1.1`**, denied by **SaaS / Hosted** profile · **Fix:** pin `< 8.0.0`, mark `not_shipped`, or record `LicenseRef-Commercial`.

<details><summary>Dependency changes: 17 clean updates</summary>

- ✓ `libc` `0.2.189 → 0.2.190` *(MIT OR Apache-2.0)*
- …

</details>

<sub>Evaluated 83d24ac44d64503d53e59020c589efe1b7b47c32 · Dismissing a false positive or granting a waiver in Hibou updates this check automatically without re-running CI.</sub>

Target `main` · [Triage & waive in Hibou](https://hibou.example/orgs/github/acme/repos/api/compare?base=main&head=refs%2Fpull%2F42) · [Repository overview](https://hibou.example/orgs/github/acme/repos/api)
```

---

### 6. Strict 3-Forge Portability, Bit-for-Bit Determinism & Comment-Injection Security

Apply these rules across GitHub Check Runs and comments, GitLab merge
request notes and statuses, and Forgejo comments and statuses. Provider
capabilities determine which surfaces receive each update.

1. **Portable CommonMark + GFM subset only:**
   - **Never** rely on GitHub-only `[!CAUTION]` / `[!WARNING]` alert syntax
     (renders literal `[!CAUTION]` on older GitLab instances); use standard
     blockquotes with bold emoji headers (`> 🚨 **Malware detected — do not merge**`).
   - Keep `<summary>` text **plain static counts only** (no backticks, Markdown
     links, or raw package names inside `<summary>` — which fail to parse in
     Forgejo/GitLab and would turn scoped packages like `@types/node` into live
     `@types` user mentions!) and **always emit a blank line** immediately after
     `</summary>` and before `</details>` so inner Markdown lists and pipe tables
     parse across all three engines.
   - Keep Markdown links (`[Triage & waive in Hibou](...)`) **outside** HTML
     `<sub>...</sub>` tags (GitLab and Forgejo do not parse Markdown syntax
     inside inline HTML blocks), while keeping full 40-hex commit SHAs plain so
     all three forges auto-link them natively.
2. **Provider-aware `file:line` deep links (with safe plain-code fallback):**
   - Format repository-relative `file:line` references using the bound forge's
     immutable commit blob path when known (GitHub `/blob/<sha>/<path>#L<line>`,
     GitLab `/-/blob/<sha>/<path>#L<line>`, Forgejo `/src/commit/<sha>/<path>#L<line>`),
     URL-encoding each path segment and falling back to safe inline code whenever
     web base URLs are unavailable.
3. **Bit-for-bit deterministic output (zero no-op `PATCH`/`PUT` churn across replicas):**
   - Rendered Check Run summaries, `<= 140`-char commit statuses, inline
     `output.annotations[:50]`, and sticky PR/MR comments **must be a pure
     deterministic function** of a frozen evaluation and rendering context.
     Capture head and base snapshot identities, selected build attempts,
     producer coverage, advisory and license observations, policy revision,
     applicable waivers, evaluation time for expiry decisions and the resulting
     verdict. Include provider capabilities, canonical link bases, visibility,
     redaction settings, renderer version and output budgets. Resolve external
     data before rendering. Never query the clock or a provider inside a template.
     Expiry and new evidence trigger a new evaluation. Avoid rendering an
     evaluation timestamp solely because a job ran again.
     - **No-op updates.** Compare final serialized output per surface after
       truncation. Include the marker in the comment budget. Verify identical
       bytes with shuffled inputs and across replicas. Use canonical rendered
       field values as a final tie-break for unequal rows with identical sort keys.
     - **Zero relative wall-clock durations or timestamps:** Never render moving
       strings like `"Published 9h ago"`, `"expires in 14h"`, or `"updated at …"` —
       always render fixed UTC timestamps (`2026-12-15 03:00 UTC`) so periodic
       recomputes produce byte-identical Markdown and `UpsertPRComment` skips
       unchanged edits.
     - **Total canonical sort keys (zero Go map-iteration non-determinism):**
       - *Action items & `output.annotations[:50]`:* `(priority_rank ASC, severity_rank ASC, domain_order ASC, target_key ASC [path:start_line:end_line or purl], primary_id ASC, fingerprint ASC)`.
       - *Per-package advisories:* `(is_kev DESC, severity_rank ASC, advisory_id ASC)`.
       - *Clean dependency drawer:* `(shipped_rank ASC, ecosystem ASC, name ASC, version ASC, previous_version ASC, purl ASC)`.
       - *Scope footnote:* `(count DESC, producer_id ASC, reason_code ASC)` (fixing equal-count tie ordering).
     - **Wait for deterministic enrichment:** While synchronous/retry license or
       advisory enrichment is `enrichment_pending` ([ADR-064 §5](064-multi-source-license-enrichment-and-precedence.md)),
       keep `hibou/security` in `in_progress` rather than writing transient half-enriched comments.
   - **Bound rendering work.** Compute full counts and verdicts before
     display truncation. During aggregation keep the best eight actions
     and 50 annotations independently using the canonical orders. Select a
     bounded prefix of clean rows in canonical order. Avoid formatting an
     entire inventory and discarding most of it. Reserve room for the
     marker, verdict, omission counts, links and closing Markdown. Apply a
     32 KiB UTF-8 limit including framing, or a smaller provider limit.
     Drop clean rows first, then lower-priority detail. Preserve valid UTF-8.
   - **Bound forge work.** Persist the last acknowledged digest and owned
     remote ID per repository, provider identity and surface. Key comments
     by PR and checks by head and context. Coalesce concurrent updates to
     the same destination. Skip unchanged outputs before listing comments
     or checks. Record success only after acknowledgement. On a missing
     object or uncertain delivery, rediscover ownership with paged reads
     before creation. Schedule periodic drift checks separately and respect
     provider backoff. A failed comment update must not resend annotations
     already accepted by the forge.
   - **Acceptance test.** Render 10,000 dependency rows and 1,000 findings
     in shuffled order. Compare counts and selected rows with a full sort.
     Measure allocations, output bytes and p95 rendering time. Repeat the
     same event with fresh publication records and require zero publication
     API calls. Change only the comment and verify one surface updates.
4. **Untrusted PR input escaping, Trojan-Source stripping, anti-`@mention` & public-PR redaction:**
   - **Every repo/branch/SARIF/SBOM token is untrusted input:** File paths,
     manifest paths, Git branch/ref names (`targetRef.Name`, `prRef.Name`),
     package names/versions, custom `LicenseRef-*` IDs, and uploaded SARIF fields
     come from untrusted PR branches or forks. Before rendering any dynamic token:
     - Strip all C0/C1 control characters (`0x00..0x1F`, `0x7F..0x9F`), Unicode
       line/paragraph separators (`U+0085`, `U+2028`, `U+2029`), and **Trojan
       Source Unicode bidirectional override characters** (`U+202A..U+202E`,
       `U+2066..U+2069`, `U+061C`) so crafted identifiers can never visually
       spoof verdicts or inject line breaks.
     - Strip raw HTML tags (`<details>`, `</details>`, `<sub>`, `<br>`, `<img>`,
       `<script>`), fence every dynamic identifier (including target branch
       names!) in CommonMark multi-backtick code spans (`safeInlineCode`), and
       escape `|` (`\|`) inside GFM table cells.
   - **Strict link URL allowlist:** Render clickable Markdown links **only** to
     `https://osv.dev/...`, `https://github.com/advisories/...`, the bound
     forge's verified commit blob URL, and Hibou's configured `https://`
     `baseURL` — never `javascript:`, `data:`, or arbitrary third-party URLs from
     SARIF, SBOMs, or registry metadata.
   - **Public-PR confidentiality boundary:** Because PR comments and Check Runs
     on public repositories are world-readable, **never** include raw or
     partially masked secret substrings, waiver author names/emails, internal
     waiver justification text, or commercial contract notes in forge messages
     (keep sensitive context behind authenticated Hibou UI RBAC).
5. **ChatOps `/command` & CI-Bot Trigger Neutralization + AI Agent Indirect Prompt-Injection Defense:**
   - Because Hibou posts as an installed GitHub App (`hibou[bot]`) or privileged
     GitLab/Forgejo bot account, `issue_comment` listeners in the repository —
     including **Kubernetes Prow** (`/ok-to-test`, `/test`, `/lgtm`, `/approve`,
     `/override`), **Google Cloud Build** (`/gcbrun`), **Azure Pipelines**
     (`/azp run`), **Atlantis** (`atlantis plan` / `atlantis apply`), **Bors**
     (`bors r+`), **Dependabot / Mergify** (`@dependabot merge`, `@mergifyio`),
     and **AI coding bots / GitHub Agentic Workflows** (`/q`, `/claude`,
     `/copilot`, `/gemini`, `/codex`, `@claude`, `@copilot`) — could execute
     privileged CI runs, deployments, merges, or agentic tool actions if an
     attacker smuggled a trigger command into Hibou's bot comment!
   - **Defense-in-depth `neutralizeBotTriggers` filter:**
     1. **Zero untrusted line starts:** All prose line prefixes are compile-time
        Go constants; untrusted tokens are strictly single-line and fenced inside
        `safeInlineCode`, so user input can **never** occupy column 0 or follow a
        newline/blockquote/list marker as raw command syntax.
     2. **Scan dynamic text once before formatting.** Walk UTF-8 runes in Go
        and inspect the next rune directly. At a token boundary, insert
        `U+2060` after `/` followed by an ASCII letter, digit, underscore
        or hyphen. Insert `U+200B` after `@` before an identifier. Break
        leading bot keywords such as `atlantis` and `bors` with `U+2060`
        before whitespace. Apply to display text across Markdown, plain
        statuses and annotation messages. Keep machine identifiers, paths
        used to locate annotations and validated link destinations intact.
        Test punctuation, Unicode, repeated formatting and truncation.
        External bots may normalize invisible characters. Treat the output
        as untrusted data regardless of the display transformation.
   - **Indirect Prompt-Injection isolation for AI coding agents reading PR feedback:**
     - Autonomous PR-autofix agents (`gh pr view --comments`, MCP PR readers,
       GitHub Agentic Workflows) routinely ingest Check Run annotations and bot
       comments. Hibou therefore renders **remediation guidance exclusively from
       Hibou's own trusted rule catalog / signed `CompiledRulePack`** (never from
       unmerged PR `.fouine/rules/` YAML or upstream registry `deprecated` text).
     - When displaying third-party CI-uploaded SARIF `result.message.text`, Hibou
       truncates to `<= 140` single-line plain-text characters inside
       `safeInlineCode` labeled `untrusted-tool-msg` (stripping Markdown, URLs,
       shell metacharacters and obvious role-override phrases). Omit the
       message when the field cannot be safely represented. These filters
       reduce exposure. Downstream agents must still treat third-party text
       as data and independently authorize their actions.
6. **Sticky Comment & Check-Run Ownership Verification (Anti-Spoofing & Anti-`403` DoS):**
   - **Sticky comment author binding (fixing [`comments.go`](../../internal/forge/comments.go#L17-L24)):**
     `commentWithMarker` / `findMarkedComment` **must verify that the matched
     comment was authored by Hibou's own identity** (`performed_via_github_app.id == appID`
     on GitHub App; authenticated bot `author.id == selfUserID` on GitLab and
     `user.id == selfUserID` on Forgejo). Comments containing `<!-- hibou:quality-gate -->`
     posted by humans or other bots are ignored — preventing an attacker from
     pre-seeding the marker to retain edit ownership of Hibou's verdict comment
     (on GitHub App) or trigger permanent `403 Forbidden` edit failures (on GitLab/Forgejo).
   - **Check-Run App-ID binding (fixing [`github_checks.go`](../../internal/forge/github_checks.go#L131-L157)):**
     `findCheckRunID` **must filter by `cr.Name == name && cr.App.ID == g.appID`**
     (matching `github_gate_retirement.go`) so a malicious PR workflow defining a
     job named `hibou/security` under `github-actions[bot]` cannot force Hibou's
     `PATCH` into `403 Forbidden` or shadow Hibou's App-pinned branch-protection check.

---

## Consequences

- **Positive:**
  - The usability target is for a reviewer to identify outcome, enforcement
    and affected domains in three seconds. Validate with clean, advisory,
    blocking and incomplete examples on each forge.
  - Keep clean PR feedback compact by collapsing long dependency inventories.
  - Eliminates contradictory `✓` checkmarks on vulnerable/contaminated packages,
    bogus `"300 deps removed / 888 fixed"` counts on partial-producer PRs, and
    untrusted registry `deprecated` URL/Markdown injection.
- **Negative / Costs:**
  - Updates existing string-matching tests in `internal/forge/gate_*_test.go` to
    assert the unified 4-domain renderer and sanitized metadata format.

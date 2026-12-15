# ADR-067: Product Distribution Profiles, Multi-Stream Tag Releases, and Anti-Contamination Notices Enforcement

## Status

Proposed (2026-12-13).

- Extends and unifies [ADR-024](024-release-tracking.md) (tag-derived releases), [ADR-029](029-license-policy-model.md) & [ADR-030](030-org-license-policy-and-repo-override.md) (license policy & org governance), [ADR-051](051-third-party-notices.md) (third-party notices generation), [ADR-053](053-incidents.md) (product identity & compliance incidents), and [ADR-064](064-multi-source-license-enrichment-and-precedence.md) (4-tier PURL-based SCA license enrichment & sparse storage).
- **Alpha schema cleanup (zero legacy baggage):** Replaces singular top-level `product:`, top-level `releases.tag_pattern` Go regexes, and `notices.overrides` in `.hibou.yaml` ([`internal/repoconfig/config.go`](../../internal/repoconfig/config.go)) outright with unified `products:` and `licenses.overrides`.

---

## Context

Combining [ADR-051](051-third-party-notices.md) (`hibou deps notices`) with [ADR-029](029-license-policy-model.md)/[ADR-030](030-org-license-policy-and-repo-override.md) (`licenses` gates) and [ADR-024](024-release-tracking.md) (`releases`) exposes three critical legal and UX gaps in real organizations:

1. **Notice generation and policy checks are separate.** The current
   [notices command](../../cmd/deps_notices.go) can render attribution
   without evaluating the product's distribution policy. A successful
   render alone gives no assurance that a release passed that policy.
2. **PR and release scope differ.** ADR-029 evaluates newly introduced
   dependencies by default. A release must also evaluate older shipped
   dependencies that remain in the product.
3. **High-friction legal/regex config & multi-release monorepos:**
   - Non-lawyer developers do not think in raw SPDX category arrays (`deny_categories: [copyleft, network-copyleft, weak-copyleft, source-available]`) or double-escaped Go regular expressions (`releases.tag_pattern: "^agent-v\\d+\\.\\d+\\.\\d+$"`). They think in terms of **what they ship** (*"Closed-source SaaS"*, *"Closed-source shipped app/CLI"*, *"Permissive OSS SDK"*).
   - Many repositories ship **multiple independent products and lifecycles** distinguished by tag prefixes — e.g., a cloud backend (`cloud/v1.4.0`, closed-source network service), a downloadable customer CLI agent (`agent/v0.8.0`, closed-source distributed binary), and a public client SDK or rulepack (`sdk/v2.1.0` or `rules/v0.1.0`, `Apache-2.0` permissive OSS). A single repo-wide `product:` + `releases.tag_pattern` + `THIRD_PARTY_NOTICES.md` forces incompatible legal rules onto one repository.

---

## Decision

### 1. Plain-English Distribution Profiles (`distribution`)

These profiles are configurable Hibou policy defaults. They identify items
for review. A profile verdict cannot establish legal compliance or the
actual linking and redistribution terms of a specific build.

| Profile | Intended use | Default review and blocking policy |
|---|---|---|
| `proprietary-distributed` | Customer binaries, images, SDKs and browser bundles | Deny strong and network copyleft, restricted commercial terms, external proprietary or unlicensed components and unknowns. Require review of static or uncertain LGPL linkage. Track attribution for permitted weak copyleft. |
| `proprietary-network` | Hosted backend services | Deny network copyleft, restricted service or commercial terms, external unlicensed components and unknowns. Allow backend-only GPL, LGPL and MPL under this preset. Apply distributed rules to browser bundles. |
| `internal` | Non-shipped tools and infrastructure | Flag non-commercial restrictions and organization denials. Permit unknowns and copyleft by default. Skip external notices unless explicitly requested. |
| `oss-permissive` | Permissive libraries and applications | Deny copyleft, source-available restrictions, proprietary dependencies and unknowns. Track required attribution and notice files. |
| `oss-copyleft` | Copyleft projects | Evaluate compatibility with the project's specific license. Deny proprietary, unlicensed, restricted and unknown dependencies. Flag uncertain combinations for review. |

Keep SPDX identifiers distinct, including `BSL-1.0` and `BUSL-1.1`.
Treat ecosystem-based linking guesses as hints. Record the evidence for
exceptions and prefer verified build information. Use ADR-029/030 rules,
audited waivers and ADR-064 overrides in place of blanket `exempt_purls`.

#### Effective profile per product

Enforce mandatory organization rules throughout evaluation. A locked profile
wins. Reject conflicting overrides. Otherwise select the first applicable
choice in this order.

1. Explicit product `distribution`.
2. Repository `distribution` in config, then an explicit repository setting.
3. Recognized product license, then the repository license. Map permissive
   and copyleft families to the corresponding OSS profiles.
4. High-confidence infrastructure-only inference as described below.
5. Organization default.
6. `proprietary-distributed`.

Record the winning rule, policy revision and evidence for each product.
Evaluate PR policy and inferred classification against the target revision.
Apply the resulting policy to the head inventory. A newly shipped application
component invalidates an infrastructure-only inference. A PR cannot weaken
its own policy by editing license files or removing a manifest.

#### Inference and shipped scope

Infer `internal` only from a complete, nonempty inventory containing solely
recognized IaC or CI components, with no shipped application dependencies
and no conflicting license or distribution evidence. Empty, partial, mixed
or unrecognized inventory cannot establish internal use. Use an explicit
setting for internal application tooling.

For `proprietary-network`, apply distributed rules to shipped browser
JavaScript. Exclude backend-only or non-shipped packages only when the
trusted policy or verified build evidence supports that scope. Evaluate
shared dependencies independently in each affected product.

---

### 2. Multi-Lifecycle Repositories via Unified `products:` Streams

Drop top-level singular `product:` and top-level `releases.tag_pattern` completely. Replace both with a single `products:` list (optional when a repo ships one product):

#### A. Default for a single product
When `products:` is omitted from `.hibou.yaml`:
- Hibou synthesizes one implicit product (`id: "default"`, ADR-024 default version matcher, `distribution` resolved under §1, whole-repo paths, `THIRD_PARTY_NOTICES.md`).
- **Auto-discovered tag-prefix streams in UI:** If Hibou observes distinct release tag prefixes on `refs/tags/*` (e.g., `v1.4.0`, `agent/v0.8.0`, `agent-v0.8.0`, `rules/v0.1.0`), the **Releases** tab automatically groups tags by prefix and offers a 1-click **"Split into Product Streams"** config generator.

#### B. Multi-Product Monorepo `.hibou.yaml` (Simple Globs, Zero Escaped Regexes)

```yaml
version: 1

products:
  - id: cloud
    name: "Acme Cloud"
    purl: "pkg:generic/acme/cloud"
    tags: "cloud/v*"                      # glob or list of globs
    distribution: proprietary-network
    paths: ["cmd/server/**", "internal/**"]

  - id: agent
    name: "Acme Endpoint Agent"
    purl: "pkg:generic/acme/agent"
    tags: ["agent/v*", "agent-v*"]
    distribution: proprietary-distributed
    paths: ["cmd/agent/**", "pkg/agent/**"]
    notices:
      path: cmd/agent/THIRD_PARTY_NOTICES.md

  - id: sdk
    name: "Acme Go & JS SDK"
    purl: "pkg:generic/acme/sdk"
    tags: "sdk/v*"
    distribution: oss-permissive
    paths: ["sdk/**"]
    notices:
      path: sdk/THIRD_PARTY_NOTICES.md

licenses:
  overrides:                              # unified across Policy Gates & Notices (replaces notices.overrides)
    - purl: "pkg:golang/github.com/vendor/dual-lib@v2.*"  # `license:` overrides MUST pin @version or @vMajor.* (except first-party private_namespaces)
      license: "LicenseRef-Commercial"
      copyright: "Copyright (c) 2026 Vendor Inc. Used under Commercial License #4821."
      reason: "Signed commercial license agreement #4821 covering v2.x avoiding AGPL-3.0 obligations"
    - purl: "pkg:cargo/serde"             # version-less is allowed ONLY for `choose:`, verified against each version's actual OR expression
      choose: "Apache-2.0"
      reason: "Prefer Apache-2.0 alternative across versions while serde remains dual-licensed"
```

#### C. Release Stream Derivation & Schema

```sql
ALTER TABLE releases
    ADD COLUMN product_id text NOT NULL DEFAULT 'default';

CREATE INDEX releases_repo_product_idx ON releases (repo_id, product_id);
```

- `releases` retains `UNIQUE (repo_id, version)` (`version` = tag name, e.g. `agent/v0.8.1`, `sdk/v2.1.0`, `v1.4.0`).
Use a single matcher for tag pushes, snapshot completion, forge releases
and poll repair. Load the repository's default-branch policy once per run.
An absent file uses the implicit product. On invalid, ambiguous or unreadable
policy, report the error and defer affected assignments. Never infer absence
from a failed read.

1. Require unique, stable product IDs. Match the entire tag name without
   `refs/tags/`, case-sensitively. Use Go `path.Match` globs with `/`
   as separator. Reject malformed patterns and `re:` syntax. Path selection
   for manifests uses its own recursive globs.
2. Among matches choose the longest literal prefix before the first
   unescaped glob operator, measured in decoded characters. Exact literals
   take priority over wildcard matches. Collapse matches for the same product.
   A tie across products is a configuration error. Reject duplicate patterns
   across products during validation and report other ties at match time.
   Declaration order never decides ownership.
3. For example, `platform/agent-v*` wins over `platform/*` for
   `platform/agent-v1.2.3` in either order. Unmatched tags create no release.
   Scope the chosen inventory to manifests within `product.paths` and their
   reachable dependencies. Missing scope evidence prevents a clean export.
4. Persist the selected product ID at creation. Existing rows migrate to
   `default`. Rule changes, retries, retags and duplicate forge events do
   not reassign existing rows. Continue ADR-024 divergence handling. If a
   product disappears, retain history and suspend clean exports until an
   administrator restores it or explicitly remaps it with an audit record.
   Re-evaluate the whole inventory on remapping. Never reuse a retired ID
   for an unrelated product.

#### Cost of multi-product reconciliation

Validate and index tag rules once per policy revision. Use an exact-tag
map and group wildcard patterns by literal prefix. Include patterns with
an empty prefix and consider all tied candidates before deciding. Preserve
ADR-024's batched repair path. Do not fetch config, list releases or load
product inventories inside the per-tag loop. Queue distinct affected
release evaluations after the ref transaction commits using durable work
records written in that transaction.

Read the inventory graph once per snapshot evaluation. Map changed
manifests to affected products and reuse resolved evidence for shared
components. Traverse dependencies with a visited set per product to handle
cycles and shared subgraphs. Keep policy verdicts product-specific. A
policy or graph change invalidates affected results even with an unchanged
tag. If the affected set is uncertain, queue a full review in bounded pages.

Test 5,000 tags across 100 streams, including overlapping globs and a shared
dependency tree. Compare cold classification, an unchanged poll and one
policy change. Record patterns examined, graph visits, SQL requests and
queued evaluations. An unchanged poll must enqueue no repeat evaluations
for releases whose inputs and stored results are current.

#### D. Non-Shipped Repositories (`products: []` / `distribution: internal`)

Many repositories (Terraform/GitOps monorepos, internal CLIs, benchmarks, docs) **never ship external releases at all**:
- When a repo or product stream has `distribution: internal`, Hibou sets Notices status to **`N/A (Internal)`** (`hibou deps notices` exits `0` with *"No external distribution (`distribution: internal`); third-party notices not required"* unless `--force` is passed).
- Setting `products: []` explicitly disables tag-to-release derivation altogether for repositories whose Git tags are internal deployment markers rather than product releases; conversely, an internal Terraform monorepo that *wants* environment rollout & CVE tracking per module (`vpc/v*`, `eks/v*`) can still declare `products:` with `distribution: internal`, getting release CVE freshness (`ADR-024`) with zero license/notices friction.

---

### 3. Fail-Closed Anti-Contamination Gate on `hibou deps notices` & Server Releases

Use delta evaluation for PRs and whole-product evaluation for releases and notices. Only a blocking gate enforced by the forge can prevent merging.

Managed releases use [ADR-051 §6](051-third-party-notices.md) for a single
whole-product notices result across CLI, API, UI and packaging. Bind it
to the exact build and recheck eligibility at publication. A standalone
local check or a passing PR delta cannot authorize a managed release.

Use [ADR-051 §4](051-third-party-notices.md) to select shipped dependencies
for each product and build. A frontend bundle inventory covers that frontend
only. Union it with the other deliverables of the same product. If a package
is removed from the UI by tree-shaking but included in a server or image,
retain it for that distribution. A dependency's declared scope alone cannot
overrule evidence that the product ships its code. Apply ADR-045 §6 shipping
rules to CI inventories before combining them. A CI upload alone cannot
cancel an explicit `dependencies.not_shipped` rule.

| Stage | Scope Evaluated | Behavior on License Contamination |
|---|---|---|
| **1. Pull Request Check (`Hibou / Quality Gate`)** | **Delta (`evaluate: new`)** per affected product + whole-tree advisory scan | Report newly denied dependencies according to the configured enforcement mode. If pre-existing contamination already exists in an affected product, the PR is not deadlocked on legacy debt, **but** the check run displays an explicit warning banner: *"Product `agent` has 1 pre-existing `GPL-3.0-only` contamination that will block `agent/v*` release & notices generation."* |
| **2. `hibou deps notices --write` / `--check` (`--product <id>`)** | **Whole-tree (`evaluate: all`, `shipped: yes`)** for the target product | **Fail-closed (`exit 1`, zero bytes written):** Refuses to write or update `THIRD_PARTY_NOTICES.md` whenever any `shipped: yes` component contaminates the product's `distribution` profile. Never emits a clean notices file admitting unfulfilled GPL/AGPL source-offer duties on proprietary code. |
| **3. Server Release Derivation & Notices Export (`Releases` Tab)** | **Whole-tree (`evaluate: all`, `shipped: yes`)** on the derived release's `product_id` | Marks the release **`Contaminated`**, fails the release tag check run (when blocking enforcement is active) and opens an ADR-053 incident only when an enabled rule matches, and **locks clean Notices export in the UI/API** until resolved. |

#### CLI UX When Contamination Is Caught

Running `hibou deps notices --product agent --write cmd/agent/THIRD_PARTY_NOTICES.md` on a contaminated proprietary tree aborts before touching disk and prints plain-English remediation paths:

```text
✖ License contamination blocked THIRD_PARTY_NOTICES.md (product: agent · distribution: proprietary-distributed)

  1. pkg:golang/github.com/example/gpl-parser@v1.2.0 — GPL-3.0-only (strong copyleft)
     module: cmd/agent/go.mod (direct, shipped: yes)
     risk:   the proprietary-distributed profile denies this license.
     how to resolve:
       a) Replace or remove github.com/example/gpl-parser, OR
       b) If it is a build/test tool NOT compiled into the shipped binary, add it to
          dependencies.not_shipped in .hibou.yaml, OR
       c) If you hold a commercial license from the author, record it under
          licenses.overrides with license: "LicenseRef-Commercial" and reason.
```

- **Commercial agreements.** An approved, version-scoped override can
  supply a commercial license under ADR-064. Keep the basis and scope of
  approval and check the remaining notice evidence before export.
- **Forensic inspection flag (`--allow-contaminated-preview`):** For legal/compliance inspection only, passing `--allow-contaminated-preview` prints the preview with a mandatory first-line header `<!-- DO NOT DISTRIBUTE: UNRESOLVED LICENSE CONTAMINATION -->` and still exits non-zero under `--check` so CI can never pass it into a release artifact.
- **CLI & output sanitization:** `hibou deps notices` strips ANSI terminal escape sequences (`\x1b[...]`), C0/C1 control characters, and Unicode Bidi overrides from stderr diagnostics and attribution metadata, fences third-party license texts inside outer quadruple-tilde blocks so embedded backticks/HTML never break Markdown previews, and refuses `--write` targets inside `.git/**`.

#### Hibou Web UI UX (`Releases` Tab & Org Overview)

1. **Product Stream Filter Pills (`Releases` Tab):** Repos with multiple products render clean stream pills at the top of `ReleasesTab.vue`: **`All` · `Acme Cloud (cloud/v*)` · `Endpoint Agent (agent/v*)` · `SDK (sdk/v*)`**.
2. **Three-State Release Legal Badge:**
   - **`Clean`** (green) — `0` contaminating dependencies, `0` attribution gaps; 1-click download in Markdown / Text / HTML / CycloneDX / SPDX.
   - **`N Attribution Gaps`** (amber) — no policy denial, missing copyright lines or license file texts (`ADR-051 §5`).
   - **`Contaminated (N)`** (red) — `shipped: yes` dependency conflicts with the product's `distribution` profile; download button switches to **"View Contamination Blocker"** with 1-click guided actions (*Mark Not Shipped*, *Record Commercial License*, *Open Remediation Issue*).

### 4. Zero-CI Enforcement Without `hibou deps notices`: Org Visibility, PR Blocking & Opt-In Incidents

Most onboarded repositories will **never** run `hibou deps notices` in CI — especially zero-CI repositories onboarded in bulk via [ADR-045](045-built-in-dependency-inventory.md) (`depinventory`) and [ADR-064](064-multi-source-license-enrichment-and-precedence.md) (`deps.dev` enrichment). License contamination detection and enforcement therefore run **natively on the Hibou server independent of `THIRD_PARTY_NOTICES.md` generation**:

1. **Sparse `type: "license"` Findings (Closing `ADR-029`'s Persistence Gap With Zero Bloat):**
   - Today ([ADR-029](029-license-policy-model.md) *"Waivers"*), license breaches are evaluated transiently during gate checks and never persisted as findings, leaving waivers without a target row and forcing org dashboards to re-scan on demand.
   - Under `ADR-067`, whenever server-side `depinventory` + `ADR-064` enrichment completes on a snapshot, Hibou evaluates the product's `distribution` profile in memory over the already-loaded component slice and batch-upserts **only non-compliant (`CONTAMINATED` / denied) components** as `type: "license"` findings scoped by product ID and keyed within that scope by ADR-029's version-independent fingerprint `sha256("license:" + purl_without_version + ":" + normalized_license_id)`.
   - **Sparse findings.** Compliant dependencies produce **0 finding rows**, and non-compliant ones reconcile in bounded batches alongside `presence.go`, immediately unlocking [ADR-023](023-triage-acceptance-ux.md)'s standard waiver UI (`finding_acceptances` with reason, expiry, and audit log).
2. **Instant Org-Wide Identification of Non-Compliant Repos (Zero Forge Fan-Out on Page Load):**
   - Persist each product’s resolved `distribution` and evidence by repository and product ID, with a repository summary, whenever `depinventory` or `.hibou.yaml` ingestion runs so **`Org -> Licenses` and the `Repositories` list never fetch `.hibou.yaml` from the forge at dashboard load time** (preserving `ADR-030`'s O(1) dashboard guarantee).
   - Even with zero CI and zero `THIRD_PARTY_NOTICES.md` adoption, org views surface every contaminated repository and release stream immediately after onboarding:
     - Filter pills: **`Contaminated Repos`**, **`By Distribution Profile`**, **`By License (`AGPL-3.0`, `GPL-3.0`, `BUSL-1.1`, `Non-Commercial`)`**, and **`Shipped in Active Client Deployments`** (joining `ADR-024` `deployments`).
     - Distinguishes **Contaminated** (license policy failure in tree — red) from **Notices Not Configured** (licenses are clean, repo simply hasn't enabled `THIRD_PARTY_NOTICES.md` generation — neutral/informational).
3. **Blocking PRs That Introduce or Relicense Into Non-Compliant Libraries (Zero CI Required & Target-Branch Config Trust Boundary):**
   - **Target-branch `.hibou.yaml` governance on PRs (anti-self-bypass):** When evaluating any pull request, Hibou loads `products` (`distribution` profiles), `licenses.overrides` (including `LicenseRef-Commercial`), `dependencies.not_shipped`, and `quality_gates[].licenses` from the **PR target revision** (merged with Org Policy) — never allowing a PR author or coding agent to add a `LicenseRef-Commercial` override, mark a new package `not_shipped`, or downgrade `distribution: internal` inside the same unmerged PR to turn a failing gate green! Whenever a PR modifies `.hibou.yaml` to loosen license rules or add overrides/`not_shipped` entries, `Hibou / Quality Gate` surfaces a prominent **"License Policy / Override Modified in PR"** block directly in the forge Check Run summary for reviewer scrutiny.
   - When a pull request adds a dependency **or upgrades an existing dependency across versions** (e.g., Dependabot/Renovate bumping `v7.0.0` -> `v8.0.0`), Hibou extracts the PR inventory (`ADR-045` / `ADR-065`), resolves the exact new version's license (`ADR-064 §5`), and evaluates the affected product's target-branch `distribution` profile (`evaluate: new`, keyed by `purl@version`).
   - **Explicit version-to-version relicensing alerts ([ADR-068](068-unified-forge-pr-gate-and-comment-ux.md)) & Guided Remediation (`ADR-050`) protection:**
     - Whenever a version change alters a package's resolved license (`base_version` vs `head_version`, e.g., `Apache-2.0` -> `BUSL-1.1`, `BSD-3-Clause` -> `SSPL-1.0`, or `MIT` -> `MPL-2.0`), PR Compare, the unified 3-forge sticky PR/MR comment & check run (`Licenses (<Profile>)` scorecard row + inline action item per [ADR-068](068-unified-forge-pr-gate-and-comment-ux.md)), and `hibou deps diff` highlight the transition explicitly (*"License changed `Apache-2.0 → BUSL-1.1`, denied by SaaS / Hosted profile · Fix: pin `< 8.0.0`, mark `not_shipped`, or record `LicenseRef-Commercial`"*).
     - Hibou's own Guided Remediation upgrades ([ADR-050](050-guided-remediation-pull-requests.md)) check target candidate versions against the product's `distribution` profile before proposing a CVE fix PR, refusing to auto-open an upgrade that introduces a contaminating license change without flagging it as a manual breaking decision.
   - Because `finding_acceptances` waivers include `normalized_license_id` in their hash (`sha256("license:" + purl + ":" + normalized_license_id)`), any previously waived package (e.g. waived for `LGPL-2.1`) that relicenses to `AGPL-3.0` or `BUSL-1.1` in a newer version produces a new fingerprint and **immediately blocks the upgrade PR**.
   - **Only when forge PR reporting is explicitly enabled for the repository** ([ADR-018 §0](018-forge-native-quality-gate-checks.md) / [ADR-066 §4](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md) — adding `.hibou.yaml` with `products:`, `distribution:`, `licenses.overrides`, `dependencies.not_shipped`, or `notices:` alone leaves `len(cfg.QualityGates) == 0` and **never** turns on forge PR checks!) and the org or repo quality gate sets **`enforcement: blocking`**, `Hibou / Quality Gate` posts a **failing forge check run (`❌`) directly on the GitHub/GitLab/Forgejo PR**, blocking merge before the contaminating library ever lands on `main` — even if the repository has zero CI workflows of its own. (Under `enforcement: advisory`, an opted-in repo's PR check posts a visible warning naming the offending package and license transition; on monitored-only repos with PR checks off, zero forge checks are written while contamination remains visible in Hibou UI.)
4. **Admin Opt-In Compliance Incidents (`ADR-053` `KindPolicyBreach`):**
   - Because breaches materialize as `type: "license"` findings, they plug directly into [ADR-053](053-incidents.md)'s existing incident engine ([`internal/incident/rules.go`](../../internal/incident/rules.go), `KindPolicyBreach`, SLA due dates, 4-eyes dismissal, and Jira/webhook mirroring) with **zero duplicate incident tables**.
   - **Off by default** so onboarding 500 legacy repositories never floods Jira or Slack on minute one.
   - **1-click Admin Toggle in Org License Policy Settings (`Open incidents on license contamination`):**
     - **`Off`** *(Default)* — visible in dashboards, Releases tab, and PR gates without opening incident tickets.
     - **`On Shipped Releases` (`refs: [released]`, recommended for compliance teams)** — automatically opens a `KindPolicyBreach` incident (`match: "type:license"`, configurable priority/due SLA) whenever a derived release ships an unwaived contaminating dependency.
     - **`On Default Branch & Releases` (`refs: [default, released]`)** — opens an incident as soon as unwaived contamination lands on `main` or any release.
   - Removing the package, marking it `dependencies.not_shipped`, granting an audited waiver, or recording `LicenseRef-Commercial` under `licenses.overrides` resolves the `type: "license"` finding and **auto-closes the incident**.

---

## Rollout Plan

1. **Phase 1 — Clean Config Schema & 5 Distribution Profiles (`internal/repoconfig`, `internal/license`):**
   - Before switching parsers, inventory legacy keys and show a conversion
     preview. Preserve the existing product identity where possible. Require
     review of regexes without an equivalent glob and compare assignments
     against existing tags. Reject mixed schemas and report actionable errors.
     Respect the ADR-064 override migration if already completed.
   - Replace singular `product:`, `releases.tag_pattern`, and `notices.overrides` with `products:` and `licenses.overrides` in `repoconfig` and `hibou-config.schema.json` (updating Hibou's own `.hibou.yaml`, and adding `polyform-noncommercial` / non-commercial markers in `internal/license`).
   - Implement the 5 `distribution` profile evaluators (`proprietary-distributed`, `proprietary-network`, `internal`, `oss-permissive`, `oss-copyleft`), linkage review with build evidence, frontend JS bundle distribution detection under `proprietary-network`, pure-IaC `internal` auto-inference, and root/subpath `LICENSE` auto-detection.
2. **Phase 2 — Fail-Closed `hibou deps notices` Anti-Contamination Gate (`cmd/deps_notices.go`, `internal/notices`):**
   - Add `--product <id>` selection and run whole-tree (`shipped: yes`, `evaluate: all`) contamination checks before `--write` / `--check`, refusing disk writes on contamination and rendering `LicenseRef-Commercial` overrides cleanly.
3. **Phase 3 — Sparse `type: "license"` Findings, Multi-Stream Releases & Opt-In Incidents (`internal/server`, `internal/incident`, `ReleasesTab.vue`):**
   - Materialize non-compliant dependencies as sparse `type: "license"` findings (unlocking zero-CI org-wide non-compliant repo filtering, standard `ADR-023` UI waivers, zero-CI PR blocking via `Hibou / Quality Gate`, and admin opt-in `ADR-053` `KindPolicyBreach` incidents on `released` or `default` refs).
   - Add `releases.product_id`, match tag globs per product stream, scope release inventories to `product.paths`, surface pre-existing release-contamination warnings on PRs, and lock clean Notices downloads on contaminated releases in the UI/API.

---

## Consequences

- **Positive:**
  - The CLI and server evaluate the same policy before exporting clean
    notices. Operators can review inferred profiles and correct them.
  - **First-class monorepo release lifecycles:** Tag prefixes (`cloud/v*`, `agent/v*`, `sdk/v*`, `rules/v*`) cleanly separate SaaS backends, shipped binaries, and permissive SDKs inside one repository without escaped regexes or split config blocks.
  - **Zero storage or runtime regression:** Adds one `text` column on `releases` and runs `< 1 ms` in-memory checks over already-loaded `shipped: yes` components.
- **Negative / Costs:**
  - Dropping alpha `product:`, `releases.tag_pattern`, and `notices.overrides` requires updating existing `.hibou.yaml` files (including Hibou's own `.hibou.yaml`) during Phase 1 migration.

---

## Success Criteria

1. Running `hibou deps notices --write THIRD_PARTY_NOTICES.md` on a `proprietary-distributed` product containing a `shipped: yes` `GPL-3.0` or statically linked Go/Rust `LGPL-2.1` dependency exits `1`, writes **zero bytes** to `THIRD_PARTY_NOTICES.md`, and prints the exact offending package and fix options.
2. In a `proprietary-network` SaaS repo, a backend Go `GPL-2.0` tool passes, an `AGPL-3.0` backend dependency blocks, and a `GPL-3.0` dependency inside a browser-bundled frontend `package.json` blocks automatically.
3. A single monorepo pushing `cloud/v1.0.0`, `agent/v0.5.0`, and `sdk/v2.0.0` derives three distinct product streams in the **Releases** tab, evaluating each against its own `paths`, `distribution` profile, and `notices.path`.
4. Recording an audited `LicenseRef-Commercial` entry under `licenses.overrides` clears both the PR/release policy gate and `hibou deps notices` in one place without emitting copyleft source-offer text.
5. An internal Terraform/Helm monorepo or `distribution: internal` tooling repo gets full IaC/SAST/Secret/CVE scanning with `Notices: N/A (Internal)`, zero false `Unknown` or copyleft blocks, and still flags non-commercial-only (`CC-BY-NC-*` / `PolyForm-Noncommercial-*`) packages.
6. A zero-CI repository that never runs `hibou deps notices` is still flagged as contaminated in `Org -> Licenses` / `Repositories`, has PRs introducing denied dependencies blocked by `Hibou / Quality Gate` (when `enforcement: blocking`), and opens/auto-closes `ADR-053` `KindPolicyBreach` incidents when the admin enables incident creation.
7. Reverse product order, test equal-prefix conflicts, compare omitted
   `products` with `products: []` and replay a retag after a rule change.
   Verify stable ownership and explicit errors for ties.
8. Test organization locks, incomplete infrastructure inventories, target
   policy changes and a shared component evaluated under two profiles.

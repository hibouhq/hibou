# ADR-060: Supply-chain posture, provenance, and package health sources

## Status

Proposed — roadmap, solution classification, and normalization boundary (2026-12-06).

Records the architectural boundary between **Option A** (shipping provider-namespaced surfaces such as `openssf-score` and `openssf-check:` today) and **Option B** (a future normalized `posture:` rollup once Hibou has operational retex from at least two independent posture sources), and defines each candidate external and internal solution with its exact governance model, license, pricing/free-tier status, and self-hosting constraints.

Related: [ADR-031](031-cra-compliance-automation.md),
[ADR-034](034-absence-is-not-resolution.md),
[ADR-038](038-vulnerability-rating-and-risk-model.md),
[ADR-041](041-regulated-environments-replacing-veracode.md),
[ADR-045](045-built-in-dependency-inventory.md),
[ADR-048](048-depsdev-gossip-signals.md),
[ADR-056](056-secure-kubernetes-workload-execution.md),
[ADR-059](059-openssf-scorecard-external-source.md).

## Context

[ADR-048](048-depsdev-gossip-signals.md) introduced registry-level package signals (`cooldown`, `deprecated`, `low_usage`, `unpublished`, `recommended_version`), and [ADR-059](059-openssf-scorecard-external-source.md) introduced OpenSSF Scorecard results for public `github.com` repositories.

Shipping ADR-059 exposed two immediate architectural questions:

1. **Taxonomy lock-in:** Calling a filter `weak-check:contributors` or `posture:weak` when only OpenSSF Scorecard exists leaks Scorecard's specific 18-check heuristic and 0–10 weighting into generic names. If Hibou later adds SLSA provenance, Socket behavioral analysis, CHAOSS/ecosyste.ms health metrics, or Hibou's own internal checks for private repositories, generic names collide unless Hibou already has a cross-provider normalization contract.
2. **Coverage gaps that Scorecard alone cannot close:**
   - **Artifact integrity:** Scorecard evaluates how a source repository is configured, not whether the published tarball or wheel on npm/PyPI was actually built from that commit.
   - **Private repositories and non-GitHub forges:** Scorecard's public API only serves public `github.com` projects (and limited crawl results); internal corporate repositories, GitLab, and Forgejo have no coverage.
   - **Publish-time behavioral compromises:** A repo can score `8.6` on Scorecard and still ship a compromised release containing an obfuscated `postinstall` script or unexpected network call if a maintainer token or CI secret is stolen.
   - **Maintenance false negatives:** Single-maintainer or mature "finished" libraries often score poorly on `Code-Review`, `Maintained`, or `Contributors` heuristics despite being stable and widely trusted.

## Decision

### 1. Three orthogonal supply-chain axes

Hibou separates supply-chain metadata into three independent axes that must never collapse into one opaque composite "risk score":

1. **Vulnerabilities & malware** ([ADR-038](038-vulnerability-rating-and-risk-model.md)) — CVEs, GHSAs, KEV, EPSS, and known-malicious packages (`sev-*`, `malware`). Answer: *"Is this artifact known to be vulnerable or malicious?"*
2. **Provenance & artifact integrity** — SLSA build provenance, Sigstore/Rekor transparency log verification, npm/PyPI/RubyGems Trusted Publishing (OIDC), and source-to-artifact linkage. Answer: *"Was the artifact we install actually built from the declared source commit by a trusted builder?"*
3. **Project & repository posture / health** — OpenSSF Scorecard, Hibou internal repository checks, open ecosystem health metrics, and optional behavioral package signals. Answer: *"How is the project maintained, reviewed, and governed — and what happens in its build/install scripts?"*

Mixing vulnerability counts back into a posture score (as some commercial advisors do) hides active CVEs behind healthy maintenance metrics or turns non-actionable repo hygiene into false security alerts.

### 2. Namespace first (Option A), normalize only after retex (Option B)

- **Phase 1 (current — Option A):** Every provider surface and filter key is explicitly namespaced to its source:
  - OpenSSF Scorecard uses `OpenSSF` column titles, `openssf-score` (`openssf-score>=5.3`, `openssf-score<4`, `weak`, `fair`, `strong`, `inactive` rendered in summary pills as `inactive (90d)`, `dangerous-workflow`, `stale`, `not-published`, etc.), and `openssf-check:<name>[<op><n>]`.
  - Future sources follow the same pattern (`provenance:`, `slsa:`, `socket:`, `hibou-posture:` / `internal-check:`) so adding or removing a provider never causes breaking renames or semantic drift.
- **Phase 2 (future — Option B):** A unified `posture:` facet and summary column is introduced **only** after Hibou runs at least two posture providers in production and collects operational retex (see "Evolution path: Option A → Option B" below). Existing `openssf-score` and `openssf-check:` filters remain supported permanently as aliases/provider slices so saved presets and URLs never break.

### 3. Shared public snapshot distribution (avoiding N-instance crawling)

Having *N* independent Hibou instances repeatedly crawl `api.scorecard.dev`, `api.deps.dev`, and `ecosyste.ms` for the same popular open-source packages wastes upstream API quota, forces multi-day initial fills under daily rate budgets ([ADR-059 §6](059-openssf-scorecard-external-source.md#6-refresh-budget-and-resilience)), breaks air-gapped deployments, and leaks each instance's dependency list on egress.

To keep infrastructure cost **$0** while serving *N* instances:

- **Public snapshot hub (same pattern as `cvelistv5` / `trivy-db`):**
  - A public GitHub repository runs a scheduled **GitHub Actions** workflow (free on public repositories) to compact upstream public datasets into a versioned, signed snapshot once per week (or daily for compact deltas), served over GitHub's free CDN.
  - **Git repo vs Release / GHCR OCI artifact:**
    - A plain Git repository (like `cvelistv5`) gives simple `git pull` incremental diffs, but weekly churn across ~1M upstream projects rapidly bloats Git object history unless periodically squashed/re-rooted.
    - **GitHub Releases / GHCR OCI artifacts** (like `trivy-db`) are free for public repositories, have zero Git-history bloat, compress cleanly (`zstd`-compressed SQLite/JSONL: ~25–50 MB for the top 100k–200k ecosystem projects; ~150–300 MB for ~1M projects), support `ETag` caching + SHA-256 verification + Sigstore signing, and copy as a single file into air-gapped mirrors ([ADR-035](035-bundled-scanners-and-coverage-policy.md)).
    - **Recommended shape:** Public GitHub repository for the open generator/schema/manifest, publishing compressed snapshot bundles (and optional daily deltas) as public GitHub Releases / GHCR OCI artifacts.
- **Privacy & air-gap win:** Pulling one shared public snapshot means **zero dependency names or repository URLs ever leave the Hibou instance** ([ADR-041](041-regulated-environments-replacing-veracode.md)), turning online-only external APIs into zero-egress local lookups.
- **Hybrid long-tail fallback:** Online instances optionally query the live upstream API *only* for snapshot cache misses, their own workflow-published repositories, or brand-new package versions (within cooldown) — cutting outbound API traffic by ~95–99% and eliminating multi-day cold-start backlogs.
- **Redistribution & licensing boundary:**
  - **Redistributable in a public snapshot:**
    - **OpenSSF Scorecard:** Confirmed redistributable under **CDLA-Permissive-2.0** (code: **Apache-2.0**). Recipients may cache, compact, and redistribute results commercially or non-commercially provided the CDLA-Permissive-2.0 notice and attribution accompany the dataset (no ShareAlike obligation). Note that OpenSSF retired its legacy GCP BigQuery dataset (`openssf.scorecardcron`) during its GCP-to-AWS infrastructure migration, so snapshot generation must consume any AWS/AboutCode bulk export if exposed or run a single weekly polite-rate pass against `api.scorecard.dev` for top ecosystem repositories.
    - **`deps.dev` derived metadata & SLSA attestations:** Redistributable under **CC-BY 4.0** (attribution required; public BigQuery dataset available).
    - **`ecosyste.ms` metadata:** Redistributable under **CC BY-SA 4.0** (requires any combined/derived snapshot feed embedding it to carry ShareAlike, or keep it in a separate bundle).
  - **Never redistributable:** Proprietary commercial feeds (Socket.dev, Snyk Advisor) — prohibited by commercial TOS and must remain direct BYO-key per-instance lookups only.

#### Operator transfer for a selected inventory

The first implementation uses the existing DSSE and in-toto attestation
support. A signed `https://hibou.dev/public-snapshot/v1` predicate carries
a snapshot UUID, generation and expiry times, transformation description,
typed datasets and unresolved public identities. The statement binds the
predicate bytes to a SHA-256 subject. Trust comes from an independently
provisioned public key. Version 1 supports the `licenses` dataset. It
rejects unknown dataset types and never imports lookup permissions.

This transfer is scoped to the destination inventory. The operator approves
distribution separately from public identity verification. Only artifact
texts and normalized archive declarations are shared. Source attribution
uses the registry, versioned PURL and integrity digest. A local classifier
reconstructs derived decisions. The shared public hub remains future work.
See [offline transfer](../third-party-notices.md#transfer-public-evidence-to-an-offline-installation).

## Baseline and candidate source profiles

### 0. Baseline: OpenSSF Scorecard (implemented in ADR-059)

- **Definition:** Automated source-repository security posture analyzer that evaluates ~18 heuristics (`Branch-Protection`, `Dangerous-Workflow`, `Maintained`, `Token-Permissions`, etc.) on a 0–10 scale (`-1` when not applicable), backed by the OpenSSF crawl and workflow-published results (`ossf/scorecard-action`).
- **Model & governance:** **Open-source community project** hosted by the Open Source Security Foundation (**OpenSSF**, under **The Linux Foundation**), with hosted infrastructure operated in partnership with the **AboutCode Foundation** on AWS (replacing the retired GCP BigQuery pipeline).
- **License:** Code licensed under **Apache-2.0**; public API and batch result data licensed under **CDLA-Permissive-2.0** (permissive redistribution and modification with attribution/license text preserved, no ShareAlike).
- **Cost & access:** **Free** public REST API (`api.scorecard.dev`), CLI, and GitHub Action; no API key required.
- **Self-hostable:** Yes for the CLI/Action against accessible repos; `api.scorecard.dev` itself is an OpenSSF-hosted public service covering public GitHub repositories only.

---

### 1. SLSA & build provenance (via deps.dev + Sigstore + registries) — **High priority**

SLSA provenance is assembled from three distinct components with different governance and hosting models:

- **SLSA (Supply-chain Levels for Software Artifacts)**
  - **Definition:** Open security framework, threat model, and signed build-provenance predicate specification (`https://slsa.dev/provenance/v1`) proving *what* source commit and builder produced an artifact.
  - **Model & governance:** **Open standard / community project** under **OpenSSF (The Linux Foundation)**.
  - **License:** Specification and tooling under **Apache-2.0**.
  - **Cost & access:** **Free** open standard; no fees or accounts.
- **Sigstore (Fulcio, Rekor, Cosign, `sigstore-go`)**
  - **Definition:** Keyless cryptographic signing and transparency-log verification ecosystem used to verify SLSA provenance bundles and OCI/release signatures without long-lived static signing keys.
  - **Model & governance:** **Open-source community project** under **OpenSSF (The Linux Foundation)**.
  - **License:** **Apache-2.0**.
  - **Cost & access:** **Free** public-good instance (`rekor.sigstore.dev`, `fulcio.sigstore.dev`); no API key.
  - **Self-hostable:** **Yes** — full Sigstore stacks and offline TUF trust roots can run privately inside air-gapped networks.
- **deps.dev (Open Source Insights)**
  - **Definition:** Public supply-chain metadata and dependency-graph API operated by Google, already integrated in Hibou ([ADR-048](048-depsdev-gossip-signals.md)), whose `GetVersion` responses already include `slsaProvenances[]` and `attestations[]` (`verified`, source repository, builder ID).
  - **Model & governance:** **Proprietary/closed-source Google-operated service** with open API/protobuf schemas and public community access.
  - **License:** Governed by **Google API Terms of Service**; Google-generated derived data is licensed **CC-BY 4.0**, and **caching is expressly permitted**.
  - **Cost & access:** **Free**, no API key required (soft rate limits / HTTP 429 exponential backoff).
  - **Self-hostable:** **No** (public Google service only; disabled in offline/mirror-only modes).
- **What it adds & Hibou fit:** Upgrades ADR-059's `"declared by registry"` label on `LibraryDetailModal` to `"verified source"` using deps.dev data Hibou already fetches at **zero extra API cost** for public packages, while local `sigstore-go` bundle verification works offline for container images and private releases.
- **Verdict:** **Adopt first.** Expose under `Provenance` / `SLSA` (`slsa:verified`, `slsa:unverified`, `provenance:trusted-publisher`).

---

### 2. Hibou internal repository posture checks — **High priority (closes ADR-059 §7)**

Private repositories and non-GitHub forges (GitLab, Forgejo, self-hosted instances) cannot be sent to `api.scorecard.dev` ([ADR-041](041-regulated-environments-replacing-veracode.md), [ADR-059 §3 & §7](059-openssf-scorecard-external-source.md)).

- **Option 2A — Native Hibou posture checks (Recommended baseline)**
  - **Definition:** First-party static and forge-API posture rules built directly into Hibou, extending the manifest/workflow/cooldown inspection already implemented in [ADR-045](045-built-in-dependency-inventory.md) and [ADR-048 §3.1](048-depsdev-gossip-signals.md): branch protection & required PR reviews (via forge API), unpinned CI actions (mutable tags vs 40-char SHA), broad workflow `permissions:` (`write-all`), `pull_request_target` + untrusted checkout patterns, Renovate/Dependabot + package cooldown presence, and `SECURITY.md`.
  - **Model & governance:** **First-party open-source** (part of Hibou itself).
  - **License:** **AGPL-3.0-only** (Hibou's repository license).
  - **Cost & access:** **Free** — zero external vendor cost or extra API keys.
  - **Self-hostable & air-gap:** **Yes** — 100% local/forge-backed, works identically on private repos, GitLab, Forgejo, and air-gapped instances.
- **Option 2B — Confined `ossf/scorecard` CLI workload ([ADR-056](056-secure-kubernetes-workload-execution.md))**
  - **Definition:** Executes the upstream `ossf/scorecard` Go binary inside an isolated Kubernetes workload against a private repo using Hibou's scoped read-only forge token, writing `project_scorecards` with `source = 'hibou-workload'`.
  - **Model & governance:** **Open-source OpenSSF tool** executed in Hibou's workload runner.
  - **License:** **Apache-2.0** (`ossf/scorecard`) orchestrated by **AGPL-3.0-only** (Hibou).
  - **Cost & access:** **Free** software; incurs cluster compute, container supply-chain maintenance, and forge API quota.
  - **Self-hostable & air-gap:** Partially — runs in-cluster against private repos, though some upstream Scorecard checks degrade or fail without outbound access.
- **Verdict:** **Adopt Option 2A as the default internal posture engine** across all forges and private repos; keep Option 2B as an optional opt-in for organizations requiring exact OpenSSF Scorecard numeric parity on private GitHub repos.

---

### 3. Registry & maintainer trust signals — **Medium-High priority**

- **Definition:** Release-time provenance and account-hygiene metadata exposed directly by public package registries: OIDC Trusted Publishing attestations (npm provenance, PyPI Trusted Publishers PEP 740, RubyGems Trusted Publishing), maintainer additions/ownership transfers before releases, and account 2FA status where published.
- **Model & governance:** Operated by each ecosystem's registry maintainer:
  - **PyPI:** Community non-profit (**Python Software Foundation**), open-source server (`pypi/warehouse`, **Apache-2.0**).
  - **crates.io:** Community foundation (**Rust Foundation**), open-source (**MIT / Apache-2.0**).
  - **RubyGems.org:** Community non-profit (**Ruby Central**), open-source (**MIT**).
  - **npm:** **Proprietary commercial registry service** operated by **GitHub / Microsoft** (closed-source backend, free public registry & provenance attestation endpoints).
- **Cost & access:** **Free** public read-only JSON/attestation APIs; no API key required (subject to registry rate limits).
- **Self-hostable:** **No** for the public registries themselves (corporate artifact mirrors only cache packages, not global maintainer history). Unavailable in offline/air-gap modes; private packages excluded.
- **Verdict:** **Adopt incrementally** inside Hibou's `package_signals` pass ([ADR-048](048-depsdev-gossip-signals.md)) to complement SLSA provenance with publish-time trust.

---

### 4. Socket.dev behavioral package signals — **Optional BYO-key integration**

- **Definition:** Commercial supply-chain security platform performing static and behavioral inspection of **published package archives** (npm, PyPI, Go, Maven, Cargo, NuGet, RubyGems): `preinstall`/`postinstall` lifecycle scripts, obfuscated code, unexpected network/filesystem/shell/env access, typosquatting, and protestware.
- **Model & governance:** **Proprietary commercial SaaS** developed by **Socket Security, Inc.** The scanning engine, risk-scoring rubric, and threat database are closed source; client SDKs/CLIs (`@socketsecurity/sdk`) are open source (**MIT**).
- **License & terms:** **Proprietary SaaS Terms of Service**; forbids unauthorized redistribution/resale of threat intelligence to third parties.
- **Cost & access:** **Not free for commercial/organizational server-wide use (freemium):**
  - *Free tier:* 1 developer seat, capped monthly scans (1,000/mo) and API quota (500 requests); qualifying OSI-licensed public OSS projects can request a free Business-tier grant.
  - *Paid plans:* *Team* (~$25/seat/mo, ~$20 annual, minimum seat count), *Business* (~$50/seat/mo, ~$40 annual), *Enterprise* (custom). Requires an API token.
- **Self-hostable:** **No** (cloud SaaS only; incompatible with air-gapped deployments).
- **What it adds & Hibou fit:** Catches publish-time tarball compromises even when a repository scores `8.6` on OpenSSF Scorecard. Because it requires a paid/BYO API key and sends dependency lists to a commercial SaaS, it **must never be enabled by default**.
- **Verdict:** **Optional BYO-key provider** (`HIBOU_SOCKET_API_KEY` / org credential), disabled by default, surfaced under `socket:` (`socket:install-scripts`, `socket:network-access`, `socket:obfuscated`), with confirmed malware escalating to Hibou's violet `malware` axis.

---

### 5. CHAOSS & ecosyste.ms (open ecosystem health metrics) — **Medium priority / exploratory**

CHAOSS and ecosyste.ms are often grouped together, but they are **two separate open projects** with different licenses and operational footprints:

- **CHAOSS (Community Health Analytics in Open Source Software)**
  - **Definition:** Open framework of standardized community-health metrics (Contributor Absence / Bus Factor, Elephant Factor, issue/PR responsiveness, release frequency) plus self-hosted mining/dashboard software (**GrimoireLab**; **Augur** originated here before moving out of the core CHAOSS GitHub org).
  - **Model & governance:** **Open-source community project** under **The Linux Foundation**.
  - **License:** Metric definitions & specs under **MIT**; **GrimoireLab** software under **GPL-3.0-or-later**.
  - **Cost & access:** **Free**, open-source tooling; **no free hosted global API** covering every dependency (organizations run GrimoireLab against target repositories).
  - **Self-hostable:** **Yes** (and GPL-3.0-or-later compatible if invoked out-of-process/standalone, though heavy for per-dependency scanning across thousands of upstream projects).
- **ecosyste.ms**
  - **Definition:** Open intelligence platform aggregating packages, dependencies, advisories, repositories, and maintainer/release activity across dozens of ecosystems and **multiple forges** (GitHub, GitLab, Codeberg/Forgejo, Bitbucket, SourceHut). Used by researchers and public-sector OSS programs (e.g., France's `code.gouv.fr`).
  - **Model & governance:** **Open-source community platform** (`ecosyste-ms` GitHub organization, grant/sponsor-funded).
  - **License:** Platform source code licensed under **AGPL-3.0**; served metadata dataset licensed under **CC BY-SA 4.0** (requires attribution and ShareAlike if a derived dataset is redistributed).
  - **Cost & access:** **Free** public OpenAPI 3.0.1 REST API using a fairness "polite pool" (anonymous ~5,000 req/h; identified via `mailto` ~15,000 req/h; custom quotas for heavy tools on request).
  - **Self-hostable:** **Yes** (AGPL-3.0, aligned with Hibou's AGPL-3.0-only license, though mirroring the full multi-ecosystem dataset has a large storage/sync footprint).
- **Known pitfalls & Hibou fit:** Activity metrics misclassify small, feature-complete libraries as "unmaintained" if based on commit volume alone; CC BY-SA 4.0 ShareAlike terms also require legal review before inclusion in compliance exports ([ADR-031](031-cra-compliance-automation.md)).
- **Verdict:** **Evaluate after SLSA and Hibou internal checks**, presenting factual cadence/bus-factor numbers rather than binary "unmaintained" labels on small stable packages.

---

### 6. Snyk Advisor / Snyk package health — **Rejected as a direct source**

- **Definition:** Commercial package-health scoring rubric (`0–100`) combining maintenance, popularity, community, and vulnerability counts (originally at `snyk.io/advisor`, subsequently folded into the core Snyk platform).
- **Model & governance:** **Proprietary commercial platform** by **Snyk Ltd.**
- **License & terms:** **Proprietary** platform, database, and Terms of Service prohibiting unauthorized scraping or commercial redistribution of intelligence data.
- **Cost & access:** **Not free for API integration** — programmatic Snyk REST/V1 API access requires paid *Team* (~$25+/contributing developer/month), *Ignite*, or *Enterprise* plans (~$1,200+/developer/year or custom).
- **Self-hostable:** **No.**
- **Why rejected:**
  1. No open API or permissive data license for Hibou's built-in provider architecture.
  2. **Conflates vulnerabilities with posture:** Snyk Advisor lowers the health score when CVEs exist, violating Hibou's separation rule ([ADR-038](038-vulnerability-rating-and-risk-model.md), [ADR-059 §9.1](059-openssf-scorecard-external-source.md)).
  3. Non-proprietary alternatives (OSV + deps.dev + OpenSSF Scorecard + SLSA + ecosyste.ms) cover every signal cleanly.

## Comparison matrix

| Solution | Model & Governance | License (Code / Data) | Free? / Cost | Private Repos | Multi-Forge | Self-Hostable / Air-Gap | Priority |
|---|---|---|---|---|---|---|---|
| **OpenSSF Scorecard** (baseline) | Open-source community (OpenSSF / LF) | Code **Apache-2.0**; Data **CDLA-Permissive-2.0** | **Free** public API (no key) & CLI | No (CLI yes) | GitHub API only | CLI yes; hosted API no | Implemented (Scope A) |
| **SLSA + Sigstore** | Open standard & OSS (OpenSSF / LF) | Apache-2.0 | **Free** spec, CLI & public-good log | Yes (local verify) | Yes | **Yes** (Sigstore + TUF) | **1 — Next** |
| **deps.dev** (attestations) | Closed-source Google-operated public API | Google API TOS; derived data **CC-BY 4.0** | **Free** (no key; 429 backoff) | Public packages only | Yes | No | **1 — Next** |
| **Hibou Internal Checks** (2A) | First-party OSS (Hibou) | AGPL-3.0-only | **Free** (built-in) | **Yes** | **Yes** | **Yes** | **2 — Next** |
| **Confined Scorecard CLI** (2B) | Open-source (OpenSSF) in ADR-056 runner | Apache-2.0 / AGPL-3.0-only | **Free** software (compute cost) | **Yes** | GitHub / GitLab | Partial | **2b — Opt-in** |
| **Registry Trust** (PyPI/crates/Ruby/npm) | Foundations (OSS) except npm (Microsoft, proprietary) | PyPI Apache-2.0; crates MIT/Apache; RubyGems MIT; npm proprietary | **Free** public read APIs | Public packages only | N/A | No | **3 — Incremental** |
| **Socket.dev** | **Proprietary commercial SaaS** (Socket Security, Inc.) | Proprietary engine/TOS; SDKs MIT | **Paid** for orgs (freemium 1 seat / OSS grant) | Paid plans only | N/A (package-level) | No | **4 — Optional BYO-key** |
| **CHAOSS (GrimoireLab)** | Open-source community (Linux Foundation) | Metrics MIT; GrimoireLab **GPL-3.0-or-later** | **Free** (self-hosted; no global API) | Yes (self-hosted) | **Yes** | **Yes** (heavy) | **5 — Evaluate** |
| **ecosyste.ms** | Open-source community (`ecosyste-ms`) | Code **AGPL-3.0**; Data **CC BY-SA 4.0** | **Free** API (5k–15k req/h polite pool) | No | **Yes** | Yes (heavy dataset) | **5 — Evaluate** |
| **Snyk Advisor** | **Proprietary commercial SaaS** (Snyk Ltd.) | Proprietary engine, DB & TOS | **Paid** (Team/Enterprise API) | No | Partial | No | **Rejected** |

## Evolution path: Option A → Option B (Retex criteria)

Hibou intentionally ships **Option A** (`openssf-score`, `openssf-check:`, `OpenSSF` column) now and defers **Option B** (a normalized `posture:` rollup) until the following **graduation criteria** are satisfied through real usage and retex:

1. **At least two active posture providers in production** (for example: OpenSSF Scorecard for public GitHub dependencies + Hibou internal checks for private/GitLab/Forgejo repos, or Scorecard + ecosyste.ms/Socket).
2. **Evidence-backed normalization mapping:** Retex on false-positive rates across real org inventories (specifically avoiding false alarms on small, feature-complete libraries) so normalized states (`strong`, `fair`, `weak`, `inactive`, `unverified`) have documented, testable rules — analogous to how [ADR-038](038-vulnerability-rating-and-risk-model.md) normalizes CVSS raters and surfaces `RatingsDisagree` instead of silently hiding conflicts.
3. **Explicit provenance and disagreement visibility:** Any unified `Posture` cell must display which provider(s) produced the verdict and highlight disagreement (e.g., *"OpenSSF 8.2 · Socket: install script warning"*).
4. **Zero breaking changes:** When `posture:` is introduced, `openssf-score`, `openssf-check:`, `slsa:`, and `socket:` remain supported permanently for exact provider filtering, saved presets, CLI flags, and URLs.

## Consequences

- **No premature abstraction:** Today's UI and API remain honest about what data is shown (`OpenSSF Scorecard`), with zero breaking renames when SLSA, internal private-repo checks, or Socket are added later.
- **Clear legal & licensing hygiene:** Proprietary commercial APIs (Socket, Snyk) are never silently bundled or enabled by default; copyleft/ShareAlike terms (`GPL-3.0-or-later` on GrimoireLab, `CC BY-SA 4.0` on ecosyste.ms data) are explicitly flagged before adoption.
- **Clear separation of concerns:** Provenance (`slsa:` / `provenance:`) is tracked separately from repo/project posture (`openssf-score` / `internal-check:`) and from vulnerabilities (`severity:` / `malware:`).
- **Regulated & air-gapped deployments benefit directly:** Prioritizing native Hibou internal checks (Option 2A), local Sigstore provenance verification, and a shared public snapshot bundle ensures private and offline organizations get posture and integrity coverage without leaking dependency lists or hitting daily crawl budgets.
- **Zero-cost shared scaling:** Centralizing public dataset compaction into one free public GitHub Actions + Release/OCI hub eliminates redundant *N*-instance crawling against OpenSSF, Google, and community APIs.

## Open questions

- **OpenSSF AWS/AboutCode bulk export availability:** Since the legacy GCP BigQuery dataset (`openssf.scorecardcron`) was retired, verify whether OpenSSF / AboutCode publishes a direct public S3 bulk archive for the AWS-migrated pipeline or whether the shared snapshot builder should run a weekly polite-rate pass against `api.scorecard.dev`.
- **Snapshot size & delta cadence:** Measure compressed sizes for top-200k vs full-1M project snapshots (Scorecard + SLSA attestations) to balance CDN download size against cache-miss fallback rate.
- **SLSA storage in `package_signals`:** Confirm which `slsaProvenances` fields from deps.dev `GetVersion` should be persisted compactly in `package_signals` (e.g. `slsa_level`, `verified_source_repo`, `builder_id`, `trusted_publisher`).
- **CC BY-SA 4.0 compatibility for `ecosyste.ms`:** Confirm with legal/licensing review whether embedding `ecosyste.ms` derived health metrics in CRA compliance exports ([ADR-031](031-cra-compliance-automation.md)) triggers ShareAlike obligations on exported artifacts.
- **False-positive guardrails for `unmaintained`:** Before adding CHAOSS/internal cadence checks, define what distinguishes a genuinely abandoned dependency with open unpatched CVEs from a stable, finished package.
- **Workload vs native parity:** Determine whether any compliance/CRA users require the exact `ossf/scorecard` CLI JSON on private repos (Option 2B via ADR-056) or whether native Hibou checks (Option 2A) with documented rules satisfy [ADR-031](031-cra-compliance-automation.md) Art. 13(5) due diligence.

# ADR-064: Multi-source component license enrichment, precedence, and conflict resolution

## Status

Proposed (2026-12-10).

- Extends [ADR-029](029-license-policy-model.md) and [ADR-030](030-org-license-policy-and-repo-override.md) (license categories, `Policy.Evaluate`, delta-scoped pull request gates, waivers).
- Completes the deferred enrichment step noted in [ADR-045](045-built-in-dependency-inventory.md) §2.3 (offline built-in dependency inventory).
- Builds on [ADR-048](048-depsdev-gossip-signals.md) (`deps.dev` `VersionBatch` sync, `package_signals`, private-namespace guards).
- Aligns with [ADR-051](051-third-party-notices.md) §1 & §3 (verbatim license text evidence and source hierarchy) and [ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md) (product distribution profiles, multi-stream tag releases, and fail-closed anti-contamination notices).
- Integrates with [ADR-035](035-bundled-scanners-and-coverage-policy.md) / [ADR-041](041-regulated-environments-replacing-veracode.md) (offline & zero-egress guarantees) and [ADR-060](060-supply-chain-posture-and-provenance-sources.md) §3 (signed snapshots subject to the source review in §5).

## Summary

**Classify each dependency independently of the consuming project.**
An internal project can automatically enrich verified public dependencies
through enabled providers. Keep its own name, first-party packages and
unknown origins local. Never use public lookups to establish visibility.
For eligible packages, reuse the exact-version license fields in an enabled
deps.dev batch. If that fails, a background worker can fetch the exact
published package from an approved registry or mirror. Start with Cargo
and npm. Read verified public Git dependencies at their pinned commits
through approved forges. Private Git reads require repository authorization.
No build, package installation or CI upload is required for these paths.

A [Cargo.lock in Hibou's test corpus](../../internal/depinventory/testdata/corpus/cargo/Cargo.lock)
contains no licenses. In a manual check against crates.io, both `serde`
and `serde_derive` at `1.0.219` matched their lockfile and registry SHA-256
checksums. Each published manifest declared `MIT OR Apache-2.0` and each
archive contained `LICENSE-MIT` and `LICENSE-APACHE`. The manifest supplies
the choice. The files supply text for notices. Neither fact by itself
proves which components shipped or that attribution is complete.

The same check on the [npm fixture](../../internal/depinventory/testdata/corpus/npm-lock-v3/package-lock.json)
recovered `MIT` for `express@4.18.2`, `accepts@1.3.8` and `jest@29.7.0`.
Each registry declaration matched its packaged manifest, each tarball
matched both SHA-512 integrity values and each contained `package/LICENSE`.
These five examples validate the acquisition paths. They do not measure
coverage across the registries.

Reusing a deps.dev response costs no extra requests. Cold lookups and
artifact recovery do. Once an exact artifact has been inspected, reuse
the evidence without periodic downloads. Re-evaluate policy locally.
Require operator approval for new destinations.
An isolated installation can import evidence collected on a connected
machine for the same lockfile. With no permitted source, no exact identity
or inconclusive evidence, report the specific gap and apply unknown policy.

Do not ship an ecosyste.ms integration or dataset in this decision.
ADR-060's exploratory health metrics are a separate use case. Public
redistribution of any provider's metadata requires a separate source review.

---

## Context

Auditing Hibou's current license pipeline shows why extracted-only repositories (across all ecosystems, not only Rust/Cargo) report `unknown` licenses even when the instance is online:

1. **Built-in extraction is strictly offline and SCALIBR rarely populates `Licenses` ([`depinventory.go`](../../internal/depinventory/depinventory.go), [`cyclonedx.go`](../../internal/depinventory/cyclonedx.go)):**
   The extractor allowlist is offline. The component and CycloneDX paths
   currently drop license fields even when an extractor supplies them.
   Some lockfiles contain declarations for individual resolved packages.
   For instance, [npm documents a license field](https://docs.npmjs.com/files/package-lock.json/)
   and [Composer can report licenses from its lockfile](https://getcomposer.org/doc/03-cli.md#licenses).
   A root manifest's own license cannot stand in for a dependency's license.
2. **Local notices collectors only inspect build caches ([`collect_ecosystems.go`](../../internal/notices/collect_ecosystems.go)):**
   `cargoCollector` (along with the Go, npm, Maven, and Python collectors) runs only in `hibou deps notices` ([ADR-051](051-third-party-notices.md)) against local build caches (`~/.cargo/registry/src/...`, `vendor/`), which do not exist during server-side lockfile-only extraction.
3. **Current DB write path mutates a global table ([`snapshot_processing.go`](../../internal/server/snapshot_processing.go), [`components.sql`](../../internal/store/queries/components.sql)):**
   Only `ingestCycloneDXSBOMArtifact` and `ingestSPDXSBOMArtifact` pass non-empty `Licenses` to `UpsertComponent`, which writes directly to the instance-wide `components` table (`UNIQUE (purl, version)`):
   ```sql
   ON CONFLICT (purl, version) DO UPDATE SET
       name = EXCLUDED.name,
       ecosystem = EXCLUDED.ecosystem,
       licenses = CASE WHEN cardinality(EXCLUDED.licenses) > 0 THEN EXCLUDED.licenses ELSE components.licenses END
   ```
   Consequently, if another scan on the same instance previously uploaded an SBOM containing `pkg:npm/foo@1.0.0`, an extracted-only scan inherits that cached license; any package version only ever seen via lockfile extraction stays `[]` (`unknown`).
4. **Unused `deps.dev` license payload ([`client.go`](../../internal/provider/depsdev/client.go), [`signals.go`](../../internal/provider/depsdev/signals.go)):**
   Hibou maps [seven package systems](../../internal/provider/depsdev/purl.go)
   to `POST /v3alpha/purlbatch` via `VersionBatch`. The current `VersionInfo` omits the
   license fields. Only the configured ADR-048 path should contact deps.dev.

---

## Options Considered

| # | Option | Network & Privacy | Coverage & Maintenance | Verdict |
|---|---|---|---|---|
| E1 | **OSV-SCALIBR `license/depsdev` enricher** (`github.com/google/osv-scalibr/enricher/license`) | Live gRPC to `api.deps.dev:443` inside `depinventory` | 7 `deps.dev` ecosystems; bypasses private-PURL guards & writes `"UNKNOWN"` | **Rejected** |
| E2 | Build a new classifier, registry mirror and parser suite | Requires ongoing ingestion and updates | Duplicates existing tooling and needs per-ecosystem maintenance | Rejected |
| E3 | Query each registry on every scan | Per-dependency requests and quotas | Repeated work for unchanged dependencies | Rejected |
| E4 | Hibou resolver, local collectors, deps.dev and targeted package recovery | Approved routes, shared cache and bounded workers | Reuse exact artifacts for policy and notices | **Selected** |
| E5 | ClearlyDefined live API | Additional hosted dependency | Long-tail freshness concerns under ADR-051 §1 S4 | Deferred |
| E6 | ecosyste.ms PURL fallback | Additional service, quotas and data terms | Bulk results can inherit package-level licenses | Rejected for this ADR |

### What each approach can establish

**deps.dev.** The [PurlLookupBatch response](https://docs.deps.dev/api/v3alpha/#purllookupbatch)
includes `responses[].result.version.licenses` and `licenseDetails`.
The [provider's methodology](https://docs.deps.dev/faq/) uses package
metadata for Cargo, Maven, npm, NuGet, PyPI and RubyGems, and `licensecheck`
for Go. These are secondary signals. They cannot establish which files
were shipped or supply missing notice text.

**ecosyste.ms.** Its [Packagist adapter](https://github.com/ecosyste-ms/packages/blob/main/app/models/ecosystem/packagist.rb)
records both package and per-release declarations. Its [version model](https://github.com/ecosyste-ms/packages/blob/main/app/models/version.rb)
normalizes the latter. The [Packages API schema](https://github.com/ecosyste-ms/packages/blob/main/openapi/api/v1/openapi.yaml)
limits bulk lookup to 100 PURLs and permits `PurlVersion.license_expression`
to fall back to the package when the requested version lacks a license.
An exact query can therefore yield an assertion of uncertain scope. A
version-specific result would need independent proof of its provenance.

The [data license](https://docs.ecosyste.ms/docs/usage/licences/) allows
commercial use subject to its conditions. [API plans](https://home.ecosyste.ms/pricing)
and [alternative licensing](https://docs.ecosyste.ms/docs/usage/commercial/)
are separate. The [platform terms, sections 9 and 11](https://ecosyste.ms/terms/)
also restrict automated and commercial access. Before reconsidering this
provider, clarify applicable API access, retention, attribution and export
rights for Hibou and its operators. Review the license on any adapted
database separately from the license on Hibou's software.

**Hibou.** Reuse [local collectors](../../internal/notices/collect_ecosystems.go)
for Go, npm, Maven, Python and Cargo and the [embedded classifier](../../internal/notices/classify_google.go)
for license text. Share evidence records between CLI and server. Join
each declaration to the resolved version, source and artifact digest
where available. A classifier match identifies text. It cannot determine
the relationship between several licenses or establish which exception
applies. Preserve individual matches before any display-only joining.

### Why OSV-SCALIBR's `license/depsdev` (E1) is rejected

1. **Makes `depinventory` network-dependent ([ADR-045](045-built-in-dependency-inventory.md)):** Enabling an online enricher inside `depinventory` breaks `TestAllowlistIsOffline` and air-gapped CLI/server scans ([ADR-035](035-bundled-scanners-and-coverage-policy.md)).
2. **Bypasses private-package filters and egress proxy settings ([ADR-041](041-regulated-environments-replacing-veracode.md), [ADR-048](048-depsdev-gossip-signals.md) §4):** SCALIBR's `Enricher.Enrich` issues up to 1,000 concurrent gRPC `GetVersion` calls directly to `api.deps.dev:443` for every package with a supported `PURLType`, bypassing `hibou:registry == "private"`, `depsdev.private_namespaces`, repository `dependencies.private_namespaces`, and Hibou's HTTP egress proxy (`depsdev.url`).
3. **Writes `"UNKNOWN"` as a license string:** When `deps.dev` has no license data, SCALIBR populates `inv.Packages[i].Licenses = []string{"UNKNOWN"}`. Because `cardinality(EXCLUDED.licenses) > 0`, ingesting `"UNKNOWN"` overwrites real licenses in `UpsertComponent` and collapses [ADR-029](029-license-policy-model.md)'s distinction between *"no license metadata"* and *"unrecognized license string"*.
4. **Redundant network stack:** Opens a second gRPC connection path per extraction to fetch fields Hibou's batched, cached REST `VersionBatch` already receives.

---

## Multi-Source Risks & Failure Modes

Combining licenses from uploaded SBOMs, container OS extractors, optional `deps.dev` metadata, and file classifiers introduces **eight concrete failure modes** in Hibou's current codebase if ingested naively:

### 1. Cross-tenant & cross-tool overwrite on global `components.licenses` (`UpsertComponent` last-writer-wins)
`components` is shared across every organization on an instance (`UNIQUE (purl, version)`). Under the current `UpsertComponent` rule (`CASE WHEN cardinality(EXCLUDED.licenses) > 0 THEN EXCLUDED.licenses ELSE components.licenses END`), **last non-empty writer wins globally**:
- If Org A uploads a malformed or custom SBOM declaring `pkg:cargo/foo@1.0.0` as `MIT`, it overwrites `GPL-3.0-only` for Org B, silently bypassing Org B's copyleft policy gate.
- Two repositories scanning the same dependency with different tools (e.g., Syft vs `cdxgen` vs `deps.dev`) cause non-deterministic license flip-flopping on every scan.

### 2. Array conjunction (`AND`) vs dual-license disjunction (`OR`) semantic mismatch
[Hibou's evaluator](../../internal/license/license.go) applies all slice
elements conjunctively. The [deps.dev API](https://docs.deps.dev/api/v3alpha/#purllookupbatch)
leaves the relationship between separate entries unspecified, including Go.
A list of distinct identifiers cannot prove a dual-license choice or joint
obligations. Preserve explicit expressions and apply §4 to ambiguous lists.

### 3. Prefix-matching bugs in `internal/license` exposed by raw registry/manifest strings
Auditing [`license.go`](../../internal/license/license.go) and [`expression.go`](../../internal/license/expression.go) reveals two false-permissive bugs when raw registry or manifest license strings reach `Policy.Evaluate`:
- **`"UNLICENSED"` matched as `"unlicense"` (Public Domain):** `Categorize` uses longest-prefix matching (`strings.HasPrefix(normalized, prefix)`), where `"unlicense"` maps to `CategoryPublicDomain` (rank 0). In npm, Cargo, and Python metadata, `"UNLICENSED"` means **proprietary / all rights reserved (no license granted)** — the exact opposite of public domain — yet `strings.HasPrefix("unlicensed", "unlicense")` evaluates to `true`, passing proprietary packages through policy checks.
- **Unparsed compound separators (`"MIT/GPL-3.0-only"`, `"MIT, GPL-3.0-only"`):** `hasOperator` only recognizes `()`, `AND`, `OR`, and `WITH`. Legacy Cargo slash spellings (`"MIT/GPL-3.0-only"`) or comma/semicolon-separated strings fail `hasOperator` and return a single `exprID`. `Categorize` then prefix-matches `"mit"` -> **`CategoryPermissive`**, silently dropping the `GPL-3.0-only` operand.

### 4. Sentinel & placeholder collisions (`"UNKNOWN"`, `"non-standard"`, `"NOASSERTION"`, `"NONE"`, `"SEE LICENSE IN ..."`)
Different tools signal missing or non-SPDX licenses differently:
- SCALIBR emits `"UNKNOWN"`; SPDX emits `"NOASSERTION"` / `"NONE"`; `deps.dev` emits `"non-standard"` when a license string cannot be mapped to SPDX; npm manifests carry `"SEE LICENSE IN <file>"`.
- Treating absence sentinels (`"UNKNOWN"`, `"NOASSERTION"`, `"NONE"`) as real strings overwrites valid SPDX IDs from other sources and loses [ADR-029](029-license-policy-model.md)'s reporting split between *"no license metadata"* (metadata gap) and *"unrecognized license X"* (catalog gap).
- Conversely, `"non-standard"` signals that a license *is* declared but unmapped: it must evaluate as `CategoryUnknown` when it is the only source, yet must **never** overwrite a concrete SPDX ID from another source.

### 5. Declared metadata vs actual shipped files (manifest drift & `licensecheck` repo noise)
Registry metadata reflects manifest declarations (except Go), while build SBOMs and [ADR-051](051-third-party-notices.md) file scanners inspect actual files:
- Manifests can drift from `LICENSE` files, or wheels/crates can bundle vendored native C libraries under `LGPL`/`MPL`.
- A detected Go license can cover files absent from the shipped artifact.
  Check the file scope before attributing it to a release.
- Flattening sources without provenance hides why a package failed a gate and makes overriding repo-scan noise impossible without fighting the next background sync.

### 6. Asynchronous enrichment vs synchronous PR gates (timing race & non-determinism)
`package_signals` refreshes on a background loop (`depsdev.interval`, default 24h). If a pull request introduces a brand-new public crate not yet cached in `package_signals`, evaluating the license gate before enrichment trips `deny_unknown: true` ([ADR-029](029-license-policy-model.md) default), then flips to pass once the loop runs — breaking snapshot gate determinism.

### 7. Private packages, internal forks, and org-local commercial agreements
The [deps.dev batch API](https://docs.deps.dev/api/v3alpha/#purllookupbatch)
receives versioned package URLs. A name can contain a company namespace,
internal host or project path. Even a failed lookup discloses the query.
For a private repository, a batch of genuinely public dependencies can
also reveal the technology stack and upgrade timing. Keep internal fork
evidence and commercial agreements scoped to their organization.

The current implementation can send a dependency with a missing source
unless a namespace rule excludes it. The [scheduled query](../../internal/store/queries/package_signals.sql)
excludes explicit private memberships and returns distinct PURLs. The
[refresh loop](../../internal/server/package_signals_loop.go) then applies
installation namespace rules. At that point the PURL alone cannot express
the originating repository's disclosure policy. Apply §5 before grouping.

### 8. Waiver fingerprint churn & version-upgrade relicensing (`fingerprint.go`)
- [ADR-029](029-license-policy-model.md) keys waivers by `sha256("license:" + purl_without_version + ":" + normalized_license_id)` ([`fingerprint.go`](../../internal/license/fingerprint.go)): keeping the version out prevents patch bumps under the *same* license from breaking active waivers, while including `normalized_license_id` ensures that if a dependency **relicenses between versions** (e.g., `Apache-2.0` in `v7` -> `BUSL-1.1`, `SSPL-1.0`, or `Proprietary` in `v8`), the fingerprint changes and **automatically re-fires the gate**.
- However, two things can defeat version-upgrade relicensing checks if not guarded:
  1. Inconsistent spelling across sources (`MIT/Apache-2.0` vs `MIT OR Apache-2.0`, `GPL-2.0` vs `GPL-2.0-only`) churning waivers when the license *did not* change.
  2. Version-less `license:` overrides or license-blind `exempt_purls` globs silently masking a future version's license change (addressed in §3 and [ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md) §2–§4).

---

## Decision

### 1. Unified SCA Licensing Architecture (`ADR-029` Policy Gates + `ADR-051` Third-Party Notices)

Hibou intentionally separates **two licensing outputs** that share **one SCA resolution pipeline**:

| Concern | Purpose & Consumer | Minimum Required Data | Shared Engine |
|---|---|---|---|
| **Policy Gating (`ADR-029` / `ADR-030` / `ADR-064`)** | Pass/warn/deny on PRs, snapshots, & EU CRA policy | Normalized SPDX expression + category (`Permissive`, `Copyleft`, …) | `internal/license` (`CategorizeAll`, `Policy.Evaluate`, `Alternatives`) + 4-tier resolver |
| **Third-Party Notices (`ADR-051` `hibou deps notices`)** | Reviewable `THIRD_PARTY_NOTICES.md` / release archive attribution | **Verbatim `LICENSE` text + author copyright lines + Apache `NOTICE` file** (an SPDX ID alone does not supply these texts) | Same 4-tier resolver + `internal/notices` copyright & `licenseclassifier/v2` file evidence (`license_texts`, `license_evidence`) |

Rather than letting Notices (`internal/notices`) and Policy Gates (`internal/delta`, `internal/server`) duplicate overrides, conflict rules, or expression parsing:

1. **One shared precedence stack and parser:** Both Policy Gates and `ADR-051` Notices evaluate the same `internal/license` parser and the same 4-tier provenance order (§3 below). Verified file evidence (`license_evidence`) feeds both compliance notices (copyright + verbatim text) and PR policy gates (Tier 2 > declared SBOM/registry metadata).
2. **One override schema.** Move `notices.overrides` to `licenses.overrides`.
   Require `purl`, `reason` and either `license` or `choose`. Allow optional
   `copyright`. A third-party `license` assertion must name an exact version
   or an explicitly approved major series (such as `@v2.*`). Show the range
   in review since relicensing can occur within a major. A versionless `choose`
   must select an alternative present in each version's resolved `OR` expression.
   Load overrides from the PR target revision under [ADR-067 §4](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md).
   Reject conflicting legacy and new entries during migration.

### 2. Scoped Storage (Retiring Global `components.licenses` Without Touching `inventory_set_components`)

Directly adding a `text[]` column to `inventory_set_components` would bloat a content-addressed table designed to hold millions of deduplicated rows (`00066_inventory_sets.up.sql`), slow down `StageEffectiveInventoryComponents`, and break lockfile deduplication whenever two SBOM tools format licenses differently.

Instead, license assertions are stored **sparsely** per provenance and tenant boundary:

1. **Sparse, content-addressed SBOM / OS-package assertions (`license_assertion_sets` + `inventory_sources.license_set_id`):**
   - Link nullable `license_set_id bigint REFERENCES license_assertion_sets(id)` on [`inventory_sources`](../../internal/store/queries/inventory_sets.sql).
   - `license_assertion_sets` deduplicates `(org_id, digest)` assertions for a source (`license_assertion_set_entries (license_set_id, component_id, licenses text[])`), isolated per organization (`org_id`).
   - Set `license_set_id = NULL` when a source carries no assertions.
     A lockfile with an explicit license for a resolved dependency may
     contribute a source-local assertion alongside SBOM and OS package inputs.
     Include source kind, binding, raw claims and relationship in the assertion digest.
   - **Clean revocation:** Revoking an SBOM artifact automatically ignores its `inventory_sources` row and `license_set_id` assertions with zero set re-sealing.
2. **Instance-wide public PURL registry metadata (`package_signals.licenses`):**
   - Replace the [PURL-only primary key](../../internal/store/migrations/00060_package_signals.up.sql)
     with `(purl, source)`. Use the canonical versioned public PURL and
     `depsdev` or `bundle` as source. Stage and verify approved public
     bundles before activating them atomically. Preserve original provider,
     field provenance, license terms and signed snapshot identity.
   - Update [batch writes](../../internal/store/queries/package_signals.sql)
     to supply `source` and use `ON CONFLICT (purl, source)`. Drain old writers
     before switching the key. Coordinate the reader and writer cutover.
     Purges must name the source.
   - Select one effective result per version without multiplying inventory
     rows. Apply the source eligibility rules in §5. For a public license,
     prefer fresh permitted live metadata already in storage, then a valid
     approved import. Never trigger a live request just to supersede a usable
     import. Preserve original provenance and keep package publication and
     cooldown decisions separate from license selection.
   - Store normalized expressions in `licenses` and populate `licenses_raw`
     only when normalization changes them. Check private registry and namespace
     policy before consulting this shared cache or sending a request.
3. **File-level verified evidence (`license_evidence` & `license_texts`):**
   - Scope evidence collected from tenant builds and uploads to the
     organization, even for public PURLs. Reserve shared ADR-051 §8 evidence
     for independently verified public artifacts with approved reuse.
     Preserve the inspected artifact digest and classifier version.
     Keep the source identity and expected digest or Git commit on the
     inventory occurrence, before PURL deduplication. Deduplicate binding
     sets by organization and content across unchanged scans. Match each
     binding to ADR-051 evidence at read time. Where the source lacks a
     digest, record the verified artifact key separately on recovery.
     Include the resolved artifact key in the evidence record.
     Resolve each build, fork or package variant separately before combining
     verdicts. Keep `inventory_set_components` unchanged.
4. **Policy overrides & waivers:**
   - Evaluated at read/gate time from `.hibou.yaml`, organization license settings, and `finding_acceptances`; overrides never mutate stored inventory rows.
5. **Provenance-preserving migration.** Switch new writes to source-local
   sets, then replay retained SBOMs and extraction evidence against their
   original organization and inventory source. Verify the organization
   matches on both write and read. Never copy a global `components.licenses`
   value into tenant assertions. Where evidence is missing, leave the local
   tier unknown and schedule permitted re-enrichment or re-ingestion. Report
   rebuilt and unresolved counts by organization. Switch all readers and
   verify revocation and tenant isolation before dropping the legacy column.

### 3. Deterministic 4-Tier Precedence & Conflict Disclosure

Extending [ADR-051](051-third-party-notices.md) §3 to both policy gating and UI, effective licenses for `(org, snapshot, component)` resolve in strict 4-tier precedence order:

1. **Tier 1 — Explicit org/repo license override** (`.hibou.yaml` `licenses.overrides` / org settings, audit-logged; repo cannot silently loosen org policy per [ADR-030](030-org-license-policy-and-repo-override.md))
2. **Tier 2 — Verified file evidence** (ADR-051 S1/S2/S3 `licenseclassifier/v2` on applicable texts, preferring the actual deliverable)
3. **Tier 3 — Exact package manifests and snapshot-local declarations** (`inventory_sources.license_set_id` from exact-version lockfile entries, CI CycloneDX/SPDX uploads or SCALIBR's built-in `apk`/`rpm`/`gem` `pkg.Licenses` pass-through)
4. **Tier 4 — Public PURL registry metadata** (exact registry API declarations or `package_signals.licenses` from optional `deps.dev` or approved ADR-060 offline bundle; skipped when `hibou:registry == "private"` or PURL matches `private_namespaces`; concrete SPDX IDs always beat `["non-standard"]`)
5. **Unknown (`[]`)** — fails closed under `deny_unknown: true` (unless marked `enrichment_pending` per §5).

A manifest from the matching archive or pinned source is a Tier 3
declaration bound to that artifact. Keep it with ADR-051 evidence.
Store exact registry declarations separately as Tier 4 evidence with
independent freshness and a digest of the declaration.
They cannot change ADR-048 publication status.

File matches at Tier 2 can corroborate an explicit expression. When the
two license files match the two alternatives in `MIT OR Apache-2.0`, preserve the declared `OR`.
Do not infer a relationship from filenames, silently discard an unmatched
obligation or let one detected text erase the rest of the expression.
Surface unexplained discrepancies for review under the conflict rule.

**Conservative conflict rule & Go `licensecheck` UX:**
- Keep and expose every present assertion on component detail (`effective_licenses`, `license_source`, `license_assertions[]`).
- Two sources **conflict materially** when they yield different effective categories (`CategorizeAll`) or different `Policy.Evaluate` verdicts.
- **Handling Go `deps.dev` heuristic noise vs. registry SPDX declarations:**
  - When both conflicting sources declare package-level SPDX metadata (e.g., an unverified uploaded SBOM claims `MIT` while registry metadata for Cargo/npm/PyPI/Maven/NuGet reports `GPL-3.0-only`), gate evaluation **fails closed on the more restrictive assertion** (unless settled by Tier 1/Tier 2) and exposes a **1-click "Trust Source / Create Conflict Waiver"** button in the PR/component modal.
  - Show heuristic Go detections separately. A conflicting Tier 4 Go
    detection raises a review warning when an applicable build SBOM or
    verified file record resolves the license. A PR-editable declaration
    alone cannot override stronger evidence.

### 4. Source-Aware Normalization & `internal/license` Parser Hardening

All license slices pass through a canonical normalizer (`NormalizeSourceLicenses(source, ecosystem, raw []string)`) before persistence or evaluation:

1. **Fix prefix-matching boundary bugs in [`license.go`](../../internal/license/license.go):**
   - Require identifier/delimiter boundaries in `Categorize` rather than raw `strings.HasPrefix` so `"unlicense"` matches `Unlicense` (public domain) while `"UNLICENSED"` / `"PROPRIETARY"` never match `"unlicense"` and instead classify as proprietary (`CategorySourceAvailable` / denied unless explicitly allowed or exempted for own-code modules).
   - Reject unparsed compound separators (`/`, `,`, `;`) in `Categorize`: any compound string that `parseExpression` did not parse as valid SPDX falls through to `CategoryUnknown` (fail-closed) instead of prefix-matching its first token (`"MIT/GPL-3.0-only"` -> `CategoryUnknown` if unnormalized, or `"MIT OR GPL-3.0-only"` when Cargo `/` normalization applies).
2. **Strip absence sentinels:** Discard `""`, `"UNKNOWN"`, `"NOASSERTION"`, and `"NONE"` (case-insensitive) to `[]` so missing metadata never overwrites real licenses and always reports as *"no license metadata"*. Keep unmapped terms in the evidence record. They cannot overwrite a concrete SPDX identifier or silently disappear from an ambiguous list.
3. **Canonicalize legacy ecosystem syntax (Cargo-scoped `/` rewrite):**
   - Convert legacy `/` disjunctive expressions (`"MIT/Apache-2.0"` -> `"MIT OR Apache-2.0"`) **strictly for Cargo (`ecosystem == "cargo"`)** when every `/`-separated segment is a valid SPDX atom; retain fail-closed `CategoryUnknown` for ambiguous unparsed `/` strings in RPM/Maven/PyPI metadata.
   - Normalize whitespace, wrapping parentheses, operator casing (`NormalizeID`), and unambiguous deprecated SPDX IDs so waiver fingerprints ([`fingerprint.go`](../../internal/license/fingerprint.go)) remain stable across sources.
4. **Keep the relationship explicit.** Parse a single SPDX expression
   with its `AND`, `OR` and `WITH` operators intact. For multiple
   independent entries without a declared relationship, store all candidates
   with `relationship = unspecified`. Apply the existing conservative
   all-entries policy check, disclose the uncertainty and prohibit `choose`
   without an explicit alternative. Do not serialize an inferred `AND` or
   `OR` into an SBOM or a notice. Require review before a clean export if
   the applicable obligations remain unresolved. Preserve unmapped terms
   alongside recognized ones for that review.

### 5. Local resolution and optional enrichment

#### Execution boundaries

Extraction, resolution and rendering use one implementation with explicit
inputs. Only the enrichment worker acquires missing upstream evidence.
Under [ADR-051 §6](051-third-party-notices.md), managed CLI checks and
writes consume the same pinned notices result as API and UI downloads.
An explicit snapshot request contacts Hibou only. A transferred result
and standalone local generation work offline. Neither a read nor a render
can trigger provider lookups. A standalone check covers local inputs only.

Apply [ADR-035](035-bundled-scanners-and-coverage-policy.md) to evidence
acquisition. These are deployment behaviors for the proposed implementation.

| Deployment | Permitted evidence acquisition | Missing exact version |
|---|---|---|
| Offline | Local artifacts, caches, scoped assertions and verified file imports. No outbound traffic, including bundle refresh and signature lookups. | Evaluate immediately. Report the gap and how to supply evidence. |
| Mirror-only | Offline inputs plus approved internal mirrors. No live deps.dev calls or public fallback. | Queue eligible recovery on the mirror only. |
| Upstream-enabled | Local inputs, enabled ADR-048 batches and independently approved registry or forge routes. | Try eligible sources within one gate deadline. |

The [current server default](../../internal/config/config.go) is
`depsdev.enabled: true`. Retain it for upstream-enabled deployments.
An explicit `false` disables live deps.dev for both scheduled refresh and
on-demand calls. Offline and mirror-only restrictions override the default
and any configured URL. `depsdev.url` selects an endpoint or egress proxy.
A proxy can forward package names upstream, so configuring it alone does
not establish mirror-only operation. Repository configuration may narrow
access but cannot expand the installation's permissions.

Configure registry and forge recovery separately from `depsdev.enabled`.
For an online installation offer a preset for the public Cargo index,
crate downloads and npm registry. Require explicit selection on upgrade
before disclosing names to new hosts. A configured internal mirror can
replace each public route. Approve public Git providers once. An
operator can run recovery with deps.dev disabled or use deps.dev alone.

Until these changes ship, set `depsdev.enabled: false` for deployments
without upstream access. This setting covers deps.dev only. The existing
[server loop](../../internal/server/package_signals_loop.go) purges all
signals when disabled and skips reads. Before enabling imports, scope that
purge to `source = 'depsdev'` and give the resolver a local read path
independent of the live client. Recheck permissions before dispatching
queued work. If disabled, stop retries, ignore late responses and settle
pending gates from permitted evidence without waiting for timeout.

#### Permission to disclose dependencies

Use [ADR-048 §4](048-depsdev-gossip-signals.md) for all enrichment paths.
For example, an internal application with a workspace library and a public
crate should produce the following decisions on a cold cache.

| Inventory entry | Permitted public lookup |
|---|---|
| Application root or first-party workspace library | None, even if a public package shares its name. |
| Private third-party library or package with unknown origin | None. Use scoped evidence and keep applicable notice obligations. |
| Verified crates.io dependency `serde@1.0.219` | Only the crate's public coordinates, subject to provider and deployment policy. |
| Verified public Git dependency | Only its own public repository, pinned commit and applicable file paths on the approved forge. |

1. **Check deployment and policy.** Upstream-enabled installations allow
   verified public dependencies from internal and public projects alike.
   Organization and trusted repository policy can restrict or disable
   external lookups. A public provider approval covers verified public
   repositories on that provider. Private Git reads require explicit
   authorization for the original repository and must stay on that route.
   Never try a public fallback for a private or unverified Git identity.
2. **Check each dependency locally.** Require trusted evidence of the exact
   public origin, such as a match in an approved local registry index or
   trusted build provenance. Respect private namespaces at every level.
   Exclude first-party modules, workspaces, paths, forks, private registries
   and unresolved or contradictory origins from public lookup. A supported
   PURL, an unmatched denylist or a PR-supplied registry URL cannot establish
   public origin. Even [npm lockfiles](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/#packages)
   can use a public-looking hostname for the configured registry.

   When deps.dev digest discovery is enabled, check eligible Cargo, npm,
   PyPI, NuGet, Maven and RubyGems artifacts using
   [Query](https://docs.deps.dev/api/v3/#query) with only the archive
   SHA-256 or SHA-512. Lock formats can omit the registry. A digest from
   those formats can be sent subject to private namespace and source rules.
   Go uses local vendored license files at an exact module version.
   Keep Go module sums and Yarn Berry cache checksums local. Apply the exclusions
   above first. Digest disclosure can identify an artifact or link repeated
   requests. Honor the provider switch and `depsdev.hash_lookup`. Require one
   exact ecosystem, name and version match locally before sending coordinates.
   Cache evidence per organization, repository, component, origin and integrity.
   An absent or different match grants no permission to probe by name.

   An organization admin can attest to an exact public artifact and authorize
   its registry name within one consuming repository. Reuse that approval
   across paths. For another version or digest, request only the approved
   name from the same registry. Compare the returned version and integrity
   locally before any version-specific request or shared metadata lookup.
   Keep the evidence for each version independent. Exclude PR-only suggestions
   from page selection and bind batch updates to the reviewed artifacts.
   Git permissions remain specific to the source repository and commit.
3. **Enforce before deduplication.** Apply the same decision to scheduled
   sync, on-demand requests, prefetch, fallback and retries. Preserve tenant,
   repository and source context until filtering is complete. A permitted
   occurrence in one project cannot authorize another. Recheck permissions
   before dispatch. Never send an unverified name to a registry, forge or public proxy
   to resolve uncertainty. Keep blocked entries out of public jobs and shared results.
4. **Minimize disclosure.** Send only the public coordinates required by
   the approved provider. Omit the consuming project, tenant, branch, file
   paths, lockfile and SBOM. For authorized Git reads send the dependency
   repository, commit and paths only to its own forge. Use counts and
   reason codes in shared logs and metrics. Keep details in the project's
   access-controlled view. A blocked request cannot hold the gate pending.

#### Evidence selection

- **Local declarations.** Extend the [existing npm lockfile reader](../../internal/depinventory/graph.go)
  to capture an optional license while visiting resolved entries. Match the
  actual package identity and exact version. Skip the root, unresolved
  aliases and ambiguous matches. Keep the claim local to the inventory
  source. For new ecosystems, first measure missing evidence. Composer
  lockfile support is a candidate once the inventory recognizes those packages.
- **File evidence.** Prefer the actual deliverable and exact build cache.
  Reuse ADR-051's collectors when artifacts are available. Worker scans
  without caches can schedule ADR-051 recovery. Keep package downloads
  out of the synchronous PR path. Never install or execute packages.
- **Optional online path.** Decode `licenses` and `licenseDetails` in
  [VersionInfo](../../internal/provider/depsdev/client.go). Map each raw
  declaration to its supplied SPDX value where available. Deduplicate
  equivalent representations. Validate the response against the requested
  version, including paginated batches. Reuse existing proxy and privacy
  settings. Allow network lookups only when enabled and permitted.

#### Automatic recovery for missing evidence

1. **Identify the exact input.** Preserve the registry, package name,
   resolved version, integrity value and any source revision and package
   subdirectory before [component normalization](../../internal/depinventory/depinventory.go).
   Today only the JavaScript metadata path populates `Component.Registry`.
   Capture Cargo `source` and `checksum` at extraction and carry them
   through inventory ingestion. Redact credentials and keep source details
   scoped to the organization. A range or missing inventory entry needs
   resolution by the build or a new inventory. Never guess the latest version.
2. **Check eligibility before any shared read or request.** Apply installation,
   organization and trusted repository restrictions, including private
   namespaces, registry replacements, forks and path dependencies. For a
   bare name, version and checksum with no source, require a local match
   on all three fields in an approved public index or equivalent trusted
   provenance. Otherwise keep the identity local. A PR cannot authorize a host
   or declare an internal package public. Apply this check to scheduled
   ADR-048 refreshes as well as on-demand enrichment.
3. **Fill only gaps.** Use overrides, local evidence and permitted stored
   results first. Check conflicts under §3. For an unresolved public version
   try the enabled deps.dev batch when supported. On a missing, ambiguous
   or unmapped declaration, fresh negative, unsupported mapping, disabled
   client or failed first attempt, immediately queue the next eligible
   source. Do not wait for indexing retries. A usable policy expression
   ends policy acquisition. A release missing required texts can separately
   request the same archive even after a policy pass.
4. **Verify and reuse.** Fetch the exact object in a background job. Check
   origin, identity and every applicable strong integrity value before
   accepting evidence. Read only bounded manifests and attribution files.
   Preserve raw declarations, file paths, digests and detection results.
   Re-evaluate affected heads and releases on completion. An integrity or
   identity mismatch disqualifies the conflicting input for that occurrence.
   Report it for review, invalidate affected decisions and prevent a weaker
   same-name lookup from clearing it. Never write a tenant mismatch as a
   public negative.

##### Initial recovery routes

- **Cargo registry.** Match the exact name and version in the
  [Cargo registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html).
  Compare `cksum` with the lock checksum when present. Fetch the exact
  `.crate` via the approved download endpoint and verify SHA-256 against
  the index. Read the packaged [Cargo.toml](https://doc.rust-lang.org/cargo/reference/manifest.html#the-license-and-license-file-fields),
  including `license` or the relative `license-file`, and applicable license
  and notice files. The sparse index supplies integrity. The package
  supplies the expression or text.
- **npm registry.** Request the [exact version](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md)
  and check name, version and available integrity values. A usable
  `license` can settle policy. For missing data, [file references](https://docs.npmjs.com/cli/v11/configuring-npm/package-json/#license)
  or attribution gaps, verify the tarball against strong registry integrity
  and any [lockfile integrity](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/#packages).
  Inspect `package/package.json` and applicable files. Reject SHA-1 alone.
- **Maven, NuGet, PyPI and RubyGems.** Require an enabled digest lookup,
  an unexpired exact match and an explicitly configured registry per ecosystem.
  For policy, skip the request when existing evidence supplies a declaration.
  Read only the matching POM, flat-container nuspec, PyPI release or RubyGems
  version.
  Check the returned coordinates and require a matching SHA-256 for PyPI
  and RubyGems. Accept listed SPDX expressions and narrowly mapped names.
  Leave unknown terms, unresolved properties and license file references
  open. Cache successful registry declarations for 30 days. For notice
  texts, verify the JAR, nupkg, Python distribution or gem against the
  approved digest before opening it. Construct archive paths from approved
  coordinates. For PyPI, select the distribution by SHA-256 and restrict
  its URL to the configured registry or, for the official PyPI endpoint,
  `https://files.pythonhosted.org/packages/`. Never follow licence links,
  project URLs or arbitrary download hosts.
- **Direct Git dependency.** Require a trusted repository mapping,
  [full locked commit](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html)
  and unambiguous package path. Prefer the authorized local mirror. For
  approved GitHub repositories, the [Contents API](https://docs.github.com/en/rest/repos/contents#get-repository-content)
  accepts a commit as `ref`. Read the matching manifest and its applicable
  files there. The text worker can also enumerate the pinned tree and
  read regular blobs by ID. Require one matching package name and version.
  Never send the consuming project's lockfile path. Keep evidence scoped to
  the organization, repository, commit and path. Never send Git identities
  to public PURL services.

A registry package's homepage, guessed tag, current default branch or
repository license badge cannot establish the license of that release.
Even [Cargo's VCS metadata](https://doc.rust-lang.org/cargo/commands/cargo-package.html)
does not authenticate the relationship. For registry packages, present
unverified repository links for human review only. Never fetch an arbitrary
repository mentioned in a manifest. For a monorepo, require evidence that
a root license applies to the selected package.

Go first uses exact-version vendor evidence. Where a full module sum
exists, match a [Go module ZIP](https://go.dev/ref/mod#authenticating)
to the local `h1:` using the Go file tree algorithm. Ignore manifest-only
sums, stale versions, replacements and local workspace modules. Check
a dedicated operator-provided mirror first. A configured Go proxy may
receive only the exact path and version approved for that checksum in
the consuming repository. Keep these grants separate from deps.dev
permissions. A checksum database lookup itself reveals the coordinates.
Never query it to establish public identity. Require a matching ZIP root
and digest before classifying root license files or retaining notice text.

PyPI release metadata is a package-level declaration. For file-level
notices inspect the [distribution](https://docs.pypi.org/api/json/#get-a-release)
selected by digest because [License-Expression](https://packaging.python.org/en/latest/specifications/core-metadata/#license-expression)
applies to that file. Composer, Swift, CocoaPods, Conan, Pub and Hex
currently lack a deps.dev mapping. Use applicable local, pinned Git or
imported evidence where supported. Report unavailable routes explicitly.

#### Resolution, enforcement and reporting

| Evidence at evaluation | Policy outcome | Notices outcome |
|---|---|---|
| Applicable expression with sufficient attribution evidence | Evaluate the expression under the product policy. | Eligible for a clean export after all shipped components pass. |
| Usable expression only | Evaluate normally. Missing text alone does not trigger a metadata retry. | Show an attribution gap until required text, copyright and notice material are present. |
| Missing evidence with an eligible lookup in flight or queued | `enrichment_pending` until resolved or the bounded deadline. | No clean export while unresolved. |
| No eligible lookup or all eligible routes exhausted | `Unknown` immediately. Apply effective `deny_unknown`. | Report the missing evidence. Never label this complete. |

Use ADR-029/030 and ADR-067 for the evaluated scope, applicable waivers
and product defaults. A denied unknown fails the policy evaluation. Only
blocking enforcement can block a merge. An allowed unknown remains visible.
A waiver changes enforcement without supplying missing evidence. Preserve
ADR-051 gap reporting and ADR-067's separate internal-product exemption.

Record the exact identity, scope, source, evidence digest or approved
snapshot ID, policy revision, decision and gap reason for each evaluation
subject to retention limits. Summarize coverage by ecosystem and source.
Distinguish `offline_miss`, `private_scope`, `unsupported_system`,
`unverified_identity`, `provider_disabled`, `expired_evidence`,
`no_license`, `unmapped_license`, `not_found`, `integrity_mismatch`,
`artifact_unavailable` and `provider_unavailable`. Report each attempted
source and the next action. Only real public provider observations enter
the shared cache.
Re-evaluate affected active heads on new evidence or revocation.
Release notice decisions preserve the evidence and shipping scope read at
evaluation time. Recovery, import, expiry and revocation never rewrite them.
Only an administrator or release manager in a user session can explicitly
record a new decision. Require the expected snapshot, previous revision and
a reason. Append the decision and audit entry atomically, retaining earlier
inputs and outcomes until release deletion. Historical success does not
authorize a new distribution. See [release notice history](../third-party-notices.md#release-notice-history).

#### When to fetch again

**Verified artifact evidence has no age-based refresh.** [crates.io](https://doc.rust-lang.org/cargo/reference/publishing.html)
prevents overwriting a published version and [public npm](https://docs.npmjs.com/cli/v11/commands/npm-publish/)
prevents reusing a published name and version. Other sources can supply
several artifacts for one version. For example, Python's [license expression](https://packaging.python.org/en/latest/specifications/core-metadata/#license-expression)
applies to an individual distribution file. A wheel and a source archive
can contain different files.

Before scheduling a lookup, match the authorized origin, package, version,
artifact variant and strong digest against the stored verification record.
For Git, match repository, full commit and package path within the approved
scope. If the lockfile lacks a digest, reuse a previously verified mapping
only for a trusted immutable source with one unambiguous artifact. Otherwise
revalidate the mapping or request the exact build identity. A PURL alone
cannot establish that two artifacts are identical.

| Change since inspection | Action |
|---|---|
| Same verified artifact, same inspection coverage | Reuse the manifest claims, file evidence and recorded gaps. No license-only HTTP, including index requests. |
| Policy, waiver, override or classification rules changed | Re-evaluate from retained inputs. Version the new result and keep the prior decision for audit. |
| Newly required file or parser input was never retained | Recover the missing input once if permitted. Record what was inspected so a missing file cannot cause repeated downloads. |
| Different version, variant, source or commit | Resolve independently. A conflicting digest for the same immutable object is an integrity failure. |
| Corrected declaration, revoked trust or expired import | Reassess the affected decisions. Exclude ineligible evidence and preserve conflicting claims for review. |

Keep observations such as “no license file in these bytes” separate from
“provider has no declaration yet”. Only the latter needs a timed retry.
Retention and access rules still apply. The reuse rule does not extend
an import's expiry, freeze a policy verdict or stop ADR-048 from updating
other package signals.

#### Recovery jobs and limits

- Keep artifact work outside the five-second batch budget. Queue only
  exact identities with evidence gaps. Share jobs across policy checks,
  notices, products and workers. Deduplicate public artifact work by
  approved origin, exact identity and digest. Include
  organization and repository for Git and tenant data. Verify each
  requester's binding and permissions again before reuse. Reuse one
  cached Cargo index entry across versions of a crate.
- Apply per-host rate and concurrency limits, fair per-organization queue
  limits and per-job time, request and byte budgets. Honor provider backoff.
  Use only configured HTTPS routes, including redirect targets, and scope
  credentials to the approved origin and repository. Treat lockfile URLs,
  download templates and manifest paths as untrusted. Extend ADR-045 §7
  limits to compressed and expanded bytes, file count and individual files.
  Reject escaping paths, links and duplicate entries. Discard archives
  after inspection. Retain only permitted evidence and provenance.
- A negative result applies only to its source. Stop unnecessary retries on
  success. If a route fails or cannot be queued, continue other eligible
  work. Apply the same retry cap and original gate deadline below to
  recovery. Never retry a digest mismatch as an indexing delay. Artifact
  jobs use separate state from `package_signals`. Only policy gaps can
  keep a gate pending. Attribution work alone never delays a policy result.

#### Provider cache and deadlines

- **Cache and retry contract.** Track license state independently of the
  existing [package publication flag](../../internal/packagepolicy/packagepolicy.go).
  Set `not_found = true` only on explicit evidence of an absent package
  version. Missing license text, an omitted batch result or a transport
  failure cannot establish that a version is unpublished.

  | License state | Meaning and refresh behavior |
  |---|---|
  | `resolved` | A declaration was returned. Evaluate its normalized expression or report `Unknown` with `unmapped_license` if parsing failed. Refresh within retention limits. |
  | `no_license` | Published version with no declaration. Retain unmapped declarations separately for review. Negative-cache absence for up to 24 hours after any indexing retries. |
  | `not_found` | Provider explicitly reports a missing version. Negative-cache for 24 hours after any indexing retries. |
  | `pending` | Queued lookup or possible indexing delay. Honor the persisted next attempt. |
  | `transient_error` | Incomplete batch, timeout or provider failure. Respect backoff without recording a publication verdict. |

  License refreshes have their own timestamps. Do not refresh unrelated
  signal freshness on a license-only write or discard a still-valid result
  on a failed refresh. Existing rows start unevaluated (`NULL`).
  Check provider freshness only when its declaration is needed. A stale
  provider row alone cannot trigger a license lookup when verified artifact
  evidence already resolves the question.
- **PURL qualifier scrubbing & bounded synchronous PR warm-up (`enrichment_pending` — never inherits prior-version approval):**
  - Check source, registry and private namespaces against the original
    identity first. Skip ambiguous origins and forks. Send only a supported
    canonical public PURL with exact version, no qualifiers or subpath.
  - Every `package_signals` row, `components` row (`UNIQUE (purl, version)`), and `delta.Gate` comparison (`purl@version`) is strictly **version-scoped**: bumping `foo@1.2.0` -> `foo@2.0.0` always resolves `2.0.0`'s own license fresh and never reuses `1.2.0`'s license.
  - Deduplicate eligible public PURLs across all affected products before
    applying the synchronous limit. Spend at most 5 seconds total on up to
    250 uncached versions per PR evaluation, including waits for other
    lookups. A retry or another product cannot renew this budget. Dispatch
    provider batches within configured concurrency and rate limits. Send
    overflow to a bounded, fair background queue. If admission fails,
    report `provider_unavailable` for that route. Settle as `Unknown`
    immediately if no other eligible work remains.
    A pending gate requires queued work, a scheduled retry or an active
    claim. Release database transactions before waiting for a provider.
  - The current [lookup coalescing](../../internal/packagepolicy/packagepolicy.go)
    is process-local. Claim due public keys in batches using expiring leases
    across replicas. Complete only the current claim. Recheck the cache after
    acquiring a lease and coalesce completion events by affected head.
  - A successful version response with no declaration is `no_license`.
    An omitted result alone cannot distinguish absence from incomplete
    indexing. Retry incomplete responses within budget. For a confirmed
    negative, retry indexing only with evidence of a recent publication
    inside the 15-minute window. Otherwise cache the negative immediately.
  - Keep `hibou/security` in `enrichment_pending` (forge state `in_progress`)
    for queued overflow, transient failures and newly introduced versions
    potentially awaiting indexing or recovery. Coalesce public metadata
    by `(purl, source)` across PRs.
    After the initial lookup allow at most three retries at 1, 5 and 15
    minutes from the first attempt. Only the scheduled worker may refresh
    early. A recompute cannot restart this budget. Do not start a negative
    TTL while indexing retries remain. Honor provider backoff even if it
    prevents another attempt.
  - Persist a deadline 15 minutes and 5 seconds after the first pending
    gate evaluation. Schedule a deadline check independent of provider
    completion. At expiry settle unresolved entries as `Unknown` under the effective
    `deny_unknown` policy, including overflow still queued. A terminal negative
    starts its 24-hour TTL. Transient failures retain backoff and never imply
    absence. Recompute affected heads on later evidence. Offline, resolve
    immediately against available evidence without scheduling network retries.
- **SCALIBR pass-through.** Carry extractor-supplied `pkg.Licenses` through
  [Component](../../internal/depinventory/depinventory.go) and
  [CycloneDX output](../../internal/depinventory/cyclonedx.go) when present.
  Do not enable a network enricher. Keep `TestAllowlistIsOffline` passing.

#### Provider retention and offline operation

The [deps.dev data policy](https://docs.deps.dev/api/v3alpha/#data)
distinguishes generated data under CC BY 4.0 from aggregated source
data. Check the [Google API terms, §5(e)](https://developers.google.com/terms)
and underlying source permissions before caching or exporting each field.
The TTLs above are upper bounds. Honor shorter applicable limits. Where
durable storage is unapproved, omit the field from persistence, exports
and logs. If a reproducible decision needs evidence that cannot be retained,
require independent local evidence.

#### Preparing and importing offline evidence

A connected worker can prefetch the missing evidence for a specific
lockfile before an offline run. Use the same eligibility checks and
verification as live recovery. Export only approved records, bound to
their exact identities and digests, with an explicit list of unresolved
entries. This avoids mirroring an entire registry.

1. **Build evidence.** On a machine with the resolved dependencies, collect
   the exact-version SBOM and applicable file evidence. Transfer these
   with the build through the organization's artifact ingestion path.
   Bind to tenant, snapshot, source and artifact digest. An SBOM containing
   identifiers alone cannot reconstruct missing files. Keep private evidence
   out of public bundles.
2. **Optional public data.** Prepare a signed ADR-060 file outside the
   isolated environment. Include only fields approved for redistribution,
   with source attribution, transformation notes, schema version, snapshot
   ID, generation and expiry times, content digests and offline verification
   material. A partial snapshot covers only the exact versions it contains.
   An operator can omit this step entirely.
3. **Activation.** Validate schema, trusted signer, digest, validity period
   and versioned identities locally before an atomic switch. Reject invalid
   imports without displacing a valid snapshot. Ignore expired or revoked
   metadata for new decisions. Surface coverage and freshness to operators.
   Missing or expired evidence falls through to the next permitted source
   or `Unknown`. Expiry never enables a new network route.
4. **Reproducibility.** Pin the chosen evidence revision for the duration
   of an evaluation. The same policy, scope, evidence and evaluation time
   must produce the same result regardless of acquisition mode. Keep
   historical inputs subject to retention. Record changed release evidence
   on explicit reevaluation.

#### Snapshot and migration cost

Resolve tiers 2–4 with set-based reads for active source IDs, component IDs
and public PURLs. Page oversized inputs by both key count and bytes. Fetch
only the fields used for decisions. Raw responses and verbatim license
texts belong on detail and export paths. Reuse snapshot evidence across
products and apply policy separately. Query count should scale with pages.

Replay historical evidence in checkpointed batches. Limit background work
so interactive evaluations can progress. Measure lock time and index size
for the key migration on a production-sized copy before rollout.
Measure binding set reuse across unchanged lockfiles. Collect unreferenced
sets after source revocation and expiry under the same retention rules as
assertions. Check organization ownership on every binding set link.

Benchmark 2,000 and 20,000 components, including overlapping products and
concurrent PRs with the same missing PURLs. Report SQL count, distinct
upstream requests, peak memory and p50/p95 latency for cold and warm caches.
Treat 5 ms as a target for in-memory evaluation of 2,000 components only.
Test 251 uncached versions with a slow provider and verify queued overflow
and one shared deadline.

### 6. Schema Sketch

```sql
-- Public registry license metadata alongside ADR-048 signals (non-private PURLs only).
-- Coordinate this change with all upserts and joins (§2).
ALTER TABLE package_signals
    DROP CONSTRAINT package_signals_pkey,
    ADD PRIMARY KEY (purl, source),
    ADD COLUMN licenses text[] NOT NULL DEFAULT '{}',
    ADD COLUMN licenses_raw text[],
    ADD COLUMN license_relationship text CHECK (license_relationship IN
        ('expression', 'unspecified')),
    ADD COLUMN license_state text CHECK (license_state IN
        ('resolved', 'no_license', 'not_found', 'pending', 'transient_error')),
    ADD COLUMN license_fetched_at timestamptz,
    ADD COLUMN license_first_attempt_at timestamptz,
    ADD COLUMN license_next_attempt_at timestamptz,
    ADD COLUMN license_attempts integer NOT NULL DEFAULT 0;

-- Sparse assertions only for sources carrying declarations.
-- Keeps multi-million-row inventory_set_components and inventory_staging_digest 100% untouched.
CREATE TABLE license_assertion_sets (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    digest     bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, digest)
);

CREATE TABLE license_assertion_set_entries (
    license_set_id bigint NOT NULL REFERENCES license_assertion_sets(id) ON DELETE CASCADE,
    component_id   uuid   NOT NULL REFERENCES components(id),
    binding_digest bytea  NOT NULL, -- source-local identity, including variant
    licenses       text[] NOT NULL,
    licenses_raw   text[],
    relationship   text NOT NULL CHECK (relationship IN ('expression', 'unspecified')),
    PRIMARY KEY (license_set_id, component_id, binding_digest)
);

ALTER TABLE inventory_sources
    ADD COLUMN license_set_id bigint REFERENCES license_assertion_sets(id);

-- Preserve recovery inputs even if there is no license assertion yet.
CREATE TABLE inventory_license_binding_sets (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id          uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    digest          bytea NOT NULL,
    UNIQUE (org_id, digest)
);

ALTER TABLE inventory_sources
    ADD COLUMN license_binding_set_id bigint REFERENCES inventory_license_binding_sets(id);

CREATE TABLE inventory_license_bindings (
    binding_set_id      bigint NOT NULL REFERENCES inventory_license_binding_sets(id) ON DELETE CASCADE,
    component_id        uuid NOT NULL REFERENCES components(id),
    binding_digest      bytea NOT NULL,
    origin              text NOT NULL, -- logical registry or authorized repository ID
    integrity           text,
    git_commit          text,
    package_path        text,
    PRIMARY KEY (binding_set_id, component_id, binding_digest)
);

-- Separate final migration after source replay and reader cutover (§2).
ALTER TABLE components
    DROP COLUMN licenses;
```

**Acceptance checks.** Import a bundle and live row for the same PURL in both
orders. Verify one effective result, offline fallback after a live purge and
unchanged inventory counts. Exercise a published package with no license,
partial responses, retry exhaustion and a new release indexed on retry.
Replay two organizations' conflicting SBOMs for one PURL, revoke one and
verify the other organization's result stays unchanged.

#### Connectivity acceptance tests

Run these against the resolver, server worker and CLI where applicable.
Use a recording transport and deny all unapproved connections. Assert
attempt counts as well as final verdicts.

| Fixture | Required result |
|---|---|
| Offline, cold cache, version-only lockfile | Zero attempts and zero retries. Immediate `Unknown`. Test both settings of `deny_unknown`. |
| Offline, matching build evidence | Same verdict as the connected fixture with identical inputs. Removing attribution text creates a notices gap. |
| Same managed product, evaluation revision and format | API, UI, connected CLI and offline signed file yield identical bytes or the same export denial. Different machine caches have no effect. |
| Valid import, then corrupt update and expiry | The update leaves the valid import active. Expiry prevents reuse for new decisions. No emergency fetch. |
| Mirror-only, internal archive unavailable | No public fallback, no stuck gate. Recompute on later evidence. |
| Cargo corpus above, cold cache and empty deps.dev result | Verify both checksums and recover both explicit `OR` expressions and texts. Replay from a signed import with zero calls. |
| Cargo name, version and checksum only | With local proof of public origin and permission, recover the matching crate. Otherwise issue no public request. |
| Internal application with a workspace, unscoped internal package and verified public crate | In upstream-enabled mode send only the crate coordinates. Inspect every request for the absence of application names, internal modules, paths and tenant metadata. Repeat with organization opt-out and expect zero public requests. |
| Public Git dependency from an internal project | Use the approved forge at the pinned commit without per-repository approval. For a private or unknown source, issue no public probe. |
| Unknown source, workspace or internal name outside configured namespace patterns | Zero public probes from scheduled sync, on-demand lookup, prefetch and retries. No pending gate. |
| Same PURL in permitted and restricted projects | Only the permitted occurrence can cause a request or consume shared results. Revoking permission before dispatch cancels the last eligible request. |
| npm fixture, simulate newly published versions before deps.dev indexes them | Recover all three MIT declarations without downloading tarballs. Request tarballs for notices. Test `SEE LICENSE IN` separately. No latest lookup. |
| Registry outage, digest mismatch or missing custom text | Distinguish retryable outage from integrity failure and inconclusive evidence. No clean export. |
| Pinned GitHub monorepo dependency, default branch relicensed | Use only the approved commit and package scope. Reject a guessed tag or an unrelated root license. |
| Concurrent PRs plus release with the same missing artifact | One artifact download across replicas. No additional downloads on warm repeat. |
| Same verified artifact after a year, provider cache expired, policy changed | With retained eligible evidence, recompute the verdict with zero license-only requests. |
| Same version, different wheel digests | Evaluate each wheel from its own evidence. Never reuse the first wheel's conclusion by version alone. |
| Verified archive lacks a required notice file | Preserve the gap across scans with no repeat download. Accept new applicable evidence from another source. |
| Online, missing public version, then all routes unavailable | Bounded retries and a terminal policy result even across worker restarts. |
| Disable provider mid-retry | No further calls to that provider. Approved imported evidence survives cleanup. |
| Private fork matching a public PURL | No shared cache hit or public lookup. Only applicable tenant evidence may resolve it. |
| Unsupported ecosystem, then a matching SBOM arrives | No live lookup. Replace the gap with a new decision and retain the prior outcome. |

---

## Rollout Plan

1. **Phase 1 — Parser hardening (standalone security & correctness fix):**
   Fix `"UNLICENSED"` vs `"Unlicense"` and compound separator boundaries in `internal/license`, add sentinel stripping and Cargo-scoped `/` normalization, and cover all edge cases in `license_test.go` / `expression_test.go`.
2. **Local evidence and tenant isolation.** Introduce scoped assertions,
   source and integrity bindings, SCALIBR pass-through, npm lockfile
   declarations and ADR-051 file evidence. Replay known sources, switch readers and retire global license writes
   under §2. Use one override and conflict model for gates and notices.
3. **Optional public metadata.** Enforce disclosure rules before batching
   in scheduled and on-demand paths. Validate retention permissions, coordinate
   the source-aware schema switch, then decode the existing deps.dev batches.
   Add bounded warm-up and retry handling. Test zero extra requests on an
   existing batch with usable licenses and zero network calls offline.
4. **Automatic recovery.** Implement Cargo, npm, Maven, NuGet, PyPI and RubyGems registry jobs, Go archive recovery and
   approved commit-pinned Git reads. Share artifacts
   with ADR-051. Verify cold recovery, warm reuse and offline replay.
5. **Measure before expanding.** Compare local, batch and recovery results on
   the same pinned corpus per ecosystem. Report exact-version coverage,
   unknowns, conflicts against reviewed artifacts, false passes and denials,
   requests, bytes and latency. Include adjacent versions with different
   licenses, missing license fields, ambiguous lists and explicit SPDX
   alternatives. Verify a missing version declaration never inherits a
   package-level or latest license. Use those gaps to prioritize additional
   collectors and registry adapters. Publish only reviewed bundle fields under §5.

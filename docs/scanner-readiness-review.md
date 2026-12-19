# Fouine misconfiguration checks and Hibou integration review

2026-12-19 · Engineering review of proposed ADRs 070, 071, 018 and 019.
The proposed decisions are edited in place. Code changes below refer to this working tree. No public release, legal clearance, live
vendor comparison or end-to-end equivalence claim is implied.

## Ranked findings

| Priority | Proposal and code evidence | Decision |
|---|---|---|
| High | Fouine 019 §§1–3. Earlier packs embedded source and accepted unframed JSON. | Pre-GA FRPK v2 requires recompilation from YAML. Keep sources and tests separate, validate schema and engine independently. |
| High | [071 §§2–3](adr/071-rulepack-store-and-engine-upgrade-governance.md) proposed global digest uniqueness, optional trust checks and promotion on author tests alone. [Object storage](../internal/objstore) alone cannot enforce org policy. | Tenant-scoped immutable releases, sandboxed verification, stack impact checks and explicit incomplete states. Keep private data off the public catalog. |
| High | Fouine 018 §§1–4. `crates/fouine-iac/src/{lib,docker,helm,k8s,terraform}.rs` lack a universal deployment identity. Vendor wildcards, sibling tags and profile filenames are insufficient evidence. | Resolve one invocation at a time. Preserve unknown facts, explicit overrides and complete-graph requirements for negative joins. |
| High | Fouine 019 §6. The earlier 20k regex load reached 429 MiB RSS. FRPK v2 measured about 40 MiB on load and 509 MiB after activating all 20,000 matchers. | Budget the active stack, fixture verification and concurrency separately. Use the measured prefilters, test real workloads before setting production limits. |
| Medium | 070 §§4–6. Removing [catalog entries](../internal/scancatalog/catalog.json) loses distinct scan capabilities. Scanner agreement and an empty self-scan are weak ground truth. | Keep compatibility through measured cutover. Use paired independent fixtures, incomplete cases and an adjudicated holdout. |
| Medium | 070 §2 and 067. [Existing identity](../internal/store/migrations/00068_findings.up.sql) mixes type, origin and remediation concerns in the user experience. | [072](adr/072-finding-categories.md) proposes one inbox with independent category, source and enforcement. |

## Scope

[ADR-070](adr/070-source-configuration-analysis-with-fouine.md)
covers builds, deployments, infrastructure and CI. Fouine's workspace pass handles
individual Dockerfiles plus existing Helm, Kubernetes, Kustomize and Terraform
paths. Test Bake/apko, ordered deployment overlays, companion controls and local
reusable workflows against the same immutable inputs.

The [future artifact scanner note](future-artifact-scanner.md) retains the
original inventory, provider, data rights and image analysis review.
The earlier dependency matching fixes below stand independently.

## What changed in code

- Connected CLI matching now indexes all occurrences per package URL. Previously
  each response searched every row. The table distinguishes unchecked inventory
  and JSON counts unchecked rows before and after filters.
- [Connected](../internal/scanner/match.go) and [local](../internal/advisorydb/advisorydb.go)
  fix suggestions use applicable ranges. Excluded export ecosystems and missing
  comparators are no longer treated as supported.
- Fouine validates FRPK frame and payload versions, bounds outer decompression
  and skips unnecessary structural and regex work. The reproducible synthetic
  harness and limits are in Fouine ADR-019 §6. Benchmark results exclude full
  repository scans, LSP, network transfer and private tests.

## Recommended sequence

1. Extend the 36 paired graph-rule fixtures to unknowns, more formats and
   independent holdouts using Fouine ADR-021 §§1–4.
2. Grow Fouine's rule catalog by domain and measure real scan and IDE costs.
3. Validate Hibou integration, category display and trusted gate decisions.
4. Pilot and migrate proven configuration checks independently. Leave the
   advisory provider and deployment defaults unchanged.

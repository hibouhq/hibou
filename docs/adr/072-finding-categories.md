# ADR-072 — One findings inbox with categories

## Status

Proposed, 2026-12-18. Extends [ADR-049](049-findings-once-per-repository.md), [ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md) and [ADR-068](068-unified-forge-pr-gate-and-comment-ux.md).

## Why

A Dockerfile can expose a secret, omit a health check or perform an expensive build step.
Showing three security alerts trains people to ignore the inbox. Splitting them into
separate products makes it easy to miss the one change blocking a release.

## Decision

[Fouine ADR-020](https://github.com/hibouhq/fouine/blob/main/docs/adr/020-finding-concerns.md)
owns classification of source rules, including standalone scans and IDE use.
Hibou consumes those four concerns, adds **License policy** for its own
distribution decisions and handles unclassified imports. The extra values
below are inbox states only. They are unavailable to Fouine rule authors.

Keep one **Findings** destination, one search and one triage history. A category
answers “why should I care?”. Keep the source (code, image, dependency, etc.),
severity, confidence, lifecycle and the policy decision independent.

| Primary category | Example | Suggested next action |
|---|---|---|
| 🛡️ Security (`security`) | Exposed credential, affected dependency | Rotate or patch |
| 🔧 Reliability (`reliability`) | Required service health check missing | Define readiness behavior |
| ⚡ Performance (`performance`) | Repeated expensive build work | Review cache use |
| 🧹 Maintainability (`maintainability`) | Deprecated workflow syntax | Migrate syntax |
| License policy (`licensing`) | License conflicts with distribution profile | Review evidence or replace dependency |
| Unclassified (`other`) | Unmapped external rule | Review classification |

Each occurrence has exactly one primary category. Preserve Fouine ADR-020 §1.1
when importing a rule with secondary effects. A 🔧 Reliability finding tagged
`performance` appears in the Reliability count and in a `tag:performance`
search. It contributes nothing to the ⚡ Performance category count. Show tags
in details and keep one triage record, one owner assignment and one gate
decision per finding. Ignore tags for authorization and enforcement.
Keep author tags scoped to the verified rule version.

“Policy” is a decision any category can trigger. “Compliance” is a
mapping across categories. Missing coverage, scanner errors, migration notices and
stale data belong to **Scan health**, outside the finding count.

### Interaction

Example for a PR with five new findings and an incomplete image scan

```text
Findings                                      1 blocker · 4 for review
Image scan incomplete · arm64 unavailable                 View coverage

[All 5] [🛡️ Security 2] [🔧 Reliability 2] [License policy 1]   Filters
Blocking this change
  License policy   Dependency violates desktop profile    Review evidence
For review
  🛡️ Security       High · vulnerable library              View upgrade
  🛡️ Security       Medium · broad permissions             Review access
  🔧 Reliability    Missing readiness check in two services  View 2 findings
```

- Use Fouine's four emoji and text pairs consistently in filters, finding
  details and rich PR summaries. Keep **License policy** and **Unclassified**
  text-only. Preserve ADR-068 verdict icons. If space permits only one icon,
  keep the verdict and spell out the category. Hide decorative icons from
  screen readers where supported. Plain output uses text alone. Stable API
  values, filters, exports and fingerprints contain no decorative emoji.
- Default to **All**. Show only populated categories plus the selected one.
  On narrow screens use one labelled multi-select. Use text and focus states,
  keyboard navigation and announced counts. Reserve warning color for urgency.
- Selecting categories ORs them, ANDs other filters, resets pagination and
  round-trips via repeated `category=` URL parameters. Include the selection in
  saved views and CLI filters. Show “Clear filters” for zero results.
- Keep the overall gate, hidden blocker count with a **Show blockers** action,
  and coverage visible even when filtered. Preserve ADR-068's domain rows.
  Put category on the item, avoid a second grid. Group repeats by rule and
  remediation within category and decision. Count occurrences before collapse.
- Sort blockers first, then urgency and severity with stable finding ID ties.
  Link each row to evidence and the reason it blocks or is advisory.
  Avoid CVSS, exploitability, VEX or a vulnerability label on unrelated rows.
  The IDE uses the same text label and a separate diagnostic level.
- Existing security views retain their scope. Show explicit labels on totals
  (“2 security findings”, “5 findings”). No combined security score.

### Classification and trust

1. Server-owned dependency vulnerabilities, malware and secret detections are
   security. Only an evaluated ADR-067 policy breach produces a License policy row.
   A license identifier alone is inventory evidence. Trusted native rules declare
   a reviewed category in the versioned rule catalog. A required health check
   and a leaked token can both come from the same image scanner.
2. Resolve other rules by tenant, verified producer, immutable pack digest and
   rule ID. Map Fouine's `properties.fouineConcern` on the SARIF rule descriptor
   to the matching inbox category only through that trusted mapping.
   Preserve legacy Fouine LSP `category` as source type. Unknown imports
   and legacy manual findings default to Unclassified. Manual authors can select one
   of the four concerns or leave the finding unclassified. Never infer
   category from keywords, severity, a tool name or absence of CWE.
3. Store the reason and mapping revision. Only a policy admin can change a
   mapping, with audit, impact preview and prospective application. A PR cannot
   choose its own catalog. A category never changes existing gates, secret
   redaction, permissions, routing to incident review or evidence retention.
   New non-security checks start advisory unless explicitly enforced.
   Unknown classification cannot exempt a rule from existing policy.
4. Keep triage verbs generic (accept risk, dispute, resolve). Use domain-specific
   evidence and waiver constraints. A security acceptance never grants a license
   waiver. Review carryover on a material rule change.

### Storage, compatibility and rollout

- Preserve `findings(repo_id,type,fingerprint)` and ADR-034 presence proofs.
  Category changes never close, reopen or duplicate a finding. Do not overload
  `vulnerability_type` or mutable shared `scan_rules`. Start with a nullable
  compact category code on `snapshot_findings`, a classification revision in
  occurrence metadata, and the current value on the finding updated only by
  the authoritative current scan. Pin historical reads to their occurrence.
  Backfill in bounded batches from proven sources only. Preserve original
  severities and existing API and webhook fields.
- Add an optional string field to JSON and SARIF properties. Unknown future
  values render as Unclassified. Reject invalid filter values. Compute facets on the
  same authorized, deduplicated population as the list, before pagination and
  excluding only its category filter. One grouped query, no per-row lookups.
  Measure plans and p95 on large tenants before adding an index. Never share
  counts across tenants or permission scopes.
- Ship in shadow mode, compare existing gate decisions, history, alerts and
  counters, then enable inbox filters, then opt-in policies. Test forged category
  metadata, mixed-category blockers, unclassified imports, secret redaction,
  old snapshots, links, keyboard use and count parity across surfaces.
  Verify that category counts sum to All for the same non-category filters,
  even with secondary tags. Check screen reader labels and text-only output. Roll back
  by hiding the new facet while preserving classification and decisions.

## Consequences

One shared inbox keeps saved links and triage useful. A fixed list limits
customization and adds a small storage cost. Tags handle local vocabulary.
Separate tabs per scanner and arbitrary tenant-defined categories would fragment
cross-repository reporting. Revisit the list after measuring unclassified volume
and observing whether users can find and explain a hidden blocker.

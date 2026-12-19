# ADR-070 — Source configuration analysis with Fouine

## Status

Proposed, 2026-12-18. Pairs with Fouine ADR-018 (workspace analysis),
ADR-019 (rulepack compatibility), ADR-020 (finding concerns) and
ADR-021 (misconfiguration coverage and validation).

## Decision

Fouine evaluates source configuration across files and reports the effect
of a setting on a specific build, release or workflow. Developers should
see which value won, where to change it and what remains unknown. Hibou
uses the same evidence for review, triage and policy decisions.

Cover 🛡️ Security, 🔧 Reliability, ⚡ Performance and 🧹 Maintainability.
For example, a broad file copy can invalidate a dependency cache, while
conflicting iteration arguments can prevent a module from deploying.
Each rule has one primary category. Severity and enforcement remain separate.

Fouine runs independently or through Hibou. Existing dependency features
and deployment defaults stay in place. The [future artifact scanner](../future-artifact-scanner.md)
is a separate project idea.

### 1. Target scope by input

| Workspace inputs | What Fouine should explain |
|---|---|
| Dockerfile, Containerfile, Bake, Compose, apko | Which build target ships, how it inherits USER, and which override changed the outcome |
| Kubernetes, Helm, Kustomize | Which rendered release and container receive an unsafe setting after overrides |
| Terraform and OpenTofu | Whether a related control applies to the specific resource and module instance |
| Supplied plan JSON | Which values remain unknown or sensitive after planning |
| CloudFormation, SAM, ARM and Bicep | How conditions and references affect a resource, with source mapping where available |
| CI workflow files | How triggers, permissions, local includes and untrusted inputs interact |

Treat workflow checks and other extensions as separately reported capabilities.
Maintain a matrix of supported formats, constructs, checks and known gaps.
Keep unsupported formats on the existing path. No blanket parity claim.

### 2. Evidence and presentation

For example, when Bake publishes an intermediate stage, show the selected
target and the Dockerfile instruction that sets its user. If the parent
image user cannot be established from available inputs, report that gap.
Never fetch an image to complete a source check.

Show the effective value, defining location, override trace and suggested fix.
Use [ADR-072](072-finding-categories.md) for primary categories and secondary
tags. Keep policy blockers visible, group repeats and retain all evidence.
Distinguish an incomplete evaluation from a clean result. Preserve open
findings when a required input, rule or producer was missing
([ADR-034](034-absence-is-not-resolution.md)).

### 3. Execution and integration

Keep local analysis offline with installed packs. Bound parsing, graph
expansion, variants, joins and memory. Never execute repository code.
Use the same pinned rules and inputs in CLI, IDE, CI and managed scans.
Apply [ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md)
for trusted managed configuration and [ADR-068](068-unified-forge-pr-gate-and-comment-ux.md)
for the Code & IaC summary. Report scan health separately from findings.

### 4. Rules and provenance

Keep Hibou AGPL-3.0-only and Fouine MPL-2.0 separately built with documented
CLI/SARIF interfaces. Ship corresponding source and notices as applicable,
including the [AGPL network provision](https://www.gnu.org/licenses/agpl-3.0.html)
and [MPL covered files](https://www.mozilla.org/en-US/MPL/2.0/FAQ/).
Track Apache-2.0 and MIT notices through binary, container and pack exports.
Require provenance for every port, including [Trivy checks](https://github.com/aquasecurity/trivy-checks/blob/main/LICENSE).
Reject unreviewed copyleft, proprietary or restricted rule imports. Use
original checks with versioned references to PSS, NIST, NSA/CISA, CWE or
OWASP after checking the exact publication. Avoid copying standard text,
logos, certification claims or [CIS content](https://resources.cisecurity.org/benchmarks).

### 5. Migration

Treat each workflow independently. For example, a team may migrate
`trivy config` while keeping the [Trivy advisory provider](../../internal/provider/trivy/trivy.go)
and its sidecar. Schema checks, provider validation and offline policy
evaluation each require their own coverage evidence.

Inventory the configuration checks teams depend on, including exclusions
and ignored rules. Map each check to a tested Fouine rule, an explicit gap
or a documented difference in intent. Preview legacy ignore mappings with
rule, path, target, reason and expiry. Require review before activation.

For approved comparisons, run both checks on the same pilot commits. Keep a single
enforcing producer per scope while comparing results. Preserve historical
IDs and triage. Switch only the covered checks and keep rollback available.
For a combined scanner job, preserve its other scan modes.

### 6. Verification and readiness

- Require a positive, safe near miss and unknown-input case for each rule.
  Include multi-file overrides, conflicting targets, incomplete graphs and
  deterministic results across cold, warm and incremental scans.
- Follow [comparison rules 1–8](../LICENSING-NOTES-public.md). Use only
  approved OSS tools and fixtures. Compare the overlapping configuration
  checks of Trivy, Checkov, KICS and Buildx where applicable. Review
  [TerraGoat](https://github.com/bridgecrewio/terragoat) and
  [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat) before
  static evaluation. Never deploy fixtures or copy unreviewed content.
- Pin commits, tool and rule versions, commands, flags and expected results.
  Adjudicate disagreements on held-out repositories. Report precision,
  recall, missed critical cases, unsupported inputs and default versus full
  counts by family. Measure cold and warm latency, IDE edit p95 and peak RSS.
- A family is ready when required checks have tested equivalents, critical
  differences are resolved, gaps are visible, and Hibou ingestion, gate
  decisions and rollback have been exercised. Rule count alone is insufficient.

## Consequences

Fouine can ship useful configuration checks incrementally. Existing scanner
jobs may coexist during migration. No artifact-scanning milestone blocks this work.

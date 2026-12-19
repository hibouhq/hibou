# ADR-071: Two-Layer Rulepack Store and Automated Engine/Rulepack Upgrade Verification

## Status

Proposed (2026-12-18).

- Extends [ADR-035](035-bundled-scanners-and-coverage-policy.md) (catalog, mirror/offline modes, and coverage policy), [ADR-036](036-automatic-scan-planning-and-verification.md) (automatic scan planning and plan-bound runs), [ADR-062](062-ide-fouine-integration-and-ux.md) (IDE `fouine` integration), [ADR-066](066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md) (zero-CI server-side `fouine` execution), [ADR-067](067-product-distribution-profiles-multi-stream-releases-and-anti-contamination-notices.md) (license anti-contamination enforcement), and [ADR-070](070-source-configuration-analysis-with-fouine.md) (source misconfiguration checks and rule provenance).
- Pairs with Fouine `ADR-014` (zero hardcoded rules and decoupled `.rpack` distribution) and Fouine `ADR-019` (separate tests for portable `.rpack`, auto-derived `min_engine_version`, additive fact-schema stability, and simple rulepack UX).

---

## Context

External authors can distribute packs independently through OCI. A digest
pins content but says little about publisher trust, compatibility or the
impact on existing gates. Organizations also need a private, offline path
without operating another registry.

## Decision

### 1. Start in `fouine/store/` with a €0/month incremental hosting target

| Option | Operational boundary | Decision |
|---|---|---|
| Static catalog in Fouine | Same reviewers, compatibility fixtures and release tooling. Protect store paths separately. | Start here |
| Separate `fouine-hub` | Independent permissions and release cadence, extra signing and maintenance | Split only when moderation or release access requires isolation |
| Public store in Hibou | Couples independent authors and standalone CLI users to server releases | Keep Hibou responsible for private policy and mirrors only |
| Hosted API and blob registry | Recurring compute, storage, abuse and egress exposure | Reject |

No new hosted service, managed DB, paid runners, CDN or scheduled polling fleet.
Commit one small metadata record per pack, never binaries, test archives or
per-rule generated histories. Generate and sign a compressed snapshot at
release using existing infrastructure or a maintainer's offline machine.
Include a pinned snapshot in the CLI for local search. Authors serve their
own immutable OCI artifacts. No proxying through a project account. Search,
scan and IDE startup need no live catalog. Updates are explicit.

Set paid usage to zero where supported, enforce job and artifact quotas and
disable overage purchases. If free capacity ends, queue submissions, continue
serving the last trusted snapshot within policy and allow local verification.
Do not promise a provider's future pricing. Existing machines, maintainers,
publisher registries and customer storage still consume resources. This budget
covers incremental public store hosting only.

### 2. Distribution and private admission

#### 2.1 UX

Use local YAML for experimentation. Managed scans pin trusted target-branch
configuration. Community users select **Preview** then **Enable**. Private
authors run `hibou rules publish` to reuse Fouine's compiler and upload a
release to existing [objstore](../../internal/objstore). Standalone authors
need no account or listing. Keep testing in Fouine and rollout in the Hibou UI.

#### 2.2 Trust

Reserve official IDs for a pinned project key. Bind canonical ASCII namespace
and pack name to a verified publisher identity and registry repository. Reject
case aliases, collisions with bundled, global or organization bindings,
duplicate effective rule IDs, model overrides and undeclared namespaces.
A registry owner string or SHA alone proves no publisher identity.
Require signed public manifests and an organization-approved signer or
authenticated, audited internal publication. Pin issuer and workflow or key.
Verify snapshot sequence, expiry, rotation, revocation and rollback policy
offline. Never execute submitted code in a signing job.

#### 2.3 Minimal storage

Reuse org policy and audit revisions for ordered bindings, including prior
digests for rollback. Add two logical records, with uniqueness scoped as shown.

| Record | Key | Values |
|---|---|---|
| Immutable release | org, namespace, name, SemVer | signed manifest digest, publisher, origin, runtime and optional test digests and lengths, license, compatibility |
| Verification | org, manifest digest, engine binary digest, suite digest, policy revision | status, assertion counts, bounded redacted diagnostics, time |

Pin the complete ordered stack digest for integration checks. Enforce tenant
ownership with composite references, including repository bindings. Derive
object keys under the authenticated tenant prefix. No global unique hash,
existence probe or cross-tenant read. Store once per digest per tenant.
Retain pinned versions, in-flight jobs, audit holds and one rollback set.
Garbage collect unreferenced blobs after a grace period with a binding recheck.

#### 2.4 Access and air gaps

Separate read, publish and policy promotion capabilities. Enforce object-level
checks even for workers. In upstream mode import pinned blobs on demand via
an allowlisted registry client, recheck redirects and token realms, restrict
egress and scope credentials to origin. Mirror-only and offline modes have
no upstream fallback. Import signed snapshots, keys, revocations and selected
blobs via ADR-035. Check completeness before activation.

#### 2.5 Admission before binding

1. Stream to quarantine, reject at limit plus one, verify declared length,
   digest and identity. Start at 16 MiB per compressed runtime shard, 128 MiB
   decoded, 32 MiB compressed tests and 128 MiB expanded per suite. Also bound
   nested data, file count, path depth, regex complexity and aggregate stack.
   Reject oversize artifacts with measured costs and a suggested split.
2. Validate actual decoded rules, models, capabilities and IDs. Rebuild public
   submissions from pinned source and compare canonical content. Verify SPDX
   expressions, all bundled licenses, notices, provenance and fixture rights.
   License tags alone cannot establish permission.
3. Run offline tests in a disposable, unprivileged sandbox with read-only
   inputs, no network, secrets or host mounts, bounded CPU, memory, output,
   process count and time. A scrubbed environment alone is insufficient.
   Check positive and safe cases for each rule and independent controls.
4. Admit only complete results. Deduplicate jobs by verification key. Limit
   concurrency per tenant. A killed worker yields incomplete verification.

### 3. Upgrades and scale

**Pack change.** Compare old and candidate on the same authorized commit,
policy and complete producer set. Reuse ADR-066 facts only for compatible
schema, engine, language, inputs and model dependencies. Recompute affected
summaries or rescan on misses. Report added, removed, changed and unassessed,
including stale ignores and blockers. A disappearance alone proves no fix.
Offer explicit canary, atomic compare-and-swap activation and rollback.

**Engine change.** Verify active releases and combined stacks before routing
jobs to the new digest. A rolling deployment must pin the verified tuple in
each job. Only passed suites and accepted impact may advance. Missing tests
require a separately pinned private suite or explicit time-limited, audited
exception. Failed, incompatible, missing and timed-out jobs hold activation.
Keep the last verified engine while supported and unrevoked. Otherwise report
incomplete scans, preserve open findings and block required checks. Never
silently downgrade to a revoked binary. Recheck on policy and key changes.

**10,000+ rules.** Index packs, languages, counts and sizes. Fetch rule details
on demand. Separate test artifacts per Fouine ADR-019. Prefer independent
language or domain shards with explicit transitive model, secret, global and
cross-file dependencies. Select only on proven applicability, never omit a
required shard to fit a budget. Resolve the entire stack before running.
Cache a compiled immutable stack once per compatible worker and bound cache
and concurrent jobs by measured resident memory. Avoid per-file recompilation
and per-rule requests. Preview runtime download, test download, peak RSS and
verification time separately. The pre-GA store accepts only
FRPK v2. Recompile older packs from YAML and refresh pins. A synthetic
20k regex pack measured 282,812 bytes on disk and about 40 MiB RSS on
load. Activating every matcher brought peak RSS to 509 MiB (Fouine
ADR-019 §6). Require a full scan under the
worker budget before enabling it. Sharding alone cannot reduce active memory
when every shard is needed.

### 4. Public catalog checks

Run only changed submissions on quota-limited isolated infrastructure. Validate
ownership, licenses, immutable digests, SemVer, test completeness, cost and
the supported engine matrix. Publish exact verified binary digests and dates.
Verify a bounded representative set for engine releases, carry forward no
unearned badges, and allow authors to supply reproducible evidence for review.
Keep signing credentials outside pull request jobs. Handle takedowns and
compromised versions through signed revocations and owner review.

## Consequences

The catalog can ship independently of a paid backend. Discovery may lag a
release and author endpoints may disappear. Installed pins remain usable
under trust policy, and private mirrors provide availability at operator cost.

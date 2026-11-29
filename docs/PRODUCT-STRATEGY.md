# Product strategy: software vendors and sovereign security intelligence

*Proposed roadmap, updated 2026-11-29 from Hibou's code and ADRs
(post-`v0.1.0-alpha.118`) and the full November 2026 competitor landscape in
[COMPARISON.md](./COMPARISON.md). This is prioritization for review, not an
implementation-completion record or a commitment to dates.*

Hibou cannot win by matching well-funded leaders on their home turf: Aikido,
OX Security, Xygeni, Mend, and Arnica ship broad proprietary scanning; Wiz and
OX Cloud own the cloud estate; Datadog owns runtime telemetry; Faraday owns
offensive/pentest workflows. Trying to match any of them on a solo or
small-team budget guarantees falling behind on everything.

Hibou's defensible wedge is a buyer none of them serves cleanly: **a software
vendor that ships releases to clients, faces EU Cyber Resilience Act (CRA)
obligations, and keeps its security data on its own infrastructure.** The
neutral, commit-anchored record of triage and release decisions should outlive
any scanner or security vendor.

See [the comparison](./COMPARISON.md) for strengths, limits, and competitor
research caveats.

## Current position (post-`v0.1.0-alpha.118`)

- **Core already built:** immutable commit-anchored snapshots and arbitrary-ref
  diffs; releases, pipeline/API deployments, and per-client CVE impact;
  bidirectional OpenVEX/CSAF/CycloneDX VEX with supplier propagation; CRA
  Article 14 / NIS2 Article 23 incident clocks and client document deliveries
  (ADR-053); in-process dependency inventory (server-side default-branch SCA
  without CI, plus CLI `hibou deps scan` for repos, archives, binaries, and
  container images); three advisory providers (`osv` incl. git ranges and
  `MAL-*`, `trivy`, `cvelistv5`) plus KEV/EUVD/EPSS/deps.dev; CLI cooldown
  (`hibou deps cooldown init` / `deps check`), offline third-party notices
  (`hibou deps notices`), and offline CLI advisory export (`hibou vulns db
  export`); cosign-signed images, Helm charts, and `SHA256SUMS` plus GitHub
  build-provenance attestations on the public repository (ADR-011); and recent
  multi-replica job stabilization and HTTP/CSP/TLS hardening.
- **What blocks adoption today:** pre-1.0 solo alpha; forge OAuth only (no
  generic OIDC/SAML/SCIM); GitHub Actions CI still skips PostgreSQL-backed
  Go integration tests (run locally via `docker compose`, not in CI); ad-hoc
  advisory rescans still run in in-process goroutines rather than a durable
  worker queue; `hibou scan`'s OpenGrep catalog ruleset awaits licence review
  and catalog-ruleset fetching is unimplemented; silent advisory-matching gaps
  (e.g., Wolfi/Chainguard); incomplete CRA Phase 2 release documentation; and
  `deps.dev` enrichments cannot be mirrored offline.
- **Strategic reality on timing:** CRA Article 14 reporting (in force since
  **11 September 2026**) is **already implemented** via ADR-032 and ADR-053
  (exploited feeds, incident clocks, decision ladder, SRP filing drafts,
  client CSAF/VEX deliveries, and portal tokens). What remains is **CRA Phase
  2** (Annex I / Annex VII product and release evidence — canonical
  server-side release SBOM export, support periods/EOL, release-readiness
  gates, fixed-delta public advisories, and a CRA compliance lens), which
  becomes mandatory on **11 December 2027** — roughly twelve months away.
  Software vendors will select and deploy that tooling in **Q1–Q3 2027**. With
  one maintainer, everything not directly required for a credible 1.0 and
  completing that CRA Phase 2 release pack must be deferred or demand-gated.

## Priority 1: adoption blockers

Focus on the minimum set that makes Hibou trustworthy and deployable at 1.0
for real European/self-hosted software vendors.

| ID | Proposed work | Starting point / acceptance criterion |
|---|---|---|
| 1.1 | Generic OIDC with group-to-role mapping (defer SAML/SCIM to 4.1) | ADR-041; login through standard enterprise/self-hosted IdPs (Keycloak, Entra ID, Okta, Authentik) with group-to-role mapping without weakening forge authorization |
| 1.2 | Credible 1.0 operational bar | Run DB-backed Go integration tests in CI; move ad-hoc advisory rescans onto a durable worker queue; enforce docs-vs-code parity (`README.md`, `COMPARISON.md`, docs site); publish 1.0 schema/upgrade stability terms alongside existing `SECURITY.md` and signed releases (ADR-011); document the "Hibou + self-hosted Renovate + your scanners" quickstart |
| 1.3 | No silent advisory-matching gaps | ADR-034; every unmatched component carries a visible "not checked" reason rather than a clean verdict, closing the Wolfi/Chainguard gap below |
| 1.4 | Clean `hibou scan` SAST story for 1.0 | ADR-035; resolve the OpenGrep unapproved-ruleset limbo rather than shipping a half-wired default — either keep `hibou scan` focused on clean-licensed language-native adapters (SpotBugs, `gosec`, etc.) + bring-your-own SARIF, or adopt an OSI-licensed multi-language engine once mature (tracking MIT-licensed candidates such as Sighthound in [SAST-SCANNERS.md](./SAST-SCANNERS.md)) |

**Concrete matching gap to investigate:** the supplied Chainguard research
identifies missing Wolfi/Chainguard mappings in `internal/distro`,
`internal/provider/osv`, and `internal/provider/trivy`. Rolling apk
distributions need verified `Wolfi`/`Chainguard` OSV and Trivy family mappings
without inventing a release scope. Add fixtures from actual advisory/SBOM
pairs, distinguish unsupported coverage from no vulnerabilities, and prefer
the OSV feed over legacy SecDB. This gap is recorded here, not claimed fixed.
Do not publish "clean" results merely because a provider skipped a package.

## Priority 2: own the CRA software-vendor workflow

Ship one cohesive, exportable **per-release CRA evidence pack** (SBOM + VEX +
CSAF advisory + third-party notices + explicit gaps) while buyers are choosing
tooling ahead of **11 December 2027**.

| ID | Proposed work | Starting point / acceptance criterion |
|---|---|---|
| 2.1 | Canonical release SBOM export, support periods / component EOL, and release-readiness gate | ADR-031/024; server-side canonical SBOM export per snapshot/release (Annex VII), release support-period end dates and component EOL warnings, and a gate catching unassessed/exploitable risk before shipping |
| 2.2 | Public fixed-delta CSAF advisories, CRA compliance lens, and per-release client feeds | ADR-031/009/053; generate public security advisories from a release's fixed-vulnerability delta (Annex I Part II (4)), add CRA Annex I/VII mapping in `internal/compliance`, and serve per-release SBOM/VEX/CSAF bundles to clients via links, API, or existing client deliveries |
| 2.3 | Server-side third-party notice evidence, visible gaps, and release gates | ADR-051; bring offline `hibou deps notices` evidence onto the server so licence attribution ships inside the same release pack |

CRA Article 14 reporting obligations have applied since **11 September 2026**,
and the remaining obligations apply from **11 December 2027**. Product workflow
support is not legal certification; confirm applicability and implementing-act
requirements before claiming compliance, and keep optional dossier signing /
anchored audit logs (ADR-041) honest where unsigned.

## Priority 3: sovereign and air-gapped operations

Strengthen the self-hosted moat that SaaS-first competitors (Wiz, Datadog,
Aikido, OX Security, Xygeni, Arnica, Mend) either lack or gate behind heavy
Enterprise tiers.

| ID | Proposed work | Starting point / acceptance criterion |
|---|---|---|
| 3.1 | Signed server-side advisory bundles for air-gapped import; explicit offline mode for `deps.dev` | ADR-035/046/048; build on `hibou vulns db export` so an isolated server can verify and import signed advisory bundles, and explicitly report `deps.dev` enrichments as unavailable offline |
| 3.2 | GitLab and Forgejo polling without inbound webhooks | ADR-054; extend bounded polling beyond GitHub/GHES so firewalled installations on all three supported forges require zero inbound webhooks |

## Priority 4: demand-gated expansion (post-1.0)

Do **not** schedule these onto the pre-1.0 / pre-CRA critical path. Each carries
real ongoing maintenance cost and should be pulled only when validated by
committed adopters or external contributors.

| ID | Proposed work | Trigger / rationale |
|---|---|---|
| 4.1 | SAML 2.0 and SCIM provisioning | ADR-041; build after OIDC (1.1) when a committed enterprise adopter requires SAML-only IdP or automated SCIM deprovisioning |
| 4.2 | Bitbucket (Cloud/DC) and Azure DevOps (Services/Server) | Extend `internal/forge` one provider at a time only on concrete adopter pull or contribution — maintaining four additional forge APIs speculatively is too expensive pre-1.0 |
| 4.3 | Selective upstream vendor connectors & runtime-context ranking | ADR-007/012/038/049; standard SARIF/SBOM ingestion covers most scanners today. Start with high-leverage pull integrations (e.g., GHAS or self-hosted SonarQube) before maintaining fragile proprietary SaaS APIs (Wiz, Datadog, Aikido, Snyk); keep runtime context distinct from function execution |
| 4.4 | Observed deployments from Argo CD / Flux and cluster image digests | ADR-024 §8; software vendors shipping to external clients cannot attach GitOps controllers to customers' clusters, so pipeline/API/client self-report remains primary; add cluster observation later for teams operating their own SaaS workloads |
| 4.5 | Auditable AI triage, guided remediation PRs, MCP write tools, and extra malware feeds | Human-approved VEX triage proposals (ADR-023/009), MCP write scopes (ADR-020/034), guided remediation PRs (ADR-050 — pair with AGPL-3.0 self-hosted Renovate in the meantime), and evaluating Aikido Intel as an AGPL-compatible malware feed (ADR-048) |

## Proposed sequencing

Designed for one maintainer plus early design partners, working backwards from
the **11 December 2027** CRA deadline.

| Window | Focus | Exit criterion |
|---|---|---|
| Now → Q1 2027 | 1.1 (OIDC), 1.2 (1.0 ops bar), 1.3 (no silent gaps + Wolfi), 1.4 (SAST catalog decision) | Enterprise OIDC login works; DB tests run in CI; advisory rescans are durable; zero silent matching gaps; docs match code; 2–3 pilot/design-partner vendors testing Hibou |
| Q2 → Q3 2027 | 2.1, 2.2, 2.3 (complete CRA release workflow & client feeds) | One pilot vendor runs an end-to-end CRA product workflow (commit → release gate → SBOM/VEX/CSAF/notices pack → incident report → client delivery) |
| Q4 2027 (before 11 Dec 2027) | 3.1 (signed offline bundles), 3.2 (GitLab/Forgejo polling), 1.0 hardening & cut | `v1.0.0` shipped with signed provenance, stable upgrade path, and full offline/sovereign CRA workflow |
| Post-1.0 (demand-gated) | 4.1–4.5 pulled by real adopters | Each expansion backed by a concrete user commitment or co-maintainer capacity |

Measure progress with concrete artifacts rather than feature count: OIDC login
with group-mapped roles, green DB-backed CI, zero silently skipped components,
one real test/pilot product completing the CRA path end to end, signed air-gap
advisory updates, release-checked documentation, and active external pilots
(the practical prerequisite to recruiting a second maintainer).

## Non-goals and risks

**Non-goals:** no CSPM/CIEM/DSPM/CDR platform, DAST/runtime sensor/in-app
firewall/IAST, offensive/pentest workspace (Faraday's domain), proprietary SAST
engine or advisory-research team, Renovate-style dependency-update bot clone
(run self-hosted Renovate alongside Hibou), hardened-artifact supply, or SaaS
offering before 1.0.

**Primary risks:**
- **Solo capacity and scope creep:** the biggest failure mode is splitting focus
  across extra forges, SAML/SCIM, SaaS vendor connectors, and AI features before
  1.0 and missing the 2027 CRA adoption window. Demand-gating Priority 4 is the
  main defence.
- **Bus factor:** a second maintainer is an outcome of shipping a credible 1.0
  with real external users, not a checkbox that can be scheduled upfront. Early
  design partners and clean operational docs are how to earn one.
- **Competitors adding release/CRA models:** SaaS platforms may add release
  tracking or CRA compliance packs, though self-hosting, bidirectional VEX, and
  commit-anchored ref diffs remain structurally costly for them to retrofit.
- **CRA implementing-act drift:** keep reporting regimes and compliance
  mappings as versioned data rather than hard-coded law (ADR-053 / ADR-041).

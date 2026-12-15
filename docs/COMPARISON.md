# Hibou vs. the field

No proprietary scanner was benchmarked for this page; it compares documented features and public prices. [Licensing notes](LICENSING-NOTES-public.md)

An honest comparison of Hibou against the tools an organization would
realistically consider instead: SonarQube, GitHub Advanced Security, GitLab
Ultimate, Snyk, Veracode, OWASP Dependency-Track, DefectDojo, Wiz, Datadog, and
Aikido. A second matrix covers Faraday, Xygeni, OX Security, Arnica, Mend, and
Zennoxa Shield. Hardened-artifact suppliers such as Chainguard are
complementary, not replacements for a findings platform.

*Hibou baseline and supplied November 2026 competitor research updated
2026-11-29 (post-v0.1.0-alpha.115); Veracode / Longbow ASPM and
feature-entitlement/cost research checked on 2026-12-01. Competitor claims reflect
public documentation and may lag releases; preview, tier-dependent, and
unverified capabilities are marked explicitly. This is not a certification of
those claims. Corrections welcome.*

**The one-paragraph honest version:** Hibou is a pre-1.0, self-hosted security
intelligence platform. It does not compete with CodeQL or Snyk on *scanning* —
it runs its own dependency inventory in-process (server-side on default
branches or locally via `hibou deps scan`, including container images and
archives) and orchestrates external SAST tools such as OpenGrep and
SpotBugs/Find Security Bugs through `hibou scan`, rather than developing a
proprietary SAST engine. External scanner binaries/JARs are fetched and
checksum-verified on the CI runner, from upstream, an operator mirror or an
imported offline bundle; they are not embedded in the Hibou binary or shipped
in its server image. Otherwise it competes on the layer above: ingesting what
your scanners already produce (SBOM, SARIF, coverage, secrets), normalizing it
across repos, branches, PRs, releases, and deployed clients, and
gating/reporting on it — across multiple git forges, on your own
infrastructure. Veracode Risk Manager (formerly Longbow Security) also competes
on this aggregation and prioritization layer; Veracode is not limited to its
own scanners. If you want a turnkey, mature, certified product today, buy
GitHub Advanced Security, GitLab Ultimate, Snyk, or Veracode. If all you need
is a hardened SBOM component inventory — and only an inventory — run
Dependency-Track. Hibou's case is the combination nobody else covers well:
commit-anchored snapshots of *all* security state (diffable across any two
branches, tags, or points in time) + multi-forge + self-hosted/air-gap +
VEX-first triage + release/client impact — at the cost of maturity.

Wiz starts from the cloud estate: CNAPP, runtime visibility and attack paths,
with code security alongside them. Datadog adds metered code, cloud and runtime
security to its observability platform; its advantage is agent/tracer context.
Aikido is the closest in audience: an EU-based all-in-one developer security
platform wrapping open-source scanners with AI triage, cloud posture, runtime
protection and AI pentesting. In the second matrix, OX Security and Xygeni
pair proprietary scanners with commercial ASPM and supply-chain controls;
Mend combines commercial SCA/SAST/container scanning with Renovate-driven fix
PRs; Arnica focuses on pipelineless SCM scanning and developer-access posture;
Faraday aggregates offensive/pentest findings around hosts and workspaces; and
Zennoxa Shield is an early-stage closed-engine scanner with an offline CLI and
hosted dashboard. No equivalent to Hibou's shipped-release and client model
was established in the reviewed sources; that is not proof of absence.
Hibou is not a substitute for their cloud/runtime, offensive-security, or
proprietary scanning coverage.

## Capability matrix

Here, CI scanner support means catalogued adapters and on-demand artifact
resolution, not preinstalled SAST engines. The server image does ship Gitleaks
and Betterleaks for worker-side secret scanning; dependency inventory runs
in-process (server-side on default branches, and locally via `hibou deps scan`).

Legend: ✅ built-in and functional · ⚠️ partial, indirect, or paid-tier-only ·
❌ absent or out of scope.

The Veracode column covers both its scanning suite and Risk Manager, a
distinct ASPM product; do not assume one purchase includes every capability.
Third-party connector support does not establish generic SARIF ingestion,
and cloud-context aggregation does not establish an independent CNAPP engine.
Capabilities in either matrix span editions and add-ons: a checkmark does not
mean "included in the free plan" or "included in the base subscription".
Use [What you actually need to buy](#what-you-actually-need-to-buy) for the
purchase boundaries, metering, and unresolved entitlements.

| Capability | **Hibou** | SonarQube | GitHub Adv. Security | GitLab Ultimate | Snyk | Veracode | Dependency-Track | DefectDojo | Wiz | Datadog | Aikido |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Positioning** | Security intelligence / ASPM | Code quality + SAST | Forge-native AppSec | Forge-native DevSecOps | Developer security (SaaS) | Enterprise AppSec suite + Risk Manager ASPM (formerly Longbow) | SBOM vuln management | Findings aggregation / ASPM | Cloud security platform (CNAPP) + code security<br>Google Cloud since 2026-03 | Observability platform + metered security add-ons | All-in-one developer security platform (SaaS), EU-based |
| **Setup & config burden** | ✅ single binary + env vars<br>optional schema-validated `.hibou.yaml`<br>onboarding PR auto-created<br>gates advisory by default | ⚠️ server, quality profiles<br>per-project setup | ✅ one-click enable<br>(on its own turf) | ⚠️ CI templates per repo | ✅ SaaS onboarding, repo import | ⚠️ AST binary scans have packaging rules<br>Risk Manager: agentless connector setup, "minutes" per vendor; implementation time not independently verified | ⚠️ you build the CI→API pipelines yourself | ❌ per-scanner import wiring<br>product/engagement modeling first | ✅ cloud connectors in minutes (read-only role)<br>⚠️ G2 average: 1 month to implement<br>Wiz Code needs GitHub org owner + Wiz admin | ⚠️ low if already on Datadog APM<br>otherwise forge integration + `datadog-ci` + Agent/tracer + Software Catalog `codeLocations` to link services<br>CI mode: push-triggered workflows only | ✅ forge OAuth + read-only cloud roles, minutes<br>⚠️ multi-branch and some features enabled by support |
| **Own SAST engine** | ⚠️ CLI fetches and runs external OpenGrep + SpotBugs/Find Security Bugs in CI (`hibou scan`)<br>no proprietary SAST engine<br>OpenGrep catalog ruleset pending licence review & fetch not yet implemented (local rules only) | ✅ incl. taint analysis | ✅ CodeQL | ✅ largely wrapped OSS scanners | ✅ Snyk Code | ✅ binary/static analysis<br>policy + pipeline scans | ❌ | ❌ | ⚠️ Wiz SAST: public preview since 2025-12<br>AI SAST (LLM): public preview 2026-10<br>needs Wiz Code (Full) | ✅ own analyzer, ~14 languages<br>custom rules (tree-sitter + JS)<br>AI-native SAST: preview, hosted scans only | ✅ "Aikido Engine + OpenGrep", cross-file taint in 13 languages<br>custom rules (incl. natural language)<br>AI scans for logic flaws |
| **SAST aggregation (any SARIF producer)** | ✅ SARIF 2.1.0 | ⚠️ external-issues import | ✅ SARIF upload | ⚠️ own report format | ❌ | ⚠️ Risk Manager ingests third-party SAST via connectors (Checkmarx, Fortify, GHAS, GitLab, Snyk) + Universal Connector<br>generic SARIF import *unverified* | ❌ | ✅ Community parsers via file/API push<br>⚠️ Pro: scheduled pull connectors, cross-stack dedup, automated triage | ✅ SARIF upload + native connectors<br>(Snyk, Checkmarx, GHAS, Semgrep, SonarQube) | ⚠️ `datadog-ci sarif upload`<br>third-party findings get no PR comments, no PR gates | ❌ no generic SARIF import (Checkov SARIF only)<br>⚠️ SonarQube connector (security findings) |
| **SCA / dependency vulnerabilities** | ✅ OSV, Trivy, CVE List v5 providers (covering NVD, GHSA, distro feeds); canonical alias merging<br>in-process inventory (server-side default branch + CLI `hibou deps scan`) | ⚠️ commercial add-on, newer | ✅ Dependabot | ✅ | ✅ best-known proprietary DB | ✅ SourceClear lineage | ✅ | ⚠️ via imported scanner output | ✅ repos (direct + transitive) and workloads<br>own vuln catalogue, sources not named | ✅ static (lockfiles) + runtime via tracer (7 languages)<br>own DB from NVD, GHSA, OSV, PyPA, GSD, GuardDog | ✅ ~20 ecosystems<br>Aikido Intel + NVD, GHSA, distro feeds<br>EPSS off by default; not a CNA |
| **SBOM ingest (CycloneDX / SPDX)** | ✅ both<br>async pipeline + dedup | ❌ produces, doesn't manage | ⚠️ export-oriented | ⚠️ CycloneDX export/ingest | ⚠️ export-oriented | ⚠️ export-oriented (SBOM API) | ✅ CycloneDX-native<br>reference implementation | ⚠️ as findings import | ⚠️ generates/exports CycloneDX + SPDX<br>third-party SBOM import: *unverified, not found* | ⚠️ CycloneDX 1.4–1.6 JSON only, `library` components with purl<br>SPDX ingest not documented<br>export: CycloneDX 1.6, SPDX 2.3 | ⚠️ JSON SBOM via CI API and "self-reported" container SBOM API<br>SPDX import *unverified*<br>export: CycloneDX 1.6, SPDX 2.3, CSV |
| **VEX (create / import / export)** | ✅ OpenVEX, CSAF, CycloneDX<br>auto-generation on upgrade/removal<br>supplier VEX propagation with expiry | ❌ | ⚠️ dismissals<br>no VEX docs | ⚠️ vuln states<br>no VEX docs | ⚠️ ignores/policies | ⚠️ mitigation/annotation workflow<br>no VEX docs | ✅ consume + author | ⚠️ risk acceptance<br>no VEX docs | ⚠️ consumes VEX for Docker Hardened Images<br>ignore rules, approval-to-ignore setting<br>no general VEX import/export found | ❌ no product VEX<br>mute via automation rules (static findings only) | ⚠️ exports CycloneDX 1.6 with VEX analysis<br>no VEX import<br>ignores via rules, `.aikido` file, approval inbox |
| **Reachability analysis** | ⚠️ Go (RTA/VTA), Java bytecode, Rust source<br>feeds auto-VEX | ❌ | ⚠️ CodeQL dataflow ≠ dep reachability | ⚠️ limited | ✅ several ecosystems | ✅ vulnerable-method analysis (SCA) | ❌ | ⚠️ Pro beta per pricing page; method/language coverage not established | ✅ runtime-validated: library/function loaded in memory<br>⚠️ requires the paid Sensor add-on<br>+ graph-based exposure, attack paths (Advanced tier) | ⚠️ static: vulnerable function referenced in source<br>runtime SCA shows the library is loaded, not that the function ran<br>Runtime Prioritization Engine: preview | ✅ function-level reachability, dev-dependency downgrade, also containers/VMs<br>per-language coverage not published |
| **Secret scanning** | ⚠️ Gitleaks + Betterleaks (+ built-in `hibou_pat_` check); TruffleHog disabled in shell-free builds<br>GitHub secret-scanning API<br>CLI/IDE staged-diff checks; no forge push protection or live validation | ✅ recent versions | ✅ best-in-class<br>push protection<br>partner revocation | ✅ incl. push protection | ⚠️ | ⚠️ not a core product | ❌ | ⚠️ via imports | ✅ repos (all branches, history), images, VM disks<br>validity check, 150+ rules<br>⚠️ blocking via CLI pre-commit / PR check<br>no server-side push protection | ✅ own engine, full git history, live validation for some detectors<br>PR comments and gates<br>❌ no push protection | ✅ own engine + Gitleaks, live validity checks for some providers<br>git history on free tier<br>pre-commit hook, IDE, PR gates<br>no server-side push protection |
| **Malware / typosquat / dep-confusion flags** | ✅ OSV malicious-package advisories (`MAL-*`, incl. OpenSSF)<br>deps.dev signals, release cooldown via CLI (`hibou deps cooldown init` / `deps check`) and Artifactory plugin | ❌ | ⚠️ advisory-dependent | ⚠️ | ✅ | ⚠️ | ⚠️ policy-dependent | ❌ | ✅ malware scanning of workloads and repos<br>npm packages analysed at publication<br>other ecosystems *unverified* | ✅ GuardDog feed (npm, PyPI, Go) in SCA<br>Supply-Chain Firewall wraps npm/pip/poetry installs (Datadog integration: preview) | ✅ Aikido Intel malware feed (open, AGPL), Pro tier for detection<br>Safe Chain (free): blocks npm/PyPI installs, hides versions < 48 h<br>private registry proxy (Advanced) |
| **Coverage ingestion + gates** | ✅ 5 formats<br>PR deltas<br>quality gates<br>ingested async — tests upload when done | ✅ display + gates, its home turf<br>⚠️ but read by the scanner's single memory-heavy pass, which must run *after* tests — serializes the pipeline | ❌ third-party apps | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ none found | ✅ 7 formats (LCOV, Go, Cobertura, JaCoCo, Clover, OpenCover, SimpleCov)<br>PR comment, total + patch coverage gates<br>paid separately ($8/committer) | ⚠️ coverage upload from CI + threshold gate (Code Quality, Basic+)<br>formats not documented |
| **PR/MR delta analysis & quality gates** | ✅ new/resolved deltas<br>advisory-by-default<br>live re-check on dismissal, no CI re-run | ✅ PR decoration | ✅ native checks | ✅ native MR widgets | ✅ PR checks | ⚠️ via CI plugins (pipeline scan)<br>not live forge checks | ❌ | ⚠️ | ✅ PR status checks per scanner (secrets, vulns, IaC, SAST…)<br>⚠️ blocking only via the forge's required checks<br>fails open on timeout by default | ✅ PR Gates on new issues: SAST, SCA, licences, IaC, secrets, coverage, flaky tests<br>⚠️ GitLab via required approver<br>no merge queues, no fork PRs | ✅ PR gating on GitHub, GitLab, Bitbucket, Azure DevOps<br>CLI release gating<br>AI "Deep Review" of PRs (credits) |
| **Multi-forge (GitHub + GitLab + Gitea/Forgejo)** | ✅ GitHub, GitLab, Forgejo/Gitea, including self-hosted<br>GitHub/GHES polling without inbound webhooks<br>GitLab/Forgejo webhook-only | ✅ decorates all major forges | ❌ GitHub only<br>(+ ADO variant) | ❌ GitLab only | ✅ major SaaS forges | ⚠️ AST CI plugins: GitHub/GitLab/ADO/Bitbucket<br>Risk Manager asset connectors: GitHub/GitLab/ADO; GHAS/GitLab findings<br>Gitea/Forgejo support *unverified* | ❌ n/a | ⚠️ n/a<br>tracker-oriented | ⚠️ GitHub, GitLab, Azure DevOps, Bitbucket Cloud/DC<br>GHES via Wiz Broker<br>no Gitea/Forgejo | ⚠️ GitHub, GitLab (incl. self-managed), Azure DevOps cloud, Bitbucket Cloud<br>Azure DevOps Server, Bitbucket DC, Gitea/Forgejo: CI upload only | ✅ GitHub (+GHES), GitLab (+self-managed), Bitbucket (+Data Center), Azure DevOps (+Server)<br>self-hosted via Broker or Local Scanner<br>❌ no Gitea/Forgejo |
| **Multi-tenancy (org → team → repo, RBAC)** | ✅ org → team → repo, 5 roles<br>❌ no SSO/SAML/SCIM; forge OAuth only | ⚠️ projects/permissions, flatter | ⚠️ GitHub org model | ✅ groups | ✅ orgs/groups | ⚠️ business units / teams | ⚠️ teams/portfolios | ✅ product hierarchy | ✅ projects scope RBAC<br>SAML, SCIM (SCIM reportedly Enterprise plan) | ✅ custom roles, granular access, parent/child orgs<br>SAML; SCIM (Entra ID, Okta) on Pro/Enterprise plans | ⚠️ 3 fixed roles, teams synced from forge/Backstage<br>SAML (tier conflicting: Advanced vs. any paid)<br>no SCIM, audit log unclear<br>multi-tenant portal Enterprise only |
| **Branch/commit history & comparison ("what changed between these two refs?")** | ✅ immutable snapshot per commit<br>compare any two branches/tags/snapshots<br>trends over time (tiered retention) | ⚠️ new-code vs. baseline<br>branch analysis paid in Server editions<br>no arbitrary snapshot diff | ⚠️ alerts tracked per ref<br>no cross-branch comparison view | ⚠️ per-branch pipelines, MR diffs<br>weak history beyond that | ⚠️ mostly monitors the imported (default) branch | ⚠️ AST per-app scan history, sandboxes<br>Risk Manager code-origin mapping; arbitrary ref-to-ref security-state comparison *unverified* | ❌ manual project-versions<br>no commit/branch model, no diffing | ❌ time-of-engagement model<br>no branch semantics | ⚠️ scans all branches and history<br>diff-aware PR scans<br>no arbitrary ref-to-ref comparison found | ⚠️ all branches scanned, diff-aware on feature branches<br>no branch-vs-branch view found<br>retention 15 months for code findings<br>resolved host/container vulns kept 30 days | ⚠️ default branch only<br>multi-branch on paid plans via support (each branch = separate project, nightly)<br>no ref comparison<br>weekly trends report |
| **Release / deployment / client impact ("which clients ship CVE-X?")** | ✅ tag-derived releases, client assignment, CVE impact per client<br>⚠️ deployments recorded through pipeline/API only<br>GitOps/cluster-observed sources design-only; Deployments page placeholder | ❌ | ❌ | ⚠️ environments | ❌ | ⚠️ Risk Manager maps cloud/runtime issues to code origin and owner<br>shipped-release/customer CVE-impact model *unverified* | ❌ project-versions only<br>no releases/deployments/clients | ⚠️ engagement model | ⚠️ code-to-cloud: running container → repo, commit, author, Dockerfile<br>owners via Service Catalog<br>no releases, no customer model | ⚠️ "impacted services / environments / hosts" for a CVE (needs tracer or Cloud Security)<br>DORA deployment tracking<br>no shipped-release or customer model | ⚠️ containers linked to repos by label/tag/annotation<br>running containers scanned in clusters<br>no release or customer model |
| **Compliance reporting** | ⚠️ ISO 27001 mapping + SoA<br>CRA Art. 14 / NIS2 Art. 23 incident clocks and client document deliveries<br>KEV + EUVD, CVSS + EPSS, CWE evidence | ⚠️ quality reports | ⚠️ org security overview | ✅ compliance frameworks & pipelines | ⚠️ reports | ✅ policy compliance<br>strong in regulated industries | ⚠️ policy violations | ⚠️ reports | ✅ 100+ frameworks (CIS, NIST 800-53, ISO 27001, SOC 2…)<br>custom frameworks, heatmaps | ✅ 42 frameworks on cloud posture, incl. ISO 27001, SOC 2, PCI, NIS2, DORA, CRA, FedRAMP<br>PDF/CSV export<br>no incident-reporting clocks | ✅ reports for ISO 27001, SOC 2, NIS2, DORA, PCI, HIPAA, NIST 800-53, OWASP, CIS…<br>CRA page, Vanta/Drata/Sprinto sync<br>no incident-reporting clocks |
| **DAST / container / IaC / fuzzing** | ⚠️ built-in container image inventory (`hibou deps scan --image`, CLI/CI only) + ingested SBOMs<br>IaC dependency inventory only; IaC misconfig via ingested SARIF<br>no DAST or fuzzing | ❌/⚠️ | ⚠️ container/IaC via actions | ✅ all four built in | ✅ container + IaC | ✅ DAST<br>⚠️ container/IaC newer | ❌ | ⚠️ via imports | ⚠️ no own DAST: partners + Red Agent (preview)<br>✅ container, IaC (1,000+ rules)<br>❌ fuzzing | ⚠️ no DAST (API Security Testing: preview)<br>✅ IAST, container images, IaC<br>❌ fuzzing | ✅ DAST (ZAP + Nuclei), API scanning, containers, IaC (Checkov), AI pentest<br>❌ fuzzing |
| **Self-hosted / air-gap** | ✅ single Go binary or Helm<br>Postgres + optional S3-compatible store<br>no phone-home requirement | ✅ mature self-host | ❌ SaaS or GHES (licensed) | ✅ self-managed | ❌ SaaS-first<br>broker for on-prem code | ⚠️ AST upload scans send code/binaries to vendor cloud<br>Risk Manager self-hosted/air-gap deployment *unverified*; findings connectors do not imply source-code upload | ✅ | ✅ | ❌ SaaS only<br>⚠️ scanners can run in your account (Outpost)<br>FedRAMP High "Wiz for Gov" | ❌ SaaS only (EU1 site in Germany)<br>BYOC announced 2026-06, observability-oriented, scope for security *unverified*<br>FedRAMP High site excludes Code Security | ⚠️ SaaS (EU, US, AU, US-Gov regions)<br>Local Scanner uploads findings only (Pro)<br>full on-prem: Enterprise, no public detail<br>Aikido Machine: air-gapped appliance for AI pentest/code analysis |
| **AI-assistant integration** | ✅ built-in read-only MCP server (5–6 scoped tools)<br>VS Code + IntelliJ via `hibou lsp`<br>CLI browser login | ⚠️ emerging | ⚠️ Copilot-adjacent | ⚠️ Duo-adjacent | ⚠️ | ⚠️ AI remediation (Veracode Fix) | ❌ | ⚠️ Pro: Sensei AI remediation + MCP; annual AI allowance, not unlimited | ✅ MCP server (GA 2026-07)<br>Mika assistant, Blue/Green/Red agents<br>AI-SPM, AI-APP | ✅ remote MCP server with security toolset<br>local Code Security MCP (preview)<br>Bits Security Analyst (SIEM triage)<br>Bits Code fix PRs (preview) | ✅ MCP server (scan, Deep Review, list/ignore/re-rate issues)<br>AutoTriage, AutoFix, AI pentest |
| **License / cost** | AGPL-3.0-only; $0 licence, own operations | Open-core; paid Server editions + Advanced Security subscription | Proprietary; Team/Enterprise base + Code Security and/or Secret Protection | Proprietary/open-core; Ultimate quote for advanced security | Proprietary; Enterprise credits/contract, capabilities metered separately | Proprietary; AST suite and Risk Manager scope require quote | Apache-2.0; $0 licence, own operations | BSD-3 Community; Pro PAYG $100/mo + $0.15/finding processed; annual quote | Proprietary; quote for cloud + Code/Sensor/Defend scope | Proprietary; per-committer, per-host, event and other SKUs | Proprietary; paid tiers, usage limits and AI credits; dynamic prices need confirmation |
| **Maturity / production track record** | ❌ pre-1.0, alpha<br>dogfood-scale | ✅ ~15 years<br>huge install base | ✅ | ✅ | ✅ | ✅ ~20 years<br>audit-friendly | ✅ ~10 years | ✅ ~10 years | ✅ ~$1B ARR, >45% of Fortune 100<br>Forrester CNAPP Leader 2026<br>⚠️ SAST and AI features in preview | ✅ large public company, mature observability<br>⚠️ Code Security GA only since 2025-06<br>no independent SAST/SCA benchmark found | ✅ founded 2022, $1B valuation (Series B, 2026-01)<br>"100,000+ teams" (vendor)<br>SOC 2 Type II, ISO 27001, ISO 42001 |
| **Cloud posture (CSPM / CIEM / KSPM / DSPM)** | ❌ out of scope | ❌ | ❌ | ❌ | ⚠️ IaC/cloud configuration, not equivalent to full CNAPP | ⚠️ Risk Manager: AWS/Azure/GCP asset context + cloud-security findings connectors<br>not evidence of its own full CNAPP engine | ❌ | ⚠️ imported findings, not cloud observation | ✅ core product | ✅ CSPM/CIEM/KSPM; DSPM via Sensitive Data Scanner | ✅ CSPM/DSPM; Kubernetes via read-only agent |
| **Runtime / workload visibility** | ❌ no observation of running workloads | ❌ | ❌ | ⚠️ cluster container scanning, not a runtime sensor | ⚠️ container monitoring, not runtime execution | ⚠️ Risk Manager ingests cloud assets and workload/runtime context; own runtime sensor not established | ❌ | ❌ | ✅ agentless snapshots + paid Sensor | ✅ Agent + agentless + tracer runtime SCA | ⚠️ running container/VM scanning; no general runtime sensor beyond Zen |
| **Cloud detection & response (CDR)** | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ Wiz Defend add-on | ✅ Cloud SIEM + Workload Protection | ❌ SIEM export only |
| **Attack-path / exposure correlation** | ❌ | ❌ | ❌ | ❌ | ⚠️ cloud context; full attack-path support unverified | ⚠️ Risk Manager contextual correlation + root-cause/owner mapping; full attack-path engine *unverified* | ❌ | ❌ | ✅ Security Graph | ⚠️ attack paths + severity context; Runtime Prioritization Engine preview | ⚠️ attack paths + attack surface monitoring |
| **Runtime application protection (WAF / RASP)** | ❌ | ❌ | ❌ | ❌ | ❌ no native WAF | ❌ no native WAF found | ❌ | ❌ | ❌ Defend is CDR, not an in-app WAF | ✅ App and API Protection | ✅ Zen in-app firewall |
| **IAST** | ❌ | ❌ | ❌ | ❌ | ❌ | ⚠️ current product support unverified | ❌ | ❌ | ❌ no product found | ✅ Java, .NET, Node.js, Python | ❌ |

## Additional tools

Same legend and row set as above. Hibou's column is repeated so this table
reads on its own. Sources and caveats for these six tools are listed in
[Research sources and caveats](#research-sources-and-caveats).

| Capability | **Hibou** | Faraday | Xygeni | OX Security | Arnica | Mend | Zennoxa Shield |
|---|---|---|---|---|---|---|---|
| **Positioning** | Security intelligence / ASPM | Vulnerability manager for offensive/pentest findings (open-core) | AppSec + supply-chain platform with ASPM (SaaS, own scanners) | ASPM / software supply-chain security (SaaS-first) | Pipelineless code security + SCM access posture (SaaS) | Commercial AppSec platform (SCA + SAST + container), maintainer of Renovate | Closed-engine scanner (SAST + SCA + secrets + container + IaC), offline CLI + hosted dashboard |
| **Setup & config burden** | ✅ single binary + env vars<br>optional schema-validated `.hibou.yaml`<br>onboarding PR auto-created<br>gates advisory by default | ⚠️ Docker Compose / PyPI / deb/rpm<br>needs PostgreSQL + Redis<br>workspaces created manually or by CLI | ✅ SaaS sign-up, SCM connect<br>⚠️ on-prem is a Kubernetes install (Enterprise) | ✅ SaaS onboarding via forge app/token<br>⚠️ on-prem install, large footprint | ✅ SCM app install, no CI changes<br>scans on push | ✅ GitHub app install / repo integration<br>⚠️ Renovate self-hosted needs your own runner | ✅ single offline binary, no account<br>dashboard needs an account |
| **Own SAST engine** | ⚠️ CLI fetches and runs external OpenGrep + SpotBugs/Find Security Bugs in CI (`hibou scan`)<br>no proprietary SAST engine<br>OpenGrep catalog ruleset pending licence review & fetch not yet implemented (local rules only) | ❌ | ✅ own engine with taint analysis: 9 native languages + 5 curated rule packs<br>no accuracy figures found | ✅ native, 26 languages, source-to-sink data flow<br>custom OpenGrep-compatible rules<br>accuracy evidence not stated | ✅ OpenGrep + own rules, custom rules (12 supported langs)<br>⚠️ AI SAST paid tiers only<br>accuracy evidence not published | ✅ Mend SAST, 26 languages (12 on Gen 2)<br>paid (Mend AppSec) | ✅ closed engine, 411 rules, 24 languages (taint in 14; others preview)<br>⚠️ self-reported benchmarks; scoring script unpublished |
| **SAST aggregation (any SARIF producer)** | ✅ SARIF 2.1.0 | ✅ 120 parsers incl. SARIF, Semgrep, Bandit, Checkmarx, Fortify, SonarQube | ⚠️ SARIF + vendor converters (`report-upload`)<br>third-party ingestion Enterprise-only | ✅ 150+ connectors (Checkmarx, Fortify, Veracode, SonarQube, Snyk, Semgrep, …)<br>manual SARIF or OX JSON upload | ❌ SARIF ingest not mentioned | ❌ SARIF ingest not stated | ❌ own findings only |
| **SCA / dependency vulnerabilities** | ✅ OSV, Trivy, CVE List v5 providers (covering NVD, GHSA, distro feeds); canonical alias merging<br>in-process inventory (server-side default branch + CLI `hibou deps scan`) | ⚠️ via imported scanner output (Snyk, Trivy, Grype, WhiteSource)<br>no own advisory DB or component inventory | ✅ own SCA, in Free tier<br>advisory sources not stated | ✅ own SCA (18 langs / 33 package-manager entries), NVD + GHSA<br>dependency graph, "not imported"/"not used" detection | ✅ 12 ecosystems, EPSS<br>advisory sources not stated | ✅ own vulnerability DB<br>automated fix PRs (Remediate/Renovate) | ✅ 10 ecosystems, OSV.dev<br>no `go.sum`, Swift, Conda, Bazel, Bun, Nix<br>CLI needs `--deps` (network) |
| **SBOM ingest (CycloneDX / SPDX)** | ✅ both<br>async pipeline + dedup | ❌ no CycloneDX/SPDX parser in community code | ⚠️ CycloneDX/SPDX imported as SCA reports<br>exports CycloneDX, SPDX, AI-BOM | ⚠️ CycloneDX import only (API)<br>exports CycloneDX + SPDX | ⚠️ CycloneDX 1.6 from Trivy/cdxgen only (API)<br>exports CycloneDX + CSV | ⚠️ imports CycloneDX 1.4/1.5, SPDX 2.2/2.3<br>imported licence and VEX data discarded | ❌ exports CycloneDX 1.4 / SPDX 2.3 only<br>no hashes; licences `NOASSERTION` offline |
| **VEX (create / import / export)** | ✅ OpenVEX, CSAF, CycloneDX<br>auto-generation on upgrade/removal<br>supplier VEX propagation with expiry | ⚠️ statuses incl. risk-accepted<br>no VEX in community code | ❌ not mentioned in docs<br>baselines and mute rules instead | ⚠️ computed VEX status, exported in CycloneDX<br>VEX import not stated | ❌ dismissals/snooze/severity overrides<br>no VEX mentioned | ⚠️ CycloneDX VEX export only<br>VEX in imported SBOMs discarded | ❌ not mentioned |
| **Reachability analysis** | ⚠️ Go (RTA/VTA), Java bytecode, Rust source<br>feeds auto-VEX | ❌ not mentioned | ⚠️ call-graph reachability, Team tier+<br>supported languages not stated | ⚠️ "Yes" for most ecosystems (granularity/method not stated)<br>runtime "loaded in memory" signal (early access) | ⚠️ function-level for npm, PyPI, uv, Maven (high/critical CVEs only)<br>container reachability claimed on site | ✅ Java, JS/TS, Python, C#/.NET, C/C++ (Conan)<br>not Go, Rust, Ruby, PHP, Swift | ⚠️ CLI: in-file taint, cross-file Java/Python<br>hosted: file-level import graph (Go, JS/TS, Python) |
| **Secret scanning** | ⚠️ Gitleaks + Betterleaks (+ built-in `hibou_pat_` check); TruffleHog disabled in shell-free builds<br>GitHub secret-scanning API<br>CLI/IDE staged-diff checks; no forge push protection or live validation | ⚠️ via imports (Gitleaks) and GitHub secrets agent | ✅ own detectors, optional live validation<br>auto-revocation Team tier+ | ✅ secrets + PII incl. Git history, binary key stores<br>live validation not stated | ✅ 147 detectors, 30 live-validated<br>push-time mitigation (resets branch + masked copy) | ⚠️ opt-in on SAST scans, default for container images<br>secrets not anonymised in results | ✅ 38 detectors<br>live validation of 11 types (hosted, opt-in) |
| **Malware / typosquat / dep-confusion flags** | ✅ OSV malicious-package advisories (`MAL-*`, incl. OpenSSF)<br>deps.dev signals, release cooldown via CLI (`hibou deps cooldown init` / `deps check`) and Artifactory plugin | ❌ not mentioned | ✅ own malicious-package DB (real-time detection Business+)<br>⚠️ Shield endpoint/CI agent blocks packages (min-age, allow/deny; tier not stated) | ✅ SBOM Malware Check, OX.Radar alerts<br>⚠️ VibeSec blocks AI-agent installs (paid per AI user) | ⚠️ package reputation score, cooldown<br>no malware feeds mentioned | ✅ built into Mend SCA for npm, RubyGems, PyPI | ❌ not mentioned |
| **Coverage ingestion + gates** | ✅ 5 formats<br>PR deltas<br>quality gates<br>ingested async — tests upload when done | ❌ | ⚠️ JaCoCo/lcov/Vitest thresholds<br>Code Quality is Enterprise-only | ❌ not stated | ❌ | ❌ | ❌ |
| **PR/MR delta analysis & quality gates** | ✅ new/resolved deltas<br>advisory-by-default<br>live re-check on dismissal, no CI re-run | ❌ CI uploads only<br>no forge checks | ✅ CI guardrails, Managed CI PR blocking, GitHub PR comments | ✅ pipeline workflows block/alert, PR comments, required checks | ⚠️ status checks, inline findings, merge blocking on Business+<br>free tier weekly only | ⚠️ PR alerts on new findings, "Mend Security Check" on GitHub<br>gate configuration not checked | ✅ severity gates, GitHub Check Runs, PR comments, SARIF |
| **Multi-forge (GitHub + GitLab + Gitea/Forgejo)** | ✅ GitHub, GitLab, Forgejo/Gitea, including self-hosted<br>GitHub/GHES polling without inbound webhooks<br>GitLab/Forgejo webhook-only | ⚠️ n/a (no repo model)<br>GitLab issue sync commercial-only | ✅ GitHub/GHES, GitLab (+self-managed), Bitbucket Cloud, Azure Repos, Gitea<br>Forgejo not mentioned | ✅ GitHub, GitLab, Bitbucket Cloud/DC, Azure Repos/TFS, CodeCommit, Gerrit<br>no Gitea/Forgejo | ✅ GitHub, GitLab (+self-managed), Bitbucket Cloud/DC, Azure DevOps<br>no Gitea/Forgejo | ✅ GitHub, GitLab, Bitbucket, Azure<br>⚠️ Gitea/Forgejo only through Renovate OSS | ✅ GitHub (+GHE), GitLab (+self-managed), Bitbucket, Azure DevOps<br>no Gitea/Forgejo |
| **Multi-tenancy (org → team → repo, RBAC)** | ✅ org → team → repo, 5 roles<br>❌ no SSO/SAML/SCIM; forge OAuth only | ⚠️ workspaces + roles, LDAP/SAML<br>Community limited to one user; edition splits often unstated | ✅ RBAC, scoped tokens, SSO (Okta, Entra ID) | ✅ predefined & custom scoped roles, SAML/OIDC SSO | ✅ tenant → products, 8 roles, SSO group mapping | ✅ organisation → application → project, org/app roles | ⚠️ org/project gates<br>RBAC and audit not described |
| **Branch/commit history & comparison ("what changed between these two refs?")** | ✅ immutable snapshot per commit<br>compare any two branches/tags/snapshots<br>trends over time (tiered retention) | ❌ workspace model<br>no commit/branch semantics | ⚠️ scan history per project/branch, single baseline<br>no arbitrary ref diff | ⚠️ Change Intelligence scan-to-scan diff<br>max 5 branches/repo, each a separate app | ⚠️ per-finding history across branches<br>no arbitrary ref diff | ⚠️ multiple base branches<br>arbitrary ref diff not stated | ❌ not described |
| **Release / deployment / client impact ("which clients ship CVE-X?")** | ✅ tag-derived releases, client assignment, CVE impact per client<br>⚠️ deployments recorded through pipeline/API only<br>GitOps/cluster-observed sources design-only; Deployments page placeholder | ❌ client role on workspaces/reports only<br>no releases/deployments | ❌ not stated<br>build attestations / SDLC inventory instead | ⚠️ code-to-cloud PBOM (deployment context via cloud connectors)<br>no release or customer model | ❌ "Products" group repos only | ❌ not covered | ❌ not covered |
| **Compliance reporting** | ⚠️ ISO 27001 mapping + SoA<br>CRA Art. 14 / NIS2 Art. 23 incident clocks and client document deliveries<br>KEV + EUVD, CVSS + EPSS, CWE evidence | ⚠️ executive report builder (HTML/PDF; edition not stated)<br>no framework mapping documented | ✅ CIS SSCS, OpenSSF Scorecard, SLSA, OWASP SCVS<br>Business tier+ | ⚠️ findings mapped to ISO 27001, SOC 2, NIST 800-53, PCI DSS | ⚠️ product-level PDF/CSV reports<br>no framework mapping described | ✅ licence policies, attribution and SBOM reports, licence risk scores | ❌ "No SOC2 / ISO / FedRAMP" |
| **DAST / container / IaC / fuzzing** | ⚠️ built-in container image inventory (`hibou deps scan --image`, CLI/CI only) + ingested SBOMs<br>IaC dependency inventory only; IaC misconfig via ingested SARIF<br>no DAST or fuzzing | ⚠️ via imports (ZAP, Burp, Nuclei, Trivy, Kubescape, Terraform)<br>agent dispatcher can run scanners | ✅ container + IaC (Team+), DAST + API security (Enterprise)<br>❌ fuzzing not stated | ✅ container + IaC<br>⚠️ DAST via connectors / paid Agentic Pentester<br>❌ fuzzing not stated | ⚠️ IaC built in (12 formats)<br>container paid add-on<br>DAST/fuzzing not stated | ✅ container, IaC<br>⚠️ DAST paid add-on<br>❌ fuzzing not stated | ⚠️ Dockerfile/K8s + ~21–24 IaC checks<br>OS image CVEs opt-in via Trivy<br>❌ no DAST/fuzzing |
| **Self-hosted / air-gap** | ✅ single Go binary or Helm<br>Postgres + optional S3-compatible store<br>no phone-home requirement | ✅ self-hosted (Docker, packages)<br>⚠️ MCP and FaradAI vendor-hosted | ⚠️ SaaS default; on-prem Kubernetes Enterprise-only<br>air-gapped scanner needs metered online unlock | ⚠️ SaaS default; on-prem extra subscription (≥32 cores / 64 GB RAM)<br>air-gap not stated | ⚠️ SaaS (AWS US/EU)<br>on-prem Enterprise on request<br>air-gap not stated | ⚠️ "SaaS, hybrid, on-premises" per site, terms not stated<br>GitHub.com app hosted; Renovate CLI self-hostable | ⚠️ CLI offline<br>dashboard hosted only (clones repos on vendor servers; data location/retention unstated) |
| **AI-assistant integration** | ✅ built-in read-only MCP server (5–6 scoped tools)<br>VS Code + IntelliJ via `hibou lsp`<br>CLI browser login | ⚠️ hosted Faraday MCP + FaradAI pentest/triage (edition not stated) | ✅ MCP via VS Code extension (calls Xygeni API)<br>AI autofix/triage (credits or BYO LLM) | ⚠️ MCP server (early access)<br>VibeSec governs AI agents/MCP (paid) | ⚠️ Agentic Rules Enforcer (Enterprise/add-on), BYO LLM<br>MCP not mentioned | ✅ Mend MCP server (hosted on `saas.mend.io`)<br>Mend AI paid add-on | ✅ `shield mcp`, BYO LLM for explanations/PR review |
| **License / cost** | AGPL-3.0-only; $0 licence, own operations | GPL-3.0 Community (1 user); commercial team/platform quote | Proprietary; limited Free; Enterprise quote for third-party ASPM + optional on-prem/coverage | Proprietary; historical metering per dev / AI user / asset / run-hour; current pricing page inaccessible | Proprietary; Business $300, Enterprise $600 / identity / yr prepaid; containers/on-prem extra | Proprietary AppSec / AI / Renovate Enterprise quote; previous numeric ceilings not reconfirmed<br>Renovate CLI AGPL-3.0-only (CE/EE closed) | CLI binary MIT, engine closed; hosted beta free; no verified post-beta price |
| **Maturity / production track record** | ❌ pre-1.0, alpha<br>dogfood-scale | ✅ public since 2013, vendor-backed<br>ISO 27001:2022 badge | ✅ funded vendor (€4M, 2023), v6.x<br>certifications not stated | ✅ founded 2021, ~200 customers, $94M raised (May 2025 press)<br>ISO 27001:2022 cert published | ✅ company since 2022 ($7M seed), SOC 2 Type 2 | ✅ commercial vendor (WhiteSource, renamed 2022)<br>SOC 2 Type II, annual external ISO review | ❌ beta, one maintainer<br>company details not stated |
| **Cloud posture (CSPM / CIEM / KSPM / DSPM)** | ❌ out of scope | ⚠️ imported findings only (Prowler, Kubescape, AWS Inspector) | ❌ CI/CD & SCM posture, not full CNAPP | ⚠️ OX Cloud (separate paid product): CSPM, KSPM, DSPM | ❌ SCM access posture only; full CSPM not read/verified | ❌ not stated | ❌ |
| **Runtime / workload visibility** | ❌ no observation of running workloads | ❌ | ❌ not stated | ⚠️ OX Cloud (paid) runtime; library "loaded in memory" signal (early access) | ❌ not stated | ⚠️ running-workload container scanning (Mend AppSec) | ❌ |
| **Cloud detection & response (CDR)** | ❌ | ❌ | ❌ | ❌ not stated | ❌ | ❌ | ❌ |
| **Attack-path / exposure correlation** | ❌ | ❌ | ❌ not stated | ⚠️ OX Cloud (paid): attack-path mapping, internet-reachability | ❌ not stated | ❌ not stated | ❌ |
| **Runtime application protection (WAF / RASP)** | ❌ | ❌ | ❌ | ❌ not stated | ❌ | ❌ | ❌ |
| **IAST** | ❌ | ❌ | ❌ | ❌ not stated | ❌ | ❌ | ❌ |

## Veracode Risk Manager / Longbow: direct ASPM overlap

Veracode acquired Longbow Security in April 2024 and announced its rebranding
as **Veracode Risk Manager** in November 2024. Treat it as a product within
Veracode, not as an independent current competitor or merely another SAST
engine.

The current product and connector pages document:

- Third-party findings ingestion, normalization, deduplication, and contextual
  prioritization. Listed sources include Checkmarx, Fortify, GitHub Advanced
  Security, GitLab, Snyk, Tenable, Qualys, and Wiz.
- AWS, Azure, and Google Cloud asset context, plus GitHub, GitLab, Azure DevOps,
  Artifactory, and Terraform Cloud connectors to help trace issues to their
  source and owner.
- Root-cause analysis and "Best Next Actions" remediation guidance, application
  risk heatmaps, dashboards, and two-way Jira/ServiceNow ticket synchronization.
- A Universal Connector for additional data sources. This is not sufficient
  evidence of an out-of-the-box generic SARIF or CycloneDX/SPDX upload API.

This is direct overlap with Hibou's scanner consolidation, triage, and
organization-wide risk visibility. Aggregation alone is not a unique Hibou
advantage. Risk Manager emphasizes enterprise code-to-cloud context and
remediation coordination; Hibou's documented emphasis is self-hosted,
open-source, commit-anchored history, portable VEX, PR/coverage workflows, and
release/client impact.

The reviewed public pages do **not** establish Risk Manager's arbitrary
ref-to-ref security-state diffs, bidirectional VEX support, coverage gates,
Gitea/Forgejo support, shipped-release/customer impact model, or a full
self-hosted/air-gapped deployment. These remain unverified, not proven absent.
Nor does connector ingestion imply that every Risk Manager customer uploads
source code or application binaries, as an AST upload scan would.

Sources: [acquisition](https://www.veracode.com/blog/veracode-advances-cloud-native-application-security-with-longbow-acquisition/),
[rebranding](https://www.veracode.com/blog/introducing-veracode-risk-manager-new-chapter-aspm-built-scale/),
[Risk Manager](https://www.veracode.com/risk-manager/),
[connector catalogue](https://www.veracode.com/connectors).
These are vendor descriptions, not an independent benchmark.

## What you actually need to buy

**Checked 2026-12-01.** The question here is not "what is the cheapest plan?"
but "what purchase unlocks the capabilities credited in the matrices?"
There is no single feature-equivalent basket: several products do not offer
Hibou's release/client model or generic ingestion, even in paid editions.
Paying more does not turn an absent or unverified feature into a supported one.

Each row separates the usable baseline from the upgrades required for the
named workflows. **Quote required** means there is no verified public total
for that scope, not that it costs zero. An unresolved entitlement must be
confirmed in the order form before counting the feature as purchased.
Prices shown with `$` are USD unless explicitly described as unresolved;
taxes, discounts, infrastructure, CI usage, implementation, and support are
excluded unless stated. Annual-billing monthly rates are not cancellable
monthly contracts.

### Main comparison: purchase boundaries

| Product | What the free/base option actually provides | What you need for the credited paid capabilities | Cost basis and remaining purchase checks |
|---|---|---|---|
| **Hibou** | All currently implemented features in the same AGPL-3.0-only distribution; no paid unlocks. Alpha limitations still apply. | No licence upgrade for ingestion, VEX, PR gates, coverage, or release/client tracking. Supply your own scanners where required. | **$0 software licence**; budget compute, PostgreSQL, artifact storage, backups, CI/scanner execution, and operator time. No commercial support or production-readiness guarantee. |
| **SonarQube Server** | Community is not the reference for all paid branch, PR, security, and reporting capabilities in the matrix. | **Developer** for commercial branch/PR analysis and decoration, taint analysis, and coverage/quality gates; **Enterprise** for portfolios, compliance reports, SCIM, and broader enterprise controls. The current Server table places **SCA and Advanced SAST in an additional Advanced Security subscription on Enterprise**. | [Server pricing](https://www.sonarsource.com/plans-and-pricing/sonarqube/): per instance/year by LOC; no numeric Server quote confirmed. Include hosting and any staging/test licences. Do not substitute the advertised **Cloud** starting price for self-hosted Server or assume Advanced Security is bundled. |
| **GitHub Advanced Security** | Public GitHub.com repos get code/secret scanning and dependency review without these licence charges; dependency graph and Dependabot alerts also exist outside paid Advanced Security. This is not the private-repository basket. | For private repos: **Team or Enterprise base plan**, **Code Security** for CodeQL/third-party code scanning and dependency review, and **Secret Protection** for secret scanning/push protection. | [Security prices](https://github.com/security/plans): **$30 + $19 per active committer/month** if both SKUs cover the same people, plus base GitHub seats and applicable Actions usage. [Billing](https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security) uses a 90-day active-committer window; some AI features consume extra credits. Coverage needs a separate tool. |
| **GitLab Ultimate** | Free/Premium are not the full advanced vulnerability-management and compliance basket; some scanning, including SAST, exists on Free. | **Ultimate** for the listed advanced AppSec, supply-chain, vulnerability-management, and compliance workflows. Dedicated hosting and additional AI/compute/storage are separate purchase considerations. | [Pricing](https://about.gitlab.com/pricing/): **Ultimate custom quote**, for SaaS or self-managed. The advertised **$29/user/month annual Premium** is not an Ultimate price. Self-managed also needs runners, storage, and operations. No current public Ultimate dollar figure verified. |
| **Snyk** | Do not use a limited/free or OSS offering as the cost of the full Code/Open Source/Container/IaC combination. | Specify the scanning capabilities and consumption in the platform contract; **Enterprise is required for Broker** access to private-network integrations. Broker is not a self-hosted Snyk control plane. | [Plans](https://snyk.io/plans/) now describe **Enterprise prepaid credits**, with **1 credit = $1**, and capability-specific contributor/day, image/day, target/day, or other usage. Full multi-product total requires a quote and sizing; do not reuse an old per-developer starting price. [Broker entitlement](https://docs.snyk.io/platform-administration/snyk-broker/snyk-broker). |
| **Veracode / Risk Manager** | AST scan history and Veracode's own scan results are not the same purchase as cross-vendor ASPM. | Explicitly include **Risk Manager** for third-party aggregation, cloud/asset correlation, dashboards, and ticket workflows; specify **SAST, SCA, DAST, Container/IaC, and Fix** separately wherever those suite features are required. | **Quote required** for the [platform](https://www.veracode.com/platform/) and [Risk Manager](https://www.veracode.com/risk-manager/). Public pages do not establish bundle inclusion, minimum contract, or the billing unit for this whole scope. Do not assume Risk Manager is free with SAST or that self-hosted/air-gap is available. |
| **OWASP Dependency-Track** | Free open-source component inventory, vulnerability analysis, policy, and supported VEX workflows; not a time-limited trial. | No upstream paid tier required for its supported features. You still need SBOM production/upload integration; commercial advisory services may have their own terms. | **$0 upstream software licence**, plus hosting, database, backups, integration, and operations. [Project](https://dependencytrack.org/). No paid upstream upgrade was established that adds Hibou-style coverage, arbitrary commit diffs, or customer-release impact. |
| **DefectDojo** | **Community** supports parsers via file/API push, core findings workflow, deduplication within a scanner/limited across scanners, basic SLA tracking, core metrics, and bidirectional Jira. It requires your ingestion plumbing. | **Pro** for scheduled pull connectors, configurable cross-stack dedup, automated triage, risk engine, EPSS/KEV enrichment, executive BI/custom reporting, SLA enforcement, and additional ticketing integrations. Pro also advertises granular governance, Sensei AI, and beta reachability; validate exact identity and beta requirements. | [Current pricing/edition table](https://defectdojo.com/pricing): **Pro PAYG $100/month + $0.15 per finding processed**; annual volume contracts are quoted, with an AI allowance. SaaS, on-prem, and air-gap are advertised for Pro; confirm which deployment the PAYG offer covers and its AI limits. See the worked example below. |
| **Wiz** | Do not price the whole code/cloud/runtime matrix as a single entry cloud subscription or a trial. | Request a line-item entitlement list for **cloud posture/attack paths, Wiz Code, Sensor-dependent runtime validation, and Defend/CDR**. The earlier research identified separate tiers/add-ons; current public pages do not establish a complete bundle. | [Pricing](https://www.wiz.io/pricing) is a sales form: **quote required** for workload counts, code coverage, Sensor/Defend, support, and minimum commitments. Prior marketplace workload prices or third-party median contracts are not the price of this feature basket. |
| **Datadog** | An APM/Infrastructure subscription alone does not unlock every code, coverage, cloud, or security capability. | Specify **SAST, static SCA, IaC, and secrets** individually or confirm a bundle explicitly includes all four; add **Code Coverage** for coverage gates. Runtime SCA, IAST, cloud posture, Workload Protection, App/API Protection, and SIEM have separate meters. | [Annual list rates](https://www.datadoghq.com/pricing/list/): SAST **$25**, static SCA **$25**, IaC **$15**, secrets **$15**, coverage **$8**, each per committer/month. Runtime SCA **$10/host/mo**, IAST **$20/host/mo**, CSM Pro **$10/host/mo**, Workload Protection **$15/host/mo**, App/API Protection **$31/host/mo**, SIEM **$5/million analyzed events**. Bundles list at **$40/$48/$55**, but their names alone do not prove this entire scope is included. Confirm package contents, APM/agent prerequisites, container/serverless meters, and AI charges. |
| **Aikido** | Developer: **$0, 2 users, 10 repos**, limited assets and scan cadence. This is not unlimited production-team coverage. | **Basic** adds PR security review, reporting, coverage, and code-quality checks; **Pro** adds local/on-prem scanning, VM scanning, and malware detection; **Advanced** adds internal-app Broker, private-registry proxy, SIEM integration, and higher limits. Full on-prem control-plane terms must be confirmed separately from a local scanner. | [Pricing](https://www.aikido.dev/pricing): paid platform cards include **10 users**, with tier-specific repo/cloud/image limits and AI-credit allowances. The fetched dynamic page did not reliably resolve currency/billing selection and Advanced price; **confirm the configured total**, rather than reuse the old $350/$700/$1,050 figures. Pentesting/Deep Review consume credits or separately priced scope; do not treat them as unlimited in the platform fee. |

### Additional tools: purchase boundaries

| Product | What the free/base option actually provides | What you need for the credited paid capabilities | Cost basis and remaining purchase checks |
|---|---|---|---|
| **Faraday** | Community self-hosted import/parsers and pentest workspaces; the previously inspected Community code limits use to **one user**. | Commercial **Faraday Platform** for team use; confirm SSO, reporting, integrations, FaradAI/MCP, and support in the quote. Do not buy an offensive-services package assuming it automatically includes every platform module. | [Platform-only quote](https://faradaysec.com/platform-pricing/); no numeric public team price confirmed. [Services pricing](https://faradaysec.com/pricing/) separates Always On/Enterprise+ and optional Platform/OPS/CART/Enrichment/Labs modules. Community has no software fee but needs hosting and operations. |
| **Xygeni** | Free: **5 contributors, 10 repos, 200 scans/month**, SAST/SCA/secrets/IDE. Not its complete ASPM product. | **Team** adds reachability/autofix, secret revocation, IaC, CI/CD security, and containers. **Business** adds real-time malware and supply-chain compliance. **Enterprise** adds third-party ASPM ingestion; **on-prem, Code Quality/coverage, DAST, and API security are listed as optional**, not assumed included. | [Pricing](https://xygeni.io/pricing/) uses contributor/scan selectors; the fetched page leaves amounts as "Loading", so no reliable numeric total. **Enterprise + named options quote** is needed for the broad matrix basket, not the Free or Team headline. Confirm AI credits/BYO LLM and air-gap unlock terms. |
| **OX Security** | The earlier research did not establish a public free entitlement for the full platform. A trial or directory listing is not a perpetual licence. | Price **OX ASPM/scanning/connectors**, **OX Cloud** for cloud/runtime context, **VibeSec** for AI-agent controls, **Agentic Pentester** if needed, and **on-prem** separately. These product boundaries come from the earlier research; current exact bundles remain unverified. | **Quote required.** The [pricing page](https://www.ox.security/pricing/) returned HTTP 403 during this check. Earlier research describes developer/AI-user/asset/run-hour meters and a paid on-prem subscription; do not present those as freshly confirmed prices or promise every module is bundled. |
| **Arnica** | Free inventory/SBOM and code-risk reporting, but **weekly**, with no real-time PR status/merge-blocking workflow. | **Business** for real-time scanning, PR checks/blocking, secret validation/mitigation, and policy automation. **Enterprise** includes broader customization, user-triggered scans, API, Jira, and governance; some are Business add-ons. **Containers are add-ons on both paid tiers; on-prem is an Enterprise add-on**. | [Pricing](https://www.arnica.io/pricing): Business **$300/identity/year prepaid** or **$30/identity/month**; Enterprise **$600/year** or **$60/month**, still on an annual term. An identity includes users/other contributing entities with code or PR activity in **90 days**. Price container/on-prem/BYO-AI add-ons and true-ups separately. |
| **Mend** | Free Renovate CLI automates dependency updates; it is **not free Mend SAST/SCA/container scanning** or the full commercial platform. | **Mend AppSec** includes SAST, SCA/container coverage, AI fix suggestions, and dependency updates; **Renovate Enterprise** can also be bought standalone. **Mend AI** is standalone/add-on; **DAST, API Security, and EOL support** are expansions. | [Pricing](https://www.mend.io/pricing/): **quote per contributing developer**; this definition also includes people using the UI, not only code authors. Current page does not reconfirm the earlier $1,000/$300/$250 ceilings; do not use them as a current full-basket price. Hosting/services/custom terms may cost extra. |
| **Zennoxa Shield** | Free local CLI; the hosted dashboard is **free during beta**, with previously documented repo limits. CLI and hosted analysis have different capabilities. | Hosted service for dashboard/hosted-only analysis; BYO LLM costs apply where configured. No verified paid plan or entitlement guarantees continued hosted use after beta. | [Current site](https://zennoxa.com): **$0 CLI licence; post-beta hosted price unknown**. Budget CI and any model usage; do not extrapolate beta availability into an unlimited/free production service or an enterprise SLA. |

### DefectDojo: useful free record, paid automation

Calling Community "useless" is too broad: a team that already pushes scanner
reports through CI can use its aggregation, deduplication, Jira integration,
and core workflow without Pro. But it is also wrong to credit Community with
the whole vendor's automated ASPM offering.

For **scheduled connector ingestion + cross-tool correlation/dedup +
automated risk triage + executive reporting**, the relevant comparison is
**Pro**, not Community. The current pricing page puts those capabilities
behind Pro; it does not support dismissing Community merely as an outdated UI
or claiming all of its core functionality is paywalled.

For the advertised PAYG plan, let **F be findings processed in a month**:

```text
monthly Pro PAYG software charge = $100 + $0.15 × F
10,000 processed findings/month  = $1,600/month
100,000 processed findings/month = $15,100/month
```

These are formula examples, **not quotes**, and not counts of unique open
CVEs. Before budgeting, confirm how reimports/rescans, duplicates, unchanged
findings, and failed imports count. The public page says each finding taken in
and processed counts once; it does not resolve every reimport scenario.
Annual discounts, overages, Sensei allowances, retention, support, and
self-hosted/air-gap contract terms need confirmation. Add scanner licences and
operating costs: DefectDojo does not replace those scanners.

### Budget examples with explicit scope

- **GitHub, 10 active committers, both security SKUs:** `10 × ($30 + $19)`
  = **$490/month** in security licences, **plus** Team/Enterprise seats, CI
  usage, and any metered AI. Not a complete cross-forge or coverage solution.
- **Arnica, 10 billable identities, annual prepayment:** Business
  **$3,000/year** for the real-time PR workflow, or Enterprise **$6,000/year**
  for its added API/customization/governance features, **before** containers,
  on-prem, other add-ons, taxes, and identity true-ups.
- **Datadog, 10 billable committers:** buying SAST + static SCA + IaC +
  secrets + coverage **a la carte** at annual list rates is
  `10 × ($25 + $25 + $15 + $15 + $8)` = **$880/month**. This is not the cheapest
  possible bundle quote and includes **no runtime hosts, cloud security,
  SIEM events, or AI usage**. Compare a confirmed bundle against this scope,
  not against a vague "$40 Code Security" starting price.

Do not add all per-unit prices as if they shared the same denominator.
For a real procurement comparison, size developers/identities/committers,
LOC, repositories/branches, processed findings per month, cloud workloads,
runtime hosts/containers, CI usage, retention, and AI consumption. Have each
vendor identify the exact SKUs, deployment rights, support, and contractual
limits covering the required matrix rows. Unknown entitlements are a
procurement blocker, not a free feature.

## What Hibou genuinely does better

- **It follows the SDLC, not just the scan.** The same normalized data moves
  through one continuous flow: CI upload (or server-side default-branch SCA) →
  PR delta and gate → merge → release → client impact, with deployments
  recorded through the pipeline/API. The question changes shape as the code
  moves ("what did this PR add?" → "which release fixed it?" → "which clients
  still run the affected build?") without switching tools. The scanner-centric
  products stop at "finding exists"; the forge suites stop at merge.
- **The snapshot model — this is the part nothing else in the tables has.**
  Hibou's core primitive is an immutable, commit-anchored snapshot holding
  *all* security state at once: SBOM, findings, coverage, secrets. Everything
  else in the product is derived from it — PR deltas are two snapshots
  diffed, gates evaluate a snapshot, releases point at one, client impact
  walks from one. So "diff these two branches", "what exactly did this tag
  ship?", or "how has this repo trended over six months?" are plain queries,
  with tiered retention keeping history affordable. The nearest analogues
  don't reach it: Sonar keeps per-analysis *metric* history, Snyk keeps
  per-test result snapshots — neither is commit-anchored across all artifact
  types nor diffable between arbitrary refs; Dependency-Track's
  project-versions are manual copies with no commit or branch model; Faraday
  uses asset workspaces rather than commits; the forge suites show per-ref
  alert lists, never a comparison between two refs. No arbitrary ref-to-ref
  view was found in Wiz, Datadog, Aikido, Xygeni, OX Security, Arnica, Mend,
  or Zennoxa Shield; Aikido's paid multi-branch scans model each branch as a
  separate project, and OX caps multi-branch scanning at five branches per
  repository (each a separate application).
- **Near-zero configuration.** One binary, env vars, and you're serving.
  Repos onboard through an auto-created PR adding a schema-validated
  `.hibou.yaml` — which is itself optional, because defaults are usable:
  server-side default-branch dependency inventory needs no CI workflow, gates
  ship advisory-by-default, ingestion auto-detects formats (CycloneDX, SPDX,
  SARIF, five coverage formats), and login rides your forge's OAuth so there
  is no user provisioning step. The honest comparison: GHAS is equally
  one-click *if* you live on GitHub, and pipelineless apps like Arnica start
  with an SCM app install; everything else in the tables wants servers,
  profiles, CI templates, or per-scanner wiring first.
- **Your CI stays parallel.** Every input is an independent upload against
  the same snapshot: unit tests push coverage when they finish, Semgrep
  pushes SARIF when it finishes, SBOM generation runs alongside — the server
  assembles the snapshot as pieces arrive (it tracks expected vs. received
  uploads) and processes asynchronously. Contrast SonarQube, whose scanner is
  one memory-heavy analysis pass that has to run *after* tests to pick up
  coverage — a serial stage bolted onto the end of every pipeline, paid on
  every build.
- **The aggregation layer is the product, not an afterthought.** Scanner
  output goes through one normalized ingestion contract (SBOM, SARIF,
  coverage, secrets) with canonical alias merging across Hibou's advisory
  providers (OSV, Trivy, and CVE List v5, aggregating upstream NVD, GHSA, and
  distro feeds) — instead of separate dashboards disagreeing about the same
  CVE. Third-party SARIF feeds the same PR deltas and gates as
  CLI-orchestrated scanner output. Datadog accepts third-party SARIF but does
  not give it PR comments or gates; Aikido documents Checkov SARIF and a
  SonarQube connector, not generic SARIF import; Arnica, Mend, and Zennoxa
  Shield do not document generic SARIF import; Xygeni puts third-party
  ingestion on Enterprise. Wiz and OX Security do support SARIF and broad
  native scanner connectors. Veracode Risk Manager also makes multi-vendor
  aggregation, deduplication, and prioritization a core product, although
  generic SARIF upload was not established.
- **VEX is first-class, not a dismissal checkbox.** Create, import, export in
  OpenVEX/CSAF/CycloneDX; auto-VEX on component upgrade or removal; supplier
  VEX propagation with expiry; reachability analysis feeding auto-VEX. Nobody
  else in these tables except Dependency-Track treats VEX as a bidirectional
  document, and Dependency-Track doesn't generate it for you. Datadog,
  Faraday (community), Xygeni, Arnica, and Zennoxa Shield have no documented
  VEX workflow; Aikido, Mend, and OX Security export CycloneDX VEX without
  importing it (Mend explicitly discards VEX in imported SBOMs); and Wiz's
  documented VEX consumption is specific to Docker Hardened Images.
- **Downstream impact is modeled.** Releases, pipeline/API deployments, and
  *clients* are entities — "which customers are running a build affected by
  CVE-X" is a query, not a spreadsheet exercise. This is the feature the
  forge-native suites structurally cannot offer. Wiz and OX Security trace
  code to cloud deployments, Veracode Risk Manager correlates runtime/cloud
  issues to source assets and owners, and Datadog identifies impacted services, while
  Faraday has a client role on pentest workspaces, but none models software
  releases shipped to customers; neither do Aikido, Xygeni, Arnica, Mend, or
  Zennoxa Shield. No equivalent customer-release model was established for
  Risk Manager in the reviewed pages; this is not proof it cannot support one.
- **Forge-neutral by design.** One platform posting native checks to GitHub,
  GitLab, and Forgejo/Gitea — including self-hosted forges — with gates that
  are advisory by default and re-evaluate live when a finding is dismissed (no
  CI re-run to turn a check green).
  GitHub/GHES can poll without inbound webhooks; GitLab and Forgejo still need
  webhooks. Forgejo/Gitea is absent from Wiz, Aikido, OX Security, Arnica,
  and Zennoxa Shield, has only CI-upload support in Datadog, is Gitea-only in
  Xygeni, and is covered by Mend only through Renovate OSS.
- **Operationally small and genuinely self-hosted.** One binary embedding the
  SPA, Postgres, optional S3-compatible object store, Helm chart, stateless
  replicas with DB-leased workers (ADR-015), and no phone-home requirement.
  Compare with JVM+Elasticsearch footprints, SaaS-only dashboards (Zennoxa),
  Enterprise-only on-prem distributions (Aikido, Xygeni, Arnica, OX Security
  at ≥32 cores / 64 GB RAM), or air-gapped scanners that still require a
  metered online unlock (Xygeni).
- **Developer tooling.** A read-only MCP server exposes live security state to
  assistants with the API's auth model — self-hosted rather than routed
  through a vendor endpoint (unlike Faraday's or Mend's hosted MCP). VS Code
  and IntelliJ extensions use `hibou lsp`, including staged-diff secret
  checks; the CLI supports browser login and offline deliverable verification.
- **EU regulatory workflow, not just a compliance report.** CRA Article 14 and
  NIS2 Article 23 incident clocks track early warnings, notifications and final
  reports, with client document deliveries. KEV and ENISA EUVD inform exploited
  vulnerability prioritization. Wiz, Datadog, Aikido, Xygeni, and OX Security
  offer broader compliance framework reports, but no equivalent
  incident-reporting workflow was found.
- **Supply-chain cooldown and registry policy.** deps.dev cooldown,
  deprecation, and low-usage signals can be enforced via CLI pre-install
  checks (`hibou deps check`), generated native package-manager cooldown
  settings (`hibou deps cooldown init`), or the Artifactory proxy plugin.
  Aikido Safe Chain, Datadog's Supply-Chain Firewall, and Xygeni Shield
  instead wrap or intercept developer/CI installs. Chainguard reduces malware
  exposure upstream by rebuilding libraries from source.
- **Explicit triage and unrestricted team use.** Acceptances carry reasons,
  and VEX is portable evidence. AI hiding/re-scoring is not equivalent to an
  approved decision. Hibou is AGPL-3.0-only with no paid tier, seat floor,
  free-tier scan cap, or single-user limit (unlike Faraday Community's
  one-user cap, Arnica's weekly-only free tier, or Xygeni's 5-contributor /
  10-repo free cap); evaluate the AGPL-3.0 copyleft obligations rather than
  assuming open source is cost-free.

## Where Hibou honestly loses today

- **Maturity.** Pre-1.0, alpha-stage, LLM-assisted development explicitly
  disclosed, tested at dogfood scale — not thousands of orgs. Several ADRs
  remain proposed or partially implemented. Nearly every other tool in these
  tables (except early-stage Zennoxa Shield) has years of production
  hardening and a company behind it.
- **Scanning breadth.** Dependency inventory runs in-process (server-side on
  default branches and locally via `hibou deps scan`, including container
  images and archives), and `hibou scan` fetches and runs OpenGrep and
  SpotBugs/Find Security Bugs in CI. However, the catalogued OpenGrep
  community ruleset still awaits licence review and catalog-ruleset fetching
  is not yet implemented, so OpenGrep only runs with local rules today. There
  is no native IaC misconfiguration scanner (only IaC dependency inventory;
  misconfiguration findings come via SARIF), no DAST, no fuzzing, and no
  runtime protection. Aikido, OX Security, Xygeni, Mend, Arnica, and Zennoxa
  Shield all ship built-in scanning out of the box; Datadog has its own SAST
  analyzer with custom rules, and Wiz's SAST/AI SAST are in preview.
- **Automated remediation and dependency-update PRs.** Hibou does not open
  dependency-bump or security-fix PRs (ADR-050 is still proposed). Mend
  (Renovate + Remediate), OX Security, Xygeni, Snyk, Aikido, and even
  Zennoxa's `shield fix` CLI automate version bumps or code fixes. Teams using
  Hibou can run self-hosted Renovate (AGPL-3.0-only CLI) alongside it for
  dependency updates.
- **Secret scanning is young.** It orchestrates external scanners
  (Gitleaks and Betterleaks, plus built-in `hibou_pat_` detection; TruffleHog
  is disabled in shell-free server builds) behind an opt-in worker, plus
  GitHub API ingestion and CLI/IDE staged-diff checks. Full-history scans of
  very large repositories can hit the configured timeout (recorded terminally
  rather than retrying in a loop). There is no push protection at the forge
  boundary, no push-time branch mitigation like Arnica's, no partner
  revocation like GitHub's or Xygeni's, and no live secret validation (unlike
  Wiz, Datadog, Aikido, Arnica, Xygeni, and hosted Zennoxa Shield).
- **No SSO/SAML/SCIM.** Authentication is OAuth through your forge. Enterprise
  identity integration doesn't exist yet. Wiz, Datadog, OX Security, Arnica,
  Xygeni, and commercial Faraday all support SAML/SSO (with SCIM in Wiz and
  Datadog); Aikido has SAML with conflicting public tier descriptions. Forge
  OAuth does not replace enterprise identity management.
- **No observed runtime, cloud, or CI/CD-posture risk.** Wiz's Security Graph
  and paid Sensor, Datadog's Agent/tracer/IAST/SIEM, Aikido's cloud posture
  and Zen firewall, and OX Cloud combine code findings with cloud/runtime
  exposure. Veracode Risk Manager adds asset/environment context, code-origin
  correlation, and remediation coordination using third-party tools and cloud
  connectors; Hibou is not equivalent to that code-to-cloud integration.
  Arnica, OX Security, and Xygeni also audit SCM permissions,
  branch protection, or CI/CD posture; Faraday manages offensive/pentest
  workflows across hosts and services with 120 tool parsers. Hibou covers
  none of those domains, and its static Go/Java/Rust reachability is not
  evidence that a vulnerable function executed.
- **Compliance breadth, licence reporting, and enterprise operations.** Wiz,
  Datadog, Aikido, Xygeni, and OX Security map findings across many compliance
  frameworks; Mend and Arnica provide full licence-risk reporting and
  attribution workflows (Hibou has licence policies and offline CLI notice
  generation via `hibou deps notices`, but server-side notice governance is
  not yet built). Established vendors also offer certifications, paid
  support, and two-way ticketing (Jira/ServiceNow/Linear). Bitbucket, Azure
  DevOps, AWS CodeCommit, and Gerrit support are also missing.
- **AI that acts.** Aikido AutoTriage/AutoFix, Datadog Bits, Wiz's agents,
  Xygeni's AI autofix, and commercial FaradAI triage, investigate, or propose
  remediation (several features are previews). Hibou's MCP tools read state;
  they do not open fixes or perform pentests.
- **Detection, endpoint blocking, and test signals.** Aikido Safe Chain,
  Datadog's Supply-Chain Firewall, and Xygeni Shield actively intercept
  malicious or newly published installs on developer machines and CI runners,
  and Aikido Intel, Xygeni, and Mend run dedicated malware-research feeds
  (vendor timing/noise-reduction figures lack independently verified methods
  in the supplied research). Hibou's cooldown relies on generated
  package-manager settings, CI `hibou deps check`, or an Artifactory plugin.
  Datadog's PR Gates also use flaky-test signals, which Hibou does not ingest.
- **Ecosystem, licence policy, and support.** No marketplace, no consultancy
  network, no paid support, no product certifications (SOC 2, ISO 27001,
  etc.), community of approximately one team (bus factor is real), and some
  organizations block AGPL-3.0 by policy even though unmodified internal use
  carries no source-disclosure obligation.
- **Operational sharp edges.** Requires PostgreSQL 18; multi-replica
  deployments need shared artifact storage (bundled SeaweedFS, an external
  S3-compatible store, or an RWX PVC); ad-hoc advisory rescans still run as
  in-process goroutines on the receiving replica rather than a durable worker
  queue (periodic passes use a DB leader lock and cancel abandoned scans after
  35 minutes); CI skips DB-backed tests.

## Decision guide

- **You live entirely on GitHub / GitLab and can pay** → GHAS or GitLab
  Ultimate. Tightest UX, one vendor, mature scanning included.
- **You want best-in-class SCA + developer-first fixes, SaaS is fine** → Snyk.
- **You need code-quality gates and SAST with taint analysis, self-hosted** →
  SonarQube (and it can coexist with Hibou — Hibou ingests its findings via
  SARIF-producing wrappers or alongside Semgrep/CodeQL).
- **You're in a regulated industry needing an auditor-recognized SAST/DAST
  vendor with policy compliance reporting, and SaaS scanning is acceptable** →
  Veracode. Note the structural mismatch with Hibou's niche: your code and
  binaries upload to their cloud in AST upload workflows. Do not generalize
  that data flow to Risk Manager findings connectors; its self-hosted/air-gap
  entitlement was not verified.
- **You want enterprise cross-vendor ASPM with cloud/asset context, root-cause
  prioritization, and two-way remediation ticketing** → Veracode Risk Manager
  (formerly Longbow). It overlaps directly with Hibou's aggregation layer;
  confirm the Risk Manager SKU and connectors rather than pricing SAST alone.
- **You need an SBOM component/vulnerability *inventory*, proven and free** →
  OWASP Dependency-Track. Know what you're getting: it answers "which projects
  contain component X" very well, and stops there. Project-versions are the
  only release notion — no deployments, no client impact, no PR/SDLC flow —
  and triage is per-project alerting rather than decision support. There is
  no commit or branch model either: you can't compare two branches, and a
  "version" is whatever you manually uploaded, with no history of how a
  given ref evolved. It's an inventory you query, not a system that helps
  you decide what to do next.
- **You need to aggregate a zoo of scanner reports into a workflow/tracker,
  and already have CI/API upload plumbing** → DefectDojo Community is a
  usable free record and workflow. For scheduled pull connectors, cross-stack
  dedup, automated risk triage, and executive BI, evaluate **Pro** and model
  processed-findings volume, not just its $100/month PAYG base.
- **You self-host across multiple forges (including Forgejo/Gitea), need
  air-gap, care about VEX and about which deployed clients a CVE hits, and
  can tolerate pre-1.0 software** → this is exactly the gap Hibou exists to
  fill. Run it beside your existing scanners; don't run it *instead* of them.
- **Your risk is mostly in a public cloud estate and you need posture, runtime
  and attack-path context; SaaS is acceptable** → Wiz. It answers what is exposed
  in production, not which release was shipped to which customer. Budget for
  separately priced Code, Sensor and Defend add-ons.
- **You already operate Datadog APM/infrastructure monitoring and your software
  runs as services you operate** → Datadog security add-ons. They reuse runtime
  context and add IAST/in-app protection. Check per-committer/host metering,
  FedRAMP-site exclusions and third-party SARIF gating limitations.
- **You are a small/mid-size team without existing scanners and want broad,
  flat-tier-priced coverage with AI triage; SaaS is acceptable** → Aikido.
  Check seat floors, multi-branch restrictions and Enterprise on-prem terms.
  Hibou fits existing scanner consolidation, VEX import and shipped releases.
- **You run pentests and want one place for network, web, and offensive
  scanner findings** → Faraday. It is organised around hosts, services, and
  workspaces rather than commits or releases; the free Community edition is
  limited to a single user, so team use requires a commercial licence.
- **You want scanning, endpoint/CI malware blocking, and AI fixes in one
  SaaS** → Xygeni. On-prem Kubernetes, coverage thresholds, and third-party
  report ingestion are Enterprise-only, and its air-gapped scanner requires a
  metered online unlock.
- **You want commercial ASPM with 150+ connectors and code-to-cloud PBOM
  traceability, SaaS acceptable** → OX Security. On-prem is an extra
  subscription with a large minimum footprint (≥32 cores / 64 GB RAM).
- **You want pipelineless scanning with no CI changes plus SCM access
  governance (excessive permissions, stale users, branch protection)** →
  Arnica. SaaS by default (on-prem on request for Enterprise); real-time PR
  checks and merge blocking require Business+.
- **You want commercial SCA/SAST with automated update and fix PRs and full
  licence reporting** → Mend (or run the open-source AGPL-3.0 Renovate CLI
  self-hosted beside Hibou for automated dependency updates).
- **You want a free, zero-setup offline scanner binary with a built-in SAST
  engine** → Zennoxa Shield CLI; its SARIF 2.1.0 and CycloneDX/SPDX output can
  be uploaded to Hibou, keeping findings and history self-hosted while
  avoiding a hosted beta dashboard with unknown post-beta pricing.

### Complementary: hardened-artifact suppliers (Chainguard, Docker Hardened Images)

Chainguard sits upstream of Hibou: it supplies rebuilt-from-source images and
libraries with SPDX SBOMs, signatures and SLSA provenance, publishes OSV
advisories, and offers OpenVEX for libraries. Its vendor-stated CVE policy
commits to fixes after upstream patches (critical: 7 days; KEV: 1 day).
Docker Hardened Images play the same complementary role. Neither replaces a
findings-management platform for your own code.

Use hardened artifacts to reduce findings, then track what remains across
commits, PRs, releases and clients in Hibou. Supplier SBOM and supported VEX
formats are inputs Hibou can ingest; Hibou's runtime image itself uses apko/Wolfi.
That does not guarantee advisory matching for every distro package: see the
[proposed roadmap's matching-gap work](./PRODUCT-STRATEGY.md#priority-1-adoption-blockers).

Chainguard's November 2026 beta products start to overlap: Repository provides
cooldown/licence policies, Checks signs CI verdicts per commit, and Harness hunts
application vulnerabilities with AI. These are not equivalent to Hibou's
findings triage and release/client model.

- **You need provenance-backed artifacts, fewer base-image CVEs, or FIPS/STIG
  images** → evaluate Chainguard or Docker Hardened Images alongside Hibou.
  Chainguard registry mirroring is Enterprise-tier according to the supplied
  research; do not equate mirroring with an independently offline control plane.

For these complementary suppliers, price the artifact and support rights,
not an ASPM feature set:

| Supplier | Free scope | Paid scope needed for the listed enterprise capabilities | Published cost / caveats (checked 2026-12-01) |
|---|---|---|---|
| **Chainguard** | Starter: 5 users, 5 container images, 100 GB image downloads, 50,000 dependency pulls, and other limited product allowances. | Team for managed policies and higher usage; Enterprise for FIPS, custom assembly, audit logs, SSO/SCIM, contractual SLAs, and Harness. Confirm mirroring and offline distribution rights in the agreement. | [Pricing](https://www.chainguard.dev/pricing): Starter **$0/month**, Team **$500/month**, Enterprise **custom quote**. Team is not unlimited image selection or Enterprise compliance/support. |
| **Docker Hardened Images** | Community: open-source image catalogue, SBOMs, provenance, and upstream patch cadence. | Select for FIPS/STIG, SLA-backed critical-CVE fixes, and limited customizations; Enterprise for unlimited customization and broader controls. Extended Lifecycle Support requires Enterprise plus the ELS add-on. | [Plans](https://www.docker.com/products/hardened-images/#compare): Community **free**, Select **starts at $5,000/repo** (period not stated in the reviewed page; confirm), Enterprise/ELS **quote required**. Do not equate the free catalogue with paid patch SLAs or EOL coverage. |

## Non-goals (so this stays honest both ways)

Hibou deliberately does not aim to be: a proprietary scanner vendor, a hardened
artifact supplier, a SaaS, a ticketing system, an offensive-security/pentest
workspace, or a cloud/runtime/DAST product. Its bet is that scanning is being
commoditized by open source (Semgrep/OpenGrep, Trivy, Gitleaks, OSV…) and the
durable value is the normalized intelligence layer above them. Whether that bet
pays off depends on execution on the maturity gaps above — the architecture is
in place; the track record is not.

## Research sources and caveats

The November capability additions come from supplied research, not a fresh
independent audit. The 2026-12-01 update directly checked the linked Veracode
product/connector pages and the purchase/edition sources linked in the cost
tables; it did not revalidate every other capability cell. Missing
documentation is marked "not found", "not stated", or
"unverified", not treated as proof of absence. Pricing is a dated illustration,
not a quote. Preview features and hosting/tier restrictions can change. Claims
listed on third-party directories (such as OWASP's Free for Open Source
Application Security Tools page) are not stated as vendor fact where the
vendor's own pages do not confirm them.

- Veracode / Longbow: [acquisition](https://www.veracode.com/blog/veracode-advances-cloud-native-application-security-with-longbow-acquisition/),
  [Risk Manager rebranding](https://www.veracode.com/blog/introducing-veracode-risk-manager-new-chapter-aspm-built-scale/),
  [product](https://www.veracode.com/risk-manager/),
  [connectors](https://www.veracode.com/connectors).
  Vendor marketing confirms multi-source ASPM, not generic format ingestion,
  enterprise feature parity, a self-hosted entitlement, or a full-basket price.
- DefectDojo: [pricing and Community/Pro comparison](https://defectdojo.com/pricing),
  [Community scope](https://defectdojo.com/community),
  [Community documentation](https://docs.defectdojo.com/get_started/open_source/).
  PAYG and annual volume contracts differ; reimport billing and deployment/AI
  terms need confirmation. The vendor comparison describes Pro governance
  but is not proof Community lacks every authentication/RBAC/audit mechanism.
- Purchase boundaries: [SonarQube Server](https://www.sonarsource.com/plans-and-pricing/sonarqube/),
  [GitHub feature prerequisites](https://docs.github.com/en/get-started/learning-about-github/about-github-advanced-security),
  [GitHub prices](https://github.com/security/plans),
  [GitHub billing](https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security),
  [GitLab](https://about.gitlab.com/pricing/),
  [Snyk](https://snyk.io/plans/),
  [Snyk Broker](https://docs.snyk.io/platform-administration/snyk-broker/snyk-broker),
  [Dependency-Track](https://dependencytrack.org/).
  Links in the purchase tables are the sources for their named entitlements;
  dynamic price selectors, icon-only tables, and custom quotes are not
  silently interpreted as complete numeric offers.
- Wiz: [code security](https://www.wiz.io/platform/code),
  [cloud platform](https://www.wiz.io/platform),
  [Google acquisition announcement](https://www.googlecloudpresscorner.com/2026-03-11-Google-Completes-Acquisition-of-Wiz).
  Detailed Wiz documentation requires login; most claims are vendor-stated.
- Datadog: [Code Security and site restrictions](https://docs.datadoghq.com/security/code_security/),
  [third-party SARIF limitations](https://docs.datadoghq.com/security/code_security/troubleshooting/),
  [static SCA/SBOM input](https://docs.datadoghq.com/security/code_security/software_composition_analysis/setup_static/),
  [pricing](https://www.datadoghq.com/pricing/list/).
- Aikido: [CI API](https://help.aikido.dev/pr-and-release-gating/cli-for-pr-and-release-gating/aikido-ci-api),
  [SBOM/VEX export](https://help.aikido.dev/compliance-and-reporting/licenses-and-sbom-overview/sbom-and-vex-export),
  [multi-branch scanning](https://help.aikido.dev/code-scanning/miscellaneous/support-for-multi-branch-scanning),
  [local scanning](https://help.aikido.dev/code-scanning/local-code-scanning).
  SAML tier descriptions conflict; broad AI accuracy claims are not independently verified.
- Chainguard: [CVE policy](https://www.chainguard.dev/legal/cve-policy),
  [image SBOMs](https://edu.chainguard.dev/chainguard/containers/how-to-use/retrieve-image-sboms/),
  [OSV feed announcement](https://osv.dev/blog/posts/announcing-chainguard),
  [pricing and plans](https://www.chainguard.dev/pricing).
- Faraday: [site](https://www.faradaysec.com/),
  [docs](https://docs.faradaysec.com/),
  [Community repository](https://github.com/infobyte/faraday) (checked at v5.25.4),
  [faraday_plugins](https://github.com/infobyte/faraday_plugins),
  [current platform quote](https://faradaysec.com/platform-pricing/).
  Many docs pages omit edition boundaries; the community code enforces a
  one-user limit despite "truly multiuser" wording in the README/OWASP listing;
  commercial pricing is not public.
- Xygeni: [site](https://xygeni.io/),
  [pricing](https://xygeni.io/pricing/),
  [docs index](https://docs.xygeni.io/llms.txt),
  [Shield](https://docs.xygeni.io/xygeni-products/xygeni-shield),
  [on-premise](https://docs.xygeni.io/xygeni-distributions/on-premise),
  [air-gapped scanning](https://docs.xygeni.io/xygeni-scanner-cli/xygeni-cli-overview/airgapped-scanning).
  Paid pricing still did not render fully on 2026-12-01; Enterprise's on-prem,
  DAST, API Security, and Code Quality are listed as optional. Shield tier, reachability languages,
  advisory sources, SARIF export, and hosting location are not stated; OWASP's
  free-for-OSS listing is unconfirmed on Xygeni's pricing page; marketing
  reduction percentages lack published methods.
- OX Security: [site](https://www.ox.security/),
  [pricing](https://www.ox.security/pricing/),
  [supported languages](https://docs.ox.security/supported-languages-and-frameworks.md),
  [deployment](https://docs.ox.security/get-started/onboarding-to-ox/prerequisites-and-access/ox-deployment.md),
  [MCP](https://docs.ox.security/api-documentation/api-reference/model-context-protocol.md).
  No public prices or free-tier terms (OWASP's free-for-OSS listing is
  unconfirmed by OX); MCP and runtime library signals are early access; SOC 2
  and Gartner Magic Quadrant claims come from OX's site and the underlying
  reports were not read; funding and customer figures are from May 2025 press.
  The pricing page returned HTTP 403 on 2026-12-01; current module entitlements
  and prices were not independently reconfirmed.
- Arnica: [site](https://www.arnica.io/),
  [pricing](https://www.arnica.io/pricing),
  [security](https://www.arnica.io/company/security),
  [docs index](https://docs.arnica.io/arnica-documentation/llms.txt).
  The 2026-12-01 pricing table confirms paid real-time workflows and separate
  container/on-prem add-ons; exact add-on totals still require a quote.
  ISO 27001 wording conflicts
  between the pricing FAQ ("certification") and security page ("framework");
  excessive-permissions docs were removed during review; container, ASPM, and
  agentic-pentesting pages were not read.
- Mend: [platform](https://www.mend.io/mend-platform/),
  [pricing](https://www.mend.io/pricing/),
  [trust](https://www.mend.io/trust/),
  [reachability requirements](https://docs.mend.io/platform/latest/sca-reachability-technical-requirements),
  [SBOM import](https://docs.mend.io/platform/latest/update-a-project-using-an-sbom-import),
  [Renovate CLI](https://github.com/renovatebot/renovate).
  The 2026-12-01 page no longer confirms the previously supplied "up to"
  numeric ceilings; the cost tables use a contributing-developer quote.
  On-premises terms, gate
  configuration, notifications, KEV use, and vendor terms for the OWASP-listed
  free GitHub.com OSS app were not confirmed; Renovate CLI is AGPL-3.0-only
  while Renovate CE/EE are closed-source under an EULA.
- Zennoxa Shield: [site](https://zennoxa.com/),
  [CLI](https://zennoxa.com/cli),
  [benchmark](https://zennoxa.com/benchmark),
  [Shield repository](https://github.com/Zennoxa/shield) (checked at v0.8.0).
  Post-beta pricing, company details, data location, and retention are not
  stated; SAST benchmark scores are self-reported with the scoring script
  unpublished; more than half of `/docs` was not read.

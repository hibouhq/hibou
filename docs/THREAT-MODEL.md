# Hibou Threat Model

Last updated: December 2026
Version: 1.3
Scope: This document covers Hibou's production and development attack surface as implemented in the Go API server, embedded SPA, PostgreSQL data store, forge integrations, webhook ingestion, upload pipeline, notification system, MCP endpoint, and supported deployment patterns. Version 1.2 adds the opt-in managed Kubernetes workload boundary in ADR-056. The remaining baseline reflects the October 2026 review; this update does not claim a fresh audit of unrelated components.

## Executive Summary

Hibou is a multi-tenant DevSecOps platform that ingests security artifacts such as SBOMs, SARIF, VEX documents, and generic findings; correlates them with repository and release context; and exposes that state through a web UI, REST API, CLI, and built-in MCP server. The platform's highest-value assets are authentication material, tenant-scoped security findings, integration secrets, audit evidence, and the integrity of repository-to-snapshot lineage. This threat model uses STRIDE to evaluate those assets across Hibou's main trust boundaries: browser to SPA, Internet to ingress, ingress to application, application to PostgreSQL, application to Trivy and forge APIs, and MCP clients to the MCP server.

The strongest built-in controls already present in the codebase are transport-aware session cookie settings derived from `HIBOU_BASE_URL`, HMAC-signed session and OAuth state cookies in `internal/auth/auth.go`, API key hashing in `internal/auth/middleware.go`, a hybrid authorization model that combines handler-level org-role checks with Casbin-backed enforcement in some paths, mandatory forge webhook HMAC validation plus per-provider IP allowlisting and rate limiting in `internal/server/server.go` and `internal/server/ipallowlist.go`, upload size enforcement in `internal/server/uploads.go`, audit logging intended to provide append-only operational history, and SSRF protection for outbound notifications in `internal/notify/dispatcher.go`. The container image also reduces runtime attack surface by using a shell-free Wolfi base image built with apko from a lockfile (`apko.yaml`, `apko.lock.json`) and static binaries built with `CGO_ENABLED=0`.

The key residual risks are concentrated around configuration mistakes and exposure management rather than obviously unsafe default code paths. Outside development mode, the server refuses to start with the shipped default or a short `HIBOU_SESSION_SECRET`, with an empty `HIBOU_BASE_URL`, or with a forge that has no webhook secret; sessions are revocable per user; the MCP listener and `/api/v1/auth/dev-login` are development-only by default. The remaining important risks are long-lived bearer API keys; permissive IP-allowlist behavior while a dynamic forge IP list has not loaded yet (HMAC validation still applies); operational risk from running Docker Compose with default development credentials; and the general blast radius of compromised CI runners or compromised forge applications that legitimately possess secrets and upload authority. These risks are tractable, but they require deployment hardening and regular review.

## System Overview

Hibou is implemented as a single Go binary with multiple personalities. In server mode, it serves an embedded SPA, hosts the REST API, processes uploads and webhooks, writes to PostgreSQL, dispatches notifications, and optionally starts a second HTTP listener for the MCP server. The main HTTP server is initialized in `cmd/serve.go` and `internal/server/server.go`. Authentication is handled through OAuth/OIDC providers and bearer API keys. Authorization is hybrid: many handlers perform direct organization membership and role checks, while some paths use Casbin-backed policy enforcement. Production deployment is expected on Kubernetes via the Helm chart, while local development uses Docker Compose with PostgreSQL, Forgejo, and Trivy.

```text
                                Trust Boundary TB-1
                         Internet / CI / MCP clients / browsers
     +-----------+        +-------------+        +-------------------+
     | Browser   |<------>| Ingress/TLS |<------>| CI runners        |
     +-----+-----+        +------+------+        +---------+---------+
           |                       |                         |
           | TB-0                  | TB-2                    |
           v                       v                         v
     +-------------------------------------------------------------+
     | Hibou API + Embedded SPA + Workers                          |
     | - chi router, auth middleware, webhook protection           |
     | - upload parsing and snapshot creation                      |
     | - RBAC checks, audit logging, notification dispatch         |
     +-----------+-------------------+-------------------+---------+
                 |                   |                   |
                 | TB-3              | TB-4              | TB-5
                 v                   v                   v
       +----------------+   +-------------------+   +----------------+
       | PostgreSQL     |   | Trivy / OSV / NVD |   | Forge APIs     |
       | system of      |   | enrichment        |   | OAuth/webhooks |
       | record         |   +-------------------+   +----------------+
       +----------------+
                 |
                 | TB-6
                 v
       +----------------+
       | Artifact store |
       | filesystem     |
       +----------------+

                     Separate listener when enabled (TB-7)
                          +--------------------------+
                          | MCP HTTP server          |
                          | internal/mcp + queries   |
                          +--------------------------+
```

### Security-Relevant Implementation Notes

- Session cookie name: `hibou_session`
- OAuth state cookie name: `hibou_oauth_state`
- Main server listener: `HIBOU_HOST` + `HIBOU_PORT`
- MCP listener: `HIBOU_MCP_ENABLED` (defaults to on only in development) + `HIBOU_MCP_PORT`
- Database connection string: `HIBOU_DATABASE_URL`
- Upload ceiling: `HIBOU_MAX_UPLOAD_SIZE`
- Artifact storage path: `HIBOU_ARTIFACT_PATH`
- Forge secrets and policy: `HIBOU_FORGE_N_CLIENT_ID`, `HIBOU_FORGE_N_CLIENT_SECRET`, `HIBOU_FORGE_N_WEBHOOK_SECRET`, `HIBOU_FORGE_N_IP_ALLOWLIST`, `HIBOU_FORGE_N_RATE_LIMIT_RPS`, `HIBOU_FORGE_N_ALLOWED_CIDRS`
- Session signing secret: `HIBOU_SESSION_SECRET`

## Asset Inventory

| Asset | Why it matters | Primary location / path | Main threats |
| --- | --- | --- | --- |
| User credentials and OAuth tokens | Initial identity proof for interactive login | Forge provider flow, `internal/auth/auth.go` | Spoofing, token theft, forge compromise |
| Session tokens | Authenticated browser session for UI and API | `hibou_session` cookie | Spoofing, information disclosure |
| API keys | Non-interactive bearer credentials for CLI and CI | `Authorization: Bearer`, DB hash lookup in `internal/auth/middleware.go` | Brute force, leakage, replay |
| SBOM, SARIF, VEX, findings payloads | Core customer security data and provenance | Upload APIs, snapshots, artifact store | Tampering, exfiltration, DoS |
| Vulnerability and dependency intelligence | Drives prioritization and compliance outputs | PostgreSQL, Trivy, OSV, NVD derived state | Tampering, stale data, disclosure |
| PostgreSQL data | System of record for tenants, policy, findings, audit logs | `HIBOU_DATABASE_URL` target | Tampering, disclosure, DoS |
| Forge secrets | Required for OAuth, GitHub App mode, webhook validation | `HIBOU_FORGE_N_*` env vars / secrets | Disclosure, spoofing, privilege escalation |
| Artifact store contents | Raw upload evidence and derived artifacts | Filesystem under `HIBOU_ARTIFACT_PATH` | Tampering, deletion, disclosure |
| Audit logs | Accountability for admin and system actions | `audit_logs` table, documented as append-only operational history but not DB-enforced immutable storage | Repudiation, tampering |
| MCP tools and responses | AI-accessible security state and actions | `cmd/serve.go`, `internal/mcp` | Data leakage, privilege misuse |
| Notification configurations | Outbound destinations and operational alerts | Integrations table, dispatcher | SSRF, repudiation, disclosure |

## Trust Boundaries

```text
TB-0  Browser <-> SPA assets served by Hibou
TB-1  Internet <-> Ingress / TLS termination
TB-2  Ingress <-> Hibou application server
TB-3  Hibou application <-> PostgreSQL
TB-4  Hibou application <-> Trivy / OSV / NVD services
TB-5  Hibou application <-> Forge APIs and webhook senders
TB-6  Hibou application <-> Local artifact filesystem
TB-7  MCP clients <-> Dedicated MCP listener
```

1. Internet to ingress: public network entry for browsers, CI runners, and webhook senders. Main risks are spoofing, flood traffic, and TLS or routing mistakes.
2. Ingress to application: reverse proxy headers influence request handling. `internal/server/server.go` uses `middleware.ClientIPFromXFFTrustedProxies(1)`, so proxy trust configuration matters.
3. Application to database: all tenant data, API keys, RBAC policies, and audit logs cross this boundary.
4. Application to Trivy: scanner and enrichment results influence downstream findings. Availability and trust in returned data matter.
5. Application to forge APIs: OAuth exchanges, repository discovery, webhook validation, and commit status updates cross this boundary.
6. Application to MCP clients: a separate listener can expose privileged read or action capabilities to AI tooling.
7. Browser to SPA: user-controlled browsers receive static assets and cookies; XSS and token exposure risks concentrate here.

## Threat Actors

| Actor | Capability | Likely goals | Relevant surfaces |
| --- | --- | --- | --- |
| External attacker | Unauthenticated Internet access, commodity tooling | Account compromise, data exfiltration, service disruption | Public ingress, OAuth endpoints, webhook routes, upload endpoints |
| Malicious insider | Legitimate Hibou user or cluster operator | Tenant data theft, role escalation, evidence tampering | API, RBAC administration, database access, Kubernetes secrets |
| Compromised CI runner | Valid API key and repository context | Poison uploads, flood service, exfiltrate data reachable with token | Upload APIs, CLI token workflows, public endpoint |
| Compromised forge | Control of OAuth or webhook sender identity | Fake events, token abuse, repository state manipulation | OAuth callbacks, webhook routes, GitHub App flows |
| Supply chain attacker | Control over dependency, container, or external scanner update path | Execute code, poison results, persist in build or runtime | Go modules, npm packages, Trivy image, base images |

## STRIDE Analysis

### Spoofing

| ID | Threat | Affected components | Severity | Likelihood | Existing mitigations | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| S-1 | OAuth state forgery against `/api/v1/auth/callback` to bind an attacker-controlled authorization code to a victim browser session. Relevant to OWASP A07:2021 Identification and Authentication Failures. | Browser, auth handlers, forge provider callbacks | High | Medium | `internal/auth/auth.go` generates 32-byte random state, stores it in an HMAC-signed `hibou_oauth_state` cookie with 10-minute lifetime, validates provider ID and timestamp, then clears the cookie on success. Cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` when `HIBOU_BASE_URL` is HTTPS. | If `HIBOU_BASE_URL` is left blank or HTTP in front of a misconfigured proxy, cookies may be less protected. Stateless state handling still depends entirely on `HIBOU_SESSION_SECRET` secrecy. |
| S-2 | Session cookie theft or replay via browser compromise, proxy logging, or XSS elsewhere in the deployment. | Browser, session middleware, reverse proxies | High | Medium | Session cookie is HMAC-signed in `internal/auth/auth.go`, `HttpOnly`, `SameSite=Lax`, and optionally `Secure`. Expiry is 7 days. User record is reloaded from DB each request. Each session carries the user's session epoch: logout bumps it server-side, which invalidates every outstanding session of that user, and revoking a user bumps it and revokes the user's API keys. | Cookie contents are not encrypted, only integrity-protected. Revocation is per user, not per individual session. |
| S-3 | API key brute force or credential stuffing against bearer-token protected upload and API routes. | API, `authenticateBearerToken`, DB | High | Low | API keys are hashed before lookup with `store.HashAPIKey`, so plaintext secrets are not stored. Expiry is enforced when set, and last-used timestamps are recorded. | No explicit global auth rate limit is visible in the reviewed paths. Long-lived CI tokens remain high-value bearer secrets if leaked. |
| S-4 | Webhook sender spoofing to fake push or PR events. | `/api/v1/webhooks/{provider}`, forge integrations | High | Medium | Provider-specific `ValidateWebhookPayload` enforces HMAC validation. Outside development, startup refuses a forge without `HIBOU_FORGE_N_WEBHOOK_SECRET` and a secret-less delivery fails closed. `webhookProtection` adds optional per-provider IP allowlisting and rate limiting. GitHub IPs auto-refresh every 6 hours from `/meta`. | `internal/server/ipallowlist.go` allows requests until the dynamic allowlist loads successfully, so first-start posture depends on webhook secret validation alone. Weak or reused webhook secrets weaken the check. |
| S-5 | Forged upload identity by reusing a stolen CLI or CI API key to submit malicious findings under a legitimate repository. | Upload API, snapshots, audit trail | High | Medium | Uploads require bearer authentication and validate repository/ref payload structure before snapshot creation. Audit and snapshot lineage preserve actor association. | API keys are bearer-only; there is no request signing or workload identity binding. A compromised runner can impersonate the pipeline until key rotation. |
| S-6 | Forged `hibou_session` and `hibou_oauth_state` cookies when `HIBOU_SESSION_SECRET` is left at the shipped default value `change-me-in-production`. Anyone who knows the default can mint valid cookies and bypass normal login. | Browser sessions, OAuth callback flow, auth middleware | Critical | Low | Cookies are HMAC-signed and time-bounded. Outside development mode, startup refuses an empty secret, the shipped default, or a secret shorter than 32 bytes. | A deployment run with `HIBOU_DEVELOPMENT` set still accepts the default; never expose development mode. A leaked secret must be rotated (rotation invalidates all sessions). |
| S-7 | Device-code phishing ([ADR-043](adr/043-cli-browser-login-device-flow.md)): an attacker runs `hibou login` and sends a signed-in victim the `/device?user_code=…` link, hoping they approve and hand over a token. Relevant to OWASP A07:2021. | `/api/v1/auth/device/*`, `/device` page, API keys | High | Medium | Approval is an explicit click on a page that shows the code to compare, the requesting IP, device name and age, with a warning; nothing is auto-approved. Codes live 10 minutes. The token is user-owned, preset-scoped (never admin; `triage:write` only if the victim picks the IDE triage preset, which is never preselected, and triage still needs the org admin role), capped by the victim's role in each org, listed and revocable under Settings › API Keys, and its mint is audited (`device.approve`, `token.create` via `device_flow`). Orgs can cap login tokens at read-only or block them (`login_tokens` setting). Approval is session-only; a token can never approve a token. | Cannot be eliminated by design: a victim who approves without reading grants the attacker their read access and upload rights until revoked. |

### Tampering

| ID | Threat | Affected components | Severity | Likelihood | Existing mitigations | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| T-1 | SBOM or SARIF payload tampering in transit or at source to hide vulnerable components or inject false findings. Relevant to OWASP A08:2021 Software and Data Integrity Failures. | Upload pipeline, snapshot creation, downstream analysis | High | Medium | TLS is expected at ingress. Upload handlers enforce auth, normalize request context, and preserve raw artifact lineage. Deduplication and snapshot immutability reduce accidental overwrite risk. | Hibou trusts authenticated uploaders for content truthfulness. It does not cryptographically attest uploaded artifacts or verify provenance by default. |
| T-2 | Database record manipulation to alter severity, role assignments, audit evidence, or tenant ownership. | PostgreSQL, RBAC adapter, findings state | Critical | Low | SQL access is mediated through store queries and Casbin adapter paths. Schema comments position audit logs as append-only operational history. | A DB administrator or compromised application pod with DB credentials can still tamper directly unless DB-level least privilege, append-only controls, backups, and monitoring are in place. |
| T-3 | Artifact storage tampering or deletion on the local filesystem under `HIBOU_ARTIFACT_PATH`. | Filesystem object store, retention worker | High | Medium | Artifact storage is at least isolated behind application code, and retention runs through a controlled worker. | Filesystem storage lacks intrinsic object immutability or integrity verification. Host or pod compromise can alter or remove evidence without cryptographic detection. |
| T-4 | Webhook payload modification between sender and Hibou. | Forge webhooks, repo/ref state updates | High | Low | Forge HMAC validation in provider implementations rejects modified payloads; outside development a webhook secret is mandatory. Optional IP allowlists reduce attack surface. | If secrets are weak or reused, tampering resistance drops to network-level protections only. |

### Repudiation

| ID | Threat | Affected components | Severity | Likelihood | Existing mitigations | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| R-1 | Unlogged administrative actions such as org setting changes, repo enrollment changes, or integration edits. | Org settings, repo admin, integrations | High | Medium | Reviewed server handlers call `CreateAuditLog` with actor, IP, and user-agent context. `internal/server/settings.go` records old and new settings. Schema comments describe `audit_logs` as append-only operational history. | Coverage is strong but not obviously universal across every handler in the codebase. New routes can be added without audit logging unless review discipline enforces it, and the database does not enforce immutable audit storage on its own. |
| R-2 | Upload origin disputes where a pipeline denies sending a malicious or malformed artifact. | Upload APIs, snapshot lineage | Medium | Medium | Uploads are tied to authenticated users/API keys; API key last-used timestamps are updated; snapshots preserve repository/ref/commit metadata. | Without workload identity, signed provenance, or per-request signatures, Hibou can prove which key was used, not which exact runner or job possessed it. |
| R-3 | Notification delivery disputes about whether an alert was sent or failed. | Notification dispatcher, integrations | Medium | Medium | `internal/notify/dispatcher.go` writes audit logs containing event type, body, destination status, and error context for both success and failure. Integration health is updated with failure counts and timestamps. | The audit trail reflects Hibou's send attempt, not independent proof of downstream system receipt or human acknowledgement. |

### Information Disclosure

| ID | Threat | Affected components | Severity | Likelihood | Existing mitigations | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| I-1 | Database credential exposure through environment leaks, Helm misconfiguration, or debug output. | Application config, Kubernetes secrets, Docker Compose | Critical | Medium | Secrets are expected to be injected via Kubernetes secrets or environment variables. The shell-free runtime image reduces interactive shell exposure. | `internal/config/config.go` has permissive development defaults, and `docker-compose.yml` uses `hibou:hibou` credentials. Production hardening is an operator responsibility. |
| I-2 | API key leakage in logs, CI output, or browser storage. | CLI, CI workflows, HTTP headers | High | Medium | API keys are hashed at rest and never need to be stored in browser cookies. | Bearer tokens still appear in process environments, CI secret stores, or reverse proxy logs if mishandled. No proof-of-possession control exists. |
| I-3 | Exfiltration of SBOM, findings, or vulnerability data across tenant boundaries. Relevant to OWASP A01:2021 Broken Access Control. | REST API, SPA, RBAC, database queries | Critical | Medium | Multi-tenancy is a first-class design goal. Reviewed handlers commonly gate access with direct org membership and role lookups, and some paths use Casbin-backed policy checks. Most API routes are nested under org/repo scoping. | This remains a high-impact class because the authorization model is split across handler logic and policy enforcement. Any IDOR, missing role check, or drift between those mechanisms would directly expose customer security posture. Broad regression testing is required. |
| I-4 | Session token exposure through insecure transport or misconfigured cookie policy. | Browser, ingress, auth config | High | Low | `CookieSecure()` derives secure-cookie behavior from `HIBOU_BASE_URL`; cookies are `HttpOnly` and `SameSite=Lax`. Outside development, `hibou serve` refuses an empty or non-absolute `HIBOU_BASE_URL` and warns on plain `http://`. | A plain-http base URL, or TLS terminated incorrectly in front of an https base URL, still weakens cookie protection. |
| I-5 | Forge secret leakage, including webhook secret, client secret, GitHub App private key, or app ID metadata. | Environment secrets, Kubernetes, CI | Critical | Medium | Secrets are logically separated by forge index and expected to reside in secret stores. What a leaked App key can do is bounded by E-7: the tier, a selected-repository installation and forge rulesets confining the App to `hibou/*` branches. | Hibou does not provide an in-process secret manager. Any pod exec, env dump, or misconfigured secret projection can expose forge credentials. A leaked key mints tokens with everything the App was granted, whatever Hibou's own token narrowing; rotate it on suspicion (ADR-052). |
| I-6 | MCP data leakage if the dedicated MCP listener is exposed beyond intended clients or mapped to overly broad tool permissions. | MCP server, AI clients | High | Medium | MCP runs on a separate listener from the main API and routes through service-layer abstractions rather than direct DB access. | `HIBOU_MCP_ENABLED` defaults to on only in development; enabling it elsewhere logs a warning. When enabled, exposure depends on network policy and whatever auth the MCP HTTP wrapper enforces. Operators must treat this as a sensitive admin interface. |
| I-7 | Disclosure of public package source-repository identifiers to OpenSSF Scorecard when enriching dependency inventory. | Package metadata, Scorecard API, outbound HTTP | Medium | Low | Only GitHub project keys derived from components in the advisory-scanned snapshots are queried. Private inventory memberships are excluded before lookup; package names, source code, findings and credentials are not sent. One result is cached per project key and shared across repositories. `HIBOU_SCORECARD_ENABLED=false` disables the provider. | Source URLs are taken from public package metadata and are not independently checked for repository visibility; a public package may declare a non-public GitHub source URL. The external API may retain requests according to its own policy. Operators with this concern should disable Scorecard or route it through a controlled egress proxy. |

### Denial of Service

| ID | Threat | Affected components | Severity | Likelihood | Existing mitigations | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| D-1 | Upload flood using valid or invalid credentials to create excessive parse and persistence work. | Upload APIs, DB, artifact store, workers | High | Medium | Upload body size is capped with `http.MaxBytesReader` using `HIBOU_MAX_UPLOAD_SIZE`. Auth is required for uploads. | No reviewed global per-user upload rate limit exists. A valid API key can still generate costly workload within the allowed size limit. |
| D-2 | Webhook flood from Internet sources or botnets. | Webhook routes, logs, DB | High | Medium | Optional per-provider per-IP rate limiting via `HIBOU_FORGE_N_RATE_LIMIT_RPS`, plus IP allowlists and HMAC validation. `ReadHeaderTimeout` is set to 10 seconds. | If rate limiting is not configured, a public webhook route still absorbs request parsing and signature validation work. Distributed traffic can bypass per-IP controls. |
| D-3 | Large payload parsing or decompression pressure from oversized SBOM/SARIF documents. | Upload handlers, parsers, memory | High | Medium | Max request size is enforced before JSON decode. | Valid but complex payloads under the size limit can still consume CPU and memory during parsing and normalization. |
| D-4 | Database connection exhaustion or slow-query amplification. | PostgreSQL, API server | High | Medium | Readiness checks and graceful shutdown exist; application paths reuse a single DB handle. | No reviewed query budget, per-tenant quota, or circuit breaker protects against pathological heavy query patterns. |
| D-5 | Trivy scanner overload or external dependency slowdown leading to stale analysis. | Trivy, scan workers, notifications | Medium | Medium | Trivy is optional but expected; stale scan checker and notifications provide visibility. | Hibou depends on external availability for enrichment quality. A degraded Trivy service can back up analysis pipelines. |

### Elevation of Privilege

| ID | Threat | Affected components | Severity | Likelihood | Existing mitigations | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| E-1 | Authorization bypass through missing handler checks, direct-role logic mistakes, or inconsistent object scoping across the mixed authorization model. | REST API, org/repo handlers, Casbin-backed paths | Critical | Medium | Reviewed handlers often use `GetOrgMemberRole` and explicit role checks, while some paths rely on Casbin-backed enforcement. Org-scoped roles include `admin`, `developer`, `release_manager`, `auditor`, `viewer`. | Authorization is only as strong as route-by-route coverage and consistency between hand-written checks and policy-backed paths. A single missed or divergent handler becomes a direct privilege boundary failure. |
| E-2 | Tenant isolation breach through IDOR on organization, repository, client, or snapshot identifiers. | API routes, DB lookups, UI | Critical | Medium | Route structure is largely tenant-aware, and the data model is designed around org-rooted hierarchy. | This remains a primary residual risk because UUIDs and slugs alone do not enforce authorization. Thorough negative tests are required. |
| E-3 | Admin role escalation by a malicious insider editing role bindings or policy storage. | Org member management, Casbin grouping policies, DB | High | Low | Role assignments are mediated through server handlers and stored centrally; admin changes can be audited. | Operators with direct DB access or compromised app credentials could still elevate privileges out of band. |
| E-4 | MCP tool abuse to access or mutate more data than an API user should reach. | MCP server, AI agent integrations | High | Medium | The design intent is for MCP tools to reuse the same API/service-layer rules rather than bypass them. | MCP introduces a second control plane. Its exposure, auth model, and tool granularity require explicit review whenever new MCP tools are added. |
| E-5 | Insecure direct object reference on org/repo resources that allows cross-tenant reads or writes with otherwise valid auth. Mapped to OWASP A01:2021 Broken Access Control. | Org, repo, client, release, snapshot endpoints | Critical | Medium | Nested resource routing, RBAC, and auditability reduce accidental misuse. | This class is too important to mark closed without dedicated authorization tests for every major route family. |
| E-6 | Exposure of `/api/v1/auth/dev-login` in a deployment that has no forge providers configured. The route creates or reuses a local `dev-admin` user and issues an authenticated admin session cookie. | Auth routes, zero-provider deployments, Docker Compose-style environments | High | Low | `DevLoginHandler` refuses requests unless the server runs in development mode with no forge provider configured. | A development-mode deployment exposed beyond localhost or a trusted private network effectively exposes one-step admin login. Never expose development mode. |
| E-7 | Forge write access abused through a stolen GitHub App key, a compromised Hibou, or a confused-deputy bug acting on the wrong repository (ADR-052). | Forge layer, GitHub App installation, installation tokens | Critical | Low | Every installation token is minted for one repository and only the permissions of the operation (`internal/forge/github_tokens.go`), capped by `HIBOU_FORGE_N_TIER` (read, report, propose); a write above the tier is refused before any forge call. Hibou writes only to `hibou/*` branches (`CheckWriteBranch`), on every forge. The documented setup installs the App on selected repositories and, for the propose tier, adds rulesets that restrict every other branch to human roles. Onboarding pull requests are audit-logged with their user. Hibou checks every 6 hours, with Metadata: read only, that the forge confines its identity (rules on other branches and the default branch, whether the App can bypass them, and whether it administers the repository and so could delete them) and reports gaps in the log, the `hibou_forge_unconfined_repositories` metric and an instance-admin endpoint (`internal/forge/github_confinement.go`, `forgejo_confinement.go`). | A stolen key is not bound by Hibou's narrowing: with propose it can open pull requests on `hibou/*` branches, which a person must approve; without the rulesets (GitHub Free private repositories cannot have them) it can push wherever the App's permissions allow. The confinement check reports a missing rule within 6 hours but does not prevent it; on Forgejo, branches that do not exist yet are not verifiable with the recommended Write-only bot user, by design. Membership verification still uses account-wide tokens. |
| E-8 | A Hibou user triggers forge writes on repositories they do not maintain. | Onboarding and remediation pull requests | Medium | Low | Writes are limited to `hibou/*` branches and open pull requests that the repository's maintainers review; every onboarding pull request is audit-logged with the requesting user. | An org admin in Hibou can open an onboarding pull request on any repository of the org; the forge's review is the control. |

## Data Flow Analysis

### 1. OAuth Login Flow

```text
Browser -> GET /api/v1/auth/login?provider=X
        -> Hibou generates random state and HMAC-signed oauth cookie
        -> Browser redirected to forge OAuth authorization endpoint
Forge   -> callback with code + state
Browser -> GET /api/v1/auth/callback?provider=X&code=...&state=...
Hibou   -> validates cookie signature + timestamp + provider
        -> exchanges code for provider token
        -> reads user identity from forge
        -> upserts user in PostgreSQL
        -> sets signed hibou_session cookie
```

Controls applied:

- OAuth state randomness and HMAC validation in `internal/auth/auth.go`
- `HttpOnly`, `SameSite=Lax`, and conditional `Secure` cookie flags
- Session lifetime limit of 7 days
- Provider-specific callback URL generation from `HIBOU_BASE_URL` or forwarded headers

### 2. SBOM / SARIF Upload Flow

```text
CI runner or CLI -> POST /api/v1/upload with Bearer API key
                 -> SessionAuth loads API key user from hashed lookup
                 -> Hibou enforces MaxBytesReader using HIBOU_MAX_UPLOAD_SIZE
                 -> JSON decoded and request normalized
                 -> artifact content base64-decoded and type auto-detected
                 -> snapshot created and processing pipeline continues
                 -> raw lineage and status stored in PostgreSQL / artifact store
```

Controls applied:

- Bearer auth in `internal/auth/middleware.go`
- Request size cap in `internal/server/uploads.go`
- Input validation and format detection before processing
- Snapshot lineage for traceability and post-incident review

### 3. Webhook Processing Flow

```text
Forge -> POST /api/v1/webhooks/{provider}
      -> optional IP allowlist middleware
      -> optional per-IP rate limiter
      -> provider HMAC verification (secret mandatory outside development)
      -> event type header extraction
      -> payload parsed into push / PR event
      -> repository lookup and ref state update in PostgreSQL
```

Controls applied:

- `webhookProtection` middleware in `internal/server/server.go`
- GitHub dynamic `/meta` CIDR refresh and optional static CIDRs in `internal/server/ipallowlist.go`
- Provider `ValidateWebhookPayload()` before any state mutation in `internal/server/webhooks.go`; a forge without a webhook secret fails closed outside development

### 4. MCP Tool Call Flow

```text
MCP client -> dedicated MCP HTTP listener (separate port; off by default outside development)
           -> internal/mcp server instance
           -> service/store queries for tenant data and analysis
           -> structured tool response back to client
```

Controls applied:

- Separate listener and startup path in `cmd/serve.go`
- Architectural intent to call service-layer abstractions instead of direct DB access from AI clients

Residual concern:

- MCP is effectively a second admin-facing API surface and should be network-restricted even if functionally correct.

### 5. Notification Dispatch Flow

```text
Internal event bus -> notification dispatcher
                   -> integration config selected
                   -> destination address validated against private IP / metadata IP deny rules
                   -> sender posts webhook / Slack / Teams / email
                   -> delivery outcome written to audit log and integration health state
```

Controls applied:

- SSRF guard in `validateNotificationAddress()` blocking loopback, RFC1918, link-local, and `169.254.169.254`
- Audit logs for delivered and failed attempts
- Circuit-breaker and failure counters in dispatcher health logic

### 6. Device Login Flow (ADR-043)

```text
CLI     -> POST /api/v1/auth/device/code {client_id, client_name, scope}
Hibou   -> stores SHA-256 of device_code and user_code (10 min), returns both + /device URL from HIBOU_BASE_URL
CLI     -> prints user_code and link; polls POST /api/v1/auth/device/token every 5 s
Browser -> GET /device?user_code=… (session required; returns there after sign-in)
        -> GET /api/v1/auth/device?user_code=… shows client, device, IP, age, orgs reached
        -> POST /api/v1/auth/device/approve {user_code, preset, expires_at}
CLI     -> next poll: row approved -> consumed and key hash stored in one transaction; raw token returned once
```

Controls applied:

- Device code is 256-bit random and stored hashed; one successful exchange, replays get `expired_token`
- User code: 8 characters from a 20-letter alphabet, 10-minute lifetime, lookups rate limited per user
- Code requests rate limited per IP (10/min) and capped at 10 pending per IP; `slow_down` enforced server-side
- Approve, deny and lookup are session-only routes (`routeScopes`), CSRF-protected
- Raw token never stored or logged; minted user-owned and membership-wide, bounded per org by role and the `login_tokens` policy (`principalOrgRole`, MCP org resolution)
- `hibou logout` revokes the token through `DELETE /api/v1/users/me/api-keys/current`, which reaches only the calling user-owned token

## Deployment-Specific Threats

### Kubernetes via Helm

Primary threats:

- Secret exposure through environment variables, mis-scoped secrets, or overly broad RBAC.
- MCP listener or API service exposed by ingress or service definitions beyond intended audience.
- Pod-to-pod lateral movement if network policies are absent.
- Persistent volume tampering affecting PostgreSQL or artifact storage.

Deployment guidance:

- Keep `HIBOU_BASE_URL` aligned with the actual HTTPS endpoint so cookie security flags stay correct.
- Store `HIBOU_SESSION_SECRET`, `HIBOU_DATABASE_URL`, and all `HIBOU_FORGE_N_*` values in Kubernetes secrets, not ConfigMaps.
- Expose only the main HTTP service publicly; restrict the MCP listener with NetworkPolicy or a private Service.
- Use separate service accounts, read-only root filesystems where feasible, and backup/restore testing for PostgreSQL and artifact volumes.

### Hetzner Single-Node Deployment

Primary threats:

- Larger blast radius because application, database, artifacts, and ingress may share one host.
- Host compromise directly exposes filesystem artifact data and local secrets.
- Limited redundancy raises DoS and ransomware impact.

Deployment guidance:

- Treat the host as a high-value system: SSH key-only access, firewalling, patch management, disk encryption, and monitored backups.
- Avoid colocating unrelated services on the same node.
- Use external managed backups or off-node snapshot export for PostgreSQL and artifact data.

### Docker Compose Development Environment

Primary threats:

- `docker-compose.yml` intentionally uses default credentials and exposes PostgreSQL, Forgejo, and Trivy on localhost ports.
- Development OAuth and webhook flows may use HTTP, not HTTPS.
- `/api/v1/auth/dev-login` is available in development mode when no forge providers are configured, so exposing a Compose-style deployment beyond localhost creates an admin-session issuance path.
- Developers may accidentally reuse dev settings in production.

Deployment guidance:

- Treat Compose as non-production only.
- Never expose the Compose stack directly to the Internet.
- Override `HIBOU_SESSION_SECRET` even in shared test environments, and disable or firewall zero-provider deployments that would expose `/api/v1/auth/dev-login`.
- Use separate secrets and separate forge applications for development.

## Supply Chain Considerations

Hibou's supply chain risk includes Go modules, npm packages for the site and docs builds, the scanner binaries it runs, the development toolchain, container base images, and the CI pipeline that builds and signs releases. These map most directly to OWASP A06:2021 Vulnerable and Outdated Components and OWASP A08:2021 Software and Data Integrity Failures.

Controls in place:

- The runtime image is built from a shell-free Wolfi base produced by apko from a package lockfile; CI builds the image `FROM` the base image digest apko just published, never from a mutable tag. Other base images are pinned by digest.
- Every tool the development container downloads is checked against a sha256 pinned in `.devcontainer/Dockerfile`, taken from the upstream's published checksums; a version bump without a matching checksum fails the build.
- Renovate waits 3 days after a release before proposing it (npm, Go, GitHub Actions, container images), and GitHub Actions are pinned by commit SHA.
- In CI, Actions runtime and OIDC tokens (`ACTIONS_*`) are not forwarded into the development container that runs `npm ci`, tests, and third-party tools; signing and attestation run on the runner host.
- Releases publish `SHA256SUMS` for the CLI binaries, signed keyless with Sigstore, and GitHub build-provenance attestations for the binaries and the image. The image (release tags and `sha-*` builds of `main`) and the Helm chart OCI artifact are signed with cosign. Release assets are never overwritten. Signing and attestations run only once the repository is public (see "Verifying releases").

Recommended supply-chain controls for operators:

- Deploy the image and chart by digest, and verify signatures before deploying (see "Verifying releases").
- Continuously scan Go and npm dependency trees and alert on exploitable issues.
- Review transitive dependency changes in both Go and npm lockfiles during release approval.

### CLI and CI trust model

- The CLI trusts the scanner catalog compiled into it. `hibou scan` resolves each job the server plans against that embedded catalog (artifact digest, arguments, engine, coordinates); the server can at most supply a mirror base URL, and a download that does not match the embedded digest is refused.
- A Hibou instance cannot push binaries to CI. The server offers CLI downloads (`/api/v1/bin/{os}/{arch}`) for convenience, but the official upload actions only run a CLI the workflow supplies (`cli-path`), a download that matches a checksum pinned in the workflow (`cli-sha256`, taken from the release's signed `SHA256SUMS`), or a `hibou` already installed on the runner. The checksum the server advertises is informational, and no unverified download is executed.
- The upload actions require an `https://` server URL unless plain HTTP is explicitly allowed for local testing, because the CLI sends the API token to that server.

### Verifying releases

Replace `X.Y.Z` with the release version. Keyless signatures and attestations are bound to this repository's CI workflow and to the ref it ran for: verify both, so a signature made by another workflow, a branch, or a different release tag is refused.

```bash
# CLI binaries: verify the signed checksum list, then the binaries against it
gh release download vX.Y.Z -R hibouhq/hibou \
  -p 'hibou-linux-amd64' -p SHA256SUMS -p SHA256SUMS.sigstore.json
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/hibouhq/hibou/.github/workflows/ci.yml@refs/tags/vX.Y.Z'
sha256sum --ignore-missing -c SHA256SUMS

# Build provenance (binaries and image)
gh attestation verify hibou-linux-amd64 -R hibouhq/hibou \
  --signer-workflow hibouhq/hibou/.github/workflows/ci.yml --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
gh attestation verify oci://ghcr.io/hibouhq/hibou:X.Y.Z -R hibouhq/hibou \
  --signer-workflow hibouhq/hibou/.github/workflows/ci.yml --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners

# Container image and Helm chart signatures
cosign verify ghcr.io/hibouhq/hibou:X.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/hibouhq/hibou/.github/workflows/ci.yml@refs/tags/vX.Y.Z'
cosign verify ghcr.io/hibouhq/charts/hibou:X.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/hibouhq/hibou/.github/workflows/ci.yml@refs/tags/vX.Y.Z'
```

A policy that should accept any release rather than one version (an admission controller, a mirror job) uses this anchored expression with `--certificate-identity-regexp`; an unanchored prefix such as `...@refs/tags/v` would also accept a tag like `v1-anything`:

```text
^https://github\.com/hibouhq/hibou/\.github/workflows/ci\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$
```

Builds of `main` (`sha-*` image tags, `0.0.0-sha-*` charts) are signed by the same workflow for `refs/heads/main`. Verify them by digest, the way they are deployed:

```bash
cosign verify ghcr.io/hibouhq/hibou@sha256:<digest> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/hibouhq/hibou/.github/workflows/ci.yml@refs/heads/main'
gh attestation verify oci://ghcr.io/hibouhq/hibou@sha256:<digest> -R hibouhq/hibou \
  --signer-workflow hibouhq/hibou/.github/workflows/ci.yml --source-ref refs/heads/main --deny-self-hosted-runners
```

The tag in the identity is only as trustworthy as the rules on who may create it. Required repository settings:

- A tag ruleset on `refs/tags/v*` that restricts creation, update and deletion to release maintainers (no bypass for other roles), so only reviewed commits get a release identity.
- Branch protection on `main` (required review and status checks), since `sha-*` builds are signed as `refs/heads/main`.

Signing, attestations and Rekor entries are skipped while the repository is private: keyless signatures publish the signer identity to the public Rekor log. Until the repository is public, releases carry `SHA256SUMS` without `SHA256SUMS.sigstore.json`, and nothing above verifies.

#### CI and release trust

The CI job is a single job: the devcontainer runs dependency installs, tests and third-party tools, and the runner host keeps the OIDC token, signs and attests. What the host still takes from the workspace, and the limits:

- Local actions (`uses: ./.github/actions/...`) are loaded from the workspace, which the devcontainer mounts read-write, so code running in the container can change them before the host runs them. There is no integrity check on them: a hash manifest of `.github` and `.devcontainer` was removed on 2026-10-13, because the privileged container and the runner's passwordless sudo make it bypassable (see the residual risk below).
- The CLI the host runs for the Hibou upload, and the release binaries it checksums and publishes, are copied out of the workspace right after the build step, before later container steps, and `SHA256SUMS` is computed over those copies. The Hibou upload runs last, after every signing step.
- `bake-metadata.json` and `chart-ref.txt`, written in the container, are read as data and must match a digest-reference pattern before anything is signed.
- Residual risk: the devcontainer is privileged (docker-in-docker for the image build), and the runner user has passwordless sudo. Code that runs in the container, such as a compromised npm or Go dependency, can escape to the runner, alter the local actions, and read the job's OIDC request token, so it could obtain a signature or attestation under this workflow's identity for an artifact of its choosing. The checks above stop tampering through the workspace only. Verifying by digest (above) limits the damage to artifacts that an attacker actually got published; removing it requires building images without a privileged container, or moving signing to a separate job that never shares a runner with untrusted code.
- The CLI uploaded to Hibou is built from this commit, so its own code runs on the host with the Hibou token and, in principle, the OIDC request token. It runs after signing, so it cannot change what was signed, but the same identity caveat applies.

## Managed Kubernetes Workloads (ADR-056)

The initial integration runs dependency generation and a fresh independent
verification workload. It is disabled by default; managed SAST/dynamic testing
are not enabled by this implementation. The API authorizes typed, immutable
intent but has no Kubernetes Job authority and never executes package managers.
Cluster admission/CNI/runtime enforcement requires live operator qualification;
unit tests, rendered manifests and successful API dry runs do not prove node
isolation or blocked network traffic.

Repositories constrain toolchain selection but cannot authorize executable
paths/images. A bounded operator-approved catalog supplies digest-pinned images
and exact binary identities; supported committed requirements are intersected
per module. The selected ID/fingerprint/versions and pin-file hashes bind the
draft and attempts, with no runtime downloads or unsatisfied-constraint fallback.
Every per-module image must satisfy both runner and admission allowlists.
Different modules may run different profiles, but one failed module prevents a
ready batch artifact. Profile changes require new preparation, and legacy
single-profile readiness cannot enable catalog-based execution. Operators must
qualify and patch every catalog image; automatic selection is not evidence that
an approved toolchain has no vulnerabilities or that an undeclared historical
toolchain has been reproduced.

### Assets and boundaries

- **TB-8, controller to Kubernetes:** a separate trusted controller holds narrow
  namespaced Job/pod lifecycle authority. Execution uses a dedicated namespace,
  Helm-managed by default or an operator-supplied existing namespace. There is
  no namespace per repository. Admission rules independently constrain the Pod
  spec because RBAC permission to create Jobs does not constrain their contents.
- **TB-9, untrusted workload to broker:** the entire pod, its source, candidate
  result and attempt credential may be compromised. HTTPS capabilities are
  attempt-scoped, bounded and fenced, with live Job/Pod UID checks. They grant
  only input acquisition, matching/registry operations and candidate upload,
  never database access, forge tokens/writes or another tenant's inputs.
- **TB-10, candidate to trusted result:** candidate flags and Job exit status
  cannot authorize publication. The controller checks immutable source/file
  hashes, reconstructs the patch and repeats graph/version/advisory/policy
  checks; a fresh verification pod performs native lockfile consistency checks.
  Download/publication retain separate caller, repository, revision and expiry
  authorization. Publication does not run from the workload.
- **TB-11, acquisition:** the trusted broker sends canonical npm identities to
  one approved HTTPS mirror. Registry credentials stay on the controller and
  are restricted to that origin; internal CA trust is explicit. Metadata archive
  URLs are normalized only within approved identity/origin rules. Redirects,
  foreign archives, missing packages and stale/missing required policy evidence
  fail closed. Mirror-only still requires internal networking and a preloaded
  toolchain image; it is not a zero-network execution claim.

The added assets are source snapshots, per-attempt capabilities, Job/Pod UIDs,
image/toolchain/mirror profiles, candidate/private verified artifacts, registry
credentials and the integrity/availability of node and cluster policy.

### STRIDE considerations

| Category | Threat | Implemented controls / required deployment boundary | Residual risk |
| --- | --- | --- | --- |
| Spoofing | A stale pod or copied labels impersonate another attempt | Random attempt capability, TLS, immutable UID binding, lease fencing and exact-profile readiness | Theft of a current capability permits that attempt's narrow operations; it is not workload attestation |
| Tampering | A workload forges verification, source identity or patch paths | Committed input hashes, bounded data-only transport, independent patch reconstruction, graph/policy recheck and a fresh native verification pod | A native-tool/runtime exploit can compromise a verification pod; separate execution reduces shared-state exposure but is not a mathematical proof of package-manager correctness |
| Repudiation | Controller restart or retry obscures who ran or published work | Durable revisions/leases, Job/Pod UID and profile events, separate publication intent/outcome | Audit data remains subject to existing database/administrator integrity risks |
| Information disclosure | Workload steals source, forge/registry credentials or cross-job results | Dedicated execution namespace, no application Secrets/runtime sockets/host paths/API role, read-only rootfs, scoped broker, default-deny network and bounded private artifacts | A compromised trusted controller retains its configured DB/forge/storage authority; node operators and cluster administrators remain trusted |
| Denial of service | Repository/tool exhausts CPU, PIDs, disk, requests, queue or cleanup | Deadlines, bounded I/O, class resources, namespace quotas, per-attempt budgets, cancellation and UID-preconditioned cleanup | Cluster CNI, node PID/runtime settings, image caches and storage eviction must be configured/qualified by operators; shared-node contention remains possible |
| Elevation of privilege | Job creator selects a stronger Pod spec or escapes via host UID/capabilities | Independent admission, restricted PSA, the operator-selected isolation mode (`hostUsers: false` on a qualified sandbox by default; `hostUsers: true` only on a runsc-verified gVisor RuntimeClass), non-root UID, no escalation, all capabilities dropped, seccomp and qualified RuntimeClass | User namespaces mitigate host UID/capability exposure but do not prevent every kernel/runtime escape; namespace boundaries alone are not sandboxes. `gvisor` mode loses user-namespace UID remapping behind the Sentry. The risk-acknowledged `unsandboxed` mode has no sandbox: a host-kernel or runtime escape compromises the node, cluster and reachable secrets |

### Operational requirements and limitations

Use the execution namespace only for this installation's qualified jobs; do not
co-locate trusted services or arbitrary tenant workloads there. Existing namespaces
need restricted PSA labels and equivalent independent admission/network controls.
The controller cannot administer those policies. Kubernetes 1.33+ API support
does not establish that the node kernel, CRI/OCI runtime, RuntimeClass and volume
filesystems support user namespaces; reject unsupported profiles without a
`hostUsers: true`, root, privileged or broader-network fallback. The only
exceptions are the explicit `workload.isolation.mode` values recorded in
ADR-056: `gvisor` and the risk-acknowledged `unsandboxed`. Neither is chosen
automatically.

Qualify negative admission/RBAC, CNI egress and cross-tenant tests, cancellation/
late results, resource exhaustion, TLS/auth and missing-cache tests on the actual
cluster before enabling production execution. Maintain kernel/runtime/image
patching and trusted registry import/signature/SBOM policy. OCI images must be
available internally by digest. Artifactory/Nexus must be populated/cache-only
or prevented from reaching the public Internet for a truly disconnected
installation; selecting an internal mirror URL alone does not enforce that.

Stored advisory and package-policy data remain an operator-maintained evidence
source. Import complete, current evidence before disconnected operation; required
package signals are checked for freshness, and absent approvals must not become
an allowed upgrade. Fully network-disconnected execution, private npm namespaces,
other remediation ecosystems and managed SAST need separately qualified profiles.
Kubernetes deletion/TTL is not secure erasure; monitor failed artifact/scratch
cleanup, node caches and retention/storage quotas.

## Residual Risks & Recommendations

| Priority | Residual risk | Why it remains | Recommended mitigation |
| --- | --- | --- | --- |
| P1 | MCP listener exposure when enabled | Separate control plane is reachable if operators enable it and expose its port | Keep it off unless needed; when enabled, restrict it with network policy and review its authentication. |
| P1 | Cross-tenant authorization regressions | Multi-tenant security depends on consistent authorization across hand-written org-role checks and Casbin-backed paths on every route | Add route-level authorization tests for every org/repo/client/release endpoint family, including negative IDOR cases and mixed-model policy drift checks. |
| P1 | Bearer API key replay from compromised CI | Keys are transferable secrets with no workload binding | Add short-lived scoped upload tokens, OIDC workload identity, or signed request support for CI uploads. |
| P1 | Development mode exposed | Development mode accepts the default session secret, unverified webhooks, and `dev-login` | Never run an exposed instance with `HIBOU_DEVELOPMENT` set; alert on the startup warnings it logs. |
| P2 | Dynamic forge allowlist warm-up window | Requests are allowed until the dynamic IP list loads (HMAC validation still applies) | Persist last-known-good IP ranges and alert on allowlist refresh failure. |
| P2 | Artifact store integrity | Filesystem storage can be altered by host or pod compromise | Add checksums, append-only evidence records, and optional object storage with versioning/immutability. |
| P2 | Upload resource exhaustion below max size | Valid but expensive payloads can still consume CPU and memory | Add per-user and per-org upload rate limits, parser timeouts, and worker queue quotas. |
| P1 | GitHub App reach on Free-plan private repositories | Rulesets that confine the App to `hibou/*` branches need GitHub Team/Enterprise for private repositories | Use the `report` tier there, or move to a plan with organization rulesets before using `propose` |
| P2 | Production secret management drift | Environment-based secret injection is easy to misconfigure | Publish a hardened deployment baseline covering secret stores, rotation cadence, audit requirements, and Kubernetes RBAC minimums. |
| P3 | Notification delivery non-repudiation limits | Audit shows send attempt, not recipient receipt | Add optional signed delivery receipts or webhook retry response capture for high-assurance integrations. |
| P3 | Supply chain nondeterminism in Compose | Some Compose service images still track floating tags | Pin Compose images by digest for reproducible security testing and document update cadence. |

### Mitigated since version 1.0

- Forge tokens: minted per repository and operation, capped by the forge tier; writes confined to `hibou/*` branches (ADR-052).
- Default or short `HIBOU_SESSION_SECRET`: refused at startup outside development.
- Session revocation: per-user session epoch; logout and user revocation invalidate sessions server-side, and user revocation also revokes the user's API keys.
- Webhook authenticity: a webhook secret is mandatory outside development; secret-less deliveries fail closed.
- MCP listener: disabled by default outside development.
- `dev-login`: only in development mode with no forge provider configured.
- Empty `HIBOU_BASE_URL`: refused by `hibou serve` outside development.
- Release integrity: signed `SHA256SUMS`, build provenance, signed image and chart (see "Verifying releases").

## Review Schedule

This threat model should be reviewed:

- At least every 6 months
- Before any major authentication or authorization redesign
- Before exposing new public endpoints, especially new webhook or MCP tools
- Before changing deployment topology, such as adding multi-node workers or external object storage
- After any material security incident, credential leak, or cross-tenant defect

Recommended review process:

1. Re-read the ADRs (`docs/adr/`), deployment docs, and all auth, RBAC, server, notification, and MCP entry points.
2. Diff new routes, background workers, and integrations added since the previous version.
3. Re-score STRIDE entries whose likelihood changed because of deployment posture, new controls, or incidents.
4. Verify mitigation claims against code and configuration, not design intent alone.
5. Publish a new dated version and link it from security or operations documentation.

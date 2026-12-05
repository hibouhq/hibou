# ADR-058: Post-quantum cryptography transition and cryptographic agility

## Status

Accepted and implemented (2026-12-05). Immediate PKI, internal TLS 1.3 +
hybrid ML-KEM enforcement, DSSE verifier agility, and operator documentation
changes are implemented on the `post-quantum` branch. This ADR does not claim
CNSA 2.0 or FIPS 140-3 compliance, nor does it implement customer-facing CBOM
scanning.

Related: [ADR-011](011-reproducible-builds.md),
[ADR-031](031-cra-compliance-automation.md),
[ADR-041](041-regulated-environments-replacing-veracode.md),
[ADR-046](046-dependency-cli.md),
[ADR-052](052-forge-write-access-least-privilege.md),
[ADR-056](056-secure-kubernetes-workload-execution.md),
and [ADR-057](057-sha-256-git-repository-support.md).

## Context

Three closely coordinated advisories published in early December 2026 reshape
near-term cryptographic requirements for both regulated and commercial
deployments:

1. **[NSA Press Release and CSA (2026-12-02)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)**
   — *"NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect
   National Security Systems"* and accompanying advisory *"Immediate Actions to
   Push Toward Post-Quantum."* Cites responsible disclosures by frontier AI/SI
   organizations alongside quantum-computing risk, highlights harvest-now /
   decrypt-later collection and long-lived firmware/root-of-trust signatures,
   directs National Security Systems (NSS) toward CNSA 2.0, and sets a
   three-step baseline: (1) inventory cryptographic dependencies, (2) assess
   risk, and (3) triage and implement with cryptographic agility.
2. **[Chrome Security Blog (2026-12-03)](https://blog.google/security/keeping-https-connections-safe-in-chrome/)**
   — *"Keeping HTTPS Connections Safe in Chrome."* Sets a concrete operational
   deadline: **starting March 15, 2027**, Chrome intends to stop trusting
   Certification Authority (CA) keys using **ECDSA P-256 (`secp256r1`)**,
   showing a full-page interstitial for sites chaining to a P-256 CA. Chrome
   recommends CNSA 1.0-compliant CA chains, migrating server leaf keys away
   from ECDSA P-256, adopting hybrid ML-KEM key agreement (`X25519MLKEM768`),
   and preparing for post-quantum web authentication via Merkle Tree
   Certificates (MTCs, `draft-ietf-plants-merkle-tree-certs`) rolling out in
   early 2027.
3. **[ANSSI Advisory (2026-12-04)](https://cyber.gouv.fr/actualites/avis-de-lanssi-sur-avancees-permises-par-lia-et-leur-impact-sur-la-cryptographie/)**
   — *"Avis de l'ANSSI sur les publications récentes concernant les avancées
   permises par l'IA et leur impact sur la cryptographie."* Assesses the
   December 1, 2026 Anthropic lattice-cryptography papers (and the CIRG
   review): the structured-lattice result is a theoretical "galactic" quantum
   attack (> 2^1000 quantum operations) with no immediate practical break of
   NIST ML-KEM, ML-DSA, or FN-DSA parameters, while the unstructured-lattice
   results reinforce confidence in FrodoKEM. ANSSI nonetheless reiterates its
   core engineering principles: prioritize **hybrid** classical + post-quantum
   migration (sensitive systems migrated by end of 2030; ANSSI product
   qualification incorporating quantum threats in 2027 for critical products
   and 2028 for others), select highest-security parameter sets, diversify
   hardness assumptions, and design **crypto-agile** systems.

Taken together, the signal for Hibou is clear: there is no emergency break of
deployed NIST PQC standards, **but** there is an imminent March 15, 2027
browser trust cliff for ECDSA P-256 PKI, an immediate need to ensure hybrid
ML-KEM TLS 1.3 is negotiated everywhere possible, and a durable requirement for
cryptographic agility across Hibou's own protocols and artifacts.

### Current cryptographic inventory (codebase evidence)

Hibou builds on `go 1.26.9` ([`go.mod`](../../go.mod)), whose standard library
includes `crypto/mlkem` (FIPS 203) and hybrid TLS 1.3 key-exchange groups
(`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).

| Surface | Current implementation | Primary location | Risk / status |
| --- | --- | --- | --- |
| Dogfood ingress certificate | `cert-manager` ECDSA **P-256** (`private-key-size: "256"`) via `letsencrypt-prod` | [`infra/dogfood/values-dogfood.yaml`](../../infra/dogfood/values-dogfood.yaml), [`infra/dogfood/cluster-issuer.yaml`](../../infra/dogfood/cluster-issuer.yaml) | **Immediate action (before 2027-03-15):** P-256 leaf key and potentially P-256 issuing CA chain violate Chrome's March 15, 2027 policy. |
| Dogfood Traefik TLS | `minVersion: VersionTLS12`, AEAD TLS 1.2 ciphers, `curvePreferences` intentionally unset for `X25519MLKEM768` | [`infra/dogfood/traefik-config.yaml`](../../infra/dogfood/traefik-config.yaml) | Hybrid ML-KEM active on TLS 1.3; TLS 1.2 fallback still allowed. |
| Helm chart & deployment docs | Operator-managed TLS ingress and workload broker certs; no P-256 warning or PQC guidance | [`chart/hibou/templates/ingress.yaml`](../../chart/hibou/templates/ingress.yaml), [`docs/DEPLOYMENT.md`](../DEPLOYMENT.md) | Operators can inadvertently deploy P-256 CAs/keys or restrict TLS curves. |
| Workload broker TLS (ADR-056) | `MinVersion: tls.VersionTLS12`, unset `CurvePreferences`; local dev cert generated with `elliptic.P256()` | [`cmd/workload_controller.go`](../../cmd/workload_controller.go), [`internal/workload/config.go`](../../internal/workload/config.go) | Both endpoints are Hibou Go 1.26+ binaries; TLS 1.2 fallback is unnecessary and dev cert uses P-256. |
| Outbound HTTPS / SMTP clients | `MinVersion: tls.VersionTLS12`, unset `CurvePreferences` | [`internal/notify/dispatcher.go`](../../internal/notify/dispatcher.go), [`internal/notify/email.go`](../../internal/notify/email.go), [`internal/remediation/npm_proxy.go`](../../internal/remediation/npm_proxy.go), [`internal/remediation/scalibrplan/plan.go`](../../internal/remediation/scalibrplan/plan.go), [`internal/remediation/versions.go`](../../internal/remediation/versions.go), [`internal/server/managed_remediation_versions.go`](../../internal/server/managed_remediation_versions.go) | Negotiates `X25519MLKEM768` automatically on TLS 1.3 peers; TLS 1.2 retained for compatibility with external servers. |
| SBOM DSSE attestation verification | PKIX `ecdsa.PublicKey`, `ed25519.PublicKey`, `rsa.PublicKey` — digest hardcoded to SHA-256 | [`internal/depinventory/attest.go`](../../internal/depinventory/attest.go) | Rejects standard ECDSA P-384+SHA-384 / P-521+SHA-512 signatures; no dispatch seam for ML-DSA / SLH-DSA. |
| GitHub App JWT signing | `RS256` (RSA PKCS#1 v1.5 + SHA-256), 10-minute expiry | [`internal/forge/github.go`](../../internal/forge/github.go) | Externally constrained by GitHub's API; short-lived auth token (not harvest-now / decrypt-later confidentiality). |
| Integration secrets at rest | AES-256-GCM with versioned prefix (`enc:v1:` -> `enc:v2:`) and context-bound AAD | [`internal/notify/secrets.go`](../../internal/notify/secrets.go) | Already quantum-resistant (128-bit PQ security, CNSA 2.0 symmetric level) and crypto-agile. |
| Session cookies, webhooks, API key hashes | HMAC-SHA256 (`hibou_session`, `hibou_oauth_state`, forge & outbound webhooks); SHA-256 API key verifier | [`internal/auth/auth.go`](../../internal/auth/auth.go), [`internal/store/api_keys.go`](../../internal/store/api_keys.go), [`internal/forge/github.go`](../../internal/forge/github.go), [`internal/notify/webhook.go`](../../internal/notify/webhook.go) | Not broken by Shor's algorithm (128-bit PQ security); acceptable for commercial baseline, though CNSA 2.0 targets SHA-384/512. |
| Non-security SHA-1 usages | Maven Central lookup key and deterministic fake git hashes in seed data (`#nosec G505`) | [`internal/depinventory/mavencentral.go`](../../internal/depinventory/mavencentral.go), [`internal/seed/seed.go`](../../internal/seed/seed.go) | Non-cryptographic lookup / test data; no security impact. |

## Decision

### 1. Eliminate ECDSA P-256 PKI dependencies before March 15, 2027

Act immediately on the concrete Chrome trust deadline:

- **Dogfood and reference configs:** update
  [`infra/dogfood/values-dogfood.yaml`](../../infra/dogfood/values-dogfood.yaml)
  from `cert-manager.io/private-key-size: "256"` to `"384"` (ECDSA P-384,
  CNSA 1.0 compliant) and verify that the issued certificate chain from
  `letsencrypt-prod` (or any configured ACME/private CA) does not terminate at
  or intermediate through an ECDSA P-256 CA key.
- **Generated certificates:** update `generateLoopbackCertPEM` in
  [`cmd/workload_controller.go`](../../cmd/workload_controller.go) from
  `elliptic.P256()` to `elliptic.P384()` so Hibou does not mint P-256
  certificates even in local development.
- **Operator guidance:** update [`docs/DEPLOYMENT.md`](../DEPLOYMENT.md) and
  Helm chart documentation to instruct operators to:
  1. audit ingress and internal CA chains for ECDSA P-256 keys before
     March 15, 2027,
  2. use ECDSA P-384 or RSA >= 3072 keys (CNSA 1.0) for TLS certificates,
  3. ensure ingress controllers run TLS stacks with hybrid ML-KEM
     (`X25519MLKEM768`) enabled, and
  4. track CA and ingress-controller support for Merkle Tree Certificates
     (MTCs) as they roll out in 2027.

### 2. Enforce hybrid post-quantum key agreement and strengthen TLS 1.3 posture

Follow ANSSI's hybrid principle and Chrome/NSA guidance for confidentiality in
transit:

- **Never restrict `CurvePreferences` to classical-only groups.** All Go
  `tls.Config` structures in Hibou leave `CurvePreferences` unset (or include
  Go's hybrid ML-KEM groups) so Go 1.26+ negotiates `X25519MLKEM768` by
  default on TLS 1.3 connections. Do not deploy PQC-only key exchange; hybrid
  key agreement protects against both quantum advances and potential future
  cryptanalysis of structured lattices.
- **Require TLS 1.3 on Hibou-controlled internal links.** Raise `MinVersion`
  from `tls.VersionTLS12` to `tls.VersionTLS13` on both sides of the ADR-056
  workload broker ([`cmd/workload_controller.go`](../../cmd/workload_controller.go)
  and [`internal/workload/config.go`](../../internal/workload/config.go)),
  where Hibou controls both client and server binaries and TLS 1.2 fallback
  provides no interoperability benefit.
- **Retain TLS 1.2 floor on external edges, with a hardened TLS 1.3 option.**
  Keep `MinVersion: tls.VersionTLS12` as the default for outbound HTTP/SMTP
  clients and general ingress where third-party servers or legacy clients may
  not yet support TLS 1.3, while preferring TLS 1.3 automatically. For
  regulated or hardened deployments (ADR-041), provide configuration guidance
  (and, where Hibou terminates TLS directly, an opt-in TLS 1.3-only /
  `SecP384r1MLKEM1024` profile).

### 3. Build cryptographic agility into Hibou-owned formats and verification

Treat cryptographic agility as a permanent design rule rather than a one-time
algorithm swap:

- **Versioned envelopes for every Hibou-minted cryptographic format.** Follow
  the `enc:v1:` -> `enc:v2:` pattern established in
  [`internal/notify/secrets.go`](../../internal/notify/secrets.go) for any
  new or revised signing, sealing, or hashing format (session cookies,
  exported compliance reports, audit hash chains in ADR-041). Every serialized
  token or ciphertext must carry an explicit version or algorithm tag so
  rotations are forward-only and dual-read during transition.
- **Upgrade DSSE attestation verification (`internal/depinventory/attest.go`).**
  Fix `VerifyEnvelope` so ECDSA and RSA verification matches the key's
  appropriate hash function (supporting SHA-256, SHA-384 for P-384, and
  SHA-512 for P-521 instead of hardcoding SHA-256), and refactor verification
  behind an explicit algorithm-dispatched table. This prepares Hibou to add
  FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) verification as Go's standard
  library and DSSE/Sigstore specifications finalize wire formats, without
  importing unvetted third-party PQC libraries.
- **Symmetric primitives and hashing.** Keep AES-256-GCM for secret sealing at
  rest (already meets CNSA 2.0 symmetric strength). Keep HMAC-SHA256 and
  SHA-256 for commercial session cookies, webhook MACs, and API key hashing;
  they are not broken by Shor's algorithm and retain 128-bit post-quantum
  security. If a future FIPS 140-3 / CNSA 2.0 build (ADR-041 §13) requires
  SHA-384/512 for NSS compliance, introduce versioned tags rather than
  breaking existing sessions or keys.
- **Externally constrained protocols.** Keep `RS256` in
  [`internal/forge/github.go`](../../internal/forge/github.go) because GitHub
  mandates RS256 for GitHub App JWTs. Mitigate exposure through short token
  lifetimes (10 minutes), least-privilege App tiers (ADR-052), and tracking
  forge announcements for stronger or post-quantum App authentication.

### 4. Qualification, toolchain hygiene, and explicit scope boundaries

- **Verification tests.** Add focused tests confirming: (a) the workload
  broker negotiates TLS 1.3 with hybrid ML-KEM (`X25519MLKEM768`) and rejects
  TLS 1.2; (b) loopback cert generation emits P-384 keys; and (c) DSSE
  attestation verification succeeds for ECDSA P-384/SHA-384 and P-521/SHA-512
  keys alongside existing P-256, Ed25519, and RSA test cases.
- **Toolchain currency.** Keep the Go toolchain (`go.mod`) and Wolfi runtime
  image (`apko.yaml` / `apko.lock.json`) on current supported releases so
  standard-library PQC improvements (`crypto/tls`, `crypto/mlkem`, and future
  `crypto/mldsa` / `crypto/slhdsa`) are adopted from vetted upstream code.
- **Explicitly out of scope for this ADR:**
  - **CNSA 2.0 or FIPS 140-3 compliance claims:** formal certification and
    validated-module builds remain tracked under
    [ADR-041](041-regulated-environments-replacing-veracode.md).
  - **Third-party pure-Go PQC libraries:** do not add unvetted non-stdlib PQC
    implementations for TLS or signatures ahead of Go standard-library and
    ecosystem (DSSE/Sigstore/MTC) standardization.
  - **Customer-facing CBOM / PQC-readiness scanning:** helping Hibou users
    execute NSA Step 1 ("inventory cryptographic dependencies") across their
    own repositories (for example, ingesting CycloneDX 1.6+
    `cryptoProperties` CBOMs and reporting quantum-vulnerable dependencies) is
    a distinct product capability and should be proposed in its own ADR.

## Alternatives considered

- **Wait for full PQC standardization (MTCs, Go stdlib ML-DSA, CNSA 2.0
  deadlines):** misses Chrome's hard March 15, 2027 deprecation of ECDSA P-256
  CAs and leaves Hibou's own configs (`values-dogfood.yaml`,
  `workload_controller.go`) and DSSE verifier (SHA-256-only) behind current
  CNSA 1.0 / hybrid-PQC baselines.
- **Adopt third-party PQC libraries immediately for custom signing and TLS:**
  introduces supply-chain and implementation-bug risk, breaks interoperability
  with standard browsers/forges/DSSE tools, and conflicts with ANSSI's caution
  against premature non-hybrid or non-standard deployments.
- **Mandate TLS 1.3-only on all outbound connections today:** risks breaking
  customer SMTP relays, private package mirrors, and legacy webhook targets
  that still terminate TLS 1.2. Enforcing TLS 1.3 on Hibou-controlled internal
  links while negotiating TLS 1.3 + `X25519MLKEM768` by default externally
  captures the security win without regressions.
- **Bundle customer CBOM ingestion into this ADR:** mixes platform security
  hardening with a multi-layer product feature (SBOM schema, DB storage, UI,
  and gate policy). Splitting keeps immediate platform work small and
  shippable before March 15, 2027.

## Consequences

- **Immediate operational safety:** Hibou's dogfood deployment and operator
  guidance move off ECDSA P-256 well ahead of Chrome's March 15, 2027 trust
  cutoff, preventing browser interstitials for self-hosted operators following
  Hibou's reference configs.
- **Confidentiality in transit:** Hibou-controlled internal traffic
  (workload broker) enforces TLS 1.3 with hybrid ML-KEM (`X25519MLKEM768`),
  and external TLS 1.3 connections negotiate hybrid ML-KEM automatically via
  Go 1.26+, mitigating harvest-now / decrypt-later risk without regressing
  classical security.
- **Forward agility without churn:** fixing `VerifyEnvelope` for P-384/P-521
  and standardizing versioned envelopes prepares Hibou for ML-DSA/SLH-DSA,
  MTCs, and future FIPS 140-3 / CNSA 2.0 profiles (ADR-041) without
  speculative rewrites or third-party crypto dependencies.
- **Residual risks documented honestly:** external forge contracts (GitHub
  App `RS256` JWTs), customer-managed ingress CAs, and future post-quantum
  authentication (MTCs / ML-DSA certificates) remain external dependencies
  that require ongoing monitoring and periodic review of the threat model
  ([`docs/THREAT-MODEL.md`](../THREAT-MODEL.md)).

# ADR-061: Stateful multi-turn agent execution runtime (Agent Substrate evaluation)

## Status

Proposed (2026-12-06) — future architecture and runtime evaluation; not scheduled for immediate implementation.

Related: [ADR-015](015-stateless-processing-and-worker-scaling.md),
[ADR-041](041-regulated-environments-replacing-veracode.md),
[ADR-050](050-guided-remediation-pull-requests.md),
[ADR-052](052-forge-write-access-least-privilege.md),
[ADR-056](056-secure-kubernetes-workload-execution.md),
[ADR-058](058-post-quantum-cryptography-and-crypto-agility.md),
[ADR-060](060-supply-chain-posture-and-provenance-sources.md).

## Context

[ADR-056](056-secure-kubernetes-workload-execution.md) establishes Hibou's execution architecture for **stateless, deterministic, single-attempt remediation Jobs** (`batch/v1` Jobs backed by gVisor / Linux user namespaces, an ephemeral per-attempt HTTPS broker, and zero persistent sandbox state). That model works well for lockfile updates and independent `npm ci` verification because:

- Every run executes a bounded command sequence over ~15–90 seconds with no human or LLM pauses in the middle.
- Re-running from a clean, freshly mounted `/scratch` volume prevents cross-attempt or cross-tenant state leakage.
- Zero external Kubernetes CRDs or second control planes keep single-node and air-gapped deployments self-contained.

Three planned capabilities, however, break the assumptions of disposable one-shot `batch/v1` Jobs:

1. **Multi-turn AI code remediation (SAST fixes, breaking major upgrades):**
   - Unlike deterministic dependency bumps, fixing SAST vulnerabilities or migrating breaking API changes requires an agent to edit application code, run builds and test suites (`npm test`, `mvn test`, `pytest`), inspect compiler/test failures, pause while waiting on LLM inference or developer feedback in the Hibou UI, and iterate over **10–30 turns**.
   - Re-creating a fresh `batch/v1` Job on every turn loses build caches, checked-out dependencies, and in-memory tool state (`O(minutes)` cold-start tax per turn). Holding a dedicated Kubernetes Pod alive during human review or LLM wait times wastes compute and exhausts namespace quotas.
2. **Dynamic verification and PoC sandboxes:**
   - Multi-step interactive reachability checks or exploit-verification sessions pause for analyst approval between probes and require **sub-second (`< 500ms`) resumption** with live process, filesystem, and network state intact.
3. **High-density SaaS multi-tenancy:**
   - A hosted Hibou SaaS offering serving hundreds to thousands of concurrent idle-heavy agent sessions cannot afford 1-Pod-per-idle-session compute overhead or the `etcd` churn of constant Pod creation and teardown.

## Decision

### 1. Keep two distinct execution classes (never replace ADR-056 Class 1)

Hibou separates isolated workload execution into two explicit classes behind distinct runner contracts:

- **Class 1 — Stateless deterministic workloads (ADR-056, unchanged):**
  - Dependency lockfile generation, independent verification, deterministic static analysis, and package-manager execution.
  - Continues to run on Hibou's native Kubernetes `batch/v1` Job runner with zero CRDs, fresh per-attempt pods, immediate destruction, and no snapshot persistence.
  - **Explicit non-goal:** Hibou will **not** migrate Class 1 deterministic remediation onto `agent-substrate/substrate`. For untrusted dependency resolution, Substrate adds a large control-plane footprint without stronger kernel isolation (it relies on the same `runsc` / microVM primitives) while introducing warm-pool reuse and snapshot surface area that one-shot Jobs intentionally avoid.
- **Class 2 — Stateful multi-turn agentic sessions (this ADR, opt-in):**
  - Multi-turn SAST/breaking-upgrade remediation, interactive dynamic PoC sandboxes, and high-density SaaS agent multiplexing.
  - Treated as an **untrusted proposing environment**: Class 2 sessions remain advisory producers whose candidate diffs must still pass Class 1 deterministic checks and separate human/forge authorization ([ADR-050](050-guided-remediation-pull-requests.md), [ADR-052](052-forge-write-access-least-privilege.md)) before pull-request publication.

### 2. Primary Class 2 runtime candidate: Agent Substrate

If Hibou introduces hosted Class 2 stateful agent sessions, the primary candidate runtime to integrate behind a narrow `AgentSessionRunner` interface is **[Agent Substrate](https://github.com/agent-substrate/substrate)** (CNCF Sandbox, **Apache-2.0** license):

- **Core model fit:** Decouples logical agent sessions ("Actors") from physical Kubernetes Pods. Actors run inside gVisor (`runsc`) or microVM (Cloud Hypervisor / Kata Containers) boundaries on a shared `WorkerPool`—plain Linux containers without a sandbox runtime are explicitly unsupported.
- **Hibernate / `< 500ms` resume:** On idle (waiting on LLM tokens or UI review), Substrate checkpoints active memory and filesystem state using Zstd compression to S3/GCS object storage and frees the worker slot; when the user or LLM loop resumes, the session restores onto any warm worker pod in under 500 ms.
- **Scale and control-plane isolation:** Its control plane (`ateapi`, `atecontroller` for `WorkerPool`/`ActorTemplate` CRDs, and Envoy/DNS routing via `atenet`, backed by PostgreSQL/Redis) absorbs session state churn outside Kubernetes `etcd`, targeting high over-subscription for idle-heavy SaaS workloads.
- **Infrastructure prerequisites:** Requires Kubernetes with gVisor or microVM-capable nodes, S3/GCS snapshot object storage, PostgreSQL/Redis for `ateapi`, cluster-scoped CRD installation (`atecontroller`), and short-lived Pod certificates / internal mTLS ([ADR-058](058-post-quantum-cryptography-and-crypto-agility.md)).

### 3. Non-negotiable security and trust invariants for Class 2

Because Class 2 sessions retain live RAM/filesystem snapshots across turns and multiplex across shared worker pools, every Class 2 integration must enforce the following invariants independently of LLM prompts or agent code:

1. **Brokered credentials only (no raw secrets inside sessions):**
   - Class 2 sandboxes never receive forge write tokens, database credentials, Kubernetes API tokens, S3 bucket credentials, or raw upstream LLM API keys.
   - All LLM inference, source reads, and approved dependency fetches must pass through a Hibou-controlled broker proxy with per-session token/cost budgets, rate limits, and audit logging.
2. **Tenant-isolated, encrypted snapshots with strict TTL and erasure:**
   - Hibernated RAM/disk checkpoints carry source code and transient secrets (such as short-lived capability state). Snapshot keys/paths must be cryptographically bound to `(tenant/org, repo, session_id, revision)`, encrypted at rest (matching the S3/KMS posture of [ADR-041](041-regulated-environments-replacing-veracode.md)), capped by a strict session TTL, and deterministically purged on completion, cancellation, or tenant offboarding.
3. **Egress & test-suite confinement:**
   - Running `npm test`, `mvn test`, or `pytest` executes arbitrary repository code. Class 2 sandboxes must run under default-deny egress (only broker proxy + approved DNS), blocking cloud metadata (`169.254.169.254`), Kubernetes API, internal cluster services, and arbitrary internet hosts unless an operator explicitly approves a scoped PoC verification target.
4. **Untrusted-proposer rule before PR publication:**
   - No Class 2 session may mark findings resolved or push branches directly. Candidate diffs emitted by an AI agent must exit the session as bounded patches, undergo independent verification (diff/path bounds, lockfile/advisory policy, deterministic CI/verification pass) on the trusted/Class 1 side, and require explicit human/policy approval per [ADR-052](052-forge-write-access-least-privilege.md).
5. **Preserve lightweight self-hosted deployments:**
   - Self-hosted and air-gapped Hibou deployments must remain 100% functional for scanning, inventory, quality gates, and Class 1 remediation **without** installing Agent Substrate CRDs, `ateapi`, Redis, or warm worker pools.
   - For low-concurrency self-hosted teams that opt into Class 2 agents without SaaS density requirements, Hibou may additionally offer a minimal fallback driver (single idle-timeout Pod per active session, no hibernate/teleport) behind the same `AgentSessionRunner` interface so operators are never forced into Substrate's operational footprint unless they want density and `< 500ms` hibernation.

## Alternatives considered

1. **Run multi-turn agents on ADR-056 `batch/v1` Jobs with workspace tarball save/restore:**
   - *Pros:* Zero new CRDs or control-plane services.
   - *Cons:* Only persists filesystem diffs (loses running language servers, test daemons, and in-memory state), incurs multi-second container + toolchain cold-start penalties on every turn, and stresses the Kubernetes scheduler/`etcd` across 10–30 turns per PR.
2. **Keep 1-Pod-per-session running across LLM and human-review pauses:**
   - *Pros:* Simple implementation via `Deployment`/long-lived `Job`.
   - *Cons:* Prohibitive RAM/CPU waste while waiting minutes/hours for human review; unviable for multi-tenant SaaS density. Viable only as an explicit low-concurrency self-hosted fallback.
3. **Proprietary hosted sandbox SaaS (E2B cloud, Modal, etc.):**
   - *Cons:* Incompatible with Hibou's self-hosted, regulated, and air-gapped deployment model ([ADR-041](041-regulated-environments-replacing-veracode.md)). Open-source Apache-2.0 Substrate avoids vendor lock-in.
4. **Build a custom warm worker-pool + CRIU/microVM checkpointing layer inside Hibou:**
   - *Cons:* Re-invents kernel checkpoint/restore, Envoy session routing, and actor scheduling—high security risk and maintenance cost outside Hibou's core domain.

## Graduation criteria & live qualification gates

Implementation of a Class 2 Substrate runner stays deferred until **all** of the following product and operational gates are met:

1. **Validated Class 1 baseline:** ADR-056 single-attempt remediation is qualified end-to-end on dogfood (admission, gVisor, CNI egress denial, end-to-end PR flow).
2. **Defined Class 2 product feature:** At least one concrete Class 2 workflow (for example, SAST auto-fix proposals with test verification or analyst-driven PoC verification) is approved with explicit UX, prompt/tool contracts, and token-budget guardrails.
3. **Production maturity & self-hosted impact check:** Evaluate upstream `agent-substrate/substrate` release stability, gVisor vs microVM checkpoint fidelity across `node`/`jvm`/`python` runtimes, and Helm/CRD operational burden.
4. **Live negative security tests (non-negotiable before enabling in multi-tenant SaaS):**
   - Verify snapshot confidentiality and cross-tenant isolation (tenant A cannot resume, read, or mount tenant B checkpoints; purged snapshots are unreachable).
   - Verify broker token revocation on hibernation/cancellation and absence of host/metadata/Kubernetes-API reachability from inside resumed actors.
   - Benchmark cold start vs hibernate/resume latency (`< 500ms` target) and S3 snapshot I/O cost across realistic 10–30 turn repository sessions.

## Consequences

- **No wasted complexity today:** Single-node, dogfood, and air-gapped Hibou deployments keep ADR-056's zero-CRD `batch/v1` Job model untouched.
- **Clear extension seam when agentic features arrive:** Designing `AgentSessionRunner` cleanly alongside Class 1 `ManagedWorkloadRunner` keeps scanning, deterministic remediation, and multi-turn AI sessions cleanly decoupled.
- **Security model scales cleanly:** Keeping Class 2 sessions untrusted proposers (verified independently before PR publication) prevents agent prompt-injection or compromised test suites from bypassing Hibou's forge/policy controls.

## Open questions

- **Checkpoint compatibility across `test` runtimes:** Validate whether Java/JVM and multi-process Node/Python test suites resume cleanly after Substrate Zstd RAM checkpoint/restore without breaking local sockets, clock-dependent timeouts, or broker mTLS leases.
- **Build cache separation:** Determine whether immutable ecosystem dependency caches (e.g., read-only Maven/npm layers) should be mounted separately from per-session writable overlays to keep S3 snapshot sizes small (`< 100 MB` vs multi-GB).
- **Self-hosted low-concurrency driver:** Decide whether to ship the minimal 1-Pod-per-session fallback driver first (fast time-to-value for single-tenant self-hosted AI remediation) and add Substrate only when SaaS concurrency demands multiplexing.

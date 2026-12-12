---
title: "Fouine vs. OpenGrep: Sub-Second Deterministic Static Analysis from 210k LOC to the 38M-LOC Linux Kernel"
description: "Why we built a deterministic, cache-warmed Rust SAST, IaC & Secrets engine that runs OpenGrep YAML rules 2x–6x faster cold and 146x–609x faster warm — plus benchmarks across five open-source codebases."
date: 2026-12-12
status: draft
topics:
  - fouine
  - sast
  - benchmark
  - opengrep
  - hibou
---

Modern teams are caught between two broken choices in static security analysis:

1. **Compiler-coupled analyzers** (CodeQL, enterprise JVM/C# suites) demand working builds, language toolchains, multi-gigabyte heaps, and 15–40 minute CI jobs—making them unusable in local editor loops or on unbuilt repositories.
2. **Single-pass YAML/AST scanners** (Semgrep OSS / OpenGrep) skip the build, which is great—until you hit real-world scale. They re-parse files on every run, spike into gigabytes of memory on multi-million-line monorepos, omit cross-file taint unless you pay for a proprietary engine, and handle Infrastructure-as-Code and Secrets with separate, disconnected tools.

**[Fouine](https://github.com/hibouhq/fouine)** (powering [Hibou](https://github.com/hibouhq/hibou) and usable standalone) is our clean-sheet answer written in Rust (**23 crates**, zero `unsafe` code, `MPL-2.0` engine + `Apache-2.0` rule packs, **with no open-core tier**).

Because Fouine is a new engine, its own first-party `Apache-2.0` rule catalog is still small and actively growing—so instead of asking teams to throw away existing rules, Fouine compiles declarative OpenGrep/Semgrep YAML rule packs **ahead of time** into a single-pass Rust engine backed by a `BLAKE3` content-addressed cache.

On **20,249 files (6.83M LOC) of OpenJDK** running the exact same OpenGrep YAML rules, Fouine completes a cold multi-language scan in **58.6 s** vs. **162.3 s** for OpenGrep `v2.1.0`—and a warm cached scan in **266.6 ms**. On **65,464 files (38.34M LOC) of the Linux kernel**, OpenGrep times out at **300.2 s** (`2.87 GB` RSS, zero results), while Fouine finishes cold in **114.3 s** (`1.84 GB` RSS) and warm in **980.5 ms** (`252.2 MB` RSS).

Below is why sub-second determinism matters for humans and coding agents, how Fouine performs on five open-source benchmarks running OpenGrep's own rules, our honest compatibility limits, and the Rust architecture under the hood.

---

## Shifting Left in the Age of Humans *and* Coding Agents

Security shifting left used to fail because tools were slower than human patience—especially proprietary, CI-only enterprise SAST suites that cannot run locally at all and routinely take **40+ minutes** in CI on large monorepos just to return a single feedback signal. Even a 60-second local scanner breaks when AI coding agents generate multi-file patches in seconds: it drops out of the inner feedback loop entirely, pushing agents to either commit unverified code or fall back to asking an LLM to "review this diff for security," which burns tokens, cannot trace multi-file call chains reliably, and gives a different answer on Tuesday than it gave on Monday.

To act as a **quality and security control plane over model-generated and human-written code**, static analysis needs three guarantees:

1. **Sub-second incremental latency:** Local CLI scans and LSP diagnostics (`fouine lsp`) must complete inside the edit-test loop—before a human stages a commit or before a coding agent declares a task done.
2. **Bit-for-bit determinism under resource caps:** No wall-clock regex timeouts that make `CWE-89` vanish under noisy CI runners, and no non-deterministic hash iteration. `fouine scan --jobs 1 --max-memory 512M` emits the exact same SHA-256 SARIF as `--jobs 20`.
3. **Structured, explainable evidence:** Every finding carries a canonical ID (`H-GO-002`, `H-JAVA-001`, `H-K8S-001`), a validated MITRE CWE (`CWE-78`, `CWE-89`, ...), exact byte/line spans, cross-file data-flow breadcrumbs, and machine-applicable suppression hygiene (`#nosec H-... -- <reason>`).

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer or Coding Agent
    participant LSP as fouine lsp (< 2 ms delta)
    participant CLI as fouine scan / pre-push (CAS)
    participant CAS as CI-Warmed .fpack Store (hibou:// or OCI)
    participant Hibou as Hibou Platform (PR Gates & Inventory)

    CAS-->>LSP: Hydrate default-branch UnitPack & SummaryPack (~3–6 MB)
    Dev->>LSP: Edit function or IaC template (didChange / didSave)
    LSP->>LSP: Reverse-cone SCC check with early cutoff
    LSP-->>Dev: Inline cross-file taint path + CWE + #nosec quick-fix
    Dev->>CLI: Run local gate before commit / PR
    CLI-->>Dev: Deterministic SARIF 2.1.0 (ms warm latency)
    Dev->>Hibou: Push branch / upload SARIF (+ OSV/Trivy deps, secrets)
    Hibou-->>Dev: Unified quality gate, coverage proof & release impact
```

---

## Head-to-Head Benchmark: OpenGrep Compatibility From 210k to 38.3M LOC

Because you can point `fouine rules compile` or `fouine scan --rules <dir>` directly at declarative OpenGrep/Semgrep YAML rule packs (`ADR-007`), teams do not have to wait for first-party rule ports to adopt Fouine.

### Methodology (Strict Apples-to-Apples)

Every run below was executed with [`scripts/bench/benchmark.py`](https://github.com/hibouhq/fouine/blob/main/scripts/bench/benchmark.py) at `-j 20` on the exact same isolated workspace copy (with test directories/files stripped symmetrically to match OpenGrep's audit scope):

- **Fouine runs with `--no-default-rules --rpack <compatible>`**: Both Fouine and OpenGrep `v2.1.0` execute the **exact same OpenGrep YAML rules** discovered on the fly from `opengrep-rules` (validating every accepted rule through `opengrep scan --validate` and `fouine rules compile`). Fouine's built-in rules were disabled (`--no-default-rules`) so both scanners ran identical rule logic.
- **Cold vs. Warm:** Fouine Cold uses `--no-cache`. Fouine Warm CAS measures the second run against the populated local CAS cache (`--cache-dir`). OpenGrep runs twice cleanly (`Run 1`, `Run 2`) since it has no cross-run incremental cache.
- **Peak RSS:** Measured directly via `os.wait4` (`ru_maxrss`). Per-scanner timeout was `300 s`.

### Master Results Table

| Repository (Commit) | Scope (Files / LOC / Langs / Rules) | Fouine Cold | Fouine Warm CAS | OpenGrep `v2.1.0` (Run 1 / Run 2) | Cold Speedup | Warm Speedup | Peak RSS (Fouine Cold / Warm vs. OpenGrep) |
|---|---|---:|---:|---:|---:|---:|---:|
| **`hibou/internal`** (Go) | `607` files · `210,783` LOC (`go`, `68` rules) | **4.19 s** (`4,185.7 ms`) | **17.9 ms** | 5.01 s / 4.61 s | **1.10x–1.20x** | **258x–280x** | **71.5 / 23.6 MB** vs. 1,061.0 / 1,014.2 MB (**14.8x** lower) |
| **`moby/moby`** (`846d7a951669`) | `1,497` files · `228,759` LOC (`go`, `68` rules) | **2.34 s** (`2,340.9 ms`) | **30.5 ms** | 4.44 s / 5.81 s | **1.90x–2.48x** | **146x–190x** | **85.5 / 20.9 MB** vs. 761.6 / 903.2 MB (**8.9x–10.6x** lower) |
| **`spring-framework`** (`c4ba29fd168e`) | `5,022` files · `741,418` LOC (`java`, `100` rules) | **7.37 s** (`7,370.7 ms`) | **97.8 ms** | 43.49 s / 37.54 s | **5.09x–5.90x** | **384x–445x** | **126.7 / 21.2 MB** vs. 938.9 / 867.8 MB (**6.8x–7.4x** lower) |
| **`openjdk/jdk`** (`becba0eebd0f`) | `20,249` files · `6,825,415` LOC (`java, cpp, js, py`, `464` rules) | **58.57 s** (`58,565.3 ms`) | **266.6 ms** | 162.34 s / 106.26 s | **1.81x–2.77x** | **399x–609x** | **593.0 / 60.8 MB** vs. 1,376.9 / 1,891.2 MB (**2.3x–3.2x** lower) |
| **`torvalds/linux`** (`c7e6e95444f8`) | `65,464` files · `38,335,814` LOC (`cpp, rust, py, rb`, `298` rules) | **114.31 s** (`114,311.5 ms`) | **980.5 ms** | **Timed out @ 300.16 s** (`exit -9`, Run 2 skipped) | **> 2.63x** (completed vs. `-9`) | **> 306x** (`< 1 s` vs. timeout) | **1,837.3 / 252.2 MB** vs. 2,870.0 MB (`killed`) |

### Visual Comparisons (Code-Rendered Charts)

#### Wall-Clock Scan Time (Lower Is Better)

```mermaid
xychart-beta
    title "Cold & Warm Scan Latency vs OpenGrep Run 1 (Seconds)"
    x-axis ["hibou (211k)", "moby (229k)", "spring (741k)", "openjdk (6.8M)", "linux (38.3M)*"]
    y-axis "Wall-Clock Seconds" 0 --> 310
    bar [4.19, 2.34, 7.37, 58.57, 114.31]
    bar [0.02, 0.03, 0.10, 0.27, 0.98]
    bar [5.01, 4.44, 43.49, 162.34, 300.16]
```

*\*Bars order per codebase: Fouine Cold, Fouine Warm CAS, OpenGrep `v2.1.0` Run 1. On `torvalds/linux`, OpenGrep was killed at the `300 s` timeout with exit `-9` and zero SARIF output.*

```text
Latency Scaling Across Codebases (Wall-Clock Time)
──────────────────────────────────────────────────────────────────────────────────
hibou/internal (211k LOC, 68 Go rules)
  Fouine Warm   ▏ 17.9 ms
  Fouine Cold   █▏ 4.19 s
  OpenGrep R1   █▌ 5.01 s

moby/moby (229k LOC, 68 Go rules)
  Fouine Warm   ▏ 30.5 ms
  Fouine Cold   ▊ 2.34 s
  OpenGrep R1   █▍ 4.44 s

spring-framework (741k LOC, 100 Java rules)
  Fouine Warm   ▏ 97.8 ms
  Fouine Cold   ██▍ 7.37 s
  OpenGrep R1   ██████████████▍ 43.49 s

openjdk/jdk (6.83M LOC, 464 polyglot rules)
  Fouine Warm   ▏ 266.6 ms
  Fouine Cold   ███████████████████▌ 58.57 s
  OpenGrep R1   ██████████████████████████████████████████████████████ 162.34 s

torvalds/linux (38.34M LOC, 298 polyglot rules)
  Fouine Warm   ▎ 980.5 ms (< 1 second!)
  Fouine Cold   ██████████████████████████████████████ 114.31 s
  OpenGrep R1   ████████████████████████████████████████████████████████████████████ [TIMEOUT @ 300.16s, -9]
```

#### Peak Memory Footprint (RSS MB — Lower Is Better)

```mermaid
xychart-beta
    title "Peak Resident Memory (MB) — Fouine Cold vs OpenGrep Run 1"
    x-axis ["hibou", "moby", "spring", "openjdk", "linux"]
    y-axis "Peak RSS (MB)" 0 --> 3000
    bar [71.5, 85.5, 126.7, 593.0, 1837.3]
    bar [1061.0, 761.6, 938.9, 1376.9, 2870.0]
```

```text
Peak Memory Comparison (MB RSS — Cold vs OpenGrep vs Warm CAS)
──────────────────────────────────────────────────────────────────────────────────
hibou/internal      Fouine Cold ██▍ 71.5 MB   | Warm 23.6 MB  | OpenGrep █████████████████████ 1,061.0 MB
moby/moby           Fouine Cold ███ 85.5 MB   | Warm 20.9 MB  | OpenGrep ███████████████▎ 761.6 MB
spring-framework    Fouine Cold ████▎ 126.7 MB| Warm 21.2 MB  | OpenGrep ██████████████████▊ 938.9 MB
openjdk/jdk         Fouine Cold ██████████▊ 593.0 MB | Warm 60.8 MB  | OpenGrep ███████████████████████████▌ 1,376.9 MB
torvalds/linux      Fouine Cold ████████████████████████████████████▊ 1,837.3 MB | Warm 252.2 MB | OpenGrep █████████████████████████████████████████████████████████▍ 2,870.0 MB (OOT)
```

---

## Parity Deep Dive & Honest Open Triage List

Speed is meaningless if detection drifts. On the three single-language codebases where both scanners ran cleanly with deep triage:

| Target | Fouine Count | OpenGrep Count | Exact `(path, line, ruleId)` Overlap | OpenGrep-Only (FN) | Fouine-Only (FP) |
|---|---:|---:|---:|---:|---:|
| **`hibou/internal`** (Go) | 76 | 76 | **76 / 76 (100%)** | **0** | **0** |
| **`moby/moby`** (Go) | 186 | 185 | **185 / 185 (100%)** | **0** | **1\*** |
| **`spring-framework`** (Java) | 44 | 44 | **44 / 44 (100%)** | **0** | **0** |

*\*Moby's 1 Fouine-only hit (`internal/testutil/stringutils.go:3`, `math-random-used`) is a **true positive** importing `"math/rand/v2"` and calling `rand.IntN` (even annotated `// #nosec G404`). OpenGrep flags grouped `import (\n "math/rand/v2"\n)` elsewhere in Moby while skipping single-line `import "math/rand/v2"`. We kept Fouine's accurate detection rather than copying OpenGrep's AST quirk.*

### Open Discrepancies on `openjdk/jdk` & `torvalds/linux` (Published for Transparent Fixing)

On the two multi-million-line polyglot repos, we observed specific parity gaps—here is the exact breakdown of what differed and why:

- **`openjdk/jdk` (`1,004` exact matches; `119` OpenGrep-only; `694` Fouine-only):**
  1. **Fouine C rules running on `.hpp` / `.cpp` files (`~652` Fouine-only hits):** Rules in `opengrep-rules/c/` specify `languages: [c]`. Because Fouine currently shares one `LanguageId::Cpp` frontend across `.c`, `.h`, `.cpp`, and `.hpp`, `insecure-use-memset` (`320` extra hits, e.g., `src/hotspot/cpu/aarch64/copy_aarch64.hpp:44`), `insecure-use-string-copy-fn` (`257` extra, e.g., `src/hotspot/cpu/s390/vm_version_s390.cpp:419`), and `insecure-use-strcat-fn` (`75` extra) also matched C++ implementation/header files that OpenGrep scoped strictly to C extensions. **Planned fix:** distinguish C vs. C++ extension masks when evaluating `languages: [c]` vs. `languages: [cpp]` compatibility packs.
  2. **Unqualified static/constructor call matching (`weak-random`: `39`, `use-of-md5`: `22`, `use-of-sha1`: `13` OpenGrep-only):** Rules like `use-of-md5` (`java.security.MessageDigest.getInstance(...)`) and `weak-random` (`new java.util.Random(...)`, `java.lang.Math.random(...)`) use package-qualified static calls in the YAML pattern while real Java code imports the short name (`MessageDigest.getInstance("MD5")` in `com/sun/crypto/provider/PBES1Core.java:105`, `new Random()` in `make/langtools/tools/javacserver/server/Server.java:153`). Fouine resolves package qualifiers on typed metavariables (`pkg.Type $VAR`), **but not yet on package-qualified static method / constructor literals**. **Planned fix:** expand file-import normalization onto static and constructor call pattern prefixes in `matcher.rs`.
  3. **Remaining `openjdk/jdk` items to triage:** `unsafe-reflection` (`11` OpenGrep-only, `2` Fouine-only), `use-after-free` (`17` Fouine-only in C++), `double-free` (`6` OpenGrep-only / `8` Fouine-only), `gcm-detection` (`5` OpenGrep-only / `4` Fouine-only), `ldap-entry-poisoning` (`5` OpenGrep-only), `insecure-trust-manager` (`4` OpenGrep-only), `html-in-template-string` (`3` in `make/data/docs-resources/resources/jdk-default.js`), `object-deserialization` (`3` OpenGrep-only / `4` Fouine-only), `overly-permissive-file-permission` (`2` in `XcodeProjectMaker.java:694`), `insecure-document-method` (`1`), and `detect-redos` (`1` in `make/conf/jib-profiles.js:1449`).
- **`torvalds/linux` (`27,075` Fouine findings; `0` OpenGrep baseline due to 300s timeout):**
  - OpenGrep was killed at `300.16 s` (`2.87 GB` RSS), so no automated OpenGrep baseline could be diffed. Fouine's top rules reflect real audit surface patterns in the kernel plus the same `languages: [c]` vs. `.hpp` header scoping note: `insecure-use-memset` (`23,091`), `unsafe-usage` (Rust `unsafe` audit rule, `2,350`), `insecure-use-string-copy-fn` (`915`), `insecure-use-strcat-fn` (`441`), `insecure-use-strtok-fn` (`70`), `dangerous-subprocess-use-audit` (`58`, e.g., `Documentation/sphinx/kfigure.py`), `double-free` (`30`), and `direct-use-of-jinja2` (`22`). Note also that Linux contains significant Shell (`sh`/`bash`) tooling in `scripts/` which was excluded here because Fouine does not yet ship a `tree-sitter-bash` frontend.

---

## Honest Limitations: Which OpenGrep Rules Are Excluded—and Which Can Be Rewritten Natively

In our benchmark harness, every candidate rule from `opengrep-rules` goes through `fouine rules compile` before either engine runs. Here is **every reason a rule was filtered out** across `openjdk/jdk` (`236` of `700` excluded) and `torvalds/linux` (`195` of `493` excluded), separating **intentional engine safety gates that CAN be rewritten in native Fouine rules** from **true current engine boundaries**:

| Exclusion Reason | `openjdk` | `linux` | Can You Rewrite It as a Native Fouine Rule? |
|---|---:|---:|---|
| **`fouine:missing-cwe`** (no MITRE CWE metadata, or uses abstract Pillar/View CWEs) | 129 | 114 | **Yes (1-line fix).** Fouine refuses CWE-less security rules at compile time (`ADR-007 §5`) so Hibou policies (`cwe:89`, OWASP/Top-25 gates) never silently strand findings under `cwe:none`. Add concrete CWE metadata and the rule compiles cleanly. |
| **`fouine:regex-backtracking/invalid`** (PCRE lookarounds `(?=...)`, `(?!...)`, backreferences `\1`) | 15 | 16 | **Yes (in almost all cases).** Lookarounds are refused intentionally to enforce linear `O(N)` DFA guarantees (zero ReDoS, zero flaky wall-clock timeouts). Negative lookahead (`foo(?!bar)`) rewrites cleanly into `patterns` (`foo($X)`) + `pattern-not` / `metavariable-regex`; positive lookarounds rewrite into multiple linear `metavariable-regex` clauses; `\1` backreferences rewrite into AST metavariable unification (`$X` used twice). |
| **`fouine:unsupported-language`** (e.g., `generic`, `regex`, Shell/`bash`) | 36 | 19 | **Partially.** `[generic]` / `[regex]` rules (not AST-aware) were excluded from AST benchmarks; Rust, Go, Java, Python, TS/JS, C/C++, C#, Kotlin, PHP, Ruby, Helm, K8s, Terraform, and Dockerfile are native. Missing AST frontends like `bash` cannot be written as CST rules without adding the grammar crate. |
| **`duplicate-rule-id`** (overlapping IDs across `c/` & `cpp/` or subpacks) | 38 | 28 | **N/A** (deduplication inside `benchmark.py`, not an engine limit). |
| **`fouine:rule-schema`** (rule uses unsupported top-level/clause schema variations) | 13 | 10 | **Case-by-case** — most translate directly into standard declarative `patterns` / `pattern-either` / `fouine/v1` `TaintModelPack` rules. |
| **`clause:pattern-not-regex`** | 4 | 7 | **Rewritable via `pattern-not` + `pattern-regex` / anchored `metavariable-regex`; engine support straightforward.** Only excluded because the compatibility compiler hasn't wired the `pattern-not-regex` key yet (already backed by linear `regex-automata`). |
| **`clause:metavariable-type`** (external unbuilt type checks) | 1 | 1 | **Only when types are in source.** Where source declarations exist, `(Type $VAR)` / `Type $VAR` already work natively. When a rule depends on return types from unbuilt third-party JARs/wheels whose definitions live outside the repo, a build-free scanner needs a declarative return-type or `TaintModelPack` entry (planned via `.fouine-models.yaml` expansion and optional `SCIP` import). |

### Two Deeper Architectural Trade-Offs to Know

1. **Imported OpenGrep `mode: taint` vs. Native `FlowIR`:** OpenGrep YAML `mode: taint` rules imported via compatibility mode execute **intra-procedurally per function/method** (seeded with class-level/file-level sources, matching OpenGrep OSS semantics). Full **cross-file inter-procedural** `FlowIR` + Tarjan SCC taint currently powers Fouine's native rules and `.fouine-models.yaml` `TaintModelPack`s; AOT compilation of OpenGrep taint specs into Stage 2 `FlowIR` summaries is next on the roadmap.
2. **Bounded DP & File-Local Statement Guards:** Multi-ellipsis `{ ... $X ... }` method-body patterns bound at `65,536` failed DP states and `2,048` method tokens, and unparenthesized metavariables stop at control keywords (`return`, `else`, `if`) and uncontinued newlines. That guarantees predictable cold speed even on 38M-LOC C/C++ repositories, at the cost of rejecting pathological single-pattern rules designed to match thousands of tokens across nested scopes without helper decomposition.

---

## Under the Hood: How Fouine Achieves Sub-Second Scale

Three architectural choices explain why Fouine runs 2x–6x faster cold and 146x–609x faster warm on the exact same OpenGrep YAML rules:

```mermaid
flowchart LR
    Src["Repository Source & IaC Files"] --> Pre["SIMD Aho-Corasick Prefilter\n(> 2 GB/s, eliminates 85–98% of rules)"]
    Pre --> CST["Single-Pass CST Automaton\n(Node-kind dispatch + 65k DP memo)"]
    Src --> Lower["Stage 1: ANF FlowIR + Imports\n(UnitPack stored in BLAKE3 CAS)"]
    Lower --> Graph["Stage 2: SymbolGraph & Tarjan SCC\n(Bottom-up summaries + Early Cutoff)"]
    Graph --> Models["Declarative YAML TaintModelPacks\n& GraphRules (Helm/K8s/TF)"]
    CST --> Out["Deterministic SARIF 2.1.0 + fouine lsp"]
    Models --> Out
```

1. **Monotonic `Aho-Corasick` prefiltering (`> 2 GB/s`):** Every pattern compiles into a required-literal boolean formula before scanning starts (`pattern-not` never prunes). One SIMD byte scan eliminates 85–98% of rules per file before touching a `tree-sitter` parser.
2. **Single-pass CST dispatch + bounded DP memoization:** One tokenized CST leaf stream is shared across all active rules per file, with node-kind indexing and a deterministic `65,536`-state failed-path cache (`ADR-007 §2.2`) so multi-ellipsis rules cannot explode into super-linear backtracking or depend on wall-clock timers.
3. **Line-independent `.fpack` Merkle CAS + early cutoff:** CI stores per-file `UnitPack`s and bottom-up callable `SummaryPack`s in `BLAKE3`-verified archives (`hibou://`, OCI/Artifactory, or local disk). When one function changes inside a multi-million-line repo, Fouine re-parses only the edited file and stops propagating whenever its parameter→return summary hash stays unchanged.

---

## Beyond Compatibility: Engine Capabilities vs. OpenGrep OSS (`v2.1.0`)

Fouine's first-party `Apache-2.0` rule catalog is still young and actively expanding—which is exactly why OpenGrep YAML compatibility comes first. Beneath the rule packs, however, Fouine's underlying engine goes far beyond single-file AST matching:

| Engine Capability | Fouine (`MPL-2.0` / `Apache-2.0`) | OpenGrep OSS (`v2.1.0`) |
|---|---|---|
| **Inter-procedural cross-file taint** | **Built into OSS core** — Stage 1 ANF `FlowIR` + Stage 2 `SymbolGraph` & Tarjan SCC summaries (`k <= 4` access paths, interface/trait dispatch) | Single-file intra-procedural taint in OSS (`--enable-interfile` restricted outside OSS core) |
| **SAST languages** | **Cross-file taint across 9 languages** (Java, Go, Rust, JS/TS, Python, C#, Kotlin, PHP, C/C++) + **AST checks for Ruby** | Broad AST language coverage, incl. Shell/Bash, Scala, Swift, Solidity |
| **First-party SAST/IaC rule catalog** | **Early & actively growing (`Apache-2.0`);** runs OpenGrep/Semgrep YAML packs natively while native rules & `TaintModelPack`s expand toward full parity | Mature community `opengrep-rules` catalog |
| **IaC & graph security** | **Built-in:** Span-preserving Helm rendering (`values.yaml` ↔ `templates/*.yaml`), K8s workload→SA→RBAC `GraphRule`s, Terraform/HCL2 cross-module flow, Dockerfiles | YAML/HCL/Dockerfile syntax patterns (no Helm template↔values provenance or K8s RBAC graph engine) |
| **Secrets engine** | Built-in streaming Aho-Corasick + Shannon entropy + test/fixture noise filters (`H-SEC-*`) | Generic / regex secret rules |
| **Incremental cross-run cache** | **Yes** — `BLAKE3` Merkle `.fpack` CAS (`file://`, `hibou://`, OCI/Artifactory) with line-independent summary hashing & early cutoff | None across invocations (full rescan every CLI run) |
| **Live IDE integration** | Built-in `fouine lsp` + `hibou lsp` bridge (VS Code, Cursor, Antigravity, JetBrains, Neovim, Zed) with live cross-file flows & `#nosec` code actions | LSP mode without shared CI cross-file summary CAS |
| **Mandatory CWEs across Code + IaC** | **Enforced at compile time (`E_RULE_INVALID_CWE`)** — rejects missing or abstract Pillar/View CWEs | Optional metadata (`cwe` omitted in many rules) |
| **Determinism under low CPU/RAM** | Identical SARIF from `-j 1 --max-memory 512M` to `-j 20`; zero wall-clock timers | Best-effort per-file `timeout` flags (`match_time`) can alter results under load |
| **Regex safety guarantees** | Linear-time `regex-automata` DFA only (`O(N)` compile-time check rejects ReDoS/backtracking patterns) | PCRE backtracking engine (with runtime timeout fallback) |

---

## How Fouine Fits Into the Next-Gen `Hibou` Platform

Fouine is the static analysis engine inside **[Hibou](https://github.com/hibouhq/hibou)**—our broader effort to replace fragmented AppSec dashboards with a unified, developer- and agent-friendly security platform:

- **No-drama org onboarding:** Connect GitHub/GitLab/forges once and scan all repositories—including repos without CI pipelines—while Hibou explicitly reports *completeness* (missing lockfiles, unbuilt Dockerfiles, unresolved external modules) instead of pretending an incomplete scan is clean.
- **Beyond SAST (`SCA`, Secrets & External SARIF):** Hibou pairs Fouine's SAST/IaC/Secret detection with in-process dependency inventory (`osv-scalibr` + OSV/Trivy advisories), license and EU CRA policy gating, active secret validity & blast-radius verification, and first-class SARIF ingestion for any external tool you already run.
- **Signed Presence Proofs & Shared CAS:** CI populates `.fpack` caches via `hibou://` streaming proxies or enterprise registries (Artifactory/Nexus/OCI with read-only developer/agent tokens and zero presigned S3 URLs), so local IDEs, AI coding agents, and PR gates always agree on the same ground truth.

---

## Try It Yourself & Reproduce These Numbers

You can run the exact same head-to-head benchmark on any local directory or Git repository—without committing external rules:

```bash
# 1. Clone and build Fouine release binary (or install from releases)
git clone https://github.com/hibouhq/fouine.git && cd fouine
cargo build --release --bin fouine

# 2. Run a standalone cross-file scan (warm CAS automatically after first run)
./target/release/fouine scan --sarif-output fouine.sarif /path/to/your/repo

# 3. Reproduce the OpenGrep parity & performance benchmark on any Git repo
python3 scripts/bench/benchmark.py \
  --target https://github.com/spring-projects/spring-framework.git \
  --languages java \
  --auto-install-opengrep \
  --ruleset opengrep-compatible \
  --scanners fouine,opengrep \
  --out-dir .bench-out/spring
```

Explore the architecture records in [`docs/adr/`](https://github.com/hibouhq/fouine/tree/main/docs/adr), check out [`hibouhq/fouine`](https://github.com/hibouhq/fouine), or open an issue in [`hibouhq/fouine/issues`](https://github.com/hibouhq/fouine/issues) for any C/C++/Java parity edge case from our open punch-list above.

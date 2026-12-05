# ADR-057: Support SHA-1 and SHA-256 Git repositories

## Status

Accepted — local compatibility implemented (2026-12-05). Codebase validation,
all-zero sentinel handling, IaC Git-pin classification, CVE Git corpus
ingestion, native Git checkout/remediation paths, frontend commit detection,
and local SHA-1/SHA-256 regression tests (including Git 2.56.0, Gitleaks
8.30.1, and Betterleaks 1.7.1) are in place. Opt-in live GitHub preview
qualification remains required before advertising end-to-end production SHA-256
support. This ADR does not migrate Hibou's own repository.

Related: [ADR-010](010-secret-scanning.md),
[ADR-017](017-canonical-pull-request-ref.md),
[ADR-018](018-forge-native-quality-gate-checks.md),
[ADR-045](045-built-in-dependency-inventory.md),
[ADR-050](050-guided-remediation-pull-requests.md),
[ADR-052](052-forge-write-access-least-privilege.md),
and [ADR-054](054-github-without-webhooks.md).

## Context

[GitHub's December 3, 2026 announcement](https://blog.github.com/changelog/2026-12-03-sha-256-git-repositories-are-now-in-public-preview/)
introduces SHA-256 repositories in public preview on github.com and GitHub
Enterprise Cloud with data residency. New repositories can choose SHA-1 or
SHA-256 through the UI or API. Existing repositories remain SHA-1, and GitHub
does not allow changing a repository's hash algorithm after creation.
The announcement does not establish GitHub Enterprise Server support.

SHA-1 Git object IDs have 40 hexadecimal characters; SHA-256 object IDs have
64. GitHub specifies Git 2.30 or later and warns that alternative Git
implementations and tools consuming API or webhook object IDs must also be
compatible. Cloning negotiates the repository's format automatically.
GitHub also announces SHA-256 as the default for new repositories in Git 3.0;
Hibou's compatibility must not depend on that future default.

Hibou uses commit identity throughout uploads, immutable snapshots, PR
head/base/merge provenance, reconciliation, dependency extraction, secret
scanning, quality gates, releases, and remediation. Accepting a longer string
at one boundary is therefore insufficient.

### Current implementation evidence

- [Webhook validation](../../internal/server/webhooks.go),
  [secret-scan argument validation](../../internal/secretscan/subprocess.go),
  and [forge remediation validation](../../internal/forge/remediation.go)
  already accept full 40- and 64-character lowercase IDs.
- [Manifest checkout](../../internal/secretscan/manifests.go) uses native Git
  clone/fetch and parses variable-length tree object IDs. Its inventory digest
  is a separate SHA-256 content digest, not a Git object ID.
- [Snapshot storage](../../internal/store/migrations/00001_initial_schema.up.sql)
  and later [extraction storage](../../internal/store/migrations/00061_dep_extraction.up.sql)
  use text commit fields. [CLI uploads](../../cmd/upload.go) and
  [frontend API types](../../site/src/api/client.ts) carry strings.
  These are favorable foundations, not proof of full compatibility.
- [Dependency-pin classification](../../internal/depinventory/iac.go) only
  recognizes 40-character Git pins as recorded evidence, including GitHub
  Actions references and GitLab includes/components.
- [CVE Git ingestion](../../internal/cvefeed/source.go) uses a SHA-1-only
  pattern for remote heads, historical commits, blob listings, and missing
  objects. A SHA-256 corpus would be rejected or its objects omitted.
- [The runtime image](../../apko.yaml) includes native Git and Gitleaks.
  [Betterleaks packaging](../../Dockerfile) documents an embedded go-git
  implementation. Native Git compatibility does not establish compatibility
  for that embedded implementation or any other scanner.

## Decision

### 1. Preserve repository-native object identity

Support both formats without converting, rehashing, padding, or truncating
object IDs. Keep existing `commit_sha`, `base_commit_sha`, and
`merge_commit_sha` field names and full string values; a wire-field rename
would add disruption without improving compatibility.

Where a full Git object ID is required, accept exactly 40 or 64 hexadecimal
characters. Normalize accepted case consistently with existing boundaries.
Reject short IDs, arbitrary lengths, revision expressions, and option-like
values in those fields. Reuse a shared validator for Git object identity when
implementing the change, rather than adding more independent regexes.
Optional empty values retain only their explicitly defined existing meaning.

Commit identity remains repository-scoped. Abbreviations are display-only;
lookups, authorization, deduplication, job matching, links, copied values,
and provenance use full IDs. Canonical PR refs remain unchanged under ADR-017.
The same source history in a newly created repository is not the same
repository identity or a continuation of its security history.

Git object IDs must remain distinct from artifact checksums, inventory
digests, secret hashes, and finding fingerprints. Do not broaden unrelated
SHA-256 checksum validation or rewrite stored fingerprints.

### 2. Use native Git negotiation and verify tool capabilities

Continue using native Git for existing clone/fetch/checkout operations through
the existing hardened execution paths. Do not force `--object-format=sha256`
on clones or change global Git defaults. Any workflow that initializes a
repository before fetching must explicitly match the source object format.

The compatibility floor is Git 2.30, as documented by GitHub. Qualify the
actual pinned Git and scanner versions shipped in server/workload images;
the floor alone is not a scanner support guarantee.

After checkout, `git rev-parse --show-object-format` provides local format
evidence. GitHub's
[repository hash-algorithm endpoint](https://docs.github.com/rest/repos/repos#get-the-hash-algorithm-for-a-repository)
can provide remote capability evidence where available. Do not require that
new endpoint on every request or treat an unavailable endpoint on another
forge/GHES as proof of SHA-1. A full ID's length identifies its encoding, not
the capabilities of every operation against its repository.

Qualify each scanner independently, especially implementations that read
Git objects without native Git. An incompatible required scanner produces a
visible blocked/failed scan with its reason, not an empty successful report,
an implicitly skipped scan, or a passing gate. Preserve existing scan-plan
and incomplete-evidence semantics. Do not silently replace a configured
scanner or reduce history scanning to a worktree scan.

### 3. Apply compatibility throughout the pipeline

Implementation covers:

- CLI/API uploads and CI metadata, including full PR head/base/merge IDs;
- forge webhooks and polling, including deletion events without treating
  all-zero sentinel IDs as real commits;
- persistence, cache keys, snapshot/job matching, exports, and frontend
  display/link/copy paths, preserving full repository-scoped identity;
- native Git checkout, tree/blob parsing, partial clones, history/range
  scans, and exact-commit dependency extraction;
- Git dependency pins, including the existing IaC classification paths;
- CVE corpus remote-head/blob/history ingestion and persisted checkpoints;
- quality-gate publication, release/tag resolution, onboarding writes,
  remediation base verification, branch creation, and PR publication.

Keep permissions and write confinement from ADR-052 unchanged. A hash-format
change must not grant additional forge access.

Audit column widths and constraints before changing schemas. Existing text
fields do not need a migration merely because IDs become longer. Do not add
a second parallel snapshot model or infer a repository migration from new
metadata.

### 4. Qualify support before advertising it

Use focused regression tests for full 40/64-character IDs and invalid inputs,
plus real local repositories initialized with both object formats. Local
fixtures must exercise checkout, tree/blob parsing, commit ranges, exact
commit selection, and dependency-pin classification. Keep SHA-1 regression
coverage alongside SHA-256 cases.

Then run an opt-in live GitHub preview qualification on a disposable SHA-256
repository: enroll/sync it, push a branch, open a PR, upload CI artifacts with
head/base/merge provenance, complete extraction and configured secret scans,
publish the gate on the exact commit, resolve a release tag, and exercise
onboarding/remediation writes when enabled. Verify full IDs survive storage,
API responses, exports, links, and copied UI values.

Tests must also demonstrate that incompatible tools fail visibly and cannot
produce successful coverage or gates. Mock API fixtures are useful for
64-character payloads but do not prove live forge compatibility; local Git
tests do not prove GitHub Actions or scanner compatibility.

Record qualification per forge/deployment and tool version. Do not advertise
GitHub preview results as GHES, GitLab, Forgejo, or all-scanner support.
Document the verified matrix and operator requirements in deployment guidance
when implementation lands.

## Alternatives considered

- **Remain SHA-1-only:** avoids immediate qualification work but excludes new
  repositories and leaves hard-coded assumptions ahead of Git's transition.
- **Only widen validators:** necessary but insufficient; object readers,
  dependency evidence, scanners, and forge writes can still fail.
- **Migrate Hibou itself immediately:** not needed for consuming SHA-256
  customer repositories. GitHub cannot change the existing repository's
  format in place; any separate migration requires its own decision.
- **Treat every hexadecimal string as a commit:** weakens input contracts and
  admits ambiguous or malformed identity.
- **Replace all Git/scanner implementations now:** broader than necessary.
  Retain working native Git paths; upgrade or replace an embedded
  implementation only where qualification demonstrates a blocker.

## Consequences

Hibou can follow the ecosystem transition without breaking SHA-1 repositories
or creating separate analysis models. The existing string/text representation
and native Git paths reduce the expected implementation cost.

The principal risk is partial compatibility that looks successful while
omitting evidence. Tool qualification and visible failures are mandatory;
support is not complete when an upload merely accepts 64 characters.
Preview availability and mixed toolchains require a documented support matrix.

SHA-256 improves Git object collision resistance. It does not authenticate
the author, establish trust in repository contents, replace signatures, or
make executing repository-controlled code safe. Existing authorization,
provenance, and workload isolation requirements remain unchanged.

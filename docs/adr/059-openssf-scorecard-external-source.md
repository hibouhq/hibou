# ADR-059: OpenSSF Scorecard as an external source

## Status

Partially implemented in code (2026-12-06); the design below remains the
target. The current implementation covers the shared dependency cache, the
dependency posture UI across Repository Dependencies, Organization Dependencies,
Dependency Graph posture mode, Component detail (`LibraryDetailModal`), Finding
detail drawer, Organization Insights Reach × Posture scatter/table, and the
upgraded Advisory activity health card (budget meter, coverage bar, ETA), plus
the read-only project history/fan-in/live-details endpoint. Own-repository
posture cards, PR signals, notifications, CLI/MCP/CRA surfaces, and private
repositories remain to be implemented.

The workflow and README badge have been pushed, but the first GitHub Actions
run failed before creating a job because the repository/organization Actions
policy does not allow the pinned `ossf/scorecard-action`. The badge URL is
valid; until the action is allowed and publishes a result, the Scorecard API
returns 404 and its badge endpoint displays "invalid repo path".

Related: [ADR-031](031-cra-compliance-automation.md),
[ADR-034](034-absence-is-not-resolution.md),
[ADR-035](035-bundled-scanners-and-coverage-policy.md),
[ADR-041](041-regulated-environments-replacing-veracode.md),
[ADR-042](042-ide-extensions.md),
[ADR-045](045-built-in-dependency-inventory.md),
[ADR-048](048-depsdev-gossip-signals.md) (which left Scorecard "its own ADR
if wanted"), [ADR-056](056-secure-kubernetes-workload-execution.md).

## Summary

Hibou reads [OpenSSF Scorecard](https://github.com/ossf/scorecard) results
from the public Scorecard API (`api.scorecard.dev`). It does not take them
in as SARIF uploads. A score is a fact about a **project**, not a weakness at
a code location. It is stored once per source repository, shared across the
instance, and shown in two places:

1. **Your own repositories:** a posture card on a repository whose upstream
   is a public project with a published result.
2. **Upstream dependencies:** the score of each component's source
   repository, joined through the `source_repo` that ADR-048 already stores,
   with an advisory signal on PR-introduced dependencies whose score is low.

Scores are attributes, not findings. They never enter severity counts, SLAs,
or the presence and resolution model of ADR-034.
They get their own visual language (§9): a teal posture palette, a ring
glyph and a per-check strip, never the severity colours.

## Context

### What Scorecard is

Scorecard runs about 18 heuristic checks against a source repository and
scores each one from 0 to 10, or `-1` when the check could not run. It then
combines them into a weighted overall score. Examples are
`Branch-Protection`, `Code-Review`, `Dangerous-Workflow`, `Maintained`,
`Pinned-Dependencies`, `Signed-Releases`, `Token-Permissions` and
`Vulnerabilities`. Results reach the public API two ways:

- **The weekly OpenSSF crawl** of about a million popular projects. These
  results are scored with the default token, so `Branch-Protection` is often
  incomplete.
- **The `ossf/scorecard-action` workflow** with `publish_results: true`. A
  project publishes its own result, signed with its workflow OIDC identity,
  on every push to the default branch and on a schedule. This repository
  adopted it in `.github/workflows/scorecard.yml`.

Probe, 2026-12-05:

```text
GET https://api.scorecard.dev/projects/github.com/ossf/scorecard
200  {date, repo{name, commit}, scorecard{version, commit}, score: 8.6,
      checks[{name, score, reason, details[], documentation{url, short}}]}

GET https://api.scorecard.dev/projects/github.com/hibouhq/hibou
404  (nothing published yet)        cache-control: max-age=600
```

deps.dev's `GetProject` (`GET /v3alpha/projects/{key}`) embeds the same
structure (`scorecard.overallScore`, `checks`, `date`), but only from the
crawl: on the probe date its `expressjs/express` result was more than three
months old. Hibou does not call it today. The `purlbatch` and
`findingsbatch` answers it already fetches carry the project key
(`relatedProjects`), not the score, so either source costs one extra request
per project.

### What Hibou has today

- **SARIF ingestion.** `hibou upload results.sarif` would accept the
  Scorecard action's SARIF output today. See "Alternatives considered" for
  why this ADR rejects that path.
- **`package_signals.source_repo`** (ADR-048 §2). This is the source
  repository of every public component version, already fetched at no extra
  cost. It is the join key for dependency scores.
- **The forge model** (`internal/forge`). It knows each repository's host,
  path and visibility for GitHub, GitLab and Forgejo.
- **The provider pattern** (`internal/provider/*`). It provides fixtures,
  backoff, an enable switch, a URL override, and a source health card on
  Settings → Advisory activity.

### Why now

- Repository posture is half of the supply-chain story Hibou tells. Today
  Hibou says which of your dependencies are vulnerable, deprecated or in
  cooldown, but not which are unmaintained, unreviewed or built by dangerous
  workflows.
- CRA Art. 13(5) (ADR-031) requires due diligence on integrated third-party
  components. A per-dependency Scorecard record is cheap, public and
  recognised evidence for it.
- Hibou has a Scorecard workflow, but it has not published a result yet
  because the action is not currently allowed by the GitHub Actions policy.

## Decision

### 1. Source: the Scorecard API, read-only, no credentials

A new provider, `internal/provider/openssf/scorecard`, calls
`GET {url}/projects/{host}/{owner}/{repo}` and nothing else.

- `HIBOU_OPENSSF_SCORECARD_ENABLED` (default `true`, like OSV, deps.dev, KEV and
  EPSS) and `HIBOU_OPENSSF_SCORECARD_URL` (default `https://api.scorecard.dev`, for an
  egress proxy). A per-org opt-out exists for mixed instances, as in ADR-048.
- Offline and mirror-only modes (ADR-035) disable it. Results are then
  **"not evaluated"**, never zero.
- deps.dev is **not** used for Scorecard data. It would be a second request
  per project for older crawl-only results, and two copies of one score
  invite disagreement. The single source is documented and replaceable
  behind the provider interface.
- Hibou never runs Scorecard itself in this ADR, and never sends a forge
  token to the API.

### 2. A score is a project attribute, not a finding

The reasoning is the same as ADR-048 §2. A failed `Branch-Protection` check
is a fact about how a project is run, not a defect at a line. Making checks
into findings would mean:

- Inventing a `vulnerability_type`, or misusing `sast` or `generic`.
- Inventing severities, which ADR-038 reserves for vulnerabilities.
- Feeding checks into presence states. Scorecard results have no file
  coverage and change without a code change: a setting toggled in the forge
  UI moves `Branch-Protection`.

**Fan-in.** The key is the source repository, not the package, the version
or the repository that uses it. Every version of a package, every package of
a monorepo (all `@babel/*` packages map to `github.com/babel/babel`), and
every Hibou repository depending on any of them share **one row and one
request**. Components are not copied: reads join component →
`package_signals.source_repo` (indexed) → `project_scorecards`. The request
volume therefore grows with the number of distinct upstream projects, not
with components × versions × repositories.

**Storage is tiered**, sized on the probe answers (10 to 35 KB raw; 1.3 to
1.9 KB for name, score and reason per check; 0.3 to 0.4 KB for scores
only):

- `project_scorecards`, every project: `project_key` (primary key), `score`
  (numeric(3,1), nullable), `checks` (compact jsonb: name, score and reason
  only), `scored_commit`, `scorecard_version`, `scored_at` (the API's
  `date`), and `status` (`ok`, `not_found`, `error`). Unsupported hosts are
  counted but not stored.
  `fetched_at` and `next_fetch_at`. Per-check `details` and the
  documentation URL are dropped. The URL is derived from the check name and
  `scorecard_version`. This is about 2 KB per project: 20,000 projects take
  about 40 MB.
- `project_scorecard_details (project_key, raw)`, **only for the instance's
  own repositories** (§3): the full answer, with `details` and unknown
  fields, shown on the repository card. For a dependency, the finding drawer
  fetches details live when someone expands them, then holds them in process
  memory for the API's `max-age` (600 s). They are not persisted.
- `project_scorecard_history (project_key, scored_at, score,
  check_scores)`, where `check_scores` is `{name: score}`. A row is written
  **only when the overall score or a check score differs from the previous
  row**, not on every fetch. Trends and `scorecard.dropped` read from it.

Unknown checks keep their name, score and reason in `checks` and are shown
generically. A row no longer referenced for 30 days, by an own repository or
by a component in a scanned snapshot, is deleted with its history.

### 3. Your repositories

A repository is looked up only when **both** of these hold:

- the forge reports it as **public**, and
- its host is one the API serves.

Private and internal repositories are never sent, because their names are
themselves confidential. They show "Not available: private repository" and
a pointer to §7.

Where it shows (layouts in §9.6):

- **Repository overview:** a Scorecard card with the overall score, the
  scored commit relative to the default branch head ("scored 3 commits
  behind"), age, and a per-check table with Scorecard's reason and
  documentation link. Checks scoring below 5 are listed first; the rest
  collapse behind "show all".
- **Organization overview:** score distribution across public repositories
  and the weakest checks org-wide (for example "`Token-Permissions` < 5 in
  14 repositories").
- **Status labels:**
  - **Not published.** A public repository with a `404` result. The card
    links to the workflow setup.
  - **Stale.** `scored_at` older than 14 days, which means the workflow
    stopped running or the crawl dropped the project.
- **Notifications:** an optional `scorecard.dropped` event, through the
  existing dispatcher, when the overall score falls by at least 1.0 or any
  check falls to 0.

### 4. Upstream dependencies

The project key comes from `package_signals.source_repo` (ADR-048), with a
build-attested repository preferred, as ADR-048 already decides. A component
without a `source_repo` shows "Unknown source repository", not a score.

- **Dependencies tab:** an `OpenSSF` column, summary strip and the
  `openssf-score` / `openssf-check` filters (§9.4; provider-namespaced per
  [ADR-060](060-supply-chain-posture-and-provenance-sources.md) so a future
  multi-provider `posture:` rollup does not break existing queries).
- **Finding drawer and component detail** (ADR-045 §5): the upstream
  score, check strip and weakest checks (§9.5).
- **`hibou deps list` and `hibou deps scan`:** the column, plus
  `--fail-on 'scorecard<3'` (ADR-046).
- **MCP `check_packages`** (ADR-048 §7): returns the score and the weakest
  checks, so agents choosing a library see it.
- **CRA export** (ADR-031): records the score, check results and
  `scored_at` per integrated component, as due-diligence evidence.

### 5. The PR signal is advisory

A dependency **newly introduced** by a PR gets a `low-scorecard` signal in
the PR delta when any of these holds:

- overall score is below the org threshold (default `3.0`),
- `Maintained` is 0,
- `Dangerous-Workflow` is 0.

It uses the gate categories of ADR-018 with `enforcement: advisory` by
default. An org may set it to `blocking`, but "not evaluated", "not found"
and "unknown source repository" **never block**: a missing answer is not a
bad answer (ADR-034). Existing dependencies are not re-gated when a score
changes; the dropped-score notification covers them.

Scorecard heuristics have known false negatives and false positives, for
example `Code-Review` on single-maintainer projects and `Fuzzing` on
non-OSS-Fuzz projects. The UI therefore says "OpenSSF Scorecard reports",
never "Hibou found".

### 6. Refresh, budget and resilience

**Implementation status:** the current pass only looks up dependency source
repositories. It runs after the deps.dev package-signal refresh (24h by
default), caps project lookups per UTC day at `daily_budget`, uses eight
concurrent requests, and rotates a persisted project-key cursor so projects
beyond the first batch are not starved. Successful and not-found results are
shared per project; dependencies refresh after 6-8 days, not-found rows after
7 days, and failed lookups retry after 24 hours. The health card reports pass
status and counts. Repository cards, per-org opt-outs, HTTP-request-level
accounting, circuit breaking, and the other §3-§5 integrations remain
unimplemented.

- **What is in scope.** The current implementation looks up source repositories
  of components in the snapshots the advisory pass already scans (default
  branches, eager branches, pinned releases), deduplicated by project key.
  Public repositories owned by the instance are a future surface. No request
  is made for these:
  - a component without a `source_repo`;
  - a private package (no `source_repo` is stored, ADR-048 §4);
  - a host the API does not serve. Hibou counts it as unsupported in health
    and never asks.
- **Fetch by due date, not by daily sweep.** A leader-locked pass after the
  package-signal refresh fetches only rows with `next_fetch_at <= now`, in
  cursor-rotated project-key order.
  `next_fetch_at` is set from what the row is:

  | Row | Next fetch | Why |
  |---|---|---|
  | Own public repository | 24 h | Publishers update on every push |
  | Dependency, `ok` | 7 days ± 1 day jitter | The crawl is weekly; a dependency signal does not need fresher data |
  | Dependency, `not_found` | 7 days ± 1 day | Most projects never publish; the crawl adds them weekly at best |
  | `error` | Backoff from 1 h to 24 h | Do not hammer a failing upstream |
  | `unsupported_host` | Never; re-evaluated if the host list changes | Nothing to ask |

  Jitter spreads the first fill and the steady state evenly over the week.
  Steady state is about one request per in-scope project every 7 days: about
  2,900 requests a day for 20,000 projects.
- **No conditional requests.** The probe found no `ETag` or `Last-Modified`
  header, so every refresh downloads the full answer (10 to 35 KB, about
  60 MB a day at the scale above). The body is parsed and slimmed in memory.
  The cache row's fetch timestamps are updated after every successful lookup;
  history is written only when the overall score or check-score map changes.
  Transient failures use exponential retries; `Retry-After` and the API's
  `max-age` are not currently honored.
- **Budget.** `HIBOU_OPENSSF_SCORECARD_DAILY_BUDGET` (default 5,000 project lookups).
  When more rows are due than the remaining daily budget allows, a rotating
  cursor leaves the rest for a later pass. The first fill of a large instance therefore takes several
  days by design. The health card shows the backlog.
- **PR-introduced dependencies.** Not implemented. The target design fetches
  on the spot only when no row exists for the project. A row that exists,
  however old, is used as-is and labelled with its age.
- **Rate limits.** Upstream limits are not published. The current client uses
  at most 8 concurrent lookups and backs off on 429 and 5xx. Repeated failures
  do not yet open a circuit.
- **Failures.** A failed fetch retains the last good score and records the
failed attempt time. The health card exposes the error; failed lookups
retry after 24 hours.
- **Source health card.** Settings → Advisory activity gets a Scorecard card
  with last pass, project lookups made against the daily budget, due backlog,
  found / not found / unsupported, table size and last error.

### 7. Private repositories are out of scope, on purpose

Private repositories have no public result. Three ways to cover them exist;
none is decided here:

- **Server-side Scorecard** as a confined workload (ADR-056), using the
  forge read token Hibou already holds. It is the most complete, but adds a
  scanner binary, its supply chain and its forge API cost.
- **CI-published JSON**, uploaded as an artifact kind that maps to
  `project_scorecards` rather than to findings.
- **SARIF upload.** Rejected for posture, as explained under "Alternatives
  considered".

Whichever is chosen later must write the same `project_scorecards` row with a
different `source`, so every surface in §3 to §5 works unchanged.

### 8. What leaves the instance

- **What is sent.** Host, owner and name of **public** repositories: your
  public repositories, and the public source repositories of public
  packages. This is the same disclosure class as the OSV and deps.dev
  queries. A private package's source repository is never stored (ADR-048
  §4), so it is never sent.
- **What is never sent.** Code, findings, private repository names and
  tokens. ADR-041's rule holds.
- `docs/THREAT-MODEL.md` and `docs/third-party-notices.md` gain the line.
  Scorecard code is **Apache-2.0**, and public API/dataset results are
  licensed under **CDLA-Permissive-2.0** (permitting caching and
  redistribution with license text and attribution preserved).

### 9. UI and UX

**Implementation status:** the dependency posture UI (§9.1–§9.5, §9.8–§9.9,
plus Organization Dependencies and the Organization Insights Reach × Posture
scatter/table) is implemented in `site/src/components/openssf/scorecard/` and `site/src/lib/openssf/scorecard.ts`.
Own-repository overview cards, PR comments, and `scorecard.dropped`
notifications (§9.6–§9.7) remain pending rollout steps 2 and 4.

Validated UX refinements applied during implementation:
- **Inverted salience for Weak scores:** Weak (`< 4.0`) uses a bold white score
  inside a high-contrast dashed neutral capsule so weak dependencies stand out
  during triage without severity red/orange, while Strong (`≥ 7.0`) stays calm teal.
- **Size-scaled ring fidelity:** `xs`/`sm` badges render a continuous progress
  ring with a crisp stale indicator dot; `md` renders the 10-segment radial gauge.
- **Interactive check strip:** hovering or focusing any bar in the risk-grouped
  strip surfaces a live check caption (name, risk tier, score, reason).
- **Safe hierarchy in `LibraryDetailModal`:** the Upstream project section sits
  **after** Known Vulnerabilities so posture never pushes active CVEs down.
- **Org Dependencies coverage:** Organization → Dependencies shares the same
  `OpenSSF` column, summary strip, and `openssf-score` / `openssf-check`
  filters.
- **Provider-namespaced UI & filters (Option A, ADR-060):** UI surfaces and
  query facets use `OpenSSF` / `openssf-score` / `openssf-check` (supporting
  both direct numeric comparisons such as `openssf-score>=5.3` and named facets)
  with plain-language summary pills (`inactive (90d)`, `dangerous workflow`)
  rather than calling 90-day inactivity `unmaintained` or using generic `posture:`
  / `weak-check:` keys, reserving `posture:` for a future multi-provider rollup
  once retex exists from ≥ 2 sources.

The data is only worth storing if people notice it at the moment they make
a decision: adding a dependency, reviewing a PR, triaging a release, or
answering a CRA auditor. The UI is designed around those moments, not
around the dataset.

#### 9.1 Principles

1. **Posture is not severity.** Nothing Scorecard-related uses the `sev-*`
   palette, a severity icon, or the words "vulnerability", "finding" or
   "risk score". A weak project is a reason to look, not an alert. This is
   the same rule that gave malware its own violet (`tailwind.config.ts`).
2. **Attribute the claim.** Every surface says "OpenSSF Scorecard reports"
   and shows the age. Hibou never says "Hibou found" or "insecure". Scores
   are heuristics (§5); the copy must not overclaim.
3. **Missing is never zero.** "Not published", "Not evaluated", "Unknown
   source" and "Private" are distinct, labelled states with their own glyph.
   A blank cell never stands for a bad score, and sorting puts them in their
   own group, not at the bottom of the scale (ADR-034).
4. **Progressive disclosure.** Glance → hover/focus → detail → source:
   badge → popover → check panel → scorecard.dev. Each level answers one
   more question and none requires a network request except the last
   (per-check `details` for dependencies, fetched live, §2).
5. **Fan-in is a feature.** One upstream project is shared by many
   components and repositories. The UI shows that reach ("used by 14
   repositories") because it is what turns a score into a priority.
6. **Actionable, not decorative.** Every weak check links to what to do:
   Scorecard's remediation for your own repositories, and "consider an
   alternative / pin / vendor" context for dependencies.
7. **Accessible by construction.** Never colour alone; keyboard and screen
   reader parity with hover; WCAG 2.2 AA contrast on `surface-raised`.

#### 9.2 Visual language

**A dedicated posture hue.** A new `posture` token family, teal, distinct
from `ok` green (which means "resolved / passing"), `accent` blue (links)
and every severity colour:

```ts
posture: {
  DEFAULT: '#39c5cf',  // ring fill, strong
  muted:   '#39c5cf26',
  weak:    '#8b949e',  // neutral, with a hatched fill; never red/orange
}
```

**Bands, not raw decimals, drive the visual.** The number is always shown,
but scanning works on three bands plus the non-score states:

| State | Glyph (14 px) | Label | Meaning |
|---|---|---|---|
| Strong, ≥ 7.0 | ring ≥ 70 % filled, solid teal | `8.6` | Well-run by Scorecard's heuristics |
| Fair, 4.0–6.9 | ring partly filled, teal | `5.2` | Some practices missing |
| Weak, < 4.0 | ring with a **hatched** fill, neutral grey, bold number | `2.1` | Look before you depend on it |
| Stale | any of the above with a dotted outer ring | `8.6 · 41d` | `scored_at` > 14 days (own) / > 45 days (dependency) |
| Not published | empty dashed ring | `—` "Not published" | `404`: the project has no result |
| Not evaluated | `CircleSlash` | "Not evaluated" | Provider off, offline, or not yet fetched |
| Unknown source | `CircleHelp` | "Unknown source" | No `source_repo` from deps.dev |
| Private / unsupported host | `Lock` / `CircleOff` | "Private" / "Not on github.com" | §3, §6 |

The ring is a 10-segment arc, one segment per point, so the glyph encodes
the value by **shape and fill**, readable in greyscale and by people with
colour-vision deficiencies. The hatch on Weak is the redundant cue that
replaces the red a severity UI would use. Numbers use `tabular-nums` and
one decimal, as the API does.

**Check strip.** A compact row of one cell per check (≈ 18 cells, 6×10 px),
ordered by Scorecard's own published risk level (Critical → Low) and then
by name, so the strip has the same shape for every project and patterns
are comparable across rows: a project with dark cells on the left is weak
where it matters. Cells: filled = score, hatched = 0, empty dashed = `-1`
(not applicable / could not run). The strip is the "fingerprint" used in
popovers, the detail modal and the org matrix.

```text
8.6  ◕  ▮▮▮▮▯▮▮▮▮▮▮▨▮▮▯▮▯▮
        Critical │ High          │ Medium   │ Low
```

#### 9.3 Components

All new components live in `site/src/components/scorecard/` and take the
same `ScorecardSummary` type the API already returns, so every surface is
consistent and no surface fetches on its own.

- **`ScorecardBadge`** — glyph + number (+ age when stale). Sizes `xs`
  (tables), `sm` (cards, PR), `md` (detail header). It is a `<button>` when
  interactive, opening `ScorecardPopover`; otherwise a `<span>` with
  `role="img"` and an `aria-label` such as "OpenSSF Scorecard 2.1 of 10,
  weak, scored 3 days ago".
- **`ScorecardPopover`** — replaces the native `title` tooltip, which is
  unreachable by keyboard and touch. Opens on hover (300 ms intent delay),
  focus, or tap; closes on `Esc` and focus-out. Content:
  - project key with forge icon, linked to the source repository;
  - band, score, age (`DateTime` component, absolute on hover);
  - check strip;
  - the three weakest **evaluated** checks with Scorecard's reason, one
    line each;
  - "Used by N repositories" (from the existing fan-in join);
  - "Details" (opens the component modal at the posture section) and
    "scorecard.dev ↗".
- **`ScorecardPanel`** — full per-check table for detail views: check,
  score bar, risk level, reason, and a disclosure row with `details[]`
  (lazy, §2) and the documentation link. Failing checks (< 5) first, the
  rest behind "Show all 18 checks". `-1` checks are grouped under "Not
  applicable" with Scorecard's reason, never counted as failures.
- **`ScorecardTrend`** — a sparkline from `project_scorecard_history`.
  Because history is written only on change, it is drawn as a **step**
  line with a dot per change; hovering a step lists which checks moved
  ("Code-Review 8 → 3"). A Scorecard version change is marked with a
  vertical tick and the note "scoring changed, not the project" (see
  Consequences).
- **`ScorecardStateNote`** — the explanatory body for every non-score state
  (table in §9.8), with its call to action.

#### 9.4 Repository Dependencies tab

```text
┌ OpenSSF Scorecard ────────────────────────────────────────────────────┐
│ 76 of 100 scored · 6 weak · 2 inactive (90d) · 24 unknown source      │
│ [weak] [inactive (90d)] [dangerous workflow] [not published]          │
└───────────────────────────────────────────────────────────────────────┘
 Package            Version        OpenSSF        License   Vulns
 left-pad           1.3.0          ◔ 2.1  ⋯      WTFPL      —
 express            5.1.0          ◕ 8.6          MIT        1 high
 internal-utils     0.4.2          ? Unknown      —          —
```

- **Summary strip** above the table. Each number is a filter chip; clicking
  it applies the filter below. It answers "is there anything to look at?"
  in one line and is hidden when nothing is scored.
- **`OpenSSF` column** at `lg` and wider, sortable, default sort unchanged
  (vulnerabilities). Sorting ascending groups non-score states **after**
  the scored rows with a divider ("24 components without an OpenSSF Scorecard
  score"), so they are neither hidden nor mistaken for zeros. Below `lg` the
  badge moves next to the version, as today, and the column disappears.
- **Filters** as `FilterBar` key/option facets and direct comparisons:
  `openssf-score>=5.3`, `openssf-score<4`,
  `openssf-score:weak|fair|strong|inactive|dangerous-workflow|stale|not-published|none|any`,
  and `openssf-check:<check>[<op><n>]` (defaulting to below 5, or explicit
  comparisons such as `openssf-check:maintained=0` or `openssf-check:code-review>=7`).
  `openssf-score:none` covers every non-score state; the facet menu splits them.
- **Row emphasis** is deliberately limited to the badge: no row tint, so
  posture never competes visually with vulnerability rows.
- **Direct vs indirect.** The summary counts direct dependencies first
  ("4 weak direct, 2 weak indirect"), because a direct dependency is a
  choice the team made and can revisit.
- **Graph view.** In `DependencyGraph`, a "Color by OpenSSF" toggle
  recolours nodes with the posture palette and draws weak nodes hatched,
  showing at a glance which weak project sits under many paths.

#### 9.5 Component detail (`LibraryDetailModal`) and finding drawer

A new **Upstream project** section, after Known Vulnerabilities (and linked
from a quiet header badge so active CVEs remain first):

```text
Upstream project   github.com/expressjs/express  ↗          ◕ 8.6 · 5 days ago
▮▮▮▮▯▮▮▮▮▮▮▨▮▮▯▮▯▮                                    ▁▂▂▅▅▆ trend
Weakest:  Signed-Releases 0 — no signed releases found
          Fuzzing 0 — project is not fuzzed
          Branch-Protection 3 — (crawl results lack admin token)
Used by 14 repositories in this organization · 3 packages from this project
[Show all checks]   [scorecard.dev ↗]
OpenSSF Scorecard reports · scored commit a1b2c3d · Scorecard v5.1.1
```

- When the source repository came from a build attestation (ADR-048),
  a "verified source" chip appears next to the key; otherwise the key is
  labelled "declared by the registry", because the join is only as good as
  that metadata.
- `Branch-Protection` on crawl results shows Scorecard's own caveat inline,
  so a low value is not misread.
- The finding drawer for a dependency finding shows the one-line popover
  summary with a "View upstream posture" link to this section. It adds
  context to the finding; it never changes its severity or priority.

#### 9.6 Your repositories: overview card and organization views

**Repository Overview card** (public repositories, §3):

```text
┌ OpenSSF Scorecard ───────────────────────────── published by workflow ┐
│   ◕ 7.4   ▲ +0.6 since 2026-11-02         scored 3 commits behind main │
│   ▁▂▂▅▅▆▆                                                              │
│   Needs attention (3)                                                  │
│    ▨ Token-Permissions   0  top-level permissions not read-only  Fix ↗ │
│    ▮ Pinned-Dependencies 4  3 of 9 actions not pinned by hash   Fix ↗ │
│    ▮ Code-Review         5  6 of 12 changesets reviewed               │
│   [Show all 18 checks]                                                 │
└────────────────────────────────────────────────────────────────────────┘
```

- The header shows the provenance ("published by workflow" or "from the
  weekly crawl"), since crawl results under-report `Branch-Protection`.
- "Fix ↗" links Scorecard's remediation documentation for that check, and
  for workflow-related checks (`Token-Permissions`, `Pinned-Dependencies`,
  `Dangerous-Workflow`) the file path from `details` links into the forge.
- Delta and trend come from history; no delta is shown when the only
  change is the Scorecard version.
- The card collapses to a single line ("◕ 7.4 · 3 checks need attention")
  when the user dismisses it; the choice is stored per user, not per
  repository, so it does not hide the card for teammates.

**Organization Overview tile:** median score across public repositories,
a band distribution bar, and the single most common weak check ("Token-
Permissions < 5 in 14 repositories"), linking to the matrix below.

**Organization Insights → Posture** (new sub-view):

- **Check matrix** — repositories (rows) × checks (columns), cells in the
  check-strip encoding. Sort rows by score; click a column header to sort
  by that check. This turns "which practice is missing across the org" into
  a single campaign ("pin actions in 14 repositories").
- **Reach × posture scatter** for dependencies — x = upstream score,
  y = number of repositories using the project, dot size = number of
  components. The top-left quadrant ("widely used, weakly run") is
  labelled and listed beside the chart, as an accessible table
  equivalent. This is the most useful prioritisation view the shared cache
  enables, and costs no extra request.
- **Trend** — median score over time, drawn from history.

All charts use the existing `vue-chartjs` stack, ship a "View as table"
toggle, and respect `prefers-reduced-motion`.

#### 9.7 Pull requests, notifications, CLI

- **PR comment and check** (§5), in the Dependencies section of ADR-048 §8,
  same layout and tone:

  ```text
  Upstream posture (OpenSSF Scorecard, advisory)
    ◔ 2.1  left-pad 1.3.0 (direct)      Maintained 0 · Code-Review 0
    —      tiny-lib 0.1.0 (indirect)    not published · not evaluated
  ```

  Only **introduced** dependencies appear. Blocking mode adds "blocks
  merge" on the line, never on a "not published" row (§5).
- **Notification** `scorecard.dropped` in `NotificationPanel`: "Scorecard
  for github.com/acme/api fell 7.9 → 6.4: Code-Review 8 → 3", linking to
  the overview card with the trend step highlighted. Changes in the same
  week are grouped into one notification per project.
- **CLI and LSP** use the band word and number (`weak 2.1`), never the
  glyph, so output stays grep- and screen-reader-friendly.

#### 9.8 States and copy

| Situation | Badge | Popover / card text | Call to action |
|---|---|---|---|
| Not published (own repo) | dashed ring `—` | "No Scorecard result is published for this repository." | "Set up the Scorecard workflow" — copyable YAML pinned by SHA, as in `.github/workflows/scorecard.yml` |
| Not published (dependency) | dashed ring `—` | "OpenSSF has no result for this project. This says nothing about its quality." | — |
| Private repository | `Lock` | "Private repositories are not sent to the public API." | Link to §7 discussion |
| Unknown source | `CircleHelp` | "The registry does not declare a source repository." | — |
| Unsupported host | `CircleOff` | "Scorecard only serves github.com projects." | — |
| Not evaluated | `CircleSlash` | "Scorecard lookups are disabled on this instance" / "Not fetched yet; queued (≈ 2 days)" | Admins: link to Advisory activity |
| Stale | dotted ring | "Scored 41 days ago; the publisher may have stopped running Scorecard." | Own repo: "Check the workflow" |
| Fetch failed | last good badge + `!` dot | "Showing the result from 5 days ago; the last refresh failed." | Admins: health card |

Copy rules: sentence case; "Scorecard" not "SC" anywhere a user reads it
(the interim chip is the exception, removed in step 3); "weak/fair/strong",
never "bad/good/insecure"; times relative with absolute on hover via
`DateTime`.

#### 9.9 Settings → Advisory activity

The existing health card gains what an operator needs to trust the data:

- **Budget meter** — lookups used / daily budget, with the UTC reset time.
- **Coverage bar** — scored / not published / unknown source / unsupported,
  as a stacked bar with counts, matching the vocabulary of §9.8.
- **Backlog and ETA** — rows due now and "first fill completes in ≈ N days
  at the current budget", so the slow first fill (§6) reads as expected,
  not broken.
- **Last error** with timestamp, and the current pass state (idle /
  running / waiting for deps.dev).

#### 9.10 Accessibility, responsiveness and performance

- Every interactive badge is a real `<button>` with a visible focus ring;
  popovers are `role="dialog"` with `aria-labelledby`, trap nothing, and
  return focus on close. Touch targets are at least 24×24 px (WCAG 2.5.8)
  even when the glyph is 14 px.
- The check strip and ring have text equivalents (`aria-label`, and a
  visually hidden list in the popover), and every chart has a table view.
- Contrast: teal and neutral on `surface-raised` meet 4.5:1 for numbers;
  the ring fill relies on shape, not on 3:1 colour contrast alone.
- Mobile: tables collapse to cards as today; the badge sits next to the
  version; the popover becomes a bottom sheet.
- No surface triggers a Scorecard request. Lists and cards read the shared
  cache through the existing dependency queries; only the explicit
  "details" disclosure for a dependency fetches live (§2). Badges render
  without layout shift: their width is fixed by size, whatever the state.
- Skeletons, not spinners, while the dependency list loads; the posture
  column never shows "Not evaluated" while data is merely loading.

## Consequences

- One more outbound dependency, on an OpenSSF-run API with unpublished rate
  limits. The cost is one request per distinct upstream project per week
  (per day for your own public repositories), capped by a daily budget.
  Offline instances lose the feature and say so.
- Your own private repositories get no score until §7 is decided. This is
  the biggest gap, and the UI states it rather than hiding the card.
- The target design adds three tables (about 2 KB per upstream project; full
  details only for your own repositories), one provider, one PR signal,
  filters, a CLI column, an MCP field and a health card. This is smaller than
  ADR-048, and depends
  on its `source_repo` (which needs an index for the join).
- Scores come from heuristics Hibou does not control. A Scorecard version
  bump can move scores without any change to the project.
  `scorecard_version` is stored and shown, and a change of version alone
  does not fire `scorecard.dropped`.
- Severity counts, SLAs, compliance finding exports and the ADR-034 presence
  model are untouched.

## Alternatives considered

- **Ingest the Scorecard action's SARIF through the existing upload.** It
  needs no new code, which is tempting. It was rejected for several reasons:
  - Every repository would need a workflow and a Hibou token.
  - It cannot cover upstream dependencies at all.
  - Check results would become findings without real locations. Many point
    at a whole repository or at a workflow file, so fingerprints and path
    rewriting would misbehave.
  - Settings changes in the forge UI would read as "Disappeared without a
    code change" under ADR-034.
  - The results would pollute severity counts.

  A SARIF upload of Scorecard keeps working as generic SARIF. Hibou does not
  special-case it.
- **Use deps.dev `GetProject`.** That client already exists. It was rejected
  because its data is crawl-only and older, it costs a separate per-project
  call, and it never reflects action-published results.
- **Run Scorecard server-side for every repository.** This gives complete
  coverage, including private repositories and `Branch-Protection` with a
  proper token. It was deferred (§7) as a separate decision with its own cost
  and threat model.
- **Mirror the legacy public Scorecard BigQuery dataset for offline instances.**
  The legacy GCP BigQuery dataset (`openssf.scorecardcron`) was retired during
  OpenSSF's migration from GCP to AWS. Offline mirroring is instead addressed by
  a shared public snapshot bundle ([ADR-060 §3](060-supply-chain-posture-and-provenance-sources.md)).
- **Map checks to Hibou severities.** Rejected, as in ADR-048 for `risk`.

## Open questions

- **Resolved (2026-12-06):** OpenSSF Scorecard code (`ossf/scorecard`,
  `ossf/scorecard-webapp`) is **Apache-2.0** and public API/dataset results are
  licensed under **CDLA-Permissive-2.0** (permitting caching, transformation,
  and redistribution with the license text/attribution preserved). Ensure
  `THIRD_PARTY_NOTICES.md` / `docs/third-party-notices.md` includes the
  CDLA-Permissive-2.0 notice before GA.
- Should Hibou verify the signature of action-published results (Sigstore
  transparency log), and show "verified publisher" separately from crawl
  results? Proposed: store whether a result came from the crawl or from the
  action, if the API exposes it, and defer verification.
- Hosts. `github.com` is confirmed. Whether the API serves GitLab results,
  and in which key format, must be probed. Forgejo and self-hosted forges
  are not covered.
- The default threshold (`3.0`) and the two zero-check triggers in §5.
  Revisit after a quarter of advisory data.
- Which way private repositories are covered (§7), if any.
- Band thresholds (7.0 / 4.0) and stale windows (14 / 45 days) in §9.2.
  Validate against the score distribution of a real instance before
  freezing them; they are UI constants, not policy, and the PR threshold
  of §5 stays separate.
- Whether the API exposes crawl vs action provenance, which the "published
  by workflow" label of §9.6 needs.

## Rollout

1. `internal/provider/openssf/scorecard`: client, normalised project keys, fixtures
   from the probes above (a `200`, a `404`, a check with `-1`, an unknown
   check name), config switches, health card.
2. Migration: `project_scorecards`, `project_scorecard_details` and
   `project_scorecard_history`, plus an index on `package_signals.source_repo`;
   the due-date pass and budget for your public repositories; the repository
   and organization cards.
3. Dependency scores through `source_repo`; `posture` tokens and the
   `components/openssf/scorecard/` set (§9.3); Dependencies tab summary, column and
   filters; component detail and finding drawer (§9.4, §9.5), replacing
   the interim chip. Then the organization Insights posture matrix, the
   reach × posture scatter, and the health card budget, coverage and ETA
   (§9.6, §9.9).
4. PR `low-scorecard` signal, advisory; `scorecard.dropped` notification.
5. CLI column and `--fail-on`; MCP `check_packages` field; CRA export
   field.
6. Separate ADR: private repository coverage (§7).

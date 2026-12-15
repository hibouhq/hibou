# Offline third-party notices

`hibou deps notices` generates attribution from local package files, without
calling Hibou, registries, package managers or third-party APIs.

```sh
hibou deps notices --write THIRD_PARTY_NOTICES.md
hibou deps notices --check THIRD_PARTY_NOTICES.md
hibou deps notices --format text --write THIRD_PARTY_NOTICES.txt
hibou deps notices app.cdx.json frontend.spdx.json --write THIRD_PARTY_NOTICES.md
hibou deps notices --draft --write NOTICES.preview.md
```

If any shipped component has gaps, the CLI reports the reasons and exits 1
before printing, writing or comparing the document. Existing files are preserved.
Use `--draft` to preview incomplete notices. Markdown and text drafts carry a
visible warning. A complete document is identical in either mode.
Use `--draft --check` to compare a draft for drift.

Install dependencies before generating or checking. Directory inputs use the
existing offline lockfile/manifest inventory, not installed `node_modules`
metadata: installed dev packages must not become shipped packages by losing
their lockfile scope. Explicit binary, archive and SBOM targets reuse the
deliverable inventory. No target means the current directory. For one directory
target, its local `.hibou.yaml`/`.hibou.yml` is discovered automatically;
`--config` selects a different file.

## What ships

Only shipped components are attributed. For source inventories, the built-in not-shipped defaults and
`dependencies.not_shipped`/`dependencies.shipped` rules apply offline.
Dev/test scopes are skipped by default; `notices.dev_scopes: keep` retains them.
Explicit shipping rules also apply to CI uploads and local SBOM files.
For example, if the Maven CycloneDX plugin lists Lombok and your application
uses it only at compile time, keep it in the inventory and omit it from notices
with this repository setting in `.hibou.yaml`.

```yaml
dependencies:
  not_shipped:
    - pkg:maven/org.projectlombok/lombok
```

A matching `dependencies.shipped` rule wins over `not_shipped`. Direct detection
in a delivered artifact wins over both. SBOM membership alone takes precedence
only over built-in defaults and inferred dev/test scopes. A separate directory
target still contributes its own inventory, so pass the bundle SBOM in place
of the corresponding source directory. Exclusion totals go to stderr.

Use the build's SBOM or a compiled binary when a lockfile includes test-only
or build-only dependencies it cannot distinguish. These are candidate shipping
inventories, not proof of bundler reachability. Server-side organization/repository
lists are not fetched. A private registry does **not** make a package first-party:
`dependencies.private_namespaces` is deliberately not an attribution exclusion.
Use explicit, justified `notices.exclude` entries for your own code.

## Bundled binaries

The Go and npm inventories do not include executables downloaded by the
Dockerfile. Keep the [manual notices](../NOTICES.manual.md#bundled-binaries)
aligned with the image. For each Kingfisher version change, copy the tagged
`LICENSE` and `NOTICE`, review the upstream dependency notices, then run
`make notices` and `make check-notices`.

**TODO for the first digest-pinned Fouine release.** Before shipping with
`INCLUDE_FOUINE=true`, add the release notices to the same section. Verify
the engine (MPL-2.0), source availability, the rule pack
(`Apache-2.0 AND MIT`) and detector attributions for Kingfisher (Apache-2.0),
Betterleaks (MIT) and OSV-SCALIBR (Apache-2.0 including its BSD and MIT files).
Regenerate and check the distributed notices with those files in place.

The optional image verifies and installs the tagged engine licence, rule
licence and third-party notices under `/usr/local/share/fouine/`. From a
clean checkout of the exact release tag, calculate `FOUINE_NOTICES_SHA256`
with `sha256sum LICENSE rules/LICENSE THIRD_PARTY_NOTICES.md | sha256sum`.
Review those files before pinning the digest. A missing file or digest
mismatch stops the optional build.

## From the server

A Hibou server renders the notices of a snapshot from the evidence it already
holds: the snapshot's declarations and the licence texts it recovered from
verified package archives (ADR-064). It makes no network request to do so.

```sh
curl -H "Authorization: Bearer $HIBOU_TOKEN" \
  "$HIBOU_SERVER/api/v1/orgs/github/acme/repos/api/notices?format=markdown"
```

`ref` or `snapshot` selects what to render, `format` is `markdown` or `text`.
An incomplete document returns HTTP 409 with the same blocking reasons as
the CLI. Add `draft=true` to request a labeled preview. A successful response
reports the number of components with gaps in `X-Hibou-Notices-Gaps`.
The token needs read access to components.

The CLI and the server share one code path from evidence to document
(`notices.Build`): the same components, evidence and overrides give the same
bytes. The CLI reads local package caches. The server uses stored evidence
and the settings saved on its last default-branch configuration read.
After upgrading, allow that configuration to refresh before comparing
overrides. Two other differences can affect the result.

- `notices.include` files are appended by the CLI only.
- The server also applies organization and repository not-shipped lists.
  The CLI uses the lists in `.hibou.yaml`.

### Recover missing texts

The license worker checks the latest default-branch inventory automatically
when a public hash match, lookup approval or local Go archive route is
available. An organization admin can also queue an inventory by `ref` or
`snapshot`. API tokens require organization-wide admin write access.

```sh
curl -X POST -H "Authorization: Bearer $HIBOU_TOKEN" \
  "$HIBOU_SERVER/api/v1/orgs/github/acme/repos/api/notices/prefetch?snapshot=$SNAPSHOT_ID"
```

HTTP 202 confirms the request is queued. It grants no lookup permissions.
The worker uses the configured recovery routes and the same shipping and
exclusion rules as GET. It checks eligible archives even when the package
already declares a licence. After the worker runs, repeat GET to download
the document or see remaining gaps. GET itself never starts a download
from a registry. Missing routes, unapproved identities, mismatched hashes
and packages without usable texts can leave gaps.

## Licence precedence

Both follow ADR-064 §3:

1. a `notices.overrides` entry;
2. the licence files the package ships;
3. the package's declaration.

Files that match the declaration corroborate it and the declared expression is
kept, so two texts matching `MIT OR Apache-2.0` stay an OR. A file whose licence
the declaration does not name is concluded first, the declaration is kept
beside it, and the entry carries a `disagreement` gap until an override settles
it. The licence gate applies the same rule to recovered files.

## Evidence and gaps

Sources are the package's original LICENSE/COPYING/copyright and NOTICE files:

| Ecosystem | Local source | Override |
|---|---|---|
| Go | `GOMODCACHE`, `GOPATH/pkg/mod`, then vendor directories | `--gomodcache` |
| Go runtime | Matching local installation, checked against its VERSION file | `--goroot` |
| npm | `node_modules` beside the module, including nested/scoped copies | Directory/SBOM target |
| Maven | `MAVEN_REPO_LOCAL` or `~/.m2/repository`, root/META-INF files in JARs | `--maven-repo` |
| Python | Installed dist-info, including PEP 639 `licenses/`, in local virtualenvs | Repeatable `--site-packages` |
| Cargo | `CARGO_HOME/registry/src`, then vendor directories | `--cargo-home` |

Files are bounded to 1 MiB and 24 evidence files per package, including NOTICE.
Unreadable, oversized, symlinked or corrupt evidence is reported as a gap;
it is never executed. Included manual files are bounded and confined to the
configuration directory, including across symlinks.

The classifier is pinned and its version appears in the document. Copyright
lines and NOTICE content come from actual package files. Distinct normalized
license texts are printed once. Compound AND expressions retain all obligations,
OR alternatives choose the least-demanding recognized alternative (or the
configured choice), and WITH exceptions remain attached to their license.
All observed license texts are retained conservatively, even after an OR choice.
Source/relinking and other beyond-attribution obligations are listed for human
review, never claimed as fulfilled.

Missing packages/text, unknown licenses, declaration/text mismatches, missing
copyright lines and invalid choices remain explicit gaps. Identifier or
copyright overrides cannot manufacture a missing license text. An unresolved
shipped package identity, invalid configuration, or incomplete inventory is an
input error rather than a silently omitted component. Unidentified files in a
deliverable also require a resolved build SBOM instead of a completeness claim.

```yaml
version: 1
notices:
  dev_scopes: skip
  include:
    - NOTICES.manual.md
  overrides:
    - purl: "pkg:npm/example@1.2.3"
      license: "MIT AND ISC"
      reason: "The package's LICENSE includes both texts"
    - purl: "pkg:cargo/example"
      choose: "Apache-2.0"
      reason: "Select the alternative explicitly offered by upstream"
  exclude:
    - purl: "pkg:npm/@our-project/*"
      reason: "Our own code, not third-party"
```

Version-specific overrides win over versionless ones. Every override/exclusion
requires a reason. `include` appends manually maintained attribution for ported
or vendored code that has no inventory entry.

## Exit codes and repeatability

- **0:** generation/check succeeded.
- **1:** `--check` found a difference, or the document has gaps and `--draft` was omitted.
- **2:** input, configuration, inventory, file or other operational error.

Without `--write`/`--check`, the document goes to stdout; the report goes to
stderr. `--check` never writes the file. `--write` and `--check` are mutually
exclusive. Format is Markdown unless `.txt` selects text or `--format` is set.
There is no timestamp, absolute cache location or Hibou build version in the
document. A classifier upgrade may intentionally change it.

## Hibou's own build

Run `make notices` after installing the frontend dependencies and populating
the Go module cache. Run `make check-notices` to verify completeness and drift.
Both rebuild the production UI in `internal/ui/dist` and embed it in a temporary
Go binary using the release build flags.

[Hibou’s UI build](../site/notices.mjs) uses Vite’s native `build.license`
report for JavaScript packages. It moves the report out of the embedded
assets and converts the package identities to `tmp/notices/site.cdx.json`.
Hibou reads that standard CycloneDX file and collects the installed license
texts as usual.

The report omits generated CSS and virtual helpers. The build explicitly
adds Tailwind CSS and the Vue plugin for its export helper. It checks the
Vite and Rollup helper texts in `NOTICES.manual.md` against Vite’s installed
license file. Review these entries, copied assets and worker bundles when
changing the frontend build.

For other projects, pass
a build-generated SBOM covering the delivered assets to `hibou deps notices`.
The CLI does not execute a project's build.

# SARIF parser fixtures

The [Hibou licence](../../../LICENSE) (AGPL-3.0-only) covers original
fixture material. For captures, the table identifies the upstream licences
of the producers and rule sources. Those licences do not establish a
separate licence for each generated report. Retain upstream attributions
when redistributing upstream content.

| Fixture | Origin | Licence and scope |
|---|---|---|
| `bandit.sarif` | Bandit 1.9.4, CWE survey | [Apache-2.0](https://github.com/PyCQA/bandit/blob/main/LICENSE) |
| `brakeman.sarif` | Synthetic Hibou example of Brakeman's format, no CWE tags | AGPL-3.0-only |
| `codeql.sarif` | CodeQL 2.27.2, CWE survey | [MIT queries](https://github.com/github/codeql/blob/main/LICENSE). [CLI terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md) are separate. Limit comparisons to open-source codebases. |
| `flawfinder.sarif` | Flawfinder 2.0.20, CWE survey | [GPL-2.0-or-later](https://github.com/david-a-wheeler/flawfinder/blob/master/flawfinder.py) |
| `gosec.sarif` | gosec 2.27.0, CWE survey | [Apache-2.0](https://github.com/securego/gosec/blob/master/LICENSE.txt) |
| `kics.sarif` | KICS 2.1.20, CWE survey | [Apache-2.0](https://github.com/Checkmarx/kics/blob/master/LICENSE) |
| `opengrep-1.30.1-java.sarif` | OpenGrep 1.30.1 release, Hibou sample project Java capture | Hibou-authored rules, [LGPL-2.1 engine](https://github.com/opengrep/opengrep/blob/main/LICENSE) |
| `opengrep-interfile-java.sarif` | OpenGrep interfile alpha reporting 1.30.0, same Java sample | Hibou-authored rules, [LGPL-2.1 engine](https://github.com/opengrep/opengrep/blob/main/LICENSE) |
| `semgrep.sarif` | Synthetic Hibou example of titled CWE tags in Semgrep's format | AGPL-3.0-only |
| `spotbugs-fsb-java.sarif` | SpotBugs 4.9.3 with Find Security Bugs, Java proof of concept | [LGPL-2.1 engine](https://github.com/spotbugs/spotbugs/blob/master/LICENSE), [LGPL-3.0 plugin](https://github.com/find-sec-bugs/find-sec-bugs/blob/master/LICENSE) |
| `spotbugs.sarif` | SpotBugs 4.9.8 with Find Security Bugs rules, CWE survey | [LGPL-2.1 engine](https://github.com/spotbugs/spotbugs/blob/master/LICENSE), [LGPL-3.0 plugin](https://github.com/find-sec-bugs/find-sec-bugs/blob/master/LICENSE) |
| `synthetic-taxonomy.sarif` | Handwritten Hibou taxonomy and extension cases | AGPL-3.0-only |
| `zap.sarif` | ZAP 2.17.0, CWE survey | [Apache-2.0](https://github.com/zaproxy/zaproxy/blob/main/LICENSE) |

The [ADR-037 survey](../../../docs/adr/037-cwe-weakness-model.md)
captures were trimmed and paths scrubbed in commit `501b272`. Original
target revisions were not recorded here. The Java captures arrived in
`9008e49`. See [the capture tests](../evidence_test.go) for the OpenGrep
versions and sample. Neither uses the third-party opengrep-rules catalog.

Keep identifiers and SARIF structure stable in the two synthetic tool
examples. Use invented labels, messages and help text. Do not copy
registry or commercial scanner descriptions into fixtures.

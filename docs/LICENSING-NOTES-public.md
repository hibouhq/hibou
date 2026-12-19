# Comparing Hibou with third-party tools

This note is for anyone who wants to compare Hibou with another tool, reuse another tool’s rules or data, or publish results.

It is a reading of public documents made on 2026-12-14. It is not legal advice. Terms change: check the current text before relying on a line of this note.

## 1. Before you compare with a third-party tool

> **Warning.** Most commercial scanners restrict comparisons by contract. Some forbid running one at all, even if nothing is published. The restriction binds you as their customer, trial user or free-tier user, and a breach can end your subscription or lead to a claim. Hibou cannot give you permission that the vendor has not given.

Rules to follow, in this order:

1. **Read your own signed contract first.** It overrides the public terms quoted here, in either direction.
2. **For commercial products, without a clause that permits it, or the vendor's written consent, do not compare.** "No clause found" in the table below is not a permission.
3. **A commercial product that is not in the table has not been reviewed.** Treat it as not allowed.
4. **Do not publish** figures, rankings, screenshots or findings from a commercial tool, in an issue, a pull request, a blog post or a talk.
5. **Do not use a commercial tool's findings to write or tune rules for Hibou or Fouine.** Several agreements forbid using their output to build or improve a competing product.
6. **Do not process a commercial tool's results with an AI model.** Some agreements forbid it expressly.
7. **Do not paste a commercial tool's rule descriptions, messages or reports** into this repository, its issues or its tests.
8. **Hibou’s import and comparison features do not grant any right.** They read files; whether you may feed them a given vendor's output is between you and that vendor.

Hibou’s UI can show findings from several scanners side by side for triage without granting permission to benchmark those scanners.

What Hibou will not accept as a contribution:

- rules, tests or fixtures written from a commercial tool's findings or rule text;
- benchmark figures for a commercial product;
- rules copied from a rule set whose licence forbids redistribution (see section 4).

For each measurement check the exact inputs, components and publication terms.

- comparing with reviewed open-source scanners and publishing cleared results (section 3);
- measuring Hibou on licensed public test suites within their terms (section 6);
- measuring it on defects planted at known places (section 7).

## 2. Commercial products: what the agreements say

The table summarizes the December 2026 review. See the [public agreements](#sources) and confirm which version applies to you.

Each row was read in the vendor's own public document. "No clause found" means the part of the document that was read has no such clause; under rule 2 it is still treated as not allowed.

| Product | Run a comparison | Publish a comparison | Use its output to build or improve another scanner |
|---|---|---|---|
| Anchore Enterprise | No clause found | **Forbidden** | No clause found |
| AWS (CodeGuru, Inspector) | Allowed | Allowed with conditions | No clause found |
| Black Duck (Coverity, Polaris) | No clause found | **Forbidden** | No clause found |
| Checkmarx | **Forbidden** for competitive purposes | **Forbidden** | **Forbidden** |
| Codacy | No clause found | No clause found | **Forbidden** |
| Datadog | **Forbidden** ("competitive analyses") | No clause found | **Forbidden** |
| DeepSource | No clause found | No clause found | **Forbidden** |
| Endor Labs | **Forbidden** against a competing product | No clause found | **Forbidden** |
| FOSSA | No clause found | **Forbidden** without written approval | **Forbidden** |
| GitHub Advanced Security | No clause found | No clause found | No clause found |
| GitHub Dependabot alerts | No prohibition found. Reciprocity applies to competitors. | No prohibition found | No clause found |
| Mend | **Forbidden** | **Forbidden** | **Forbidden** |
| OpenText Fortify | No clause found | **Forbidden** without written consent | **Forbidden** |
| Palo Alto Networks Prisma Cloud | No clause found | **Forbidden** | **Forbidden** |
| Perforce Klocwork | No clause found | No clause found | **Forbidden** |
| Semgrep platform | **Forbidden** for competitive purposes without written consent | No clause found | No clause found |
| Snyk | **Forbidden** | **Forbidden** | **Forbidden** |
| SonarQube Cloud | **Forbidden** for competitive advantage, without written consent | **Forbidden** without written consent | **Forbidden** without written consent |
| Sysdig | No clause found | No clause found | **Forbidden** |
| Tenable | **Forbidden** ("competitive analysis") | No clause found | **Forbidden** |
| Veracode | **Forbidden** | **Forbidden** | Reports are for internal use only |

Vendors publish one agreement for many products. Which document governs your purchase depends on your order form.

### Clauses, as written

**Anchore Enterprise.** Master Software License and Services Agreement, version 20260528.

- No "disclose the results of any benchmark test of the Products to any other individual or entity".

**AWS.** Service Terms, last updated December 4, 2026, section 1.8.

- "You may perform benchmarks or comparative tests or evaluations (each, a “Benchmark”) of the Services."
- If you disclose one, you "will include in any disclosure, and will disclose to us, all information necessary to replicate such Benchmark".
- In return, AWS "may perform and disclose the results of Benchmarks of your products or services".

**Black Duck.** SaaS Services, License and Services terms, version 2025.1.

- No disclosing "to any third party any comparison of the Results in a benchmarking process of the Software or SaaS Services with other products".
- Staff of a "Competitor" may not be users.

**Checkmarx.** Terms of Service; no version or date is printed in the document.

- Section 3.5(g): no use of the solution or its output "for the purpose of competitive analysis, competitive benchmarking or to build a competitive product or service".
- Section 3.5(i): no making "available to any third party any reports generated by the Solution", with exceptions for regulators, insurers and legal duties.
- Section 3.5(j): no "robot, spider, data scraping or content extraction tool or similar mechanism".

**Codacy.** Terms effective from October 30, 2025.

- Section 3.1(g): no "access the Software in order to build or operate a similar or competitive product".

**Datadog.** Master Subscription Agreement, last updated July 27, 2023. The last three sections were not read.

- Section 8.2(g): no "developing competing products or services, or performing competitive analyses".

**DeepSource.** Terms of Service, last updated February 21, 2026. Paid plans fall under a separate master agreement, not read.

- Section 2.1.13: no "use or access any Services or DeepSource IP in order to build a competitive product, service or solution".

**Endor Labs.** Master Services Terms, last updated September 28, 2026.

- Section 3.1(d): no use "to build, train, or improve a product, service" that competes, "or to benchmark the Services against a competitive product or service".
- Section 3.1(h): no use of its data "to train, develop, or improve any artificial intelligence or machine learning model".

**FOSSA.** Terms of Service, updated December 7, 2026, section 1.3.

- "You may not release the results of any performance or functional evaluation of any of the Service" "to any third party without prior written approval of FOSSA for each such release."
- No use "for the purpose of building a product or service with functionality substantially similar to the Service".

**GitHub Advanced Security.** GitHub Terms for Additional Products and Features, effective August 27, 2026; Terms of Service; Acceptable Use Policies; General Terms, March 2025.

- No clause on customer benchmarking, publication or competing products was found in these four documents.
- A customer that offers a product competing with GitHub's must "waive any restrictions as to GitHub on competitive use and benchmark testing" in its own terms.
- The CodeQL engine has its own terms; see section 3.

**GitHub Dependabot alerts.** The [GitHub Terms of Service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service), [Acceptable Use Policies](https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies) and [additional product terms](https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features) contain no explicit prohibition we could find on benchmarking Dependabot alerts or publishing the results.

- GitHub’s [competitive benchmarking clause](https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features#competitive-benchmarking) applies when you use a GitHub product that competes with your own. By using it, you waive any restrictions in your own terms that would prevent GitHub from using your product competitively or benchmarking it.
- Hibou’s contribution policy in section 1 still excludes benchmark figures for commercial products. Your signed agreement may also set different terms.

**Mend.** Terms of Service, last updated March 2025, section 4.

- No "perform or disclose any performance tests or benchmark on the Platform".
- "you may not access or use any part of the Platform if you are a competitor of ours", nor "for the purpose of developing a competitive product or service", "or for any benchmarking or other competitive purposes".

**OpenText Fortify.** End User License Agreement, July 1, 2026, section 4.2.

- 4.2.3: no "use the Software, in whole or in part, to create a competitive offering".
- 4.2.8: no "publicly disclose the results of testing or benchmarking of the Software to any third party without OT’s prior written consent".

**Palo Alto Networks Prisma Cloud.** End User License Agreement, August 2026.

- No "disclose, publish, or otherwise make publicly available any benchmark, performance, or comparison tests that Customer (or a third party contracted by Customer) runs on the Products".
- No use of "any data, decisions, alerts, outputs, or behavioral responses derived from any Products" "to design, develop, train, validate, enhance, or otherwise gather intelligence for, any competitive security product or service".

**Perforce Klocwork.** Master Terms and Conditions, March 24, 2026, section 3.3.

- No use of "any Offering or any associated logs, prompts or outputs for the purpose of developing, training, improving or enhancing any product or service that is competitive with such Offering".

**Semgrep platform.** Terms of Service, last updated August 20, 2026, section 2.3(i).

- No access to the service "in order to monitor the availability, security, performance, or functionality of the Service, or benchmark the Service, for any competitive purposes without Company’s express written consent".
- The rules have their own licence; see section 4.

**Snyk.** Terms of Service, September 18, 2026, and Software as a Service Agreement, version 7.8, September 2026.

- No "use the Services to perform any benchmarking activities on the Applications or any third-party applications".
- No "access or use the Services to develop or sell a competing product or service, or for purposes that are competitive with Snyk".
- Snyk's confidential information includes "the results of any performance tests of the Services".

**SonarQube Cloud.** Acceptable Use Policy, last updated November 7, 2025. Sections 5 and 6 apply "without prior written consent".

- Section 5: no "Disclose, publish, or otherwise make publicly available any benchmark, comparative, or performance tests" or evaluations of the products.
- Section 5: no "Perform, or direct any third party to perform, any benchmark, comparative, or performance tests or evaluations" "for competitive advantage".
- Section 5: no access "if you are a direct competitor of SonarSource".
- Section 6: no "Use Results Data to develop, build, or enhance products or services that compete with the Products".
- Section 6: no "Use Results Data to train, fine-tune, or otherwise improve any LLM Technologies".
- Section 6: no "Use LLM Technologies to systematically extract, aggregate, or repurpose Results Data".
- "Results Data" and "LLM Technologies" are not defined on that page.

**Sysdig.** SaaS Subscription Agreement, August 1, 2026, section 2.2.

- No "use the SaaS Service to create competing products or services".
- No "sell, sublicense, or commercially exploit the SaaS Service or its output".

**Tenable.** Master Agreement, version 7, December 2025.

- No "use the Products in order to create competitive analysis or a competitive product or service".

**Veracode.** End User Assessment Agreement, "Version: June 10, 2024".

- Section 4.4: no "perform or disclose any benchmark or performance tests on the Solutions".
- Section 4.4: no "use Remediation(s) to train a large language model".
- Section 3.2: "Reports and/or Remediations shall be used solely for Customer’s Internal Use".

### Not reviewed

The governing agreement of these products could not be read: Aikido, CAST, Contrast Security, Corgea, Cycode, GitGuardian, GitLab, Greptile, JetBrains Qodana, JFrog, Orca, Qualys, Socket, Wiz. Any other product is not reviewed either. Rule 3 applies to all of them.

## 3. Open-source scanners

Use these lists as starting points for review. Verify permission separately for running the pinned tool, using its outputs, publishing results and redistributing material. Check the rules, plugins, data, hosted services and applicable contracts independently of the engine licence. Hibou limits CodeQL comparisons to open-source codebases.

**Permissive licences (Apache-2.0, MIT, BSD).** Check the exact file and distribution terms. For example, [Apache-2.0 §4](https://www.apache.org/licenses/LICENSE-2.0) addresses licence copies, change notices, attribution and NOTICE files.

| Licence | Tools |
|---|---|
| Apache-2.0 | Trivy, KICS, Kingfisher, OSV-SCALIBR, OSV-Scanner, gosec, Bandit, Checkov, Joern, Grype, Syft, ZAP, Terrascan, Kubescape, detect-secrets, Clippy, Error Prone, Dependency-Track, Dependency-Check, OpenSSF Scorecard, weggli |
| MIT | Trivy checks, tfsec, Betterleaks, Gitleaks, Infer, ast-grep, Nuclei and its templates, ESLint, Sighthound, staticcheck, CodeQL queries |
| BSD-style | PMD, govulncheck, PHP_CodeSniffer, DefectDojo |

**Weak copyleft (LGPL).** Review linking, modification and distribution obligations under the applicable version before shipping.

- OpenGrep engine, Semgrep engine, SpotBugs, Checkstyle: LGPL-2.1.
- Find Security Bugs, njsscan, SonarQube server: LGPL-3.0.

**Strong copyleft (GPL, AGPL). Copying their code or rules into a rule pack puts the pack under the same licence.**

- GPL-3.0: hadolint, golangci-lint, ShellCheck, MobSF, Cppcheck.
- GPL-2.0 or later: Flawfinder, Smatch. GPL-2.0: Coccinelle.
- AGPL-3.0: TruffleHog. A modified version offered over a network must offer its source.

**Restricted. Read before use.**

| Tool | Licence | Limit |
|---|---|---|
| Brakeman | Brakeman Public Use License | "Brakeman is free for non-commercial use." Commercial use needs a paid licence. |
| Bearer CLI | Elastic License 2.0 | No offering it to others as a hosted or managed service. |
| Sonar analysers (`sonar-java` and others released after November 29, 2024) | Sonar Source-Available License v1 | Any use except a competing one: not for "providing to others any product or service that includes or offers the same or substantially similar functionality". A third exclusion concerns artificial intelligence technology; read it in full before use. |
| CodeQL CLI | GitHub CodeQL terms | Only academic research, demonstration, and analysis of open-source codebases. Use on a codebase that is not open source needs GitHub Advanced Security. |
| Foxguard (`0security`) | MIT or Apache-2.0, enterprise folder source-available | "production use needs a license key" for the enterprise part. |

Licence file not fetched: Sparse, GCC, Clang, mobsfscan, Sobelow, Kubesec, phpcs-security-audit, Security Code Scan, cdxgen, Qryon. For gosec, Nuclei templates, Flawfinder, PHP_CodeSniffer, Dependency-Track and the SonarQube server, the licence comes from the repository page, not the file.

## 4. Rule sets

| Rule set | Licence | Copy into a pack that is distributed |
|---|---|---|
| Fouine built-in rules | Apache-2.0 AND MIT | Yes, retain both sets of notices |
| Kingfisher rules | Apache-2.0 | Yes |
| Betterleaks rules | MIT | Yes |
| OSV-SCALIBR secret detectors | Apache-2.0 | Yes |
| Trivy checks, tfsec, Nuclei templates, Sighthound rules, CodeQL queries | MIT | Yes |
| Find Security Bugs detectors | LGPL-3.0 | Only as the unmodified plugin, or under LGPL |
| [`opengrep-rules`](https://github.com/opengrep/opengrep-rules/blob/f1d2b562b414783763fd02a6ed2736eaed622efa/LICENSE) | LGPL-2.1 plus Commons Clause 1.0, licensor Semgrep, Inc. | Not in anything sold. The [README](https://github.com/opengrep/opengrep-rules/blob/f1d2b562b414783763fd02a6ed2736eaed622efa/README.md) says the rules "are intended for research, testing & benchmarking". [Hibou does not bundle or distribute them.](adr/035-bundled-scanners-and-coverage-policy.md) |
| Semgrep registry rules (`semgrep-rules`) | Semgrep Rules License v1.0 | **No.** "You may use the rules only for your own internal business purposes." It "does not allow you to distribute the rules". |
| Semgrep Pro rules | Not located | Not read |

## 5. Vulnerability data

The [future artifact scanner note](future-artifact-scanner.md#11-feed-decisions)
records the 2026-12-18 review and release holds. Verify the precise feed,
transformations and downstream channel before redistribution.

| Feed | Licence | Commercial use and redistribution |
|---|---|---|
| CISA KEV | CC0 1.0 | Allowed |
| RustSec | CC0 1.0; entries taken from GitHub are CC-BY 4.0 | Allowed, with attribution for those entries |
| GitHub Advisory Database | CC-BY 4.0 | Allowed with attribution |
| Red Hat security data | CC-BY 4.0 | Allowed with attribution and a link |
| MITRE CWE | MITRE terms of use | Allowed if MITRE's copyright notice and licence are reproduced |
| OpenSSF Scorecard API data | CDLA Permissive 2.0 | Licence text not fetched |
| EPSS (FIRST) | No licence named | Free; "Attribution is requested". The API is not for bulk copies; the daily file is. |
| OSV.dev | No data licence stated; depends on each source | Not stated |
| deps.dev | No data licence stated; Google terms apply | Not stated |
| [Go vulnerability database entries](https://github.com/golang/vulndb) | CC BY 4.0 | Credit the source and identify changes |
| [SUSE CSAF](https://www.suse.com/support/security/csaf/) | CC BY 4.0 | Credit the source and identify changes |
| [Chainguard OSV and Wolfi/Chainguard secdb](https://github.com/chainguard-dev/vulnerability-scanner-support/blob/main/docs/foundational_concepts.md) | CC BY-NC-ND 4.0 with [separate scanner terms](https://www.chainguard.dev/legal/chainguard-license-for-commercial-scanners) | Hold pending clearance for use and redistribution |
| [Ubuntu notices repository](https://github.com/canonical/ubuntu-security-notices) | CC BY-SA 4.0 | Review database rights and ShareAlike before combining |
| ClearlyDefined, SPDX licence list | Not stated on the pages read | Not stated |
| GitLab Advisory Database | GitLab's own terms, May 2, 2022 | **No copying or mirroring**: "you expressly agree not to download, copy, or otherwise store" the content. |
| GitLab advisories-community | MIT | Allowed. This is the feed Trivy uses, one month behind the main database. |
| VulnCheck | Site terms only | Non-commercial use only; no scraping |
| Snyk vulnerability database | No licence stated; the Snyk terms apply | Not stated |
| [CVE list](https://www.cve.org/Legal/TermsOfUse) | MITRE terms | Preserve original records and review terms for the intended export |
| NVD, ENISA EUVD | Review incomplete | Hold |

## 6. Benchmark corpora and sample applications

| Corpus | Licence |
|---|---|
| OWASP BenchmarkJava | GPL-2.0 |
| OWASP BenchmarkPython | GPL-3.0 |
| OWASP WebGoat | GPL-2.0 or later |
| OWASP NodeGoat | Apache-2.0 |
| OWASP Juice Shop | MIT |
| PyGoat | MIT |
| NIST SARD / Juliet | Not stated on the page read |
| Linux kernel | Not fetched |

Check the exact release, embedded material, scanner agreement and publication rights before running or publishing a comparison. Review redistribution of source, excerpts, fixtures and images separately.

## 7. Measuring a scanner without third-party output: planted defects

The idea: insert defects into real code automatically, record where each one is, run the scanner, and count what it finds. It needs no output from any other scanner.

**Is there an open-source tool that does this for Java, JavaScript, TypeScript and Python?** No. None was found that plants security defects in any codebase in those languages and keeps a record of the places. The existing tools are either closed, tied to one language, or plant ordinary faults instead of vulnerabilities.

### Existing tools

| Tool | Year | Languages | Built to measure static analysers | What it plants | Record of the place | Code licence |
|---|---|---|---|---|---|---|
| Bug-Injector | 2019 | C, C++; Java and JavaScript "experimental" | Yes | Bug templates at random among valid points | Witness input; place by diff | Not released |
| universalmutator, with differential mutation analysis | 2021 | Java, JavaScript, Python, C, Go, Rust and others | Yes (the paper); the tool is a general mutator | Ordinary faults, by rewriting lines | One file per mutant; place by diff | Apache-2.0 |
| µSE | 2018 | Java, Android apps only | Yes | Data leaks, at every candidate place | Identifier per mutant | None stated |
| MASC | 2022 | Java | Yes, for cryptography misuse detectors | Cryptography misuse variants | Not verified | None stated |
| SolidiFI | 2020 | Solidity | Yes | Seven bug types, at every valid place | Log with identifier and place | MIT |
| LAVA | 2016 | C | Bug finders in general; used for fuzzers | Memory errors behind a trigger value | Triggering input per bug | GPL-2.0 |
| SemSeed | 2021 | JavaScript | No, built to train learned detectors | Ordinary bugs learned from real fixes | Not verified | MIT |
| PIT, Stryker, mutmut, Cosmic Ray | maintained | Java; JavaScript and TypeScript; Python | No, built to judge test suites | Ordinary faults | Mutation report | Apache-2.0, Apache-2.0, BSD-3-Clause, MIT |
| OWASP Benchmark, NIST Juliet | maintained | Java, Python | Yes | Nothing planted: stand-alone generated programs | Per test case | GPL-2.0 and GPL-3.0, check individual Juliet releases |

Licences marked "none stated" give no right to reuse the code.

### Sources that support the approach

- **Bug-Injector** (GrammaTech, IEEE SCAM 2019): "We introduce Bug-Injector, a system that automatically creates benchmarks for customized evaluation of static analysis tools." It measured Clang Static Analyzer and Infer on 591 planted bugs. https://arxiv.org/abs/1901.02819
- **µSE** (USENIX Security 2018): planting data leaks in Android apps exposed blind spots in seven analysers. "As the result of an in-depth analysis of one of the major tools, we discover 13 undocumented flaws." https://arxiv.org/abs/1806.09761
- **MASC** (IEEE S&P 2022): the same method against eight cryptography misuse detectors, including CodeQL, SpotBugs and Coverity. "Through this work, we find 6 new, undocumented flaws". https://arxiv.org/abs/2107.07065
- **SolidiFI** (ISSTA 2020): 9,369 bugs planted in 50 contracts to measure six analysers. "This paper proposes SolidiFI, an automated and systematic approach for evaluating smart contract static analysis tools." https://arxiv.org/abs/2005.11613
- **Differential mutation analysis** (IEEE QRS 2021, with Trail of Bits): mutants that one analyser flags and another misses become candidate rules. The write-up describes "using mutants to introduce bugs into a program and observing whether the static analyzer can detect them." https://blog.trailofbits.com/2022/08/17/using-mutants-to-improve-slither/
- **LAVA** (IEEE S&P 2016): the reference work on automatic insertion. "Every LAVA bug is accompanied by an input that triggers it whereas normal inputs are extremely unlikely to do so." https://github.com/panda-re/lava

### Known limits, from the published critiques

- **Planted bugs are easier to find than real ones.** "Evaluating Synthetic Bugs" (ASIA CCS 2021): "they are still significantly easier to find than organic bugs". https://arxiv.org/abs/2208.11088
- **A tool can overfit to the planting method.** "Evaluating Fuzz Testing" (CCS 2018): injected bugs "may not sufficiently resemble those found 'in the wild.'" https://arxiv.org/abs/1808.09700
- **A good score on synthetic cases says little about real vulnerabilities.** A study of Java scanners (ESEC/FSE 2023): "only 12.7% of real-world vulnerabilities can be detected by the selected tools." DOI 10.1145/3611643.3616262
- **Ordinary mutants rarely behave like vulnerabilities.** One study found that "3.9% of the mutants from the entire mutant set are vulnerability-mimicking mutants". https://arxiv.org/abs/2303.04247
- **The record is only as right as the template.** Bug-Injector's authors state that its ground truth is "relative to the correctness of the bug template specification".

### Design points for such a tool

- **Plant vulnerabilities, not ordinary faults.** Use one template per weakness class, placed where its preconditions hold; that is the Bug-Injector, µSE and SolidiFI design.
- **Write a record for every insertion:** file, line, weakness class, template, and a unique identifier.
- **Plant safe look-alikes too.** A scanner that flags everything would otherwise score well; the OWASP Benchmark does this with its "not a real vulnerability" cases.
- **Keep a second measure on real fixes.** Vul4J holds 79 reproducible Java vulnerabilities (GPL-3.0); CVEfixes covers several languages. Report both scores side by side.
- **Do not tune rules on the planted set alone.** Keep part of the templates aside for checking.
- **Reuse with care.** universalmutator (Apache-2.0) and SolidiFI (MIT) may be reused. LAVA is GPL-2.0. µSE and MASC state no licence.

Not verified in this review: LAVA's internals, any public code for Bug-Injector, the FixReverter tool repository, and the names of the Java and Python analysers measured in the differential mutation paper.

## Sources

Commercial agreements:

- Anchore: https://anchore.com/legal/
- AWS Service Terms: https://aws.amazon.com/service-terms/
- Black Duck: https://www.blackduck.com/company/legal.html
- Checkmarx Terms of Service: https://checkmarx.com/legal-agreement/terms-of-service/
- Codacy: https://www.codacy.com/terms
- Datadog: https://www.datadoghq.com/legal/msa/
- DeepSource: https://deepsource.com/terms
- Endor Labs: https://www.endorlabs.com/legal/terms-of-use
- FOSSA: https://docs.fossa.com/docs/terms-of-service
- GitHub: https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features
- Mend: https://www.mend.io/terms-of-service/
- OpenText: https://www.opentext.com/agreements
- Palo Alto Networks: https://www.paloaltonetworks.com/legal/eula
- Perforce: https://www.perforce.com/license-agreements
- Semgrep: https://semgrep.dev/terms
- Snyk: https://snyk.io/policies/terms-of-service/
- SonarSource Acceptable Use Policy: https://www.sonarsource.com/legal/aup/
- Sysdig: https://sysdig.com/legal/
- Tenable: https://static.tenable.com/prod_docs/tenable_slas.html
- Veracode: https://info.veracode.com/end-user-assessment-agreement.html

Licences and data terms:

- Open-source licences: the `LICENSE` file of each project's repository.
- Semgrep Rules License: https://semgrep.dev/legal/rules-license/
- CodeQL terms: https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md
- GitLab Advisory Database terms: https://gitlab.com/gitlab-org/security-products/gemnasium-db/-/blob/master/LICENSE.md
- CISA KEV licence: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt
- MITRE CWE terms: https://cwe.mitre.org/about/termsofuse.html
- Papers and tools on planted defects: linked in section 7.

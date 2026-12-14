package forge

import (
	"slices"
	"strings"
	"testing"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

func TestGateReportFileLinks(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for _, tc := range []struct {
		p      Provider
		prefix string
	}{
		{NewGitHub("", "", ""), "https://github.com/acme/demo/blob/"},
		{NewGitHub("", "", "", WithAPIURL("https://ghe.example.org/api/v3")), "https://ghe.example.org/acme/demo/blob/"},
		{NewGitLab("https://gitlab.example.org", "", "", ""), "https://gitlab.example.org/acme/demo/-/blob/"},
		{NewForgejo("https://codeberg.org", "", "", "", ""), "https://codeberg.org/acme/demo/src/commit/"},
	} {
		g := &gateContext{provider: tc.p, owner: "acme", name: "demo", snapshot: dbgen.Snapshot{CommitSha: sha}}
		root := reportBlobRoot(g)
		if root != tc.prefix+sha+"/" {
			t.Fatalf("root %q", root)
		}
		loc := reportLocation(root, "./web ui/@tools/a#b.json", 7)
		if !strings.Contains(loc, "("+root+"web%20ui/%40tools/a%23b.json#L7)") || strings.Contains(loc, "@tools") {
			t.Fatal(loc)
		}
		g.snapshot.CommitSha = "main"
		if reportBlobRoot(g) != "" {
			t.Fatal("linked to mutable ref")
		}
	}
	for _, path := range []string{"../outside", "web/../file", "https://external.example", "/absolute", "a\\b", "a\nb", "path\u202efile", "//example.org/file", "."} {
		if got := reportLocation("https://example.org/", path, 1); got != "" {
			t.Fatalf("unexpected location %q", got)
		}
	}
}

func TestGateReportPackageRollup(t *testing.T) {
	purl := "pkg:npm/demo@2"
	other := "pkg:npm/demo@1"
	path := "web/package.json"
	line := int32(12)
	deps := &delta.DependencyDelta{Evaluated: true, Updated: 1, Added: 1, Holds: 1, Changes: []delta.DependencyChange{
		{Purl: purl, Name: "demo", Version: "2", PreviousVersion: "1", Change: delta.DependencyUpdated, Decision: "hold", Reason: "private explanation"},
		{Purl: "pkg:npm/other@1", Name: "other", Version: "1", Change: delta.DependencyAdded},
	}}
	g := &delta.GateResult{Passed: true, Configured: true, Dependencies: deps}
	d := &delta.DeltaResult{New: []store.Vulnerability{
		{Type: "dependency", ComponentPurl: &purl, Severity: "medium", PrimaryIdentifierValue: "CVE-2024-1111"},
		{Type: "dependency", ComponentPurl: &purl, Severity: "high", PrimaryIdentifierValue: "CVE-2024-2222", FilePath: &path, StartLine: &line},
		{Type: "dependency", ComponentPurl: &other, Severity: "critical", PrimaryIdentifierValue: "CVE-2024-3333"},
	}}
	render := func() string {
		return gateForgeStatus(g, d, enforcementBlocking, reportScope{blobRoot: "https://github.com/acme/demo/blob/" + strings.Repeat("a", 40) + "/"}).summary
	}
	got := render()
	for _, want := range []string{"🟠 `demo` `1 → 2`", "in cooldown", "[CVE-2024-2222]", "+ 1 more", "web/package.json#L12", "1 other dependency change</summary>"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
	if strings.Count(got, "`demo`") != 1 || strings.Contains(got, "CVE-2024-3333") || strings.Contains(got, "private explanation") {
		t.Fatal(got)
	}
	slices.Reverse(d.New)
	slices.Reverse(deps.Changes)
	if got != render() {
		t.Fatal("row order affected rollup")
	}
}

func TestGateReportDomainOutcomes(t *testing.T) {
	g := &delta.GateResult{Configured: true, Breaches: delta.GateBreaches{Shared: true, Code: true, Licenses: true}, LicenseSummary: &delta.LicenseSummary{Evaluated: true, Violations: 1, DeltaScoped: true}, Dependencies: &delta.DependencyDelta{}}
	d := &delta.DeltaResult{New: []store.Vulnerability{{Type: "sast"}, {Type: "secret"}}}
	for _, tc := range []struct{ mode, outcome, conclusion string }{{enforcementBlocking, "Blocking", "failure"}, {enforcementAdvisory, "Advisory", "neutral"}} {
		status := gateForgeStatus(g, d, tc.mode, reportScope{})
		if status.conclusion != tc.conclusion {
			t.Fatal(status)
		}
		for _, want := range []string{"**Code & IaC** | 1 | 0 | 0 | " + tc.outcome, "**Secrets** | 1 | 0 | 0 | Reported", "**Dependencies** | 0 | 0 | 0 | Incomplete", "**Licenses** | 1 | — | 0 | " + tc.outcome, "**Shared policy** | — | — | — | " + tc.outcome} {
			if !strings.Contains(status.summary, want) {
				t.Fatalf("missing %q in %s", want, status.summary)
			}
		}
	}
}

func TestGateReportLinkedFilesBudget(t *testing.T) {
	root := "https://gitlab.example.org/team/project/-/blob/" + strings.Repeat("a", 40) + "/"
	annotations := []CheckRunAnnotation{{Path: "src/lib.go", StartLine: 4, Message: "private text"}, {Path: "src/lib.go", StartLine: 4}, {Path: "../invalid", StartLine: 1}}
	links := reportFileLinks(root, annotations, 1000)
	if strings.Count(links, "("+root+"src/lib.go#L4)") != 1 || strings.Contains(links, "private") || strings.Contains(links, "invalid") || !strings.HasSuffix(links, "</details>\n\n") {
		t.Fatal(links)
	}
	if got := reportFileLinks(root, annotations, len(links)-1); got != "" {
		t.Fatal(got)
	}
	if got := reportFileLinks("", annotations, 1000); got != "" {
		t.Fatal(got)
	}
}

func TestGateReportCoverageDoesNotChangeVerdict(t *testing.T) {
	for _, passed := range []bool{false, true} {
		g := &delta.GateResult{Configured: true, Passed: passed, CoverageIncomplete: true}
		status := gateForgeStatus(g, &delta.DeltaResult{}, enforcementBlocking, reportScope{})
		if (status.conclusion == "success") != passed || !strings.Contains(status.summary, "Coverage is incomplete") {
			t.Fatal(status)
		}
	}
}

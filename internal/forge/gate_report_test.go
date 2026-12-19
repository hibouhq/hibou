package forge

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type reportCapture struct {
	mockForgeProvider
	run     CheckRun
	comment string
}

func (*reportCapture) SupportsCheckRuns() bool  { return true }
func (*reportCapture) SupportsPRComments() bool { return true }
func (c *reportCapture) CreateOrUpdateCheckRun(_ context.Context, _, _ string, run CheckRun) (string, error) {
	c.run = run
	return "1", nil
}
func (c *reportCapture) UpsertPRComment(_ context.Context, _, _ string, _ int, marker, body string) (string, error) {
	var err error
	c.comment, err = stickyCommentBody(marker, body)
	return "2", err
}

func TestGateReportSurfaces(t *testing.T) {
	c := &reportCapture{}
	a := &GatePublisher{baseURL: "https://hibou.example.org"}
	annotation := &gateContext{provider: c, orgSlug: "org", prRef: dbgen.Ref{Name: "refs/pull/42"}, repo: dbgen.Repository{Provider: "github", Slug: "repo"}, snapshot: dbgen.Snapshot{CommitSha: strings.Repeat("a", 40)}}
	for _, tc := range []struct {
		passed, configured         bool
		mode, conclusion, headline string
	}{
		{true, true, enforcementBlocking, "success", "Quality gate passed"},
		{true, false, enforcementAdvisory, "success", "No thresholds configured"},
		{false, true, enforcementBlocking, "failure", "Quality gate failed"},
		{false, true, enforcementAdvisory, "neutral", "Action recommended (non-blocking)"},
	} {
		g := &delta.GateResult{Passed: tc.passed, Configured: tc.configured}
		s := gateForgeStatus(g, &delta.DeltaResult{}, tc.mode, reportScope{})
		s.summary = a.finishGateSummary(annotation, s.summary)
		c.comment = ""
		c.run = CheckRun{}
		a.publishGate(t.Context(), annotation, g, &delta.DeltaResult{}, s)
		if c.run.Conclusion != tc.conclusion || c.run.Name != "hibou/security" || !strings.Contains(c.run.Summary, tc.headline) || strings.Count(c.run.Summary, "Review coverage") != 1 || c.comment != gateCommentMarker+"\n"+c.run.Summary {
			t.Fatalf("%+v => %+v %q", tc, c.run, c.comment)
		}
	}
}

func TestGateReportDisclosure(t *testing.T) {
	live := true
	line := int32(1)
	name := "config.env"
	g := &delta.GateResult{Configured: true, Reasons: []string{"rejected by policy"}, LicenseSummary: &delta.LicenseSummary{Evaluated: true, Issues: 27}, Dependencies: &delta.DependencyDelta{Evaluated: true, Added: 1, Changes: []delta.DependencyChange{{Change: "added", Name: "@scope/tool", Exempt: "private rationale", Warnings: []string{"deprecated: private vendor prose"}}}}}
	d := &delta.DeltaResult{New: []store.Vulnerability{
		{Type: "secret", Verified: &live, Title: "private value", FilePath: &name, StartLine: &line},
		{Type: "sast"}, {Type: "dependency"},
	}}
	s := gateForgeStatus(g, d, enforcementAdvisory, reportScope{})
	for _, text := range []string{"Live credential detected", "Advisory", "Code & IaC", "Secrets", "Dependencies", "Licenses", "27 license issues across the inventory", "deprecated upstream"} {
		if !strings.Contains(s.summary, text) {
			t.Errorf("missing %q in %s", text, s.summary)
		}
	}
	if len(s.annotations) != 1 || strings.Contains(s.annotations[0].Message+s.summary+s.description, "private") || strings.Contains(s.summary, "@scope") {
		t.Fatal(s)
	}
}

type reportInventory struct {
	*gatePublisherStore
	inventory store.ReportInventory
	err       error
}

func (s *reportInventory) CompareReportInventory(context.Context, uuid.UUID, uuid.UUID, store.ReportInventoryMode) (store.ReportInventory, error) {
	return s.inventory, s.err
}

func TestGateReportMissingSource(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	reader := &reportInventory{gatePublisherStore: newGatePublisherStore()}
	pub := &GatePublisher{store: reader}
	annotation := &gateContext{claimsVerified: true, snapshot: dbgen.Snapshot{ID: b}, targetSnapshot: dbgen.Snapshot{ID: a}}
	g := &delta.GateResult{Configured: true, Passed: true, Dependencies: &delta.DependencyDelta{Evaluated: true, Removed: 300}}
	d := &delta.DeltaResult{Resolved: []store.Vulnerability{{Type: "dependency"}}}
	render := func() string {
		return gateForgeStatus(g, d, enforcementBlocking, pub.reportScope(t.Context(), annotation, g, d)).summary
	}
	if body := render(); strings.Contains(body, "300 removed") || strings.Contains(body, "1 fixed") || strings.Contains(body, "All checks clean") || !strings.Contains(body, "withheld") {
		t.Fatal(body)
	}
	reader.inventory = store.ReportInventory{Matched: 1, Complete: true}
	if body := render(); !strings.Contains(body, "300 removed") || !strings.Contains(body, "1 fixed") {
		t.Fatal(body)
	}
	annotation.claimsVerified = false
	if body := render(); strings.Contains(body, "1 fixed") {
		t.Fatal(body)
	}
}

func TestGateReportMatchedSources(t *testing.T) {
	old := dbgen.Component{Name: "widget", Version: "1", Purl: "pkg:npm/widget@1", Ecosystem: "npm"}
	next := dbgen.Component{Name: "widget", Version: "2", Purl: "pkg:npm/widget@2", Ecosystem: "npm"}
	reader := &reportInventory{gatePublisherStore: newGatePublisherStore(), inventory: store.ReportInventory{Matched: 1, MissingOnHead: 1, Base: []dbgen.Component{old}, Head: []dbgen.Component{next}}}
	pub := &GatePublisher{store: reader}
	annotation := &gateContext{claimsVerified: true}
	deps := &delta.DependencyDelta{Evaluated: true}
	g := &delta.GateResult{Configured: true, Passed: true, Dependencies: deps}
	d := &delta.DeltaResult{}
	render := func() string {
		return gateForgeStatus(g, d, enforcementBlocking, pub.reportScope(t.Context(), annotation, g, d)).summary
	}
	// A package from an image can mask the same version added by the repo.
	if body := render(); !strings.Contains(body, "1 updated") || !strings.Contains(body, "1 → 2") || !strings.Contains(body, "One baseline inventory source") || strings.Contains(body, "All checks clean") {
		t.Fatal(body)
	}
	deps.Removed = 300
	deps.Added = 1
	deps.Denies = 1
	deps.Changes = []delta.DependencyChange{{Change: delta.DependencyAdded, Name: "restricted", Purl: "pkg:npm/restricted@1", Version: "1", Decision: "deny"}}
	d.Resolved = []store.Vulnerability{{Type: "dependency"}}
	if body := render(); strings.Contains(body, "300 removed") || strings.Contains(body, "1 fixed") || !strings.Contains(body, "refused by policy") || !strings.Contains(body, "1 updated") {
		t.Fatal(body)
	}
	if deps.Removed != 300 || deps.Changes[0].Name != "restricted" || deps.Updated != 0 {
		t.Fatal("rendering changed policy input")
	}
	reader.err = context.Canceled
	if body := render(); strings.Contains(body, "1 updated") || strings.Contains(body, "300 removed") || !strings.Contains(body, "withheld") {
		t.Fatal(body)
	}
	reader.err = nil
	reader.inventory.Base = nil
	reader.inventory.Complete = true
	reader.inventory.MissingOnHead = 0
	g.Dependencies = &delta.DependencyDelta{Note: "no base inventory"}
	if body := render(); !strings.Contains(body, "1 added") || !strings.Contains(body, "policy was not evaluated") {
		t.Fatal(body)
	}
}

func reportFixture() (*delta.GateResult, *delta.DeltaResult) {
	deps := &delta.DependencyDelta{Evaluated: true, Added: 10000}
	for i := range 10000 {
		name := fmt.Sprintf("pkg-%05d", 9999-i)
		deps.Changes = append(deps.Changes, delta.DependencyChange{Change: "added", Name: name, Version: "1.0"})
	}
	g := &delta.GateResult{Dependencies: deps, Configured: true}
	d := &delta.DeltaResult{}
	for i := range 1000 {
		path := fmt.Sprintf("src/%04d.go", 999-i)
		line := int32(2)
		d.New = append(d.New, store.Vulnerability{Type: "sast", Title: path, FilePath: &path, StartLine: &line, Severity: "medium"})
		g.Reasons = append(g.Reasons, fmt.Sprintf("reason %04d", 999-i))
	}
	return g, d
}

func TestGateReportBoundedOrder(t *testing.T) {
	g, d := reportFixture()
	render := func() gateStatus { return gateForgeStatus(g, d, enforcementBlocking, reportScope{}) }
	want := render()
	if len(want.annotations) != 50 || !strings.Contains(want.summary, "9970 more packages") || !strings.Contains(want.summary, "992 more items to review") || !strings.Contains(want.summary, "1000 new findings") {
		t.Fatal(want.summary)
	}
	for i, a := range want.annotations {
		if a.Path != fmt.Sprintf("src/%04d.go", i) {
			t.Fatal(a)
		}
	}
	sorted := slices.Clone(g.Dependencies.Changes)
	slices.SortFunc(sorted, func(a, b delta.DependencyChange) int { return strings.Compare(a.Name, b.Name) })
	for _, c := range sorted[:30] {
		if !strings.Contains(want.summary, c.Name) {
			t.Fatal(c.Name)
		}
	}
	r := rand.New(rand.NewPCG(123, 456))
	for range 4 {
		r.Shuffle(len(g.Dependencies.Changes), func(i, j int) {
			g.Dependencies.Changes[i], g.Dependencies.Changes[j] = g.Dependencies.Changes[j], g.Dependencies.Changes[i]
		})
		r.Shuffle(len(d.New), func(i, j int) { d.New[i], d.New[j] = d.New[j], d.New[i] })
		r.Shuffle(len(g.Reasons), func(i, j int) { g.Reasons[i], g.Reasons[j] = g.Reasons[j], g.Reasons[i] })
		got := render()
		if want.summary != got.summary || want.description != got.description || !slices.Equal(want.annotations, got.annotations) {
			t.Fatal("order affected output")
		}
	}
}

func TestGateReportUTF8Budget(t *testing.T) {
	huge := strings.Repeat("<a|@bot/🚀>\n", 1000)
	g, d := reportFixture()
	for i := range g.Dependencies.Changes {
		c := &g.Dependencies.Changes[i]
		c.Name = huge
		c.Version = huge
		if i < 100 {
			c.Decision = "deny"
		}
	}
	for i := range 25 {
		g.Reasons[i] = huge
		d.New[i].Type = "malware"
		d.New[i].Title = huge
		d.NotRechecked = append(d.NotRechecked, store.Vulnerability{ScannerName: strconv.Itoa(i) + huge})
	}
	pub := &GatePublisher{baseURL: "https://example.org/" + strings.Repeat("x", 920)}
	annotation := &gateContext{orgSlug: "org", snapshot: dbgen.Snapshot{CommitSha: huge, MergeCommitSha: huge, BaseCommitSha: huge}, targetRef: dbgen.Ref{Name: huge}, fouineConfigChanged: true}
	items := []string{huge, huge, huge, huge, huge}
	s := gateForgeStatus(g, d, enforcementBlocking, reportScope{coverage: RequiredCoverage{Covered: items, AdvisoryLabels: items}})
	body, err := stickyCommentBody(gateCommentMarker, pub.finishGateSummary(annotation, s.summary))
	if err != nil || len(body) > reportBudget || !utf8.ValidString(body) || strings.Count(body, "<details>") != strings.Count(body, "</details>") || !strings.Contains(body, "evaluated commit") || strings.Contains(body, "@bot") || utf8.RuneCountInString(s.description) > 140 {
		t.Fatalf("bytes=%d err=%v", len(body), err)
	}
	t.Logf("framed bytes=%d", len(body))
}

func BenchmarkGateReport(b *testing.B) {
	g, d := reportFixture()
	benchmarkReport(b, g, d, reportScope{})
}

func linkedReportFixture() (*delta.GateResult, *delta.DeltaResult, reportScope) {
	g, d := reportFixture()
	g.Reasons = nil
	for i := range g.Dependencies.Changes {
		c := &g.Dependencies.Changes[i]
		c.Ecosystem = "npm"
		c.Purl = "pkg:npm/" + c.Name + "@" + c.Version
		if i < len(d.New) {
			path := fmt.Sprintf("packages/app-%04d/package.json", i)
			f := &d.New[i]
			f.Type = "dependency"
			f.FilePath = &path
			f.ComponentPurl = &c.Purl
			f.PrimaryIdentifierValue = fmt.Sprintf("CVE-2025-%04d", i)
		}
	}
	return g, d, reportScope{blobRoot: "https://github.com/acme/demo/blob/" + strings.Repeat("a", 40) + "/"}
}

func TestGateReportLinkedInventoryBudget(t *testing.T) {
	g, d, scope := linkedReportFixture()
	render := func() string { return gateForgeStatus(g, d, enforcementBlocking, scope).summary }
	body := render()
	if !strings.Contains(body, "package.json#L2") || len(body) > reportCoreBudget || strings.Count(body, "<details>") != strings.Count(body, "</details>") {
		t.Fatal(body)
	}
	slices.Reverse(d.New)
	// The fixture uses pointers into the changes slice. Clone before reversing.
	g.Dependencies.Changes = slices.Clone(g.Dependencies.Changes)
	slices.Reverse(g.Dependencies.Changes)
	if render() != body {
		t.Fatal("linked package order depended on input")
	}
}

func BenchmarkGateReportLinkedInventory(b *testing.B) {
	g, d, scope := linkedReportFixture()
	benchmarkReport(b, g, d, scope)
}

func benchmarkReport(b *testing.B, g *delta.GateResult, d *delta.DeltaResult, scope reportScope) {
	b.ReportAllocs()
	var s gateStatus
	var times []time.Duration
	for b.Loop() {
		start := time.Now()
		s = gateForgeStatus(g, d, enforcementBlocking, scope)
		times = append(times, time.Since(start))
	}
	slices.Sort(times)
	b.ReportMetric(float64(times[len(times)*95/100].Microseconds()), "us/p95")
	b.ReportMetric(float64(len(s.summary)), "bytes/report")
}

func TestGateReportTiesAndIncompleteCoverage(t *testing.T) {
	a, b := "producer_missing", "file_skipped:timeout"
	d := &delta.DeltaResult{NotRechecked: []store.Vulnerability{
		{ScannerName: "alpha", PresenceReason: &a}, {ScannerName: "alpha", PresenceReason: &b}, {ScannerName: "beta", PresenceReason: &a},
	}}
	first := delta.DependencyChange{Change: "added", Name: "pkg", Version: "1", Exempt: "internal explanation"}
	second := first
	second.Warnings = []string{"warning"}
	g := &delta.GateResult{Passed: true, Configured: true, Dependencies: &delta.DependencyDelta{
		Evaluated: true, Added: 2, Changes: []delta.DependencyChange{first, second},
	}}
	render := func() string { return gateForgeStatus(g, d, enforcementBlocking, reportScope{}).summary }
	before := render()
	slices.Reverse(d.NotRechecked)
	slices.Reverse(g.Dependencies.Changes)
	if before != render() || strings.Contains(before, "internal explanation") {
		t.Fatal(before)
	}
	d.NotRechecked = nil
	g.Dependencies = &delta.DependencyDelta{Evaluated: true, Note: "package policy unavailable"}
	if body := render(); !strings.Contains(body, "Incomplete coverage") || !strings.Contains(body, "package policy unavailable") {
		t.Fatal(body)
	}
	g.Dependencies = nil
	g.Notes = []string{"Scan coverage: producer unavailable"}
	if body := render(); !strings.Contains(body, "Incomplete coverage") {
		t.Fatal(body)
	}
}

func TestGateReportHidesUntrustedLinks(t *testing.T) {
	for _, raw := range []string{"http://example.org", "https://user@example.org", "https://example.org/) [other](https://other.invalid)", "javascript:alert(1)"} {
		if got := reportLink("Review", raw); got != "" {
			t.Errorf("%q became %q", raw, got)
		}
	}
}

func TestGateReportRequiredCoverage(t *testing.T) {
	pub := &GatePublisher{}
	a := &gateContext{fouineConfigChanged: true}
	coverage := RequiredCoverage{Covered: []string{"alpha"}}
	pub.SetCoverageCheck(func(context.Context, uuid.UUID, uuid.UUID) (RequiredCoverage, error) { return coverage, nil })
	render := func() string {
		g := &delta.GateResult{Passed: true, Configured: true}
		d := &delta.DeltaResult{}
		pub.applyCoverageCheck(t.Context(), a, g)
		if !g.Passed {
			t.Fatal("advisory changed verdict")
		}
		return pub.finishGateSummary(a, gateForgeStatus(g, d, enforcementBlocking, pub.reportScope(t.Context(), a, g, d)).summary)
	}
	if body := render(); !strings.Contains(body, "Required checks with coverage on this PR** · `alpha`") || strings.Contains(body, "All checks clean") || strings.Contains(body, "**Secrets**") || strings.Contains(body, "Incomplete coverage") {
		t.Fatal(body)
	}
	coverage.Advisory = []string{"beta — private detail"}
	coverage.AdvisoryLabels = []string{"beta — partial"}
	if body := render(); !strings.Contains(body, "Incomplete coverage") || !strings.Contains(body, "`alpha`") || !strings.Contains(body, "`beta — partial`") || strings.Contains(body, "private detail") || !strings.Contains(body, "Fouine policy files modified") || strings.Count(body, "<summary>Scan scope") != 1 {
		t.Fatal(body)
	}
	coverage = RequiredCoverage{}
	if body := render(); strings.Contains(body, "Required checks with coverage") || strings.Contains(body, "All checks clean") {
		t.Fatal(body)
	}
}

func TestGateReportCommitEvidence(t *testing.T) {
	for _, tc := range []struct{ merge, base, want string }{
		{" ", "", "evaluated commit abc"},
		{"def", "", "evaluated commit abc (head) — tested as merge def"},
		{"", "123", "evaluated commit abc (head) — tested against `main` @ 123"},
		{"def", "123", "evaluated commit abc (head) — tested as merge def onto `main` @ 123"},
	} {
		a := &gateContext{snapshot: dbgen.Snapshot{CommitSha: "abc", MergeCommitSha: tc.merge, BaseCommitSha: tc.base}, targetRef: dbgen.Ref{Name: "main"}}
		if got := provenanceLine(a); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestGateReportLicenseProfileRelicensingAndPreExistingContamination(t *testing.T) {
	summary := &delta.LicenseSummary{
		Evaluated:   true,
		DeltaScoped: true,
		Issues:      1,
		Profile:     "proprietary-distributed",
		PreExistingContaminations: []delta.ProductContaminationNotice{
			{ProductID: "core-api", Distribution: "proprietary-distributed", Count: 2},
			{ProductID: "cli", Distribution: "oss-permissive", Count: 1},
		},
	}
	summary.RecordRelicense("pkg:npm/widget@2.0.0", "2.0.0", "Apache-2.0", "BUSL-1.1")

	g := &delta.GateResult{
		Configured: true,
		Breaches:   delta.GateBreaches{Licenses: true},
		Reasons:    []string{"widget@2.0.0 introduces denied license BUSL-1.1"},
		Dependencies: &delta.DependencyDelta{
			Evaluated: true,
			Updated:   1,
			Changes: []delta.DependencyChange{{
				Change:          delta.DependencyUpdated,
				Name:            "widget",
				Purl:            "pkg:npm/widget@2.0.0",
				Version:         "2.0.0",
				PreviousVersion: "1.0.0",
			}},
		},
		LicenseSummary: summary,
	}

	body := gateForgeStatus(g, &delta.DeltaResult{}, enforcementBlocking, reportScope{}).summary
	for _, want := range []string{
		"**Licenses (proprietary-distributed)**",
		"Pre-existing license contamination on default branch",
		"`core-api` (proprietary-distributed · 2 contaminated), `cli` (oss-permissive · 1 contaminated).",
		"license changed `Apache-2.0 → BUSL-1.1`",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in:\n%s", want, body)
		}
	}

	// Default rendering without Profile or PreExistingContaminations preserves **Licenses**.
	plain := &delta.GateResult{
		Configured:     true,
		Breaches:       delta.GateBreaches{Licenses: true},
		LicenseSummary: &delta.LicenseSummary{Evaluated: true, DeltaScoped: true, Issues: 1},
	}
	plainBody := gateForgeStatus(plain, &delta.DeltaResult{}, enforcementBlocking, reportScope{}).summary
	if !strings.Contains(plainBody, "| **Licenses** |") || strings.Contains(plainBody, "Pre-existing license contamination") {
		t.Fatalf("unexpected plain license rendering:\n%s", plainBody)
	}
}

func TestGateReportCategoryChipsAndRollback(t *testing.T) {
	file := "Dockerfile"
	line := int32(10)
	d := &delta.DeltaResult{
		New: []store.Vulnerability{
			{Type: "secret", Severity: "critical", Title: "SUPER_SECRET_TOKEN_VALUE_123", FilePath: &file, StartLine: &line, Category: "security"},
			{Type: "sast", Severity: "high", Title: "Missing HEALTHCHECK", FilePath: &file, StartLine: &line, Category: "reliability"},
			{Type: "sast", Severity: "low", Title: "Redundant layer", FilePath: &file, StartLine: &line, Category: "performance"},
			{Type: "sast", Severity: "info", Title: "Deprecated flag", FilePath: &file, StartLine: &line, Category: "maintainability"},
			{Type: "sast", Severity: "medium", Title: "Future enum", FilePath: &file, StartLine: &line, Category: "future_unknown_v9"},
		},
	}
	g := &delta.GateResult{
		Configured:     true,
		Passed:         false,
		Breaches:       delta.GateBreaches{Code: true, Secrets: true, Licenses: true},
		LicenseSummary: &delta.LicenseSummary{Evaluated: true, DeltaScoped: true, Issues: 1},
	}
	status := gateForgeStatus(g, d, enforcementBlocking, reportScope{})
	if status.state != "failure" || !strings.Contains(status.summary, "❌ Hibou · Quality gate failed") {
		t.Fatalf("ADR-068 verdict lost: %+v", status)
	}
	for _, want := range []string{
		"**New by category** · ",
		"🛡️ Security 1",
		"🔧 Reliability 1",
		"⚡ Performance 1",
		"🧹 Maintainability 1",
		"License policy 1",
		"Unclassified 1",
	} {
		if !strings.Contains(status.summary, want) {
			t.Fatalf("missing %q in:\n%s", want, status.summary)
		}
	}
	// Secret title must never leak into summary or annotations.
	if strings.Contains(status.summary, "SUPER_SECRET_TOKEN_VALUE_123") {
		t.Fatalf("secret title leaked in summary:\n%s", status.summary)
	}
	for _, ann := range status.annotations {
		if strings.Contains(ann.Message, "SUPER_SECRET_TOKEN_VALUE_123") {
			t.Fatalf("secret title leaked in annotation: %+v", ann)
		}
	}

	// Live rollback hides only the category line; verdict and domain rows remain identical.
	rolled := gateForgeStatus(g, d, enforcementBlocking, reportScope{hideCategoryFacet: true})
	if strings.Contains(rolled.summary, "**New by category**") {
		t.Fatalf("expected rollback to hide category chips:\n%s", rolled.summary)
	}
	if rolled.state != status.state || !strings.Contains(rolled.summary, "❌ Hibou · Quality gate failed") {
		t.Fatalf("rollback altered gate verdict: %+v", rolled)
	}
}

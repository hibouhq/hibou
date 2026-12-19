package forge

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/sarif"
	"github.com/hibouhq/hibou/internal/store"
)

const (
	reportBudget     = 32 << 10
	reportCoreBudget = reportBudget - 4096 // marker, links, policy callout, provenance
	maxActions       = 8
)

// Keep a bounded sorted prefix without reordering the evaluation or allocating
// a second inventory. Equal keys must have identical display values.
func keepBest[T any](rows []T, item T, limit int, compare func(T, T) int) []T {
	if limit == 0 || len(rows) == limit && compare(item, rows[limit-1]) >= 0 {
		return rows
	}
	i, _ := slices.BinarySearchFunc(rows, item, compare)
	if len(rows) < limit {
		rows = append(rows, item)
	}
	copy(rows[i+1:], rows[i:])
	rows[i] = item
	return rows
}

var displayBrackets = strings.NewReplacer("<", "‹", ">", "›")

func reportText(s string) string {
	// Bound the input before escaping. Do not cut a UTF-8 character or an
	// inserted command separator at the display boundary.
	if len(s) > 240 {
		n := 240
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n] + "…"
	}
	return displayBrackets.Replace(strings.ToValidUTF8(s, "�"))
}

func reportCode(s string) string {
	code := safeInlineCode(reportText(s))
	if len(code) <= 256 {
		return code
	}
	i := 252
	for !utf8.RuneStart(code[i]) {
		i--
	}
	return code[:i] + "…" + "`"
}

func displayCommit(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unavailable"
	}
	if len(s) <= 64 && strings.Trim(s, "abcdefABCDEF0123456789") == "" {
		return s
	}
	return reportCode(s)
}

func reportLink(label, raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(raw) > 1100 || strings.ContainsAny(raw, "<>[]() \t\r\n\\") {
		return ""
	}
	return "[" + label + "](" + raw + ")"
}

// Finalize once before either surface is published. Both forges with a
// native check and those with comments receive exactly the same Markdown.
func (a *GatePublisher) finishGateSummary(ctx *gateContext, summary string) string {
	var b strings.Builder
	b.WriteString(summary)
	if ctx.fouineConfigChanged {
		b.WriteString("\n> **Fouine policy files modified in this PR.** Review changes to rules and exclusions before merging.\n")
	}
	links := []string{}
	for _, link := range []string{reportLink("Review coverage & diff on Hibou", a.gateTargetURL(ctx)), reportLink("Open repository in Hibou", a.repoOverviewURL(ctx))} {
		if link != "" {
			links = append(links, link)
		}
	}
	if len(links) > 0 {
		b.WriteString("\n" + strings.Join(links, " · ") + "\n")
	}
	b.WriteString("\n" + provenanceLine(ctx) + "\n")
	return b.String()
}

type reportDomain int

const (
	codeDomain reportDomain = iota
	secretDomain
	dependencyDomain
	licenseDomain
	otherDomain
	sharedDomain
	domainCount
)

var domainLabels = [domainCount]string{"Code & IaC", "Secrets", "Dependencies", "Licenses", "Other", "Shared policy"}

func findingDomain(f *store.Vulnerability) reportDomain {
	switch strings.ToLower(strings.TrimSpace(f.Type)) {
	case "sast", "iac", "dast", "fuzzing", "manual", "generic":
		return codeDomain
	case "secret", "secrets":
		return secretDomain
	case "dependency", "container", "malware", "sca":
		return dependencyDomain
	case "license":
		return licenseDomain
	default:
		return otherDomain
	}
}

type reportCounts struct{ added, fixed, unchecked int }

// Render observed domains only. A missing row is not evidence that an engine
// ran successfully. The aggregate verdict does not identify which rule blocked
// an individual finding, so avoid assigning that verdict to every row.
func scorecard(g *delta.GateResult, d *delta.DeltaResult, scope reportScope, enforcement string) (string, int, int) {
	var counts [domainCount]reportCounts
	var fixed, absent int
	for i := range d.New {
		counts[findingDomain(&d.New[i])].added++
	}
	for i := range d.Resolved {
		f := &d.Resolved[i]
		if scope.unverifiedBase || scope.inventoryMismatch && findingDomain(f) == dependencyDomain || !isClaimableFix(*f) {
			absent++
			continue
		}
		counts[findingDomain(f)].fixed++
		fixed++
	}
	for i := range d.NotRechecked {
		counts[findingDomain(&d.NotRechecked[i])].unchecked++
	}
	var b strings.Builder
	breach := [domainCount]bool{codeDomain: g.Breaches.Code, secretDomain: g.Breaches.Secrets, dependencyDomain: g.Breaches.Dependencies, licenseDomain: g.Breaches.Licenses, sharedDomain: g.Breaches.Shared}
	for i, c := range counts {
		label := domainLabels[i]
		highlight := "—"
		incomplete := c.unchecked > 0
		added := strconv.Itoa(c.added)
		resolved := strconv.Itoa(c.fixed)
		if i == int(licenseDomain) && g.LicenseSummary != nil {
			l := g.LicenseSummary
			if l.Evaluated && l.Issues == 0 && c == (reportCounts{}) && !breach[i] {
				continue
			}
			if profile := strings.TrimSpace(l.Profile); profile != "" {
				label = fmt.Sprintf("Licenses (%s)", reportText(profile))
			}
			switch {
			case !l.Evaluated:
				highlight = "No inventory to evaluate"
				incomplete = true
			case l.DeltaScoped:
				highlight = "New license issues"
			default:
				highlight = licenseIssueCount(l.Issues) + " across the inventory"
			}
			if c.added == 0 && c.fixed == 0 {
				added, resolved = "—", "—"
				if l.Evaluated && l.DeltaScoped {
					added = strconv.Itoa(l.Issues)
				}
			}
		}
		if i == int(dependencyDomain) && g.Dependencies != nil {
			deps := g.Dependencies
			incomplete = incomplete || !deps.Evaluated || scope.inventoryMismatch || deps.Note != ""
			switch {
			case scope.comparison != nil:
				highlight = "Matched inventory sources only"
			case !deps.Evaluated || scope.inventoryMismatch:
				highlight = "Inventory comparison unavailable"
			case deps.Holds+deps.Denies > 0:
				highlight = fmt.Sprintf("%d in cooldown · %d refused", deps.Holds, deps.Denies)
			}
		}
		if c == (reportCounts{}) && highlight == "—" && !breach[i] && !incomplete {
			continue
		}
		outcome := "Reported"
		switch {
		case breach[i] && enforcement == enforcementBlocking:
			outcome = "Blocking"
		case breach[i]:
			outcome = "Advisory"
		case incomplete:
			outcome = "Incomplete"
		case i == int(dependencyDomain) && g.Dependencies != nil && g.Dependencies.Holds > 0:
			outcome = "Advisory"
		}
		unchecked := strconv.Itoa(c.unchecked)
		if i == int(sharedDomain) {
			added, resolved, unchecked = "—", "—", "—"
			highlight = "Applies across domains"
		}
		if b.Len() == 0 {
			b.WriteString("| Check | New | Fixed | Unconfirmed | Outcome | Highlights |\n| :--- | ---: | ---: | ---: | :--- | :--- |\n")
		}
		fmt.Fprintf(&b, "| **%s** | %s | %s | %s | %s | %s |\n", label, added, resolved, unchecked, outcome, highlight)
	}
	return b.String(), fixed, absent
}

func packageNotes(d *delta.DependencyDelta) bool {
	if d == nil {
		return false
	}
	if d.Denies+d.Holds+len(d.InstallGaps) > 0 {
		return true
	}
	for i := range d.Changes {
		if len(d.Changes[i].Warnings) > 0 || d.Changes[i].Exempt != "" {
			return true
		}
	}
	return false
}

func licenseIssueCount(n int) string {
	if n == 1 {
		return "1 license issue"
	}
	return fmt.Sprintf("%d license issues", n)
}

func findingCount(n int, kind string) string {
	noun := "findings"
	if n == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d %s %s", n, kind, noun)
}

func renderGateReport(status *gateStatus, g *delta.GateResult, d *delta.DeltaResult, scope reportScope) {
	incomplete := d == nil || g == nil
	if d == nil {
		d = &delta.DeltaResult{}
	}
	if g == nil {
		g = &delta.GateResult{}
	}
	table, fixed, absent := scorecard(g, d, scope, status.enforcement)
	incomplete = incomplete || len(d.NotRechecked) > 0 || absent > 0 || scope.inventoryMismatch
	if deps := g.Dependencies; deps != nil && (!deps.Evaluated || deps.Note != "") {
		incomplete = true
	}
	if l := g.LicenseSummary; l != nil && !l.Evaluated {
		incomplete = true
	}
	if g.CoverageIncomplete {
		incomplete = true
	}
	for _, note := range g.Notes {
		if strings.HasPrefix(note, "Scan coverage:") {
			incomplete = true
		}
	}
	mode := "Advisory · does not block merge"
	if status.enforcement == enforcementBlocking {
		mode = "Blocking mode"
	}
	headline := "✅ Hibou · Quality gate passed"
	status.title = "Quality gate passed"
	status.description = fmt.Sprintf("Passed — 0 new findings · %d fixed", fixed)
	malware, malwareCount := topMalware(d)
	live := false
	for i := range d.New {
		f := &d.New[i]
		if findingDomain(f) == secretDomain && f.Verified != nil && *f.Verified {
			live = true
		}
	}
	switch {
	case len(malware) > 0 || live:
		alert := "Malware detected"
		if len(malware) == 0 {
			alert = "Live credential detected"
		}
		headline = "🚨 Hibou · Do not merge — " + alert
		status.title = "🚨 " + alert
		switch status.conclusion {
		case "failure":
			status.title += " — quality gate failed"
		case "neutral":
			status.title += " (advisory)"
		}
		status.description = "🚨 " + alert + " · " + mode
	case status.state == "failure":
		headline = "❌ Hibou · Quality gate failed"
		status.title = "Quality gate failed"
		status.description = "Blocked — quality gate failed"
	case status.conclusion == "neutral":
		headline = "⚠️ Hibou · Action recommended (non-blocking)"
		status.title = "Quality gate (advisory)"
		status.description = "Non-blocking — quality gate would fail"
	case incomplete:
		headline = "⚠️ Hibou · Incomplete coverage"
		status.title = "Incomplete coverage"
		status.description = "Incomplete coverage — review results in Hibou"
	case !g.Configured:
		headline = "ℹ️ Hibou · No thresholds configured"
		status.title = "No thresholds configured"
		status.description = status.title
	case len(d.New) > 0:
		headline = "✅ Hibou · Quality gate passed (" + findingCount(len(d.New), "new non-blocking") + ")"
		status.description = fmt.Sprintf("Passed — %s · %d fixed", findingCount(len(d.New), "new non-blocking"), fixed)
	case len(g.Notes) > 0 || packageNotes(g.Dependencies):
		headline = "✅ Hibou · Quality gate passed with notes"
		status.description = "Passed with notes · review details in Hibou"
	}
	if g.Dependencies != nil && (g.Dependencies.Added+g.Dependencies.Updated > 0 || scope.comparison != nil) {
		scope.packages = packageObservationsByPURL(d)
	}
	rows := selectReportRows(g, scope, len(malware) > 0)
	if !g.Passed && len(malware) == 0 && !live && len(rows.actions) > 0 {
		status.description += " · " + neutralizeBotTriggers(reportText(rows.actions[0].description()))
	}
	status.description = truncate(status.description, 140)
	var b strings.Builder
	fmt.Fprintf(&b, "### %s\n\n%s", headline, mode)
	if g.Passed || len(d.New) > 0 || fixed > 0 {
		fmt.Fprintf(&b, " · %s · %d fixed", findingCount(len(d.New), "new"), fixed)
	}
	if l := g.LicenseSummary; l != nil && l.Issues > 0 {
		b.WriteString(" · " + licenseIssueCount(l.Issues))
	}
	b.WriteString("\n\n")
	if incomplete {
		b.WriteString("**Coverage is incomplete.** Review the available evidence in Hibou.\n\n")
	}
	if scope.inventoryMismatch && scope.comparison != nil {
		b.WriteString("Dependency changes include only inventory sources available on both commits. Dependency fixes are withheld.\n\n")
	} else if scope.inventoryMismatch {
		b.WriteString("Inventory sources differ or could not be verified. Dependency change totals and fixes are withheld.\n\n")
	}
	if scope.unverifiedBase && len(d.Resolved) > 0 {
		b.WriteString("The build base could not be verified against the target head. Fixes are withheld.\n\n")
	}
	if table != "" {
		b.WriteString(table + "\n")
	}
	if g.LicenseSummary != nil && len(g.LicenseSummary.PreExistingContaminations) > 0 {
		items := make([]string, 0, len(g.LicenseSummary.PreExistingContaminations))
		for _, p := range g.LicenseSummary.PreExistingContaminations {
			dist := strings.TrimSpace(p.Distribution)
			if dist != "" {
				items = append(items, fmt.Sprintf("%s (%s · %d contaminated)", reportCode(p.ProductID), reportText(dist), p.Count))
			} else {
				items = append(items, fmt.Sprintf("%s (%d contaminated)", reportCode(p.ProductID), p.Count))
			}
		}
		fmt.Fprintf(&b, "> **Pre-existing license contamination on default branch** (not introduced by this PR): %s.\n\n", strings.Join(items, ", "))
	}
	if chips := severityChips(d.New); chips != "" {
		b.WriteString("**New by severity** · " + chips + "\n\n")
	}
	if catChips := categoryChips(d.New, g.LicenseSummary, scope.hideCategoryFacet); catChips != "" {
		b.WriteString("**New by category** · " + catChips + "\n\n")
	}
	if absent > 0 {
		fmt.Fprintf(&b, "%d baseline findings are no longer reported and cannot be counted as verified fixes.\n\n", absent)
	}
	if n := len(g.Notes); n == 1 {
		b.WriteString("1 policy note available in Hibou.\n\n")
	} else if n > 1 {
		fmt.Fprintf(&b, "%d policy notes available in Hibou.\n\n", n)
	}
	writeCoverageList(&b, "Required checks with coverage on this PR", scope.coverage.Covered)
	if lines := notRecheckedSummary(d.NotRechecked); len(lines) > 0 || scope.missingOnHead > 0 || len(scope.coverage.AdvisoryLabels) > 0 {
		b.WriteString("<details><summary>Scan scope")
		if n := len(d.NotRechecked); n == 1 {
			b.WriteString(" · 1 baseline finding remains open")
		} else if n > 1 {
			fmt.Fprintf(&b, " · %d baseline findings remain open", n)
		}
		b.WriteString("</summary>\n\n")
		writeCoverageList(&b, "Checks awaiting complete evidence", scope.coverage.AdvisoryLabels)
		if scope.missingOnHead == 1 {
			b.WriteString("- One baseline inventory source has no matching result on this PR. Packages seen only there are excluded from the comparison.\n")
		} else if scope.missingOnHead > 1 {
			fmt.Fprintf(&b, "- %d baseline inventory sources have no matching result on this PR. Packages seen only there are excluded from the comparison.\n", scope.missingOnHead)
		}
		for _, line := range lines {
			fmt.Fprintf(&b, "- %s\n", line)
		}
		b.WriteString("\n</details>\n\n")
	}
	remaining := maxActions
	if live {
		remaining--
	}
	if len(malware) > 0 {
		visible := min(len(malware), remaining)
		b.WriteString(malwareAlertMarkdown(malware[:visible]))
		remaining -= visible
		if malwareCount > visible {
			fmt.Fprintf(&b, "%d more malware findings in Hibou.\n\n", malwareCount-visible)
		}
	}
	if live {
		b.WriteString("> **Live credential detected.** Revoke and rotate the affected credential.\n\n")
	}
	rows.writeActions(&b, scope, remaining, g.LicenseSummary)
	b.WriteString(dependencyReport(g, reportCoreBudget-b.Len(), rows, scope))
	b.WriteString(reportFileLinks(scope.blobRoot, status.annotations, reportCoreBudget-b.Len()))
	status.summary = b.String()
}

func writeCoverageList(b *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	const limit = 4
	b.WriteString("**" + label + "** · ")
	for i, item := range items[:min(limit, len(items))] {
		if i > 0 {
			b.WriteString(" · ")
		}
		b.WriteString(reportCode(item))
	}
	if len(items) > limit {
		fmt.Fprintf(b, " · %d more in Hibou", len(items)-limit)
	}
	b.WriteString("\n\n")
}

// categoryChips renders ADR-072 primary category counts without altering the
// ADR-068 verdict icons or domain scorecard rows. License policy and
// Unclassified remain strictly text-only. Secret titles are never surfaced.
func categoryChips(findings []store.Vulnerability, licenses *delta.LicenseSummary, hide bool) string {
	if hide {
		return ""
	}
	hasCategory := false
	counts := make(map[sarif.FindingCategory]int, 6)
	for i := range findings {
		raw := strings.ToLower(strings.TrimSpace(findings[i].Category))
		if raw == "" {
			continue
		}
		hasCategory = true
		var cat sarif.FindingCategory
		switch sarif.FindingCategory(raw) {
		case sarif.CategorySecurity, sarif.CategoryReliability, sarif.CategoryPerformance,
			sarif.CategoryMaintainability, sarif.CategoryLicensing, sarif.CategoryUnclassified:
			cat = sarif.FindingCategory(raw)
		default:
			cat = sarif.CategoryUnclassified
		}
		counts[cat]++
	}
	if !hasCategory {
		return ""
	}
	if licenses != nil && licenses.Evaluated && licenses.DeltaScoped && licenses.Issues > 0 && counts[sarif.CategoryLicensing] == 0 {
		counts[sarif.CategoryLicensing] = licenses.Issues
	}
	order := []sarif.FindingCategory{
		sarif.CategorySecurity,
		sarif.CategoryReliability,
		sarif.CategoryPerformance,
		sarif.CategoryMaintainability,
		sarif.CategoryLicensing,
		sarif.CategoryUnclassified,
	}
	parts := make([]string, 0, len(order))
	for _, cat := range order {
		if n := counts[cat]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", sarif.CategoryLabel(cat, true), n))
		}
	}
	return strings.Join(parts, " · ")
}

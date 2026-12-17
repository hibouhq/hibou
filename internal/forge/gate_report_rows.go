package forge

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/store"
)

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

func valueOrZero[T any](p *T) (v T) {
	if p != nil {
		return *p
	}
	return v
}

func compareFinding(a, b *store.Vulnerability) int {
	return cmp.Or(
		cmp.Compare(severityRank(string(a.Severity)), severityRank(string(b.Severity))),
		cmp.Compare(findingDomain(a), findingDomain(b)),
		cmp.Compare(valueOrZero(a.FilePath), valueOrZero(b.FilePath)),
		cmp.Compare(valueOrZero(a.StartLine), valueOrZero(b.StartLine)),
		cmp.Compare(valueOrZero(a.EndLine), valueOrZero(b.EndLine)),
		cmp.Compare(valueOrZero(a.ComponentPurl), valueOrZero(b.ComponentPurl)),
		cmp.Compare(a.PrimaryIdentifierValue, b.PrimaryIdentifierValue),
		cmp.Compare(a.Fingerprint, b.Fingerprint),
		cmp.Compare(valueOrZero(a.ComponentName), valueOrZero(b.ComponentName)),
		cmp.Compare(valueOrZero(a.ComponentVersion), valueOrZero(b.ComponentVersion)),
		cmp.Compare(a.Title, b.Title), cmp.Compare(a.Severity, b.Severity))
}

// Select the display prefix before formatting. Paths are machine fields and
// must stay intact. Never use free-form secret titles as annotation text.
func gateAnnotations(d *delta.DeltaResult) []CheckRunAnnotation {
	if d == nil {
		return nil
	}
	var rows []*store.Vulnerability
	for i := range d.New {
		f := &d.New[i]
		if strings.TrimSpace(valueOrZero(f.FilePath)) == "" || valueOrZero(f.StartLine) < 1 {
			continue
		}
		rows = keepBest(rows, f, maxCheckRunAnnotations, compareFinding)
	}
	out := make([]CheckRunAnnotation, 0, len(rows))
	for _, f := range rows {
		start := int(*f.StartLine)
		severity := strings.ToLower(string(f.Severity))
		if severityRank(severity) == 5 {
			severity = "unknown"
		}
		message := strings.TrimSpace(f.Title)
		if findingDomain(f) == secretDomain || message == "" || strings.ContainsAny(message, "<>\r\n") || strings.Contains(message, "://") {
			message = "Review this finding in Hibou."
		}
		out = append(out, CheckRunAnnotation{
			Path:      strings.TrimPrefix(strings.TrimSpace(*f.FilePath), "./"),
			StartLine: start,
			EndLine:   max(start, int(valueOrZero(f.EndLine))),
			Level:     annotationLevel(severity),
			Title:     "hibou: new " + severity + " finding",
			Message:   truncate(neutralizeBotTriggers(reportText(message)), 140),
		})
	}
	return out
}

func topMalware(d *delta.DeltaResult) ([]*store.Vulnerability, int) {
	total := 0
	var rows []*store.Vulnerability
	for i := range d.New {
		f := &d.New[i]
		if strings.EqualFold(strings.TrimSpace(f.Type), "malware") {
			total++
			rows = keepBest(rows, f, maxActions, compareFinding)
		}
	}
	return rows, total
}

func malwareAlertMarkdown(rows []*store.Vulnerability) string {
	var b strings.Builder
	b.WriteString("> 🚨 **Malware detected in this change. Do not merge.** Remove these packages entirely and rotate exposed credentials.\n\n")
	for _, f := range rows {
		id := f.PrimaryIdentifierValue
		if len(id) > 80 {
			id = ""
		}
		fmt.Fprintf(&b, "- %s · %s\n", reportCode(componentLabel(*f)), advisoryMarkdownLink(id))
	}
	b.WriteString("\n")
	return b.String()
}

// Group existing observations only by exact versioned PURL. A display name
// can refer to multiple ecosystems and versions on the same PR.
type packageObservations struct {
	top   *store.Vulnerability
	count int
}

func packageObservationsByPURL(d *delta.DeltaResult) map[string]packageObservations {
	var groups map[string]packageObservations
	for i := range d.New {
		f := &d.New[i]
		purl := valueOrZero(f.ComponentPurl)
		if purl == "" || findingDomain(f) != dependencyDomain || strings.EqualFold(strings.TrimSpace(f.Type), "malware") {
			continue
		}
		if groups == nil {
			groups = make(map[string]packageObservations, min(len(d.New)-i, 1024))
		}
		group := groups[purl]
		group.count++
		if group.top == nil || compareFinding(f, group.top) < 0 {
			group.top = f
		}
		groups[purl] = group
	}
	return groups
}

type packageRow struct {
	observations  packageObservations
	licenseDenied bool
	change        *delta.DependencyChange
	rank          int
	deprecated    bool
}

func packageDisplay(c *delta.DependencyChange) packageRow {
	row := packageRow{change: c, rank: 3}
	for _, warning := range c.Warnings {
		warning = strings.TrimSpace(warning)
		if len(warning) >= len("deprecated") && strings.EqualFold(warning[:len("deprecated")], "deprecated") {
			row.deprecated = true
			break
		}
	}
	switch {
	case c.Exempt == "" && c.Decision == "deny":
		row.rank = 0
	case c.Exempt == "" && c.Decision == "hold":
		row.rank = 1
	case len(c.Warnings) > 0 || c.Exempt != "":
		row.rank = 2
	}
	return row
}

func (r packageRow) priority() int {
	if r.rank == 0 || r.licenseDenied {
		return refusalPriority
	}
	if r.change.PolicyBreach {
		return holdPriority
	}
	if f := r.observations.top; f != nil {
		switch severityRank(string(f.Severity)) {
		case 0:
			return criticalPriority
		case 1:
			return highPriority
		}
	}
	if r.rank == 1 {
		return advisoryHoldPriority
	}
	if r.rank == 2 || r.observations.top != nil {
		return warningPriority
	}
	return inventoryPriority
}

func comparePackageDetails(x, y packageRow) int {
	a, b := x.change, y.change
	order := cmp.Or(cmp.Compare(x.rank, y.rank), cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.Version, b.Version), cmp.Compare(a.PreviousVersion, b.PreviousVersion), cmp.Compare(a.Purl, b.Purl),
		cmp.Compare(a.Change, b.Change), cmp.Compare(len(a.Warnings), len(b.Warnings)), cmp.Compare(a.Exempt, b.Exempt))
	if order != 0 {
		return order
	}
	if x.deprecated != y.deprecated {
		if x.deprecated {
			return -1
		}
		return 1
	}
	if a.Until == nil && b.Until != nil {
		return -1
	}
	if a.Until != nil && b.Until == nil {
		return 1
	}
	return valueOrZero(a.Until).UTC().Compare(valueOrZero(b.Until).UTC())
}

func packageLine(r packageRow, mismatch bool, root string, licenses *delta.LicenseSummary) string {
	c := r.change
	version := c.Version
	if !mismatch && c.Change == delta.DependencyUpdated && c.PreviousVersion != "" {
		version = c.PreviousVersion + " → " + version
	}
	icon := [...]string{"🚫", "⏳", "⚠️", "•"}[r.rank]
	if r.licenseDenied {
		icon = "🚫"
	} else if f := r.observations.top; f != nil && r.rank != 0 {
		switch severityRank(string(f.Severity)) {
		case 0:
			icon = "🔴"
		case 1:
			icon = "🟠"
		default:
			if r.rank == 3 {
				icon = "⚠️"
			}
		}
	}
	kind := "added"
	if c.Change == delta.DependencyUpdated {
		kind = "updated"
	}
	line := fmt.Sprintf("- %s %s %s", icon, reportCode(c.Name), reportCode(version))
	if !mismatch {
		line += " (" + kind + ")"
	}
	switch {
	case c.Exempt != "":
		line += " · policy exception applied"
	case r.rank == 0:
		line += " · refused by policy"
	case r.rank == 1:
		line += " · in cooldown"
		if c.Until != nil {
			line += " until " + c.Until.UTC().Format("2006-01-02 15:04 UTC")
		}
	}
	if r.licenseDenied {
		line += " · review license"
		if id, ok := licenses.LicenseExample(c.Purl, c.Version); ok {
			if id == "" {
				line += " (missing license metadata)"
			} else {
				line += " " + reportCode(id)
			}
		}
	}
	if tr, ok := licenses.RelicenseFor(c.Purl, c.Version); ok && tr.From != "" && tr.To != "" {
		line += " · license changed " + reportCode(tr.From+" → "+tr.To)
	}
	if r.deprecated {
		line += " · ⚠ deprecated upstream"
	} else if len(c.Warnings) > 0 {
		line += " · package warning"
	}
	if f := r.observations.top; f != nil {
		if id := strings.TrimSpace(f.PrimaryIdentifierValue); id != "" && len(id) <= 80 {
			line += " · " + advisoryMarkdownLink(id)
		} else {
			line += " · reported finding"
		}
		if r.observations.count > 1 {
			line += fmt.Sprintf(" + %d more", r.observations.count-1)
		}
		if loc := reportLocation(root, valueOrZero(f.FilePath), int(valueOrZero(f.StartLine))); loc != "" {
			line += " · " + loc
		}
	}
	return line + "\n"
}

func selectReportRows(g *delta.GateResult, scope reportScope, malware bool) reportRows {
	var rows reportRows
	for i, reason := range g.Reasons {
		if g.PackageReason(i) || malware && isMalwareReason(reason) {
			continue
		}
		rows.add(reportAction{reason: reason})
	}
	deps := g.Dependencies
	if deps == nil || scope.comparison == nil && (!deps.Evaluated || deps.Added+deps.Updated == 0) {
		return rows
	}

	var policyRows map[string]bool
	if scope.comparison != nil {
		policyRows = make(map[string]bool)
	}
	for i := range deps.Changes {
		c := &deps.Changes[i]
		if c.Change == delta.DependencyRemoved {
			continue
		}
		r := packageDisplay(c)
		r.observations = scope.packages[c.Purl]
		r.licenseDenied = g.LicenseSummary.Denied(c.Purl, c.Version)
		if r.rank < 3 || r.licenseDenied || (r.observations.top != nil && scope.comparison == nil) {
			if policyRows != nil {
				policyRows[c.Purl] = true
			}
			rows.add(reportAction{pkg: r})
		} else if !scope.inventoryMismatch && scope.comparison == nil {
			rows.total++
			rows.inventory = keepBest(rows.inventory, r, 30, comparePackageDetails)
		}
	}
	// Keep the gate's actionable decisions even outside the common subset.
	// Only the matched projection can supply version transitions here.
	if projection := scope.comparison; projection != nil {
		for i := range projection.Changes {
			c := &projection.Changes[i]
			if c.Change == delta.DependencyRemoved || policyRows[c.Purl] {
				continue
			}
			r := packageDisplay(c)
			r.observations = scope.packages[c.Purl]
			r.licenseDenied = g.LicenseSummary.Denied(c.Purl, c.Version)
			if r.observations.top != nil || r.licenseDenied {
				rows.add(reportAction{pkg: r})
				continue
			}
			rows.total++
			rows.inventory = keepBest(rows.inventory, r, 30, comparePackageDetails)
		}
	}
	return rows
}

func dependencyReport(g *delta.GateResult, budget int, rows reportRows, scope reportScope) string {
	if g == nil || g.Dependencies == nil {
		return ""
	}
	deps := g.Dependencies
	var b strings.Builder
	if scope.comparison != nil && !deps.Evaluated {
		b.WriteString("Package policy was not evaluated.\n\n")
	} else if deps.Note != "" {
		fmt.Fprintf(&b, "**Dependencies:** %s\n\n", reportCode(deps.Note))
	}
	if c := scope.comparison; c != nil && c.Added+c.Updated+c.Removed > 0 {
		fmt.Fprintf(&b, "**Dependencies (matched sources):** %d added, %d updated, %d removed\n\n", c.Added, c.Updated, c.Removed)
	} else if deps.Evaluated && !scope.inventoryMismatch && deps.Added+deps.Updated+deps.Removed > 0 {
		fmt.Fprintf(&b, "**Dependencies:** %d added, %d updated, %d removed", deps.Added, deps.Updated, deps.Removed)
		if deps.Holds+deps.Denies > 0 {
			fmt.Fprintf(&b, " · %d in cooldown, %d refused", deps.Holds, deps.Denies)
		}
		b.WriteString("\n\n")
	}
	if len(deps.InstallGaps) > 0 {
		fmt.Fprintf(&b, "**Install-time cooldown** · %d gaps to review in Hibou.\n\n", len(deps.InstallGaps))
	}
	if scope.comparison == nil && (!deps.Evaluated || deps.Added+deps.Updated == 0) {
		return b.String()
	}
	if deps.Holds > 0 {
		b.WriteString("\nA cooldown ends on its own. Hibou re-evaluates the check when it expires.\n")
	}
	if total := rows.total; total > 0 {
		noun := "changes"
		if total == 1 {
			noun = "change"
		}
		fmt.Fprintf(&b, "\n<details><summary>%d other dependency %s</summary>\n\n", total, noun)
		shown := 0
		for _, row := range rows.inventory {
			line := packageLine(row, false, scope.blobRoot, g.LicenseSummary)
			if b.Len()+len(line)+128 > budget {
				break
			}
			b.WriteString(line)
			shown++
		}
		if total > shown {
			fmt.Fprintf(&b, "- %d more packages in Hibou\n", total-shown)
		}
		b.WriteString("\n</details>\n")
	}
	return b.String()
}

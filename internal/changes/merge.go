package changes

import (
	"sort"
	"strings"
)

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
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

func domainOrder(category string) int {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "secret", "secrets":
		return 0
	case "sast", "code":
		return 1
	case "iac":
		return 2
	case "dependency", "dependencies":
		return 3
	case "license", "licenses":
		return 4
	default:
		return 5
	}
}

// SortFindings sorts ChangeFinding slices using the canonical ADR-069 §6.A / ADR-068 §6.3 order.
func SortFindings(list []ChangeFinding) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Blocking != b.Blocking {
			return a.Blocking
		}
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			return ra < rb
		}
		if da, db := domainOrder(a.Category), domainOrder(b.Category); da != db {
			return da < db
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Range.Start.Line != b.Range.Start.Line {
			return a.Range.Start.Line < b.Range.Start.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Fingerprint < b.Fingerprint
	})
}

func normalizeSlash(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	return strings.TrimPrefix(p, "./")
}

func matchServerFinding(cf ChangeFinding, sf ServerFinding) bool {
	if cf.Fingerprint != "" && sf.Fingerprint != "" && cf.Fingerprint == sf.Fingerprint {
		return true
	}
	if cf.MatchBasedID != "" && sf.Fingerprint != "" && cf.MatchBasedID == sf.Fingerprint {
		return true
	}
	ruleA := cf.RuleID
	if ruleA == "" {
		ruleA = cf.Rule
	}
	if ruleA == "" || sf.RuleID == "" || !strings.EqualFold(ruleA, sf.RuleID) {
		return false
	}
	pathA := normalizeSlash(cf.Path)
	pathB := normalizeSlash(sf.Path)
	if !strings.EqualFold(pathA, pathB) {
		return false
	}
	lineA := cf.Range.Start.Line
	if cf.Delta == "fixed" && cf.BaselineRange != nil {
		lineA = cf.BaselineRange.Start.Line
	}
	diff := lineA - sf.Range.Start.Line
	return diff >= -3 && diff <= 3
}

func enrichItemInPlace(cf *ChangeFinding, sf ServerFinding) {
	cf.Origin = "merged"
	cf.Provenance = "merged"
	if sf.Fingerprint != "" {
		cf.Fingerprint = sf.Fingerprint
	}
	if sf.WebURL != "" {
		cf.WebURL = sf.WebURL
	}
	if len(cf.CWEs) == 0 && len(sf.CWEs) > 0 {
		cf.CWEs = sf.CWEs
	}
	if sf.CVSS != nil {
		cf.CVSS = sf.CVSS
		cf.CVSSVersion = sf.CVSSVersion
	}
	if sf.EPSS != nil {
		cf.EPSS = sf.EPSS
		cf.EPSSPercentile = sf.EPSSPercentile
	}
	cf.KEV = cf.KEV || sf.KEV
	cf.Accepted = sf.Accepted
	if sf.Status == "suppressed" {
		cf.Status = "suppressed"
	}
}

// EnrichWithServerFindings merges Connected Mode server snapshot findings into a
// local `ChangesResult` in place (ADR-069 §3.B):
//   - Masks `accepted` / `suppressed` server-triaged findings out of `Added`.
//   - Enriches matching Fouine findings in place (`origin: "merged"`).
//   - Surfaces edited non-Fouine third-party server findings and `history: true`
//     secrets under `Unverified` (never `Fixed`, strictly honoring ADR-034).
func EnrichWithServerFindings(res *ChangesResult, opts ServerEnrichOptions) {
	if res == nil {
		return
	}
	matchedServer := make([]bool, len(opts.ServerFindings))

	keptAdded := make([]ChangeFinding, 0, len(res.Added))
	for _, cf := range res.Added {
		suppressedByTriage := false
		for idx, sf := range opts.ServerFindings {
			if matchServerFinding(cf, sf) {
				matchedServer[idx] = true
				enrichItemInPlace(&cf, sf)
				if (sf.Accepted || sf.Status == "suppressed") && !opts.ShowSuppressed {
					suppressedByTriage = true
				}
				break
			}
		}
		if !suppressedByTriage {
			keptAdded = append(keptAdded, cf)
		}
	}
	res.Added = keptAdded

	for i := range res.Fixed {
		for idx, sf := range opts.ServerFindings {
			if matchServerFinding(res.Fixed[i], sf) {
				matchedServer[idx] = true
				enrichItemInPlace(&res.Fixed[i], sf)
				break
			}
		}
	}

	// Non-Fouine edited findings & git-history secrets become `unverified`.
	for idx, sf := range opts.ServerFindings {
		if matchedServer[idx] || sf.Status == "resolved" {
			continue
		}
		if (sf.Accepted || sf.Status == "suppressed") && !opts.ShowSuppressed {
			continue
		}
		normPath := normalizeSlash(sf.Path)
		if len(opts.ChangedPaths) > 0 && !opts.ChangedPaths[normPath] {
			continue
		}
		if !sf.HistoryOnly && !sf.EditedInScope {
			continue
		}
		cat := strings.ToLower(sf.Type)
		if cat == "" {
			cat = "sast"
		}
		reason := "code_changed_unverified"
		if sf.HistoryOnly {
			reason = "git_history_secret"
		}
		blocking := sf.HistoryOnly || strings.EqualFold(sf.Severity, "critical") || strings.EqualFold(sf.Severity, "high")
		res.Unverified = append(res.Unverified, ChangeFinding{
			Fingerprint:    sf.Fingerprint,
			Root:           opts.Root,
			Title:          sf.Title,
			Severity:       sf.Severity,
			Status:         sf.Status,
			Accepted:       sf.Accepted,
			Type:           sf.Type,
			Category:       cat,
			Origin:         "server",
			Provenance:     "server",
			Rule:           sf.RuleID,
			RuleID:         sf.RuleID,
			Scanner:        sf.Scanner,
			Path:           normPath,
			URI:            sf.URI,
			Range:          sf.Range,
			Edited:         sf.EditedInScope,
			KEV:            sf.KEV,
			Presence:       sf.Presence,
			History:        sf.HistoryOnly,
			Commit:         sf.Commit,
			CWEs:           sf.CWEs,
			CVSS:           sf.CVSS,
			CVSSVersion:    sf.CVSSVersion,
			EPSS:           sf.EPSS,
			EPSSPercentile: sf.EPSSPercentile,
			WebURL:         sf.WebURL,
			Delta:          "unverified",
			Confidence:     "unverified",
			Reason:         reason,
			Blocking:       blocking,
		})
	}

	SortFindings(res.Added)
	SortFindings(res.Fixed)
	SortFindings(res.Unverified)
	RecomputeDomains(res)
}

// RecomputeDomains updates `res.Domains` counts and states while preserving `not_evaluated`
// for domains that did not run (such as Phase 2 dependencies/licenses when no manifest changed).
func RecomputeDomains(res *ChangesResult) {
	if res == nil {
		return
	}
	byCat := map[string]string{
		"code":         "sast",
		"iac":          "iac",
		"secrets":      "secret",
		"dependencies": "dependency",
		"licenses":     "license",
	}
	existing := map[string]DomainSummary{}
	for _, d := range res.Domains {
		existing[d.Domain] = d
	}

	order := []string{"code", "iac", "secrets", "dependencies", "licenses"}
	out := make([]DomainSummary, 0, len(order))
	for _, dom := range order {
		cat := byCat[dom]
		prev, hasPrev := existing[dom]
		var added, fixed, unverified int
		for _, f := range res.Added {
			if matchCategory(f.Category, f.Type, cat) {
				added++
			}
		}
		for _, f := range res.Fixed {
			if matchCategory(f.Category, f.Type, cat) {
				fixed++
			}
		}
		for _, f := range res.Unverified {
			if matchCategory(f.Category, f.Type, cat) {
				unverified++
			}
		}
		state := "clean"
		note := ""
		if hasPrev {
			note = prev.Note
			if prev.State == "not_evaluated" && added == 0 && fixed == 0 && unverified == 0 {
				state = "not_evaluated"
			}
		}
		if state != "not_evaluated" {
			switch {
			case res.Stale:
				state = "stale"
			case added > 0:
				state = "added"
			case fixed > 0:
				state = "fixed"
			case unverified > 0:
				state = "unverified"
			default:
				state = "clean"
			}
		}
		out = append(out, DomainSummary{
			Domain: dom,
			State:  state,
			Added:  added,
			Fixed:  fixed,
			Note:   note,
		})
	}
	res.Domains = out
}

func matchCategory(cat, typ, want string) bool {
	c := strings.ToLower(strings.TrimSpace(cat))
	if c == "" {
		c = strings.ToLower(strings.TrimSpace(typ))
	}
	if want == "sast" {
		return c == "sast" || c == "code"
	}
	return c == want
}

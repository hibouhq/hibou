package changes

import (
	"fmt"
	"strings"
)

// MatchesFailOn reports whether any `+ Added` finding matches the `--fail-on` threshold.
func MatchesFailOn(res ChangesResult, failOn string) bool {
	target := strings.ToLower(strings.TrimSpace(failOn))
	if target == "" {
		return false
	}
	for _, f := range res.Added {
		cat := strings.ToLower(f.Category)
		if cat == "" {
			cat = strings.ToLower(f.Type)
		}
		sev := strings.ToLower(f.Severity)
		switch target {
		case "any":
			return true
		case "secret", "secrets":
			if cat == "secret" {
				return true
			}
		case "critical":
			if sev == "critical" {
				return true
			}
		case "high":
			if sev == "critical" || sev == "high" {
				return true
			}
		case "medium":
			if sev == "critical" || sev == "high" || sev == "medium" {
				return true
			}
		}
	}
	return false
}

// FormatText renders a compact terminal summary of ChangesResult.
func FormatText(res ChangesResult) string {
	if res.Error != "" {
		return fmt.Sprintf("hibou diff error: %s\n", res.Error)
	}
	base := res.BaseRef
	if res.BaseCommit != "" {
		n := min(7, len(res.BaseCommit))
		base = res.BaseCommit[:n]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "hibou diff (%s, base %s · %d file(s) changed)\n", res.Scope, base, res.ChangedFiles)
	if res.Scope == "staged" && res.ChangedFiles == 0 && res.UnstagedFiles > 0 {
		fmt.Fprintf(&b, "Nothing staged yet (%d unstaged file(s)).\n", res.UnstagedFiles)
		return b.String()
	}
	if res.ConfigModified {
		b.WriteString("! Policy or scanner config modified — PR gate enforces target-branch config.\n")
	}
	if res.Truncated {
		b.WriteString("! Large diff truncated (pass --all-files to check every changed file).\n")
	}
	fmt.Fprintf(&b, "+%d added · ✓%d fixed · ~%d unverified\n", len(res.Added), len(res.Fixed), len(res.Unverified))

	if len(res.Added) > 0 {
		b.WriteString("\nAdded:\n")
		for _, f := range res.Added {
			fmt.Fprintf(&b, "  + [%s] %s (%s) %s:%d — %s\n", f.Severity, f.RuleID, f.Category, f.Path, f.Range.Start.Line+1, f.Title)
		}
	}
	if len(res.Fixed) > 0 {
		b.WriteString("\nFixed:\n")
		for _, f := range res.Fixed {
			resTag := f.Resolution
			if resTag == "" {
				resTag = "removed"
			}
			fmt.Fprintf(&b, "  ✓ [%s] %s (%s) %s:%d [%s]\n", f.Severity, f.RuleID, f.Category, f.Path, f.Range.Start.Line+1, resTag)
		}
	}
	if len(res.Unverified) > 0 {
		b.WriteString("\nUnverified:\n")
		for _, f := range res.Unverified {
			why := f.Reason
			if why == "" {
				why = "unverified"
			}
			fmt.Fprintf(&b, "  ~ [%s] %s %s:%d (%s)\n", f.Severity, f.RuleID, f.Path, f.Range.Start.Line+1, why)
		}
	}
	return b.String()
}

// FormatMarkdown renders a portable CommonMark + GFM scorecard matching ADR-068.
func FormatMarkdown(res ChangesResult) string {
	var b strings.Builder
	switch {
	case res.Error != "":
		fmt.Fprintf(&b, "### ⚠️ Hibou · Local diff unavailable\n\n%s\n", res.Error)
		return b.String()
	case res.Scope == "staged" && res.ChangedFiles == 0 && res.UnstagedFiles > 0:
		fmt.Fprintf(&b, "### ℹ️ Hibou · Nothing staged yet\n\n0 staged files (%d unstaged file(s) in working tree).\n", res.UnstagedFiles)
		return b.String()
	case len(res.Added) == 0:
		fmt.Fprintf(&b, "### ✅ Hibou · Local %s diff clean\n\n0 new issues across %d changed file(s)", res.Scope, res.ChangedFiles)
		if len(res.Fixed) > 0 {
			fmt.Fprintf(&b, " · **%d fixed**", len(res.Fixed))
		}
		b.WriteString(".\n")
	default:
		fmt.Fprintf(&b, "### ⚠️ Hibou · %d new issue(s) in %s diff\n\n", len(res.Added), res.Scope)
	}

	if res.ConfigModified {
		b.WriteString("\n> 🛡️ **Policy or scanner config modified**: target-branch policy applies on PR evaluation.\n")
	}

	b.WriteString("\n| Check | Status | Added | Fixed | Notes |\n| :--- | :--- | :---: | :---: | :--- |\n")
	labels := map[string]string{
		"code":         "**Code**",
		"iac":          "**IaC**",
		"secrets":      "**Secrets**",
		"dependencies": "**Dependencies**",
		"licenses":     "**Licenses**",
	}
	for _, d := range res.Domains {
		lbl := labels[d.Domain]
		if lbl == "" {
			lbl = d.Domain
		}
		note := d.Note
		if note == "" {
			note = "—"
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %s |\n", lbl, d.State, d.Added, d.Fixed, note)
	}

	if len(res.Added) > 0 {
		b.WriteString("\n#### + Added\n\n")
		for _, f := range res.Added {
			fmt.Fprintf(&b, "- `[%s]` **%s** (`%s`) at `%s:%d`\n", f.Severity, f.Title, f.RuleID, f.Path, f.Range.Start.Line+1)
		}
	}
	if len(res.Fixed) > 0 {
		b.WriteString("\n#### ✓ Fixed\n\n")
		for _, f := range res.Fixed {
			fmt.Fprintf(&b, "- `%s` at `%s:%d`\n", f.RuleID, f.Path, f.Range.Start.Line+1)
		}
	}
	if len(res.Unverified) > 0 {
		b.WriteString("\n#### ~ Unverified\n\n")
		for _, f := range res.Unverified {
			fmt.Fprintf(&b, "- `%s` at `%s:%d` *(%s)*\n", f.RuleID, f.Path, f.Range.Start.Line+1, f.Reason)
		}
	}
	return b.String()
}

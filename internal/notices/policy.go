package notices

import (
	"regexp"
	"sort"
	"strings"

	"github.com/hibouhq/hibou/internal/license"
)

// PolicyInput configures ADR-067 product-level anti-contamination evaluation
// during notice generation.
type PolicyInput struct {
	ProductID                string
	Profile                  license.DistributionProfile
	ProjectLicense           string
	OrgPolicy                *license.Policy
	AllowContaminatedPreview bool
}

// Contamination records one shipped dependency whose license conflicts with or
// requires review under the product's distribution profile.
type Contamination struct {
	Purl     string                      `json:"purl"`
	Name     string                      `json:"name"`
	Version  string                      `json:"version"`
	Module   string                      `json:"module,omitempty"`
	License  string                      `json:"license"`
	Category license.Category            `json:"category"`
	Profile  license.DistributionProfile `json:"profile"`
	Outcome  license.ProfileOutcome      `json:"outcome"`
	Reason   string                      `json:"reason"`
}

var (
	ansiCSIPattern = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	ansiOSCPattern = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
)

// SanitizeDiagnostic removes ANSI terminal escape sequences, C0/C1 control
// characters, and Unicode Bidi overrides from untrusted attribution and
// diagnostic strings before terminal or document output.
func SanitizeDiagnostic(s string) string {
	if s == "" {
		return ""
	}
	cleaned := ansiOSCPattern.ReplaceAllString(s, "")
	cleaned = ansiCSIPattern.ReplaceAllString(cleaned, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch {
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			continue
		case r == '\u061C' || r == '\u200E' || r == '\u200F' || (r >= '\u202A' && r <= '\u202E') || (r >= '\u2066' && r <= '\u2069'):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func evaluateContaminations(doc *Document, policy *PolicyInput) []Contamination {
	if doc == nil || policy == nil || policy.Profile == "" {
		return nil
	}
	var out []Contamination
	for _, entry := range doc.Entries {
		chosen := strings.TrimSpace(entry.Chosen)
		if entry.Source == SourceOverride && license.IsCommercialLicenseID(chosen) {
			if license.CommercialAllowedByOrgPolicy(policy.OrgPolicy, chosen) {
				continue
			}
			out = append(out, Contamination{
				Purl:     SanitizeDiagnostic(entry.Purl),
				Name:     SanitizeDiagnostic(entry.Name),
				Version:  SanitizeDiagnostic(entry.Version),
				Module:   SanitizeDiagnostic(entry.Module),
				License:  SanitizeDiagnostic(chosen),
				Category: license.CategoryUnknown,
				Profile:  policy.Profile,
				Outcome:  license.OutcomeDeny,
				Reason:   "denied by organization license policy",
			})
			continue
		}
		effective := strings.TrimSpace(entry.License)
		if entry.ChoiceReason == "override" || effective == "" {
			effective = chosen
		}
		// Unresolved missing evidence ("NOASSERTION") is already tracked and
		// blocked in strict mode as an attribution gap (GapUnknown / GapNotFound),
		// keeping --draft previews of incomplete inventories working.
		if effective == "" || effective == "NOASSERTION" {
			continue
		}
		licenses := []string{effective}
		decision := license.EvaluateProfile(policy.Profile, license.ProfileEvalOptions{
			ProjectLicense: policy.ProjectLicense,
			OrgPolicy:      policy.OrgPolicy,
		}, license.ComponentLicenseInput{
			Purl:          entry.Purl,
			Licenses:      licenses,
			BrowserBundle: entry.BrowserBundle || looksLikeBrowserBundle(entry.Component),
			Linkage:       entry.Linkage,
		})
		if decision.Outcome == license.OutcomeAllow {
			continue
		}
		licLabel := decision.License
		if licLabel == "" {
			licLabel = effective
		}
		if licLabel == "" {
			licLabel = "NOASSERTION"
		}
		out = append(out, Contamination{
			Purl:     SanitizeDiagnostic(entry.Purl),
			Name:     SanitizeDiagnostic(entry.Name),
			Version:  SanitizeDiagnostic(entry.Version),
			Module:   SanitizeDiagnostic(entry.Module),
			License:  SanitizeDiagnostic(licLabel),
			Category: decision.Category,
			Profile:  policy.Profile,
			Outcome:  decision.Outcome,
			Reason:   SanitizeDiagnostic(decision.Reason),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Purl != out[j].Purl {
			return out[i].Purl < out[j].Purl
		}
		if out[i].License != out[j].License {
			return out[i].License < out[j].License
		}
		return out[i].Reason < out[j].Reason
	})
	return out
}

func looksLikeBrowserBundle(c Component) bool {
	if !strings.EqualFold(strings.TrimSpace(c.Ecosystem), "npm") {
		return false
	}
	mod := strings.ToLower(strings.TrimSpace(c.Module))
	for _, hint := range []string{"site", "web", "frontend", "ui", "client", "browser", "app"} {
		if mod == hint || strings.HasPrefix(mod, hint+"/") || strings.Contains(mod, "/"+hint) {
			return true
		}
	}
	return false
}

// ContaminationBlockingLine formats one deterministic diagnostic line for a
// license contamination blocker.
func ContaminationBlockingLine(c Contamination) string {
	label := strings.TrimSpace(c.Name + " " + c.Version)
	if label == "" {
		label = c.Purl
	}
	return SanitizeDiagnostic(label + " (" + c.Purl + "): contamination: " + c.Reason)
}

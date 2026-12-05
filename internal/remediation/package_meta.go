package remediation

import (
	"slices"
	"strings"

	"deps.dev/util/semver"

	"github.com/hibouhq/hibou/internal/advisorydb"
)

// PackageAdvisory summarizes one active advisory on a remediation unit or direct package.
type PackageAdvisory struct {
	ID            string   `json:"id"`
	Title         string   `json:"title,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	CVSSScore     *float64 `json:"cvss_score,omitempty"`
	IsMalware     bool     `json:"is_malware,omitempty"`
	FixedVersions []string `json:"fixed_versions,omitempty"`
	Via           string   `json:"via,omitempty"`
}

func severityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM", "MODERATE":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func sortPackageAdvisories(list []PackageAdvisory) {
	slices.SortFunc(list, func(a, b PackageAdvisory) int {
		if a.IsMalware != b.IsMalware {
			if a.IsMalware {
				return -1
			}
			return 1
		}
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			if ra > rb {
				return -1
			}
			return 1
		}
		var sa, sb float64
		if a.CVSSScore != nil {
			sa = *a.CVSSScore
		}
		if b.CVSSScore != nil {
			sb = *b.CVSSScore
		}
		if sa != sb {
			if sa > sb {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		return strings.Compare(a.Via, b.Via)
	})
}

func rangeMatchesPackage(r advisorydb.Range, manager, pkgName string) bool {
	if r.Release != "" {
		return false
	}
	if manager != "" && r.Ecosystem != "" {
		switch strings.ToLower(strings.TrimSpace(manager)) {
		case "npm":
			if !strings.EqualFold(r.Ecosystem, "npm") {
				return false
			}
		case "maven":
			if !strings.EqualFold(r.Ecosystem, "maven") {
				return false
			}
		case "python", "pypi":
			if !strings.EqualFold(r.Ecosystem, "pypi") {
				return false
			}
		}
	}
	if pkgName != "" && r.Package != "" {
		if strings.EqualFold(manager, "python") || strings.EqualFold(manager, "pypi") {
			return normalizePyPIName(r.Package) == normalizePyPIName(pkgName)
		}
		return r.Package == pkgName
	}
	return true
}

func packageAdvisoriesFromMatch(entry AdvisoryMatch, selected []string, via, manager, pkgName string) []PackageAdvisory {
	seen := map[string]bool{}
	var out []PackageAdvisory
	for _, a := range entry.Advisories {
		if !a.active() {
			continue
		}
		if len(selected) > 0 && !slices.Contains(selected, a.CanonicalID) {
			continue
		}
		if seen[a.CanonicalID] {
			continue
		}
		seen[a.CanonicalID] = true
		var fixed []string
		fixedSeen := map[string]bool{}
		for _, v := range a.FixedVersions {
			v = strings.TrimSpace(v)
			if v != "" && !fixedSeen[v] {
				fixedSeen[v] = true
				fixed = append(fixed, v)
			}
		}
		for _, r := range a.Ranges {
			if !rangeMatchesPackage(r, manager, pkgName) {
				continue
			}
			v := strings.TrimSpace(r.Fixed)
			if v != "" && !fixedSeen[v] {
				fixedSeen[v] = true
				fixed = append(fixed, v)
			}
		}
		out = append(out, PackageAdvisory{
			ID:            a.CanonicalID,
			Title:         a.Title,
			Severity:      a.Severity,
			CVSSScore:     a.CVSSScore,
			IsMalware:     a.IsMalware,
			FixedVersions: fixed,
			Via:           via,
		})
	}
	sortPackageAdvisories(out)
	return out
}

func advisoryCoversVersion(a MatchedAdvisory, parsed *semver.Version, sys semver.System, manager, pkgName string) bool {
	if len(a.Ranges) == 0 {
		return false
	}
	for _, r := range a.Ranges {
		if !rangeMatchesPackage(r, manager, pkgName) {
			continue
		}
		introduced := strings.TrimSpace(r.Introduced)
		if introduced != "" && introduced != "0" {
			iv, err := sys.Parse(introduced)
			if err != nil {
				continue
			}
			if parsed.Compare(iv) < 0 {
				continue
			}
		}
		if fixed := strings.TrimSpace(r.Fixed); fixed != "" {
			fv, err := sys.Parse(fixed)
			if err != nil {
				continue
			}
			if parsed.Compare(fv) >= 0 {
				continue
			}
		}
		if last := strings.TrimSpace(r.LastAffected); last != "" {
			lv, err := sys.Parse(last)
			if err != nil {
				continue
			}
			if parsed.Compare(lv) > 0 {
				continue
			}
		}
		return true
	}
	return false
}

func isPrereleaseForManager(manager, raw string, parsed *semver.Version) bool {
	if strings.EqualFold(strings.TrimSpace(manager), "maven") {
		return isMavenPrerelease(raw)
	}
	return parsed != nil && parsed.IsPrerelease()
}

// computeMinSafeVersion returns the lowest non-prerelease version strictly
// above current that satisfies every active selected advisory's fixed bounds
// without falling inside any active advisory range.
func computeMinSafeVersion(manager, pkgName, current string, advisories []MatchedAdvisory, selected []string, sys semver.System) string {
	curParsed, err := sys.Parse(strings.TrimSpace(current))
	if err != nil {
		return ""
	}
	var active []MatchedAdvisory
	for _, a := range advisories {
		if !a.active() {
			continue
		}
		if len(selected) > 0 && !slices.Contains(selected, a.CanonicalID) {
			continue
		}
		active = append(active, a)
	}
	if len(active) == 0 {
		return ""
	}

	var minOverall *semver.Version
	var minOverallStr string
	for _, a := range active {
		var minAdv *semver.Version
		var minAdvStr string
		consider := func(raw string) {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				return
			}
			v, parseErr := sys.Parse(raw)
			if parseErr != nil || isPrereleaseForManager(manager, raw, v) || v.Compare(curParsed) <= 0 {
				return
			}
			if minAdv == nil || v.Compare(minAdv) < 0 {
				minAdv = v
				minAdvStr = raw
			}
		}
		for _, v := range a.FixedVersions {
			consider(v)
		}
		for _, r := range a.Ranges {
			if rangeMatchesPackage(r, manager, pkgName) {
				consider(r.Fixed)
			}
		}
		if minAdv == nil {
			return ""
		}
		if minOverall == nil || minAdv.Compare(minOverall) > 0 {
			minOverall = minAdv
			minOverallStr = minAdvStr
		}
	}
	if minOverall == nil {
		return ""
	}
	for _, a := range active {
		if advisoryCoversVersion(a, minOverall, sys, manager, pkgName) {
			return ""
		}
	}
	return minOverallStr
}

func managerSemverSystem(manager string) (semver.System, bool) {
	switch strings.ToLower(strings.TrimSpace(manager)) {
	case "npm":
		return semver.NPM, true
	case "maven":
		return semver.Maven, true
	case "python", "pypi":
		return semver.PyPI, true
	default:
		return 0, false
	}
}

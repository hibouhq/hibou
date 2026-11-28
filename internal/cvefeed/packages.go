package cvefeed

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/package-url/packageurl-go"

	"github.com/hibouhq/hibou/internal/sbom"
	"github.com/hibouhq/hibou/internal/versioncmp"
)

func collectPackages(entries []affected) ([]AffectedPackage, []string) {
	var packages []AffectedPackage
	var problems []string
	for i, entry := range entries {
		if entry.PackageURL == nil {
			continue
		}
		coordinate := *entry.PackageURL
		purl, err := packageurl.FromString(strings.TrimSpace(coordinate))
		if err == nil {
			err = purl.Normalize()
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("affected[%d] packageURL %q: %v", i, coordinate, err))
			continue
		}
		if purl.Name == "" || strings.Contains(purl.Name, "/") || invalidCoordinate(purl.Namespace) || invalidCoordinate(purl.Name) {
			problems = append(problems, fmt.Sprintf("affected[%d] packageURL %q: invalid package name", i, coordinate))
			continue
		}
		purl.Version = ""
		canonical := purl.String()
		pkg := AffectedPackage{
			Purl:      canonical,
			Ecosystem: sbom.EcosystemFromPURL(canonical),
			Name:      sbom.PackageNameFromPURL(canonical),
		}
		// nodejs is an existing ecosystem alias; its scoped names follow npm.
		if purl.Type == "nodejs" {
			purl.Type = "npm"
			pkg.Name = sbom.PackageNameFromPURL(purl.String())
		}
		if purl.Subpath != "" || len(purl.Qualifiers) != 0 {
			pkg.Error = "unsupported packageURL qualifiers or subpath"
		} else {
			pkg.Ranges, err = packageRanges(entry, pkg.Ecosystem)
			if err != nil {
				pkg.Error = err.Error()
			}
		}
		packages = append(packages, pkg)
	}
	return packages, problems
}

func invalidCoordinate(value string) bool {
	if strings.ContainsAny(value, "\\\x00") || strings.IndexFunc(value, unicode.IsSpace) >= 0 ||
		strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return true
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

func packageRanges(entry affected, ecosystem string) ([]VersionRange, error) {
	if len(entry.Platforms) != 0 || len(entry.Modules) != 0 || len(entry.ProgramFiles) != 0 || len(entry.ProgramRoutines) != 0 {
		return nil, errors.New("unsupported conditional package applicability")
	}
	defaultStatus := strings.ToLower(strings.TrimSpace(entry.DefaultStatus))
	switch defaultStatus {
	case "", "unaffected", "unknown":
	default:
		return nil, fmt.Errorf("unsupported defaultStatus %q", entry.DefaultStatus)
	}
	comparator, ok := versioncmp.Get(ecosystem)
	if !ok {
		return nil, fmt.Errorf("unsupported package ecosystem %q", ecosystem)
	}
	var affectedRanges, unaffectedRanges []VersionRange
	for i, version := range entry.Versions {
		if len(version.Changes) != 0 {
			return nil, fmt.Errorf("versions[%d]: unsupported status changes", i)
		}
		status := strings.ToLower(strings.TrimSpace(version.Status))
		if status != "affected" && status != "unaffected" {
			return nil, fmt.Errorf("versions[%d]: unsupported status %q", i, version.Status)
		}
		r, err := packageRange(version, ecosystem, comparator)
		if err != nil {
			return nil, fmt.Errorf("versions[%d]: %w", i, err)
		}
		if status == "affected" {
			affectedRanges = append(affectedRanges, r)
		} else {
			unaffectedRanges = append(unaffectedRanges, r)
		}
	}
	// Ignoring an unaffected entry that intersects an affected interval would
	// erase an exception. Adjacent fixed entries, however, are unambiguous.
	for _, a := range affectedRanges {
		for _, u := range unaffectedRanges {
			if rangesOverlap(a, u, comparator) {
				return nil, errors.New("unsupported overlapping affected/unaffected status exception")
			}
		}
	}
	if len(affectedRanges) == 0 && defaultStatus != "unaffected" {
		return nil, errors.New("package applicability is not explicitly unaffected and has no affected ranges")
	}
	return affectedRanges, nil
}

func packageRange(version versionEntry, ecosystem string, comparator versioncmp.Comparator) (VersionRange, error) {
	r := VersionRange{
		Introduced:   strings.TrimSpace(version.Version),
		Fixed:        strings.TrimSpace(version.LessThan),
		LastAffected: strings.TrimSpace(version.LessThanOrEqual),
	}
	bounded := r.Fixed != "" || r.LastAffected != ""
	versionType := strings.ToLower(strings.TrimSpace(version.VersionType))
	if (bounded || versionType != "") && !compatibleVersionType(versionType, ecosystem) {
		return VersionRange{}, fmt.Errorf("unsupported versionType %q for ecosystem %q", version.VersionType, ecosystem)
	}
	if r.Fixed != "" && r.LastAffected != "" {
		return VersionRange{}, errors.New("conflicting upper bounds")
	}
	for _, value := range []string{r.Introduced, r.Fixed, r.LastAffected} {
		if value != "" && (isWildcardVersion(value) || strings.Contains(value, "*") || !comparator.Valid(value)) {
			return VersionRange{}, fmt.Errorf("unsupported version %q", value)
		}
	}
	if r.Introduced == "" {
		return VersionRange{}, errors.New("missing introduced version")
	}
	if !bounded {
		r.LastAffected = r.Introduced
	}
	upper := r.LastAffected
	if r.Fixed != "" {
		upper = r.Fixed
	}
	order := comparator.Compare(r.Introduced, upper)
	if order > 0 || (order == 0 && r.Fixed != "") {
		return VersionRange{}, errors.New("empty or reversed version interval")
	}
	return r, nil
}

func compatibleVersionType(versionType, ecosystem string) bool {
	switch versionType {
	case "semver":
		return ecosystem == "npm" || ecosystem == "go" || ecosystem == "cargo"
	case "maven":
		return ecosystem == "maven"
	case "python":
		return ecosystem == "pypi"
	case "rpm":
		return ecosystem == "rpm"
	default:
		return false
	}
}

func rangesOverlap(a, b VersionRange, comparator versioncmp.Comparator) bool {
	endsBefore := func(left, right VersionRange) bool {
		if left.Fixed != "" {
			return comparator.Compare(left.Fixed, right.Introduced) <= 0
		}
		return comparator.Compare(left.LastAffected, right.Introduced) < 0
	}
	return !endsBefore(a, b) && !endsBefore(b, a)
}

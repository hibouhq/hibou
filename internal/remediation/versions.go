package remediation

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"deps.dev/util/semver"
	purl "github.com/package-url/packageurl-go"

	hibouversion "github.com/hibouhq/hibou/internal/version"
)

const maxVersionCandidates = 40

// PackageVersionCandidate describes a candidate version for a direct dependency
// annotated with semver bump distance, remaining vulnerabilities, and policy status.
type PackageVersionCandidate struct {
	Version         string   `json:"version"`
	Bump            string   `json:"bump"` // "current" | "patch" | "minor" | "major"
	Prerelease      bool     `json:"prerelease,omitempty"`
	RemainingVulns  int      `json:"remaining_vulns"`
	IntroducedVulns int      `json:"introduced_vulns,omitempty"`
	RemainingIDs    []string `json:"remaining_ids,omitempty"`
	IntroducedIDs   []string `json:"introduced_ids,omitempty"`
	FixesSelected   bool     `json:"fixes_selected"`
	PolicyDecision  string   `json:"policy_decision"` // "allow" | "hold" | "deny"
	PolicyReason    string   `json:"policy_reason,omitempty"`
	Recommended     bool     `json:"recommended,omitempty"`
	MinimalFix      bool     `json:"minimal_fix,omitempty"`
}

var pyPkgNameRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// PackagePURL builds a canonical PURL for a direct package version in npm, maven, or python.
func PackagePURL(manager, pkgName, version string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(manager)) {
	case "npm":
		pkgName = strings.TrimSpace(pkgName)
		if !validNPMName(pkgName) {
			return "", fmt.Errorf("invalid npm package %q", pkgName)
		}
		ns, name := "", pkgName
		if strings.HasPrefix(name, "@") {
			var ok bool
			ns, name, ok = strings.Cut(name, "/")
			if !ok || ns == "@" || name == "" {
				return "", fmt.Errorf("invalid scoped npm package %q", pkgName)
			}
		}
		if _, err := semver.NPM.Parse(version); err != nil {
			return "", fmt.Errorf("invalid npm version %q for %s", version, pkgName)
		}
		return purl.NewPackageURL(purl.TypeNPM, ns, name, version, nil, "").ToString(), nil
	case "maven":
		return mavenPURL(pkgName, version)
	case "python", "pypi":
		return pythonPURL(pkgName, version)
	default:
		return "", fmt.Errorf("unsupported package manager %q", manager)
	}
}

func validateRegistryBaseURL(raw string, allowLoopbackHTTP bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.Contains(u.Path, "..") {
		return "", errors.New("registry URL must be a clean HTTPS URL")
	}
	isLoopback := u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "localhost"
	if u.Scheme != "https" && (!allowLoopbackHTTP || u.Scheme != "http" || !isLoopback) {
		return "", errors.New("registry URL must be a clean HTTPS URL")
	}
	return u.String(), nil
}

func defaultVersionsHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("registry redirects are forbidden")
		},
	}
}

// ListRegistryVersions fetches published version strings for pkgName from the
// configured npm, Maven, or PyPI registry using Hibou's HTTP client.
func ListRegistryVersions(ctx context.Context, client *http.Client, manager, registryURL, pkgName string) ([]string, error) {
	allowLoopbackHTTP := client != nil
	if client == nil {
		client = defaultVersionsHTTPClient()
	}
	pkgName = strings.TrimSpace(pkgName)
	if pkgName == "" || strings.ContainsAny(pkgName, "\x00\r\n\t ") {
		return nil, errors.New("invalid package name")
	}
	validatedBase, err := validateRegistryBaseURL(registryURL, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}

	var endpoint, accept string
	var maxBytes int64
	switch strings.ToLower(strings.TrimSpace(manager)) {
	case "npm":
		if !validNPMName(pkgName) {
			return nil, fmt.Errorf("invalid npm package %q", pkgName)
		}
		base := validatedBase
		if base == "" {
			base = "https://registry.npmjs.org"
		}
		endpoint = base + "/" + url.PathEscape(pkgName)
		accept = "application/vnd.npm.install-v1+json, application/json"
		maxBytes = 10 << 20
	case "maven":
		group, artifact, ok := strings.Cut(pkgName, ":")
		if !ok || !validMavenIdent(group) || !validMavenIdent(artifact) {
			return nil, fmt.Errorf("invalid Maven coordinate %q", pkgName)
		}
		base := validatedBase
		if base == "" {
			base = "https://repo.maven.apache.org/maven2"
		}
		endpoint = base + "/" + strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/maven-metadata.xml"
		accept = "application/xml, text/xml"
		maxBytes = 5 << 20
	case "python", "pypi":
		if !pyPkgNameRE.MatchString(pkgName) {
			return nil, fmt.Errorf("invalid Python package name %q", pkgName)
		}
		norm := normalizePyPIName(pkgName)
		if norm == "" || strings.ContainsAny(norm, "/\\?#@") {
			return nil, fmt.Errorf("invalid Python package name %q", pkgName)
		}
		base := validatedBase
		if base == "" {
			base = "https://pypi.org/simple"
		}
		endpoint = base + "/" + url.PathEscape(norm) + "/"
		accept = "application/vnd.pypi.simple.v1+json, application/json"
		maxBytes = 10 << 20
	default:
		return nil, fmt.Errorf("unsupported package manager %q", manager)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "hibou/"+hibouversion.Version)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry metadata returned HTTP %d for %s", resp.StatusCode, pkgName)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("registry metadata for %s exceeds size limit", pkgName)
	}

	switch strings.ToLower(strings.TrimSpace(manager)) {
	case "npm":
		var doc struct {
			Versions map[string]json.RawMessage `json:"versions"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("decode npm metadata: %w", err)
		}
		out := make([]string, 0, len(doc.Versions))
		for v := range doc.Versions {
			out = append(out, v)
		}
		return out, nil
	case "maven":
		var doc struct {
			Versioning struct {
				Versions []string `xml:"versions>version"`
			} `xml:"versioning"`
		}
		if err := xml.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("decode maven metadata: %w", err)
		}
		return doc.Versioning.Versions, nil
	case "python", "pypi":
		var doc struct {
			Versions []string `json:"versions"`
			Files    []struct {
				Filename string `json:"filename"`
			} `json:"files"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("decode pypi metadata: %w", err)
		}
		if len(doc.Versions) > 0 {
			return doc.Versions, nil
		}
		seen := map[string]bool{}
		var out []string
		for _, f := range doc.Files {
			if ver := pyVersionFromFilename(pkgName, f.Filename); ver != "" && !seen[ver] {
				seen[ver] = true
				out = append(out, ver)
			}
		}
		return out, nil
	}
	return nil, nil
}

func pyVersionFromFilename(pkgName, filename string) string {
	norm := normalizePyPIName(pkgName)
	lower := strings.ToLower(strings.TrimSpace(filename))
	for _, suffix := range []string{".tar.gz", ".whl", ".zip"} {
		if !strings.HasSuffix(lower, suffix) {
			continue
		}
		stem := filename[:len(filename)-len(suffix)]
		if suffix == ".whl" {
			parts := strings.Split(stem, "-")
			if len(parts) >= 5 && normalizePyPIName(parts[0]) == norm {
				return parts[1]
			}
			continue
		}
		if idx := strings.LastIndex(stem, "-"); idx > 0 {
			if normalizePyPIName(stem[:idx]) == norm {
				return stem[idx+1:]
			}
		}
	}
	return ""
}

// BuildPackageVersionCandidates filters rawVersions to >= current, deduplicates
// and caps them while retaining current, recommended, and fixed anchors, and
// evaluates each against authoritative advisory and policy matching.
func BuildPackageVersionCandidates(
	ctx context.Context,
	manager string,
	pkg DirectPackage,
	rawVersions []string,
	includePrereleases bool,
	match MatchPackages,
) ([]PackageVersionCandidate, error) {
	if match == nil {
		return nil, ErrAdvisoryEvidence
	}
	sys, ok := managerSemverSystem(manager)
	if !ok {
		return nil, fmt.Errorf("unsupported package manager %q", manager)
	}
	curVer := strings.TrimSpace(pkg.Version)
	curParsed, err := sys.Parse(curVer)
	if err != nil {
		return nil, fmt.Errorf("invalid baseline version %q for %s", curVer, pkg.Name)
	}

	pinned := map[string]bool{curVer: true}
	if rec := strings.TrimSpace(pkg.RecommendedVersion); rec != "" {
		pinned[rec] = true
	}
	if minSafe := strings.TrimSpace(pkg.MinSafeVersion); minSafe != "" {
		pinned[minSafe] = true
	}
	selectedIDs := make(map[string]bool, len(pkg.Advisories))
	baselineIDs := make(map[string]bool, len(pkg.Advisories))
	var combined []string
	combined = append(combined, curVer)
	if pkg.RecommendedVersion != "" {
		combined = append(combined, pkg.RecommendedVersion)
	}
	if pkg.MinSafeVersion != "" {
		combined = append(combined, pkg.MinSafeVersion)
	}
	for _, adv := range pkg.Advisories {
		if adv.ID != "" {
			selectedIDs[adv.ID] = true
			baselineIDs[adv.ID] = true
		}
		for _, fv := range adv.FixedVersions {
			fv = strings.TrimSpace(fv)
			if fv != "" {
				pinned[fv] = true
				combined = append(combined, fv)
			}
		}
	}
	combined = append(combined, rawVersions...)

	type candidateEntry struct {
		raw        string
		parsed     *semver.Version
		prerelease bool
		pinned     bool
		sameMajor  bool
		purl       string
	}

	seen := map[string]bool{}
	var all []candidateEntry
	for _, raw := range combined {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		parsed, parseErr := sys.Parse(raw)
		if parseErr != nil {
			continue
		}
		if parsed.Compare(curParsed) < 0 {
			continue
		}
		pre := isPrereleaseForManager(manager, raw, parsed)
		isCur := raw == curVer
		if pre && !includePrereleases && !isCur {
			continue
		}
		p, purlErr := PackagePURL(manager, pkg.Name, raw)
		if purlErr != nil {
			continue
		}
		_, diff, _ := sys.Difference(curVer, raw)
		seen[raw] = true
		all = append(all, candidateEntry{
			raw:        raw,
			parsed:     parsed,
			prerelease: pre,
			pinned:     pinned[raw],
			sameMajor:  diff == semver.DiffPatch || diff == semver.DiffMinor,
			purl:       p,
		})
	}

	// Sort newest first.
	slices.SortFunc(all, func(a, b candidateEntry) int {
		if cmp := b.parsed.Compare(a.parsed); cmp != 0 {
			return cmp
		}
		return strings.Compare(b.raw, a.raw)
	})

	var selectedEntries []candidateEntry
	if len(all) <= maxVersionCandidates {
		selectedEntries = all
	} else {
		var sameMajor []candidateEntry
		var others []candidateEntry
		for _, entry := range all {
			switch {
			case entry.pinned:
				selectedEntries = append(selectedEntries, entry)
			case entry.sameMajor:
				sameMajor = append(sameMajor, entry)
			default:
				others = append(others, entry)
			}
		}
		// Reserve up to half of the remaining slots for newest majors and keep
		// in-major patch/minor candidates so major releases don't crowd out safe patches.
		remainingSlots := maxVersionCandidates - len(selectedEntries)
		majorSlots := remainingSlots / 2
		if len(sameMajor) < remainingSlots-majorSlots {
			majorSlots = remainingSlots - len(sameMajor)
		}
		for i := 0; i < len(others) && i < majorSlots && len(selectedEntries) < maxVersionCandidates; i++ {
			selectedEntries = append(selectedEntries, others[i])
		}
		for i := 0; i < len(sameMajor) && len(selectedEntries) < maxVersionCandidates; i++ {
			selectedEntries = append(selectedEntries, sameMajor[i])
		}
		for i := majorSlots; i < len(others) && len(selectedEntries) < maxVersionCandidates; i++ {
			selectedEntries = append(selectedEntries, others[i])
		}
		slices.SortFunc(selectedEntries, func(a, b candidateEntry) int {
			if cmp := b.parsed.Compare(a.parsed); cmp != 0 {
				return cmp
			}
			return strings.Compare(b.raw, a.raw)
		})
	}

	purls := make([]string, 0, len(selectedEntries))
	for _, entry := range selectedEntries {
		purls = append(purls, entry.purl)
	}
	matches, err := checkedMatches(ctx, match, purls)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAdvisoryEvidence, err)
	}
	if curPurl, err := PackagePURL(manager, pkg.Name, curVer); err == nil {
		for _, adv := range matches[curPurl].Advisories {
			if adv.active() && adv.CanonicalID != "" {
				baselineIDs[adv.CanonicalID] = true
			}
		}
	}
	if len(selectedIDs) == 0 {
		selectedIDs = baselineIDs
	}

	sortIDsBySeverity := func(ids []string, advByID map[string]MatchedAdvisory) {
		slices.SortFunc(ids, func(a, b string) int {
			ma, mb := advByID[a], advByID[b]
			if ma.IsMalware != mb.IsMalware {
				if ma.IsMalware {
					return -1
				}
				return 1
			}
			if ra, rb := severityRank(ma.Severity), severityRank(mb.Severity); ra != rb {
				if ra > rb {
					return -1
				}
				return 1
			}
			return strings.Compare(a, b)
		})
	}

	out := make([]PackageVersionCandidate, 0, len(selectedEntries))
	minimalIdx := -1
	for i, entry := range selectedEntries {
		m := matches[entry.purl]
		advByID := make(map[string]MatchedAdvisory, len(m.Advisories))
		var remainingIDs []string
		var introducedIDs []string
		seenIDs := make(map[string]bool, len(m.Advisories))
		for _, adv := range m.Advisories {
			if !adv.active() || adv.CanonicalID == "" || seenIDs[adv.CanonicalID] {
				continue
			}
			seenIDs[adv.CanonicalID] = true
			advByID[adv.CanonicalID] = adv
			if baselineIDs[adv.CanonicalID] {
				remainingIDs = append(remainingIDs, adv.CanonicalID)
			} else {
				introducedIDs = append(introducedIDs, adv.CanonicalID)
			}
		}
		sortIDsBySeverity(remainingIDs, advByID)
		sortIDsBySeverity(introducedIDs, advByID)

		remaining := len(remainingIDs) + len(introducedIDs)
		introduced := len(introducedIDs)
		selectedRemaining := false
		for _, id := range remainingIDs {
			if selectedIDs[id] {
				selectedRemaining = true
				break
			}
		}
		fixesSelected := !selectedRemaining && introduced == 0
		if entry.parsed.Compare(curParsed) == 0 && (len(selectedIDs) > 0 || remaining > 0) {
			fixesSelected = false
		}
		bump := "current"
		if entry.parsed.Compare(curParsed) > 0 {
			_, diff, _ := sys.Difference(curVer, entry.raw)
			switch diff {
			case semver.DiffPatch:
				bump = "patch"
			case semver.DiffMinor:
				bump = "minor"
			case semver.DiffMajor:
				bump = "major"
			default:
				bump = "patch"
			}
		}
		decision := m.Decision
		reason := m.Reason
		if decision == "" {
			decision = "hold"
			if reason == "" {
				reason = "package policy evidence is unavailable"
			}
		}
		out = append(out, PackageVersionCandidate{
			Version:         entry.raw,
			Bump:            bump,
			Prerelease:      entry.prerelease,
			RemainingVulns:  remaining,
			IntroducedVulns: introduced,
			RemainingIDs:    remainingIDs,
			IntroducedIDs:   introducedIDs,
			FixesSelected:   fixesSelected,
			PolicyDecision:  decision,
			PolicyReason:    reason,
			Recommended:     pkg.RecommendedVersion != "" && entry.raw == pkg.RecommendedVersion,
		})
		if entry.parsed.Compare(curParsed) > 0 && !entry.prerelease && decision == "allow" && fixesSelected {
			// Since sorted descending, the last matching entry in iteration order is the lowest version.
			minimalIdx = i
		}
	}
	if minimalIdx >= 0 {
		out[minimalIdx].MinimalFix = true
	}
	return out, nil
}

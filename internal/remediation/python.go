package remediation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"deps.dev/util/semver"
	"github.com/google/osv-scalibr/enricher"
	"github.com/package-url/packageurl-go"
)

// PythonPlanner resolves vulnerability upgrades in a requirements*.txt file
// without leaking SCALIBR dependencies into package remediation.
type PythonPlanner func(ctx context.Context, root string, unit Unit, pypiURL string, httpClient *http.Client, enricherClient enricher.Enricher) ([]Update, error)

// PythonBackend generates and verifies upgrades for Python requirements*.txt manifests.
type PythonBackend struct {
	Match          MatchPackages
	Planner        PythonPlanner
	RegistryURL    string
	HTTPClient     *http.Client
	AllowedOrigins []string
}

func (b PythonBackend) effectiveAllowedOrigins(u Unit) []string {
	if len(b.AllowedOrigins) > 0 {
		return b.AllowedOrigins
	}
	if u.RegistryOrigin != "" {
		return []string{u.RegistryOrigin}
	}
	return nil
}

var (
	pyNormRE = regexp.MustCompile(`[-_.]+`)
	pyLineRE = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(\[[A-Za-z0-9_,.-]+\])?\s*(===|==)\s*([^\s;,#\\]+)(.*)$`)
)

// IsPythonRequirementsName reports whether base matches supported requirements files.
func IsPythonRequirementsName(base string) bool {
	return strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}

// DiscoverPythonManifests finds committed requirements*.txt files at sha outside virtualenvs/vendor dirs.
func DiscoverPythonManifests(ctx context.Context, repository, sha string) ([]string, error) {
	return discoverManifestsMatching(ctx, repository, sha, func(file string) bool {
		return IsPythonRequirementsName(path.Base(file))
	}, "too many Python modules; narrow the selected manifest paths")
}

func normalizePyPIName(name string) string {
	return strings.ToLower(pyNormRE.ReplaceAllString(strings.TrimSpace(name), "-"))
}

func pythonPURL(name, version string) (string, error) {
	norm := normalizePyPIName(name)
	if norm == "" {
		return "", errors.New("empty Python package name")
	}
	if _, err := semver.PyPI.Parse(version); err != nil {
		return "", fmt.Errorf("invalid Python version %q for %s", version, name)
	}
	key, err := packageurl.FromString("pkg:pypi/" + norm + "@" + version)
	if err != nil {
		return "", err
	}
	return key.ToString(), nil
}

// Prepare binds a committed requirements*.txt manifest and active advisories into a Unit.
func (b PythonBackend) Prepare(ctx context.Context, repository, sha, manifest string, selected []string, level string) (Unit, error) {
	if !IsPythonRequirementsName(path.Base(manifest)) {
		return Unit{}, errors.New("python remediation requires a requirements*.txt manifest")
	}
	parseFn := func(raw []byte) ([]depSpec, error) {
		return parsePythonRequirementsDepsWithAllowed(raw, b.AllowedOrigins)
	}
	u, err := prepareManifestUnit(ctx, repository, sha, "python", manifest, selected, level, parseFn, b.Match)
	if err != nil {
		return Unit{}, err
	}
	if err := b.Validate(u); err != nil {
		return Unit{}, err
	}
	return u, nil
}

func (b PythonBackend) Validate(u Unit) error {
	if b.Match == nil {
		return errors.New("python remediation requires authoritative advisory/policy matching")
	}
	if u.Manager != "python" || !IsPythonRequirementsName(filepath.Base(u.Manifest)) || u.Lockfile != "" {
		return errors.New("python backend supports requirements*.txt manifests only")
	}
	_, err := parseUpgradeLevel(u.UpgradeLevel)
	return err
}

func (b PythonBackend) Generate(ctx context.Context, root string, u Unit) (UnitResult, error) {
	if err := b.Validate(u); err != nil {
		return UnitResult{}, err
	}
	beforeRaw, err := readFileInRoot(root, u.Manifest)
	if err != nil {
		return UnitResult{}, err
	}
	allowed := b.effectiveAllowedOrigins(u)
	before, err := parsePythonRequirementsDepsWithAllowed(beforeRaw, allowed)
	if err != nil {
		return UnitResult{}, err
	}
	purls := make([]string, 0, len(before))
	for _, d := range before {
		purls = append(purls, d.Purl)
	}
	matches, err := checkedMatches(ctx, b.Match, purls)
	if err != nil {
		return UnitResult{}, fmt.Errorf("%w: %w", ErrAdvisoryEvidence, err)
	}
	normalizedTargets := make([]VersionTarget, len(u.VersionTargets))
	for i, t := range u.VersionTargets {
		t.Name = normalizePyPIName(t.Name)
		normalizedTargets[i] = t
	}
	upgradeTargets, skipTargets, skipNames := partitionVersionTargets(normalizedTargets, nil)
	targetedNames := map[string]bool{}
	for _, t := range upgradeTargets {
		targetedNames[t.Name] = true
	}
	needsPlanner := false
	hasAnySelected := false
	effectiveIDs := map[string]bool{}
	for _, d := range before {
		for _, a := range matches[d.Purl].Advisories {
			if slices.Contains(u.Vulns, a.CanonicalID) && a.active() {
				hasAnySelected = true
				if skipNames[d.Name] {
					continue
				}
				effectiveIDs[a.CanonicalID] = true
				if !targetedNames[d.Name] {
					needsPlanner = true
				}
			}
		}
	}
	if !hasAnySelected {
		return UnitResult{}, errors.New("selected vulnerabilities are not present at this committed base")
	}
	if len(effectiveIDs) == 0 && len(upgradeTargets) == 0 {
		return UnitResult{}, errors.New("all vulnerable packages in this module are skipped; unselect the module instead")
	}
	normUnit := u
	normUnit.VersionTargets = normalizedTargets
	if err := validateDirectTargets(ctx, normUnit, before, semver.PyPI, pythonPURL, b.Match); err != nil {
		return UnitResult{}, err
	}
	if needsPlanner {
		if b.Planner == nil {
			return UnitResult{}, errors.New("python manifest planner is unavailable")
		}
		rawNames := parsePythonRawNames(beforeRaw)
		plannerIDs := make([]string, 0, len(effectiveIDs))
		for _, d := range before {
			if skipNames[d.Name] || targetedNames[d.Name] {
				continue
			}
			for _, a := range matches[d.Purl].Advisories {
				if effectiveIDs[a.CanonicalID] && a.active() && !slices.Contains(plannerIDs, a.CanonicalID) {
					plannerIDs = append(plannerIDs, a.CanonicalID)
				}
			}
		}
		slices.Sort(plannerIDs)
		if len(plannerIDs) > 0 {
			planningUnit := u
			planningUnit.Vulns = plannerIDs
			frozen := plannerFreezeTargets(upgradeTargets, skipTargets)
			for _, f := range frozen {
				norm := normalizePyPIName(f.Name)
				if raw := rawNames[norm]; raw != "" && raw != f.Name {
					frozen = append(frozen, VersionTarget{Name: raw, Mode: "skip"})
				}
			}
			planningUnit.VersionTargets = frozen
			if _, err := b.Planner(ctx, root, planningUnit, b.RegistryURL, b.HTTPClient, MatchEnricher{Match: b.Match}); err != nil {
				return UnitResult{}, err
			}
		}
	}
	if len(upgradeTargets) > 0 {
		fsRoot, err := os.OpenRoot(root)
		if err != nil {
			return UnitResult{}, err
		}
		defer fsRoot.Close()
		curRaw, err := fsRoot.ReadFile(u.Manifest)
		if err != nil {
			return UnitResult{}, err
		}
		updatedRaw, err := applyPythonTargets(curRaw, upgradeTargets)
		if err != nil {
			return UnitResult{}, err
		}
		if err := fsRoot.WriteFile(u.Manifest, updatedRaw, 0o600); err != nil {
			return UnitResult{}, err
		}
	}
	afterRaw, err := readFileInRoot(root, u.Manifest)
	if err != nil {
		return UnitResult{}, err
	}
	after, err := parsePythonRequirementsDepsWithAllowed(afterRaw, allowed)
	if err != nil {
		return UnitResult{}, err
	}
	return UnitResult{
		ID:               u.ID,
		Updates:          computeDepUpdates(before, after),
		baselineDeps:     before,
		RequestedTargets: slices.Clone(normalizedTargets),
	}, nil
}

func (b PythonBackend) Verify(ctx context.Context, root string, u Unit, result UnitResult) (Verification, error) {
	if err := b.Validate(u); err != nil {
		return Verification{}, err
	}
	afterRaw, err := readFileInRoot(root, u.Manifest)
	if err != nil {
		return Verification{}, err
	}
	after, err := parsePythonRequirementsDepsWithAllowed(afterRaw, b.effectiveAllowedOrigins(u))
	if err != nil {
		return Verification{}, err
	}
	normUnit := u
	if len(u.VersionTargets) > 0 {
		normUnit.VersionTargets = slices.Clone(u.VersionTargets)
		for i := range normUnit.VersionTargets {
			normUnit.VersionTargets[i].Name = normalizePyPIName(normUnit.VersionTargets[i].Name)
		}
	}
	return verifyDepsGraph(ctx, normUnit, result.baselineDeps, after, semver.PyPI, b.Match)
}

func parsePythonRawNames(data []byte) map[string]string {
	out := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if hashIdx := strings.Index(line, "#"); hashIdx >= 0 {
			line = strings.TrimSpace(line[:hashIdx])
		}
		if m := pyLineRE.FindStringSubmatch(line); len(m) == 6 {
			out[normalizePyPIName(m[1])] = m[1]
		}
	}
	return out
}

func parsePythonRequirementsDeps(data []byte) ([]depSpec, error) {
	return parsePythonRequirementsDepsWithAllowed(data, nil)
}

func parsePythonRequirementsDepsWithAllowed(data []byte, allowedOrigins []string) ([]depSpec, error) {
	seen := map[string]bool{}
	var out []depSpec
	declaredIndex := ""
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "-") {
			if len(allowedOrigins) > 0 {
				rawURL, isIndex, err := parsePythonIndexLine(line)
				if err != nil {
					return nil, err
				}
				if isIndex {
					matched, ok := resolveExactApprovedOrigin(rawURL, allowedOrigins)
					if !ok {
						return nil, fmt.Errorf("requirements index URL %s is not in the operator-approved allowlist", sanitizedURLLabel(rawURL))
					}
					if declaredIndex != "" && declaredIndex != matched {
						return nil, fmt.Errorf("requirements file mixes multiple index URLs (%s and %s)", declaredIndex, matched)
					}
					declaredIndex = matched
					continue
				}
			}
			return nil, fmt.Errorf("unsupported pip directive in requirements file: %q", line)
		}
		if strings.Contains(line, "--hash=") || strings.Contains(line, "://") || strings.Contains(line, " @ ") {
			return nil, fmt.Errorf("requirements entry is outside pinned PyPI version remediation: %q", line)
		}
		if strings.HasSuffix(line, `\`) {
			return nil, errors.New("multi-line backslash continuations are not supported in requirements files")
		}
		reqPart := line
		if hashIdx := strings.Index(reqPart, "#"); hashIdx >= 0 {
			reqPart = strings.TrimSpace(reqPart[:hashIdx])
		}
		m := pyLineRE.FindStringSubmatch(reqPart)
		if len(m) != 6 {
			return nil, fmt.Errorf("requirements entry requires a pinned PyPI version (==): %q", line)
		}
		suffix := strings.TrimSpace(m[5])
		if suffix != "" && !strings.HasPrefix(suffix, ";") {
			return nil, fmt.Errorf("compound version constraints are unsupported in requirements files: %q", line)
		}
		norm := normalizePyPIName(m[1])
		version := m[4]
		if seen[norm] {
			return nil, fmt.Errorf("duplicate requirements entry for %s is unsupported", norm)
		}
		p, err := pythonPURL(norm, version)
		if err != nil {
			return nil, err
		}
		seen[norm] = true
		out = append(out, depSpec{Name: norm, Version: version, Purl: p})
	}
	slices.SortFunc(out, func(a, b depSpec) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func applyPythonTargets(data []byte, targets []VersionTarget) ([]byte, error) {
	targetMap := make(map[string]string, len(targets))
	for _, t := range targets {
		targetMap[normalizePyPIName(t.Name)] = t.Version
	}
	lineSep := "\n"
	if strings.Contains(string(data), "\r\n") {
		lineSep = "\r\n"
	}
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	applied := map[string]bool{}
	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		reqPart := trimmed
		comment := ""
		if hashIdx := strings.Index(reqPart, "#"); hashIdx >= 0 {
			comment = " " + reqPart[hashIdx:]
			reqPart = strings.TrimSpace(reqPart[:hashIdx])
		}
		m := pyLineRE.FindStringSubmatch(reqPart)
		if len(m) != 6 {
			continue
		}
		norm := normalizePyPIName(m[1])
		newVer, ok := targetMap[norm]
		if !ok {
			continue
		}
		indent := rawLine[:len(rawLine)-len(strings.TrimLeft(rawLine, " \t"))]
		lines[i] = indent + m[1] + m[2] + m[3] + newVer + m[5] + comment
		applied[norm] = true
	}
	for name := range targetMap {
		if !applied[name] {
			return nil, fmt.Errorf("unable to locate %s in requirements file", name)
		}
	}
	return []byte(strings.Join(lines, lineSep)), nil
}

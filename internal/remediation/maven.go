package remediation

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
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

// MavenPlanner resolves vulnerability upgrades in a pom.xml file without
// leaking SCALIBR dependencies into package remediation.
type MavenPlanner func(ctx context.Context, root string, unit Unit, mavenURL string, httpClient *http.Client, enricherClient enricher.Enricher) ([]Update, error)

// MavenBackend generates and verifies patch/minor/major upgrades for Maven pom.xml manifests.
type MavenBackend struct {
	Match          MatchPackages
	Planner        MavenPlanner
	RegistryURL    string
	HTTPClient     *http.Client
	AllowedOrigins []string
}

func (b MavenBackend) effectiveAllowedOrigins(u Unit) []string {
	if len(b.AllowedOrigins) > 0 {
		return b.AllowedOrigins
	}
	if u.RegistryOrigin != "" {
		return []string{u.RegistryOrigin}
	}
	return nil
}

var (
	mavenIdentRE         = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	mavenVersionRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	mavenPrereleaseNumRE = regexp.MustCompile(`^(?:a|alpha|b|beta|m|milestone|rc|cr|preview|dev|ea)[0-9]*$`)
	mavenPropRE          = regexp.MustCompile(`^\$\{([A-Za-z0-9._-]+)\}$`)
)

func validMavenIdent(s string) bool {
	return s != "" && len(s) <= 256 && mavenIdentRE.MatchString(s) &&
		s != "." && s != ".." && !strings.Contains(s, "..") &&
		!strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".")
}

func validMavenVersion(v string) bool {
	return v != "" && len(v) <= 128 && mavenVersionRE.MatchString(v) && !strings.Contains(v, "..")
}

// isMavenPrerelease classifies only Maven pre-release qualifiers (alpha, beta,
// milestone, rc, cr, snapshot, preview, dev, ea) as prereleases, rather than
// treating release classifiers like -jre, -android, .sp1, or .Final as prereleases.
func isMavenPrerelease(raw string) bool {
	tokens := strings.FieldsFunc(strings.ToLower(strings.TrimSpace(raw)), func(r rune) bool {
		return r == '-' || r == '.' || r == '_'
	})
	for _, tok := range tokens {
		switch tok {
		case "alpha", "beta", "milestone", "rc", "cr", "snapshot", "preview", "dev", "ea":
			return true
		}
		if mavenPrereleaseNumRE.MatchString(tok) {
			return true
		}
	}
	return false
}

// DiscoverMavenManifests finds committed pom.xml files at sha outside build/vendor directories.
func DiscoverMavenManifests(ctx context.Context, repository, sha string) ([]string, error) {
	return discoverManifestsMatching(ctx, repository, sha, func(file string) bool {
		return path.Base(file) == "pom.xml"
	}, "too many Maven modules; narrow the selected manifest paths")
}

// Prepare binds a committed pom.xml and active advisories into a remediation Unit.
func (b MavenBackend) Prepare(ctx context.Context, repository, sha, manifest string, selected []string, level string) (Unit, error) {
	if path.Base(manifest) != "pom.xml" {
		return Unit{}, errors.New("maven remediation requires pom.xml")
	}
	parseFn := func(raw []byte) ([]depSpec, error) {
		return parseMavenPOMDepsWithAllowed(raw, b.AllowedOrigins)
	}
	u, err := prepareManifestUnit(ctx, repository, sha, "maven", manifest, selected, level, parseFn, b.Match)
	if err != nil {
		return Unit{}, err
	}
	if err := b.Validate(u); err != nil {
		return Unit{}, err
	}
	return u, nil
}

func (b MavenBackend) Validate(u Unit) error {
	if b.Match == nil {
		return errors.New("maven remediation requires authoritative advisory/policy matching")
	}
	if u.Manager != "maven" || filepath.Base(u.Manifest) != "pom.xml" || u.Lockfile != "" {
		return errors.New("maven backend supports pom.xml manifests only")
	}
	_, err := parseUpgradeLevel(u.UpgradeLevel)
	return err
}

func (b MavenBackend) Generate(ctx context.Context, root string, u Unit) (UnitResult, error) {
	if err := b.Validate(u); err != nil {
		return UnitResult{}, err
	}
	beforeRaw, err := readFileInRoot(root, u.Manifest)
	if err != nil {
		return UnitResult{}, err
	}
	allowed := b.effectiveAllowedOrigins(u)
	before, err := parseMavenPOMDepsWithAllowed(beforeRaw, allowed)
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
	upgradeTargets, skipTargets, skipNames := partitionVersionTargets(u.VersionTargets, nil)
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
	if err := validateDirectTargets(ctx, u, before, semver.Maven, mavenPURL, b.Match); err != nil {
		return UnitResult{}, err
	}
	if needsPlanner {
		if b.Planner == nil {
			return UnitResult{}, errors.New("maven manifest planner is unavailable")
		}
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
			planningUnit.VersionTargets = plannerFreezeTargets(upgradeTargets, skipTargets)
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
		updatedRaw, err := applyMavenTargets(curRaw, upgradeTargets)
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
	after, err := parseMavenPOMDepsWithAllowed(afterRaw, allowed)
	if err != nil {
		return UnitResult{}, err
	}
	return UnitResult{
		ID:               u.ID,
		Updates:          computeDepUpdates(before, after),
		baselineDeps:     before,
		RequestedTargets: slices.Clone(u.VersionTargets),
	}, nil
}

func (b MavenBackend) Verify(ctx context.Context, root string, u Unit, result UnitResult) (Verification, error) {
	if err := b.Validate(u); err != nil {
		return Verification{}, err
	}
	afterRaw, err := readFileInRoot(root, u.Manifest)
	if err != nil {
		return Verification{}, err
	}
	after, err := parseMavenPOMDepsWithAllowed(afterRaw, b.effectiveAllowedOrigins(u))
	if err != nil {
		return Verification{}, err
	}
	return verifyDepsGraph(ctx, u, result.baselineDeps, after, semver.Maven, b.Match)
}

type mavenXMLRepo struct {
	URL string `xml:"url"`
}

type mavenXMLDoc struct {
	Properties           mavenXMLProps  `xml:"properties"`
	Dependencies         []mavenXMLDep  `xml:"dependencies>dependency"`
	DependencyManagement []mavenXMLDep  `xml:"dependencyManagement>dependencies>dependency"`
	Repositories         []mavenXMLRepo `xml:"repositories>repository"`
	PluginRepositories   []mavenXMLRepo `xml:"pluginRepositories>pluginRepository"`
}

type mavenXMLProps struct {
	Entries []mavenXMLProp `xml:",any"`
}

type mavenXMLProp struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

type mavenXMLDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

func mavenPURL(name, version string) (string, error) {
	groupID, artifactID, ok := strings.Cut(name, ":")
	if !ok || !validMavenIdent(groupID) || !validMavenIdent(artifactID) {
		return "", fmt.Errorf("invalid Maven coordinate %q", name)
	}
	if !validMavenVersion(version) {
		return "", fmt.Errorf("invalid Maven version %q for %s", version, name)
	}
	if _, err := semver.Maven.Parse(version); err != nil {
		return "", fmt.Errorf("invalid Maven version %q for %s", version, name)
	}
	return packageurl.NewPackageURL(packageurl.TypeMaven, groupID, artifactID, version, nil, "").ToString(), nil
}

func checkMavenRepositories(doc mavenXMLDoc, allowedOrigins []string) error {
	for _, repo := range append(slices.Clone(doc.Repositories), doc.PluginRepositories...) {
		u := strings.TrimRight(strings.TrimSpace(repo.URL), "/")
		if u == "" {
			continue
		}
		if len(allowedOrigins) == 0 {
			switch u {
			case "https://repo.maven.apache.org/maven2", "https://repo1.maven.apache.org/maven2":
				continue
			default:
				return fmt.Errorf("custom Maven repository %q is unsupported for remediation", repo.URL)
			}
		}
		norm, err := canonicalMavenRepoOrigin(u)
		if err != nil {
			return fmt.Errorf("custom Maven repository %q is unsupported for remediation", repo.URL)
		}
		if _, ok := resolveExactApprovedOrigin(norm, allowedOrigins); !ok {
			return fmt.Errorf("custom Maven repository %s is not in the operator-approved allowlist", sanitizedURLLabel(u))
		}
	}
	return nil
}

func parseMavenPOMDeps(data []byte) ([]depSpec, error) {
	return parseMavenPOMDepsWithAllowed(data, nil)
}

func parseMavenPOMDepsWithAllowed(data []byte, allowedOrigins []string) ([]depSpec, error) {
	var doc mavenXMLDoc
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse pom.xml: %w", err)
	}
	if err := checkMavenRepositories(doc, allowedOrigins); err != nil {
		return nil, err
	}
	props := make(map[string]string, len(doc.Properties.Entries))
	for _, p := range doc.Properties.Entries {
		props[p.XMLName.Local] = strings.TrimSpace(p.Value)
	}
	var rawDeps []mavenXMLDep
	rawDeps = append(rawDeps, doc.Dependencies...)
	rawDeps = append(rawDeps, doc.DependencyManagement...)

	seen := map[string]string{}
	var out []depSpec
	for _, dep := range rawDeps {
		g := strings.TrimSpace(dep.GroupID)
		a := strings.TrimSpace(dep.ArtifactID)
		v := strings.TrimSpace(dep.Version)
		if g == "" || a == "" || v == "" {
			continue
		}
		if m := mavenPropRE.FindStringSubmatch(v); len(m) == 2 {
			resolved, ok := props[m[1]]
			if !ok || resolved == "" {
				continue
			}
			v = resolved
		}
		if strings.Contains(v, "${") {
			continue
		}
		name := g + ":" + a
		if prevVer, dup := seen[name]; dup {
			if prevVer != v {
				return nil, fmt.Errorf("conflicting Maven declarations for %s (%s vs %s)", name, prevVer, v)
			}
			continue
		}
		p, err := mavenPURL(name, v)
		if err != nil {
			continue
		}
		seen[name] = v
		out = append(out, depSpec{Name: name, Version: v, Purl: p})
	}
	slices.SortFunc(out, func(a, b depSpec) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

type byteEdit struct {
	start, end int
	value      string
}

func isTrackedMavenDepStack(stack []string) bool {
	if len(stack) == 3 && stack[0] == "project" && stack[1] == "dependencies" && stack[2] == "dependency" {
		return true
	}
	return len(stack) == 4 && stack[0] == "project" && stack[1] == "dependencyManagement" && stack[2] == "dependencies" && stack[3] == "dependency"
}

func applyMavenTargets(data []byte, targets []VersionTarget) ([]byte, error) {
	targetMap := make(map[string]string, len(targets))
	for _, t := range targets {
		if !validMavenVersion(t.Version) {
			return nil, fmt.Errorf("invalid Maven version %q for %s", t.Version, t.Name)
		}
		targetMap[t.Name] = t.Version
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	var stack []string
	var edits []byteEdit
	propRefs := map[string][]string{}
	applied := map[string]bool{}

	depDepth := 0
	var curGroup, curArtifact, curVersion string
	var textBuf strings.Builder
	capturingField := ""
	curVerStart, curVerEnd := -1, -1

	propTag := ""
	propStart, propEnd := -1, -1
	var propPositions []struct {
		name       string
		start, end int
	}

	for {
		tokStart := int(dec.InputOffset())
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		tokEnd := int(dec.InputOffset())
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			switch {
			case len(stack) == 3 && stack[0] == "project" && stack[1] == "properties":
				propTag = t.Name.Local
				propStart = tokEnd
				propEnd = -1
			case isTrackedMavenDepStack(stack):
				depDepth = len(stack)
				curGroup, curArtifact, curVersion = "", "", ""
				curVerStart, curVerEnd = -1, -1
				capturingField = ""
			case depDepth > 0 && len(stack) == depDepth+1:
				switch t.Name.Local {
				case "groupId", "artifactId", "version":
					capturingField = t.Name.Local
					textBuf.Reset()
					if t.Name.Local == "version" {
						curVerStart = tokEnd
						curVerEnd = -1
					}
				default:
					capturingField = ""
				}
			}
		case xml.CharData:
			if propTag != "" {
				propEnd = tokEnd
			} else if depDepth > 0 && capturingField != "" && len(stack) == depDepth+1 {
				textBuf.Write(t)
				if capturingField == "version" {
					curVerEnd = tokEnd
				}
			}
		case xml.EndElement:
			switch {
			case propTag != "" && t.Name.Local == propTag && len(stack) == 3 && stack[1] == "properties":
				if propStart >= 0 && propEnd <= tokStart {
					propPositions = append(propPositions, struct {
						name       string
						start, end int
					}{propTag, propStart, tokStart})
				}
				propTag = ""
			case depDepth > 0 && len(stack) == depDepth+1 && t.Name.Local == capturingField:
				val := strings.TrimSpace(textBuf.String())
				switch capturingField {
				case "groupId":
					curGroup = val
				case "artifactId":
					curArtifact = val
				case "version":
					curVersion = val
					curVerEnd = tokStart
				}
				capturingField = ""
				textBuf.Reset()
			case depDepth > 0 && len(stack) == depDepth && t.Name.Local == "dependency":
				coord := curGroup + ":" + curArtifact
				if newVer, wanted := targetMap[coord]; wanted {
					if m := mavenPropRE.FindStringSubmatch(curVersion); len(m) == 2 {
						propRefs[m[1]] = append(propRefs[m[1]], newVer)
						applied[coord] = true
					} else if curVerStart >= 0 && curVerEnd >= curVerStart {
						edits = append(edits, byteEdit{start: curVerStart, end: curVerEnd, value: newVer})
						applied[coord] = true
					}
				}
				depDepth = 0
				capturingField = ""
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}

	for propName, versions := range propRefs {
		for _, v := range versions[1:] {
			if v != versions[0] {
				return nil, fmt.Errorf("shared property %q has conflicting target versions", propName)
			}
		}
		foundProp := false
		for _, pos := range propPositions {
			if pos.name == propName {
				edits = append(edits, byteEdit{start: pos.start, end: pos.end, value: versions[0]})
				foundProp = true
			}
		}
		if !foundProp {
			return nil, fmt.Errorf("unable to locate property %q in pom.xml", propName)
		}
	}
	for coord := range targetMap {
		if !applied[coord] {
			return nil, fmt.Errorf("unable to locate %s in pom.xml", coord)
		}
	}

	slices.SortFunc(edits, func(a, b byteEdit) int { return b.start - a.start })
	out := slices.Clone(data)
	for _, e := range edits {
		if e.start < 0 || e.end < e.start || e.end > len(out) {
			continue
		}
		var buf bytes.Buffer
		buf.Write(out[:e.start])
		buf.WriteString(e.value)
		buf.Write(out[e.end:])
		out = buf.Bytes()
	}
	return out, nil
}

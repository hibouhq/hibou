package remediation

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"deps.dev/util/resolve"
	"deps.dev/util/semver"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/guidedremediation/upgrade"
	purl "github.com/package-url/packageurl-go"
	"github.com/tidwall/sjson"

	"github.com/hibouhq/hibou/internal/toolchain"
)

type VersionTarget struct {
	Name            string `json:"name"`
	Mode            string `json:"mode"`
	Version         string `json:"version"`
	AllowPrerelease bool   `json:"allow_prerelease,omitempty"`
	AllowPartial    bool   `json:"allow_partial,omitempty"`
}

type DirectPackage struct {
	Name                    string            `json:"name"`
	Version                 string            `json:"version"`
	RecommendedVersion      string            `json:"recommended_version,omitempty"`
	MinSafeVersion          string            `json:"min_safe_version,omitempty"`
	CanSelectVersion        bool              `json:"can_select_version"`
	Declared                string            `json:"declared"`
	RecommendationFetchedAt time.Time         `json:"recommendation_fetched_at,omitzero"`
	Advisories              []PackageAdvisory `json:"advisories,omitempty"`
}

// ManifestPlanner resolves vulnerability upgrades for one manifest using an
// isolated planning engine (e.g. scalibrplan.PlanNPMManifest).
type ManifestPlanner func(context.Context, string, Unit, resolve.Client, enricher.Enricher) ([]Update, error)

type npmManifest struct {
	Name                 string            `json:"name,omitempty"`
	Version              string            `json:"version,omitempty"`
	PackageManager       string            `json:"packageManager,omitempty"`
	Workspaces           json.RawMessage   `json:"workspaces,omitempty"`
	Dependencies         map[string]string `json:"dependencies,omitempty"`
	DevDependencies      map[string]string `json:"devDependencies,omitempty"`
	OptionalDependencies map[string]string `json:"optionalDependencies,omitempty"`
	PeerDependencies     map[string]string `json:"peerDependencies,omitempty"`
	Engines              map[string]string `json:"engines,omitempty"`
	DevEngines           json.RawMessage   `json:"devEngines,omitempty"`
	Volta                json.RawMessage   `json:"volta,omitempty"`
	Overrides            json.RawMessage   `json:"overrides,omitempty"`
	Resolutions          json.RawMessage   `json:"resolutions,omitempty"`
}

type npmLock struct {
	LockfileVersion int                         `json:"lockfileVersion"`
	Packages        map[string]npmLockedPackage `json:"packages"`
}

type npmLockedPackage struct {
	npmManifest
	Resolved  string `json:"resolved,omitempty"`
	Integrity string `json:"integrity,omitempty"`
	Link      bool   `json:"link,omitempty"`
}

type npmPackage struct {
	Path     string
	Name     string
	Version  string
	Purl     string
	Resolved string
}

type NPMBackend struct {
	Tool            Tool
	Match           MatchPackages
	Planner         ManifestPlanner
	ResolverFactory func(string) (resolve.Client, error)
	RegistryClient  *http.Client
	AllowedOrigins  []string
}

func parseUpgradeLevel(level string) (upgrade.Level, error) {
	switch level {
	case "", "minor":
		return upgrade.Minor, nil
	case "patch":
		return upgrade.Patch, nil
	case "major":
		return upgrade.Major, nil
	default:
		return upgrade.None, fmt.Errorf("invalid upgrade level %q", level)
	}
}

func (b NPMBackend) Validate(u Unit) error {
	if b.Match == nil {
		return errors.New("npm remediation requires authoritative advisory/policy matching and registry metadata")
	}
	if u.Manager != "npm" || filepath.Base(u.Manifest) != "package.json" || filepath.Base(u.Lockfile) != "package-lock.json" ||
		filepath.Dir(u.Manifest) != filepath.Dir(u.Lockfile) {
		return errors.New("this adapter supports npm package-lock v3 projects only")
	}
	if _, err := parseUpgradeLevel(u.UpgradeLevel); err != nil {
		return err
	}
	if err := b.Tool.validate(); err != nil {
		return err
	}
	for _, file := range u.RequiredFiles {
		if filepath.Base(file) == ".npmrc" {
			return errors.New("repository npmrc requires an approved registry-configuration adapter")
		}
	}
	return nil
}

func (b NPMBackend) Generate(ctx context.Context, root string, u Unit) (UnitResult, error) {
	if err := b.Validate(u); err != nil {
		return UnitResult{}, err
	}
	if b.Planner == nil {
		return UnitResult{}, errors.New("npm manifest planner is unavailable")
	}
	before, err := readNPMProject(root, u, b.Tool)
	if err != nil {
		return UnitResult{}, err
	}
	matches, err := b.matchInventory(ctx, before)
	if err != nil {
		return UnitResult{}, err
	}
	upgradeTargets, skipTargets, skipNames := partitionVersionTargets(u.VersionTargets, nil)
	partialNames := partialTargetNames(upgradeTargets, nil)
	names := map[string]bool{}
	effectiveIDs := map[string]bool{}
	plannerIDs := map[string]bool{}
	hasAnySelected := false
	for _, pkg := range before {
		skipped := isNPMPackageSkipped(pkg.Path, pkg.Name, skipNames)
		partial := pkg.Path == "node_modules/"+pkg.Name && partialNames[pkg.Name]
		for _, advisory := range matches[pkg.Purl].Advisories {
			if slices.Contains(u.Vulns, advisory.CanonicalID) && advisory.active() {
				hasAnySelected = true
				if skipped {
					continue
				}
				names[pkg.Name] = true
				effectiveIDs[advisory.CanonicalID] = true
				if !partial {
					plannerIDs[advisory.CanonicalID] = true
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
	effectiveVulns := make([]string, 0, len(effectiveIDs))
	for id := range effectiveIDs {
		effectiveVulns = append(effectiveVulns, id)
	}
	slices.Sort(effectiveVulns)
	plannerVulns := make([]string, 0, len(plannerIDs))
	for id := range plannerIDs {
		plannerVulns = append(plannerVulns, id)
	}
	slices.Sort(plannerVulns)
	if b.ResolverFactory == nil && b.RegistryClient == nil {
		if err := publicNPMConfigAllowed(filepath.Join(root, filepath.FromSlash(filepath.Dir(u.Manifest)))); err != nil {
			return UnitResult{}, err
		}
	}
	if err := b.strictCheck(ctx, root, u); err != nil {
		return UnitResult{}, fmt.Errorf("baseline dependency verification: %w", err)
	}
	beforeLockRaw, err := readFileInRoot(root, u.Lockfile)
	if err != nil {
		return UnitResult{}, err
	}
	declarations, err := pinNPMTargets(ctx, root, u, before, matches, b.Match, effectiveVulns)
	if err != nil {
		return UnitResult{}, err
	}
	var client resolve.Client
	var finish func() error
	if b.ResolverFactory != nil {
		client, err = b.ResolverFactory(filepath.Join(root, filepath.FromSlash(filepath.Dir(u.Manifest))))
	} else {
		client, finish, err = publicNPMResolver(ctx, b.Match, b.RegistryClient)
	}
	if err != nil {
		return UnitResult{}, err
	}
	defer func() {
		if finish != nil {
			_ = finish()
		}
	}()
	guardedClient := &namespaceGuardResolver{Client: client, match: b.Match, checked: map[string]bool{}}
	planningUnit := u
	planningUnit.Vulns = plannerVulns
	planningUnit.VersionTargets = plannerFreezeTargets(upgradeTargets, skipTargets)
	if len(plannerVulns) > 0 {
		if _, err := b.Planner(ctx, root, planningUnit, guardedClient, MatchEnricher{Match: b.Match}); err != nil {
			if finish != nil {
				err = errors.Join(err, finish())
				finish = nil
			}
			return UnitResult{}, err
		}
	}
	if finish != nil {
		err := finish()
		finish = nil
		if err != nil {
			return UnitResult{}, err
		}
	}
	relocker := targetedNPMRelocker{
		tool: b.Tool, names: names, match: b.Match,
		targets: upgradeTargets, declarations: declarations, registryClient: b.RegistryClient,
	}
	if err := relocker.relock(ctx, root, u); err != nil {
		return UnitResult{}, fmt.Errorf("relock failed: %w", err)
	}
	afterLockRaw, err := readFileInRoot(root, u.Lockfile)
	if err != nil {
		return UnitResult{}, err
	}
	expectedOrigin := u.RegistryOrigin
	if expectedOrigin == "" {
		expectedOrigin = b.Tool.RegistryOrigin
	}
	if err := verifyNPMLockfileOriginsPreserved(beforeLockRaw, afterLockRaw, expectedOrigin); err != nil {
		return UnitResult{}, fmt.Errorf("lockfile origin verification failed: %w", err)
	}
	after, err := readNPMProject(root, u, b.Tool)
	if err != nil {
		return UnitResult{}, err
	}
	return UnitResult{
		ID:               u.ID,
		Updates:          computeNPMUpdates(before, after),
		baseline:         before,
		RequestedTargets: slices.Clone(u.VersionTargets),
	}, nil
}

func (b NPMBackend) Verify(ctx context.Context, root string, u Unit, result UnitResult) (Verification, error) {
	if len(result.baseline) == 0 {
		return Verification{}, errors.New("npm verification has no baseline graph")
	}
	after, err := readNPMProject(root, u, b.Tool)
	if err != nil {
		return Verification{}, err
	}
	if err := b.strictCheck(ctx, root, u); err != nil {
		return Verification{}, err
	}
	return b.verifyGraph(ctx, u, result, after)
}

func isNPMPackageSkipped(pkgPath, pkgName string, skipNames map[string]bool) bool {
	if len(skipNames) == 0 {
		return false
	}
	if pkgPath == "node_modules/"+pkgName && skipNames[pkgName] {
		return true
	}
	for skip := range skipNames {
		if strings.HasPrefix(pkgPath, "node_modules/"+skip+"/node_modules/") {
			return true
		}
	}
	return false
}

func (b NPMBackend) verifyGraph(ctx context.Context, u Unit, result UnitResult, after []npmPackage) (Verification, error) {
	beforeByPath := map[string]npmPackage{}
	beforeDirect := map[string]string{}
	beforeByNameVersion := map[string]bool{}
	beforeVersions := map[string][]string{}
	for _, p := range result.baseline {
		beforeByPath[p.Path] = p
		if p.Path == "node_modules/"+p.Name {
			beforeDirect[p.Name] = p.Version
		}
		beforeVersions[p.Name] = append(beforeVersions[p.Name], p.Version)
		beforeByNameVersion[p.Name+"\x00"+p.Version] = true
	}
	level, err := parseUpgradeLevel(u.UpgradeLevel)
	if err != nil {
		return Verification{}, err
	}
	upgradeTargets, _, skipNames := partitionVersionTargets(u.VersionTargets, nil)
	partialNames := partialTargetNames(upgradeTargets, nil)
	directNames := make(map[string]bool, len(u.DirectPackages))
	for _, dp := range u.DirectPackages {
		directNames[dp.Name] = true
	}
	expectedOrigin := u.RegistryOrigin
	if expectedOrigin == "" {
		expectedOrigin = b.Tool.RegistryOrigin
	}
	for _, p := range result.baseline {
		if p.Resolved != "" {
			if parsed, err := url.Parse(p.Resolved); err != nil || !approvedNPMLocation(parsed, expectedOrigin) {
				return Verification{}, fmt.Errorf("baseline package %s does not match approved registry origin %q", p.Name, expectedOrigin)
			}
		}
	}
	afterByPath := make(map[string]npmPackage, len(after))
	for _, p := range after {
		if p.Resolved != "" {
			if parsed, err := url.Parse(p.Resolved); err != nil || !approvedNPMLocation(parsed, expectedOrigin) {
				return Verification{}, fmt.Errorf("locked package %s changed registry origin away from %q", p.Name, expectedOrigin)
			}
		}
		afterByPath[p.Path] = p
		isDirect := len(directNames) == 0 || (directNames[p.Name] && p.Path == "node_modules/"+p.Name)
		if old, exists := beforeByPath[p.Path]; exists && old.Name == p.Name {
			cmp, diff, err := semver.NPM.Difference(old.Version, p.Version)
			if err != nil || cmp > 0 || (isDirect && !level.Allows(diff)) {
				return Verification{}, fmt.Errorf("resolved upgrade for %s violates the requested upgrade level", p.Name)
			}
		} else if prior := beforeVersions[p.Name]; len(prior) > 0 && !beforeByNameVersion[p.Name+"\x00"+p.Version] {
			// Package moved paths (e.g. hoisted or unhoisted): allow only if the
			// new version is an upgrade (within the requested level for direct
			// dependencies) from a baseline version of the same package.
			allowed := false
			for _, oldVer := range prior {
				cmp, diff, err := semver.NPM.Difference(oldVer, p.Version)
				if err == nil && cmp <= 0 && (!isDirect || level.Allows(diff)) {
					allowed = true
					break
				}
			}
			if !allowed {
				return Verification{}, fmt.Errorf("cannot prove upgrade level across changed dependency layout for %s", p.Name)
			}
		}
	}
	for name := range skipNames {
		oldVer, hadOld := beforeDirect[name]
		pkg, ok := afterByPath["node_modules/"+name]
		if !hadOld || !ok || pkg.Version != oldVer {
			return Verification{}, fmt.Errorf("skipped package %s was modified", name)
		}
	}
	for _, target := range upgradeTargets {
		pkg, ok := afterByPath["node_modules/"+target.Name]
		if !ok || pkg.Version != target.Version {
			return Verification{}, fmt.Errorf("resolved version for %s does not equal requested target %s", target.Name, target.Version)
		}
	}
	all := append(append([]npmPackage(nil), result.baseline...), after...)
	matches, err := b.matchInventory(ctx, all)
	if err != nil {
		return Verification{}, err
	}
	beforeVulns := map[string]int{}
	beforePurls := map[string]bool{}
	for _, p := range result.baseline {
		beforePurls[p.Purl] = true
		for _, a := range matches[p.Purl].Advisories {
			if a.active() {
				beforeVulns[p.Name+"\x00"+a.CanonicalID]++
			}
		}
	}
	afterVulns := map[string]int{}
	for _, p := range after {
		entry := matches[p.Purl]
		if !beforePurls[p.Purl] && entry.Decision != "allow" {
			return Verification{}, fmt.Errorf("package policy did not approve %s: %s", p.Name, entry.Reason)
		}
		skippedPkg := isNPMPackageSkipped(p.Path, p.Name, skipNames)
		partialPkg := p.Path == "node_modules/"+p.Name && partialNames[p.Name]
		for _, a := range entry.Advisories {
			if !a.active() {
				continue
			}
			if slices.Contains(u.Vulns, a.CanonicalID) && !skippedPkg && !partialPkg {
				return Verification{}, fmt.Errorf("selected advisory %s remains in the locked graph", a.CanonicalID)
			}
			key := p.Name + "\x00" + a.CanonicalID
			afterVulns[key]++
			if afterVulns[key] > beforeVulns[key] {
				return Verification{}, fmt.Errorf("new advisory %s introduced in locked graph", a.CanonicalID)
			}
		}
	}
	return Verification{true, true, true}, nil
}

func (b NPMBackend) matchInventory(ctx context.Context, packages []npmPackage) (map[string]AdvisoryMatch, error) {
	purls := make([]string, 0, len(packages))
	for _, p := range packages {
		purls = append(purls, p.Purl)
	}
	results, err := checkedMatches(ctx, b.Match, purls)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAdvisoryEvidence, err)
	}
	return results, nil
}

func (b NPMBackend) strictCheck(ctx context.Context, root string, u Unit) error {
	temp, err := os.MkdirTemp("", "hibou-npm-verify-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temp) }()
	home, dir := filepath.Join(temp, "home"), filepath.Join(temp, "repo")
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	outputRoot, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer outputRoot.Close()
	before := map[string]string{}
	module := filepath.Dir(u.Manifest)
	for _, file := range u.RequiredFiles {
		relative, err := filepath.Rel(module, file)
		if err != nil || !safePath(filepath.ToSlash(relative)) {
			if err == nil && toolchain.RuntimeFile(filepath.Base(file)) {
				continue
			}
			return errors.New("npm verification requires a complete module boundary")
		}
		data, err := readFileInRoot(root, file)
		if err != nil {
			return err
		}
		if err := outputRoot.MkdirAll(filepath.Dir(relative), 0o700); err != nil {
			return err
		}
		if err := outputRoot.WriteFile(relative, data, 0o600); err != nil {
			return err
		}
		before[relative] = digest(data)
	}
	proxy, err := startNPMProxyWithClient(ctx, b.Match, b.RegistryClient)
	if err != nil {
		return err
	}
	defer func() { _ = proxy.close() }()
	tool := b.Tool
	tool.RegistryURL = proxy.URL
	if tool.RegistryOrigin != "" {
		lockfile := filepath.Base(u.Lockfile)
		if err := rewriteNPMLocations(dir, lockfile, []string{tool.RegistryOrigin}, proxy.URL); err != nil {
			return err
		}
		data, err := outputRoot.ReadFile(lockfile)
		if err != nil {
			return err
		}
		before[lockfile] = digest(data)
	}
	if err := errors.Join(tool.Run(ctx, dir, home, "ci", "--ignore-scripts", "--no-audit", "--no-fund"), proxy.close()); err != nil {
		return fmt.Errorf("npm ci consistency verification: %w", err)
	}
	for file, hash := range before {
		data, err := outputRoot.ReadFile(file)
		if err != nil || digest(data) != hash {
			return fmt.Errorf("strict npm verification changed required file %s", file)
		}
	}
	return nil
}

type targetedNPMRelocker struct {
	tool           Tool
	names          map[string]bool
	match          MatchPackages
	targets        []VersionTarget
	declarations   map[string]string
	registryClient *http.Client
}

func (r targetedNPMRelocker) relock(ctx context.Context, root string, u Unit) error {
	var names []string
	for name := range r.names {
		if strings.HasPrefix(name, "-") || strings.ContainsAny(name, " \t\r\n\\") {
			return errors.New("invalid npm package identity")
		}
		manual := false
		for _, target := range r.targets {
			if target.Name == name {
				manual = true
			}
		}
		if !manual {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	home, err := os.MkdirTemp("", "hibou-npm-update-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(home) }()
	proxy, err := startNPMProxyWithClient(ctx, r.match, r.registryClient)
	if err != nil {
		return err
	}
	defer func() { _ = proxy.close() }()
	tool := r.tool
	tool.RegistryURL = proxy.URL
	dir := filepath.Join(root, filepath.FromSlash(filepath.Dir(u.Manifest)))
	if tool.RegistryOrigin != "" {
		if err := rewriteNPMLocations(root, u.Lockfile, []string{tool.RegistryOrigin}, proxy.URL); err != nil {
			return err
		}
	}
	if len(names) > 0 {
		args := append([]string{"update", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--save=false", "--"}, names...)
		if err := tool.Run(ctx, dir, home, args...); err != nil {
			return errors.Join(err, proxy.close())
		}
	}
	if len(r.targets) > 0 {
		args := []string{"install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--save-exact", "--"}
		for _, target := range r.targets {
			args = append(args, target.Name+"@"+target.Version)
		}
		if err := tool.Run(ctx, dir, home, args...); err != nil {
			return errors.Join(err, proxy.close())
		}
		if err := restoreNPMDeclarations(root, u, r.declarations); err != nil {
			return err
		}
		// Sync packages[""] requirements in package-lock.json directly from the
		// restored package.json instead of running a second unconstrained npm install
		// that could upgrade a ^/~ range past the requested VersionTarget.
		if err := syncLockRootRequirements(root, u); err != nil {
			return err
		}
	}
	if err := proxy.close(); err != nil {
		return err
	}
	return canonicalizeProxyLocations(root, u, proxy.URL, r.tool.RegistryOrigin)
}

func syncLockRootRequirements(root string, u Unit) error {
	fsRoot, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer fsRoot.Close()
	manifestData, err := fsRoot.ReadFile(u.Manifest)
	if err != nil {
		return err
	}
	var manifest npmManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return err
	}
	lockData, err := fsRoot.ReadFile(u.Lockfile)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(lockData, &doc); err != nil {
		return err
	}
	var pkgs map[string]json.RawMessage
	if err := json.Unmarshal(doc["packages"], &pkgs); err != nil {
		return err
	}
	var rootPkg map[string]json.RawMessage
	if err := json.Unmarshal(pkgs[""], &rootPkg); err != nil {
		return err
	}
	for _, field := range []struct {
		key  string
		deps map[string]string
	}{
		{"dependencies", manifest.Dependencies},
		{"devDependencies", manifest.DevDependencies},
		{"optionalDependencies", manifest.OptionalDependencies},
		{"peerDependencies", manifest.PeerDependencies},
	} {
		if len(field.deps) == 0 {
			delete(rootPkg, field.key)
			continue
		}
		var depBuf bytes.Buffer
		enc := json.NewEncoder(&depBuf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(field.deps); err != nil {
			return err
		}
		rootPkg[field.key] = bytes.TrimSpace(depBuf.Bytes())
	}
	var rootBuf bytes.Buffer
	rootEnc := json.NewEncoder(&rootBuf)
	rootEnc.SetEscapeHTML(false)
	rootEnc.SetIndent("    ", "  ")
	if err := rootEnc.Encode(rootPkg); err != nil {
		return err
	}
	encodedRoot := bytes.TrimSpace(rootBuf.Bytes())
	if patched, ok := replaceLockRootPackageJSON(lockData, encodedRoot); ok {
		return fsRoot.WriteFile(u.Lockfile, patched, 0o600)
	}
	pkgs[""] = json.RawMessage(encodedRoot)
	var pkgsBuf bytes.Buffer
	pkgsEnc := json.NewEncoder(&pkgsBuf)
	pkgsEnc.SetEscapeHTML(false)
	if err := pkgsEnc.Encode(pkgs); err != nil {
		return err
	}
	doc["packages"] = bytes.TrimSpace(pkgsBuf.Bytes())
	var outBuf bytes.Buffer
	outEnc := json.NewEncoder(&outBuf)
	outEnc.SetEscapeHTML(false)
	outEnc.SetIndent("", "  ")
	if err := outEnc.Encode(doc); err != nil {
		return err
	}
	return fsRoot.WriteFile(u.Lockfile, outBuf.Bytes(), 0o600)
}

func replaceLockRootPackageJSON(lockData, encodedRoot []byte) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(lockData))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := kTok.(string)
		if !ok {
			return nil, false
		}
		if key != "packages" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, false
			}
			continue
		}
		tok, err := dec.Token()
		if err != nil || tok != json.Delim('{') {
			return nil, false
		}
		for dec.More() {
			pkTok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			pkgKey, ok := pkTok.(string)
			if !ok {
				return nil, false
			}
			if pkgKey != "" {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return nil, false
				}
				continue
			}
			afterKey := int(dec.InputOffset())
			var rawRoot json.RawMessage
			if err := dec.Decode(&rawRoot); err != nil {
				return nil, false
			}
			end := int(dec.InputOffset())
			colon := bytes.IndexByte(lockData[afterKey:end], ':')
			if colon < 0 {
				return nil, false
			}
			valStart := afterKey + colon + 1
			for valStart < end && (lockData[valStart] == ' ' || lockData[valStart] == '\t' || lockData[valStart] == '\r' || lockData[valStart] == '\n') {
				valStart++
			}
			var out bytes.Buffer
			out.Grow(len(lockData) + len(encodedRoot))
			out.Write(lockData[:valStart])
			out.Write(encodedRoot)
			out.Write(lockData[end:])
			return out.Bytes(), true
		}
		return nil, false
	}
	return nil, false
}

func readNPMProject(root string, u Unit, tool Tool) ([]npmPackage, error) {
	fsRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer fsRoot.Close()
	data, err := fsRoot.ReadFile(u.Manifest)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{u.Manifest: data}
	for _, file := range u.RequiredFiles {
		if toolchain.RuntimeFile(filepath.Base(file)) {
			pin, err := fsRoot.ReadFile(file)
			if err != nil {
				return nil, err
			}
			files[file] = pin
		}
	}
	if err := toolchain.Check(files, u.Manifest, tool.RuntimeVersionOutput, tool.VersionOutput); err != nil {
		return nil, err
	}
	lockData, err := fsRoot.ReadFile(u.Lockfile)
	if err != nil {
		return nil, err
	}
	return parseNPMLockAndManifest(data, lockData, tool)
}

func parseNPMProject(data, lockData []byte, tool Tool) ([]npmPackage, error) {
	if err := toolchain.Check(map[string][]byte{"package.json": data}, "package.json", tool.RuntimeVersionOutput, tool.VersionOutput); err != nil {
		return nil, err
	}
	return parseNPMLockAndManifest(data, lockData, tool)
}

func parseNPMLockAndManifest(data, lockData []byte, tool Tool) ([]npmPackage, error) {
	var manifest npmManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	if len(manifest.Workspaces) != 0 && string(manifest.Workspaces) != "null" {
		return nil, errors.New("npm workspaces require a separately validated adapter")
	}
	for _, rawCfg := range []json.RawMessage{manifest.Overrides, manifest.Resolutions} {
		trimmed := strings.TrimSpace(string(rawCfg))
		if trimmed == "" || trimmed == "null" {
			continue
		}
		var entries map[string]any
		if err := json.Unmarshal(rawCfg, &entries); err != nil || len(entries) > 0 {
			return nil, errors.New("dependency overrides/resolutions require a separately validated adapter")
		}
	}
	for _, requirements := range []map[string]string{manifest.Dependencies, manifest.DevDependencies, manifest.OptionalDependencies, manifest.PeerDependencies} {
		for name, constraint := range requirements {
			if !validNPMName(name) {
				return nil, errors.New("invalid npm package name")
			}
			if _, err := semver.NPM.ParseConstraint(constraint); err != nil {
				return nil, fmt.Errorf("non-registry dependency %s is not supported by this adapter", name)
			}
		}
	}
	var lock npmLock
	if err := json.Unmarshal(lockData, &lock); err != nil {
		return nil, err
	}
	base, exists := lock.Packages[""]
	if lock.LockfileVersion != 3 || !exists {
		return nil, errors.New("only npm package-lock format 3 is validated by this adapter")
	}
	if !maps.Equal(base.Dependencies, manifest.Dependencies) || !maps.Equal(base.DevDependencies, manifest.DevDependencies) ||
		!maps.Equal(base.OptionalDependencies, manifest.OptionalDependencies) || !maps.Equal(base.PeerDependencies, manifest.PeerDependencies) {
		return nil, errors.New("manifest and lockfile root requirements differ")
	}
	var packages []npmPackage
	for location, p := range lock.Packages {
		if location == "" {
			continue
		}
		if p.Link || !safePath(location) || !strings.Contains("/"+location, "/node_modules/") {
			return nil, fmt.Errorf("unsupported local/workspace dependency %q", location)
		}
		name := location[strings.LastIndex("/"+location, "/node_modules/")+len("/node_modules/")-1:]
		if !validNPMName(name) {
			return nil, errors.New("unsupported locked package identity")
		}
		if p.Name != "" && p.Name != name {
			return nil, errors.New("aliased lockfile entries require a separately validated adapter")
		}
		if _, err := semver.NPM.Parse(p.Version); err != nil {
			return nil, err
		}
		parsed, err := url.Parse(p.Resolved)
		if err != nil || !approvedNPMLocation(parsed, tool.RegistryOrigin) || !validIntegrity(p.Integrity) {
			return nil, fmt.Errorf("dependency %s lacks a supported registry source/integrity hash", name)
		}
		key, err := purl.FromString("pkg:npm/" + name + "@" + p.Version)
		if err != nil {
			return nil, err
		}
		packages = append(packages, npmPackage{Path: location, Name: name, Version: p.Version, Purl: key.ToString(), Resolved: p.Resolved})
	}
	slices.SortFunc(packages, func(a, b npmPackage) int { return strings.Compare(a.Path, b.Path) })
	return packages, nil
}

func computeNPMUpdates(before, after []npmPackage) []Update {
	beforeByPath := make(map[string]npmPackage, len(before))
	for _, p := range before {
		beforeByPath[p.Path] = p
	}
	afterByPath := make(map[string]npmPackage, len(after))
	updates := []Update{}
	for _, p := range after {
		afterByPath[p.Path] = p
		if old, ok := beforeByPath[p.Path]; ok {
			if old.Version != p.Version || old.Name != p.Name {
				updates = append(updates, Update{Name: p.Name, From: old.Version, To: p.Version})
			}
		} else {
			updates = append(updates, Update{Name: p.Name, From: "", To: p.Version})
		}
	}
	for _, old := range before {
		if _, ok := afterByPath[old.Path]; !ok {
			updates = append(updates, Update{Name: old.Name, From: old.Version, To: ""})
		}
	}
	slices.SortFunc(updates, func(a, b Update) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if c := strings.Compare(a.From, b.From); c != 0 {
			return c
		}
		return strings.Compare(a.To, b.To)
	})
	return updates
}

func (b NPMBackend) Prepare(ctx context.Context, repository, sha, manifest string, selected []string, level string) (Unit, error) {
	u, err := b.PrepareMetadata(ctx, repository, sha, manifest, selected, level)
	if err != nil {
		return Unit{}, err
	}
	if err := b.Validate(u); err != nil {
		return Unit{}, err
	}
	return u, nil
}

// PrepareMetadata reads committed dependency data and authoritative policy only.
// Controllers can discover units without installing or executing native tools.
func (b NPMBackend) PrepareMetadata(ctx context.Context, repository, sha, manifest string, selected []string, level string) (Unit, error) {
	if b.Match == nil {
		return Unit{}, ErrAdvisoryEvidence
	}
	u, err := prepareNPMUnit(ctx, repository, sha, manifest, selected, level, b.AllowedOrigins)
	if err != nil {
		return Unit{}, err
	}
	for _, file := range u.RequiredFiles {
		if name := path.Base(file); name != "package.json" && name != "package-lock.json" && !toolchain.RuntimeFile(name) {
			return Unit{}, errors.New("managed npm metadata requires an independent module without repository manager/runtime controls")
		}
	}
	home, err := os.MkdirTemp("", "hibou-npm-prepare-")
	if err != nil {
		return Unit{}, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	blobs, err := readCommittedBlobs(ctx, repository, home, sha, u.RequiredFiles)
	if err != nil {
		return Unit{}, err
	}
	if err := toolchain.Check(blobs, u.Manifest, b.Tool.RuntimeVersionOutput, b.Tool.VersionOutput); err != nil {
		return Unit{}, err
	}
	packages, err := parseNPMLockAndManifest(blobs[u.Manifest], blobs[u.Lockfile], b.Tool)
	if err != nil {
		return Unit{}, err
	}
	matches, err := b.matchInventory(ctx, packages)
	if err != nil {
		return Unit{}, err
	}
	u.DirectPackages, u.Advisories, err = directNPMPackages(blobs[u.Manifest], packages, matches, selected)
	if err != nil {
		return Unit{}, err
	}
	ids := map[string]bool{}
	for _, entry := range matches {
		for _, a := range entry.Advisories {
			if !a.active() {
				continue
			}
			if len(selected) == 0 || slices.Contains(selected, a.CanonicalID) {
				if _, err := a.OSV(); err != nil {
					return Unit{}, fmt.Errorf("%w: %w", ErrAdvisoryEvidence, err)
				}
				ids[a.CanonicalID] = true
			}
		}
	}
	u.Vulns = nil
	for id := range ids {
		u.Vulns = append(u.Vulns, id)
	}
	slices.Sort(u.Vulns)
	if len(u.Vulns) == 0 {
		return Unit{}, errors.New("no actionable selected advisories in this committed module")
	}
	return u, nil
}

func DiscoverNPMManifests(ctx context.Context, repository, sha string) ([]string, error) {
	if !validSHA(sha) {
		return nil, errors.New("full commit SHA required")
	}
	home, err := os.MkdirTemp("", "hibou-module-discovery-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	out, err := gitOutput(ctx, repository, home, "ls-tree", "-r", "--name-only", "-z", sha)
	if err != nil {
		return nil, err
	}
	var manifests []string
	for _, file := range strings.Split(string(out), "\x00") {
		if path.Base(file) == "package.json" && safePath(file) && !strings.Contains("/"+file, "/node_modules/") && !strings.Contains("/"+file, "/vendor/") {
			manifests = append(manifests, file)
			if len(manifests) > MaxUnits {
				return nil, errors.New("too many npm modules; narrow the selected manifest paths")
			}
		}
	}
	slices.Sort(manifests)
	return manifests, nil
}

func validIntegrity(value string) bool {
	for _, hash := range strings.Fields(value) {
		kind, encoded, ok := strings.Cut(hash, "-")
		if !ok {
			return false
		}
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return false
		}
		if (kind == "sha512" && len(data) == 64) || (kind == "sha256" && len(data) == 32) || (kind == "sha1" && len(data) == 20) {
			return true
		}
	}
	return false
}

// PrepareNPM binds one selected independent module to committed inputs. It does
// not read dirty working-tree files or execute a package manager.
func PrepareNPM(ctx context.Context, repository, sha, manifest string, vulns []string, level string) (Unit, error) {
	return prepareNPMUnit(ctx, repository, sha, manifest, vulns, level, nil)
}

func prepareNPMUnit(ctx context.Context, repository, sha, manifest string, vulns []string, level string, allowedOrigins []string) (Unit, error) {
	if !validSHA(sha) || !safePath(manifest) || path.Base(manifest) != "package.json" {
		return Unit{}, errors.New("invalid npm source target")
	}
	home, err := os.MkdirTemp("", "hibou-remediation-discovery-")
	if err != nil {
		return Unit{}, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	manifestDir := path.Dir(manifest)
	u := Unit{
		ID: manifestDir, Manager: "npm", Manifest: manifest,
		Lockfile: path.Join(manifestDir, "package-lock.json"), Vulns: slices.Clone(vulns),
		UpgradeLevel: level, InputSHA256: map[string]string{},
	}
	// List committed files in the module's own directory plus ancestor dirs (for
	// inherited .npmrc/.yarnrc or runtime pins) without rejecting unrelated
	// monorepo/polyglot subdirectories.
	lsArgs := []string{"ls-tree", "-z", sha}
	if manifestDir != "." {
		lsArgs = append(lsArgs, "--", manifestDir+"/")
	}
	listing, err := gitOutput(ctx, repository, home, lsArgs...)
	if err != nil {
		return Unit{}, err
	}
	var want []string
	for _, file := range parseTreePaths(listing) {
		base := path.Base(file)
		if path.Dir(file) == manifestDir && managerControlFile("npm", "package.json", base) && base != ".npmrc" {
			want = append(want, file)
		}
	}
	// Also inspect ancestor directories for .npmrc/.yarnrc or nearest runtime pins.
	allListing, err := gitOutput(ctx, repository, home, "ls-tree", "-r", "--name-only", "-z", sha)
	if err != nil {
		return Unit{}, err
	}
	allSet := map[string]bool{}
	for _, f := range strings.Split(string(allListing), "\x00") {
		if f != "" {
			allSet[f] = true
		}
	}
	var npmrcFiles []string
	for dir := manifestDir; ; dir = path.Dir(dir) {
		for _, ctrl := range []string{".yarnrc", ".yarnrc.yml"} {
			candidate := path.Join(dir, ctrl)
			if allSet[candidate] {
				return Unit{}, fmt.Errorf("repository registry control %s requires an approved registry-configuration adapter", candidate)
			}
		}
		npmrcPath := path.Join(dir, ".npmrc")
		if allSet[npmrcPath] {
			if len(allowedOrigins) == 0 {
				return Unit{}, fmt.Errorf("repository registry control %s requires an approved registry-configuration adapter", npmrcPath)
			}
			npmrcFiles = append(npmrcFiles, npmrcPath)
		}
		if dir == "." {
			break
		}
	}
	if len(npmrcFiles) > 0 {
		npmrcBlobs, err := readCommittedBlobs(ctx, repository, home, sha, npmrcFiles)
		if err != nil {
			return Unit{}, err
		}
		if _, reason := InspectManagedNPMControls(manifest, npmrcBlobs, allowedOrigins); reason != "" {
			return Unit{}, errors.New(reason)
		}
	}
	for _, pinName := range []string{".nvmrc", ".node-version", ".tool-versions"} {
		for dir := manifestDir; ; dir = path.Dir(dir) {
			candidate := path.Join(dir, pinName)
			if allSet[candidate] {
				if !slices.Contains(want, candidate) {
					want = append(want, candidate)
				}
				break
			}
			if dir == "." {
				break
			}
		}
	}
	if !slices.Contains(want, manifest) || !slices.Contains(want, u.Lockfile) {
		return Unit{}, errors.New("npm manifest and package-lock.json are required")
	}
	blobs, err := readCommittedBlobs(ctx, repository, home, sha, want)
	if err != nil {
		return Unit{}, err
	}
	for _, file := range want {
		u.RequiredFiles = append(u.RequiredFiles, file)
		u.InputSHA256[file] = digest(blobs[file])
	}
	u.WritableFiles = []string{u.Manifest, u.Lockfile}
	slices.Sort(u.RequiredFiles)
	return u, nil
}

func directNPMPackages(manifestData []byte, packages []npmPackage, matches map[string]AdvisoryMatch, selected []string) ([]DirectPackage, []PackageAdvisory, error) {
	var manifest npmManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return nil, nil, err
	}
	names := map[string]bool{}
	declared := map[string][]string{}
	for _, deps := range []map[string]string{manifest.Dependencies, manifest.DevDependencies, manifest.OptionalDependencies} {
		for name, constraint := range deps {
			base := strings.TrimPrefix(strings.TrimPrefix(constraint, "^"), "~")
			simple := toolchain.ExactVersion.MatchString(base)
			if previous, exists := names[name]; exists {
				simple = simple && previous
			}
			names[name] = simple
			declared[name] = append(declared[name], constraint)
		}
	}
	var result []DirectPackage
	var unitAdvisories []PackageAdvisory
	seenUnitAdv := map[string]bool{}
	for _, p := range packages {
		entryMatch := matches[p.Purl]
		canSelect, isDeclared := names[p.Name]
		isDirect := isDeclared && p.Path == "node_modules/"+p.Name
		via := ""
		if !isDirect {
			via = p.Name + "@" + p.Version
		}
		advisories := packageAdvisoriesFromMatch(entryMatch, selected, via, "npm", p.Name)
		for _, adv := range advisories {
			key := adv.ID + "\x00" + adv.Via
			if !seenUnitAdv[key] {
				seenUnitAdv[key] = true
				unitAdvisories = append(unitAdvisories, adv)
			}
		}
		if !isDirect {
			continue
		}
		entry := DirectPackage{
			Name:             p.Name,
			Version:          p.Version,
			CanSelectVersion: canSelect,
			Declared:         strings.Join(declared[p.Name], " / "),
			MinSafeVersion:   computeMinSafeVersion("npm", p.Name, p.Version, entryMatch.Advisories, selected, semver.NPM),
			Advisories:       advisories,
		}
		if signal := entryMatch.Signals; freshRecommendation(signal) {
			entry.RecommendedVersion = signal.RecommendedVersion
			entry.RecommendationFetchedAt = signal.FetchedAt
		}
		result = append(result, entry)
	}
	slices.SortFunc(result, func(a, b DirectPackage) int { return strings.Compare(a.Name, b.Name) })
	sortPackageAdvisories(unitAdvisories)
	return result, unitAdvisories, nil
}

// pinNPMTargets constrains planning to exact targets, retaining the original
// declaration style for restoration before the final native install. It never
// rewrites locked versions by string replacement.
func pinNPMTargets(ctx context.Context, root string, u Unit, baseline []npmPackage, matches map[string]AdvisoryMatch, match MatchPackages, activeVulns []string) (map[string]string, error) {
	if len(u.VersionTargets) == 0 {
		return nil, nil
	}
	fsRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer fsRoot.Close()
	data, err := fsRoot.ReadFile(u.Manifest)
	if err != nil {
		return nil, err
	}
	var manifest npmManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	byName := map[string]npmPackage{}
	for _, p := range baseline {
		if p.Path == "node_modules/"+p.Name {
			byName[p.Name] = p
		}
	}
	seen := map[string]bool{}
	declarations := map[string]string{}
	var targetPurls []string
	targetByPurl := map[string]VersionTarget{}
	baselineIDsByPurl := map[string]map[string]bool{}
	edited := false
	for _, target := range u.VersionTargets {
		current, ok := byName[target.Name]
		if !ok || seen[target.Name] {
			return nil, errors.New("version targets must identify distinct direct dependencies")
		}
		seen[target.Name] = true
		if target.Mode == "skip" {
			if target.AllowPartial {
				return nil, errors.New("partial remediation requires an explicit exact version target")
			}
			if target.Version != "" && target.Version != current.Version {
				return nil, fmt.Errorf("skipped target %s version must match baseline %s", target.Name, current.Version)
			}
			continue
		}
		if target.AllowPartial && target.Mode != "exact" {
			return nil, errors.New("partial remediation requires an explicit exact version target")
		}
		if (target.Mode != "exact" && target.Mode != "gossip") || !toolchain.ExactVersion.MatchString(target.Version) {
			return nil, errors.New("version target must be an exact published version, not a range or tag")
		}
		parsed, err := semver.NPM.Parse(target.Version)
		if err != nil {
			return nil, err
		}
		if parsed.IsPrerelease() && !target.AllowPrerelease {
			return nil, errors.New("prerelease targets need explicit acknowledgment")
		}
		cmp, diff, err := semver.NPM.Difference(current.Version, target.Version)
		level, levelErr := parseUpgradeLevel(u.UpgradeLevel)
		if err != nil || levelErr != nil || cmp >= 0 || !level.Allows(diff) {
			return nil, fmt.Errorf("version target for %s violates upgrade policy or does not advance the package", target.Name)
		}
		if target.Mode == "gossip" {
			signal := matches[current.Purl].Signals
			if !freshRecommendation(signal) || signal.RecommendedVersion != target.Version {
				return nil, errors.New("deps.dev suggestion is missing, stale or changed; refresh the draft")
			}
		}
		found := false
		for group, deps := range map[string]map[string]string{"dependencies": manifest.Dependencies, "devDependencies": manifest.DevDependencies, "optionalDependencies": manifest.OptionalDependencies} {
			original, ok := deps[target.Name]
			if !ok {
				continue
			}
			prefix := ""
			base := original
			if strings.HasPrefix(original, "^") || strings.HasPrefix(original, "~") {
				prefix, base = original[:1], original[1:]
			}
			if !toolchain.ExactVersion.MatchString(base) {
				return nil, errors.New("manual version selection for complex declared ranges is not yet supported")
			}
			key := group + "." + escapeSJSONKey(target.Name)
			declarations[key] = prefix + target.Version
			data, err = sjson.SetBytes(data, key, target.Version)
			if err != nil {
				return nil, err
			}
			found = true
			edited = true
		}
		if !found {
			return nil, errors.New("manual target is not a direct declared dependency")
		}
		key, err := purl.FromString(current.Purl)
		if err != nil {
			return nil, err
		}
		key.Version = target.Version
		tp := key.ToString()
		targetPurls = append(targetPurls, tp)
		targetByPurl[tp] = target
		baseIDs := map[string]bool{}
		for _, adv := range matches[current.Purl].Advisories {
			if adv.active() {
				baseIDs[adv.CanonicalID] = true
			}
		}
		baselineIDsByPurl[tp] = baseIDs
	}
	if len(targetPurls) > 0 {
		approved, err := checkedMatches(ctx, match, targetPurls)
		if err != nil {
			return nil, err
		}
		for _, entry := range approved {
			if entry.Decision != "allow" {
				return nil, fmt.Errorf("chosen target violates package policy: %s", entry.Reason)
			}
			t := targetByPurl[entry.Purl]
			baseIDs := baselineIDsByPurl[entry.Purl]
			for _, advisory := range entry.Advisories {
				if !advisory.active() {
					continue
				}
				if t.AllowPartial {
					if !baseIDs[advisory.CanonicalID] {
						return nil, fmt.Errorf("chosen version introduces advisory %s", advisory.CanonicalID)
					}
					continue
				}
				if slices.Contains(activeVulns, advisory.CanonicalID) {
					return nil, errors.New("chosen version still has a selected vulnerability")
				}
			}
		}
	}
	if edited {
		if err := fsRoot.WriteFile(u.Manifest, data, 0o600); err != nil {
			return nil, err
		}
	}
	return declarations, nil
}

func restoreNPMDeclarations(root string, u Unit, declarations map[string]string) error {
	fsRoot, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer fsRoot.Close()
	data, err := fsRoot.ReadFile(u.Manifest)
	if err != nil {
		return err
	}
	for key, value := range declarations {
		data, err = sjson.SetBytes(data, key, value)
		if err != nil {
			return err
		}
	}
	return fsRoot.WriteFile(u.Manifest, data, 0o600)
}

func freshRecommendation(signal *MatchSignals) bool {
	if signal == nil || signal.FetchedAt.IsZero() {
		return false
	}
	age := time.Since(signal.FetchedAt)
	return age >= -5*time.Minute && age <= 24*time.Hour
}

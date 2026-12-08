// Package scalibrplan isolates OSV-SCALIBR guidedremediation (and its
// transitive TUI dependencies) from the headless remediation contract and
// API server packages.
package scalibrplan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"deps.dev/util/resolve"
	"deps.dev/util/semver"
	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/clients/resolution"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/guidedremediation"
	"github.com/google/osv-scalibr/guidedremediation/options"
	"github.com/google/osv-scalibr/guidedremediation/strategy"
	"github.com/google/osv-scalibr/guidedremediation/upgrade"
	"github.com/google/osv-scalibr/inventory"
	purl "github.com/package-url/packageurl-go"

	"github.com/hibouhq/hibou/internal/remediation"
	"github.com/hibouhq/hibou/internal/version"
)

type safeRegistryTransport struct {
	base         http.RoundTripper
	allowHTTP    bool
	allowedHosts []string
	maxBodyBytes int64
	checkRequest func(context.Context, *url.URL) error
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func (t safeRegistryTransport) isAllowedURL(u *url.URL) bool {
	if u == nil || u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !t.allowHTTP || !isLoopbackHost(host) {
			return false
		}
	default:
		return false
	}
	return slices.Contains(t.allowedHosts, host)
}

func (t safeRegistryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.isAllowedURL(req.URL) {
		return nil, fmt.Errorf("registry request to unapproved host %q is forbidden", req.URL.Hostname())
	}
	if t.checkRequest != nil {
		if err := t.checkRequest(req.Context(), req.URL); err != nil {
			return nil, err
		}
	}
	clone := req.Clone(req.Context())
	// Strip credentials so ~/.m2/settings.xml or ambient auth never leaves the host.
	clone.Header.Del("Authorization")
	clone.Header.Del("Proxy-Authorization")
	clone.Header.Del("Cookie")
	if clone.Header.Get("User-Agent") == "" {
		clone.Header.Set("User-Agent", "hibou/"+version.Version)
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(clone)
	if err != nil {
		return nil, err
	}
	if t.maxBodyBytes > 0 && resp.Body != nil {
		resp.Body = &boundedReadCloser{rc: resp.Body, remaining: t.maxBodyBytes}
	}
	return resp, nil
}

type boundedReadCloser struct {
	rc        io.ReadCloser
	remaining int64
}

func (b *boundedReadCloser) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var probe [1]byte
		n, err := b.rc.Read(probe[:])
		if n > 0 {
			return 0, errors.New("registry response exceeds size limit")
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.rc.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func (b *boundedReadCloser) Close() error { return b.rc.Close() }

func wrapRegistryHTTPClient(provided *http.Client, baseURL string, checkRequest func(context.Context, *url.URL) error, extraAllowedHosts ...string) (*http.Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("invalid registry base URL")
	}
	allowedHosts := make([]string, 0, 1+len(extraAllowedHosts))
	allowedHosts = append(allowedHosts, strings.ToLower(u.Hostname()))
	for _, h := range extraAllowedHosts {
		if lh := strings.ToLower(strings.TrimSpace(h)); lh != "" {
			allowedHosts = append(allowedHosts, lh)
		}
	}
	allowHTTP := provided != nil && u.Scheme == "http" && isLoopbackHost(u.Hostname())
	if u.Scheme == "http" && !allowHTTP {
		return nil, errors.New("HTTPS registry URL required")
	}
	var baseTransport http.RoundTripper
	timeout := 30 * time.Second
	if provided != nil {
		baseTransport = provided.Transport
		if provided.Timeout > 0 {
			timeout = provided.Timeout
		}
	} else {
		if u.Scheme != "https" {
			return nil, errors.New("HTTPS registry URL required")
		}
		baseTransport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       30 * time.Second,
		}
	}
	rt := safeRegistryTransport{
		base:         baseTransport,
		allowHTTP:    allowHTTP,
		allowedHosts: allowedHosts,
		maxBodyBytes: remediation.MaxInputBytes,
		checkRequest: checkRequest,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: rt,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || !rt.isAllowedURL(req.URL) {
				return errors.New("registry redirect left approved host")
			}
			if provided != nil && provided.CheckRedirect != nil {
				return provided.CheckRedirect(req, via)
			}
			return nil
		},
	}, nil
}

// PlanNPMManifest resolves vulnerability upgrades in package.json using
// OSV-SCALIBR with strict context-bound clients and no built-in relocking.
func PlanNPMManifest(ctx context.Context, root string, unit remediation.Unit, resolver resolve.Client, enricherClient enricher.Enricher) ([]remediation.Update, error) {
	if resolver == nil || enricherClient == nil {
		return nil, errors.New("SCALIBR requires an approved resolver and vulnerability enricher")
	}
	if unit.Manager != "npm" || filepath.Base(unit.Manifest) != "package.json" {
		return nil, errors.New("npm remediation requires package.json")
	}
	level, err := ParseUpgradeLevel(unit.UpgradeLevel)
	if err != nil {
		return nil, err
	}
	fsRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer fsRoot.Close()
	data, err := fsRoot.ReadFile(unit.Manifest)
	if err != nil {
		return nil, err
	}
	var manifest struct {
		PackageManager string `json:"packageManager"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	if manifest.PackageManager != "" && !strings.HasPrefix(manifest.PackageManager, "npm@") {
		return nil, errors.New("manifest declares another package manager; npm substitution is forbidden")
	}
	guard := &resolutionGuard{ctx: ctx}
	opts := options.FixVulnsOptions{
		Manifest:           filepath.Join(root, filepath.FromSlash(unit.Manifest)),
		ProjectRoot:        root,
		Strategy:           strategy.StrategyRelax,
		NoIntroduce:        true,
		ResolveClient:      &guardedResolver{Client: resolver, guard: guard},
		VulnEnricher:       guardedEnricher{Enricher: enricherClient, guard: guard},
		RemediationOptions: options.DefaultRemediationOptions(),
	}
	return runFixVulns(ctx, opts, unit, level, guard)
}

// PlanMavenManifest resolves vulnerability upgrades in a Maven pom.xml using OSV-SCALIBR.
func PlanMavenManifest(ctx context.Context, root string, unit remediation.Unit, mavenURL string, httpClient *http.Client, enricherClient enricher.Enricher) ([]remediation.Update, error) {
	if unit.Manager != "maven" || filepath.Base(unit.Manifest) != "pom.xml" {
		return nil, errors.New("maven remediation requires pom.xml")
	}
	if enricherClient == nil {
		return nil, errors.New("SCALIBR requires an approved vulnerability enricher")
	}
	level, err := ParseUpgradeLevel(unit.UpgradeLevel)
	if err != nil {
		return nil, err
	}
	if mavenURL == "" {
		mavenURL = "https://repo.maven.apache.org/maven2"
	}
	var mavenCheck func(context.Context, *url.URL) error
	if me, ok := enricherClient.(remediation.MatchEnricher); ok && me.Match != nil {
		mavenCheck = newMavenURLNamespaceGuard(mavenURL, me.Match)
	}
	safeClient, err := wrapRegistryHTTPClient(httpClient, mavenURL, mavenCheck)
	if err != nil {
		return nil, err
	}
	mavenRegistryURL := mavenURL
	if mavenURL == "https://repo.maven.apache.org/maven2" {
		origins := []string{"https://repo1.maven.apache.org/maven2"}
		if unit.RegistryOrigin != "" && unit.RegistryOrigin != mavenURL && unit.RegistryOrigin != "https://repo1.maven.apache.org/maven2" {
			origins = append(origins, unit.RegistryOrigin)
		}
		mavenRegistryURL = mavenURL + "[" + strings.Join(origins, ",") + "]"
	}
	mavenAPI, err := datasource.NewMavenRegistryAPIClient(ctx, datasource.MavenRegistry{URL: mavenRegistryURL, ReleasesEnabled: true}, "", true, safeClient, nil)
	if err != nil {
		return nil, err
	}
	var resolver resolve.Client = resolution.NewMavenRegistryClientWithAPI(mavenAPI)
	if me, ok := enricherClient.(remediation.MatchEnricher); ok && me.Match != nil {
		resolver = &namespaceGuardResolver{Client: resolver, match: me.Match, checked: map[string]bool{}}
	}
	guard := &resolutionGuard{ctx: ctx}
	opts := options.FixVulnsOptions{
		Manifest:           filepath.Join(root, filepath.FromSlash(unit.Manifest)),
		ProjectRoot:        root,
		Strategy:           strategy.StrategyOverride,
		NoIntroduce:        true,
		ResolveClient:      &guardedResolver{Client: resolver, guard: guard},
		MavenClient:        mavenAPI,
		VulnEnricher:       guardedEnricher{Enricher: enricherClient, guard: guard},
		RemediationOptions: options.DefaultRemediationOptions(),
	}
	return runFixVulns(ctx, opts, unit, level, guard)
}

func newMavenURLNamespaceGuard(baseURL string, match remediation.MatchPackages) func(context.Context, *url.URL) error {
	basePath := ""
	if parsed, err := url.Parse(baseURL); err == nil {
		basePath = strings.TrimRight(parsed.Path, "/")
	}
	var mu sync.Mutex
	checked := map[string]bool{}
	return func(ctx context.Context, u *url.URL) error {
		rel := strings.TrimPrefix(u.Path, basePath)
		segs := strings.Split(strings.Trim(rel, "/"), "/")
		var group, artifact string
		switch {
		case len(segs) >= 3 && segs[len(segs)-1] == "maven-metadata.xml":
			artifact = segs[len(segs)-2]
			group = strings.Join(segs[:len(segs)-2], ".")
		case len(segs) >= 4:
			artifact = segs[len(segs)-3]
			group = strings.Join(segs[:len(segs)-3], ".")
		default:
			return errors.New("invalid maven registry path")
		}
		if group == "" || artifact == "" || strings.Contains(group, "..") || strings.Contains(artifact, "..") {
			return errors.New("invalid maven artifact coordinate")
		}
		pkgPURL := purl.NewPackageURL(purl.TypeMaven, group, artifact, "0.0.0", nil, "").ToString()
		mu.Lock()
		ok := checked[pkgPURL]
		mu.Unlock()
		if ok {
			return nil
		}
		if err := remediation.CheckPackageNamespace(ctx, match, pkgPURL); err != nil {
			return err
		}
		mu.Lock()
		checked[pkgPURL] = true
		mu.Unlock()
		return nil
	}
}

// PlanPythonManifest resolves vulnerability upgrades in a Python requirements*.txt manifest using OSV-SCALIBR.
func PlanPythonManifest(ctx context.Context, root string, unit remediation.Unit, pypiURL string, httpClient *http.Client, enricherClient enricher.Enricher) ([]remediation.Update, error) {
	if unit.Manager != "python" || !remediation.IsPythonRequirementsName(filepath.Base(unit.Manifest)) {
		return nil, errors.New("python remediation requires a requirements*.txt manifest")
	}
	if enricherClient == nil {
		return nil, errors.New("SCALIBR requires an approved vulnerability enricher")
	}
	level, err := ParseUpgradeLevel(unit.UpgradeLevel)
	if err != nil {
		return nil, err
	}
	if pypiURL == "" {
		pypiURL = "https://pypi.org/simple"
	}
	safeClient, err := wrapRegistryHTTPClient(httpClient, pypiURL, nil, "files.pythonhosted.org")
	if err != nil {
		return nil, err
	}
	resolver, err := resolution.NewPyPIRegistryClient(pypiURL, "", safeClient)
	if err != nil {
		return nil, err
	}
	var resolveClient resolve.Client = resolver
	if floor := newPythonFloorResolver(resolver, unit.DirectPackages); floor != nil {
		resolveClient = floor
	}
	if me, ok := enricherClient.(remediation.MatchEnricher); ok && me.Match != nil {
		resolveClient = &namespaceGuardResolver{Client: resolveClient, match: me.Match, checked: map[string]bool{}}
	}
	guard := &resolutionGuard{ctx: ctx}
	opts := options.FixVulnsOptions{
		Manifest:           filepath.Join(root, filepath.FromSlash(unit.Manifest)),
		ProjectRoot:        root,
		Strategy:           strategy.StrategyRelax,
		NoIntroduce:        true,
		ResolveClient:      &guardedResolver{Client: resolveClient, guard: guard},
		VulnEnricher:       guardedEnricher{Enricher: enricherClient, guard: guard},
		RemediationOptions: options.DefaultRemediationOptions(),
	}
	return runFixVulns(ctx, opts, unit, level, guard)
}

var pypiNormalizeRE = regexp.MustCompile(`[-_.]+`)

func normalizePyPIName(name string) string {
	return pypiNormalizeRE.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// pythonFloorResolver drops historical concrete versions older than each direct
// dependency's current version so osv-scalibr@v0.5.3 PythonRelaxer.Relax does
// not compare against vers[0] due to its shadowed lastIdx loop variable.
type pythonFloorResolver struct {
	resolve.Client
	minVersions map[string]*semver.Version
}

func newPythonFloorResolver(base resolve.Client, pkgs []remediation.DirectPackage) *pythonFloorResolver {
	mins := make(map[string]*semver.Version)
	for _, pkg := range pkgs {
		if sv, err := semver.PyPI.Parse(pkg.Version); err == nil {
			mins[normalizePyPIName(pkg.Name)] = sv
		}
	}
	if len(mins) == 0 {
		return nil
	}
	return &pythonFloorResolver{Client: base, minVersions: mins}
}

func (r *pythonFloorResolver) Versions(ctx context.Context, k resolve.PackageKey) ([]resolve.Version, error) {
	versions, err := r.Client.Versions(ctx, k)
	if err != nil {
		return nil, err
	}
	floor, ok := r.minVersions[normalizePyPIName(k.Name)]
	if !ok {
		return versions, nil
	}
	filtered := make([]resolve.Version, 0, len(versions))
	for _, v := range versions {
		if v.VersionType != resolve.Concrete {
			filtered = append(filtered, v)
			continue
		}
		if sv, parseErr := semver.PyPI.Parse(v.Version); parseErr == nil && sv.Compare(floor) >= 0 {
			filtered = append(filtered, v)
		}
	}
	return filtered, nil
}

func runFixVulns(ctx context.Context, opts options.FixVulnsOptions, unit remediation.Unit, level upgrade.Level, guard *resolutionGuard) ([]remediation.Update, error) {
	opts.ExplicitVulns = append([]string(nil), unit.Vulns...)
	if opts.UpgradeConfig == nil {
		opts.UpgradeConfig = upgrade.NewConfig()
	}
	opts.UpgradeConfig.SetDefault(level)
	for _, target := range unit.VersionTargets {
		if target.Mode == "skip" && target.Name != "" {
			opts.UpgradeConfig.Set(target.Name, upgrade.None)
		}
	}
	result, err := guidedremediation.FixVulns(opts)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(ctx.Err(), guard.err()); err != nil {
		return nil, fmt.Errorf("incomplete dependency resolution: %w", err)
	}
	if len(result.Errors) != 0 {
		return nil, errors.New("SCALIBR reported unresolved dependency requirements")
	}
	updates := []remediation.Update{}
	for _, patch := range result.Patches {
		if len(patch.Introduced) != 0 {
			return nil, errors.New("SCALIBR patch introduces vulnerabilities")
		}
		for _, update := range patch.PackageUpdates {
			updates = append(updates, remediation.Update{Name: update.Name, From: update.VersionFrom, To: update.VersionTo})
		}
	}
	return updates, nil
}

// ParseUpgradeLevel maps Hibou upgrade level strings onto SCALIBR's upgrade.Level.
func ParseUpgradeLevel(level string) (upgrade.Level, error) {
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

// Upstream v0.5.3 starts work with context.Background and may log metadata
// failures while continuing. Bind every injectable client to the job context
// and retain failures so incomplete resolution cannot yield a ready artifact.
type resolutionGuard struct {
	ctx     context.Context
	mu      sync.Mutex
	failure error
}

func (g *resolutionGuard) record(err error) {
	if err != nil {
		g.mu.Lock()
		if g.failure == nil {
			g.failure = err
		}
		g.mu.Unlock()
	}
}

func (g *resolutionGuard) err() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.failure
}

type guardedResolver struct {
	resolve.Client
	guard *resolutionGuard
}

func (r *guardedResolver) Version(_ context.Context, k resolve.VersionKey) (resolve.Version, error) {
	v, err := r.Client.Version(r.guard.ctx, k)
	r.guard.record(err)
	return v, err
}

func (r *guardedResolver) Versions(_ context.Context, k resolve.PackageKey) ([]resolve.Version, error) {
	v, err := r.Client.Versions(r.guard.ctx, k)
	r.guard.record(err)
	return v, err
}

func (r *guardedResolver) Requirements(_ context.Context, k resolve.VersionKey) ([]resolve.RequirementVersion, error) {
	v, err := r.Client.Requirements(r.guard.ctx, k)
	r.guard.record(err)
	return v, err
}

func (r *guardedResolver) MatchingVersions(_ context.Context, k resolve.VersionKey) ([]resolve.Version, error) {
	v, err := r.Client.MatchingVersions(r.guard.ctx, k)
	r.guard.record(err)
	return v, err
}

type namespaceGuardResolver struct {
	resolve.Client
	match   remediation.MatchPackages
	mu      sync.Mutex
	checked map[string]bool
}

func (g *namespaceGuardResolver) check(ctx context.Context, k resolve.PackageKey) error {
	var pkgPURL string
	switch k.System {
	case resolve.Maven:
		group, artifact, ok := strings.Cut(k.Name, ":")
		if !ok || group == "" || artifact == "" {
			return fmt.Errorf("invalid maven dependency coordinate %q", k.Name)
		}
		pkgPURL = purl.NewPackageURL(purl.TypeMaven, group, artifact, "0.0.0", nil, "").ToString()
	case resolve.PyPI:
		norm := normalizePyPIName(k.Name)
		if norm == "" {
			return fmt.Errorf("invalid python dependency name %q", k.Name)
		}
		pkgPURL = purl.NewPackageURL(purl.TypePyPi, "", norm, "0.0.0", nil, "").ToString()
	default:
		return fmt.Errorf("unsupported registry ecosystem %v", k.System)
	}
	g.mu.Lock()
	if g.checked[pkgPURL] {
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()
	if err := remediation.CheckPackageNamespace(ctx, g.match, pkgPURL); err != nil {
		return fmt.Errorf("registry namespace approval: %w", err)
	}
	g.mu.Lock()
	g.checked[pkgPURL] = true
	g.mu.Unlock()
	return nil
}

func (g *namespaceGuardResolver) Version(ctx context.Context, k resolve.VersionKey) (resolve.Version, error) {
	if err := g.check(ctx, k.PackageKey); err != nil {
		return resolve.Version{}, err
	}
	return g.Client.Version(ctx, k)
}

func (g *namespaceGuardResolver) Versions(ctx context.Context, k resolve.PackageKey) ([]resolve.Version, error) {
	if err := g.check(ctx, k); err != nil {
		return nil, err
	}
	return g.Client.Versions(ctx, k)
}

func (g *namespaceGuardResolver) Requirements(ctx context.Context, k resolve.VersionKey) ([]resolve.RequirementVersion, error) {
	if err := g.check(ctx, k.PackageKey); err != nil {
		return nil, err
	}
	return g.Client.Requirements(ctx, k)
}

func (g *namespaceGuardResolver) MatchingVersions(ctx context.Context, k resolve.VersionKey) ([]resolve.Version, error) {
	if err := g.check(ctx, k.PackageKey); err != nil {
		return nil, err
	}
	return g.Client.MatchingVersions(ctx, k)
}

type guardedEnricher struct {
	enricher.Enricher
	guard *resolutionGuard
}

func (e guardedEnricher) Enrich(_ context.Context, input *enricher.ScanInput, inv *inventory.Inventory) error {
	err := e.Enricher.Enrich(e.guard.ctx, input, inv)
	e.guard.record(err)
	return err
}

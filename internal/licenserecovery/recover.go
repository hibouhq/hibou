package licenserecovery

import (
	"bufio"
	"bytes"

	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
)

const (
	ReasonNotFound            = "not_found"
	ReasonProviderUnavailable = "provider_unavailable"
	ReasonIntegrityMismatch   = "integrity_mismatch"
	ReasonArtifactUnavailable = "artifact_unavailable"
	ReasonNoLicense           = "no_license"

	maxManifestBytes = 1 << 20
	maxMetadataBytes = 4 << 20
	maxCrateBytes    = 20 << 20
	maxCrateExpanded = 100 << 20
	maxCrateEntries  = 10000
	retryNotFound    = 24 * time.Hour
	retryUnavailable = time.Minute
	retryMismatch    = 30 * 24 * time.Hour
	retryVerified    = 100 * 365 * 24 * time.Hour
)

type Config struct {
	CargoIndexURL       string
	CargoDownloadURL    string
	NpmRegistryURL      string
	GitHubAPIURL        string
	MavenRegistryURL    string
	NuGetRegistryURL    string
	PyPIRegistryURL     string
	RubyGemsRegistryURL string
	GoProxyURL          string
	GoArchiveDir        string
}

type Candidate struct {
	RequireTexts    bool
	Name            string
	Version         string
	Ecosystem       string
	PURL            string
	Binding         license.Binding
	VerifyVersion   bool
	GoProxyApproved bool
	IndexCache      *IndexCache
}

// IndexCache belongs to one repository in one sequential worker pass.
// Cache only successful name-level responses, never a lookup decision.
type IndexCache struct {
	data  map[string][]byte
	bytes int
}

func (r *Recoverer) registryIndex(ctx context.Context, c Candidate, target string) ([]byte, Result, bool) {
	cache := c.IndexCache
	if cache != nil && cache.data[target] != nil {
		return cache.data[target], Result{}, true
	}
	data, result, ok := r.fetch(ctx, c.Binding.Origin, target, maxMetadataBytes, nil)
	if ok && cache != nil && cache.bytes+len(data) <= 2*maxMetadataBytes {
		if cache.data == nil {
			cache.data = make(map[string][]byte)
		}
		cache.data[target] = data
		cache.bytes += len(data)
	}
	return data, result, ok
}

type Result struct {
	Provider string
	Licenses []string
	Reason   string
	Evidence map[string]any
	Retry    time.Duration
}

type Recoverer struct {
	cfg               Config
	privateNamespaces []string
	client            *http.Client
}

func New(cfg Config, privateNamespaces []string) *Recoverer {
	cfg.GoProxyURL = strings.TrimRight(strings.TrimSpace(cfg.GoProxyURL), "/")
	cfg.CargoIndexURL = strings.TrimRight(strings.TrimSpace(cfg.CargoIndexURL), "/")
	cfg.CargoDownloadURL = strings.TrimRight(strings.TrimSpace(cfg.CargoDownloadURL), "/")
	cfg.NpmRegistryURL = strings.TrimRight(strings.TrimSpace(cfg.NpmRegistryURL), "/")
	cfg.MavenRegistryURL = strings.TrimRight(strings.TrimSpace(cfg.MavenRegistryURL), "/")
	cfg.NuGetRegistryURL = strings.TrimRight(strings.TrimSpace(cfg.NuGetRegistryURL), "/")
	cfg.PyPIRegistryURL = strings.TrimRight(strings.TrimSpace(cfg.PyPIRegistryURL), "/")
	cfg.RubyGemsRegistryURL = strings.TrimRight(strings.TrimSpace(cfg.RubyGemsRegistryURL), "/")
	cfg.GitHubAPIURL = strings.TrimRight(strings.TrimSpace(cfg.GitHubAPIURL), "/")
	return &Recoverer{
		cfg:               cfg,
		privateNamespaces: slices.Clone(privateNamespaces),
		client: &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if len(via) > 0 {
					base := via[0].URL
					if req.URL.Scheme != base.Scheme || !strings.EqualFold(req.URL.Host, base.Host) {
						return errors.New("cross-origin redirect rejected")
					}
				}
				return nil
			},
		},
	}
}

func (r *Recoverer) Routes() licenseresolve.Routes {
	return r.cfg.Routes()
}

func (cfg Config) Routes() licenseresolve.Routes {
	return licenseresolve.Routes{
		Go:       cfg.GoProxyURL != "",
		GoLocal:  cfg.GoArchiveDir != "",
		Cargo:    cfg.CargoIndexURL != "" && cfg.CargoDownloadURL != "",
		NPM:      cfg.NpmRegistryURL != "",
		GitHub:   cfg.GitHubAPIURL != "",
		Maven:    cfg.MavenRegistryURL != "",
		NuGet:    cfg.NuGetRegistryURL != "",
		PyPI:     cfg.PyPIRegistryURL != "",
		RubyGems: cfg.RubyGemsRegistryURL != "",
	}
}

func (r *Recoverer) Recover(ctx context.Context, c Candidate) Result {
	route, reason := licenseresolve.Eligible(c.Binding, c.PURL, r.privateNamespaces, r.Routes())
	if reason != "" {
		return Result{
			Provider: c.Binding.Origin,
			Reason:   reason,
			Evidence: map[string]any{"reason": reason, "origin": c.Binding.Origin},
			Retry:    retryNotFound,
		}
	}
	key, _, ok := depsdev.ParsePurl(c.PURL)
	switch key.System {
	case depsdev.SystemNuGet:
		c.Name = strings.ToLower(c.Name)
	case depsdev.SystemPyPI:
		c.Name = depsdev.NormalizePyPIName(c.Name)
	}
	if !ok || key.Name != c.Name || key.Version != c.Version || !strings.EqualFold(key.System, c.Ecosystem) {
		return failureResult(c.Binding.Origin, licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	switch route {
	case licenseresolve.RouteGo:
		return r.recoverGo(ctx, c)
	case licenseresolve.RouteCargo:
		return registryResult(r.recoverCargo(ctx, c))
	case licenseresolve.RouteNPM:
		return registryResult(r.recoverNPM(ctx, c))
	case "maven", "nuget", "pypi", "rubygems":
		if c.RequireTexts {
			return r.registryFiles(ctx, c)
		}
		return r.recoverMetadata(ctx, c)
	case licenseresolve.RouteGitHub:
		return r.recoverGitHub(ctx, c)
	default:
		return Result{
			Provider: c.Binding.Origin,
			Reason:   licenseresolve.ReasonUnsupportedSystem,
			Evidence: map[string]any{"reason": licenseresolve.ReasonUnsupportedSystem, "origin": c.Binding.Origin},
			Retry:    retryNotFound,
		}
	}
}

func registryResult(result Result) Result {
	if result.Reason == "" || result.Reason == ReasonNoLicense {
		result.Evidence["registry_verified"] = true
	}
	return result
}

func (r *Recoverer) recoverCargo(ctx context.Context, c Candidate) Result {
	if !isCleanSegment(c.Name) || !isCleanSegment(c.Version) {
		return failureResult("crates.io", licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	indexPath := cargoIndexPath(c.Name)
	indexData, res, ok := r.registryIndex(ctx, c, r.cfg.CargoIndexURL+"/"+indexPath)
	if !ok {
		return res
	}
	cksum, found := findCargoIndexChecksum(indexData, c.Name, c.Version)
	if !found {
		return failureResult("crates.io", ReasonNotFound, retryNotFound)
	}
	if !strings.EqualFold(cksum, c.Binding.Integrity) {
		return failureResult("crates.io", ReasonIntegrityMismatch, retryMismatch)
	}
	crateURL := r.cfg.CargoDownloadURL + "/" + url.PathEscape(c.Name) + "/" + url.PathEscape(c.Name+"-"+c.Version+".crate")
	crateData, res, ok := r.fetch(ctx, "crates.io", crateURL, maxCrateBytes, nil)
	if !ok {
		return res
	}
	sum := sha256.Sum256(crateData)
	if hex.EncodeToString(sum[:]) != strings.ToLower(cksum) {
		return failureResult("crates.io", ReasonIntegrityMismatch, retryMismatch)
	}
	root := c.Name + "-" + c.Version
	files, ok := packageFiles(crateData, root, "Cargo.toml", "")
	if !ok {
		return failureResult("crates.io", ReasonArtifactUnavailable, retryMismatch)
	}
	out := parseCargoManifest("crates.io", c, files["Cargo.toml"], map[string]any{"origin": "crates.io", "integrity": strings.ToLower(cksum)})
	if file, ok := out.Evidence["license_file"].(string); ok {
		clean, valid := cleanArchivePath(file)
		if !valid || clean == "Cargo.toml" {
			return failureResult("crates.io", ReasonArtifactUnavailable, retryMismatch)
		}
		files, ok = packageFiles(crateData, root, "Cargo.toml", clean)
		if !ok || files[clean] == nil {
			return failureResult("crates.io", ReasonArtifactUnavailable, retryMismatch)
		}
	}
	return withPackageFiles(out, files, "Cargo.toml")
}

func (r *Recoverer) recoverNPM(ctx context.Context, c Candidate) Result {
	escapedName, ok := escapeNPMPackage(c.Name)
	if !ok || !isCleanSegment(c.Version) {
		return failureResult("registry.npmjs.org", licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	pkgURL := r.cfg.NpmRegistryURL + "/" + escapedName
	if !c.VerifyVersion {
		pkgURL += "/" + url.PathEscape(c.Version)
	}
	var data []byte
	var res Result
	if c.VerifyVersion {
		data, res, ok = r.registryIndex(ctx, c, pkgURL)
	} else {
		data, res, ok = r.fetch(ctx, "registry.npmjs.org", pkgURL, maxMetadataBytes, nil)
	}
	if !ok {
		return res
	}
	if c.VerifyVersion {
		// Only disclose the previously approved name. Select the requested
		// version locally and verify its integrity before using the metadata.
		var index struct {
			Name     string
			Versions map[string]json.RawMessage
		}
		if json.Unmarshal(data, &index) != nil || index.Name != c.Name {
			return failureResult("registry.npmjs.org", licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
		}
		data = index.Versions[c.Version]
		if len(data) == 0 {
			return failureResult("registry.npmjs.org", ReasonNotFound, retryNotFound)
		}
	}
	var pkg struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		License json.RawMessage `json:"license"`
		Dist    struct {
			Integrity string `json:"integrity"`
			Tarball   string `json:"tarball"`
		} `json:"dist"`
	}
	if json.Unmarshal(data, &pkg) != nil || pkg.Name != c.Name || pkg.Version != c.Version {
		return failureResult("registry.npmjs.org", licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	matchedIntegrity, ok := matchingSHA512(c.Binding.Integrity, pkg.Dist.Integrity)
	if !ok {
		return failureResult("registry.npmjs.org", ReasonIntegrityMismatch, retryMismatch)
	}
	raw := extractNPMLicense(pkg.License)
	norm := license.NormalizeSourceLicenses("npm", "npm", raw)
	if c.RequireTexts && pkg.Dist.Tarball != "" {
		return r.npmArchive(ctx, c, pkg.Dist.Tarball, matchedIntegrity)
	}
	if len(norm) == 0 || licenseReference(raw) != "" || strings.EqualFold(norm[0], "non-standard") {
		if pkg.Dist.Tarball != "" {
			return r.npmArchive(ctx, c, pkg.Dist.Tarball, matchedIntegrity)
		}
		norm = nil
	}
	if len(norm) == 0 {
		return Result{
			Provider: "registry.npmjs.org",
			Reason:   ReasonNoLicense,
			Evidence: map[string]any{"reason": ReasonNoLicense, "origin": "registry.npmjs.org", "integrity": matchedIntegrity},
			Retry:    retryVerified,
		}
	}
	return Result{
		Provider: "registry.npmjs.org",
		Licenses: norm,
		Evidence: map[string]any{"origin": "registry.npmjs.org", "integrity": matchedIntegrity},
		Retry:    retryVerified,
	}
}

func (r *Recoverer) recoverGitHub(ctx context.Context, c Candidate) Result {
	eco := strings.ToLower(strings.TrimSpace(c.Ecosystem))
	var manifest string
	switch {
	case eco == "cargo" || strings.HasPrefix(c.PURL, "pkg:cargo/"):
		manifest = "Cargo.toml"
		eco = "cargo"
	case eco == "npm" || strings.HasPrefix(c.PURL, "pkg:npm/"):
		manifest = "package.json"
		eco = "npm"
	default:
		return failureResult("github.com", licenseresolve.ReasonUnsupportedSystem, retryNotFound)
	}
	owner, repo, ok := strings.Cut(c.Binding.Repository, "/")
	if !ok || !isCleanSegment(owner) || !isCleanSegment(repo) {
		return failureResult("github.com", licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	base := r.cfg.GitHubAPIURL + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
	if c.RequireTexts {
		return r.gitPackageFiles(ctx, c, base, eco, manifest)
	}
	reqURL := base + "/contents/" + manifest + "?ref=" + url.QueryEscape(c.Binding.Commit)
	data, res, ok := r.fetch(ctx, "github.com", reqURL, maxManifestBytes, map[string]string{
		"Accept": "application/vnd.github.raw",
	})
	if !ok {
		return res
	}
	return gitManifest(c, eco, manifest, data)
}

func gitManifest(c Candidate, eco, manifest string, data []byte) Result {
	evidence := map[string]any{
		"origin":     "github.com",
		"repository": c.Binding.Repository,
		"commit":     c.Binding.Commit,
		"path":       manifest,
	}
	if eco == "cargo" {
		return parseCargoManifest("github.com", c, data, evidence)
	}
	var pkg struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		License json.RawMessage `json:"license"`
	}
	if json.Unmarshal(data, &pkg) != nil || pkg.Name != c.Name || pkg.Version != c.Version {
		return failureResult("github.com", licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	norm := license.NormalizeSourceLicenses("npm", "npm", extractNPMLicense(pkg.License))
	if len(norm) == 0 {
		evidence["reason"] = ReasonNoLicense
		return Result{Provider: "github.com", Reason: ReasonNoLicense, Evidence: evidence, Retry: retryVerified}
	}
	return Result{Provider: "github.com", Licenses: norm, Evidence: evidence, Retry: retryVerified}
}

func (r *Recoverer) fetch(ctx context.Context, provider, target string, maxBytes int64, headers map[string]string) ([]byte, Result, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, failureResult(provider, licenseresolve.ReasonUnverifiedIdentity, retryMismatch), false
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, failureResult(provider, ReasonProviderUnavailable, retryUnavailable), false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, failureResult(provider, ReasonNotFound, retryNotFound), false
	}
	if resp.StatusCode != http.StatusOK {
		wait := retryUnavailable
		raw := resp.Header.Get("Retry-After")
		if n, err := strconv.ParseUint(raw, 10, 32); err == nil {
			wait = max(wait, time.Duration(n)*time.Second)
		} else if until, err := http.ParseTime(raw); err == nil {
			wait = max(wait, time.Until(until))
		}
		return nil, failureResult(provider, ReasonProviderUnavailable, wait), false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, failureResult(provider, ReasonProviderUnavailable, retryUnavailable), false
	}
	if int64(len(data)) > maxBytes {
		return nil, failureResult(provider, ReasonArtifactUnavailable, retryMismatch), false
	}
	return data, Result{}, true
}

func failureResult(provider, reason string, retry time.Duration) Result {
	return Result{
		Provider: provider,
		Reason:   reason,
		Evidence: map[string]any{"reason": reason, "origin": provider},
		Retry:    retry,
	}
}

func cargoIndexPath(name string) string {
	lower := strings.ToLower(name)
	switch len(lower) {
	case 1:
		return "1/" + url.PathEscape(lower)
	case 2:
		return "2/" + url.PathEscape(lower)
	case 3:
		return "3/" + url.PathEscape(lower[:1]) + "/" + url.PathEscape(lower)
	default:
		return url.PathEscape(lower[:2]) + "/" + url.PathEscape(lower[2:4]) + "/" + url.PathEscape(lower)
	}
}

func findCargoIndexChecksum(data []byte, name, version string) (string, bool) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry struct {
			Name  string `json:"name"`
			Vers  string `json:"vers"`
			Cksum string `json:"cksum"`
		}
		if json.Unmarshal(line, &entry) != nil {
			continue
		}
		if entry.Vers == version && (entry.Name == "" || strings.EqualFold(entry.Name, name)) {
			return entry.Cksum, entry.Cksum != ""
		}
	}
	return "", false
}

func cleanArchivePath(raw string) (string, bool) {
	if raw == "" || strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\") {
		return "", false
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", false
		}
	}
	cleaned := path.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned, true
}

func parseCargoManifest(provider string, c Candidate, data []byte, evidence map[string]any) Result {
	var manifest struct {
		Package struct {
			Name        string `toml:"name"`
			Version     string `toml:"version"`
			License     string `toml:"license"`
			LicenseFile string `toml:"license-file"`
		} `toml:"package"`
	}
	if toml.Unmarshal(data, &manifest) != nil {
		return failureResult(provider, ReasonArtifactUnavailable, retryMismatch)
	}
	if manifest.Package.Name != c.Name || manifest.Package.Version != c.Version {
		return failureResult(provider, licenseresolve.ReasonUnverifiedIdentity, retryMismatch)
	}
	if strings.TrimSpace(manifest.Package.License) == "" {
		if manifest.Package.LicenseFile != "" {
			evidence["license_file"] = manifest.Package.LicenseFile
		}
		evidence["reason"] = ReasonNoLicense
		return Result{Provider: provider, Reason: ReasonNoLicense, Evidence: evidence, Retry: retryVerified}
	}
	norm := license.NormalizeSourceLicenses("cargo", "cargo", []string{manifest.Package.License})
	if len(norm) == 0 {
		if manifest.Package.LicenseFile != "" {
			evidence["license_file"] = manifest.Package.LicenseFile
		}
		evidence["reason"] = ReasonNoLicense
		return Result{Provider: provider, Reason: ReasonNoLicense, Evidence: evidence, Retry: retryVerified}
	}
	return Result{Provider: provider, Licenses: norm, Evidence: evidence, Retry: retryVerified}
}

func escapeNPMPackage(name string) (string, bool) {
	if strings.HasPrefix(name, "@") {
		scope, pkg, ok := strings.Cut(name, "/")
		if !ok || !isCleanSegment(scope[1:]) || !isCleanSegment(pkg) {
			return "", false
		}
		return "@" + url.PathEscape(scope[1:]) + "%2f" + url.PathEscape(pkg), true
	}
	if !isCleanSegment(name) {
		return "", false
	}
	return url.PathEscape(name), true
}

func matchingSHA512(lockIntegrity, distIntegrity string) (string, bool) {
	distTokens := map[string]struct{}{}
	for _, tok := range strings.Fields(distIntegrity) {
		if licenseresolve.ValidSHA512(tok) {
			distTokens[tok] = struct{}{}
		}
	}
	for _, tok := range strings.Fields(lockIntegrity) {
		if strings.HasPrefix(tok, "sha512-") {
			if _, ok := distTokens[tok]; ok {
				return tok, true
			}
		}
	}
	return "", false
}

func extractNPMLicense(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if s = strings.TrimSpace(s); s != "" {
			return []string{s}
		}
		return nil
	}
	var obj struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		if t := strings.TrimSpace(obj.Type); t != "" {
			return []string{t}
		}
	}
	return nil
}

func isCleanSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\")
}

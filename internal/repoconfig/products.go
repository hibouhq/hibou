package repoconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/package-url/packageurl-go"
	"go.yaml.in/yaml/v3"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
)

const DefaultProductID = "default"

// DefaultReleaseTagPattern matches v-prefixed or bare semver-ish tags when
// a repository omits `products:` in .hibou.yaml (ADR-024 §5, ADR-067 §2).
var DefaultReleaseTagPattern = regexp.MustCompile(`^v?\d+\.\d+(\.\d+)?([-+][0-9A-Za-z.-]+)?$`)

var (
	productIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	// ErrAmbiguousProductTag is returned when two or more products match a tag
	// with equal literal prefix specificity.
	ErrAmbiguousProductTag = errors.New("tag matches multiple products with equal specificity")
)

// TagPatterns accepts either a single glob string or a list of globs in YAML and JSON.
type TagPatterns []string

func (t *TagPatterns) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		*t = TagPatterns{node.Value}
		return nil
	}
	var values []string
	if err := node.Decode(&values); err != nil {
		return err
	}
	*t = values
	return nil
}

func (t *TagPatterns) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*t = TagPatterns{single}
		return nil
	}
	var values []string
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	*t = values
	return nil
}

// ProductNoticesConfig configures per-product notice output.
type ProductNoticesConfig struct {
	Path string `yaml:"path,omitempty" json:"path,omitempty"`
}

// ProductConfig defines one product stream in `products:` (ADR-067 §2).
type ProductConfig struct {
	ID           string                `yaml:"id" json:"id"`
	Name         string                `yaml:"name,omitempty" json:"name,omitempty"`
	PURL         string                `yaml:"purl,omitempty" json:"purl,omitempty"`
	CPE          string                `yaml:"cpe,omitempty" json:"cpe,omitempty"`
	Tags         TagPatterns           `yaml:"tags" json:"tags"`
	Distribution string                `yaml:"distribution,omitempty" json:"distribution,omitempty"`
	License      string                `yaml:"license,omitempty" json:"license,omitempty"`
	Paths        []string              `yaml:"paths,omitempty" json:"paths,omitempty"`
	SBOMCovers   []string              `yaml:"sbom_covers,omitempty" json:"sbom_covers,omitempty"`
	Notices      *ProductNoticesConfig `yaml:"notices,omitempty" json:"notices,omitempty"`
}

// LicensesConfig holds repository-level license overrides (`licenses:`).
type LicensesConfig struct {
	Overrides []LicenseOverride `yaml:"overrides,omitempty" json:"overrides,omitempty"`
}

// LicenseOverride corrects or completes the license evidence of a package
// across both policy gates and third-party notices (ADR-064, ADR-067).
type LicenseOverride struct {
	Purl      string `yaml:"purl" json:"purl"`
	License   string `yaml:"license,omitempty" json:"license,omitempty"`
	Copyright string `yaml:"copyright,omitempty" json:"copyright,omitempty"`
	Choose    string `yaml:"choose,omitempty" json:"choose,omitempty"`
	Reason    string `yaml:"reason" json:"reason"`
}

func validateProductsConfig(products []ProductConfig) error {
	seenIDs := make(map[string]struct{}, len(products))
	seenTagOwner := make(map[string]string)

	for i, p := range products {
		id := strings.TrimSpace(p.ID)
		if !productIDPattern.MatchString(id) {
			return fmt.Errorf("products[%d].id %q must match ^[a-z0-9][a-z0-9._-]{0,63}$", i, p.ID)
		}
		if _, dup := seenIDs[id]; dup {
			return fmt.Errorf("products[%d].id %q is duplicated", i, id)
		}
		seenIDs[id] = struct{}{}

		if err := validateProductIdentity(p.PURL, p.CPE, fmt.Sprintf("products[%d]", i)); err != nil {
			return err
		}
		if dist := strings.TrimSpace(p.Distribution); dist != "" && !license.ValidDistributionProfile(dist) {
			return fmt.Errorf("products[%d].distribution %q is not a valid distribution profile", i, p.Distribution)
		}
		if lic := strings.TrimSpace(p.License); lic != "" {
			if _, err := license.Alternatives(lic); err != nil {
				return fmt.Errorf("products[%d].license: %w", i, err)
			}
		}
		if len(p.Tags) == 0 {
			return fmt.Errorf("products[%d].tags must contain at least one glob pattern", i)
		}
		for ti, raw := range p.Tags {
			if err := validateProductTagPattern(raw, i, ti); err != nil {
				return err
			}
			pattern := strings.TrimSpace(raw)
			if owner, exists := seenTagOwner[pattern]; exists && owner != id {
				return fmt.Errorf("products[%d].tags[%d] %q duplicates pattern already owned by product %q", i, ti, pattern, owner)
			}
			seenTagOwner[pattern] = id
		}
		for pi, rawPath := range p.Paths {
			cleaned := strings.TrimSpace(rawPath)
			if cleaned == "" || strings.HasPrefix(cleaned, "/") || containsDotDotSegment(cleaned) || strings.ContainsRune(cleaned, 0) || !doublestar.ValidatePattern(cleaned) {
				return fmt.Errorf("products[%d].paths[%d] must be a valid relative glob, got %q", i, pi, rawPath)
			}
		}
		for ci, rawCover := range p.SBOMCovers {
			cleaned := strings.TrimSpace(rawCover)
			if cleaned == "" || strings.HasPrefix(cleaned, "/") || containsDotDotSegment(cleaned) || strings.ContainsRune(cleaned, 0) || !doublestar.ValidatePattern(cleaned) {
				return fmt.Errorf("products[%d].sbom_covers[%d] must be a valid relative glob, got %q", i, ci, rawCover)
			}
		}
		if p.Notices != nil && strings.TrimSpace(p.Notices.Path) != "" {
			np := strings.TrimSpace(p.Notices.Path)
			if !isSafeRepoPath(np) || hasGitPathSegment(np) {
				return fmt.Errorf("products[%d].notices.path must be a safe repository-relative path, got %q", i, p.Notices.Path)
			}
		}
	}
	return nil
}

func hasGitPathSegment(raw string) bool {
	cleaned := path.Clean(strings.TrimSpace(raw))
	for _, seg := range strings.Split(cleaned, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

func validateProductIdentity(rawPURL, rawCPE, prefix string) error {
	if purl := strings.TrimSpace(rawPURL); purl != "" {
		if !strings.HasPrefix(purl, "pkg:") || !strings.Contains(purl, "/") {
			return fmt.Errorf("%s.purl must be a package URL such as pkg:generic/<vendor>/<product> (got %q)", prefix, purl)
		}
		if strings.Contains(purl[strings.LastIndex(purl, "/"):], "@") {
			return fmt.Errorf("%s.purl must not carry a version; release versions are appended (got %q)", prefix, purl)
		}
	}
	if cpe := strings.TrimSpace(rawCPE); cpe != "" && !strings.HasPrefix(cpe, "cpe:2.3:") {
		return fmt.Errorf("%s.cpe must be a CPE 2.3 name (got %q)", prefix, cpe)
	}
	return nil
}

func validateProductTagPattern(raw string, productIdx, tagIdx int) error {
	if strings.ContainsAny(raw, "\x00\r\n") {
		return fmt.Errorf("products[%d].tags[%d] contains control characters", productIdx, tagIdx)
	}
	pattern := strings.TrimSpace(raw)
	if pattern == "" {
		return fmt.Errorf("products[%d].tags[%d] must not be empty", productIdx, tagIdx)
	}
	if strings.HasPrefix(pattern, "re:") {
		return fmt.Errorf("products[%d].tags[%d]: regular expressions (re:) are not allowed; use glob syntax", productIdx, tagIdx)
	}
	if strings.HasPrefix(pattern, "refs/tags/") {
		return fmt.Errorf("products[%d].tags[%d]: omit the refs/tags/ prefix (%q)", productIdx, tagIdx, pattern)
	}
	if _, err := path.Match(pattern, "v1.0.0"); err != nil {
		return fmt.Errorf("products[%d].tags[%d] %q is not a valid glob: %w", productIdx, tagIdx, pattern, err)
	}
	return nil
}

func validateLicensesConfig(cfg *LicensesConfig, deps *DependenciesConfig) error {
	if cfg == nil {
		return nil
	}
	var privateNS []string
	if deps != nil {
		privateNS = deps.PrivateNamespaces
	}
	for i, override := range cfg.Overrides {
		rawPURL := strings.TrimSpace(override.Purl)
		if rawPURL == "" || strings.ContainsAny(override.Purl, "\r\n\x00") {
			return fmt.Errorf("licenses.overrides[%d].purl must be a valid package URL, got %q", i, override.Purl)
		}
		if strings.TrimSpace(override.Reason) == "" {
			return fmt.Errorf("licenses.overrides[%d]: reason is required", i)
		}
		if strings.TrimSpace(override.License) == "" && strings.TrimSpace(override.Copyright) == "" && strings.TrimSpace(override.Choose) == "" {
			return fmt.Errorf("licenses.overrides[%d]: set license, copyright or choose", i)
		}
		for _, expression := range []string{override.License, override.Choose} {
			if expression != "" {
				if _, err := license.Alternatives(expression); err != nil {
					return fmt.Errorf("licenses.overrides[%d]: %w", i, err)
				}
			}
		}

		// Validate PURL structure and version pinning rules (ADR-067 §2B).
		if strings.TrimSpace(override.License) != "" {
			if err := validateLicensedOverridePURL(rawPURL, privateNS, i); err != nil {
				return err
			}
		} else {
			parsed, err := packageurl.FromString(rawPURL)
			if err != nil || parsed.Name == "" || strings.Contains(rawPURL, "*") {
				return fmt.Errorf("licenses.overrides[%d].purl must be a package URL without wildcards, got %q", i, override.Purl)
			}
		}
	}
	return nil
}

func validateLicensedOverridePURL(rawPURL string, privateNS []string, index int) error {
	base, versionSuffix, hasVersion := splitPURLVersion(rawPURL)
	parsed, err := packageurl.FromString(base)
	if err != nil || parsed.Name == "" || strings.Contains(base, "*") {
		return fmt.Errorf("licenses.overrides[%d].purl must be a package URL (wildcards only in @version), got %q", index, rawPURL)
	}
	if !hasVersion {
		if matchesAnyNamespace(base, privateNS) {
			return nil
		}
		return fmt.Errorf("licenses.overrides[%d].purl with license must pin @version or @vMajor.* (unless covered by private_namespaces): %q", index, rawPURL)
	}
	if versionSuffix == "" {
		return fmt.Errorf("licenses.overrides[%d].purl has empty version after @: %q", index, rawPURL)
	}
	if strings.Contains(versionSuffix, "*") {
		if !strings.HasSuffix(versionSuffix, ".*") || strings.Count(versionSuffix, "*") != 1 || len(versionSuffix) <= 2 {
			return fmt.Errorf("licenses.overrides[%d].purl version wildcard must look like @v2.* or @2.*, got %q", index, rawPURL)
		}
	}
	return nil
}

func splitPURLVersion(raw string) (base, version string, hasVersion bool) {
	noQual := raw
	if idx := strings.IndexAny(noQual, "?#"); idx >= 0 {
		noQual = noQual[:idx]
	}
	slash := strings.LastIndex(noQual, "/")
	if at := strings.LastIndex(noQual, "@"); at > slash {
		return noQual[:at], noQual[at+1:], true
	}
	return noQual, "", false
}

func hasTopLevelYAMLKey(data []byte, key string) bool {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil || len(doc.Content) == 0 {
		return false
	}
	mapping := doc.Content[0]
	if mapping.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return true
		}
	}
	return false
}

func matchesAnyNamespace(purl string, patterns []string) bool {
	// Pass a synthetic @0 suffix if versionless so depsdev.PackageIdentity
	// does not mistake an npm @scope/name for a @version.
	subject := purl
	if _, _, hasVersion := splitPURLVersion(purl); !hasVersion {
		subject += "@0"
	}
	for _, pat := range patterns {
		if depsdev.MatchesNamespace(subject, pat) {
			return true
		}
	}
	return false
}

func isSafeRepoPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || containsDotDotSegment(p) || strings.ContainsAny(p, "\\:\x00") {
		return false
	}
	return true
}

func containsDotDotSegment(p string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(p, "\\", "/"), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// ProductByID looks up a configured product by ID.
func (c *RepoConfig) ProductByID(id string) (*ProductConfig, bool) {
	if c == nil {
		return nil, false
	}
	for i := range c.Products {
		if c.Products[i].ID == id {
			return &c.Products[i], true
		}
	}
	return nil, false
}

// MatchProductPath reports whether a repository-relative manifest or file path
// falls under a product's `paths:` globs. Empty patterns match the whole repo.
func MatchProductPath(patterns []string, relPath string) bool {
	if len(patterns) == 0 {
		return true
	}
	cleaned := strings.TrimPrefix(strings.TrimSpace(relPath), "./")
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" {
		return false
	}
	for _, raw := range patterns {
		pat := strings.TrimPrefix(strings.TrimSpace(raw), "./")
		if pat == "" {
			continue
		}
		if ok, _ := doublestar.Match(pat, cleaned); ok {
			return true
		}
		if ok, _ := doublestar.Match(pat, cleaned+"/"); ok {
			return true
		}
	}
	return false
}

// ProductMatcher maps tag names (without refs/tags/) to a product ID.
type ProductMatcher struct {
	disabled  bool
	implicit  bool
	exact     map[string]string
	wildcards []wildcardBucket
}

type wildcardBucket struct {
	prefixLen int
	rules     []wildcardRule
}

type wildcardRule struct {
	productID string
	pattern   string
}

// CompileProductMatcher builds a deterministic matcher from the repository config.
// Absent `products:` selects the implicit `default` product; explicit `products: []`
// disables release derivation for all tags.
func (c *RepoConfig) CompileProductMatcher() (*ProductMatcher, error) {
	if c == nil || !c.ProductsSet {
		return &ProductMatcher{implicit: true}, nil
	}
	if len(c.Products) == 0 {
		return &ProductMatcher{disabled: true}, nil
	}
	if err := validateProductsConfig(c.Products); err != nil {
		return nil, err
	}

	m := &ProductMatcher{exact: make(map[string]string)}
	buckets := make(map[int][]wildcardRule)
	for _, p := range c.Products {
		for _, raw := range p.Tags {
			pat := strings.TrimSpace(raw)
			if literal, isExact := exactTagPattern(pat); isExact {
				if existing, ok := m.exact[literal]; ok && existing != p.ID {
					return nil, fmt.Errorf("%w: exact tag %q matches %q and %q", ErrAmbiguousProductTag, literal, existing, p.ID)
				}
				m.exact[literal] = p.ID
				continue
			}
			plen := literalPrefixRunes(pat)
			buckets[plen] = append(buckets[plen], wildcardRule{productID: p.ID, pattern: pat})
		}
	}

	lengths := make([]int, 0, len(buckets))
	for l := range buckets {
		lengths = append(lengths, l)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(lengths)))
	m.wildcards = make([]wildcardBucket, 0, len(lengths))
	for _, l := range lengths {
		m.wildcards = append(m.wildcards, wildcardBucket{prefixLen: l, rules: buckets[l]})
	}
	return m, nil
}

// Match resolves a tag name (without refs/tags/) to a product ID.
// Exact literals beat wildcards; among wildcards, the longest decoded literal
// prefix wins. Ties across distinct products return ErrAmbiguousProductTag.
func (m *ProductMatcher) Match(tag string) (productID string, matched bool, err error) {
	if m == nil {
		if DefaultReleaseTagPattern.MatchString(tag) {
			return DefaultProductID, true, nil
		}
		return "", false, nil
	}
	if m.disabled {
		return "", false, nil
	}
	if m.implicit {
		if DefaultReleaseTagPattern.MatchString(tag) {
			return DefaultProductID, true, nil
		}
		return "", false, nil
	}

	if id, ok := m.exact[tag]; ok {
		return id, true, nil
	}

	for _, bucket := range m.wildcards {
		matchedProducts := make(map[string]struct{})
		var winner string
		for _, rule := range bucket.rules {
			ok, matchErr := path.Match(rule.pattern, tag)
			if matchErr != nil {
				return "", false, matchErr
			}
			if ok {
				matchedProducts[rule.productID] = struct{}{}
				winner = rule.productID
			}
		}
		if len(matchedProducts) == 1 {
			return winner, true, nil
		}
		if len(matchedProducts) > 1 {
			ids := make([]string, 0, len(matchedProducts))
			for id := range matchedProducts {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			return "", false, fmt.Errorf("%w: tag %q matches %s", ErrAmbiguousProductTag, tag, strings.Join(ids, ", "))
		}
	}
	return "", false, nil
}

func exactTagPattern(pattern string) (string, bool) {
	var b strings.Builder
	escaped := false
	for _, r := range pattern {
		if escaped {
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == '*' || r == '?' || r == '[' {
			return "", false
		}
		b.WriteRune(r)
	}
	return b.String(), true
}

func literalPrefixRunes(pattern string) int {
	count := 0
	escaped := false
	for i := 0; i < len(pattern); {
		r, size := utf8.DecodeRuneInString(pattern[i:])
		i += size
		if escaped {
			count++
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == '*' || r == '?' || r == '[' {
			break
		}
		count++
	}
	return count
}

// LegacyTagComparison compares how existing tags match under a legacy
// `releases.tag_pattern` regex versus a proposed ADR-067 glob.
type LegacyTagComparison struct {
	Tag          string `json:"tag"`
	LegacyMatch  bool   `json:"legacy_match"`
	ProposedGlob bool   `json:"proposed_glob"`
}

// LegacyConfigPreview describes how an alpha `.hibou.yaml` converts to ADR-067.
type LegacyConfigPreview struct {
	HasLegacyKeys     bool                  `json:"has_legacy_keys"`
	ProposedConfig    *RepoConfig           `json:"proposed_config"`
	ProposedTagGlobs  []string              `json:"proposed_tag_globs,omitempty"`
	NeedsReview       bool                  `json:"needs_review"`
	ReviewReasons     []string              `json:"review_reasons,omitempty"`
	TagComparisons    []LegacyTagComparison `json:"tag_comparisons,omitempty"`
	OverridesMigrated int                   `json:"overrides_migrated"`
}

type legacyProbe struct {
	Version      int                   `yaml:"version"`
	QualityGates []QualityGate         `yaml:"quality_gates"`
	Coverage     *CoverageConfig       `yaml:"coverage"`
	Upload       *UploadConfig         `yaml:"upload"`
	Scanners     map[string]ScannerRun `yaml:"scanners"`
	Dependencies *DependenciesConfig   `yaml:"dependencies"`
	Incidents    *IncidentsConfig      `yaml:"incidents"`
	Distribution string                `yaml:"distribution"`
	Product      *struct {
		Name string `yaml:"name"`
		PURL string `yaml:"purl"`
		CPE  string `yaml:"cpe"`
	} `yaml:"product"`
	Products []ProductConfig `yaml:"products"`
	Releases *struct {
		TagPattern string `yaml:"tag_pattern"`
	} `yaml:"releases"`
	Licenses *LicensesConfig `yaml:"licenses"`
	Notices  *struct {
		DevScopes string            `yaml:"dev_scopes"`
		Overrides []LicenseOverride `yaml:"overrides"`
		Exclude   []NoticesExclude  `yaml:"exclude"`
		Include   []string          `yaml:"include"`
	} `yaml:"notices"`
}

// PreviewLegacyConfig inspects a `.hibou.yaml` for legacy alpha keys
// (`product:`, `releases.tag_pattern`, `notices.overrides`), rejects mixed
// schemas, and builds a conversion preview preserving product identity.
func PreviewLegacyConfig(data []byte, existingTags []string) (*LegacyConfigPreview, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var probe legacyProbe
	if err := decoder.Decode(&probe); err != nil {
		return nil, fmt.Errorf("decode legacy repo config: %w", err)
	}

	hasProduct := probe.Product != nil
	hasProducts := len(probe.Products) > 0
	hasReleases := probe.Releases != nil && strings.TrimSpace(probe.Releases.TagPattern) != ""
	hasLegacyOverrides := probe.Notices != nil && len(probe.Notices.Overrides) > 0
	hasNewOverrides := probe.Licenses != nil && len(probe.Licenses.Overrides) > 0

	if hasProduct && hasProducts {
		return nil, errors.New("mixed schema: cannot combine legacy `product:` with `products:`")
	}
	if hasReleases && hasProducts {
		return nil, errors.New("mixed schema: cannot combine legacy `releases.tag_pattern` with `products:`")
	}
	if hasLegacyOverrides && hasNewOverrides {
		return nil, errors.New("mixed schema: cannot combine legacy `notices.overrides` with `licenses.overrides`")
	}

	preview := &LegacyConfigPreview{
		HasLegacyKeys: hasProduct || hasReleases || hasLegacyOverrides,
	}

	proposed := &RepoConfig{
		Version:      probe.Version,
		QualityGates: probe.QualityGates,
		Coverage:     probe.Coverage,
		Upload:       probe.Upload,
		Scanners:     probe.Scanners,
		Dependencies: probe.Dependencies,
		Incidents:    probe.Incidents,
		Distribution: probe.Distribution,
		Products:     probe.Products,
		ProductsSet:  hasProducts,
		Licenses:     probe.Licenses,
	}
	if probe.Notices != nil {
		proposed.Notices = &NoticesConfig{
			DevScopes: probe.Notices.DevScopes,
			Exclude:   probe.Notices.Exclude,
			Include:   probe.Notices.Include,
		}
	}
	if hasLegacyOverrides {
		proposed.Licenses = &LicensesConfig{Overrides: append([]LicenseOverride(nil), probe.Notices.Overrides...)}
		preview.OverridesMigrated = len(probe.Notices.Overrides)
	}

	var legacyRegex *regexp.Regexp
	if hasReleases {
		compiled, err := regexp.Compile(probe.Releases.TagPattern)
		if err != nil {
			return nil, fmt.Errorf("releases.tag_pattern is invalid: %w", err)
		}
		legacyRegex = compiled
	}

	if hasProduct || hasReleases {
		p := ProductConfig{ID: DefaultProductID}
		if probe.Product != nil {
			p.Name = probe.Product.Name
			p.PURL = probe.Product.PURL
			p.CPE = probe.Product.CPE
		}
		if hasReleases {
			glob, ok := regexToSimpleGlob(probe.Releases.TagPattern)
			if ok {
				p.Tags = TagPatterns{glob}
			} else {
				p.Tags = TagPatterns{"*"}
				preview.NeedsReview = true
				preview.ReviewReasons = append(preview.ReviewReasons, fmt.Sprintf("releases.tag_pattern %q has no exact glob equivalent; review tag matcher", probe.Releases.TagPattern))
			}
		} else {
			p.Tags = TagPatterns{"v*"}
			preview.NeedsReview = true
			preview.ReviewReasons = append(preview.ReviewReasons, "implicit semver tag matcher converted to v* for explicit product; review existing tags")
		}
		proposed.Products = []ProductConfig{p}
		proposed.ProductsSet = true
		preview.ProposedTagGlobs = append([]string(nil), p.Tags...)
	}

	if len(existingTags) > 0 && (hasReleases || hasProduct) {
		matcher, err := proposed.CompileProductMatcher()
		if err != nil {
			preview.NeedsReview = true
			preview.ReviewReasons = append(preview.ReviewReasons, err.Error())
		}
		for _, tag := range existingTags {
			legacyMatch := DefaultReleaseTagPattern.MatchString(tag)
			if legacyRegex != nil {
				legacyMatch = legacyRegex.MatchString(tag)
			}
			var proposedMatch bool
			if matcher != nil {
				_, proposedMatch, _ = matcher.Match(tag)
			}
			preview.TagComparisons = append(preview.TagComparisons, LegacyTagComparison{
				Tag:          tag,
				LegacyMatch:  legacyMatch,
				ProposedGlob: proposedMatch,
			})
			if legacyMatch != proposedMatch {
				preview.NeedsReview = true
			}
		}
	}

	preview.ProposedConfig = proposed
	return preview, nil
}

var simpleAnchoredPrefixRegex = regexp.MustCompile(`^\^([A-Za-z0-9._/-]+)(?:\\d\+|\[0-9\]\+)(?:\\\.?(?:\\d\+|\[0-9\]\+|\.\*))*\$?$`)

func regexToSimpleGlob(expr string) (string, bool) {
	trimmed := strings.TrimSpace(expr)
	if m := simpleAnchoredPrefixRegex.FindStringSubmatch(trimmed); len(m) == 2 {
		return m[1] + "*", true
	}
	return "", false
}

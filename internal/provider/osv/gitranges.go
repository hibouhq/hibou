package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/hibouhq/hibou/internal/advisory"
	"github.com/hibouhq/hibou/internal/provider"
	"github.com/hibouhq/hibou/internal/version"
	"github.com/hibouhq/hibou/internal/versioncmp"
)

// Git-range records.
//
// When a CVE numbering authority publishes a CVE, OSV imports it at once as
// a record with no package: affected[] carries a GIT range on the source
// repository and the list of affected tags. The package-level record (GHSA,
// PYSEC, ...) appears only after a database reviews it, which can take
// weeks. Until then a query by package returns nothing, and the package
// looks clean while the advisory is public.
//
// This lane closes that window. For each queried package whose source
// repository is known, it asks OSV for the records filed against the
// repository, turns the affected tags into package versions, and returns
// them as exact-version ranges the matcher already understands.
//
// It only speaks when nobody better has: a record is dropped as soon as the
// package lane returned the same vulnerability for the package, or one of
// its aliases is a record that names packages. So a reviewed advisory
// always replaces the tag list, and never competes with it.

// gitRangeEcosystems are the ecosystems the lane covers. Go is left out:
// the module path is the repository, and the Go vulnerability database
// already publishes module ranges. Distro packages are left out because a
// distribution's build of a tag is not the tag.
var gitRangeEcosystems = map[string]struct{}{
	"npm":       {},
	"pypi":      {},
	"maven":     {},
	"cargo":     {},
	"nuget":     {},
	"rubygems":  {},
	"packagist": {},
}

const (
	gitEcosystem = "GIT"
	// maxGitQueryPages bounds one repository's pagination. A repository over
	// it (an operating system kernel, not a library) is skipped.
	maxGitQueryPages = 20
	// maxGitTagVersions bounds the exact-version ranges one record may
	// produce for one package. A record over it is skipped, not truncated:
	// half a tag list would report some affected versions as clean.
	maxGitTagVersions = 2000
)

type gitQueryRequest struct {
	Package   queryPackage `json:"package"`
	PageToken string       `json:"page_token,omitempty"`
}

type gitQueryResponse struct {
	Vulns         []json.RawMessage `json:"vulns"`
	NextPageToken string            `json:"next_page_token"`
}

// gitAffectedView reads the fields of affected[] the package lane has no
// use for. It is decoded separately so stored raw data keeps its shape.
type gitAffectedView struct {
	Affected []struct {
		Package queryPackage `json:"package"`
		Ranges  []struct {
			Type string `json:"type"`
			Repo string `json:"repo"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
}

// gitRecord is one record filed against a repository: the vulnerability and
// the tags it lists as affected in that repository.
type gitRecord struct {
	vuln vulnerability
	tags []string
}

type gitPackage struct {
	ecosystem string
	name      string
}

// queryGitRanges returns the git-range records that apply to the queried
// packages and that packageResults does not already cover.
func (p *Provider) queryGitRanges(ctx context.Context, queries []provider.PackageQuery, packageResults []provider.AdvisoryResult) ([]provider.AdvisoryResult, error) {
	packagesByRepo := make(map[string][]gitPackage)
	seen := make(map[string]struct{})
	for _, query := range queries {
		repo := strings.TrimSpace(query.SourceRepo)
		ecosystem := strings.ToLower(strings.TrimSpace(query.Ecosystem))
		if repo == "" || query.Name == "" {
			continue
		}
		if _, ok := gitRangeEcosystems[ecosystem]; !ok {
			continue
		}
		key := repo + "\x00" + ecosystem + "\x00" + query.Name
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		packagesByRepo[repo] = append(packagesByRepo[repo], gitPackage{ecosystem: ecosystem, name: query.Name})
	}
	if len(packagesByRepo) == 0 {
		return nil, nil
	}

	repos := make([]string, 0, len(packagesByRepo))
	for repo := range packagesByRepo {
		repos = append(repos, repo)
	}
	sort.Strings(repos)

	recordsByRepo, err := p.fetchGitRecordsForRepos(ctx, repos)
	if err != nil {
		return nil, err
	}

	covered := coveredVulnIDs(packageResults)
	reviewed := make(map[string]bool)
	results := make([]provider.AdvisoryResult, 0)
	for _, repo := range repos {
		for _, record := range recordsByRepo[repo] {
			ranges := make([]advisory.AffectedRange, 0)
			for _, pkg := range packagesByRepo[repo] {
				if coveredFor(covered, pkg, record.vuln) {
					continue
				}
				versions := tagVersions(record.tags, pkg, repo)
				if len(versions) > maxGitTagVersions {
					p.log.Warn().Str("vuln_id", record.vuln.ID).Str("repo", repo).Int("versions", len(versions)).Msg("osv: skip git-range record with too many affected tags")
					continue
				}
				for _, v := range versions {
					ranges = append(ranges, buildAffectedRange(pkg.name, pkg.ecosystem, v, "", v))
				}
			}
			if len(ranges) == 0 {
				continue
			}
			named, err := p.aliasNamesPackages(ctx, record.vuln, reviewed)
			if err != nil {
				return nil, err
			}
			if named {
				continue
			}
			mapped, err := mapVulnerability(record.vuln)
			if err != nil {
				return nil, err
			}
			mapped.AffectedRanges = ranges
			results = append(results, mapped)
		}
	}
	return results, nil
}

// coveredVulnIDs indexes, per package, every ID and alias the package lane
// returned for it.
func coveredVulnIDs(packageResults []provider.AdvisoryResult) map[gitPackage]map[string]struct{} {
	covered := make(map[gitPackage]map[string]struct{})
	for _, result := range packageResults {
		for _, affected := range result.AffectedRanges {
			pkg := gitPackage{ecosystem: strings.ToLower(affected.Ecosystem), name: affected.PackageName}
			ids := covered[pkg]
			if ids == nil {
				ids = make(map[string]struct{})
				covered[pkg] = ids
			}
			ids[strings.ToUpper(result.ProviderID)] = struct{}{}
			for _, alias := range result.Aliases {
				ids[strings.ToUpper(strings.TrimSpace(alias))] = struct{}{}
			}
		}
	}
	return covered
}

func coveredFor(covered map[gitPackage]map[string]struct{}, pkg gitPackage, vuln vulnerability) bool {
	ids := covered[pkg]
	if len(ids) == 0 {
		return false
	}
	if _, ok := ids[strings.ToUpper(vuln.ID)]; ok {
		return true
	}
	for _, alias := range vuln.Aliases {
		if _, ok := ids[strings.ToUpper(strings.TrimSpace(alias))]; ok {
			return true
		}
	}
	return false
}

// aliasNamesPackages reports whether one of the record's aliases is a record
// that names packages. Such a record has been reviewed and says exactly
// which packages are affected: if it had named the queried package, the
// package lane would have returned it.
//
// An alias OSV does not serve is the case this lane exists for: the advisory
// is published at its source and not yet imported.
func (p *Provider) aliasNamesPackages(ctx context.Context, vuln vulnerability, cache map[string]bool) (bool, error) {
	hops := 0
	for _, alias := range vuln.Aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" || strings.EqualFold(alias, vuln.ID) {
			continue
		}
		if hops >= maxAliasHops {
			break
		}
		hops++
		key := strings.ToUpper(alias)
		named, known := cache[key]
		if !known {
			aliased, err := p.fetchVuln(ctx, alias)
			switch {
			case errors.Is(err, ErrVulnNotFound):
				named = false
			case err != nil:
				// Not treated as "unreviewed": a failed lookup must not turn
				// into findings that vanish on the next pass.
				return false, err
			default:
				named = len(collectCoordinates(aliased.Affected, map[string]struct{}{})) > 0
			}
			cache[key] = named
		}
		if named {
			return true, nil
		}
	}
	return false, nil
}

func (p *Provider) fetchGitRecordsForRepos(ctx context.Context, repos []string) (map[string][]gitRecord, error) {
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		firstErr error
	)
	recordsByRepo := make(map[string][]gitRecord, len(repos))
	sem := make(chan struct{}, hydrateWorkers)
	for _, repo := range repos {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(repo string) {
			defer wg.Done()
			defer func() { <-sem }()
			records, err := p.fetchGitRecords(ctx, repo)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			recordsByRepo[repo] = records
		}(repo)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return recordsByRepo, nil
}

// fetchGitRecords returns the package-less records OSV holds for a
// repository. /v1/query is used rather than /v1/querybatch because it
// returns whole records: one request per repository instead of one per
// record.
func (p *Provider) fetchGitRecords(ctx context.Context, repo string) ([]gitRecord, error) {
	records := make([]gitRecord, 0)
	pageToken := ""
	for page := 0; page < maxGitQueryPages; page++ {
		payload, err := json.Marshal(gitQueryRequest{Package: queryPackage{Name: repo, Ecosystem: gitEcosystem}, PageToken: pageToken})
		if err != nil {
			return nil, fmt.Errorf("osv: marshal git query: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/v1/query", bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("osv: create git query: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "hibou/"+version.Version)
		decoded, rejected, err := p.doGitQuery(req, repo)
		if err != nil {
			return nil, err
		}
		if rejected {
			return nil, nil
		}
		for _, raw := range decoded.Vulns {
			record, ok, err := decodeGitRecord(raw, repo)
			if err != nil {
				return nil, fmt.Errorf("osv: decode git record for %s: %w", repo, err)
			}
			if ok {
				records = append(records, record)
			}
		}
		if decoded.NextPageToken == "" {
			return records, nil
		}
		pageToken = decoded.NextPageToken
	}
	// Deterministic, unlike a failed request: the same repository is over the
	// bound on every pass, so failing here would fail every scan that holds
	// one of its packages. It is skipped whole; a partial list would report
	// some vulnerabilities and silently miss the rest.
	p.log.Warn().Str("repo", repo).Int("pages", maxGitQueryPages).Msg("osv: skip repository with too many git-range records")
	return nil, nil
}

// doGitQuery sends one page. rejected is true when OSV refuses the
// repository name itself (400): a URL it cannot parse has no
// records, and must not fail the scan of every other package.
func (p *Provider) doGitQuery(req *http.Request, repo string) (decoded gitQueryResponse, rejected bool, err error) {
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return decoded, false, fmt.Errorf("osv: git query for %s: %w", repo, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusBadRequest:
		p.log.Debug().Str("repo", repo).Int("status", resp.StatusCode).Msg("osv: git query rejected")
		return decoded, true, nil
	default:
		return decoded, false, fmt.Errorf("osv: git query for %s returned status %d", repo, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 50<<20)).Decode(&decoded); err != nil {
		return decoded, false, fmt.Errorf("osv: decode git query for %s: %w", repo, err)
	}
	return decoded, false, nil
}

// decodeGitRecord keeps a record only when it is package-less and lists
// tags for the queried repository. A record that names a package is the
// package lane's business.
func decodeGitRecord(raw json.RawMessage, repo string) (gitRecord, bool, error) {
	var vuln vulnerability
	if err := json.Unmarshal(raw, &vuln); err != nil {
		return gitRecord{}, false, err
	}
	if vuln.ID == "" {
		return gitRecord{}, false, errors.New("missing vulnerability ID")
	}
	if strings.TrimSpace(vuln.Withdrawn) != "" {
		return gitRecord{}, false, nil
	}
	var view gitAffectedView
	if err := json.Unmarshal(raw, &view); err != nil {
		return gitRecord{}, false, err
	}
	wanted := repoKey(repo)
	tags := make([]string, 0)
	for _, affected := range view.Affected {
		if strings.TrimSpace(affected.Package.Name) != "" {
			return gitRecord{}, false, nil
		}
		inRepo := false
		for _, r := range affected.Ranges {
			if strings.EqualFold(r.Type, gitEcosystem) && repoKey(r.Repo) == wanted {
				inRepo = true
				break
			}
		}
		if inRepo {
			tags = append(tags, affected.Versions...)
		}
	}
	if len(tags) == 0 {
		return gitRecord{}, false, nil
	}
	return gitRecord{vuln: vuln, tags: tags}, true, nil
}

// repoKey reduces a repository URL to "host/path" for comparison.
func repoKey(repo string) string {
	key := strings.ToLower(strings.TrimSpace(repo))
	key = strings.TrimPrefix(key, "git+")
	if _, rest, ok := strings.Cut(key, "://"); ok {
		key = rest
	}
	key = strings.TrimSuffix(strings.TrimRight(key, "/"), ".git")
	return key
}

// tagVersions returns the package versions the tags stand for, deduplicated
// and in tag order.
//
// A tag counts for a package in two cases:
//   - it carries the package's name ("pkg@1.2.3", "pkg-1.2.3", "pkg/v1.2.3"),
//     as repositories holding several packages tag them;
//   - it is a bare version ("v1.2.3") and the repository is named after the
//     package, so the repository's version is the package's version.
//
// Anything else is dropped. A bare tag in a repository that publishes
// several packages cannot say which of them is affected, and guessing would
// report the vulnerability on all of them.
func tagVersions(tags []string, pkg gitPackage, repo string) []string {
	comparator, ok := versioncmp.Get(pkg.ecosystem)
	if !ok {
		return nil
	}
	bareAllowed := packageNamedAfterRepo(pkg.name, repo)
	seen := make(map[string]struct{}, len(tags))
	versions := make([]string, 0, len(tags))
	for _, tag := range tags {
		candidate, named := splitTag(tag, pkg.name)
		if candidate == "" || (!named && !bareAllowed) {
			continue
		}
		if !comparator.Valid(candidate) {
			continue
		}
		if _, dup := seen[candidate]; dup {
			continue
		}
		seen[candidate] = struct{}{}
		versions = append(versions, candidate)
	}
	return versions
}

// splitTag extracts the version from a tag. named is true when the tag
// carries pkgName; a tag that carries another name yields "".
func splitTag(tag, pkgName string) (candidate string, named bool) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return "", false
	}
	short := shortName(pkgName)
	// "pkg@1.2.3", "@scope/pkg@1.2.3"
	if at := strings.LastIndex(tag, "@"); at > 0 {
		prefix := tag[:at]
		if !strings.EqualFold(prefix, pkgName) && !strings.EqualFold(prefix, short) {
			return "", false
		}
		return bareVersion(tag[at+1:]), true
	}
	// "dir/v1.2.3", "rel/pkg-1.2.3"
	if slash := strings.LastIndex(tag, "/"); slash >= 0 {
		dir, rest := tag[:slash], tag[slash+1:]
		if v := bareVersion(rest); v != "" {
			if !strings.EqualFold(dir, pkgName) && !strings.EqualFold(dir, short) {
				return "", false
			}
			return v, true
		}
		tag = rest
	}
	if v := bareVersion(tag); v != "" {
		return v, false
	}
	// "pkg-1.2.3", "pkg_v1.2.3"
	lower := strings.ToLower(tag)
	for _, sep := range []string{"-", "_"} {
		prefix := strings.ToLower(short) + sep
		if strings.HasPrefix(lower, prefix) {
			if v := bareVersion(tag[len(prefix):]); v != "" {
				return v, true
			}
		}
	}
	return "", false
}

// bareVersion strips a leading "v" and returns the rest when it starts with
// a digit; otherwise "".
func bareVersion(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 1 && (value[0] == 'v' || value[0] == 'V') {
		value = value[1:]
	}
	if value == "" || value[0] < '0' || value[0] > '9' {
		return ""
	}
	return value
}

// shortName is a package name without its namespace: "core" for
// "@babel/core", "json" for "org.json:json".
func shortName(name string) string {
	name = strings.TrimSpace(name)
	if idx := strings.LastIndexAny(name, "/:"); idx >= 0 {
		name = name[idx+1:]
	}
	return name
}

// repoAffixes are the decorations repositories add around a package name
// ("node-semver", "JSON-java", "requests-py").
var repoAffixes = []string{"node", "nodejs", "js", "java", "python", "py", "ruby", "rb", "rust", "rs", "php", "dotnet", "net"}

// packageNamedAfterRepo reports whether the repository is named after the
// package, ignoring case, punctuation and a language affix.
func packageNamedAfterRepo(pkgName, repo string) bool {
	pkg := alnum(shortName(pkgName))
	if pkg == "" {
		return false
	}
	repoName := repoKey(repo)
	if idx := strings.LastIndex(repoName, "/"); idx >= 0 {
		repoName = repoName[idx+1:]
	}
	if alnum(repoName) == pkg {
		return true
	}
	parts := strings.FieldsFunc(repoName, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	if len(parts) < 2 {
		return false
	}
	for _, affix := range repoAffixes {
		if parts[0] == affix && alnum(strings.Join(parts[1:], "")) == pkg {
			return true
		}
		if parts[len(parts)-1] == affix && alnum(strings.Join(parts[:len(parts)-1], "")) == pkg {
			return true
		}
	}
	return false
}

func alnum(value string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(value) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

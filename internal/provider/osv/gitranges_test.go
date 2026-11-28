package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/provider"
	"github.com/hibouhq/hibou/internal/versioncmp"
)

const undiciRepo = "https://github.com/nodejs/undici"

func TestGitRangesDisabledByDefault(t *testing.T) {
	srv := &gitTestServer{t: t, byRepo: map[string][]string{
		undiciRepo: {gitRecordJSON("CVE-2026-120474", nil, undiciRepo, []string{"v7.30.1"}, "")},
	}}
	server := srv.start()
	defer server.Close()
	results, err := New(server.URL, zerolog.Nop()).QueryPackages(context.Background(), []provider.PackageQuery{
		{Ecosystem: "npm", Name: "undici", Version: "7.30.1", SourceRepo: undiciRepo},
	})
	if err != nil || len(results) != 0 || len(srv.gitQueries) != 0 {
		t.Fatalf("disabled fallback queried repositories: results=%v queries=%v err=%v", results, srv.gitQueries, err)
	}
}

// gitTestServer serves the three OSV endpoints the provider uses. Package
// queries answer from byPackage, git queries from byRepo (raw records, so
// the "versions" and "repo" fields survive), and record fetches from byID.
type gitTestServer struct {
	t         *testing.T
	byPackage map[string][]string
	byID      map[string]vulnerability
	byRepo    map[string][]string
	gitStatus int

	mu         sync.Mutex
	gitQueries []string
	fetched    []string
}

func (s *gitTestServer) start() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			var req queryBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				s.t.Errorf("decode querybatch: %v", err)
			}
			resp := queryBatchResponse{Results: make([]queryResult, len(req.Queries))}
			for i, q := range req.Queries {
				for _, id := range s.byPackage[q.Package.Ecosystem+"/"+q.Package.Name] {
					resp.Results[i].Vulns = append(resp.Results[i].Vulns, vulnerability{ID: id})
				}
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.URL.Path == "/v1/query":
			var req gitQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				s.t.Errorf("decode query: %v", err)
			}
			if req.Package.Ecosystem != "GIT" {
				s.t.Errorf("git query ecosystem = %q, want GIT", req.Package.Ecosystem)
			}
			s.mu.Lock()
			s.gitQueries = append(s.gitQueries, req.Package.Name)
			s.mu.Unlock()
			if s.gitStatus != 0 {
				w.WriteHeader(s.gitStatus)
				return
			}
			raws := make([]json.RawMessage, 0)
			for _, raw := range s.byRepo[req.Package.Name] {
				raws = append(raws, json.RawMessage(raw))
			}
			_ = json.NewEncoder(w).Encode(gitQueryResponse{Vulns: raws})
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			s.mu.Lock()
			s.fetched = append(s.fetched, id)
			s.mu.Unlock()
			vuln, ok := s.byID[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(vuln)
		default:
			s.t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
}

func gitRecordJSON(id string, aliases []string, repo string, tags []string, extra string) string {
	record := map[string]any{
		"id":      id,
		"aliases": aliases,
		"summary": id + " summary",
		"affected": []map[string]any{{
			"ranges":   []map[string]any{{"type": "GIT", "repo": repo, "events": []map[string]string{{"introduced": "abc"}, {"fixed": "def"}}}},
			"versions": tags,
		}},
	}
	encoded, _ := json.Marshal(record)
	if extra != "" {
		return strings.TrimSuffix(string(encoded), "}") + "," + extra + "}"
	}
	return string(encoded)
}

func semverRange(name, introduced, fixed string) affectedPackage {
	return affectedPackage{
		Package: queryPackage{Name: name, Ecosystem: "npm"},
		Ranges:  []affectedRange{{Type: "SEMVER", Events: []rangeEvent{{Introduced: introduced}, {Fixed: fixed}}}},
	}
}

func resultByID(results []provider.AdvisoryResult) map[string]provider.AdvisoryResult {
	out := make(map[string]provider.AdvisoryResult, len(results))
	for _, r := range results {
		out[r.ProviderID] = r
	}
	return out
}

func affects(t *testing.T, result provider.AdvisoryResult, ecosystem, name, version string) bool {
	t.Helper()
	for _, r := range result.AffectedRanges {
		if r.Ecosystem != ecosystem || r.PackageName != name {
			continue
		}
		in, err := versioncmp.InRange(ecosystem, version, r.Introduced, r.Fixed, r.LastAffected)
		if err != nil {
			t.Fatalf("InRange(%s): %v", version, err)
		}
		if in {
			return true
		}
	}
	return false
}

// The case this lane was written for: undici's maintainers published six
// CVEs with fixes in 7.30.2 and 8.12.4. OSV held them only as records on
// the repository; the GHSA records were not imported yet.
func TestGitRangesMatchAdvisoryNotYetReviewed(t *testing.T) {
	srv := &gitTestServer{
		t:         t,
		byPackage: map[string][]string{"npm/undici": {"GHSA-old"}},
		byID: map[string]vulnerability{
			// Reviewed long ago: the package lane returns it, with its CVE alias.
			"GHSA-old": {ID: "GHSA-old", Aliases: []string{"CVE-2022-0001"}, Affected: []affectedPackage{semverRange("undici", "0", "5.8.0")}},
			// Reviewed, and names another package of the same repository.
			"GHSA-other": {ID: "GHSA-other", Aliases: []string{"CVE-2026-0003"}, Affected: []affectedPackage{semverRange("undici-types", "0", "9.0.0")}},
		},
		byRepo: map[string][]string{undiciRepo: {
			gitRecordJSON("CVE-2022-0001", []string{"GHSA-old"}, undiciRepo, []string{"v5.0.0", "v5.7.0"}, ""),
			gitRecordJSON("CVE-2026-120474", []string{"GHSA-7xg3-fphp-28hg"}, undiciRepo, []string{"v7.30.0", "v7.30.1", "v8.12.3", "v8.12.3", "nightly", "v8.0.0-rc.1"}, ""),
			gitRecordJSON("CVE-2026-0003", []string{"GHSA-other"}, undiciRepo, []string{"v7.30.1"}, ""),
			gitRecordJSON("CVE-2026-0004", nil, undiciRepo, []string{"v7.30.1"}, `"withdrawn":"2026-11-10T00:00:00Z"`),
			gitRecordJSON("CVE-2026-0005", nil, "https://github.com/someone/else", []string{"v7.30.1"}, ""),
		}},
	}
	server := srv.start()
	defer server.Close()

	results, err := New(server.URL, zerolog.Nop()).WithGitRanges(true).QueryPackages(context.Background(), []provider.PackageQuery{
		{Ecosystem: "npm", Name: "undici", Version: "7.30.1", SourceRepo: undiciRepo},
	})
	if err != nil {
		t.Fatalf("QueryPackages: %v", err)
	}
	byID := resultByID(results)
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if want := []string{"CVE-2026-120474", "GHSA-old"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("results = %v, want %v (covered, reviewed-elsewhere, withdrawn and foreign-repo records dropped)", ids, want)
	}

	found := byID["CVE-2026-120474"]
	if found.ProviderName != "osv" || !reflect.DeepEqual(found.Aliases, []string{"GHSA-7xg3-fphp-28hg"}) {
		t.Fatalf("git record mapped as %q aliases %v", found.ProviderName, found.Aliases)
	}
	if len(found.AffectedRanges) != 4 {
		t.Fatalf("ranges = %+v, want one per distinct version tag (7.30.0, 7.30.1, 8.12.3, 8.0.0-rc.1)", found.AffectedRanges)
	}
	for _, r := range found.AffectedRanges {
		if r.Introduced == "" || r.Introduced != r.LastAffected || r.Fixed != "" || r.Source != "osv" {
			t.Fatalf("range %+v is not an exact-version osv range", r)
		}
	}
	for version, want := range map[string]bool{"7.30.1": true, "8.12.3": true, "7.30.0": true, "7.30.2": false, "8.12.4": false, "6.29.1": false, "7.29.9": false} {
		if got := affects(t, found, "npm", "undici", version); got != want {
			t.Errorf("undici %s affected = %v, want %v", version, got, want)
		}
	}
	if !reflect.DeepEqual(srv.gitQueries, []string{undiciRepo}) {
		t.Fatalf("git queries = %v, want one for the source repository", srv.gitQueries)
	}
}

func TestGitRangesNeedASourceRepoAndASupportedEcosystem(t *testing.T) {
	srv := &gitTestServer{t: t, byRepo: map[string][]string{
		undiciRepo: {gitRecordJSON("CVE-2026-1", nil, undiciRepo, []string{"v1.0.0"}, "")},
	}}
	server := srv.start()
	defer server.Close()

	results, err := New(server.URL, zerolog.Nop()).WithGitRanges(true).QueryPackages(context.Background(), []provider.PackageQuery{
		{Ecosystem: "npm", Name: "undici", Version: "1.0.0"},
		{Ecosystem: "go", Name: "github.com/nodejs/undici", Version: "v1.0.0", SourceRepo: undiciRepo},
	})
	if err != nil {
		t.Fatalf("QueryPackages: %v", err)
	}
	if len(results) != 0 || len(srv.gitQueries) != 0 {
		t.Fatalf("results = %v, git queries = %v; want neither", results, srv.gitQueries)
	}
}

func TestGitRangesIgnoreBareTagsOfMultiPackageRepositories(t *testing.T) {
	const repo = "https://github.com/acme/monorepo"
	srv := &gitTestServer{t: t, byRepo: map[string][]string{repo: {
		gitRecordJSON("CVE-2026-10", nil, repo, []string{"v7.24.0"}, ""),
		gitRecordJSON("CVE-2026-11", nil, repo, []string{"@acme/core@1.2.3", "@acme/cli@9.9.9", "core-v1.2.4", "cli/v3.0.0"}, ""),
	}}}
	server := srv.start()
	defer server.Close()

	results, err := New(server.URL, zerolog.Nop()).WithGitRanges(true).QueryPackages(context.Background(), []provider.PackageQuery{
		{Ecosystem: "npm", Name: "@acme/core", Version: "1.2.3", SourceRepo: repo},
		{Ecosystem: "npm", Name: "@acme/cli", Version: "9.9.9", SourceRepo: repo},
	})
	if err != nil {
		t.Fatalf("QueryPackages: %v", err)
	}
	if len(results) != 1 || results[0].ProviderID != "CVE-2026-11" {
		t.Fatalf("results = %+v, want only the record whose tags name the packages", results)
	}
	got := map[string][]string{}
	for _, r := range results[0].AffectedRanges {
		got[r.PackageName] = append(got[r.PackageName], r.Introduced)
	}
	want := map[string][]string{"@acme/core": {"1.2.3", "1.2.4"}, "@acme/cli": {"9.9.9", "3.0.0"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("versions by package = %v, want %v", got, want)
	}
	if len(srv.gitQueries) != 1 {
		t.Fatalf("git queries = %v, want one per repository", srv.gitQueries)
	}
}

func TestGitQueryFailureFailsTheBatch(t *testing.T) {
	for _, status := range []int{http.StatusBadGateway, http.StatusTooManyRequests, http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := &gitTestServer{t: t, gitStatus: status}
			server := srv.start()
			defer server.Close()
			_, err := New(server.URL, zerolog.Nop()).WithGitRanges(true).QueryPackages(context.Background(), []provider.PackageQuery{
				{Ecosystem: "npm", Name: "undici", Version: "7.30.1", SourceRepo: undiciRepo},
			})
			if err == nil {
				t.Fatal("QueryPackages succeeded; a failed git query must not be cached as \"no advisories\"")
			}
		})
	}
}

func TestGitQueryMalformedRecordFailsTheBatch(t *testing.T) {
	srv := &gitTestServer{t: t, byRepo: map[string][]string{undiciRepo: {
		`{"id":"CVE-2026-1","affected":[{"versions":123}]}`,
	}}}
	server := srv.start()
	defer server.Close()
	_, err := New(server.URL, zerolog.Nop()).WithGitRanges(true).QueryPackages(context.Background(), []provider.PackageQuery{
		{Ecosystem: "npm", Name: "undici", SourceRepo: undiciRepo},
	})
	if err == nil {
		t.Fatal("malformed advisory must not be cached as no advisories")
	}
}

func TestGitQueryAliasLookupFailureFailsTheBatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(queryBatchResponse{Results: []queryResult{{}}})
		case "/v1/query":
			_ = json.NewEncoder(w).Encode(gitQueryResponse{Vulns: []json.RawMessage{
				json.RawMessage(gitRecordJSON("CVE-2026-1", []string{"GHSA-unavailable"}, undiciRepo, []string{"v7.30.1"}, "")),
			}})
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	_, err := New(server.URL, zerolog.Nop()).WithGitRanges(true).QueryPackages(context.Background(), []provider.PackageQuery{
		{Ecosystem: "npm", Name: "undici", SourceRepo: undiciRepo},
	})
	if err == nil {
		t.Fatal("failed alias lookup must not be treated as an unreviewed advisory")
	}
}

func TestGitQueryPaginationBound(t *testing.T) {
	for _, pages := range []int{2, maxGitQueryPages, maxGitQueryPages + 1} {
		t.Run(strconv.Itoa(pages), func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req gitQueryRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode query: %v", err)
					return
				}
				wantToken := ""
				if requests > 0 {
					wantToken = strconv.Itoa(requests)
				}
				if req.PageToken != wantToken {
					t.Errorf("page token = %q, want %q", req.PageToken, wantToken)
				}
				requests++
				response := gitQueryResponse{Vulns: []json.RawMessage{
					json.RawMessage(gitRecordJSON(fmt.Sprintf("CVE-2026-%d", requests), nil, undiciRepo, []string{"v7.30.1"}, "")),
				}}
				if requests < pages {
					response.NextPageToken = strconv.Itoa(requests)
				}
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			records, err := New(server.URL, zerolog.Nop()).fetchGitRecords(context.Background(), undiciRepo)
			if err != nil {
				t.Fatalf("fetchGitRecords: %v", err)
			}
			wantRecords := pages
			if pages > maxGitQueryPages {
				wantRecords = 0
			}
			if requests != min(pages, maxGitQueryPages) || len(records) != wantRecords {
				t.Fatalf("requests=%d records=%d, want requests=%d records=%d", requests, len(records), min(pages, maxGitQueryPages), wantRecords)
			}
		})
	}
}

func TestGitRangeTagVersionBound(t *testing.T) {
	for _, count := range []int{maxGitTagVersions, maxGitTagVersions + 1} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			tags := make([]string, count)
			for i := range tags {
				tags[i] = fmt.Sprintf("v1.0.%d", i)
			}
			srv := &gitTestServer{t: t, byRepo: map[string][]string{undiciRepo: {
				gitRecordJSON("CVE-2026-1", nil, undiciRepo, tags, ""),
			}}}
			server := srv.start()
			defer server.Close()
			results, err := New(server.URL, zerolog.Nop()).WithGitRanges(true).QueryPackages(context.Background(), []provider.PackageQuery{
				{Ecosystem: "npm", Name: "undici", SourceRepo: undiciRepo},
			})
			if err != nil {
				t.Fatalf("QueryPackages: %v", err)
			}
			if count > maxGitTagVersions {
				if len(results) != 0 {
					t.Fatal("oversized tag list must be skipped whole")
				}
			} else if len(results) != 1 || len(results[0].AffectedRanges) != count {
				t.Fatalf("results = %+v, want one record with %d exact ranges", results, count)
			}
		})
	}
}

func TestGitQueryRejectedRepositoryIsNoRecords(t *testing.T) {
	srv := &gitTestServer{t: t, gitStatus: http.StatusBadRequest, byPackage: map[string][]string{"npm/undici": {"GHSA-old"}}, byID: map[string]vulnerability{
		"GHSA-old": {ID: "GHSA-old", Affected: []affectedPackage{semverRange("undici", "0", "5.8.0")}},
	}}
	server := srv.start()
	defer server.Close()

	results, err := New(server.URL, zerolog.Nop()).WithGitRanges(true).QueryPackages(context.Background(), []provider.PackageQuery{
		{Ecosystem: "npm", Name: "undici", Version: "7.30.1", SourceRepo: undiciRepo},
	})
	if err != nil {
		t.Fatalf("QueryPackages: %v", err)
	}
	if len(results) != 1 || results[0].ProviderID != "GHSA-old" {
		t.Fatalf("results = %+v, want the package-level advisory only", results)
	}
}

func TestSplitTag(t *testing.T) {
	for _, tt := range []struct {
		tag, pkg, want string
		named          bool
	}{
		{"v7.30.1", "undici", "7.30.1", false},
		{"7.30.1", "undici", "7.30.1", false},
		{"V2.0.0", "undici", "2.0.0", false},
		{"@acme/core@1.2.3", "@acme/core", "1.2.3", true},
		{"core@1.2.3", "@acme/core", "1.2.3", true},
		{"@acme/cli@1.2.3", "@acme/core", "", false},
		{"jackson-databind-2.15.0", "com.fasterxml.jackson.core:jackson-databind", "2.15.0", true},
		{"rel/commons-text-1.10.0", "org.apache.commons:commons-text", "1.10.0", true},
		{"core/v1.4.0", "@acme/core", "1.4.0", true},
		{"@acme/core/v1.4.0", "@acme/core", "1.4.0", true},
		{"@other/core/v1.4.0", "@acme/core", "", false},
		{"@other/core@1.4.0", "@acme/core", "", false},
		{"cli/v1.4.0", "@acme/core", "", false},
		{"other-1.0.0", "undici", "", false},
		{"nightly", "undici", "", false},
		{"", "undici", "", false},
	} {
		got, named := splitTag(tt.tag, tt.pkg)
		if got != tt.want || named != tt.named {
			t.Errorf("splitTag(%q, %q) = %q, %v; want %q, %v", tt.tag, tt.pkg, got, named, tt.want, tt.named)
		}
	}
}

func TestPackageNamedAfterRepo(t *testing.T) {
	for _, tt := range []struct {
		pkg, repo string
		want      bool
	}{
		{"undici", "https://github.com/nodejs/undici", true},
		{"undici", "git+https://github.com/nodejs/undici.git", true},
		{"semver", "https://github.com/npm/node-semver", true},
		{"org.json:json", "https://github.com/douglascrockford/json-java", true},
		{"com.fasterxml.jackson.core:jackson-databind", "https://github.com/fasterxml/jackson-databind", true},
		{"@babel/core", "https://github.com/babel/babel", false},
		{"react-dom", "https://github.com/facebook/react", false},
		{"undici-types", "https://github.com/nodejs/undici", false},
		{"", "https://github.com/nodejs/undici", false},
	} {
		if got := packageNamedAfterRepo(tt.pkg, tt.repo); got != tt.want {
			t.Errorf("packageNamedAfterRepo(%q, %q) = %v, want %v", tt.pkg, tt.repo, got, tt.want)
		}
	}
}

package remediation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hibouhq/hibou/internal/advisorydb"
)

func TestListRegistryVersionsAcrossManagers(t *testing.T) {
	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/@scope/pkg" && r.URL.RawPath != "/%40scope%2Fpkg" {
			t.Errorf("unexpected npm path: path=%q raw=%q", r.URL.Path, r.URL.RawPath)
		}
		_, _ = w.Write([]byte(`{"versions":{"1.0.0":{},"1.1.0":{},"2.0.0":{}}}`))
	}))
	defer npmSrv.Close()

	versions, err := ListRegistryVersions(t.Context(), npmSrv.Client(), "npm", npmSrv.URL, "@scope/pkg")
	if err != nil || len(versions) != 3 {
		t.Fatalf("npm versions = %v, err=%v", versions, err)
	}

	mavenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/org/apache/commons/commons-compress/maven-metadata.xml" {
			t.Errorf("unexpected maven path: %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`<metadata><versioning><versions><version>1.24.0</version><version>1.26.0</version><version>1.28.0</version></versions></versioning></metadata>`))
	}))
	defer mavenSrv.Close()

	versions, err = ListRegistryVersions(t.Context(), mavenSrv.Client(), "maven", mavenSrv.URL, "org.apache.commons:commons-compress")
	if err != nil || len(versions) != 3 || versions[2] != "1.28.0" {
		t.Fatalf("maven versions = %v, err=%v", versions, err)
	}

	pySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/my-pkg/" {
			t.Errorf("unexpected pypi path: %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"versions":["2.0.6","2.0.7","2.2.0"]}`))
	}))
	defer pySrv.Close()

	versions, err = ListRegistryVersions(t.Context(), pySrv.Client(), "python", pySrv.URL, "My_Pkg")
	if err != nil || len(versions) != 3 || versions[1] != "2.0.7" {
		t.Fatalf("python versions = %v, err=%v", versions, err)
	}
}

func TestBuildPackageVersionCandidatesAnnotations(t *testing.T) {
	pkg := DirectPackage{
		Name:               "axios",
		Version:            "1.6.2",
		RecommendedVersion: "1.21.1",
		MinSafeVersion:     "1.7.4",
		Advisories: []PackageAdvisory{
			{ID: "CVE-2025-1", Severity: "CRITICAL", FixedVersions: []string{"1.7.4"}},
		},
	}
	match := func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
		var out []AdvisoryMatch
		for _, p := range purls {
			private := false
			entry := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private}
			switch p {
			case "pkg:npm/axios@1.6.2":
				entry.Advisories = []MatchedAdvisory{{CanonicalID: "CVE-2025-1", Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "axios", Introduced: "0", Fixed: "1.7.4"}}}}
			case "pkg:npm/axios@1.7.3":
				entry.Advisories = []MatchedAdvisory{{CanonicalID: "CVE-2025-1", Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "axios", Introduced: "0", Fixed: "1.7.4"}}}}
			case "pkg:npm/axios@1.20.0":
				entry.Decision = "hold"
				entry.Reason = "cooldown"
			}
			out = append(out, entry)
		}
		return out, nil
	}

	candidates, err := BuildPackageVersionCandidates(
		t.Context(), "npm", pkg,
		[]string{"1.5.0", "1.6.2", "1.7.3", "1.7.4", "1.20.0", "1.21.1", "2.0.0-beta.1", "2.0.0"},
		false, match,
	)
	if err != nil {
		t.Fatal(err)
	}
	// Prerelease 2.0.0-beta.1 and older 1.5.0 must be excluded; sorted newest-first.
	wantOrder := []string{"2.0.0", "1.21.1", "1.20.0", "1.7.4", "1.7.3", "1.6.2"}
	if len(candidates) != len(wantOrder) {
		t.Fatalf("len(candidates) = %d, want %d (%+v)", len(candidates), len(wantOrder), candidates)
	}
	for i, w := range wantOrder {
		if candidates[i].Version != w {
			t.Fatalf("candidates[%d].Version = %q, want %q", i, candidates[i].Version, w)
		}
	}
	if candidates[0].Bump != "major" || !candidates[0].FixesSelected {
		t.Fatalf("unexpected 2.0.0 candidate: %+v", candidates[0])
	}
	if !candidates[1].Recommended || candidates[1].Bump != "minor" {
		t.Fatalf("unexpected 1.21.1 candidate: %+v", candidates[1])
	}
	if candidates[2].PolicyDecision != "hold" || candidates[2].PolicyReason != "cooldown" {
		t.Fatalf("unexpected 1.20.0 candidate: %+v", candidates[2])
	}
	if !candidates[3].MinimalFix || candidates[3].Bump != "minor" || candidates[3].RemainingVulns != 0 {
		t.Fatalf("unexpected 1.7.4 candidate (expected minimal fix): %+v", candidates[3])
	}
	if candidates[4].FixesSelected || candidates[4].RemainingVulns != 1 || len(candidates[4].RemainingIDs) != 1 || candidates[4].RemainingIDs[0] != "CVE-2025-1" || candidates[4].IntroducedVulns != 0 {
		t.Fatalf("unexpected 1.7.3 candidate (should list CVE-2025-1 remaining with 0 introduced): %+v", candidates[4])
	}
	if candidates[5].Bump != "current" || candidates[5].FixesSelected {
		t.Fatalf("unexpected 1.6.2 current candidate: %+v", candidates[5])
	}

	// Prerelease inclusion works when requested.
	withPre, err := BuildPackageVersionCandidates(t.Context(), "npm", pkg, []string{"2.0.0-beta.1"}, true, match)
	if err != nil {
		t.Fatal(err)
	}
	foundPre := false
	for _, c := range withPre {
		if c.Version == "2.0.0-beta.1" && c.Prerelease {
			foundPre = true
		}
	}
	if !foundPre {
		t.Fatalf("expected prerelease candidate included when includePrereleases=true: %+v", withPre)
	}

	// Introduced new CVE vs remaining baseline CVE without pre-populated pkg.Advisories.
	noAdvPkg := DirectPackage{Name: "lodash", Version: "4.17.20"}
	noAdvCands, err := BuildPackageVersionCandidates(
		t.Context(), "npm", noAdvPkg, []string{"4.17.20", "4.17.21"}, false,
		func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
			var out []AdvisoryMatch
			for _, p := range purls {
				private := false
				entry := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private}
				switch p {
				case "pkg:npm/lodash@4.17.20":
					entry.Advisories = []MatchedAdvisory{{CanonicalID: "CVE-BASE"}}
				case "pkg:npm/lodash@4.17.21":
					entry.Advisories = []MatchedAdvisory{{CanonicalID: "CVE-BASE"}, {CanonicalID: "CVE-NEW"}}
				}
				out = append(out, entry)
			}
			return out, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if noAdvCands[0].Version != "4.17.21" || noAdvCands[0].FixesSelected ||
		len(noAdvCands[0].RemainingIDs) != 1 || noAdvCands[0].RemainingIDs[0] != "CVE-BASE" ||
		noAdvCands[0].IntroducedVulns != 1 || len(noAdvCands[0].IntroducedIDs) != 1 || noAdvCands[0].IntroducedIDs[0] != "CVE-NEW" {
		t.Fatalf("expected separate remaining vs introduced CVEs: %+v", noAdvCands[0])
	}
}

func TestListRegistryVersionsSecurityAndBuildCandidatesRetention(t *testing.T) {
	if _, err := ListRegistryVersions(t.Context(), nil, "maven", "", "com.example:.."); err == nil {
		t.Fatal("expected .. Maven coordinate rejection")
	}
	if _, err := ListRegistryVersions(t.Context(), nil, "npm", "", ".."); err == nil {
		t.Fatal("expected .. npm package rejection")
	}
	if _, err := ListRegistryVersions(t.Context(), nil, "npm", "http://evil.example", "axios"); err == nil {
		t.Fatal("expected non-HTTPS non-loopback registryURL rejection")
	}

	// NewNPMMirrorClient contract: canonical registryURL ("") works over mirrorClient.
	mirrorSrv, mirrorCfg := mirrorFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/artifactory/api/npm/packages/@scope%2fpkg" && r.URL.Path != "/artifactory/api/npm/packages/@scope/pkg" {
			t.Errorf("unexpected mirror path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"versions":{"1.0.0":{},"1.0.1":{}}}`))
	}))
	_ = mirrorSrv
	mirrorClient, err := NewNPMMirrorClient(mirrorCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer mirrorClient.CloseIdleConnections()
	vers, err := ListRegistryVersions(t.Context(), mirrorClient, "npm", "", "@scope/pkg")
	if err != nil || len(vers) != 2 {
		t.Fatalf("mirror ListRegistryVersions failed: vers=%v err=%v", vers, err)
	}

	// Retain same-major candidates when >40 newer majors exist; classify Maven -jre as non-prerelease.
	raw := []string{"1.0.0", "1.0.1", "1.1.0"}
	for i := 2; i <= 50; i++ {
		raw = append(raw, string(rune('0'+i/10))+string(rune('0'+i%10))+".0.0")
	}
	priv := false
	cands, err := BuildPackageVersionCandidates(
		t.Context(), "maven",
		DirectPackage{Name: "com.google.guava:guava", Version: "1.0.0", Advisories: []PackageAdvisory{{ID: "CVE-1"}}},
		append(raw, "1.0.2-jre"), false,
		func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
			out := make([]AdvisoryMatch, 0, len(purls))
			for _, p := range purls {
				entry := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &priv}
				if strings.HasSuffix(p, "@1.0.0") {
					entry.Advisories = []MatchedAdvisory{{CanonicalID: "CVE-1"}}
				}
				out = append(out, entry)
			}
			return out, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	hasSameMajorPatch := false
	hasJRE := false
	for _, c := range cands {
		if c.Version == "1.0.1" {
			hasSameMajorPatch = true
		}
		if c.Version == "1.0.2-jre" && !c.Prerelease {
			hasJRE = true
		}
	}
	if !hasSameMajorPatch || !hasJRE {
		t.Fatalf("expected same-major patch and non-prerelease -jre retained, got %+v", cands)
	}
}

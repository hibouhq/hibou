package remediation

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStrictOriginPreservationAndNoSilentRewrite(t *testing.T) {
	mirror := "https://artifactory.corp.internal/artifactory/api/npm/team-a"

	// approvedNPMLocation must NOT accept registry.npmjs.org when unit origin is an internal mirror.
	npmURL, _ := url.Parse("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
	if approvedNPMLocation(npmURL, mirror) {
		t.Fatal("approvedNPMLocation silently accepted registry.npmjs.org for an internal mirror")
	}
	if !approvedNPMLocation(npmURL, "") {
		t.Fatal("approvedNPMLocation rejected registry.npmjs.org for default public origin")
	}
	siblingURL, _ := url.Parse("https://artifactory.corp.internal/artifactory/api/npm/team-b/lodash/-/lodash-4.17.21.tgz")
	if approvedNPMLocation(siblingURL, mirror) {
		t.Fatal("approvedNPMLocation matched sibling path outside configured mirror base")
	}
	sameMirrorURL, _ := url.Parse(mirror + "/lodash/-/lodash-4.17.21.tgz")
	if !approvedNPMLocation(sameMirrorURL, mirror) {
		t.Fatal("approvedNPMLocation rejected matching mirror URL")
	}

	// canonicalizeProxyLocations must only rewrite proxy URL -> origin, never registry.npmjs.org -> mirror.
	_, lock := npmFixture(t, "1.0.0", "1.0.0")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := canonicalizeProxyLocations(root, testUnit(), "http://127.0.0.1:4321/job/", mirror); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(root, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(after), mirror) || !strings.Contains(string(after), "https://registry.npmjs.org/") {
		t.Fatalf("canonicalizeProxyLocations rewrote registry.npmjs.org to internal mirror: %s", after)
	}

	// verifyNPMLockfileOriginsPreserved catches host drift, Artifactory path drift, and loopback proxy leakage.
	_, mirrorBefore := npmFixture(t, "1.0.0", "1.0.0")
	mirrorBefore = strings.ReplaceAll(mirrorBefore, "https://registry.npmjs.org/", mirror+"/")
	_, mirrorAfterOK := npmFixture(t, "1.0.1", "1.0.0")
	mirrorAfterOK = strings.ReplaceAll(mirrorAfterOK, "https://registry.npmjs.org/", mirror+"/")
	if err := verifyNPMLockfileOriginsPreserved([]byte(mirrorBefore), []byte(mirrorAfterOK), mirror); err != nil {
		t.Fatalf("valid mirror lockfile rejected: %v", err)
	}
	driftTeamB := strings.ReplaceAll(mirrorAfterOK, mirror+"/", "https://artifactory.corp.internal/artifactory/api/npm/team-b/")
	if err := verifyNPMLockfileOriginsPreserved([]byte(mirrorBefore), []byte(driftTeamB), mirror); err == nil {
		t.Fatal("path-prefix drift accepted by verifyNPMLockfileOriginsPreserved")
	}
	driftPublic := strings.ReplaceAll(mirrorAfterOK, mirror+"/", "https://registry.npmjs.org/")
	if err := verifyNPMLockfileOriginsPreserved([]byte(mirrorBefore), []byte(driftPublic), mirror); err == nil {
		t.Fatal("host drift to registry.npmjs.org accepted by verifyNPMLockfileOriginsPreserved")
	}
	leakedProxy := strings.ReplaceAll(mirrorAfterOK, mirror+"/", "http://127.0.0.1:1234/job/")
	if err := verifyNPMLockfileOriginsPreserved([]byte(mirrorBefore), []byte(leakedProxy), mirror); err == nil {
		t.Fatal("ephemeral proxy URL accepted by verifyNPMLockfileOriginsPreserved")
	}
}

func TestNPMMultiRegistryDetectionSafeNPMRCAndEmptyLockFallback(t *testing.T) {
	allowed := []string{
		"https://artifactory-a.corp/artifactory/api/npm/npm-virtual",
		"https://npm-b.corp/npm",
		"https://registry.npmjs.org",
	}
	manifest, baseLock := npmFixture(t, "1.0.0", "1.0.0")
	lockA := strings.ReplaceAll(baseLock, "https://registry.npmjs.org/", allowed[0]+"/")
	lockB := strings.ReplaceAll(baseLock, "https://registry.npmjs.org/", allowed[1]+"/")

	root, sha := repository(t, map[string]string{
		"svc-a/package.json":      manifest,
		"svc-a/package-lock.json": lockA,
		"svc-a/.npmrc":            "# corporate mirror\nregistry = " + allowed[0] + "/\n",
		"svc-b/package.json":      manifest,
		"svc-b/package-lock.json": lockB,
		"svc-c/package.json":      manifest,
		"svc-c/package-lock.json": baseLock,
	})
	snapshot, err := CaptureManagedSnapshot(t.Context(), root, sha)
	if err != nil {
		t.Fatal(err)
	}
	input := ManagedInput{
		BaseSHA:            sha,
		Profiles:           managedTestProfiles(),
		AllowedRegistries:  map[string][]string{"npm": allowed},
		FallbackRegistries: map[string]string{"npm": allowed[1]},
	}
	res, err := PrepareManagedModules(t.Context(), root, input, snapshot, npmMatchFixture)
	if err != nil || len(res.Modules) != 3 {
		t.Fatalf("PrepareManagedModules failed: %+v %v", res, err)
	}
	wantOrigins := []string{allowed[0], allowed[1], allowed[2]}
	for i, want := range wantOrigins {
		mod := res.Modules[i]
		if mod.Unit == nil {
			t.Fatalf("module %d (%s) unavailable: %s", i, mod.Manifest, mod.Unavailable)
		}
		if mod.Unit.RegistryOrigin != want {
			t.Fatalf("module %s selected wrong origin %q, want %q", mod.Manifest, mod.Unit.RegistryOrigin, want)
		}
		for _, rf := range mod.Unit.RequiredFiles {
			if strings.HasSuffix(rf, ".npmrc") {
				t.Fatalf(".npmrc leaked into RequiredFiles: %v", mod.Unit.RequiredFiles)
			}
		}
	}

	// Unsafe .npmrc directives, unapproved URLs, mixed lockfiles, and .npmrc/lockfile conflict must be rejected.
	if _, reason := InspectManagedNPMControls("a/package.json", map[string][]byte{
		"a/.npmrc": []byte("registry=" + allowed[0] + "\n//artifactory-a.corp/:_authToken=secret\n"),
	}, allowed); reason == "" {
		t.Fatal(".npmrc with authToken was accepted")
	}
	if _, reason := InspectManagedNPMControls("a/package.json", map[string][]byte{
		"a/.npmrc": []byte("@corp:registry=https://evil.example/npm\n"),
	}, allowed); reason == "" {
		t.Fatal(".npmrc with scoped registry was accepted")
	}
	if _, err := DetectNPMRegistryOrigin([]byte(lockA), allowed, allowed[1], ""); err == nil {
		t.Fatal(".npmrc/lockfile disagreement accepted")
	}
	mixedLock := strings.Replace(lockA, `"node_modules/fixture-dependency":`, `"node_modules/extra":{"version":"1.0.0","resolved":"`+allowed[1]+`/extra/-/extra-1.0.0.tgz","integrity":"sha512-`+strings.Repeat("A", 86)+`=="},"node_modules/fixture-dependency":`, 1)
	if _, err := DetectNPMRegistryOrigin([]byte(mixedLock), allowed, "", ""); err == nil {
		t.Fatal("mixed-registry lockfile accepted")
	}

	// Empty lockfile uses fallback when multiple private mirrors exist, without overriding populated lockfiles.
	emptyLock := `{"name":"empty","lockfileVersion":3,"packages":{"":{"name":"empty"}}}`
	privateOnly := []string{allowed[0], allowed[1]}
	if _, err := DetectNPMRegistryOrigin([]byte(emptyLock), privateOnly, "", ""); err == nil {
		t.Fatal("ambiguous empty lockfile without fallback accepted")
	}
	if got, err := DetectNPMRegistryOrigin([]byte(emptyLock), privateOnly, "", allowed[1]); err != nil || got != allowed[1] {
		t.Fatalf("empty lockfile fallback failed: %q %v", got, err)
	}
}

func TestMavenAndPythonRegistryDetectionAndBrokerProxy(t *testing.T) {
	mavenMirror := "https://nexus.corp.internal/repository/maven-public"
	pypiMirror := "https://artifactory.corp.internal/artifactory/api/pypi/team-py/simple"

	customPOM := strings.Replace(testMavenPOM, "</properties>", `</properties>
  <repositories>
    <repository><id>corp</id><url>`+mavenMirror+`/</url></repository>
  </repositories>`, 1)
	customReq := "--index-url " + pypiMirror + "/\n" + testPythonRequirements

	files := map[string]string{
		"api/pom.xml":          customPOM,
		"py/requirements.txt":  customReq,
		"plain/pom.xml":        testMavenPOM,
		"plain-py/req-app.txt": testPythonRequirements,
	}
	root, sha := repository(t, files)
	snap, err := CaptureManagedSnapshot(t.Context(), root, sha)
	if err != nil {
		t.Fatal(err)
	}
	match := func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
		var out []AdvisoryMatch
		m1, _ := testMavenMatcher(ctx, purls)
		m2, _ := testPythonMatcher(ctx, purls)
		for i := range purls {
			if strings.HasPrefix(purls[i], "pkg:maven/") {
				out = append(out, m1[i])
			} else {
				out = append(out, m2[i])
			}
		}
		return out, nil
	}
	input := ManagedInput{
		BaseSHA:  sha,
		Profiles: managedTestProfiles(),
		AllowedRegistries: map[string][]string{
			"maven": {mavenMirror, publicMavenOrigin},
			"pypi":  {pypiMirror, publicPyPIOrigin},
		},
	}
	res, err := PrepareManagedModules(t.Context(), root, input, snap, match)
	if err != nil {
		t.Fatalf("PrepareManagedModules failed: %v", err)
	}
	byManifest := map[string]ManagedModule{}
	for _, m := range res.Modules {
		byManifest[m.Manifest] = m
	}
	if byManifest["api/pom.xml"].Unit == nil || byManifest["api/pom.xml"].Unit.RegistryOrigin != mavenMirror {
		t.Fatalf("custom Maven repo not auto-detected: %+v", byManifest["api/pom.xml"])
	}
	if byManifest["py/requirements.txt"].Unit == nil || byManifest["py/requirements.txt"].Unit.RegistryOrigin != pypiMirror {
		t.Fatalf("custom PyPI --index-url not auto-detected: %+v", byManifest["py/requirements.txt"])
	}
	if byManifest["plain/pom.xml"].Unit == nil || byManifest["plain/pom.xml"].Unit.RegistryOrigin != publicMavenOrigin {
		t.Fatalf("default Maven Central not selected when public enabled: %+v", byManifest["plain/pom.xml"])
	}

	// Verify Maven/Python manifest preservation checks allow updating version without altering repository/--index-url.
	updatedReq, err := applyPythonTargets([]byte(customReq), []VersionTarget{{Name: "urllib3", Mode: "exact", Version: "2.0.7"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(updatedReq), "--index-url "+pypiMirror) {
		t.Fatalf("applyPythonTargets stripped --index-url: %s", updatedReq)
	}
	if err := verifyPythonManifestMutationOnlyDeps([]byte(customReq), updatedReq); err != nil {
		t.Fatalf("verifyPythonManifestMutationOnlyDeps rejected valid update with --index-url: %v", err)
	}
	changedIndex := strings.Replace(string(updatedReq), pypiMirror, "https://evil.example/simple", 1)
	if err := verifyPythonManifestMutationOnlyDeps([]byte(customReq), []byte(changedIndex)); err == nil {
		t.Fatal("verifyPythonManifestMutationOnlyDeps allowed changing --index-url")
	}

	updatedPOM, err := applyMavenTargets([]byte(customPOM), []VersionTarget{{Name: "com.fasterxml.jackson.core:jackson-databind", Mode: "exact", Version: "2.15.3"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyMavenManifestMutationOnlyDeps([]byte(customPOM), updatedPOM); err != nil {
		t.Fatalf("verifyMavenManifestMutationOnlyDeps rejected valid update with approved repo: %v", err)
	}
	if err := DetectPythonErrorCase(); err != nil {
		t.Fatal(err)
	}

	// Broker routes for custom Maven & PyPI mirrors enforce private-namespace checks and rewrite PyPI archive URLs.
	pypiMock := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/artifactory/api/pypi/team-py/simple/requests/":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/vnd.pypi.simple.v1+json"}},
				Body: io.NopCloser(strings.NewReader(`{
					"name":"requests",
					"versions":["2.32.3"],
					"files":[{"filename":"requests-2.32.3-py3-none-any.whl","url":"../../packages/requests-2.32.3-py3-none-any.whl#sha256=abc"}]
				}`)),
			}, nil
		case "/artifactory/api/pypi/team-py/packages/requests-2.32.3-py3-none-any.whl":
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("wheel-bytes")),
			}, nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(nil)}, nil
		}
	})}
	broker, closeBroker, err := ManagedBrokerHandlerWithOptions(t.Context(), func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
		out := make([]AdvisoryMatch, 0, len(purls))
		for _, id := range purls {
			priv := strings.Contains(id, "secret")
			out = append(out, AdvisoryMatch{Purl: id, Supported: true, PrivateNamespace: &priv, Decision: "allow"})
		}
		return out, nil
	}, nil, ManagedBrokerOptions{
		Managers:   []string{"python"},
		PyPIOrigin: pypiMirror,
		PyPIClient: pypiMock,
	})
	if err != nil {
		t.Fatalf("ManagedBrokerHandlerWithOptions for PyPI mirror failed: %v", err)
	}
	defer func() { _ = closeBroker() }()

	recIdx := httptest.NewRecorder()
	broker.ServeHTTP(recIdx, httptest.NewRequest(http.MethodGet, "/pypi/requests/", nil))
	if recIdx.Code != http.StatusOK {
		t.Fatalf("PyPI mirror index HTTP %d: %s", recIdx.Code, recIdx.Body.String())
	}
	var idxPayload struct {
		Files []struct {
			URL string `json:"url"`
		} `json:"files"`
	}
	if err := json.Unmarshal(recIdx.Body.Bytes(), &idxPayload); err != nil || len(idxPayload.Files) != 1 ||
		idxPayload.Files[0].URL != "https://files.pythonhosted.org/packages/mirror/artifactory/api/pypi/team-py/packages/requests-2.32.3-py3-none-any.whl#sha256=abc" {
		t.Fatalf("unexpected rewritten PyPI mirror file URL: %+v %v", idxPayload, err)
	}

	recFile := httptest.NewRecorder()
	broker.ServeHTTP(recFile, httptest.NewRequest(http.MethodGet, "/pypi-files/packages/mirror/artifactory/api/pypi/team-py/packages/requests-2.32.3-py3-none-any.whl", nil))
	if recFile.Code != http.StatusOK || recFile.Body.String() != "wheel-bytes" {
		t.Fatalf("PyPI mirror file proxy failed: %d %q", recFile.Code, recFile.Body.String())
	}

	recBlocked := httptest.NewRecorder()
	broker.ServeHTTP(recBlocked, httptest.NewRequest(http.MethodGet, "/pypi/internal-secret-pkg/", nil))
	if recBlocked.Code != http.StatusForbidden {
		t.Fatalf("expected private Python package blocked on mirror (403), got %d", recBlocked.Code)
	}
}

func DetectPythonErrorCase() error {
	if _, err := DetectPythonRegistryOrigin([]byte("--extra-index-url https://pypi.org/simple\nrequests==2.31.0\n"), []string{publicPyPIOrigin}, ""); err == nil {
		return os.ErrInvalid
	}
	return nil
}

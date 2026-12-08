package scalibrplan_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"deps.dev/util/resolve"
	"deps.dev/util/semver"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/hibouhq/hibou/internal/advisorydb"
	"github.com/hibouhq/hibou/internal/gitexec"
	"github.com/hibouhq/hibou/internal/remediation"
	"github.com/hibouhq/hibou/internal/remediation/scalibrplan"
	"github.com/hibouhq/hibou/internal/toolchain"
)

type fixtureEnricher struct{ vulnerability *osvpb.Vulnerability }

func (fixtureEnricher) Name() string                       { return "vulnmatch/hibou" }
func (fixtureEnricher) Version() int                       { return 1 }
func (fixtureEnricher) Requirements() *plugin.Capabilities { return nil }
func (fixtureEnricher) RequiredPlugins() []string          { return nil }
func (e fixtureEnricher) Enrich(ctx context.Context, _ *enricher.ScanInput, inv *inventory.Inventory) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, p := range inv.Packages {
		if p.Name == "fixture-dependency" && p.Version == "1.0.0" {
			inv.PackageVulns = append(inv.PackageVulns, &inventory.PackageVuln{Package: p, Vulnerability: e.vulnerability})
		}
	}
	return nil
}

type scalibrBackend struct {
	resolver resolve.Client
	enricher enricher.Enricher
	verify   func(context.Context, string, remediation.Unit, remediation.UnitResult) (remediation.Verification, error)
}

func (b scalibrBackend) Validate(remediation.Unit) error { return nil }
func (b scalibrBackend) Generate(ctx context.Context, root string, u remediation.Unit) (remediation.UnitResult, error) {
	updates, err := scalibrplan.PlanNPMManifest(ctx, root, u, b.resolver, b.enricher)
	if err != nil {
		return remediation.UnitResult{}, err
	}
	return remediation.UnitResult{ID: u.ID, Updates: updates}, nil
}
func (b scalibrBackend) Verify(ctx context.Context, root string, u remediation.Unit, r remediation.UnitResult) (remediation.Verification, error) {
	return b.verify(ctx, root, u, r)
}

func gitRepo(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	root := t.TempDir()
	for file, data := range files {
		p := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	home := t.TempDir()
	for _, args := range [][]string{
		{"init", "--quiet"},
		{"add", "."},
		{"-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "--quiet", "-m", "baseline"},
	} {
		if _, err := gitexec.Run(t.Context(), gitexec.Config{Dir: root, Home: home, LocalOnly: true}, nil, args...); err != nil {
			t.Fatal(err)
		}
	}
	out, err := gitexec.Run(t.Context(), gitexec.Config{Dir: root, Home: home, LocalOnly: true}, nil, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return root, strings.TrimSpace(string(out))
}

func fixtureSCALIBR(t *testing.T) scalibrBackend {
	t.Helper()
	client := resolve.NewLocalClient()
	key := resolve.PackageKey{System: resolve.NPM, Name: "fixture-dependency"}
	for _, version := range []string{"1.0.0", "1.0.1"} {
		client.AddVersion(resolve.Version{VersionKey: resolve.VersionKey{PackageKey: key, VersionType: resolve.Concrete, Version: version}}, nil)
	}
	vulnerability := &osvpb.Vulnerability{
		Id: "TEST-1",
		Affected: []*osvpb.Affected{{
			Package: &osvpb.Package{Ecosystem: "npm", Name: "fixture-dependency"},
			Ranges: []*osvpb.Range{{
				Type:   osvpb.Range_SEMVER,
				Events: []*osvpb.Event{{Introduced: "0"}, {Fixed: "1.0.1"}},
			}},
		}},
	}
	return scalibrBackend{
		resolver: client,
		enricher: fixtureEnricher{vulnerability},
		verify: func(_ context.Context, root string, unit remediation.Unit, _ remediation.UnitResult) (remediation.Verification, error) {
			data, err := os.ReadFile(filepath.Join(root, unit.Manifest))
			if err != nil {
				return remediation.Verification{}, err
			}
			var manifest struct {
				Dependencies map[string]string `json:"dependencies"`
			}
			if err := json.Unmarshal(data, &manifest); err != nil {
				return remediation.Verification{}, err
			}
			constraint, err := semver.NPM.ParseConstraint(manifest.Dependencies["fixture-dependency"])
			if err != nil {
				return remediation.Verification{}, err
			}
			fixed := constraint.Match("1.0.1") && !constraint.Match("1.0.0")
			return remediation.Verification{
				DependencyFilesConsistent: true,
				SelectedVulnsAddressed:    fixed,
				NoIntroducedVulns:         true,
			}, nil
		},
	}
}

func TestSCALIBRGeneratesRealPatchOffline(t *testing.T) {
	original := "{\n  \"name\": \"fixture-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\"fixture-dependency\": \"1.0.0\"}\n}\n"
	root, sha := gitRepo(t, map[string]string{"package.json": original})
	unit := remediation.Unit{
		ID: "root", Manager: "npm", Manifest: "package.json",
		RequiredFiles: []string{"package.json"}, WritableFiles: []string{"package.json"},
		Vulns: []string{"TEST-1"}, UpgradeLevel: "patch",
		InputSHA256: map[string]string{"package.json": toolchain.Hash([]byte(original))},
	}
	artifact, err := (remediation.Engine{Backend: fixtureSCALIBR(t), TempDir: t.TempDir()}).Generate(t.Context(), remediation.Request{Repository: root, BaseSHA: sha, Units: []remediation.Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(artifact.Units) != 1 || len(artifact.Units[0].Updates) != 1 || !strings.Contains(string(artifact.Patch), "1.0.1") {
		t.Fatalf("missing actual SCALIBR update: %+v", artifact)
	}
	if strings.Contains(string(artifact.Patch), "-  \"name\"") {
		t.Fatal("unrelated manifest formatting changed")
	}
}

type failingResolver struct{ resolve.Client }

func (c failingResolver) Versions(context.Context, resolve.PackageKey) ([]resolve.Version, error) {
	return nil, errors.New("metadata unavailable")
}

func TestSCALIBRMetadataErrorsAreFatal(t *testing.T) {
	s := fixtureSCALIBR(t)
	s.resolver = failingResolver{s.resolver}
	root, sha := gitRepo(t, map[string]string{"package.json": `{"name":"app","version":"1.0.0","dependencies":{"fixture-dependency":"1.0.0"}}`})
	data, err := os.ReadFile(filepath.Join(root, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	u := remediation.Unit{
		ID: "root", Manager: "npm", Manifest: "package.json",
		RequiredFiles: []string{"package.json"}, WritableFiles: []string{"package.json"},
		Vulns: []string{"TEST-1"}, InputSHA256: map[string]string{"package.json": toolchain.Hash(data)},
	}
	artifact, err := (remediation.Engine{Backend: s}).Generate(t.Context(), remediation.Request{Repository: root, BaseSHA: sha, Units: []remediation.Unit{u}})
	if err == nil || artifact != nil {
		t.Fatal("metadata failure exposed an artifact")
	}
}

// TestManagedNPMUsesOnlyInternalMirrorWithRealNativeTools exercises real node,
// real npm, a scoped package (@scope/fixture-dependency), a 3-version ^ range
// (1.0.0, 1.0.1, 1.0.2) pinned to exact VersionTarget 1.0.1, and a TLS mirror.
func TestManagedNPMUsesOnlyInternalMirrorWithRealNativeTools(t *testing.T) {
	for _, binary := range []string{"node", "npm"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("preinstalled %s is unavailable: %v", binary, err)
		}
	}
	tool, err := remediation.InspectLocalNPM(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pkgName := "@scope/fixture-dependency"
	archives := map[string][]byte{}
	integrities := map[string]string{}
	for _, version := range []string{"1.0.0", "1.0.1", "1.0.2"} {
		var data bytes.Buffer
		zip := gzip.NewWriter(&data)
		writer := tar.NewWriter(zip)
		for name, contents := range map[string]string{
			"package/package.json": `{"name":"` + pkgName + `","version":"` + version + `"}`,
			"package/index.js":     "module.exports = true;\n",
		} {
			if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(contents))}); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write([]byte(contents)); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zip.Close(); err != nil {
			t.Fatal(err)
		}
		archives[version] = data.Bytes()
		sum := sha512.Sum512(data.Bytes())
		integrities[version] = "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	}
	var origin string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/-/") {
			for version, data := range archives {
				if strings.HasSuffix(r.URL.Path, "/fixture-"+version+".tgz") {
					_, _ = w.Write(data)
					return
				}
			}
			http.NotFound(w, r)
			return
		}
		versions := map[string]any{}
		for version := range archives {
			versions[version] = map[string]any{
				"name": pkgName, "version": version,
				"dist": map[string]string{
					"tarball":   origin + "/" + pkgName + "/-/fixture-" + version + ".tgz",
					"integrity": integrities[version],
				},
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": pkgName, "dist-tags": map[string]string{"latest": "1.0.2"}, "versions": versions,
		})
	}))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	mirrorConfig := remediation.NPMMirrorConfig{URL: server.URL + "/artifactory/api/npm/packages", CAFile: ca}
	origin = mirrorConfig.URL
	client, err := remediation.NewNPMMirrorClient(mirrorConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	if _, err := x509.SystemCertPool(); err != nil {
		t.Fatal(err)
	}
	tool.RegistryOrigin = origin
	manifestObj := map[string]any{
		"name":         "app",
		"version":      "1.0.0",
		"dependencies": map[string]string{pkgName: "^1.0.0"},
	}
	lockObj := map[string]any{
		"name":            "app",
		"version":         "1.0.0",
		"lockfileVersion": 3,
		"packages": map[string]any{
			"": map[string]any{
				"name":         "app",
				"version":      "1.0.0",
				"dependencies": map[string]string{pkgName: "^1.0.0"},
			},
			"node_modules/" + pkgName: map[string]any{
				"version":   "1.0.0",
				"resolved":  origin + "/" + pkgName + "/-/fixture-1.0.0.tgz",
				"integrity": integrities["1.0.0"],
			},
		},
	}
	manifestBytes, _ := json.Marshal(manifestObj)
	lockBytes, _ := json.Marshal(lockObj)
	repo, sha := gitRepo(t, map[string]string{
		"package.json":      string(manifestBytes) + "\n",
		"package-lock.json": string(lockBytes) + "\n",
		".node-version":     tool.RuntimeVersionOutput + "\n",
	})
	match := func(_ context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		var out []remediation.AdvisoryMatch
		for _, p := range purls {
			priv := false
			entry := remediation.AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &priv}
			if strings.HasSuffix(p, "@1.0.0") {
				entry.Advisories = []remediation.MatchedAdvisory{{
					CanonicalID: "TEST-1",
					Ranges:      []advisorydb.Range{{Ecosystem: "npm", Package: pkgName, Introduced: "0", Fixed: "1.0.1"}},
				}}
			}
			out = append(out, entry)
		}
		return out, nil
	}
	snapshot, err := remediation.CaptureManagedSnapshot(t.Context(), repo, sha)
	if err != nil {
		t.Fatal(err)
	}
	profiles := []toolchain.Profile{{
		ID: "native-fixture", Image: "registry.internal/native-fixture@sha256:" + strings.Repeat("a", 64),
		NPMPath: tool.Path, NPMVersion: tool.VersionOutput, NodePath: tool.RuntimePath, NodeVersion: tool.RuntimeVersionOutput, ToolPath: tool.PATH,
	}}
	prepared, err := remediation.PrepareManagedModules(t.Context(), repo, remediation.ManagedInput{BaseSHA: sha, Tool: tool, Profiles: profiles}, snapshot, match)
	if err != nil || len(prepared.Modules) != 1 || prepared.Modules[0].Unit == nil {
		t.Fatalf("repository-selected native profile unavailable: %+v %v", prepared, err)
	}
	unit := *prepared.Modules[0].Unit
	unit.VersionTargets = []remediation.VersionTarget{{Name: pkgName, Mode: "exact", Version: "1.0.1"}}
	backend := remediation.NPMBackend{Tool: tool, Match: match, Planner: scalibrplan.PlanNPMManifest, RegistryClient: client}
	artifact, files, err := (remediation.Engine{Backend: backend}).GenerateWithFiles(t.Context(), remediation.Request{Repository: repo, BaseSHA: sha, Units: []remediation.Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	result := &remediation.ManagedResult{Artifact: artifact, Files: files}
	if err := remediation.VerifyManagedCandidate(t.Context(), repo, remediation.ManagedInput{BaseSHA: sha, Units: []remediation.Unit{unit}}, result, backend, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(files["package-lock.json"]), origin+"/") || strings.Contains(string(artifact.Patch), "http://127.0.0.1") {
		t.Fatal("mirror profile was not preserved or local proxy URL leaked in the generated patch")
	}
	if !strings.Contains(string(files["package.json"]), `"^1.0.1"`) {
		t.Fatalf("expected ^1.0.1 declaration style preserved: %s", files["package.json"])
	}
	if strings.Contains(string(files["package-lock.json"]), `"1.0.2"`) {
		t.Fatalf("second npm install upgraded pinned 1.0.1 target to 1.0.2: %s", files["package-lock.json"])
	}
}

func testWheelBytes(t *testing.T, pkg, ver string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	distName := strings.ReplaceAll(pkg, "-", "_")
	w, err := zw.Create(distName + "-" + ver + ".dist-info/METADATA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("Metadata-Version: 2.1\nName: " + pkg + "\nVersion: " + ver + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPlanMavenManifestOffline(t *testing.T) {
	const pomManifest = `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>fixture-dep</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>
`
	const metadataXML = `<metadata>
  <groupId>com.example</groupId>
  <artifactId>fixture-dep</artifactId>
  <versioning>
    <latest>1.0.1</latest>
    <release>1.0.1</release>
    <versions>
      <version>1.0.0</version>
      <version>1.0.1</version>
    </versions>
  </versioning>
</metadata>`
	depPOM := func(ver string) string {
		return `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>fixture-dep</artifactId>
  <version>` + ver + `</version>
</project>`
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/com/example/fixture-dep/maven-metadata.xml":
			_, _ = w.Write([]byte(metadataXML))
		case "/com/example/fixture-dep/1.0.0/fixture-dep-1.0.0.pom":
			_, _ = w.Write([]byte(depPOM("1.0.0")))
		case "/com/example/fixture-dep/1.0.1/fixture-dep-1.0.1.pom":
			_, _ = w.Write([]byte(depPOM("1.0.1")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	repo, sha := gitRepo(t, map[string]string{"pom.xml": pomManifest})

	priv := false
	match := func(_ context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		out := make([]remediation.AdvisoryMatch, 0, len(purls))
		for _, p := range purls {
			entry := remediation.AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &priv}
			if p == "pkg:maven/com.example/fixture-dep@1.0.0" {
				entry.Advisories = []remediation.MatchedAdvisory{{
					CanonicalID: "GHSA-maven-1",
					Ranges:      []advisorydb.Range{{Ecosystem: "Maven", Package: "com.example:fixture-dep", Introduced: "0", Fixed: "1.0.1"}},
				}}
			}
			out = append(out, entry)
		}
		return out, nil
	}

	b := remediation.MavenBackend{
		Match:       match,
		Planner:     scalibrplan.PlanMavenManifest,
		RegistryURL: srv.URL,
		HTTPClient:  srv.Client(),
	}
	unit, err := b.Prepare(t.Context(), repo, sha, "pom.xml", nil, "patch")
	if err != nil {
		t.Fatal(err)
	}
	// Leave unit.VersionTargets empty so Generate invokes scalibrplan.PlanMavenManifest.
	artifact, err := (remediation.Engine{Backend: b}).Generate(t.Context(), remediation.Request{Repository: repo, BaseSHA: sha, Units: []remediation.Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(artifact.Verification) != 1 || !artifact.Verification[0].DependencyFilesConsistent || !artifact.Verification[0].SelectedVulnsAddressed || !artifact.Verification[0].NoIntroducedVulns {
		t.Fatalf("unexpected Maven verification result: %+v", artifact)
	}
	if len(artifact.Units) != 1 || len(artifact.Units[0].Updates) != 1 || artifact.Units[0].Updates[0].To != "1.0.1" {
		t.Fatalf("expected SCALIBR Maven update to 1.0.1, got %+v", artifact.Units)
	}
	if !strings.Contains(string(artifact.Patch), "<version>1.0.1</version>") {
		t.Fatalf("expected updated <version>1.0.1</version> in patch:\n%s", artifact.Patch)
	}
}

func TestPlanPythonManifestOffline(t *testing.T) {
	whl100 := testWheelBytes(t, "fixture-dep", "1.0.0")
	whl101 := testWheelBytes(t, "fixture-dep", "1.0.1")

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fixture-dep/":
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta":     map[string]any{"api-version": "1.1"},
				"name":     "fixture-dep",
				"versions": []string{"1.0.0", "1.0.1"},
				"files": []map[string]any{
					{
						"filename": "fixture_dep-1.0.0-py3-none-any.whl",
						"url":      srv.URL + "/files/fixture_dep-1.0.0-py3-none-any.whl",
						"yanked":   false,
					},
					{
						"filename": "fixture_dep-1.0.1-py3-none-any.whl",
						"url":      srv.URL + "/files/fixture_dep-1.0.1-py3-none-any.whl",
						"yanked":   false,
					},
				},
			})
		case "/files/fixture_dep-1.0.0-py3-none-any.whl":
			_, _ = w.Write(whl100)
		case "/files/fixture_dep-1.0.1-py3-none-any.whl":
			_, _ = w.Write(whl101)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	repo, sha := gitRepo(t, map[string]string{"requirements.txt": "fixture-dep==1.0.0\n"})

	priv := false
	match := func(_ context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		out := make([]remediation.AdvisoryMatch, 0, len(purls))
		for _, p := range purls {
			entry := remediation.AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &priv}
			if p == "pkg:pypi/fixture-dep@1.0.0" {
				entry.Advisories = []remediation.MatchedAdvisory{{
					CanonicalID: "GHSA-pypi-1",
					Ranges:      []advisorydb.Range{{Ecosystem: "PyPI", Package: "fixture-dep", Introduced: "0", Fixed: "1.0.1"}},
				}}
			}
			out = append(out, entry)
		}
		return out, nil
	}

	b := remediation.PythonBackend{
		Match:       match,
		Planner:     scalibrplan.PlanPythonManifest,
		RegistryURL: srv.URL,
		HTTPClient:  srv.Client(),
	}
	unit, err := b.Prepare(t.Context(), repo, sha, "requirements.txt", nil, "patch")
	if err != nil {
		t.Fatal(err)
	}
	// Leave unit.VersionTargets empty so Generate invokes scalibrplan.PlanPythonManifest.
	artifact, err := (remediation.Engine{Backend: b}).Generate(t.Context(), remediation.Request{Repository: repo, BaseSHA: sha, Units: []remediation.Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(artifact.Verification) != 1 || !artifact.Verification[0].DependencyFilesConsistent || !artifact.Verification[0].SelectedVulnsAddressed || !artifact.Verification[0].NoIntroducedVulns {
		t.Fatalf("unexpected Python verification result: %+v", artifact)
	}
	if len(artifact.Units) != 1 || len(artifact.Units[0].Updates) != 1 || artifact.Units[0].Updates[0].To != "1.0.1" {
		t.Fatalf("expected SCALIBR Python update to 1.0.1, got %+v", artifact.Units)
	}
	if !strings.Contains(string(artifact.Patch), "+fixture-dep==1.0.1") {
		t.Fatalf("expected updated fixture-dep==1.0.1 in patch:\n%s", artifact.Patch)
	}
}

func TestPlanPythonManifestIgnoresHistoricalMajorVersions(t *testing.T) {
	versions := []string{"0.0.1", "1.0.0", "2.0.6", "2.0.7", "2.2.0"}
	wheels := make(map[string][]byte, len(versions))
	files := make([]map[string]any, 0, len(versions))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/fixture-dep/":
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta":     map[string]any{"api-version": "1.1"},
				"name":     "fixture-dep",
				"versions": versions,
				"files":    files,
			})
		case strings.HasPrefix(r.URL.Path, "/files/"):
			name := strings.TrimPrefix(r.URL.Path, "/files/")
			ver := strings.TrimSuffix(strings.TrimPrefix(name, "fixture_dep-"), "-py3-none-any.whl")
			if whl, ok := wheels[ver]; ok {
				_, _ = w.Write(whl)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	for _, ver := range versions {
		wheels[ver] = testWheelBytes(t, "fixture-dep", ver)
		files = append(files, map[string]any{
			"filename": "fixture_dep-" + ver + "-py3-none-any.whl",
			"url":      srv.URL + "/files/fixture_dep-" + ver + "-py3-none-any.whl",
			"yanked":   false,
		})
	}

	repo, sha := gitRepo(t, map[string]string{"requirements.txt": "fixture-dep==2.0.6\n"})
	priv := false
	match := func(_ context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		out := make([]remediation.AdvisoryMatch, 0, len(purls))
		for _, p := range purls {
			entry := remediation.AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &priv}
			if p == "pkg:pypi/fixture-dep@2.0.6" || p == "pkg:pypi/fixture-dep@2.0.7" {
				entry.Advisories = []remediation.MatchedAdvisory{{
					CanonicalID: "GHSA-pypi-hist",
					Ranges:      []advisorydb.Range{{Ecosystem: "PyPI", Package: "fixture-dep", Introduced: "0", Fixed: "2.2.0"}},
				}}
			}
			out = append(out, entry)
		}
		return out, nil
	}

	b := remediation.PythonBackend{
		Match:       match,
		Planner:     scalibrplan.PlanPythonManifest,
		RegistryURL: srv.URL,
		HTTPClient:  srv.Client(),
	}
	unit, err := b.Prepare(t.Context(), repo, sha, "requirements.txt", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := (remediation.Engine{Backend: b}).Generate(t.Context(), remediation.Request{Repository: repo, BaseSHA: sha, Units: []remediation.Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(artifact.Units) != 1 || len(artifact.Units[0].Updates) != 1 || artifact.Units[0].Updates[0].To != "2.2.0" {
		t.Fatalf("expected minor Python upgrade 2.0.6 -> 2.2.0 despite historical majors, got %+v", artifact.Units)
	}
}

func TestPlanPythonMixedCaseSkipPreservesPyYAML(t *testing.T) {
	whl100 := testWheelBytes(t, "fixture-dep", "1.0.0")
	whl101 := testWheelBytes(t, "fixture-dep", "1.0.1")
	whlYaml60 := testWheelBytes(t, "pyyaml", "6.0")
	whlYaml602 := testWheelBytes(t, "pyyaml", "6.0.2")

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.EqualFold(r.URL.Path, "/pyyaml/"):
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta":     map[string]any{"api-version": "1.1"},
				"name":     "pyyaml",
				"versions": []string{"6.0", "6.0.2"},
				"files": []map[string]any{
					{"filename": "pyyaml-6.0-py3-none-any.whl", "url": srv.URL + "/files/pyyaml-6.0-py3-none-any.whl", "yanked": false},
					{"filename": "pyyaml-6.0.2-py3-none-any.whl", "url": srv.URL + "/files/pyyaml-6.0.2-py3-none-any.whl", "yanked": false},
				},
			})
		case r.URL.Path == "/fixture-dep/":
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta":     map[string]any{"api-version": "1.1"},
				"name":     "fixture-dep",
				"versions": []string{"1.0.0", "1.0.1"},
				"files": []map[string]any{
					{"filename": "fixture_dep-1.0.0-py3-none-any.whl", "url": srv.URL + "/files/fixture_dep-1.0.0-py3-none-any.whl", "yanked": false},
					{"filename": "fixture_dep-1.0.1-py3-none-any.whl", "url": srv.URL + "/files/fixture_dep-1.0.1-py3-none-any.whl", "yanked": false},
				},
			})
		case r.URL.Path == "/files/fixture_dep-1.0.0-py3-none-any.whl":
			_, _ = w.Write(whl100)
		case r.URL.Path == "/files/fixture_dep-1.0.1-py3-none-any.whl":
			_, _ = w.Write(whl101)
		case r.URL.Path == "/files/pyyaml-6.0-py3-none-any.whl":
			_, _ = w.Write(whlYaml60)
		case r.URL.Path == "/files/pyyaml-6.0.2-py3-none-any.whl":
			_, _ = w.Write(whlYaml602)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	repo, sha := gitRepo(t, map[string]string{"requirements.txt": "PyYAML==6.0\nfixture-dep==1.0.0\n"})
	priv := false
	match := func(_ context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		out := make([]remediation.AdvisoryMatch, 0, len(purls))
		for _, p := range purls {
			entry := remediation.AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &priv}
			switch p {
			case "pkg:pypi/pyyaml@6.0":
				entry.Advisories = []remediation.MatchedAdvisory{{
					CanonicalID: "GHSA-yaml-1",
					Ranges:      []advisorydb.Range{{Ecosystem: "PyPI", Package: "PyYAML", Introduced: "0", Fixed: "6.0.2"}},
				}}
			case "pkg:pypi/fixture-dep@1.0.0":
				entry.Advisories = []remediation.MatchedAdvisory{{
					CanonicalID: "GHSA-fix-1",
					Ranges:      []advisorydb.Range{{Ecosystem: "PyPI", Package: "fixture-dep", Introduced: "0", Fixed: "1.0.1"}},
				}}
			}
			out = append(out, entry)
		}
		return out, nil
	}

	b := remediation.PythonBackend{Match: match, Planner: scalibrplan.PlanPythonManifest, RegistryURL: srv.URL, HTTPClient: srv.Client()}
	unit, err := b.Prepare(t.Context(), repo, sha, "requirements.txt", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	unit.VersionTargets = []remediation.VersionTarget{{Name: "pyyaml", Mode: "skip"}}
	artifact, err := (remediation.Engine{Backend: b}).Generate(t.Context(), remediation.Request{Repository: repo, BaseSHA: sha, Units: []remediation.Unit{unit}})
	if err != nil {
		t.Fatalf("expected skipped mixed-case PyYAML to stay frozen, got %v", err)
	}
	if strings.Contains(string(artifact.Patch), "6.0.2") {
		t.Fatalf("PyYAML was upgraded despite skip:\n%s", artifact.Patch)
	}
}

func TestPlanMavenCustomRepoAndPythonIndexURLPreserved(t *testing.T) {
	// Python requirements.txt with approved --index-url keeps the directive intact across scalibrplan.
	whl100 := testWheelBytes(t, "fixture-dep", "1.0.0")
	whl101 := testWheelBytes(t, "fixture-dep", "1.0.1")
	pypiOrigin := "https://pypi.corp.internal/simple"
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fixture-dep/":
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"meta":     map[string]any{"api-version": "1.1"},
				"name":     "fixture-dep",
				"versions": []string{"1.0.0", "1.0.1"},
				"files": []map[string]any{
					{"filename": "fixture_dep-1.0.0-py3-none-any.whl", "url": srv.URL + "/files/fixture_dep-1.0.0-py3-none-any.whl", "yanked": false},
					{"filename": "fixture_dep-1.0.1-py3-none-any.whl", "url": srv.URL + "/files/fixture_dep-1.0.1-py3-none-any.whl", "yanked": false},
				},
			})
		case "/files/fixture_dep-1.0.0-py3-none-any.whl":
			_, _ = w.Write(whl100)
		case "/files/fixture_dep-1.0.1-py3-none-any.whl":
			_, _ = w.Write(whl101)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pyRepo, pySHA := gitRepo(t, map[string]string{
		"requirements.txt": "--index-url " + pypiOrigin + "\nfixture-dep==1.0.0\n",
	})
	priv := false
	pyMatch := func(_ context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		out := make([]remediation.AdvisoryMatch, 0, len(purls))
		for _, p := range purls {
			entry := remediation.AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &priv}
			if p == "pkg:pypi/fixture-dep@1.0.0" {
				entry.Advisories = []remediation.MatchedAdvisory{{
					CanonicalID: "GHSA-fix-idx",
					Ranges:      []advisorydb.Range{{Ecosystem: "PyPI", Package: "fixture-dep", Introduced: "0", Fixed: "1.0.1"}},
				}}
			}
			out = append(out, entry)
		}
		return out, nil
	}
	pyB := remediation.PythonBackend{
		Match:          pyMatch,
		Planner:        scalibrplan.PlanPythonManifest,
		RegistryURL:    srv.URL,
		HTTPClient:     srv.Client(),
		AllowedOrigins: []string{pypiOrigin},
	}
	pyUnit, err := pyB.Prepare(t.Context(), pyRepo, pySHA, "requirements.txt", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	pyUnit.RegistryOrigin = pypiOrigin
	pyArt, pyFiles, err := (remediation.Engine{Backend: pyB}).GenerateWithFiles(t.Context(), remediation.Request{
		Repository: pyRepo, BaseSHA: pySHA, Units: []remediation.Unit{pyUnit},
	})
	if err != nil {
		t.Fatalf("Python generate with --index-url failed: %v", err)
	}
	if !strings.HasPrefix(string(pyFiles["requirements.txt"]), "--index-url "+pypiOrigin+"\n") {
		t.Fatalf("--index-url line was dropped or rewritten: %s", pyFiles["requirements.txt"])
	}
	if err := remediation.VerifyManagedCandidate(t.Context(), pyRepo, remediation.ManagedInput{BaseSHA: pySHA, Units: []remediation.Unit{pyUnit}}, &remediation.ManagedResult{Artifact: pyArt, Files: pyFiles}, remediation.NPMBackend{Match: pyMatch}, false); err != nil {
		t.Fatalf("VerifyManagedCandidate for Python --index-url failed: %v", err)
	}

	// Maven pom.xml with custom approved <repositories> routes through canonical repo.maven.apache.org without leaving approved host.
	mavenOrigin := "https://nexus.corp.internal/repository/maven-public"
	pom := `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <repositories>
    <repository><id>corp</id><url>` + mavenOrigin + `</url></repository>
  </repositories>
  <dependencies>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>lib</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>
`
	mvnRepo, mvnSHA := gitRepo(t, map[string]string{"pom.xml": pom})
	mvnMatch := func(_ context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		out := make([]remediation.AdvisoryMatch, 0, len(purls))
		for _, p := range purls {
			entry := remediation.AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &priv}
			if p == "pkg:maven/com.example/lib@1.0.0" {
				entry.Advisories = []remediation.MatchedAdvisory{{
					CanonicalID: "GHSA-mvn-repo",
					Ranges:      []advisorydb.Range{{Ecosystem: "Maven", Package: "com.example:lib", Introduced: "0", Fixed: "1.0.1"}},
				}}
			}
			out = append(out, entry)
		}
		return out, nil
	}
	mvnTransport := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "repo.maven.apache.org" {
			t.Fatalf("PlanMavenManifest left canonical broker host: %s", r.URL.String())
		}
		switch r.URL.Path {
		case "/maven2/com/example/lib/maven-metadata.xml":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/xml"}},
				Body:       io.NopCloser(strings.NewReader(`<metadata><groupId>com.example</groupId><artifactId>lib</artifactId><versioning><versions><version>1.0.0</version><version>1.0.1</version></versions></versioning></metadata>`)),
			}, nil
		case "/maven2/com/example/lib/1.0.0/lib-1.0.0.pom":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>lib</artifactId><version>1.0.0</version></project>`))}, nil
		case "/maven2/com/example/lib/1.0.1/lib-1.0.1.pom":
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>lib</artifactId><version>1.0.1</version></project>`))}, nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(nil)}, nil
		}
	})}
	mvnB := remediation.MavenBackend{
		Match:          mvnMatch,
		Planner:        scalibrplan.PlanMavenManifest,
		RegistryURL:    "https://repo.maven.apache.org/maven2",
		HTTPClient:     mvnTransport,
		AllowedOrigins: []string{mavenOrigin},
	}
	mvnUnit, err := mvnB.Prepare(t.Context(), mvnRepo, mvnSHA, "pom.xml", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	mvnUnit.RegistryOrigin = mavenOrigin
	mvnArt, mvnFiles, err := (remediation.Engine{Backend: mvnB}).GenerateWithFiles(t.Context(), remediation.Request{
		Repository: mvnRepo, BaseSHA: mvnSHA, Units: []remediation.Unit{mvnUnit},
	})
	if err != nil {
		t.Fatalf("Maven generate with custom repository failed: %v", err)
	}
	if !strings.Contains(string(mvnFiles["pom.xml"]), mavenOrigin) {
		t.Fatalf("Maven <repository> URL was lost: %s", mvnFiles["pom.xml"])
	}
	if err := remediation.VerifyManagedCandidate(t.Context(), mvnRepo, remediation.ManagedInput{BaseSHA: mvnSHA, Units: []remediation.Unit{mvnUnit}}, &remediation.ManagedResult{Artifact: mvnArt, Files: mvnFiles}, remediation.NPMBackend{Match: mvnMatch}, false); err != nil {
		t.Fatalf("VerifyManagedCandidate for Maven custom repo failed: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

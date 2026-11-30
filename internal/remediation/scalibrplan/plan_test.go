package scalibrplan_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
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

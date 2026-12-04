package remediation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"deps.dev/util/resolve"
	"github.com/google/osv-scalibr/enricher"

	"github.com/hibouhq/hibou/internal/advisorydb"
)

func npmFixture(t *testing.T, version, constraint string) (string, string) {
	t.Helper()
	manifest := npmManifest{Name: "app", Version: "1.0.0", Dependencies: map[string]string{"fixture-dependency": constraint}}
	lock := npmLock{LockfileVersion: 3, Packages: map[string]npmLockedPackage{
		"": {npmManifest: manifest},
		"node_modules/fixture-dependency": {
			npmManifest: npmManifest{Version: version},
			Resolved:    "https://registry.npmjs.org/fixture-dependency/-/fixture.tgz",
			Integrity:   "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64)),
		},
	}}
	m, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	l, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	return string(m) + "\n", string(l) + "\n"
}

func npmMatchFixture(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
	var out []AdvisoryMatch
	for _, p := range purls {
		private := false
		entry := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private}
		if strings.HasSuffix(p, "@1.0.0") {
			entry.Advisories = []MatchedAdvisory{{CanonicalID: "TEST-1", Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "fixture-dependency", Introduced: "0", Fixed: "1.0.1"}}}}
		}
		out = append(out, entry)
	}
	return out, nil
}

func testResolverClient() resolve.Client {
	client := resolve.NewLocalClient()
	key := resolve.PackageKey{System: resolve.NPM, Name: "fixture-dependency"}
	for _, version := range []string{"1.0.0", "1.0.1"} {
		client.AddVersion(resolve.Version{VersionKey: resolve.VersionKey{PackageKey: key, VersionType: resolve.Concrete, Version: version}}, nil)
	}
	return client
}

func testNPMPlanner(ctx context.Context, root string, unit Unit, resolver resolve.Client, e enricher.Enricher) ([]Update, error) {
	if resolver == nil || e == nil {
		return nil, errors.New("missing resolver or enricher")
	}
	if _, err := resolver.Versions(ctx, resolve.PackageKey{System: resolve.NPM, Name: "fixture-dependency"}); err != nil {
		return nil, err
	}
	p := filepath.Join(root, filepath.FromSlash(unit.Manifest))
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	updated := strings.Replace(string(data), `"fixture-dependency":"1.0.0"`, `"fixture-dependency":"~1.0.1"`, 1)
	if err := os.WriteFile(p, []byte(updated), 0o600); err != nil {
		return nil, err
	}
	return []Update{{Name: "fixture-dependency", From: "1.0.0", To: "1.0.1"}}, nil
}

func fixtureNPMBackend(t *testing.T) NPMBackend {
	t.Helper()
	_, lock := npmFixture(t, "1.0.1", "~1.0.1")
	tool := testTool(t, "if [ \"$1\" = ci ]; then exit 0; fi\n"+
		"if [ \"$1\" = update ]; then\ncat > package-lock.json <<'LOCK'\n"+lock+"LOCK\nexit 0\nfi\nexit 3")
	client := testResolverClient()
	return NPMBackend{
		Tool:            tool,
		Match:           npmMatchFixture,
		Planner:         testNPMPlanner,
		ResolverFactory: func(string) (resolve.Client, error) { return client, nil },
	}
}

func targetBackend(t *testing.T, style, actualVersion string) NPMBackend {
	t.Helper()
	b := fixtureNPMBackend(t)
	_, lock := npmFixture(t, actualVersion, style+"1.0.1")
	b.Tool = testTool(t, "if [ \"$1\" = ci ]; then exit 0; fi\n"+
		"if [ \"$1\" = install ]; then\ncat > package-lock.json <<'LOCK'\n"+lock+"LOCK\nexit 0\nfi\nexit 29")
	b.Match = func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
		out, err := npmMatchFixture(ctx, purls)
		for i := range out {
			if strings.HasSuffix(out[i].Purl, "@1.0.0") {
				out[i].Signals = &MatchSignals{RecommendedVersion: "1.0.1", FetchedAt: time.Now()}
			}
		}
		return out, err
	}
	return b
}

func TestNPMWholeLockedBatch(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{"package.json": manifest, "package-lock.json": lock})
	b := fixtureNPMBackend(t)
	unit, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "patch")
	if err != nil {
		t.Fatal(err)
	}
	if len(unit.Vulns) != 1 || unit.Vulns[0] != "TEST-1" {
		t.Fatalf("incorrect selection: %+v", unit)
	}
	a, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Changes) != 2 || len(a.Units[0].Updates) != 1 || a.Units[0].Updates[0].To != "1.0.1" {
		t.Fatalf("incomplete locked batch: %+v", a)
	}
	if _, err := Apply(t.Context(), root, *a); err != nil {
		t.Fatal(err)
	}
	packages, err := readNPMProject(root, unit, b.Tool)
	if err != nil || packages[0].Version != "1.0.1" {
		t.Fatalf("applied lockfile: %+v %v", packages, err)
	}
}

func TestNPMPolicyAndConsistencyFailClosed(t *testing.T) {
	for _, mode := range []string{"policy-hold", "missing-advisory-evidence", "strict-check-failure", "introduced-advisory"} {
		t.Run(mode, func(t *testing.T) {
			manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
			root, sha := repository(t, map[string]string{"package.json": manifest, "package-lock.json": lock})
			b := fixtureNPMBackend(t)
			unit, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "patch")
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "strict-check-failure":
				b.Tool = testTool(t, "exit 19")
			case "missing-advisory-evidence":
				b.Match = func(context.Context, []string) ([]AdvisoryMatch, error) { return nil, nil }
			default:
				b.Match = func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
					out, err := npmMatchFixture(ctx, purls)
					for i := range out {
						if strings.HasSuffix(out[i].Purl, "@1.0.1") {
							if mode == "policy-hold" {
								out[i].Decision = "hold"
								out[i].Reason = "cooldown"
							} else {
								out[i].Advisories = []MatchedAdvisory{{CanonicalID: "TEST-NEW", Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "fixture-dependency", Introduced: "1.0.1"}}}}
							}
						}
					}
					return out, err
				}
			}
			a, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
			if err == nil || a != nil {
				t.Fatalf("unsafe locked result returned: %v %v", a, err)
			}
			data, err := os.ReadFile(filepath.Join(root, "package-lock.json"))
			if err != nil || string(data) != lock {
				t.Fatal("failed generation changed source checkout")
			}
		})
	}
}

func TestNPMRejectsUnsupportedAndDriftingInputs(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	for _, tc := range []struct{ name, manifest, lock string }{
		{"wrong-manager", strings.Replace(manifest, `"name":"app"`, `"name":"app","packageManager":"pnpm@9.0.0"`, 1), lock},
		{"workspaces", strings.Replace(manifest, `"name":"app"`, `"name":"app","workspaces":["packages/*"]`, 1), lock},
		{"old-lock-format", manifest, strings.Replace(lock, `"lockfileVersion":3`, `"lockfileVersion":2`, 1)},
		{"root-drift", strings.Replace(manifest, `"fixture-dependency":"1.0.0"`, `"fixture-dependency":"2.0.0"`, 1), lock},
		{"git-input", strings.Replace(manifest, `"fixture-dependency":"1.0.0"`, `"fixture-dependency":"git+ssh://example.test/a"`, 1), lock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, sha := repository(t, map[string]string{"package.json": tc.manifest, "package-lock.json": tc.lock})
			if _, err := fixtureNPMBackend(t).Prepare(t.Context(), root, sha, "package.json", nil, "patch"); err == nil {
				t.Fatal("unsupported workflow accepted")
			}
		})
	}
	// Empty overrides with whitespace must be accepted cleanly.
	withWhitespaceOverrides := strings.Replace(manifest, `"name":"app"`, `"name":"app","overrides":{ }`, 1)
	if _, err := parseNPMProject([]byte(withWhitespaceOverrides), []byte(lock), Tool{}); err != nil {
		t.Fatalf("whitespace-only overrides rejected: %v", err)
	}
}

func TestNPMPrepareSupportsLocalRuntimePins(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{
		".nvmrc":            "20\n",
		"package.json":      manifest,
		"package-lock.json": lock,
	})
	b := fixtureNPMBackend(t)
	b.Tool.RuntimePath = b.Tool.Path
	b.Tool.RuntimeVersionOutput = "v20.19.0"
	unit, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "patch")
	if err != nil {
		t.Fatalf("local runtime pin failed Prepare: %v", err)
	}
	if _, ok := unit.InputSHA256[".nvmrc"]; !ok {
		t.Fatalf("expected .nvmrc bound in RequiredFiles/InputSHA256: %+v", unit)
	}
	b.Tool.RuntimeVersionOutput = "v22.0.0"
	if _, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "patch"); err == nil {
		t.Fatal("mismatched local node runtime accepted for .nvmrc")
	}
}

func TestVerifyGraphHandlesHoistingAndMissingBaselinePath(t *testing.T) {
	b := NPMBackend{Tool: testTool(t, "exit 0"), Match: npmMatchFixture}
	baseline := []npmPackage{
		{Path: "node_modules/a/node_modules/fixture-dependency", Name: "fixture-dependency", Version: "1.0.0", Purl: "pkg:npm/fixture-dependency@1.0.0"},
	}
	after := []npmPackage{
		{Path: "node_modules/fixture-dependency", Name: "fixture-dependency", Version: "1.0.1", Purl: "pkg:npm/fixture-dependency@1.0.1"},
	}
	unit := Unit{ID: ".", Manager: "npm", Manifest: "package.json", Lockfile: "package-lock.json", Vulns: []string{"TEST-1"}, UpgradeLevel: "patch", VersionTargets: []VersionTarget{{Name: "fixture-dependency", Mode: "exact", Version: "1.0.1"}}}
	v, err := b.verifyGraph(t.Context(), unit, UnitResult{ID: ".", baseline: baseline}, after)
	if err != nil || !v.DependencyFilesConsistent {
		t.Fatalf("hoisted upgrade failed verification: %+v %v", v, err)
	}
	unit.VersionTargets = []VersionTarget{{Name: "fixture-dependency", Mode: "exact", Version: "1.0.9"}}
	if _, err := b.verifyGraph(t.Context(), unit, UnitResult{ID: ".", baseline: baseline}, after); err == nil {
		t.Fatal("mismatched VersionTarget passed when package moved path")
	}
}

func TestExactAndGossipTargetsPreserveDeclarationStyle(t *testing.T) {
	for _, style := range []string{"", "^", "~"} {
		for _, mode := range []string{"exact", "gossip"} {
			t.Run(mode+style, func(t *testing.T) {
				manifest, lock := npmFixture(t, "1.0.0", style+"1.0.0")
				root, sha := repository(t, map[string]string{"package.json": manifest, "package-lock.json": lock})
				b := targetBackend(t, style, "1.0.1")
				unit, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "patch")
				if err != nil {
					t.Fatal(err)
				}
				if len(unit.DirectPackages) != 1 || unit.DirectPackages[0].RecommendedVersion != "1.0.1" {
					t.Fatalf("missing version controls: %+v", unit.DirectPackages)
				}
				unit.VersionTargets = []VersionTarget{{Name: "fixture-dependency", Mode: mode, Version: "1.0.1"}}
				a, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
				if err != nil {
					t.Fatal(err)
				}
				if len(a.Units[0].RequestedTargets) != 1 || a.Units[0].Updates[0].To != "1.0.1" {
					t.Fatalf("exact target not reported: %+v", a.Units)
				}
				if !strings.Contains(string(a.Patch), `"fixture-dependency":"`+style+`1.0.1"`) {
					t.Fatalf("declaration style lost: %s", a.Patch)
				}
			})
		}
	}
}

func TestRequestedVersionIsNeverSilentlySubstituted(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{"package.json": manifest, "package-lock.json": lock})
	b := targetBackend(t, "", "1.0.2")
	u, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "patch")
	if err != nil {
		t.Fatal(err)
	}
	u.VersionTargets = []VersionTarget{{Name: "fixture-dependency", Mode: "exact", Version: "1.0.1"}}
	a, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{u}})
	if err == nil || a != nil || !strings.Contains(err.Error(), "does not equal") {
		t.Fatalf("target substituted: %v %v", a, err)
	}
}

func TestInvalidVersionChoicesFailBeforeNativeInstall(t *testing.T) {
	for _, target := range []VersionTarget{
		{Name: "fixture-dependency", Mode: "exact", Version: "latest"},
		{Name: "fixture-dependency", Mode: "exact", Version: "^1.0.1"},
		{Name: "fixture-dependency", Mode: "exact", Version: "0.9.0"},
		{Name: "fixture-dependency", Mode: "exact", Version: "1.1.0"},
		{Name: "fixture-dependency", Mode: "exact", Version: "1.0.1-beta.1"},
		{Name: "fixture-dependency", Mode: "gossip", Version: "1.0.2"},
		{Name: "other", Mode: "exact", Version: "1.0.1"},
	} {
		t.Run(target.Name+target.Version, func(t *testing.T) {
			manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
			root, sha := repository(t, map[string]string{"package.json": manifest, "package-lock.json": lock})
			b := targetBackend(t, "", "1.0.1")
			u, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "patch")
			if err != nil {
				t.Fatal(err)
			}
			u.VersionTargets = []VersionTarget{target}
			a, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{u}})
			if err == nil || a != nil {
				t.Fatalf("invalid choice accepted: %v %v", a, err)
			}
		})
	}
}

func TestGossipFreshnessAndPolicyRemainMandatory(t *testing.T) {
	if freshRecommendation(&MatchSignals{FetchedAt: time.Now().Add(24 * time.Hour)}) ||
		freshRecommendation(&MatchSignals{FetchedAt: time.Now().Add(-25 * time.Hour)}) {
		t.Fatal("untrustworthy timestamp accepted")
	}
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{"package.json": manifest, "package-lock.json": lock})
	b := targetBackend(t, "", "1.0.1")
	u, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "patch")
	if err != nil {
		t.Fatal(err)
	}
	original := b.Match
	b.Match = func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
		out, err := original(ctx, purls)
		for i := range out {
			if strings.HasSuffix(out[i].Purl, "@1.0.1") {
				out[i].Decision = "hold"
				out[i].Reason = "cooldown"
			}
		}
		return out, err
	}
	u.VersionTargets = []VersionTarget{{Name: "fixture-dependency", Mode: "gossip", Version: "1.0.1"}}
	a, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{u}})
	if err == nil || a != nil || !strings.Contains(err.Error(), "policy") || errors.Is(err, ErrNoChanges) {
		t.Fatalf("policy bypassed by recommendation: %v %v", a, err)
	}
}

func TestRealNPMStrictValidationWithoutDependencies(t *testing.T) {
	if _, err := exec.LookPath("npm"); err != nil {
		t.Skip("npm is not installed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	tool, err := InspectLocalNPM(ctx)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for file, data := range map[string]string{
		"package.json":      `{"name":"fixture","version":"1.0.0"}`,
		"package-lock.json": `{"name":"fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0"}}}`,
	} {
		if err := os.WriteFile(filepath.Join(root, file), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	u := testUnit()
	if err := (NPMBackend{Tool: tool}).strictCheck(ctx, root, u); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "node_modules")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("strict check installed into the source workspace")
	}
}

func TestAdvisoryRangesAndMatchingCompleteness(t *testing.T) {
	entry := MatchedAdvisory{CanonicalID: "TEST", Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "fixture-dependency", Fixed: "1.0.1"}}}
	v, err := entry.OSV()
	if err != nil || v.Affected[0].Ranges[0].Events[0].Introduced != "0" {
		t.Fatalf("%v %v", v, err)
	}
	entry.Ranges = nil
	if _, err := entry.OSV(); err == nil {
		t.Fatal("missing ranges accepted")
	}
	for _, results := range [][]AdvisoryMatch{
		nil,
		{{Purl: "pkg:npm/a@1", Supported: false}},
		{{Purl: "pkg:npm/other@1", Supported: true}},
		{{Purl: "pkg:npm/a@1", Supported: true}, {Purl: "pkg:npm/a@1", Supported: true}},
	} {
		if _, err := checkedMatches(t.Context(), func(context.Context, []string) ([]AdvisoryMatch, error) { return results, nil }, []string{"pkg:npm/a@1"}); err == nil {
			t.Fatal("incomplete matching evidence accepted")
		}
	}
}

// Opt-in: public fixture only, no real project data or credentials leave the
// machine. Native install scripts remain disabled throughout.
func TestNPMOnlineRealLockedRemediation(t *testing.T) {
	if os.Getenv("HIBOU_TEST_ONLINE_NPM") != "1" {
		t.Skip("set HIBOU_TEST_ONLINE_NPM=1 for the public-registry integration fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	tool, err := InspectLocalNPM(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToLower(key), "npm_config_") {
			t.Setenv(key, "")
			_ = os.Unsetenv(key)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://registry.npmjs.org/is-number/6.0.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("public registry returned %d", response.StatusCode)
	}
	var published struct {
		Dist struct {
			Tarball   string `json:"tarball"`
			Integrity string `json:"integrity"`
		} `json:"dist"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&published); err != nil {
		t.Fatal(err)
	}
	manifest := npmManifest{Name: "hibou-public-test-fixture", Version: "1.0.0", Dependencies: map[string]string{"is-number": "6.0.0"}}
	lock := npmLock{LockfileVersion: 3, Packages: map[string]npmLockedPackage{
		"":                       {npmManifest: manifest},
		"node_modules/is-number": {npmManifest: npmManifest{Version: "6.0.0"}, Resolved: published.Dist.Tarball, Integrity: published.Dist.Integrity},
	}}
	m, _ := json.Marshal(manifest)
	l, _ := json.Marshal(lock)
	root, sha := repository(t, map[string]string{"package.json": string(m) + "\n", "package-lock.json": string(l) + "\n"})
	match := func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
		var out []AdvisoryMatch
		for _, p := range purls {
			private := false
			entry := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private}
			if strings.HasSuffix(p, "@6.0.0") {
				entry.Advisories = []MatchedAdvisory{{CanonicalID: "HIBOU-SYNTHETIC-TEST", Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "is-number", Introduced: "0", Fixed: "7.0.0"}}}}
			}
			out = append(out, entry)
		}
		return out, nil
	}
	backend := NPMBackend{Tool: tool, Match: match, Planner: testNPMPlanner}
	unit, err := backend.Prepare(ctx, root, sha, "package.json", nil, "major")
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := (Engine{Backend: backend}).Generate(ctx, Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(artifact.Changes) != 2 {
		t.Fatalf("unexpected online result: %+v", artifact)
	}
}

func TestNPMVerifyGraphAllowsTransitiveMajorUnderMinorDirect(t *testing.T) {
	b := NPMBackend{
		Tool: testTool(t, "exit 0"),
		Match: func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
			var out []AdvisoryMatch
			for _, p := range purls {
				private := false
				entry := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private}
				if p == "pkg:npm/axios@1.6.2" {
					entry.Advisories = []MatchedAdvisory{{
						CanonicalID: "CVE-2025-1",
						Ranges:      []advisorydb.Range{{Ecosystem: "npm", Package: "axios", Introduced: "0", Fixed: "1.21.1"}},
					}}
				}
				out = append(out, entry)
			}
			return out, nil
		},
	}
	baseline := []npmPackage{
		{Path: "node_modules/axios", Name: "axios", Version: "1.6.2", Purl: "pkg:npm/axios@1.6.2"},
		{Path: "node_modules/proxy-from-env", Name: "proxy-from-env", Version: "1.1.0", Purl: "pkg:npm/proxy-from-env@1.1.0"},
	}
	after := []npmPackage{
		{Path: "node_modules/axios", Name: "axios", Version: "1.21.1", Purl: "pkg:npm/axios@1.21.1"},
		{Path: "node_modules/proxy-from-env", Name: "proxy-from-env", Version: "2.1.0", Purl: "pkg:npm/proxy-from-env@2.1.0"},
	}
	unit := Unit{
		ID: "web", Manager: "npm", Manifest: "web/package.json", Lockfile: "web/package-lock.json",
		Vulns: []string{"CVE-2025-1"}, UpgradeLevel: "minor",
		DirectPackages: []DirectPackage{{Name: "axios", Version: "1.6.2", CanSelectVersion: true}},
	}
	v, err := b.verifyGraph(t.Context(), unit, UnitResult{ID: "web", baseline: baseline}, after)
	if err != nil || !v.DependencyFilesConsistent {
		t.Fatalf("expected transitive major bump under minor direct ceiling to verify: v=%+v err=%v", v, err)
	}

	// Direct major bump under minor ceiling must still fail.
	afterDirectMajor := []npmPackage{
		{Path: "node_modules/axios", Name: "axios", Version: "2.0.0", Purl: "pkg:npm/axios@2.0.0"},
		{Path: "node_modules/proxy-from-env", Name: "proxy-from-env", Version: "2.1.0", Purl: "pkg:npm/proxy-from-env@2.1.0"},
	}
	if _, err := b.verifyGraph(t.Context(), unit, UnitResult{ID: "web", baseline: baseline}, afterDirectMajor); err == nil {
		t.Fatal("expected direct major bump under minor ceiling to fail")
	}

	// Transitive downgrade must still fail.
	afterDowngrade := []npmPackage{
		{Path: "node_modules/axios", Name: "axios", Version: "1.21.1", Purl: "pkg:npm/axios@1.21.1"},
		{Path: "node_modules/proxy-from-env", Name: "proxy-from-env", Version: "1.0.0", Purl: "pkg:npm/proxy-from-env@1.0.0"},
	}
	if _, err := b.verifyGraph(t.Context(), unit, UnitResult{ID: "web", baseline: baseline}, afterDowngrade); err == nil {
		t.Fatal("expected transitive downgrade to fail")
	}
}

func TestNPMSkipSinglePackageAndRejectAllSkipped(t *testing.T) {
	manifestObj := npmManifest{
		Name: "app", Version: "1.0.0",
		Dependencies: map[string]string{"alpha": "1.0.0", "beta": "1.0.0"},
	}
	manifestBytes, _ := json.Marshal(manifestObj)
	baseLockObj := npmLock{LockfileVersion: 3, Packages: map[string]npmLockedPackage{
		"":                   {npmManifest: manifestObj},
		"node_modules/alpha": {npmManifest: npmManifest{Version: "1.0.0"}, Resolved: "https://registry.npmjs.org/a.tgz", Integrity: "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))},
		"node_modules/beta":  {npmManifest: npmManifest{Version: "1.0.0"}, Resolved: "https://registry.npmjs.org/b.tgz", Integrity: "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))},
	}}
	baseLockBytes, _ := json.Marshal(baseLockObj)

	updatedManifest := npmManifest{
		Name: "app", Version: "1.0.0",
		Dependencies: map[string]string{"alpha": "1.0.1", "beta": "1.0.0"},
	}
	updatedLockObj := npmLock{LockfileVersion: 3, Packages: map[string]npmLockedPackage{
		"":                   {npmManifest: updatedManifest},
		"node_modules/alpha": {npmManifest: npmManifest{Version: "1.0.1"}, Resolved: "https://registry.npmjs.org/a2.tgz", Integrity: "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))},
		"node_modules/beta":  {npmManifest: npmManifest{Version: "1.0.0"}, Resolved: "https://registry.npmjs.org/b.tgz", Integrity: "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))},
	}}
	updatedLockBytes, _ := json.Marshal(updatedLockObj)

	root, sha := repository(t, map[string]string{
		"package.json":      string(manifestBytes) + "\n",
		"package-lock.json": string(baseLockBytes) + "\n",
	})
	match := func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
		var out []AdvisoryMatch
		for _, p := range purls {
			private := false
			entry := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private}
			switch p {
			case "pkg:npm/alpha@1.0.0":
				entry.Advisories = []MatchedAdvisory{{
					CanonicalID: "CVE-ALPHA", Severity: "CRITICAL",
					Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "alpha", Introduced: "0", Fixed: "1.0.1"}},
				}}
			case "pkg:npm/beta@1.0.0":
				entry.Advisories = []MatchedAdvisory{{
					CanonicalID: "CVE-BETA", Severity: "LOW",
					Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "beta", Introduced: "0", Fixed: "2.0.0"}},
				}}
			}
			out = append(out, entry)
		}
		return out, nil
	}
	client := resolve.NewLocalClient()
	for _, v := range []string{"1.0.0", "1.0.1"} {
		client.AddVersion(resolve.Version{VersionKey: resolve.VersionKey{PackageKey: resolve.PackageKey{System: resolve.NPM, Name: "alpha"}, VersionType: resolve.Concrete, Version: v}}, nil)
	}
	tool := testTool(t, "if [ \"$1\" = ci ]; then exit 0; fi\n"+
		"if [ \"$1\" = install ]; then\ncat > package-lock.json <<'LOCK'\n"+string(updatedLockBytes)+"\nLOCK\nexit 0\nfi\nexit 3")
	planner := func(_ context.Context, _ string, unit Unit, _ resolve.Client, _ enricher.Enricher) ([]Update, error) {
		if len(unit.Vulns) != 1 || unit.Vulns[0] != "CVE-ALPHA" {
			return nil, errors.New("expected skipped package CVE excluded from planning unit")
		}
		if len(unit.VersionTargets) != 1 || unit.VersionTargets[0].Name != "beta" || unit.VersionTargets[0].Mode != "skip" {
			return nil, errors.New("expected skip target passed to planner")
		}
		return nil, nil
	}
	b := NPMBackend{
		Tool:            tool,
		Match:           match,
		Planner:         planner,
		ResolverFactory: func(string) (resolve.Client, error) { return client, nil },
	}
	unit, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	if len(unit.DirectPackages) != 2 || unit.DirectPackages[0].MinSafeVersion != "1.0.1" || unit.DirectPackages[1].MinSafeVersion != "2.0.0" {
		t.Fatalf("unexpected MinSafeVersion attribution: %+v", unit.DirectPackages)
	}
	unit.VersionTargets = []VersionTarget{
		{Name: "alpha", Mode: "exact", Version: "1.0.1"},
		{Name: "beta", Mode: "skip"},
	}
	a, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatalf("skip single npm package failed: %v", err)
	}
	if len(a.Units[0].Updates) != 1 || a.Units[0].Updates[0].Name != "alpha" || a.Units[0].Updates[0].To != "1.0.1" {
		t.Fatalf("unexpected npm skip updates: %+v", a.Units[0].Updates)
	}

	unit.VersionTargets = []VersionTarget{
		{Name: "alpha", Mode: "skip"},
		{Name: "beta", Mode: "skip"},
	}
	if _, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "skipped") {
		t.Fatalf("expected error when all npm packages are skipped, got %v", err)
	}
}

func TestNPMAllowPartialPermitsRemainingBaselineButBlocksIntroduced(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{"package.json": manifest, "package-lock.json": lock})

	b := targetBackend(t, "", "1.0.1")
	baseMatch := func(introduced bool) MatchPackages {
		return func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
			var out []AdvisoryMatch
			for _, p := range purls {
				private := false
				entry := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private}
				switch p {
				case "pkg:npm/fixture-dependency@1.0.0":
					entry.Advisories = []MatchedAdvisory{
						{CanonicalID: "TEST-1", Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "fixture-dependency", Introduced: "0", Fixed: "1.0.1"}}},
						{CanonicalID: "TEST-2", Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "fixture-dependency", Introduced: "0", Fixed: "1.0.2"}}},
					}
				case "pkg:npm/fixture-dependency@1.0.1":
					entry.Advisories = []MatchedAdvisory{
						{CanonicalID: "TEST-2", Ranges: []advisorydb.Range{{Ecosystem: "npm", Package: "fixture-dependency", Introduced: "0", Fixed: "1.0.2"}}},
					}
					if introduced {
						entry.Advisories = append(entry.Advisories, MatchedAdvisory{
							CanonicalID: "TEST-NEW",
							Ranges:      []advisorydb.Range{{Ecosystem: "npm", Package: "fixture-dependency", Introduced: "1.0.1", Fixed: "1.0.2"}},
						})
					}
				}
				out = append(out, entry)
			}
			return out, nil
		}
	}

	b.Match = baseMatch(false)
	unit, err := b.Prepare(t.Context(), root, sha, "package.json", nil, "patch")
	if err != nil {
		t.Fatal(err)
	}
	// Default (AllowPartial=false) rejects remaining TEST-2.
	unit.VersionTargets = []VersionTarget{{Name: "fixture-dependency", Mode: "exact", Version: "1.0.1"}}
	if _, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "still has") {
		t.Fatalf("expected non-partial exact target to fail on remaining CVE, got %v", err)
	}

	// AllowPartial=true succeeds when only baseline TEST-2 remains.
	unit.VersionTargets = []VersionTarget{{Name: "fixture-dependency", Mode: "exact", Version: "1.0.1", AllowPartial: true}}
	res, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatalf("expected AllowPartial=true to succeed when no new CVEs introduced, got %v", err)
	}
	if len(res.Units[0].Updates) != 1 || res.Units[0].Updates[0].To != "1.0.1" {
		t.Fatalf("unexpected partial npm updates: %+v", res.Units[0].Updates)
	}

	// AllowPartial=true MUST STILL reject newly introduced CVE.
	b.Match = baseMatch(true)
	if _, err := (Engine{Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "introduces") {
		t.Fatalf("expected AllowPartial=true to still block introduced CVE, got %v", err)
	}
}

func TestSyncLockRootRequirementsPreservesFormattingAndOperators(t *testing.T) {
	dir := t.TempDir()
	manifest := `{"name":"app","version":"1.0.0","dependencies":{"axios":"^1.7.9","semver":">=7.6.0"}}`
	lock := `{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "app",
      "version": "1.0.0",
      "dependencies": {
        "axios": "^1.6.2",
        "semver": ">=7.5.0"
      }
    },
    "node_modules/axios": {
      "version": "1.7.9",
      "customField": ">=keep-untouched"
    }
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syncLockRootRequirements(dir, Unit{Manifest: "package.json", Lockfile: "package-lock.json"}); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(filepath.Join(dir, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(updated)
	if strings.Contains(text, `\u003e`) || !strings.Contains(text, `">=7.6.0"`) {
		t.Fatalf("expected unescaped >= in updated lockfile:\n%s", text)
	}
	if !strings.Contains(text, `"customField": ">=keep-untouched"`) {
		t.Fatalf("expected non-root lockfile entries untouched:\n%s", text)
	}
}

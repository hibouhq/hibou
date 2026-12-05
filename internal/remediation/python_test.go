package remediation

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/advisorydb"
)

const testPythonRequirements = `# Worker runtime dependencies
PyYAML==6.0 # needed for config
urllib3[socks]==2.0.6 ; python_version >= "3.10" # http pool
requests==2.31.0
`

func testPythonMatcher(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	private := false
	out := make([]AdvisoryMatch, 0, len(purls))
	for _, p := range purls {
		match := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private}
		switch p {
		case "pkg:pypi/urllib3@2.0.6":
			match.Signals = &MatchSignals{RecommendedVersion: "2.0.7", FetchedAt: time.Now()}
			match.Advisories = []MatchedAdvisory{{
				CanonicalID: "GHSA-g4mx-q9vg-27p4",
				Ranges:      []advisorydb.Range{{Ecosystem: "PyPI", Package: "urllib3", Introduced: "2.0.0", Fixed: "2.0.7"}},
			}}
		case "pkg:pypi/requests@2.31.0":
			match.Advisories = []MatchedAdvisory{{
				CanonicalID: "GHSA-9wx4-h78v-qvmr",
				Ranges:      []advisorydb.Range{{Ecosystem: "PyPI", Package: "requests", Introduced: "2.30.0", Fixed: "2.32.2"}},
			}}
		case "pkg:pypi/pyyaml@6.0":
			match.Advisories = []MatchedAdvisory{}
		}
		out = append(out, match)
	}
	return out, nil
}

func TestDiscoverPythonManifestsAndParserRejections(t *testing.T) {
	files := map[string]string{
		"requirements.txt":             testPythonRequirements,
		"worker/requirements-dev.txt":  testPythonRequirements,
		".venv/lib/requirements.txt":   testPythonRequirements,
		"venv/lib/requirements-ci.txt": testPythonRequirements,
	}
	root, sha := repository(t, files)

	got, err := DiscoverPythonManifests(t.Context(), root, sha)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"requirements.txt", "worker/requirements-dev.txt"}
	if !slices.Equal(got, want) {
		t.Fatalf("DiscoverPythonManifests = %v, want %v", got, want)
	}

	// PEP-503 normalization: PyYAML -> pyyaml.
	deps, err := parsePythonRequirementsDeps([]byte(testPythonRequirements))
	if err != nil {
		t.Fatal(err)
	}
	if deps[0].Name != "pyyaml" || deps[0].Purl != "pkg:pypi/pyyaml@6.0" {
		t.Fatalf("expected PEP-503 normalized pyyaml dep, got %+v", deps[0])
	}

	// Reject unsupported requirement directives/specifiers.
	for _, bad := range []string{
		"urllib3==2.0.6 --hash=sha256:deadbeef\n",
		"-r base.txt\n",
		"-e ./localpkg\n",
		"urllib3 @ https://example.com/urllib3-2.0.6.whl\n",
		"requests>=2.31.0\n",
	} {
		if _, err := parsePythonRequirementsDeps([]byte(bad)); err == nil {
			t.Fatalf("expected parsePythonRequirementsDeps rejection for %q", bad)
		}
	}
}

func TestPythonPrepareGeneratePreservesMarkersExtrasComments(t *testing.T) {
	files := map[string]string{
		"worker/requirements.txt": testPythonRequirements,
	}
	root, sha := repository(t, files)
	b := PythonBackend{Match: testPythonMatcher}

	unit, err := b.Prepare(t.Context(), root, sha, "worker/requirements.txt", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	if unit.Manager != "python" || len(unit.Vulns) != 2 {
		t.Fatalf("unexpected prepared Python unit: %+v", unit)
	}
	dp, ok := findDirectPackage(unit.DirectPackages, "urllib3")
	if !ok || dp.RecommendedVersion != "2.0.7" {
		t.Fatalf("expected Gossip recommendation 2.0.7 for urllib3, got %+v (ok=%v)", dp, ok)
	}

	unit.VersionTargets = []VersionTarget{
		{Name: "urllib3", Mode: "gossip", Version: "2.0.7"},
		{Name: "requests", Mode: "exact", Version: "2.32.2"},
	}

	engine := Engine{TempDir: t.TempDir(), Backend: b}
	res, err := engine.Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Verification) != 1 || !res.Verification[0].DependencyFilesConsistent || !res.Verification[0].SelectedVulnsAddressed || !res.Verification[0].NoIntroducedVulns {
		t.Fatalf("unexpected Python verification result: %+v", res)
	}
	diff := string(res.Patch)
	wantLine := `urllib3[socks]==2.0.7 ; python_version >= "3.10" # http pool`
	if !strings.Contains(diff, "+"+wantLine) {
		t.Fatalf("expected preserved extras, markers, and inline comment (%q) in diff:\n%s", wantLine, diff)
	}
	if !strings.Contains(diff, "+requests==2.32.2") {
		t.Fatalf("expected updated requests pin in diff:\n%s", diff)
	}

	patchCmd := exec.CommandContext(t.Context(), "git", "apply", "--check", "-")
	patchCmd.Dir = root
	patchCmd.Stdin = strings.NewReader(diff)
	if out, err := patchCmd.CombinedOutput(); err != nil {
		t.Fatalf("git apply --check failed: %v\n%s\nDiff:\n%s", err, out, diff)
	}
}

func TestPythonRejectsCeilingAndVerifyFailure(t *testing.T) {
	files := map[string]string{
		"requirements.txt": testPythonRequirements,
	}
	root, sha := repository(t, files)
	b := PythonBackend{Match: testPythonMatcher}

	// Patch ceiling vs minor upgrade (requests 2.31.0 -> 2.32.2).
	unit, err := b.Prepare(t.Context(), root, sha, "requirements.txt", []string{"GHSA-9wx4-h78v-qvmr"}, "patch")
	if err != nil {
		t.Fatal(err)
	}
	unit.VersionTargets = []VersionTarget{{Name: "requests", Mode: "exact", Version: "2.32.2"}}
	if _, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "upgrade ceiling") {
		t.Fatalf("expected upgrade ceiling rejection, got %v", err)
	}

	// Verify rejects introduced vulnerability on target version.
	introduced := PythonBackend{
		Match: func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
			out, err := testPythonMatcher(ctx, purls)
			if err != nil {
				return nil, err
			}
			for i := range out {
				if out[i].Purl == "pkg:pypi/requests@2.32.2" {
					out[i].Advisories = []MatchedAdvisory{{CanonicalID: "GHSA-new-py"}}
				}
			}
			return out, nil
		},
	}
	unit.UpgradeLevel = "minor"
	if _, err := (Engine{TempDir: t.TempDir(), Backend: introduced}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "introduced") {
		t.Fatalf("expected verification failure on introduced vulnerability, got %v", err)
	}
}

func TestPythonSkipSinglePackageAndMinSafeVersion(t *testing.T) {
	files := map[string]string{
		"worker/requirements.txt": testPythonRequirements,
	}
	root, sha := repository(t, files)
	b := PythonBackend{Match: testPythonMatcher}

	unit, err := b.Prepare(t.Context(), root, sha, "worker/requirements.txt", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	dp, ok := findDirectPackage(unit.DirectPackages, "urllib3")
	if !ok || dp.MinSafeVersion != "2.0.7" || len(dp.Advisories) != 1 || dp.Advisories[0].ID != "GHSA-g4mx-q9vg-27p4" {
		t.Fatalf("unexpected Python direct metadata: %+v", unit.DirectPackages)
	}

	// Skip urllib3, upgrade only requests.
	unit.VersionTargets = []VersionTarget{
		{Name: "urllib3", Mode: "skip"},
		{Name: "requests", Mode: "exact", Version: "2.32.2"},
	}
	res, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatalf("Python skip failed: %v", err)
	}
	if len(res.Units[0].Updates) != 1 || res.Units[0].Updates[0].Name != "requests" {
		t.Fatalf("expected only requests updated, got %+v", res.Units[0].Updates)
	}
	if strings.Contains(string(res.Patch), "2.0.7") {
		t.Fatalf("skipped urllib3 was modified:\n%s", res.Patch)
	}

	// Skipping all vulnerable packages fails cleanly.
	unit.VersionTargets = []VersionTarget{
		{Name: "urllib3", Mode: "skip"},
		{Name: "requests", Mode: "skip"},
	}
	if _, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "skipped") {
		t.Fatalf("expected all-skipped error, got %v", err)
	}
}

func TestPythonAllowPartialPermitsRemainingBaselineOnly(t *testing.T) {
	files := map[string]string{"worker/requirements.txt": testPythonRequirements}
	root, sha := repository(t, files)

	partialMatcher := func(introduceNew bool) MatchPackages {
		return func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
			out, err := testPythonMatcher(ctx, purls)
			if err != nil {
				return nil, err
			}
			for i := range out {
				if out[i].Purl == "pkg:pypi/requests@2.32.2" {
					out[i].Advisories = []MatchedAdvisory{{CanonicalID: "GHSA-9wx4-h78v-qvmr"}}
					if introduceNew {
						out[i].Advisories = append(out[i].Advisories, MatchedAdvisory{CanonicalID: "GHSA-new-partial"})
					}
				}
			}
			return out, nil
		}
	}

	b := PythonBackend{Match: partialMatcher(false)}
	unit, err := b.Prepare(t.Context(), root, sha, "worker/requirements.txt", []string{"GHSA-9wx4-h78v-qvmr"}, "minor")
	if err != nil {
		t.Fatal(err)
	}
	unit.VersionTargets = []VersionTarget{{Name: "requests", Mode: "exact", Version: "2.32.2", AllowPartial: true}}
	if _, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err != nil {
		t.Fatalf("expected Python AllowPartial to succeed: %v", err)
	}

	b.Match = partialMatcher(true)
	if _, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "introduced") {
		t.Fatalf("expected Python AllowPartial to reject introduced CVE, got %v", err)
	}
}

func TestPythonParserRejectsTildeCompoundDuplicatesAndPreservesCRLF(t *testing.T) {
	for _, bad := range []string{
		"urllib3~=2.0.6\n",
		"urllib3==2.0.6, <2.1\n",
		"urllib3==2.0.6 ; python_version >= \"3.10\"\nurllib3==1.26.15 ; python_version < \"3.10\"\n",
	} {
		if _, err := parsePythonRequirementsDeps([]byte(bad)); err == nil {
			t.Fatalf("expected parsePythonRequirementsDeps rejection for %q", bad)
		}
	}

	crlf := "PyYAML==6.0\r\nurllib3==2.0.6\r\n"
	updated, err := applyPythonTargets([]byte(crlf), []VersionTarget{{Name: "urllib3", Mode: "exact", Version: "2.0.7"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(updated) != "PyYAML==6.0\r\nurllib3==2.0.7\r\n" {
		t.Fatalf("expected CRLF preserved, got %q", string(updated))
	}

	// Sibling requirements-dev.txt and package.json in the same dir must not fail Engine.GenerateWithFiles.
	root, sha := repository(t, map[string]string{
		"requirements.txt":     testPythonRequirements,
		"requirements-dev.txt": "pytest==8.0.0\n",
		"package.json":         `{"name":"polyglot","version":"1.0.0"}`,
	})
	b := PythonBackend{Match: testPythonMatcher}
	unit, err := b.Prepare(t.Context(), root, sha, "requirements.txt", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	unit.VersionTargets = []VersionTarget{
		{Name: "urllib3", Mode: "exact", Version: "2.0.7"},
		{Name: "requests", Mode: "exact", Version: "2.32.2"},
	}
	if _, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err != nil {
		t.Fatalf("expected polyglot / sibling requirements dir to succeed, got %v", err)
	}
}

package remediation

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/advisorydb"
)

const testMavenPOM = `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo-api</artifactId>
  <version>1.0.0</version>
  <properties>
    <jackson.version>2.15.2</jackson.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-compress</artifactId>
      <version>1.24.0</version>
    </dependency>
  </dependencies>
</project>
`

func testMavenMatcher(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	private := false
	out := make([]AdvisoryMatch, 0, len(purls))
	for _, p := range purls {
		match := AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private}
		switch p {
		case "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2":
			match.Signals = &MatchSignals{RecommendedVersion: "2.15.3", FetchedAt: time.Now()}
			match.Advisories = []MatchedAdvisory{{
				CanonicalID: "GHSA-jjjh-jjxp-wpff",
				Ranges:      []advisorydb.Range{{Ecosystem: "Maven", Package: "com.fasterxml.jackson.core:jackson-databind", Introduced: "2.15.0", Fixed: "2.15.3"}},
			}}
		case "pkg:maven/org.apache.commons/commons-compress@1.24.0":
			match.Advisories = []MatchedAdvisory{{
				CanonicalID: "GHSA-4g9r-vxhx-9pgx",
				Ranges:      []advisorydb.Range{{Ecosystem: "Maven", Package: "org.apache.commons:commons-compress", Introduced: "0", Fixed: "1.26.0"}},
			}}
		}
		out = append(out, match)
	}
	return out, nil
}

func findDirectPackage(pkgs []DirectPackage, name string) (DirectPackage, bool) {
	for _, p := range pkgs {
		if p.Name == name {
			return p, true
		}
	}
	return DirectPackage{}, false
}

func TestDiscoverMavenManifestsSkipsBuildDirs(t *testing.T) {
	files := map[string]string{
		"pom.xml":                 testMavenPOM,
		"services/api/pom.xml":    testMavenPOM,
		"target/classes/pom.xml":  testMavenPOM,
		"build/generated/pom.xml": testMavenPOM,
	}
	root, sha := repository(t, files)

	got, err := DiscoverMavenManifests(t.Context(), root, sha)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pom.xml", "services/api/pom.xml"}
	if !slices.Equal(got, want) {
		t.Fatalf("DiscoverMavenManifests = %v, want %v", got, want)
	}

	all, err := DiscoverManifests(t.Context(), root, sha)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(all, want) {
		t.Fatalf("DiscoverManifests = %v, want %v", all, want)
	}
}

func TestMavenPrepareGenerateDirectAndPropertyUpdates(t *testing.T) {
	files := map[string]string{
		"api/pom.xml": testMavenPOM,
	}
	root, sha := repository(t, files)
	b := MavenBackend{Match: testMavenMatcher}

	unit, err := b.Prepare(t.Context(), root, sha, "api/pom.xml", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	if unit.Manager != "maven" || len(unit.Vulns) != 2 {
		t.Fatalf("unexpected prepared Maven unit: %+v", unit)
	}
	dp, ok := findDirectPackage(unit.DirectPackages, "com.fasterxml.jackson.core:jackson-databind")
	if !ok || dp.RecommendedVersion != "2.15.3" {
		t.Fatalf("expected Gossip recommendation 2.15.3 for jackson-databind, got %+v (ok=%v)", dp, ok)
	}

	unit.VersionTargets = []VersionTarget{
		{Name: "com.fasterxml.jackson.core:jackson-databind", Mode: "gossip", Version: "2.15.3"},
		{Name: "org.apache.commons:commons-compress", Mode: "exact", Version: "1.26.0"},
	}

	engine := Engine{TempDir: t.TempDir(), Backend: b}
	res, err := engine.Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Verification) != 1 || !res.Verification[0].DependencyFilesConsistent || !res.Verification[0].SelectedVulnsAddressed || !res.Verification[0].NoIntroducedVulns {
		t.Fatalf("unexpected Maven verification result: %+v", res)
	}
	diff := string(res.Patch)
	if !strings.Contains(diff, "<jackson.version>2.15.3</jackson.version>") {
		t.Fatalf("expected property update in diff:\n%s", diff)
	}
	if !strings.Contains(diff, "<version>1.26.0</version>") {
		t.Fatalf("expected direct version update in diff:\n%s", diff)
	}

	patchCmd := exec.CommandContext(t.Context(), "git", "apply", "--check", "-")
	patchCmd.Dir = root
	patchCmd.Stdin = strings.NewReader(diff)
	if out, err := patchCmd.CombinedOutput(); err != nil {
		t.Fatalf("git apply --check failed: %v\n%s\nDiff:\n%s", err, out, diff)
	}
}

func TestMavenPrepareNoActiveVulnsFails(t *testing.T) {
	files := map[string]string{
		"pom.xml": testMavenPOM,
	}
	root, sha := repository(t, files)
	b := MavenBackend{
		Match: func(_ context.Context, purls []string) ([]AdvisoryMatch, error) {
			private := false
			out := make([]AdvisoryMatch, 0, len(purls))
			for _, p := range purls {
				out = append(out, AdvisoryMatch{Purl: p, Supported: true, Decision: "allow", PrivateNamespace: &private})
			}
			return out, nil
		},
	}
	if _, err := b.Prepare(t.Context(), root, sha, "pom.xml", nil, "minor"); err == nil {
		t.Fatal("expected Prepare error when Maven manifest has no active vulnerabilities")
	}
}

func TestMavenRejectsUpgradeCeilingPrereleaseAndIntroducedVuln(t *testing.T) {
	files := map[string]string{
		"pom.xml": testMavenPOM,
	}
	root, sha := repository(t, files)

	// Upgrade ceiling rejection (patch ceiling vs minor update 1.24.0 -> 1.26.0).
	b := MavenBackend{Match: testMavenMatcher}
	unit, err := b.Prepare(t.Context(), root, sha, "pom.xml", []string{"GHSA-4g9r-vxhx-9pgx"}, "patch")
	if err != nil {
		t.Fatal(err)
	}
	unit.VersionTargets = []VersionTarget{{Name: "org.apache.commons:commons-compress", Mode: "exact", Version: "1.26.0"}}
	engine := Engine{TempDir: t.TempDir(), Backend: b}
	if _, err := engine.Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "upgrade ceiling") {
		t.Fatalf("expected upgrade ceiling error, got %v", err)
	}

	// Prerelease target rejection.
	unit.UpgradeLevel = "minor"
	unit.VersionTargets = []VersionTarget{{Name: "org.apache.commons:commons-compress", Mode: "exact", Version: "1.26.0-alpha1"}}
	if _, err := engine.Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "prerelease") {
		t.Fatalf("expected prerelease rejection, got %v", err)
	}

	// Policy denial during generation/verification.
	denied := MavenBackend{
		Match: func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
			out, err := testMavenMatcher(ctx, purls)
			if err != nil {
				return nil, err
			}
			for i := range out {
				if strings.Contains(out[i].Purl, "@1.26.0") {
					out[i].Decision = "deny"
				}
			}
			return out, nil
		},
	}
	unit.VersionTargets = []VersionTarget{{Name: "org.apache.commons:commons-compress", Mode: "exact", Version: "1.26.0"}}
	if _, err := (Engine{TempDir: t.TempDir(), Backend: denied}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil {
		t.Fatal("expected policy denial failure")
	}

	// Verification failure on introduced vulnerability.
	introduced := MavenBackend{
		Match: func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
			out, err := testMavenMatcher(ctx, purls)
			if err != nil {
				return nil, err
			}
			for i := range out {
				if strings.Contains(out[i].Purl, "@1.26.0") {
					out[i].Advisories = []MatchedAdvisory{{CanonicalID: "GHSA-new-vuln"}}
				}
			}
			return out, nil
		},
	}
	if _, err := (Engine{TempDir: t.TempDir(), Backend: introduced}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "introduced") {
		t.Fatalf("expected verification failure on introduced vulnerability, got %v", err)
	}
}

func TestMavenSkipSinglePackageAndMinSafeVersion(t *testing.T) {
	files := map[string]string{
		"api/pom.xml": testMavenPOM,
	}
	root, sha := repository(t, files)
	b := MavenBackend{Match: testMavenMatcher}
	unit, err := b.Prepare(t.Context(), root, sha, "api/pom.xml", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	dp, ok := findDirectPackage(unit.DirectPackages, "com.fasterxml.jackson.core:jackson-databind")
	if !ok || dp.MinSafeVersion != "2.15.3" || len(dp.Advisories) != 1 || dp.Advisories[0].ID != "GHSA-jjjh-jjxp-wpff" {
		t.Fatalf("unexpected Maven direct metadata: %+v", unit.DirectPackages)
	}

	// Skip jackson-databind, upgrade only commons-compress.
	unit.VersionTargets = []VersionTarget{
		{Name: "com.fasterxml.jackson.core:jackson-databind", Mode: "skip"},
		{Name: "org.apache.commons:commons-compress", Mode: "exact", Version: "1.26.0"},
	}
	res, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatalf("Maven skip failed: %v", err)
	}
	if len(res.Units[0].Updates) != 1 || res.Units[0].Updates[0].Name != "org.apache.commons:commons-compress" {
		t.Fatalf("expected only commons-compress updated, got %+v", res.Units[0].Updates)
	}
	if !strings.Contains(string(res.Patch), "<jackson.version>2.15.2</jackson.version>") && strings.Contains(string(res.Patch), "2.15.3") {
		t.Fatalf("skipped jackson-databind was modified:\n%s", res.Patch)
	}

	// Skipping all vulnerable packages fails cleanly.
	unit.VersionTargets = []VersionTarget{
		{Name: "com.fasterxml.jackson.core:jackson-databind", Mode: "skip"},
		{Name: "org.apache.commons:commons-compress", Mode: "skip"},
	}
	if _, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "skipped") {
		t.Fatalf("expected all-skipped error, got %v", err)
	}
}

func TestMavenAllowPartialPermitsRemainingBaselineOnly(t *testing.T) {
	files := map[string]string{"api/pom.xml": testMavenPOM}
	root, sha := repository(t, files)

	partialMatcher := func(introduceNew bool) MatchPackages {
		return func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
			out, err := testMavenMatcher(ctx, purls)
			if err != nil {
				return nil, err
			}
			for i := range out {
				if out[i].Purl == "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.3" {
					out[i].Advisories = []MatchedAdvisory{{CanonicalID: "GHSA-jjjh-jjxp-wpff"}}
					if introduceNew {
						out[i].Advisories = append(out[i].Advisories, MatchedAdvisory{CanonicalID: "GHSA-new-partial"})
					}
				}
			}
			return out, nil
		}
	}

	b := MavenBackend{Match: partialMatcher(false)}
	unit, err := b.Prepare(t.Context(), root, sha, "api/pom.xml", []string{"GHSA-jjjh-jjxp-wpff"}, "minor")
	if err != nil {
		t.Fatal(err)
	}
	unit.VersionTargets = []VersionTarget{{Name: "com.fasterxml.jackson.core:jackson-databind", Mode: "exact", Version: "2.15.3", AllowPartial: true}}
	if _, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err != nil {
		t.Fatalf("expected Maven AllowPartial to succeed: %v", err)
	}

	b.Match = partialMatcher(true)
	if _, err := (Engine{TempDir: t.TempDir(), Backend: b}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}}); err == nil || !strings.Contains(err.Error(), "introduced") {
		t.Fatalf("expected Maven AllowPartial to reject introduced CVE, got %v", err)
	}
}

func TestMavenExclusionsPluginsValidationAndVerification(t *testing.T) {
	const complexPOM = `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.15.2</version>
      <exclusions>
        <exclusion>
          <groupId>org.apache.commons</groupId>
          <artifactId>commons-compress</artifactId>
        </exclusion>
      </exclusions>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <dependencies>
          <dependency>
            <groupId>com.fasterxml.jackson.core</groupId>
            <artifactId>jackson-databind</artifactId>
            <version>2.14.0</version>
          </dependency>
        </dependencies>
      </plugin>
    </plugins>
  </build>
</project>`

	updated, err := applyMavenTargets([]byte(complexPOM), []VersionTarget{{
		Name: "com.fasterxml.jackson.core:jackson-databind", Mode: "exact", Version: "2.15.3",
	}})
	if err != nil {
		t.Fatalf("applyMavenTargets failed with exclusions/plugin: %v", err)
	}
	if !strings.Contains(string(updated), "<version>2.15.3</version>") || !strings.Contains(string(updated), "<version>2.14.0</version>") {
		t.Fatalf("expected only project dependency updated, got:\n%s", updated)
	}

	// Reject XML/PURL injection & traversal coordinates.
	if _, err := applyMavenTargets([]byte(complexPOM), []VersionTarget{{
		Name: "com.fasterxml.jackson.core:jackson-databind", Mode: "exact", Version: "2.15.3</version><evil/>",
	}}); err == nil {
		t.Fatal("expected XML injection in Maven version to be rejected")
	}
	if _, err := mavenPURL("com.example:..", "1.0.0"); err == nil {
		t.Fatal("expected .. Maven artifact coordinate to be rejected")
	}
	if _, err := mavenPURL("com.example:demo", "1.0.0?qual=1"); err == nil {
		t.Fatal("expected ? in Maven version to be rejected")
	}

	// Reject untrusted <repositories>.
	const customRepoPOM = `<project><repositories><repository><url>https://evil.example/maven</url></repository></repositories><dependencies><dependency><groupId>com.example</groupId><artifactId>demo</artifactId><version>1.0.0</version></dependency></dependencies></project>`
	if _, err := parseMavenPOMDeps([]byte(customRepoPOM)); err == nil {
		t.Fatal("expected custom Maven <repositories> URL to be rejected")
	}

	// Standard release classifiers (-jre, -android, .Final) are NOT prereleases.
	for _, rel := range []string{"33.2.1-jre", "33.2.1-android", "4.1.115.Final", "2.15.3.sp1"} {
		if isMavenPrerelease(rel) {
			t.Fatalf("standard Maven release %q misclassified as prerelease", rel)
		}
	}
	for _, pre := range []string{"1.0.0-alpha1", "1.0.0-beta.2", "1.0.0-RC1", "1.0.0-SNAPSHOT"} {
		if !isMavenPrerelease(pre) {
			t.Fatalf("prerelease Maven version %q not classified as prerelease", pre)
		}
	}

	// Deleted baseline dependency fails verifyDepsGraph.
	root, sha := repository(t, map[string]string{"pom.xml": testMavenPOM})
	b := MavenBackend{Match: testMavenMatcher}
	unit, err := b.Prepare(t.Context(), root, sha, "pom.xml", nil, "minor")
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "pom.xml"), []byte(`<project><dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.15.3</version></dependency></dependencies></project>`), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeDeps, _ := parseMavenPOMDeps([]byte(testMavenPOM))
	if _, err := b.Verify(t.Context(), tmpDir, unit, UnitResult{ID: unit.ID, baselineDeps: beforeDeps}); err == nil || !strings.Contains(err.Error(), "removed") {
		t.Fatalf("expected Verify to reject deleted baseline dependency, got %v", err)
	}
}

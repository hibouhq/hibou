package remediation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hibouhq/hibou/internal/toolchain"
)

func managedTestProfiles() []toolchain.Profile {
	var profiles []toolchain.Profile
	for _, version := range []string{"20", "22"} {
		profiles = append(profiles, toolchain.Profile{
			ID: "node" + version, Image: "registry.internal/node" + version + "@sha256:" + strings.Repeat("a", 64),
			NPMPath: "/usr/bin/npm", NPMVersion: "10.9.4", NodePath: "/usr/bin/node", NodeVersion: "v" + version + ".0.0", ToolPath: "/usr/bin:/bin",
		})
	}
	return profiles
}

func TestManagedArtifactFailsClosed(t *testing.T) {
	patch := []byte("verified patch")
	sum := sha256.Sum256(patch)
	data := []byte("new")
	after := sha256.Sum256(data)
	request := ManagedInput{BaseSHA: strings.Repeat("a", 40), Units: []Unit{{ID: ".", WritableFiles: []string{"package-lock.json"}}}}
	valid := func() *Artifact {
		return &Artifact{
			BaseSHA: request.BaseSHA, SHA256: hex.EncodeToString(sum[:]), Patch: slices.Clone(patch),
			Changes: []Change{{Path: "package-lock.json", Before: strings.Repeat("b", 64), After: hex.EncodeToString(after[:])}},
			Units:   []UnitResult{{ID: "."}}, Verification: []Verification{{true, true, true}},
		}
	}
	if err := ValidateManagedArtifact(request, valid()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Artifact){
		"failed relock":            func(a *Artifact) { a.Verification[0].DependencyFilesConsistent = false },
		"unresolved selected":      func(a *Artifact) { a.Verification[0].SelectedVulnsAddressed = false },
		"introduced vulnerability": func(a *Artifact) { a.Verification[0].NoIntroducedVulns = false },
		"stale base":               func(a *Artifact) { a.BaseSHA = strings.Repeat("c", 40) },
		"corrupted patch":          func(a *Artifact) { a.Patch[0] = 'x' },
		"unselected file":          func(a *Artifact) { a.Changes[0].Path = "README.md" },
		"missing verification":     func(a *Artifact) { a.Verification = nil },
	} {
		t.Run(name, func(t *testing.T) {
			a := valid()
			mutate(a)
			if ValidateManagedArtifact(request, a) == nil {
				t.Fatal("unverified artifact accepted")
			}
		})
	}
	if err := ValidateManagedFiles(valid(), map[string][]byte{"package-lock.json": data}); err != nil {
		t.Fatal(err)
	}
	if ValidateManagedFiles(valid(), map[string][]byte{"package-lock.json": []byte("tampered")}) == nil {
		t.Fatal("publication bytes not verified")
	}
}

func TestManagedPublicationFilesMaterializeFromPinnedCommit(t *testing.T) {
	root, sha := repository(t, map[string]string{"package.json": "{}\n", "package-lock.json": "{}\n"})
	unit := testUnit()
	artifact, files, err := (Engine{TempDir: t.TempDir(), Backend: testBackend{generate: func(dir string, _ Unit) error {
		return os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte("{\"updated\":true}\n"), 0o600)
	}}}).GenerateWithFiles(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	if string(files["package-lock.json"]) != "{\"updated\":true}\n" {
		t.Fatalf("incorrect full generated file: %q", files)
	}
	reconstructed, err := managedArtifactFiles(t.Context(), root, t.TempDir(), *artifact)
	if err != nil || !bytes.Equal(reconstructed["package-lock.json"], files["package-lock.json"]) {
		t.Fatalf("reconstructed files differ: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "package-lock.json"))
	if err != nil || string(data) != "{}\n" {
		t.Fatal("publication materialization modified original source")
	}
	artifact.Changes[0].After = strings.Repeat("0", 64)
	if _, err := managedArtifactFiles(t.Context(), root, t.TempDir(), *artifact); err == nil {
		t.Fatal("unverified generated content accepted")
	}
}

func TestManagedProfileRejectsAncestorControls(t *testing.T) {
	for _, file := range []string{".npmrc", "apps/.yarnrc", "apps/web/.yarnrc.yml"} {
		if managedNPMControlReason("apps/web/package.json", []string{file}) == "" {
			t.Fatalf("ancestor configuration silently omitted: %s", file)
		}
	}
	if reason := managedNPMControlReason("apps/web/package.json", []string{"other/.npmrc", "apps/another/.node-version"}); reason != "" {
		t.Fatalf("unrelated module blocked: %s", reason)
	}
}

func TestManagedSnapshotTransfersDependencyDataWithoutGitOrOtherSource(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{
		"package.json": manifest, "package-lock.json": lock, "private-source.txt": "not transferred",
	})
	snapshot, err := CaptureManagedSnapshot(t.Context(), root, sha)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.SourceSHA != sha || len(snapshot.Files) != 2 {
		t.Fatalf("unexpected source transport: %+v", snapshot)
	}
	copyRoot, synthetic, cleanup, err := MaterializeManagedSnapshot(t.Context(), snapshot, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for name, data := range snapshot.Files {
		copied, err := gitOutput(t.Context(), copyRoot, t.TempDir(), "cat-file", "blob", synthetic+":"+name)
		if err != nil || !bytes.Equal(data, copied) {
			t.Fatalf("transport changed %s: %v", name, err)
		}
	}
	snapshot.Files["../package.json"] = []byte(`{}`)
	if _, _, cleanup, err := MaterializeManagedSnapshot(t.Context(), snapshot, t.TempDir()); err == nil {
		cleanup()
		t.Fatal("unsafe snapshot path accepted")
	}
}

func TestManagedPreparationDoesNotNeedNativeTools(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{"package.json": manifest, "package-lock.json": lock})
	snapshot, err := CaptureManagedSnapshot(t.Context(), root, sha)
	if err != nil {
		t.Fatal(err)
	}
	profiles := managedTestProfiles()
	for i := range profiles {
		profiles[i].NPMPath = filepath.Join(t.TempDir(), "does-not-exist")
	}
	input := ManagedInput{BaseSHA: sha, Profiles: profiles}
	result, err := PrepareManagedModules(t.Context(), root, input, snapshot, npmMatchFixture)
	if err != nil || len(result.Modules) != 1 || result.Modules[0].Unit == nil {
		t.Fatalf("data-only discovery tried to execute a tool: %+v %v", result, err)
	}
}

func TestManagedSnapshotExcludesUnselectedConfiguration(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	files := map[string][]byte{
		"selected/package.json": []byte(manifest), "selected/package-lock.json": []byte(lock),
		"other/.npmrc": []byte("registry credentials must not cross this job boundary"),
	}
	unit := Unit{RequiredFiles: []string{"selected/package.json", "selected/package-lock.json"}, InputSHA256: map[string]string{
		"selected/package.json": digest([]byte(manifest)), "selected/package-lock.json": digest([]byte(lock)),
	}}
	selected, err := SelectManagedSnapshot(ManagedSnapshot{SourceSHA: strings.Repeat("a", 40), Files: files}, []Unit{unit})
	if err != nil || len(selected.Files) != 2 || selected.Files["other/.npmrc"] != nil {
		t.Fatalf("unselected source entered workload: %+v %v", selected, err)
	}
	unit.InputSHA256["selected/package-lock.json"] = strings.Repeat("0", 64)
	if _, err := SelectManagedSnapshot(ManagedSnapshot{SourceSHA: strings.Repeat("a", 40), Files: files}, []Unit{unit}); err == nil {
		t.Fatal("snapshot with stale discovery hashes accepted")
	}
}

func TestManagedCandidateIsIndependentlyBoundToPatchGraphAndPolicy(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{"package.json": manifest, "package-lock.json": lock})
	backend := fixtureNPMBackend(t)
	unit, err := backend.Prepare(t.Context(), root, sha, "package.json", nil, "patch")
	if err != nil {
		t.Fatal(err)
	}
	artifact, files, err := (Engine{Backend: backend}).GenerateWithFiles(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
	if err != nil {
		t.Fatal(err)
	}
	input := ManagedInput{BaseSHA: sha, Units: []Unit{unit}}
	result := &ManagedResult{Artifact: artifact, Files: files}
	if err := VerifyManagedCandidate(t.Context(), root, input, result, backend, false); err != nil {
		t.Fatal(err)
	}
	originalPatch, originalDigest := artifact.Patch, artifact.SHA256
	artifact.Patch = append(append([]byte(nil), originalPatch...), []byte("diff --git a/unexpected.txt b/unexpected.txt\nnew file mode 100644\n--- /dev/null\n+++ b/unexpected.txt\n@@ -0,0 +1 @@\n+unexpected\n")...)
	artifact.SHA256 = digest(artifact.Patch)
	if err := VerifyManagedCandidate(t.Context(), root, input, result, backend, false); err == nil {
		t.Fatal("patch containing an undeclared file bypassed trusted reconstruction")
	}
	artifact.Patch, artifact.SHA256 = originalPatch, originalDigest
	denied := backend
	denied.Match = func(ctx context.Context, purls []string) ([]AdvisoryMatch, error) {
		matches, err := npmMatchFixture(ctx, purls)
		for i := range matches {
			if strings.HasSuffix(matches[i].Purl, "@1.0.1") {
				matches[i].Decision = "hold"
			}
		}
		return matches, err
	}
	if err := VerifyManagedCandidate(t.Context(), root, input, result, denied, false); err == nil {
		t.Fatal("candidate's claimed verification bypassed controller policy")
	}
	artifact.Changes[0].Before = strings.Repeat("0", 64)
	if err := VerifyManagedCandidate(t.Context(), root, input, result, backend, false); err == nil {
		t.Fatal("candidate with forged baseline hashes accepted")
	}
}

func TestManagedModulesSelectDifferentProfilesAndBindAncestorPins(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{
		".nvmrc":           "20\n",
		"api/package.json": manifest, "api/package-lock.json": lock,
		"web/package.json": manifest, "web/package-lock.json": lock, "web/.node-version": "22\n", "web/.nvmrc": "22\n",
	})
	snapshot, err := CaptureManagedSnapshot(t.Context(), root, sha)
	if err != nil {
		t.Fatal(err)
	}
	profiles := managedTestProfiles()
	input := ManagedInput{BaseSHA: sha, Profiles: profiles}
	result, err := PrepareManagedModules(t.Context(), root, input, snapshot, npmMatchFixture)
	if err != nil || len(result.Modules) != 2 {
		t.Fatalf("prepare: %+v %v", result, err)
	}
	for i, expected := range []string{"node20", "node22"} {
		module := result.Modules[i]
		if module.Unit == nil || module.Unit.Toolchain == nil || module.Unit.Toolchain.ID != expected {
			t.Fatalf("wrong profile: %+v", module)
		}
		profile, err := ValidateUnitToolchain(snapshot, *module.Unit, profiles)
		if err != nil || profile.ID != expected {
			t.Fatalf("selection not bound: %+v %v", profile, err)
		}
		selected, err := SelectManagedSnapshot(snapshot, []Unit{*module.Unit})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && string(selected.Files[".nvmrc"]) != "20\n" {
			t.Fatal("ancestor pin omitted from isolated input")
		}
	}
	snapshot.Files[".nvmrc"] = []byte("22\n")
	if _, err := ValidateUnitToolchain(snapshot, *result.Modules[0].Unit, profiles); err == nil {
		t.Fatal("changed ancestor pin accepted")
	}
	if err := os.WriteFile(filepath.Join(root, ".nvmrc"), []byte("22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	committed, err := CaptureManagedSnapshot(t.Context(), root, sha)
	if err != nil || string(committed.Files[".nvmrc"]) != "20\n" {
		t.Fatal("dirty runtime pin replaced committed requirement")
	}
	for _, args := range [][]string{
		{"add", "--", ".nvmrc"},
		{"-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "--quiet", "-m", "New branch runtime"},
	} {
		if _, err := gitOutput(t.Context(), root, t.TempDir(), args...); err != nil {
			t.Fatal(err)
		}
	}
	head, err := gitOutput(t.Context(), root, t.TempDir(), "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	newSHA := strings.TrimSpace(string(head))
	newSnapshot, err := CaptureManagedSnapshot(t.Context(), root, newSHA)
	if err != nil {
		t.Fatal(err)
	}
	newResult, err := PrepareManagedModules(t.Context(), root, ManagedInput{BaseSHA: newSHA, Profiles: profiles}, newSnapshot, npmMatchFixture)
	if err != nil || newResult.Modules[0].Unit == nil || newResult.Modules[0].Unit.Toolchain.ID != "node22" ||
		result.Modules[0].Unit.Toolchain.ID != "node20" {
		t.Fatalf("different pinned commits did not retain independent toolchains: %+v %v", newResult, err)
	}
}

func TestManagedBatchMergePreservesAllUnitsAndRejectsPartialResults(t *testing.T) {
	manifest, lock := npmFixture(t, "1.0.0", "1.0.0")
	root, sha := repository(t, map[string]string{
		"api/package.json": manifest, "api/package-lock.json": lock,
		"web/package.json": manifest, "web/package-lock.json": lock,
	})
	backend := fixtureNPMBackend(t)
	var units []Unit
	var parts []*ManagedResult
	for _, dir := range []string{"web", "api"} {
		unit, err := backend.Prepare(t.Context(), root, sha, dir+"/package.json", nil, "patch")
		if err != nil {
			t.Fatal(err)
		}
		a, files, err := (Engine{Backend: backend}).GenerateWithFiles(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
		if err != nil {
			t.Fatal(err)
		}
		units = append(units, unit)
		parts = append(parts, &ManagedResult{Artifact: a, Files: files})
	}
	input := ManagedInput{BaseSHA: sha, Units: units}
	merged, err := MergeManagedResults(t.Context(), root, input, parts)
	if err != nil || len(merged.Artifact.Units) != 2 || len(merged.Artifact.Verification) != 2 || len(merged.Files) != 4 {
		t.Fatalf("incomplete merge: %+v %v", merged, err)
	}
	if !strings.HasPrefix(merged.Artifact.Changes[0].Path, "api/") {
		t.Fatalf("merged changes not sorted: %+v", merged.Artifact.Changes)
	}
	if _, err := MergeManagedResults(t.Context(), root, input, parts[:1]); err == nil {
		t.Fatal("partial batch accepted")
	}
	if _, err := MergeManagedResults(t.Context(), root, ManagedInput{BaseSHA: sha, Units: []Unit{units[0], units[0]}}, []*ManagedResult{parts[0], parts[0]}); err == nil {
		t.Fatal("overlapping module outputs accepted")
	}
}

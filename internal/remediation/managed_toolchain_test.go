package remediation

import (
	"os"
	"path/filepath"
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
		if _, err := gitOutput(t.Context(), root, root, args...); err != nil {
			t.Fatal(err)
		}
	}
	head, err := gitOutput(t.Context(), root, root, "rev-parse", "HEAD")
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
	for _, dir := range []string{"api", "web"} {
		unit, err := backend.Prepare(t.Context(), root, sha, dir+"/package.json", nil, "patch")
		if err != nil {
			t.Fatal(err)
		}
		a, err := (Engine{Backend: backend}).Generate(t.Context(), Request{Repository: root, BaseSHA: sha, Units: []Unit{unit}})
		if err != nil {
			t.Fatal(err)
		}
		files, err := managedArtifactFiles(t.Context(), root, t.TempDir(), *a)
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
	if _, err := MergeManagedResults(t.Context(), root, input, parts[:1]); err == nil {
		t.Fatal("partial batch accepted")
	}
	if _, err := MergeManagedResults(t.Context(), root, ManagedInput{BaseSHA: sha, Units: []Unit{units[0], units[0]}}, []*ManagedResult{parts[0], parts[0]}); err == nil {
		t.Fatal("overlapping module outputs accepted")
	}
}

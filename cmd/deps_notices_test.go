package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/licenseclassifier/v2/assets"

	"github.com/hibouhq/hibou/internal/depinventory"
	"github.com/hibouhq/hibou/internal/repoconfig"
)

func TestNoticesShippedFilteringAndPrivatePackages(t *testing.T) {
	cfg := &repoconfig.RepoConfig{Dependencies: &repoconfig.DependenciesConfig{
		PrivateNamespaces: []string{"pkg:npm/@private/*"},
		NotShipped:        []string{"pkg:npm/build-only*"},
	}}
	components := []depinventory.Component{
		{Purl: "pkg:npm/runtime@1.0", Name: "runtime", Version: "1.0", Ecosystem: "npm", Scopes: []string{"dev"}, Module: "z"},
		{Purl: "pkg:npm/runtime@1.0", Name: "runtime", Version: "1.0", Ecosystem: "npm", Module: "a"},
		{Purl: "pkg:npm/dev-only@1.0", Name: "dev-only", Version: "1.0", Ecosystem: "npm", Scopes: []string{"dev"}},
		{Purl: "pkg:npm/build-only@1.0", Name: "build-only", Version: "1.0", Ecosystem: "npm"},
		{Purl: "pkg:npm/@private/shared@1.0", Name: "@private/shared", Version: "1.0", Ecosystem: "npm"},
	}
	kept, skipped, err := shippedComponents(components, cfg)
	if err != nil || len(kept) != 2 || skipped.excluded != 0 {
		t.Fatalf("kept=%+v skipped=%+v err=%v", kept, skipped, err)
	}
	// A privately hosted package may be third-party. No network does not mean
	// no attribution, so private_namespaces must never silently exclude it.
	if kept[0].Name != "@private/shared" || kept[1].Name != "runtime" || kept[1].Module != "a" {
		t.Fatalf("unexpected shipped components: %+v", kept)
	}
	cfg.Notices = &repoconfig.NoticesConfig{DevScopes: "keep"}
	kept, _, err = shippedComponents(components, cfg)
	if err != nil || len(kept) != 3 {
		t.Fatalf("dev_scopes keep: %+v err=%v", kept, err)
	}
}

func TestNoticesMavenSBOMShippingRules(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "bom.cdx.json")
	const bom = `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[
		{"type":"library","group":"org.projectlombok","name":"lombok","version":"1.18.34","purl":"pkg:maven/org.projectlombok/lombok@1.18.34"},
		{"type":"library","group":"org.example","name":"runtime","version":"1","purl":"pkg:maven/org.example/runtime@1"}]}`
	if err := os.WriteFile(target, []byte(bom), 0600); err != nil {
		t.Fatal(err)
	}
	input, err := scanNoticesTargets(context.Background(), []string{target}, root, nil, nil, false)
	if err != nil || len(input) != 2 {
		t.Fatalf("scan: %+v %v", input, err)
	}
	const lombok = "pkg:maven/org.projectlombok/lombok"
	cfg := &repoconfig.RepoConfig{Dependencies: &repoconfig.DependenciesConfig{NotShipped: []string{lombok}}}
	kept, skipped, err := shippedComponents(input, cfg)
	if err != nil || len(kept) != 1 || kept[0].Purl != "pkg:maven/org.example/runtime@1" || len(skipped.notShipped) != 1 {
		t.Fatalf("SBOM exclusion: %+v %+v %v", kept, skipped, err)
	}
	cfg.Dependencies.Shipped = []string{lombok}
	kept, _, err = shippedComponents(input, cfg)
	if err != nil || len(kept) != 2 {
		t.Fatalf("explicit inclusion: %+v %v", kept, err)
	}
	cfg.Dependencies.Shipped = nil
	artifact := depinventory.Component{Purl: lombok + "@1.18.34", Name: "lombok", Version: "1.18.34", Ecosystem: "maven", Resolution: depinventory.ResolutionArtifact}
	kept, skipped, err = shippedComponents(append(input, artifact), cfg)
	if err != nil || len(kept) != 2 || len(skipped.notShipped) != 0 {
		t.Fatalf("artifact evidence: %+v %+v %v", kept, skipped, err)
	}
}

func TestNoticesIncludeCannotEscapeRepository(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	filename := filepath.Join(outside, "private.txt")
	if err := os.WriteFile(filename, []byte("must not be included"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filename, filepath.Join(root, "NOTICE.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := readIncluded(root, []string{"NOTICE.txt"}); err == nil {
		t.Fatal("include followed a symlink outside the repository")
	}
}

func resetNoticesFlags(t *testing.T) {
	t.Helper()
	write, check, format, config, cache, draft := noticesWrite, noticesCheck, noticesFormat, noticesConfigPath, noticesGoModCache, noticesDraft
	product, dist, force, preview := noticesProduct, noticesDistribution, noticesForce, noticesAllowContaminatedPreview
	t.Cleanup(func() {
		noticesWrite, noticesCheck, noticesFormat, noticesConfigPath, noticesGoModCache, noticesDraft = write, check, format, config, cache, draft
		noticesProduct, noticesDistribution, noticesForce, noticesAllowContaminatedPreview = product, dist, force, preview
	})
	noticesWrite, noticesCheck, noticesFormat, noticesConfigPath, noticesGoModCache = "", "", "", "", ""
	noticesProduct, noticesDistribution = "", ""
	noticesDraft, noticesForce, noticesAllowContaminatedPreview = false, false, false
}

func TestNoticesCLIWriteCheckAndDraft(t *testing.T) {
	resetNoticesFlags(t)
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"name":"fixture","version":"1.0.0"}`)
	write("package-lock.json", `{"name":"fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0"},"node_modules/absent":{"version":"1.2.3"}}}`)
	write(".hibou.yaml", "version: 1\nnotices:\n  include: [MANUAL.txt]\n")
	write("MANUAL.txt", "Fixture manual attribution")
	output := filepath.Join(root, "NOTICES.md")
	noticesWrite = output
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 1)
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("incomplete document written: %v", err)
	}
	noticesDraft = true
	if err := runDepsNotices(context.Background(), []string{root}); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(first), "DRAFT") || !strings.Contains(string(first), "absent") || !strings.Contains(string(first), "Fixture manual attribution") {
		t.Fatalf("output omitted a gap or target-relative include: %s", first)
	}
	noticesWrite, noticesCheck = "", output
	if err := runDepsNotices(context.Background(), []string{root}); err != nil {
		t.Fatal(err)
	}
	noticesDraft = false
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 1)
	noticesWrite, noticesCheck = output, ""
	write("NOTICES.md", "previous complete release")
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 1)
	if got, err := os.ReadFile(output); err != nil || string(got) != "previous complete release" {
		t.Fatalf("default write replaced existing document: %v", err)
	}
	noticesWrite, noticesCheck = "", output
	noticesDraft = true
	write("NOTICES.md", "out of date")
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 1)
	noticesWrite = output
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 2)
	noticesWrite, noticesCheck, noticesFormat = "", "", "pdf"
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 2)
}

func assertExitCode(t *testing.T, err error, code int) {
	t.Helper()
	var exit exitError
	if !errors.As(err, &exit) || exit.code != code {
		t.Fatalf("error=%v, want exit %d", err, code)
	}
}

func TestNoticesDirectoryInventoryDoesNotReadInstalledManifests(t *testing.T) {
	root := t.TempDir()
	module := filepath.Join(root, "node_modules", "installed-only")
	if err := os.MkdirAll(module, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(module, "package.json"), []byte(`{"name":"installed-only","version":"1.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	components, err := scanNoticesTargets(context.Background(), []string{root}, root, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range components {
		if c.Name == "installed-only" {
			t.Fatal("installed package without lockfile scope leaked into source inventory")
		}
	}
}

func TestNoticesUnresolvedShippedIdentityIsAnError(t *testing.T) {
	_, _, err := shippedComponents([]depinventory.Component{{
		Name: "fixture", Ecosystem: "npm", Constraint: "^1", Path: "package.json",
	}}, &repoconfig.RepoConfig{})
	if err == nil || !strings.Contains(err.Error(), "unresolved shipped component") {
		t.Fatalf("unresolved component silently omitted: %v", err)
	}
}

func TestNoticesRejectsUnidentifiedAndIncompleteTargets(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "unidentified.dat")
	if err := os.WriteFile(target, []byte("not an inventory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := scanNoticesTargets(context.Background(), []string{target}, root, nil, nil, false); err == nil || !strings.Contains(err.Error(), "unidentified") {
		t.Fatalf("unidentified file accepted as complete: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"name":"fixture","version":"1.0","dependencies":{"fixture-dependency":"^1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := scanNoticesTargets(context.Background(), []string{root}, root, nil, nil, false); err == nil || !strings.Contains(err.Error(), "incomplete inventory") {
		t.Fatalf("manifest-only inventory accepted as complete: %v", err)
	}
}

func TestNoticesCLIExplicitSBOMAndTextOutput(t *testing.T) {
	resetNoticesFlags(t)
	root := t.TempDir()
	target := filepath.Join(root, "fixture.cdx.json")
	if err := os.WriteFile(target, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"fixture-api","version":"1.2.3","purl":"pkg:npm/fixture-api@1.2.3"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	noticesConfigPath = filepath.Join(root, ".hibou.yaml")
	if err := os.WriteFile(noticesConfigPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noticesDraft = true
	noticesWrite = filepath.Join(root, "NOTICES.txt")
	if err := runDepsNotices(context.Background(), []string{target}); err != nil {
		t.Fatal(err)
	}
	rendered, err := os.ReadFile(noticesWrite)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rendered), "DRAFT") || !strings.HasPrefix(string(rendered), "THIRD-PARTY NOTICES\n") || !strings.Contains(string(rendered), "pkg:npm/fixture-api@1.2.3") {
		t.Fatalf("SBOM text output=%s", rendered)
	}
	noticesCheck, noticesWrite = noticesWrite, ""
	if err := runDepsNotices(context.Background(), []string{target}); err != nil {
		t.Fatal(err)
	}
}

func TestNoticesCLIFailClosedAntiContaminationAndProducts(t *testing.T) {
	resetNoticesFlags(t)
	root := t.TempDir()
	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Refuse writing inside .git (including uppercase variants and symlinks).
	noticesWrite = filepath.Join(root, ".git", "THIRD_PARTY_NOTICES.md")
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 2)
	noticesWrite = filepath.Join(root, ".GIT", "THIRD_PARTY_NOTICES.md")
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 2)
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	symGit := filepath.Join(root, "git-link")
	if err := os.Symlink(filepath.Join(root, ".git"), symGit); err == nil {
		noticesWrite = filepath.Join(symGit, "hooks", "pre-push")
		assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 2)
	}
	noticesWrite = ""

	mitBytes, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	gplBytes, err := assets.ReadLicenseFile("License/GPL-2.0/a.txt")
	if err != nil {
		t.Fatal(err)
	}

	// Multi-product repo: agent has GPL-2.0 dep in cmd/agent, cloud has MIT dep in cmd/server.
	writeFile("cmd/agent/package.json", `{"name":"agent","version":"1.0.0","dependencies":{"gpl-dep":"1.0.0"}}`)
	writeFile("cmd/agent/package-lock.json", `{"name":"agent","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"agent","version":"1.0.0"},"node_modules/gpl-dep":{"version":"1.0.0","license":"GPL-2.0"}}}`)
	writeFile("cmd/agent/node_modules/gpl-dep/package.json", `{"name":"gpl-dep","version":"1.0.0","license":"GPL-2.0"}`)
	writeFile("cmd/agent/node_modules/gpl-dep/LICENSE", "Copyright (c) 2025 GPL Author\n\n"+string(gplBytes))

	writeFile("cmd/server/package.json", `{"name":"server","version":"1.0.0","dependencies":{"mit-dep":"1.0.0"}}`)
	writeFile("cmd/server/package-lock.json", `{"name":"server","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"server","version":"1.0.0"},"node_modules/mit-dep":{"version":"1.0.0","license":"MIT"}}}`)
	writeFile("cmd/server/node_modules/mit-dep/package.json", `{"name":"mit-dep","version":"1.0.0","license":"MIT"}`)
	writeFile("cmd/server/node_modules/mit-dep/LICENSE", "Copyright (c) 2025 MIT Author\n\n"+string(mitBytes))

	writeFile(".hibou.yaml", `version: 1
products:
  - id: agent
    tags: "agent/v*"
    distribution: proprietary-distributed
    paths: ["cmd/agent/**"]
  - id: cloud
    tags: "cloud/v*"
    distribution: proprietary-network
    paths: ["cmd/server/**"]
  - id: tools
    tags: "tools/v*"
    distribution: internal
    paths: ["tools/**"]
`)

	// Multiple products without --product exits 2.
	outAgent := filepath.Join(root, "cmd/agent/THIRD_PARTY_NOTICES.md")
	noticesWrite = outAgent
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 2)

	// Contaminated agent fails closed even with --draft and writes zero bytes.
	noticesProduct = "agent"
	noticesDraft = true
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 1)
	if _, err := os.Stat(outAgent); !os.IsNotExist(err) {
		t.Fatalf("contaminated write created %s", outAgent)
	}
	noticesDraft = false

	// --allow-contaminated-preview refuses --write and still fails --check.
	noticesAllowContaminatedPreview = true
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 1)
	noticesWrite, noticesCheck = "", outAgent
	assertExitCode(t, runDepsNotices(context.Background(), []string{root}), 1)
	noticesCheck = ""
	if err := runDepsNotices(context.Background(), []string{root}); err != nil {
		t.Fatalf("stdout --allow-contaminated-preview failed: %v", err)
	}
	noticesAllowContaminatedPreview = false

	// Cloud product scopes to cmd/server/** only and writes cleanly.
	outCloud := filepath.Join(root, "cmd/server/THIRD_PARTY_NOTICES.md")
	noticesProduct = "cloud"
	noticesWrite = outCloud
	if err := runDepsNotices(context.Background(), []string{root}); err != nil {
		t.Fatalf("cloud product write failed: %v", err)
	}
	cloudBytes, err := os.ReadFile(outCloud)
	if err != nil || !strings.Contains(string(cloudBytes), "mit-dep") || strings.Contains(string(cloudBytes), "gpl-dep") {
		t.Fatalf("cloud product notices scoping error: %v\n%s", err, cloudBytes)
	}

	// Internal product exits 0 and writes nothing without --force.
	outTools := filepath.Join(root, "tools/THIRD_PARTY_NOTICES.md")
	noticesProduct = "tools"
	noticesWrite = outTools
	if err := runDepsNotices(context.Background(), []string{root}); err != nil {
		t.Fatalf("internal product failed: %v", err)
	}
	if _, err := os.Stat(outTools); !os.IsNotExist(err) {
		t.Fatalf("internal product wrote file without --force: %v", err)
	}

	// LicenseRef-Commercial clears agent contamination.
	writeFile(".hibou.yaml", `version: 1
products:
  - id: agent
    tags: "agent/v*"
    distribution: proprietary-distributed
    paths: ["cmd/agent/**"]
licenses:
  overrides:
    - purl: "pkg:npm/gpl-dep@1.0.0"
      license: "LicenseRef-Commercial"
      copyright: "Copyright (c) 2026 Commercial Vendor"
      reason: "Signed commercial agreement #99"
`)
	noticesProduct = "agent"
	noticesWrite = outAgent
	if err := runDepsNotices(context.Background(), []string{root}); err != nil {
		t.Fatalf("commercial override failed: %v", err)
	}
	agentBytes, err := os.ReadFile(outAgent)
	if err != nil || !strings.Contains(string(agentBytes), "LicenseRef-Commercial") || strings.Contains(string(agentBytes), "GNU GENERAL PUBLIC LICENSE") {
		t.Fatalf("commercial override output unexpected: %v\n%s", err, agentBytes)
	}

	// Explicit SBOM deliverable target outside product.Paths must still keep its components and enforce profile.
	writeFile(".hibou.yaml", `version: 1
products:
  - id: agent
    tags: "agent/v*"
    distribution: proprietary-distributed
    paths: ["cmd/agent/**"]
`)
	sbomFile := filepath.Join(root, "dist", "agent.cdx.json")
	writeFile("dist/agent.cdx.json", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"sbom-gpl","version":"1.0.0","purl":"pkg:npm/sbom-gpl@1.0.0","licenses":[{"license":{"id":"GPL-3.0-only"}}]}]}`)
	noticesProduct = "agent"
	noticesWrite = outAgent
	noticesConfigPath = filepath.Join(root, ".hibou.yaml")
	defer func() { noticesConfigPath = "" }()
	assertExitCode(t, runDepsNotices(context.Background(), []string{sbomFile}), 1)
}

func TestNoticesBuildAllowContaminatedPreviewWithGaps(t *testing.T) {
	// Direct regression check for --allow-contaminated-preview without --draft when gaps also exist.
	gplBytes, err := assets.ReadLicenseFile("License/GPL-2.0/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	writeFile := func(dir, rel, content string) string {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return full
	}
	root := t.TempDir()
	writeFile(root, "package.json", `{"name":"app","version":"1.0.0","dependencies":{"gpl-dep":"1.0.0","gap-dep":"1.0.0"}}`)
	writeFile(root, "package-lock.json", `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/gpl-dep":{"version":"1.0.0","license":"GPL-2.0"},"node_modules/gap-dep":{"version":"1.0.0","license":"MIT"}}}`)
	writeFile(root, "node_modules/gpl-dep/package.json", `{"name":"gpl-dep","version":"1.0.0","license":"GPL-2.0"}`)
	writeFile(root, "node_modules/gpl-dep/LICENSE", "Copyright (c) 2025 GPL Author\n\n"+string(gplBytes))
	writeFile(root, ".hibou.yaml", "version: 1\ndistribution: proprietary-distributed\n")

	prevWrite, prevCheck, prevDraft, prevAllow, prevProduct, prevCfg := noticesWrite, noticesCheck, noticesDraft, noticesAllowContaminatedPreview, noticesProduct, noticesConfigPath
	defer func() {
		noticesWrite, noticesCheck, noticesDraft, noticesAllowContaminatedPreview, noticesProduct, noticesConfigPath = prevWrite, prevCheck, prevDraft, prevAllow, prevProduct, prevCfg
	}()
	noticesWrite, noticesCheck, noticesDraft, noticesAllowContaminatedPreview, noticesProduct, noticesConfigPath = "", "", false, true, "", ""

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := runDepsNotices(context.Background(), []string{root})
	_ = w.Close()
	os.Stdout = origStdout

	buf := make([]byte, 32768)
	n, _ := r.Read(buf)
	_ = r.Close()
	out := string(buf[:n])
	if runErr != nil {
		t.Fatalf("unexpected error: %v", runErr)
	}
	if !strings.Contains(out, "DO NOT DISTRIBUTE: UNRESOLVED LICENSE CONTAMINATION") {
		t.Fatalf("expected forensic preview output with gaps present, got:\n%s", out)
	}
}

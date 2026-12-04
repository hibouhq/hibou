package lsp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"deps.dev/util/resolve"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/remediation"
)

func TestRemediationApplySessionAndBufferGuards(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "package.json")
	if err := os.WriteFile(file, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Server{workspaces: map[string]*workspace{}, docs: map[string]*document{}}
	s.workspaces[root] = newWorkspace(s, root)
	for _, invalid := range []remediationApplyParams{{}, {Root: t.TempDir()}} {
		if _, err := s.remediationApply(t.Context(), invalid); err == nil {
			t.Fatal("missing or unregistered root accepted")
		}
	}
	s.docs[pathToURI(file)] = &document{path: file, text: "unsaved change"}
	p := remediationApplyParams{Root: root, Artifact: remediation.Artifact{Changes: []remediation.Change{{Path: "package.json"}}}}
	if _, err := s.remediationApply(t.Context(), p); err == nil || !strings.Contains(err.Error(), "unsaved") {
		t.Fatalf("unsaved buffer not rejected: %v", err)
	}
}

func TestRemediationApplyWholeBatchWithoutServer(t *testing.T) {
	root := t.TempDir()
	gitCmd(t, root, "init", "-q")
	before, after := "{}\n", "{\"fixed\":true}\n"
	for _, name := range []string{"package.json", "package-lock.json"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(before), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitCmd(t, root, "add", ".")
	gitCmd(t, root, "commit", "-q", "-m", "baseline")
	sha := gitCmd(t, root, "rev-parse", "HEAD")
	for _, name := range []string{"package.json", "package-lock.json"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(after), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	patch := []byte(gitCmd(t, root, "diff", "--no-ext-diff", "--no-textconv") + "\n")
	var changes []remediation.Change
	for _, name := range []string{"package.json", "package-lock.json"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(before), 0o644); err != nil {
			t.Fatal(err)
		}
		changes = append(changes, remediation.Change{
			Path:   name,
			Before: fmt.Sprintf("%x", sha256.Sum256([]byte(before))),
			After:  fmt.Sprintf("%x", sha256.Sum256([]byte(after))),
		})
	}
	a := remediation.Artifact{
		BaseSHA: sha, Patch: patch, SHA256: fmt.Sprintf("%x", sha256.Sum256(patch)), Changes: changes,
		Units:        []remediation.UnitResult{{ID: "root"}},
		Verification: []remediation.Verification{{DependencyFilesConsistent: true, SelectedVulnsAddressed: true, NoIntroducedVulns: true}},
	}
	s := &Server{workspaces: map[string]*workspace{}, docs: map[string]*document{}}
	s.workspaces[root] = newWorkspace(s, root)
	p := remediationApplyParams{Root: root, Artifact: a}
	result, err := s.remediationApply(t.Context(), p)
	if err != nil || result.AlreadyApplied {
		t.Fatalf("batch apply: %v %v", result, err)
	}
	for _, change := range changes {
		data, err := os.ReadFile(filepath.Join(root, change.Path))
		if err != nil || string(data) != after {
			t.Fatalf("batch output %s: %s %v", change.Path, data, err)
		}
	}
	result, err = s.remediationApply(t.Context(), p)
	if err != nil || !result.AlreadyApplied {
		t.Fatalf("batch retry: %v %v", result, err)
	}
}

func TestLocalRemediationPrepareGenerateApplyAndMajorConsent(t *testing.T) {
	root := t.TempDir()
	gitCmd(t, root, "init", "-q")
	manifest := `{"name":"app","version":"1.0.0","dependencies":{"fixture-dependency":"1.0.0"}}` + "\n"
	lock := `{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"fixture-dependency":"1.0.0"}},"node_modules/fixture-dependency":{"version":"1.0.0","resolved":"https://registry.npmjs.org/fixture-dependency/-/fixture.tgz","integrity":"sha512-` + base64.StdEncoding.EncodeToString(make([]byte, 64)) + `"}}}` + "\n"
	for name, data := range map[string]string{"package.json": manifest, "package-lock.json": lock} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitCmd(t, root, "add", ".")
	gitCmd(t, root, "commit", "-q", "-m", "baseline")
	afterLock := strings.ReplaceAll(lock, `"fixture-dependency":"1.0.0"`, `"fixture-dependency":"~1.0.1"`)
	afterLock = strings.ReplaceAll(afterLock, `"version":"1.0.0","resolved"`, `"version":"1.0.1","resolved"`)
	bin := filepath.Join(t.TempDir(), "npm")
	script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo fixture-1; exit 0; fi\n" +
		"if [ \"$1\" = ci ]; then exit 0; fi\nif [ \"$1\" = update ]; then\ncat > package-lock.json <<'LOCK'\n" + afterLock + "LOCK\nexit 0\nfi\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/orgs/github/acme/advisories/match" || r.Header.Get("Authorization") != "Bearer hb-test" {
			t.Errorf("unexpected API request: %s", r.URL.Path)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		var purls []string
		if err := json.Unmarshal(body["purls"], &purls); err != nil {
			t.Error(err)
			return
		}
		var matches []map[string]any
		for _, p := range purls {
			advisories := []map[string]any{}
			if strings.HasSuffix(p, "@1.0.0") {
				advisories = append(advisories, map[string]any{
					"canonical_id":    "TEST-1",
					"affected_ranges": []map[string]string{{"ecosystem": "npm", "package": "fixture-dependency", "introduced": "0", "fixed": "1.0.1"}},
				})
			}
			matches = append(matches, map[string]any{"purl": p, "supported": true, "private_namespace": false, "decision": "allow", "advisories": advisories})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"matches": matches}})
	}))
	defer api.Close()

	s := &Server{server: api.URL, token: "hb-test", workspaces: map[string]*workspace{}, docs: map[string]*document{}}
	ws := newWorkspace(s, root)
	ws.repo = &repoRef{Provider: "github", Org: "acme", Repo: "app"}
	s.workspaces[root] = ws
	s.remediationToolInspector = func(context.Context) (remediation.Tool, error) {
		return remediation.Tool{Path: bin, VersionOutput: "fixture-1", PATH: os.Getenv("PATH")}, nil
	}
	client := resolve.NewLocalClient()
	key := resolve.PackageKey{System: resolve.NPM, Name: "fixture-dependency"}
	for _, version := range []string{"1.0.0", "1.0.1"} {
		client.AddVersion(resolve.Version{VersionKey: resolve.VersionKey{PackageKey: key, VersionType: resolve.Concrete, Version: version}}, nil)
	}
	s.remediationBackendFactory = func(tool remediation.Tool, match remediation.MatchPackages) remediation.NPMBackend {
		return remediation.NPMBackend{Tool: tool, Match: match, ResolverFactory: func(string) (resolve.Client, error) { return client, nil }}
	}

	if _, err := s.remediationPrepare(t.Context(), remediationPrepareParams{Root: root}); err == nil {
		t.Fatal("missing local consent accepted")
	}
	// Duplicate manifest names are deduplicated instead of failing preparation.
	prepared, err := s.remediationPrepare(t.Context(), remediationPrepareParams{
		Root: root, ConsentLocal: true, UpgradeLevel: "patch", Manifests: []string{"package.json", "./package.json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.Units) != 1 || len(prepared.Unavailable) != 0 {
		t.Fatalf("unexpected preparation: %+v", prepared)
	}

	// Unit-level major upgrade requires explicit AllowMajor even when p.UpgradeLevel is omitted.
	s.remediationMu.Lock()
	s.remediationDrafts[prepared.ID].prepared.Units[0].UpgradeLevel = "major"
	s.remediationMu.Unlock()
	if _, err := s.remediationGenerate(t.Context(), remediationGenerateParams{
		Root: root, ID: prepared.ID, UnitIDs: []string{prepared.Units[0].ID},
	}); err == nil {
		t.Fatal("per-unit major upgrade ran without AllowMajor consent")
	}
	s.remediationMu.Lock()
	s.remediationDrafts[prepared.ID].prepared.Units[0].UpgradeLevel = "patch"
	s.remediationMu.Unlock()

	request := remediationGenerateParams{Root: root, ID: prepared.ID, UnitIDs: []string{prepared.Units[0].ID}}
	artifact, err := s.remediationGenerate(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "package-lock.json"))
	if err != nil || string(data) != lock {
		t.Fatal("generation changed the working tree")
	}
	again, err := s.remediationGenerate(t.Context(), request)
	if err != nil || again.SHA256 != artifact.SHA256 {
		t.Fatal("generation retry changed its artifact")
	}
	bad := request
	bad.UnitIDs = []string{"other"}
	if _, err := s.remediationGenerate(t.Context(), bad); err == nil {
		t.Fatal("generation selection mutated after review")
	}
	if _, err := s.remediationApply(t.Context(), remediationApplyParams{Root: root, Artifact: *artifact}); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(filepath.Join(root, "package-lock.json"))
	if err != nil || !strings.Contains(string(data), `"version":"1.0.1"`) {
		t.Fatalf("lockfile not applied: %s %v", data, err)
	}
}

func TestIDEManagedRegenerationPublishAndCancel(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(strconv.FormatBool(corrupt), func(t *testing.T) {
			root := t.TempDir()
			gitCmd(t, root, "init", "-q")
			if err := os.WriteFile(filepath.Join(root, "package.json"), []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			gitCmd(t, root, "add", ".")
			gitCmd(t, root, "commit", "-q", "-m", "base")
			base := gitCmd(t, root, "rev-parse", "HEAD")
			jobID := uuid.NewString()
			patch := []byte("reviewed managed diff\n")
			hash := fmt.Sprintf("%x", sha256.Sum256(patch))
			artifact := remediation.Artifact{
				BaseSHA: base, SHA256: hash, Changes: []remediation.Change{{Path: "package.json"}},
				Units:        []remediation.UnitResult{{ID: "."}},
				Verification: []remediation.Verification{{DependencyFilesConsistent: true, SelectedVulnsAddressed: true, NoIntroducedVulns: true}},
			}
			job := func(state string, revision int) map[string]any {
				result := map[string]any{"modules": []map[string]any{{"manifest": "package.json", "unit": map[string]any{"id": ".", "upgrade_level": "minor"}}}}
				if state == "ready" {
					result["artifact"] = artifact
				}
				return map[string]any{"id": jobID, "revision": revision, "state": state, "base_sha": base, "target_branch": "main", "result": result}
			}
			published, cancelled := false, false
			var sentLevel string
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer hb-test" {
					t.Error("missing authentication")
				}
				var response map[string]any
				switch {
				case strings.HasSuffix(r.URL.Path, "/capabilities"):
					response = map[string]any{"can_generate": true, "publication_available": true}
				case strings.HasSuffix(r.URL.Path, "/prepare"):
					response = job("awaiting_selection", 1)
				case strings.HasSuffix(r.URL.Path, "/generate"):
					var body struct {
						Revision int `json:"revision"`
						Units    []struct {
							ID           string `json:"id"`
							UpgradeLevel string `json:"upgrade_level"`
						} `json:"units"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if body.Revision != 1 || len(body.Units) != 1 || body.Units[0].ID != "." {
						t.Errorf("wrong managed selection: %+v", body)
					}
					sentLevel = body.Units[0].UpgradeLevel
					response = job("ready", 2)
				case strings.HasSuffix(r.URL.Path, "/patch"):
					w.Header().Set("Content-Type", "text/x-diff")
					data := patch
					if corrupt {
						data = []byte("tampered diff")
					}
					_, _ = w.Write(data)
					return
				case strings.HasSuffix(r.URL.Path, "/publish"):
					published = true
					response = map[string]any{"number": 42, "html_url": "https://example.test/pr/42"}
				case strings.HasSuffix(r.URL.Path, "/cancel"):
					cancelled = true
					response = map[string]any{"state": "cancelled"}
				default:
					response = job("ready", 2)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": response})
			}))
			defer api.Close()

			s := &Server{server: api.URL, token: "hb-test", workspaces: map[string]*workspace{}, docs: map[string]*document{}}
			ws := newWorkspace(s, root)
			ws.repo = &repoRef{Provider: "github", Org: "acme", Repo: "app"}
			s.workspaces[root] = ws
			s.remediationDrafts = map[string]*localRemediationDraft{"local": {
				prepared:           remediationPrepared{ID: "local", Root: root, BaseSHA: base, ExpiresAt: time.Now().Add(time.Hour), Units: []remediation.Unit{{ID: ".", Vulns: []string{"TEST"}}}},
				artifact:           &artifact,
				generatedSelection: remediationGenerateParams{Root: root, ID: "local", UnitIDs: []string{"."}},
				generatedLevels:    map[string]string{".": "patch"},
			}}
			ready, err := s.remediationManagedGenerate(t.Context(), managedRemediationParams{Root: root, LocalID: "local", TargetBranch: "main", ConsentManaged: true})
			if corrupt {
				if err == nil || ready != nil || published || !cancelled {
					t.Fatalf("corrupted managed result accepted: %v %v", ready, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if sentLevel != "patch" {
				t.Fatalf("per-unit upgrade level lost: got %q want patch", sentLevel)
			}
			if published || ready.Artifact.SHA256 != hash || strings.Count(ready.ProposalBranch, "/") != 1 {
				t.Fatal("generation published or lost artifact identity")
			}
			// Normalized root (e.g. root + "/.") matches ready.root and publishes cleanly.
			pr, err := s.remediationManagedPublish(t.Context(), managedRemediationParams{Root: root + "/.", JobID: jobID, Revision: 2, SHA256: hash})
			if err != nil || !published || pr.Number != 42 {
				t.Fatalf("explicit publication with normalized root failed: %+v %v", pr, err)
			}
			// Explicit cancel RPC removes cached managed artifact and calls /cancel.
			if _, err := s.remediationManagedCancel(t.Context(), managedRemediationParams{Root: root, JobID: jobID}); err != nil || !cancelled {
				t.Fatalf("explicit cancel failed: %v cancelled=%v", err, cancelled)
			}
			s.remediationMu.Lock()
			_, stillCached := s.managedArtifacts[jobID]
			s.remediationMu.Unlock()
			if stillCached {
				t.Fatal("cancelled managed artifact remained cached")
			}
			var re *rpcError
			if _, err := s.remediationManagedCancel(t.Context(), managedRemediationParams{Root: root, JobID: "not-a-uuid"}); !errors.As(err, &re) || re.Code != codeInvalidParams {
				t.Fatalf("expected invalid params rpcError for bad job_id, got %v", err)
			}
		})
	}
}

func TestRemediationPrepareDiscoversMavenAndPythonWithoutNPM(t *testing.T) {
	root := t.TempDir()
	gitCmd(t, root, "init", "-q")
	pom := `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>api</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.15.2</version>
    </dependency>
  </dependencies>
</project>
`
	reqs := "urllib3==2.0.6\n"
	if err := os.MkdirAll(filepath.Join(root, "api"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "worker"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "api", "pom.xml"), []byte(pom), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "worker", "requirements.txt"), []byte(reqs), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, root, "add", ".")
	gitCmd(t, root, "commit", "-q", "-m", "baseline")

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/orgs/forgejo/devtools/advisories/match" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			PURLs []string `json:"purls"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		matches := make([]map[string]any, 0, len(req.PURLs))
		for _, p := range req.PURLs {
			advs := []map[string]any{}
			switch p {
			case "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2":
				advs = append(advs, map[string]any{
					"canonical_id":    "GHSA-maven-demo",
					"affected_ranges": []map[string]string{{"ecosystem": "Maven", "package": "com.fasterxml.jackson.core:jackson-databind", "introduced": "2.15.0", "fixed": "2.15.3"}},
				})
			case "pkg:pypi/urllib3@2.0.6":
				advs = append(advs, map[string]any{
					"canonical_id":    "GHSA-pypi-demo",
					"affected_ranges": []map[string]string{{"ecosystem": "PyPI", "package": "urllib3", "introduced": "2.0.0", "fixed": "2.0.7"}},
				})
			}
			matches = append(matches, map[string]any{"purl": p, "supported": true, "private_namespace": false, "decision": "allow", "advisories": advs})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"matches": matches}})
	}))
	defer api.Close()

	s := &Server{server: api.URL, token: "hb-test", workspaces: map[string]*workspace{}, docs: map[string]*document{}}
	ws := newWorkspace(s, root)
	ws.repo = &repoRef{Provider: "forgejo", Org: "devtools", Repo: "remediation-demo"}
	s.workspaces[root] = ws
	s.remediationToolInspector = func(context.Context) (remediation.Tool, error) {
		t.Fatal("npm inspector should not be called when no package.json exists")
		return remediation.Tool{}, nil
	}

	prepared, err := s.remediationPrepare(t.Context(), remediationPrepareParams{
		Root:         root,
		ConsentLocal: true,
		UpgradeLevel: "minor",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.Units) != 2 || len(prepared.Unavailable) != 0 {
		t.Fatalf("expected 2 prepared units (maven + python) and 0 unavailable, got units=%d unavailable=%+v", len(prepared.Units), prepared.Unavailable)
	}
	managers := map[string]bool{}
	for _, u := range prepared.Units {
		managers[u.Manager] = true
	}
	if !managers["maven"] || !managers["python"] {
		t.Fatalf("expected maven and python units, got %+v", prepared.Units)
	}
}

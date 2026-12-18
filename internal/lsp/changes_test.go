package lsp

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/changes"
)

func runGitTestCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestServerChanges_DelegatesToFouineAndEnrichesWithServerState(t *testing.T) {
	t.Parallel()

	s, ws, _ := newMockFouineBridge(t, func(ctx context.Context, method string, params json.RawMessage) (any, error) {
		if method != "fouine/changes" {
			return nil, nil
		}
		var req changes.ChangesParams
		_ = json.Unmarshal(params, &req)
		if req.DefaultBranch != "main" {
			t.Errorf("expected defaultBranch main forwarded, got %q", req.DefaultBranch)
		}
		return changes.ChangesResult{
			Root:         req.Root,
			Scope:        "uncommitted",
			BaseRef:      "HEAD",
			ChangedFiles: 1,
			Domains: []changes.DomainSummary{
				{Domain: "code", State: "added", Added: 2},
				{Domain: "iac", State: "clean"},
				{Domain: "secrets", State: "clean"},
				{Domain: "dependencies", State: "not_evaluated"},
				{Domain: "licenses", State: "not_evaluated"},
			},
			Added: []changes.ChangeFinding{
				{
					Fingerprint:  "mb-accepted",
					MatchBasedID: "mb-accepted",
					Title:        "Accepted SQLi",
					Severity:     "high",
					Category:     "sast",
					Origin:       "local",
					RuleID:       "H-GO-002",
					Path:         "app.go",
					Range:        changes.LspRange{Start: changes.LspPosition{Line: 3}},
					Delta:        "added",
					Confidence:   "verified_local",
					Blocking:     true,
				},
				{
					Fingerprint:  "mb-open",
					MatchBasedID: "mb-open",
					Title:        "New XSS",
					Severity:     "medium",
					Category:     "sast",
					Origin:       "local",
					RuleID:       "H-GO-009",
					Path:         "app.go",
					Range:        changes.LspRange{Start: changes.LspPosition{Line: 8}},
					Delta:        "added",
					Confidence:   "verified_local",
				},
			},
			Fixed:      []changes.ChangeFinding{},
			Unverified: []changes.ChangeFinding{},
		}, nil
	})

	repoDir := t.TempDir()
	runGitTestCmd(t, repoDir, "init", "-b", "main")
	runGitTestCmd(t, repoDir, "config", "user.email", "test@hibou.local")
	runGitTestCmd(t, repoDir, "config", "user.name", "Hibou Test")

	if err := os.WriteFile(filepath.Join(repoDir, "app.go"), []byte("package main\nfunc a() {}\nfunc b() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTestCmd(t, repoDir, "add", "app.go")
	runGitTestCmd(t, repoDir, "commit", "-m", "snap")
	snapSHA := runGitTestCmd(t, repoDir, "rev-parse", "HEAD")

	// Commit 2 modifies line 2 (`func a()`) between snap and HEAD.
	if err := os.WriteFile(filepath.Join(repoDir, "app.go"), []byte("package main\nfunc a() { _ = 1 }\nfunc b() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTestCmd(t, repoDir, "add", "app.go")
	runGitTestCmd(t, repoDir, "commit", "-m", "head")
	headSHA := runGitTestCmd(t, repoDir, "rev-parse", "HEAD")

	// Working tree modifies line 3 (`func b()`) only (line 2 unchanged since HEAD).
	if err := os.WriteFile(filepath.Join(repoDir, "app.go"), []byte("package main\nfunc a() { _ = 1 }\nfunc b() { _ = 2 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	delete(s.workspaces, ws.root)
	ws.root = repoDir
	ws.git = git{root: repoDir}
	ws.state = stateReady
	ws.lastHead = headSHA
	ws.repo = &repoRef{Provider: "github", Org: "acme", Repo: "app"}
	ws.repoInfo = apiRepo{DefaultBranch: "main"}
	ws.snapshot = &pickedSnapshot{ID: "snap-1", Commit: snapSHA, Ref: "main"}
	ws.scanned = map[string]*scannedFile{}
	ws.findings = []apiFinding{
		{
			Fingerprint:            "srv-accepted",
			Type:                   "sast",
			Severity:               "high",
			Status:                 "detected",
			PrimaryIdentifierKind:  "rule",
			PrimaryIdentifierValue: "H-GO-002",
			ScannerName:            "fouine",
			FilePath:               "app.go",
			StartLine:              4,
			EndLine:                4,
			Acceptance: &struct {
				ReasonKind string     `json:"reason_kind"`
				Reason     string     `json:"reason"`
				ExpiresAt  *time.Time `json:"expires_at"`
			}{ReasonKind: "risk_accepted"},
		},
		{
			// Edited only in snap..HEAD (not HEAD..target) -> must NOT trigger uncommitted unverified churn.
			Fingerprint:            "semgrep-old-commit",
			Type:                   "sast",
			Title:                  "Semgrep finding on line 2",
			Severity:               "medium",
			Status:                 "detected",
			PrimaryIdentifierKind:  "rule",
			PrimaryIdentifierValue: "semgrep.old",
			ScannerName:            "semgrep",
			FilePath:               "app.go",
			StartLine:              2,
			EndLine:                2,
		},
		{
			// Edited in HEAD..workingTree -> MUST appear in unverified (ADR-034).
			Fingerprint:            "semgrep-wt-edit",
			Type:                   "sast",
			Title:                  "Semgrep finding on line 3",
			Severity:               "high",
			Status:                 "detected",
			PrimaryIdentifierKind:  "rule",
			PrimaryIdentifierValue: "semgrep.edited",
			ScannerName:            "semgrep",
			FilePath:               "app.go",
			StartLine:              3,
			EndLine:                3,
		},
	}
	s.workspaces[repoDir] = ws
	s.server = "https://hibou.example"

	res, err := s.changes(context.Background(), changes.ChangesParams{Scope: "uncommitted"})
	if err != nil {
		t.Fatalf("changes returned error: %v", err)
	}
	if len(res.Added) != 1 || res.Added[0].RuleID != "H-GO-009" {
		t.Fatalf("expected H-GO-002 masked by acceptance and H-GO-009 kept, got %+v", res.Added)
	}
	if len(res.Unverified) != 1 || res.Unverified[0].Fingerprint != "semgrep-wt-edit" {
		t.Fatalf("expected only HEAD..workingTree edited semgrep-wt-edit in unverified, got %+v", res.Unverified)
	}
}

func TestServerChanges_StagedScopeIgnoresUnstagedWorktreeEditsAndRejectsTraversal(t *testing.T) {
	t.Parallel()

	s, ws, _ := newMockFouineBridge(t, func(ctx context.Context, method string, params json.RawMessage) (any, error) {
		if method != "fouine/changes" {
			return nil, nil
		}
		var req changes.ChangesParams
		_ = json.Unmarshal(params, &req)
		return changes.ChangesResult{
			Root:         req.Root,
			Scope:        "staged",
			BaseRef:      "HEAD",
			ChangedFiles: 1,
			Added:        []changes.ChangeFinding{},
			Fixed:        []changes.ChangeFinding{},
			Unverified:   []changes.ChangeFinding{},
		}, nil
	})

	repoDir := t.TempDir()
	runGitTestCmd(t, repoDir, "init", "-b", "main")
	runGitTestCmd(t, repoDir, "config", "user.email", "test@hibou.local")
	runGitTestCmd(t, repoDir, "config", "user.name", "Hibou Test")

	if err := os.WriteFile(filepath.Join(repoDir, "app.go"), []byte("package main\nfunc a() {}\nfunc b() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTestCmd(t, repoDir, "add", "app.go")
	runGitTestCmd(t, repoDir, "commit", "-m", "snap")
	snapSHA := runGitTestCmd(t, repoDir, "rev-parse", "HEAD")

	// Stage clean edit on line 2 (`func a()`) only; line 3 (`func b()`) is unchanged in index.
	if err := os.WriteFile(filepath.Join(repoDir, "app.go"), []byte("package main\nfunc a() { _ = 1 }\nfunc b() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTestCmd(t, repoDir, "add", "app.go")

	// Leave unstaged edit on line 3 (`func b()`), where a Semgrep finding sits.
	if err := os.WriteFile(filepath.Join(repoDir, "app.go"), []byte("package main\nfunc a() { _ = 1 }\nfunc b() { _ = 2 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	delete(s.workspaces, ws.root)
	ws.root = repoDir
	ws.git = git{root: repoDir}
	ws.state = stateReady
	ws.lastHead = snapSHA
	ws.repo = &repoRef{Provider: "github", Org: "acme", Repo: "app"}
	ws.repoInfo = apiRepo{DefaultBranch: "main"}
	ws.snapshot = &pickedSnapshot{ID: "snap-1", Commit: snapSHA, Ref: "main"}
	ws.scanned = map[string]*scannedFile{}
	ws.findings = []apiFinding{
		{
			Fingerprint:            "semgrep-unstaged-line",
			Type:                   "sast",
			Title:                  "Semgrep finding on line 3",
			Severity:               "high",
			Status:                 "detected",
			PrimaryIdentifierKind:  "rule",
			PrimaryIdentifierValue: "semgrep.b",
			ScannerName:            "semgrep",
			FilePath:               "app.go",
			StartLine:              3,
			EndLine:                3,
		},
		{
			Fingerprint:            "traversal-attempt",
			Type:                   "sast",
			Title:                  "Traversal path",
			Severity:               "high",
			Status:                 "detected",
			PrimaryIdentifierKind:  "rule",
			PrimaryIdentifierValue: "semgrep.trav",
			ScannerName:            "semgrep",
			FilePath:               "../../etc/passwd",
			StartLine:              1,
			EndLine:                1,
		},
	}
	s.workspaces[repoDir] = ws

	res, err := s.changes(context.Background(), changes.ChangesParams{Scope: "staged"})
	if err != nil {
		t.Fatalf("changes returned error: %v", err)
	}
	if len(res.Unverified) != 0 {
		t.Fatalf("expected unstaged line-3 edit & traversal path ignored in staged scope, got %+v", res.Unverified)
	}
}

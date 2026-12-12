package secretscan

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/apitoken"
)

func TestHibouTokenProviderScanRepoAndDiff(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Hibou Dev",
			"GIT_AUTHOR_EMAIL=dev@hibou.invalid",
			"GIT_COMMITTER_NAME=Hibou Dev",
			"GIT_COMMITTER_EMAIL=dev@hibou.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "initial")
	baseSHA := runGit("rev-parse", "HEAD")

	token, err := apitoken.Generate()
	if err != nil {
		t.Fatalf("apitoken.Generate: %v", err)
	}
	envPath := filepath.Join(dir, "config", "secret.env")
	if err := os.MkdirAll(filepath.Dir(envPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("# comment\nAPI_KEY="+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "config/secret.env")
	runGit("commit", "-m", "add token")
	headSHA := runGit("rev-parse", "HEAD")

	provider := NewHibouTokenProvider(zerolog.Nop())
	tempDir := t.TempDir()
	ctx := context.Background()

	repoFindings, err := provider.ScanRepo(ctx, ScanRepoOptions{
		RepoKey:     "hibou-token-repo-test",
		CloneURL:    "file://" + dir,
		Branch:      "main",
		TempDir:     tempDir,
		AllBranches: true,
	})
	if err != nil {
		t.Fatalf("ScanRepo() error = %v", err)
	}
	if len(repoFindings) != 1 {
		t.Fatalf("ScanRepo() len = %d, want 1", len(repoFindings))
	}
	f := repoFindings[0]
	if f.RuleID != "hibou-pat" || !f.Verified || f.Severity != "critical" ||
		f.FilePath != "config/secret.env" || f.StartLine != 2 ||
		f.CommitSHA != headSHA || f.AuthorEmail != "dev@hibou.invalid" {
		t.Fatalf("unexpected ScanRepo finding: %+v", f)
	}

	diffFindings, err := provider.ScanDiff(ctx, ScanDiffOptions{
		RepoKey:    "hibou-token-repo-test",
		CloneURL:   "file://" + dir,
		Branch:     "main",
		FromCommit: baseSHA,
		ToCommit:   headSHA,
		TempDir:    tempDir,
	})
	if err != nil {
		t.Fatalf("ScanDiff() error = %v", err)
	}
	if len(diffFindings) != 1 || diffFindings[0].Fingerprint != f.Fingerprint {
		t.Fatalf("ScanDiff() = %+v, want matching fingerprint %s", diffFindings, f.Fingerprint)
	}
}

// A branch deleted between enqueue and claim still has commits on the forge
// (after a squash merge no branch reaches them). The scan must fall back to
// the branch's last known commit, pin it against fetch --prune, and report
// ErrBranchNotFound only when that commit cannot be had — never git's
// "unknown revision", which the job loop retries until the attempts run out.
func TestHibouTokenProviderScanRepoDeletedBranch(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Hibou Dev",
			"GIT_AUTHOR_EMAIL=dev@hibou.invalid",
			"GIT_COMMITTER_NAME=Hibou Dev",
			"GIT_COMMITTER_EMAIL=dev@hibou.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commitFile := func(name, content, message string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", name)
		runGit("commit", "-m", message)
		return runGit("rev-parse", "HEAD")
	}

	runGit("init", "-b", "main")
	commitFile("README.md", "hello\n", "initial")

	provider := NewHibouTokenProvider(zerolog.Nop())
	tempDir := t.TempDir()
	ctx := context.Background()
	scan := func(branch, lastKnownCommit string) ([]SecretFinding, error) {
		return provider.ScanRepo(ctx, ScanRepoOptions{
			RepoKey:         "hibou-token-deleted-branch-test",
			CloneURL:        "file://" + dir,
			Branch:          branch,
			DefaultBranch:   "main",
			TempDir:         tempDir,
			LastKnownCommit: lastKnownCommit,
		})
	}

	// The mirror exists before the branch does, so the branch's commits can
	// only reach it through the by-commit fetch.
	if _, err := scan("main", ""); err != nil {
		t.Fatalf("ScanRepo(main) error = %v", err)
	}

	token, err := apitoken.Generate()
	if err != nil {
		t.Fatalf("apitoken.Generate: %v", err)
	}
	runGit("checkout", "-b", "feature/merged-and-deleted")
	leakSHA := commitFile("secret.env", "API_KEY="+token+"\n", "add token")
	// The secret is removed again before the branch goes away: only the
	// branch's history shows it, as with a squash merge.
	headSHA := commitFile("secret.env", "API_KEY=redacted\n", "remove token")
	runGit("checkout", "main")
	runGit("branch", "-D", "feature/merged-and-deleted")

	for _, branch := range []string{"feature/merged-and-deleted", "refs/heads/feature/merged-and-deleted"} {
		findings, err := scan(branch, headSHA)
		if err != nil {
			t.Fatalf("ScanRepo(%s, last known commit) error = %v", branch, err)
		}
		found := false
		for _, f := range findings {
			if f.CommitSHA == leakSHA && f.FilePath == "secret.env" {
				found = true
			}
		}
		if !found {
			t.Fatalf("ScanRepo(%s, last known commit) = %+v, want the token leaked in %s", branch, findings, leakSHA)
		}
	}

	// No commit recorded: nothing to fall back to.
	if _, err := scan("feature/merged-and-deleted", ""); !errors.Is(err, ErrBranchNotFound) {
		t.Fatalf("ScanRepo(deleted branch, no commit) error = %v, want ErrBranchNotFound", err)
	}
	// The remote no longer has the commit (garbage-collected).
	if _, err := scan("feature/never-fetched", strings.Repeat("ab", 20)); !errors.Is(err, ErrBranchNotFound) {
		t.Fatalf("ScanRepo(deleted branch, unknown commit) error = %v, want ErrBranchNotFound", err)
	}
	// A prefix of an existing branch name is not that branch.
	if _, err := scan("mai", ""); !errors.Is(err, ErrBranchNotFound) {
		t.Fatalf("ScanRepo(prefix of a branch) error = %v, want ErrBranchNotFound", err)
	}
	// An existing branch ignores the recorded commit and scans the ref.
	if _, err := scan("main", headSHA); err != nil {
		t.Fatalf("ScanRepo(main) error = %v", err)
	}
}

// Verifies incremental ScanDiff on a deleted branch (where objects must be
// fetched by SHA) and Scanner.RunIncrementalScanWithOptions's fallback when the
// diff base is unreachable: both DefaultBranch merge-base scoping and
// LastKnownCommit must be forwarded.
func TestScannerRunIncrementalScanDeletedBranchAndFallback(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Hibou Dev",
			"GIT_AUTHOR_EMAIL=dev@hibou.invalid",
			"GIT_COMMITTER_NAME=Hibou Dev",
			"GIT_COMMITTER_EMAIL=dev@hibou.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commitFile := func(name, content, message string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", name)
		runGit("commit", "-m", message)
		return runGit("rev-parse", "HEAD")
	}

	runGit("init", "-b", "main")
	commitFile("README.md", "hello\n", "initial")

	tempDir := t.TempDir()
	provider := NewHibouTokenProvider(zerolog.Nop())
	ctx := context.Background()

	// Seed mirror before the feature branch exists.
	if _, err := provider.ScanRepo(ctx, ScanRepoOptions{
		RepoKey:     "hibou-token-inc-deleted-branch",
		CloneURL:    "file://" + dir,
		Branch:      "main",
		TempDir:     tempDir,
		AllBranches: true,
	}); err != nil {
		t.Fatalf("baseline ScanRepo error = %v", err)
	}

	token, err := apitoken.Generate()
	if err != nil {
		t.Fatalf("apitoken.Generate: %v", err)
	}
	runGit("checkout", "-b", "feature/inc-deleted")
	fromSHA := commitFile("notes.txt", "step 1\n", "commit 1")
	toSHA := commitFile("leak.env", "TOKEN="+token+"\n", "commit 2")
	runGit("checkout", "main")
	runGit("branch", "-D", "feature/inc-deleted")

	// Incremental ScanDiff on a branch deleted after push must fetch from/to SHAs and find the leak.
	diffFindings, err := provider.ScanDiff(ctx, ScanDiffOptions{
		RepoKey:       "hibou-token-inc-deleted-branch",
		CloneURL:      "file://" + dir,
		Branch:        "feature/inc-deleted",
		DefaultBranch: "main",
		FromCommit:    fromSHA,
		ToCommit:      toSHA,
		TempDir:       tempDir,
	})
	if err != nil {
		t.Fatalf("ScanDiff(deleted branch) error = %v", err)
	}
	if len(diffFindings) != 1 || diffFindings[0].CommitSHA != toSHA {
		t.Fatalf("ScanDiff(deleted branch) = %+v, want 1 finding at %s", diffFindings, toSHA)
	}

	// Simulate unreachable fromCommit (force-push + branch delete): RunIncrementalScanWithOptions
	// must fall back to LastKnownCommit (toSHA) rather than failing without a commit.
	storeStub := &scannerStoreStub{}
	scanner := NewScanner([]SecretScanProvider{provider}, storeStub, &busStub{}, zerolog.Nop(), tempDir)
	created, err := scanner.RunIncrementalScanWithOptions(ctx, uuid.New(), uuid.New(), IncrementalScanOptions{
		CloneURL:      "file://" + dir,
		Branch:        "feature/inc-deleted",
		DefaultBranch: "main",
		FromCommit:    strings.Repeat("cd", 20),
		ToCommit:      toSHA,
	})
	if err != nil {
		t.Fatalf("RunIncrementalScanWithOptions(unreachable base, deleted branch) error = %v", err)
	}
	if created != 1 {
		t.Fatalf("created = %d, want 1", created)
	}
}

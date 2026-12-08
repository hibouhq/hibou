package secretscan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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

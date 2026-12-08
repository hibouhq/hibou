package secretscan

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

func initTestGitRepoWithSecret(t *testing.T, relPath, secretValue string) (repoURL, commitSHA string) {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Hibou Test",
			"GIT_AUTHOR_EMAIL=test@hibou.invalid",
			"GIT_COMMITTER_NAME=Hibou Test",
			"GIT_COMMITTER_EMAIL=test@hibou.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	fullPath := filepath.Join(dir, relPath)
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fullPath, []byte("TOKEN="+secretValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", relPath)
	runGit("commit", "-m", "add fixture")
	return "file://" + dir, runGit("rev-parse", "HEAD")
}

func installFakeKingfisher(t *testing.T, snippet string) *KingfisherProvider {
	t.Helper()
	binDir := t.TempDir()
	kfPath := filepath.Join(binDir, "kingfisher")
	script := `#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then
    shift
    out="$1"
  fi
  shift
done
cat >"$out" <<'EOF'
{
  "findings": [
    {
      "rule": {"id": "kingfisher.test.1", "name": "test-token", "description": "Test Token"},
      "finding": {"snippet": "` + snippet + `", "line": 1, "confidence": "high"}
    }
  ]
}
EOF
exit 200
`
	if err := os.WriteFile(kfPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	p, err := NewKingfisherProvider(zerolog.Nop(), KingfisherOptions{Jobs: 1})
	if err != nil {
		t.Fatalf("NewKingfisherProvider: %v", err)
	}
	return p
}

func TestExtractSecretAtCommit(t *testing.T) {
	const fixtureSecret = "hf_test_example_token_1234567890abcd"
	repoURL, commitSHA := initTestGitRepoWithSecret(t, "config/env.txt", fixtureSecret)
	kf := installFakeKingfisher(t, fixtureSecret)
	tempDir := t.TempDir()
	ctx := context.Background()

	got, err := kf.ExtractSecretAtCommit(ctx, ExtractSecretOptions{
		TempDir:    tempDir,
		RepoKey:    "repo-extract-test",
		CloneURL:   repoURL,
		CommitSHA:  commitSHA,
		FilePath:   "config/env.txt",
		RuleID:     "kingfisher.test.1",
		SecretHash: HashSecret(fixtureSecret),
	})
	if err != nil {
		t.Fatalf("ExtractSecretAtCommit() error = %v", err)
	}
	if got != fixtureSecret {
		t.Fatalf("ExtractSecretAtCommit() = %q, want %q", got, fixtureSecret)
	}

	_, err = kf.ExtractSecretAtCommit(ctx, ExtractSecretOptions{
		TempDir:    tempDir,
		RepoKey:    "repo-extract-test",
		CloneURL:   repoURL,
		CommitSHA:  commitSHA,
		FilePath:   "config/env.txt",
		RuleID:     "kingfisher.test.1",
		SecretHash: HashSecret("different-secret"),
	})
	if !errors.Is(err, ErrSecretNotFoundInBlob) {
		t.Fatalf("mismatched hash error = %v, want ErrSecretNotFoundInBlob", err)
	}

	_, err = kf.ExtractSecretAtCommit(ctx, ExtractSecretOptions{
		TempDir:    tempDir,
		RepoKey:    "repo-extract-test",
		CloneURL:   repoURL,
		CommitSHA:  commitSHA,
		FilePath:   "config/missing.txt",
		RuleID:     "kingfisher.test.1",
		SecretHash: HashSecret(fixtureSecret),
	})
	if err == nil {
		t.Fatal("expected error for missing path, got nil")
	}
}

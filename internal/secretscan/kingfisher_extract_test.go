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

// Verifies KingfisherProvider.ScanRepo passes a deleted branch's LastKnownCommit
// to `--branch` (verified resolvable inside the bare mirror via git cat-file)
// with merge-base `--since-commit`, and that ExtractSecretAtCommit on a cold
// replica fetches the leaked commit by SHA for on-demand validation.
func TestKingfisherProviderScanRepoAndExtractDeletedBranch(t *testing.T) {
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
	baseSHA := commitFile("README.md", "hello\n", "initial")

	const fixtureSecret = "hf_deleted_branch_secret_9876543210"
	binDir := t.TempDir()
	argsLog := filepath.Join(t.TempDir(), "kf-args.txt")
	kfPath := filepath.Join(binDir, "kingfisher")
	script := `#!/bin/sh
set -eu
out=""
branch=""
since=""
target=""
printf '%s\n' "$@" >>"` + argsLog + `"
while [ $# -gt 0 ]; do
  case "$1" in
    --output) shift; out="$1" ;;
    --branch) shift; branch="$1" ;;
    --since-commit) shift; since="$1" ;;
    *) target="$1" ;;
  esac
  shift
done
if [ -n "$branch" ]; then
  git -C "$target" cat-file -e "$branch^{commit}"
fi
if [ -n "$since" ]; then
  git -C "$target" cat-file -e "$since^{commit}"
fi
cat >"$out" <<'EOF'
{
  "findings": [
    {
      "rule": {"id": "kingfisher.test.1", "name": "test-token", "description": "Test Token"},
      "finding": {"snippet": "` + fixtureSecret + `", "line": 1, "confidence": "high"}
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
	kf, err := NewKingfisherProvider(zerolog.Nop(), KingfisherOptions{Jobs: 1})
	if err != nil {
		t.Fatalf("NewKingfisherProvider: %v", err)
	}

	scanTempDir := t.TempDir()
	ctx := context.Background()
	if _, err := kf.ScanRepo(ctx, ScanRepoOptions{
		RepoKey:     "kf-deleted-branch-repo",
		CloneURL:    "file://" + dir,
		Branch:      "main",
		TempDir:     scanTempDir,
		AllBranches: true,
	}); err != nil {
		t.Fatalf("baseline ScanRepo: %v", err)
	}

	runGit("checkout", "-b", "feature/kf-gone")
	leakSHA := commitFile("leak.txt", "TOKEN="+fixtureSecret+"\n", "add secret")
	headSHA := commitFile("leak.txt", "TOKEN=clean\n", "remove secret")
	runGit("checkout", "main")
	runGit("branch", "-D", "feature/kf-gone")

	_ = os.Remove(argsLog)
	findings, err := kf.ScanRepo(ctx, ScanRepoOptions{
		RepoKey:         "kf-deleted-branch-repo",
		CloneURL:        "file://" + dir,
		Branch:          "feature/kf-gone",
		DefaultBranch:   "main",
		TempDir:         scanTempDir,
		LastKnownCommit: headSHA,
	})
	if err != nil {
		t.Fatalf("ScanRepo(deleted branch) error = %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("ScanRepo findings = %d, want 1", len(findings))
	}
	recordedArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read kf args: %v", err)
	}
	argsText := string(recordedArgs)
	if !strings.Contains(argsText, "--branch\n"+headSHA) || !strings.Contains(argsText, "--since-commit\n"+baseSHA) {
		t.Fatalf("kingfisher args = %q, want --branch %s and --since-commit %s", argsText, headSHA, baseSHA)
	}

	// Simulate clicking Validate / Blast Radius on a different worker replica
	// whose mirror only knows main: ExtractSecretAtCommit must fetch leakSHA by SHA.
	otherReplicaDir := t.TempDir()
	extracted, err := kf.ExtractSecretAtCommit(ctx, ExtractSecretOptions{
		TempDir:    otherReplicaDir,
		RepoKey:    "kf-deleted-branch-repo",
		CloneURL:   "file://" + dir,
		CommitSHA:  leakSHA,
		FilePath:   "leak.txt",
		RuleID:     "kingfisher.test.1",
		SecretHash: HashSecret(fixtureSecret),
	})
	if err != nil {
		t.Fatalf("ExtractSecretAtCommit(cold replica, deleted branch) error = %v", err)
	}
	if extracted != fixtureSecret {
		t.Fatalf("ExtractSecretAtCommit = %q, want %q", extracted, fixtureSecret)
	}
}

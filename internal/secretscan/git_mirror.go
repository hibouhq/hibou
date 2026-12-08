package secretscan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/hibouhq/hibou/internal/gitexec"
)

// scanHomeDirName is the private HOME created next to every temporary clone.
const scanHomeDirName = "home"

// maxExtractedBlobBytes caps git show during on-demand validate/revoke/blast-radius.
const maxExtractedBlobBytes = 4 << 20

// ErrBaseCommitUnreachable marks an incremental scan whose diff base no
// longer exists (force-push rewrote it away).
var ErrBaseCommitUnreachable = errors.New("diff base commit unreachable")

var mirrorLocks sync.Map // repoKey -> *sync.Mutex

func lockRepoMirror(repoKey string) func() {
	v, _ := mirrorLocks.LoadOrStore(repoKey, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// ensureBareMirror maintains one persistent bare mirror per repoKey under
// <tempDir>/mirrors/ so pushes perform incremental `git fetch --prune` rather
// than re-cloning multi-gigabyte repositories on every webhook (ADR-063 §3).
// When repoKey is empty, a disposable bare mirror is created and deleted by unlock().
func ensureBareMirror(ctx context.Context, tempDir, repoKey, cloneURL, authToken string) (mirrorDir, home string, unlock func(), err error) {
	tempRoot := strings.TrimSpace(tempDir)
	if tempRoot == "" {
		tempRoot = os.TempDir()
	}
	cloneURL = stripURLCredentials(cloneURL)
	authEnv, err := gitAuthEnv(cloneURL, authToken)
	if err != nil {
		return "", "", nil, err
	}

	if strings.TrimSpace(repoKey) == "" {
		workDir, err := os.MkdirTemp(tempRoot, "hibou-secret-mirror-*")
		if err != nil {
			return "", "", nil, fmt.Errorf("create temp mirror dir: %w", err)
		}
		cleanup := func() { _ = os.RemoveAll(workDir) }
		home = filepath.Join(workDir, scanHomeDirName)
		if err := os.Mkdir(home, 0o700); err != nil {
			cleanup()
			return "", "", nil, fmt.Errorf("create scanner home: %w", err)
		}
		mirrorDir = filepath.Join(workDir, "mirror.git")
		if out, err := gitCommand(ctx, home, authEnv, "clone", "--mirror", "--", cloneURL, mirrorDir).CombinedOutput(); err != nil {
			cleanup()
			return "", "", nil, fmt.Errorf("clone mirror: %w: %s", err, scrubSecrets(string(out), authToken))
		}
		return mirrorDir, home, cleanup, nil
	}

	unlockRepo := lockRepoMirror(repoKey)
	mirrorsRoot := filepath.Join(tempRoot, "mirrors")
	if err := os.MkdirAll(mirrorsRoot, 0o750); err != nil {
		unlockRepo()
		return "", "", nil, fmt.Errorf("create mirrors root: %w", err)
	}
	sum := sha256.Sum256([]byte(repoKey))
	slug := hex.EncodeToString(sum[:])[:24]
	mirrorDir = filepath.Join(mirrorsRoot, slug+".git")
	home = filepath.Join(mirrorsRoot, slug+".home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		unlockRepo()
		return "", "", nil, fmt.Errorf("create mirror home: %w", err)
	}

	headFile := filepath.Join(mirrorDir, "HEAD")
	if _, statErr := os.Stat(headFile); statErr == nil {
		// Mirror exists: refresh refs & prune deleted branches.
		out, fetchErr := gitCommand(
			ctx, home, authEnv,
			"-C", mirrorDir, "fetch", "--prune", "origin",
			"+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*",
		).CombinedOutput()
		if fetchErr == nil {
			return mirrorDir, home, unlockRepo, nil
		}
		// Mirror may be corrupt or point at an old remote URL; rebuild cleanly if context still active.
		if ctx.Err() != nil {
			unlockRepo()
			return "", "", nil, fmt.Errorf("fetch mirror: %w: %s", fetchErr, scrubSecrets(string(out), authToken))
		}
		_ = os.RemoveAll(mirrorDir)
	}

	if out, err := gitCommand(ctx, home, authEnv, "clone", "--mirror", "--", cloneURL, mirrorDir).CombinedOutput(); err != nil {
		_ = os.RemoveAll(mirrorDir)
		unlockRepo()
		return "", "", nil, fmt.Errorf("clone mirror: %w: %s", err, scrubSecrets(string(out), authToken))
	}
	return mirrorDir, home, unlockRepo, nil
}

// resolveMergeBase computes `git merge-base refs/heads/<defaultBranch> refs/heads/<branch>`
// so new feature branches scan only their delta commits rather than full history.
func resolveMergeBase(ctx context.Context, mirrorDir, home, defaultBranch, branch string) (string, bool) {
	defaultBranch = strings.TrimPrefix(strings.TrimSpace(defaultBranch), "refs/heads/")
	branch = strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	if defaultBranch == "" || branch == "" || defaultBranch == branch {
		return "", false
	}
	out, err := gitCommand(
		ctx, home, nil,
		"-C", mirrorDir, "merge-base", "refs/heads/"+defaultBranch, "refs/heads/"+branch,
	).Output()
	if err != nil {
		return "", false
	}
	sha := strings.TrimSpace(string(out))
	if !validCommitSHA(sha) {
		return "", false
	}
	return sha, true
}

func ensureMirrorCommitPresent(ctx context.Context, mirrorDir, home, sha string) error {
	sha = strings.TrimSpace(sha)
	if sha == "" {
		return nil
	}
	if !validCommitSHA(sha) {
		return fmt.Errorf("invalid diff base commit %q", truncateText(sha, 80))
	}
	if gitCommand(ctx, home, nil, "-C", mirrorDir, "cat-file", "-e", sha+"^{commit}").Run() == nil {
		return nil
	}
	return fmt.Errorf("%w: commit %s not found in mirror", ErrBaseCommitUnreachable, sha)
}

// ExtractBlobAtCommit reads a file's raw bytes at commitSHA from a bare mirror
// for ephemeral in-memory validation/revocation/blast-radius checks.
func ExtractBlobAtCommit(ctx context.Context, mirrorDir, home, commitSHA, filePath string) ([]byte, error) {
	if !validCommitSHA(strings.TrimSpace(commitSHA)) {
		return nil, errors.New("invalid commit SHA")
	}
	cleanPath := strings.TrimPrefix(strings.TrimSpace(filepath.ToSlash(filePath)), "/")
	if cleanPath == "" || strings.Contains(cleanPath, "..") {
		return nil, errors.New("invalid file path")
	}
	spec := strings.TrimSpace(commitSHA) + ":" + cleanPath
	sizeOut, err := gitCommand(ctx, home, nil, "-C", mirrorDir, "cat-file", "-s", spec).Output()
	if err != nil {
		return nil, fmt.Errorf("stat blob %s: %w", spec, err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(sizeOut)))
	if err != nil || n > maxExtractedBlobBytes {
		return nil, fmt.Errorf("blob %s exceeds %d byte cap", spec, maxExtractedBlobBytes)
	}
	data, err := gitCommand(ctx, home, nil, "-C", mirrorDir, "cat-file", "blob", spec).Output()
	if err != nil {
		return nil, fmt.Errorf("read blob %s: %w", spec, err)
	}
	return data, nil
}

// gitCommand builds a git invocation with the minimal scanner environment.
func gitCommand(ctx context.Context, home string, extraEnv []string, args ...string) *exec.Cmd {
	return gitexec.Command(ctx, gitexec.Config{Home: home, Env: extraEnv}, args...)
}

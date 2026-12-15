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

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/gitexec"
	"github.com/hibouhq/hibou/internal/gitmirror"
)

// scanHomeDirName is the private HOME created next to every temporary clone.
const scanHomeDirName = "home"

// maxExtractedBlobBytes caps git show during on-demand validate/revoke/blast-radius.
const maxExtractedBlobBytes = 4 << 20

// ErrBaseCommitUnreachable marks an incremental scan whose diff base no
// longer exists (force-push rewrote it away).
var ErrBaseCommitUnreachable = errors.New("diff base commit unreachable")

// ErrBranchNotFound marks a branch-scoped scan whose branch no longer exists
// on the remote AND whose last known commit could not be scanned in its place
// (none recorded, or the forge no longer serves it). The mirror was just
// refreshed with `fetch --prune`, so a missing refs/heads/<branch> means the
// branch was deleted (merged PR, cleanup) between enqueue and claim.
//
// Deleting a branch does not delete its commits: after a squash merge, or
// when the branch is abandoned, they are reachable from no branch yet still
// served by the forge. Providers therefore scan ScanRepoOptions.LastKnownCommit
// first and return this error only when that is impossible. It is a coverage
// gap no retry can close: callers fail the job terminally, without retries.
var ErrBranchNotFound = errors.New("branch deleted and its last known commit is unavailable")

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

// withRepoMirror runs prepare under an exclusive lock and read under a shared
// reader lock via the shared gitmirror cache when configured and bound;
// otherwise it falls back to ensureBareMirror's per-process path.
func withRepoMirror(
	ctx context.Context,
	cache *gitmirror.Cache,
	key gitmirror.Key,
	tempDir, repoKey, cloneURL, authToken string,
	prepare func(ctx context.Context, mirrorDir, home string) error,
	read func(ctx context.Context, mirrorDir, home string) error,
) error {
	if cache == nil || key.Organization == uuid.Nil || key.Repository == uuid.Nil || strings.TrimSpace(key.Binding) == "" {
		mirrorDir, home, unlock, err := ensureBareMirror(ctx, tempDir, repoKey, cloneURL, authToken)
		if err != nil {
			return err
		}
		defer unlock()
		if prepare != nil {
			if err := prepare(ctx, mirrorDir, home); err != nil {
				return err
			}
		}
		return read(ctx, mirrorDir, home)
	}

	tempRoot := strings.TrimSpace(tempDir)
	if tempRoot == "" {
		tempRoot = os.TempDir()
	}
	home, err := os.MkdirTemp(tempRoot, "hibou-secret-home-*")
	if err != nil {
		return fmt.Errorf("create mirror home: %w", err)
	}
	defer func() { _ = os.RemoveAll(home) }()

	cleanURL := stripURLCredentials(cloneURL)
	authEnv, err := gitAuthEnv(cleanURL, authToken)
	if err != nil {
		return err
	}

	populate := func(ctx context.Context, mirrorDir string) error {
		headFile := filepath.Join(mirrorDir, "HEAD")
		needClone := true
		if _, statErr := os.Stat(headFile); statErr == nil {
			out, fetchErr := gitCommand(
				ctx, home, authEnv,
				"-C", mirrorDir, "fetch", "--prune", "origin",
				"+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*",
			).CombinedOutput()
			switch {
			case fetchErr == nil:
				needClone = false
			case ctx.Err() != nil:
				return fmt.Errorf("fetch mirror: %w: %s", fetchErr, scrubSecrets(string(out), authToken))
			default:
				_ = os.RemoveAll(mirrorDir)
			}
		}
		if needClone {
			if out, err := gitCommand(ctx, home, authEnv, "clone", "--mirror", "--", cleanURL, mirrorDir).CombinedOutput(); err != nil {
				_ = os.RemoveAll(mirrorDir)
				return fmt.Errorf("clone mirror: %w: %s", err, scrubSecrets(string(out), authToken))
			}
		}
		if prepare != nil {
			return prepare(ctx, mirrorDir, home)
		}
		return nil
	}
	return cache.WithHistoryMirror(ctx, key, populate, func(ctx context.Context, mirrorDir string) error {
		return read(ctx, mirrorDir, home)
	})
}

// resolveMergeBase computes `git merge-base refs/heads/<defaultBranch> refs/heads/<branch>`
// so new feature branches scan only their delta commits rather than full history.
func resolveMergeBase(ctx context.Context, mirrorDir, home, defaultBranch, branch string) (string, bool) {
	branch = strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	if branch == "" {
		return "", false
	}
	return resolveMergeBaseRev(ctx, mirrorDir, home, defaultBranch, "refs/heads/"+branch)
}

// resolveMergeBaseRev is resolveMergeBase for any revision (a branch ref or a
// commit SHA), so a deleted branch's last commit gets the same delta scan.
func resolveMergeBaseRev(ctx context.Context, mirrorDir, home, defaultBranch, rev string) (string, bool) {
	defaultBranch = strings.TrimPrefix(strings.TrimSpace(defaultBranch), "refs/heads/")
	rev = strings.TrimSpace(rev)
	if defaultBranch == "" || rev == "" || rev == "refs/heads/"+defaultBranch {
		return "", false
	}
	out, err := gitCommand(
		ctx, home, nil,
		"-C", mirrorDir, "merge-base", "refs/heads/"+defaultBranch, rev,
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

// ensureMirrorBranchPresent reports errMirrorBranchAbsent when
// refs/heads/<branch> is absent from a freshly fetched mirror. Without it the
// provider hands the ref to `git log` / kingfisher, which fail with "unknown
// revision" — an error the job loop cannot tell from a transient one, so it
// burns every attempt and the branch's commits are never scanned.
func ensureMirrorBranchPresent(ctx context.Context, mirrorDir, home, branch string) error {
	branch = strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	if branch == "" {
		return nil
	}
	// for-each-ref exits 0 with no output for a missing ref, so absence is
	// distinguishable from a git failure (which must stay retryable).
	out, err := gitCommand(ctx, home, nil, "-C", mirrorDir, "for-each-ref", "--count=1", "--format=%(refname)", "refs/heads/"+branch).Output()
	if err != nil {
		return fmt.Errorf("resolve branch %s in mirror: %w", truncateText(branch, 200), err)
	}
	if strings.TrimSpace(string(out)) != "refs/heads/"+branch {
		return fmt.Errorf("%w: %s", errMirrorBranchAbsent, truncateText(branch, 200))
	}
	return nil
}

// errMirrorBranchAbsent is internal: resolveBranchScanTarget turns it into a
// commit-pinned scan or into ErrBranchNotFound.
var errMirrorBranchAbsent = errors.New("branch absent from mirror")

// branchScanTarget is what a branch-scoped scan walks: the branch ref, or the
// branch's last known commit when the branch itself is gone.
type branchScanTarget struct {
	// Rev is refs/heads/<branch> or a full commit SHA.
	Rev string
	// Base is the merge-base with the default branch; empty scans all of Rev's history.
	Base string
}

// resolveBranchScanTarget picks the revision for a branch-scoped scan on a
// freshly fetched mirror. The caller must hold the mirror lock.
func resolveBranchScanTarget(ctx context.Context, mirrorDir, home string, opts ScanRepoOptions) (branchScanTarget, error) {
	branch := strings.TrimPrefix(strings.TrimSpace(opts.Branch), "refs/heads/")
	target := branchScanTarget{Rev: "refs/heads/" + branch}

	err := ensureMirrorBranchPresent(ctx, mirrorDir, home, branch)
	switch {
	case err == nil:
	case errors.Is(err, errMirrorBranchAbsent):
		sha := strings.TrimSpace(opts.LastKnownCommit)
		if sha == "" {
			return target, fmt.Errorf("%w: %s (no last known commit recorded)", ErrBranchNotFound, truncateText(branch, 200))
		}
		if !validCommitSHA(sha) {
			return target, fmt.Errorf("%w: %s (invalid last known commit %q)", ErrBranchNotFound, truncateText(branch, 200), truncateText(sha, 80))
		}
		if err := fetchMirrorCommit(ctx, mirrorDir, home, opts.CloneURL, opts.AuthToken, sha); err != nil {
			return target, err
		}
		pinMirrorCommit(ctx, mirrorDir, home, sha)
		target.Rev = sha
	default:
		return target, err
	}

	if base, ok := resolveMergeBaseRev(ctx, mirrorDir, home, opts.DefaultBranch, target.Rev); ok {
		target.Base = base
	}
	return target, nil
}

// commitUnavailablePatterns are the remote answers that mean "this object is
// not served", as opposed to a network or auth failure worth retrying.
var commitUnavailablePatterns = []string{
	"not our ref",
	"couldn't find remote ref",
	"could not find remote ref",
	"no such remote ref",
	"unadvertised object",
	"did not send all necessary objects",
	"remote did not send",
}

// pinMirrorCommit keeps an unreferenced commit SHA reachable under a private
// Hibou ref namespace untouched by `git fetch --prune origin +refs/heads/*:...`,
// so multi-provider scans and later UI validation don't lose it to auto-GC.
func pinMirrorCommit(ctx context.Context, mirrorDir, home, sha string) {
	if gitCommand(ctx, home, nil, "-C", mirrorDir, "show-ref", "--verify", "--quiet", "refs/hibou/commits/"+sha).Run() == nil {
		return
	}
	_ = gitCommand(ctx, home, nil, "-C", mirrorDir, "update-ref", "refs/hibou/commits/"+sha, sha).Run()
}

// fetchMirrorCommit makes sha available in the mirror and pins it under
// refs/hibou/commits/<sha> so subsequent `fetch --prune` calls across
// providers or on-demand validation don't garbage-collect an unreferenced
// commit. A live branch already holds refs/heads/<branch>, so only unreferenced
// SHAs retrieved via this fallback are pinned.
func fetchMirrorCommit(ctx context.Context, mirrorDir, home, cloneURL, authToken, sha string) error {
	if !validCommitSHA(sha) {
		return fmt.Errorf("%w: invalid commit SHA %q", ErrBranchNotFound, truncateText(sha, 80))
	}
	if gitCommand(ctx, home, nil, "-C", mirrorDir, "cat-file", "-e", sha+"^{commit}").Run() == nil {
		return nil
	}
	authEnv, err := gitAuthEnv(stripURLCredentials(cloneURL), authToken)
	if err != nil {
		return err
	}
	out, fetchErr := gitCommand(ctx, home, authEnv, "-C", mirrorDir, "fetch", "--no-tags", "origin", sha).CombinedOutput()
	if fetchErr == nil && gitCommand(ctx, home, nil, "-C", mirrorDir, "cat-file", "-e", sha+"^{commit}").Run() == nil {
		pinMirrorCommit(ctx, mirrorDir, home, sha)
		return nil
	}
	detail := scrubSecrets(string(out), authToken)
	if fetchErr == nil {
		return fmt.Errorf("%w: commit %s was not delivered by the remote", ErrBranchNotFound, sha)
	}
	lower := strings.ToLower(detail)
	for _, pattern := range commitUnavailablePatterns {
		if strings.Contains(lower, pattern) {
			return fmt.Errorf("%w: commit %s is no longer served by the remote: %s", ErrBranchNotFound, sha, truncateText(strings.TrimSpace(detail), 300))
		}
	}
	// Anything else (network, auth, timeout) stays retryable.
	return fmt.Errorf("fetch commit %s: %w: %s", sha, fetchErr, truncateText(strings.TrimSpace(detail), 300))
}

// prepareMirrorDiffCommits ensures both ends of a diff range are present in a
// freshly fetched mirror. Missing FromCommit is classified as
// ErrBaseCommitUnreachable only after attempting a by-SHA fetch (when CloneURL
// is set) so deleted-branch pushes can still diff cleanly, and force-pushed
// bases fall back to a branch scan of ToCommit.
func prepareMirrorDiffCommits(ctx context.Context, mirrorDir, home string, opts ScanDiffOptions) error {
	toCommit := strings.TrimSpace(opts.ToCommit)
	if toCommit != "" {
		if !validCommitSHA(toCommit) {
			return fmt.Errorf("invalid target commit %q", truncateText(toCommit, 80))
		}
		if gitCommand(ctx, home, nil, "-C", mirrorDir, "cat-file", "-e", toCommit+"^{commit}").Run() != nil {
			if strings.TrimSpace(opts.CloneURL) == "" {
				return fmt.Errorf("%w: target commit %s not found in mirror", ErrBranchNotFound, toCommit)
			}
			if err := fetchMirrorCommit(ctx, mirrorDir, home, opts.CloneURL, opts.AuthToken, toCommit); err != nil {
				return err
			}
		}
	}

	fromCommit := strings.TrimSpace(opts.FromCommit)
	if fromCommit == "" {
		return nil
	}
	err := ensureMirrorCommitPresent(ctx, mirrorDir, home, fromCommit)
	if err == nil || !errors.Is(err, ErrBaseCommitUnreachable) || strings.TrimSpace(opts.CloneURL) == "" {
		return err
	}
	fetchErr := fetchMirrorCommit(ctx, mirrorDir, home, opts.CloneURL, opts.AuthToken, fromCommit)
	if fetchErr == nil {
		return nil
	}
	if errors.Is(fetchErr, ErrBranchNotFound) {
		return fmt.Errorf("%w: %s", ErrBaseCommitUnreachable, fetchErr.Error())
	}
	return fetchErr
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

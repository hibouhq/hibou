package secretscan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hibouhq/hibou/internal/gitexec"
)

// maxMirrorListingBytes bounds `ls-tree -r` output read under a mirror
// reader lock. maxTreeEntries paths of typical length fit well inside it.
const maxMirrorListingBytes = 256 << 20

// FetchMirrorCommit is a gitmirror.Populate body: it fetches one commit and
// its full tree into the private bare repository dir and pins it under
// refs/hibou/commits/. The URL is passed on every call rather than stored as
// a remote, so a rebinding or renamed repository never reuses stale config.
// The token travels only in the environment of the fetch process.
func FetchMirrorCommit(ctx context.Context, dir, scratch, cloneURL, authToken, commit string) error {
	commit = strings.ToLower(strings.TrimSpace(commit))
	if !validCommitSHA(commit) {
		return fmt.Errorf("invalid commit %q", truncateText(commit, 80))
	}
	cloneURL = stripURLCredentials(cloneURL)
	authEnv, err := gitAuthEnv(cloneURL, authToken)
	if err != nil {
		return err
	}
	if scratch == "" {
		scratch = os.TempDir()
	}
	home, err := os.MkdirTemp(scratch, "hibou-mirror-home-*")
	if err != nil {
		return fmt.Errorf("create git home: %w", err)
	}
	defer func() { _ = os.RemoveAll(home) }()
	cfg := gitexec.Config{Dir: dir, Home: home, Env: append([]string{"GIT_LFS_SKIP_SMUDGE=1"}, authEnv...)}
	if _, err := gitexec.Run(ctx, cfg, nil, "fetch", "--no-tags", "--no-write-fetch-head", "--depth=1", "--", cloneURL, commit); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("fetch commit %s: %s", commit[:12], scrubSecrets(err.Error(), authToken))
	}
	local := gitexec.Config{Dir: dir, Home: home, LocalOnly: true}
	if _, err := gitexec.Run(ctx, local, nil, "update-ref", "refs/hibou/commits/"+commit, commit); err != nil {
		return fmt.Errorf("pin commit %s: %w", commit[:12], err)
	}
	return nil
}

// ManifestsFromMirror materializes the selected regular files of commit
// from a verified mirror reader into a private directory under parentDir.
// It runs only local Git object reads (ls-tree, cat-file --batch), never a
// checkout, so no repository config, attributes, filters, hooks, symlinks
// or submodules take effect. The caller must hold the mirror reader lock
// for the duration of this call; the returned checkout is independent of
// the mirror once it returns.
func ManifestsFromMirror(ctx context.Context, repo gitexec.Config, parentDir, commit string, selectPath func(string) bool) (*ManifestCheckout, error) {
	commit = strings.ToLower(strings.TrimSpace(commit))
	if !validCommitSHA(commit) {
		return nil, fmt.Errorf("invalid commit %q", truncateText(commit, 80))
	}
	if parentDir == "" {
		parentDir = os.TempDir()
	}
	workDir, err := os.MkdirTemp(parentDir, "hibou-dep-extract-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(workDir) }
	repoDir := filepath.Join(workDir, "repo")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		cleanup()
		return nil, err
	}

	listCfg := repo
	listCfg.LocalOnly = true
	listCfg.StdoutLimit = maxMirrorListingBytes
	listing, err := gitexec.Run(ctx, listCfg, nil, "ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		cleanup()
		return nil, err
	}
	entries, digest, truncated := selectTreeBlobs(string(listing), selectPath, true)
	if err := writeMirrorBlobs(ctx, repo, repoDir, entries); err != nil {
		cleanup()
		return nil, err
	}
	paths := make([]string, len(entries))
	for i, e := range entries {
		paths[i] = e.path
	}
	return &ManifestCheckout{
		Dir:           repoDir,
		Commit:        commit,
		Paths:         paths,
		Digest:        digest,
		TreeTruncated: truncated,
		cleanup:       cleanup,
	}, nil
}

// ManagedRepoFromMirror materializes a minimal local Git repository at
// commit from a verified mirror reader, holding commit's Git objects and the
// selected regular files (no symlinks, hooks, or remote config) so callers
// that run local `git ls-tree` / `cat-file` on Dir work without re-cloning.
func ManagedRepoFromMirror(ctx context.Context, repo gitexec.Config, parentDir, commit string, selectPath func(string) bool) (*ManifestCheckout, error) {
	commit = strings.ToLower(strings.TrimSpace(commit))
	if !validCommitSHA(commit) {
		return nil, fmt.Errorf("invalid commit %q", truncateText(commit, 80))
	}
	if parentDir == "" {
		parentDir = os.TempDir()
	}
	workDir, err := os.MkdirTemp(parentDir, "hibou-managed-repo-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(workDir) }
	home := filepath.Join(workDir, scanHomeDirName)
	if err := os.Mkdir(home, 0o700); err != nil {
		cleanup()
		return nil, fmt.Errorf("create git home: %w", err)
	}
	repoDir := filepath.Join(workDir, "repo")

	listCfg := repo
	listCfg.LocalOnly = true
	listCfg.StdoutLimit = maxMirrorListingBytes
	listing, err := gitexec.Run(ctx, listCfg, nil, "ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		cleanup()
		return nil, err
	}
	entries, digest, truncated := selectTreeBlobs(string(listing), selectPath, true)

	format := "sha1"
	if len(commit) == 64 {
		format = "sha256"
	}
	if _, err := gitexec.Run(ctx, gitexec.Config{LocalOnly: true, Home: home}, nil, "init", "--template=", "--object-format="+format, repoDir); err != nil {
		cleanup()
		return nil, err
	}
	if _, err := gitexec.Run(ctx, gitexec.Config{Dir: repoDir, Home: home, Env: []string{"GIT_LFS_SKIP_SMUDGE=1"}}, nil,
		"fetch", "--no-tags", "--no-write-fetch-head", "--depth=1", "--", repo.Dir, commit); err != nil {
		cleanup()
		return nil, err
	}
	if _, err := gitexec.Run(ctx, gitexec.Config{Dir: repoDir, Home: home, LocalOnly: true}, nil, "update-ref", "HEAD", commit); err != nil {
		cleanup()
		return nil, err
	}
	if err := writeMirrorBlobs(ctx, repo, repoDir, entries); err != nil {
		cleanup()
		return nil, err
	}
	paths := make([]string, len(entries))
	for i, e := range entries {
		paths[i] = e.path
	}
	return &ManifestCheckout{
		Dir:           repoDir,
		Commit:        commit,
		Paths:         paths,
		Digest:        digest,
		TreeTruncated: truncated,
		cleanup:       cleanup,
	}, nil
}

// safeTreePath rejects anything that could escape root or address Git
// metadata. Git fsck rejects these too, but a mirror is fed by a remote.
func safeTreePath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\x00") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." || strings.EqualFold(part, ".git") {
			return false
		}
	}
	return true
}

// writeMirrorBlobs streams the blobs through a single `cat-file --batch`
// process and writes each as a fresh 0600 regular file. Parent directories
// are created by this function only, so none can be a symlink.
func writeMirrorBlobs(ctx context.Context, repo gitexec.Config, root string, entries []treeBlob) error {
	if len(entries) == 0 {
		return nil
	}
	for _, e := range entries {
		if !safeTreePath(e.path) {
			return fmt.Errorf("unsafe tree path %q", truncateText(e.path, 120))
		}
	}
	cfg := repo
	cfg.LocalOnly = true
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := gitexec.Command(ctx, cfg, "cat-file", "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &limitedWriter{w: &stderr, n: 64 << 10}
	if err := cmd.Start(); err != nil {
		return err
	}
	writeErr := make(chan error, 1)
	go func() {
		w := bufio.NewWriter(stdin)
		for _, e := range entries {
			if _, err := w.WriteString(e.blob + "\n"); err != nil {
				writeErr <- err
				return
			}
		}
		err := w.Flush()
		if closeErr := stdin.Close(); err == nil {
			err = closeErr
		}
		writeErr <- err
	}()
	readErr := readMirrorBatch(bufio.NewReaderSize(stdout, 64<<10), root, entries)
	if readErr != nil {
		cancel()
	}
	_, _ = io.Copy(io.Discard, stdout)
	waitErr := cmd.Wait()
	sendErr := <-writeErr
	if readErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(readErr, errUnexpectedBatch) {
			return ctxErr
		}
		return readErr
	}
	if waitErr != nil {
		return fmt.Errorf("git cat-file: %w: %s", waitErr, strings.TrimSpace(stderr.String()))
	}
	return sendErr
}

var errUnexpectedBatch = errors.New("unexpected cat-file batch response")

func readMirrorBatch(r *bufio.Reader, root string, entries []treeBlob) error {
	for _, e := range entries {
		header, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("%w: %v", errUnexpectedBatch, err)
		}
		fields := strings.Fields(header)
		if len(fields) != 3 || fields[0] != e.blob || fields[1] != "blob" {
			return fmt.Errorf("%w for %s", errUnexpectedBatch, truncateText(e.path, 120))
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			return fmt.Errorf("%w: size", errUnexpectedBatch)
		}
		target := filepath.Join(root, filepath.FromSlash(e.path))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(file, r, size)
		closeErr := file.Close()
		if copyErr != nil {
			return fmt.Errorf("%w: %v", errUnexpectedBatch, copyErr)
		}
		if closeErr != nil {
			return closeErr
		}
		if b, err := r.ReadByte(); err != nil || b != '\n' {
			return fmt.Errorf("%w: trailer", errUnexpectedBatch)
		}
	}
	return nil
}

type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		chunk := p
		if len(chunk) > l.n {
			chunk = chunk[:l.n]
		}
		written, _ := l.w.Write(chunk)
		l.n -= written
	}
	return len(p), nil
}

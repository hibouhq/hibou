// Package fouinerun materializes strictly bounded, hookless read-only trees
// from a verified gitmirror reader and executes `fouine scan --managed` in a
// networkless, credential-scrubbed subprocess (ADR-066 §2).
package fouinerun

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

const (
	defaultMaxCheckoutBytes = 256 << 20
	defaultMaxFiles         = 50_000
	defaultMaxFileBytes     = 2 << 20
	maxListingBytes         = 256 << 20
)

var ErrCheckoutCapExceeded = errors.New("fouine checkout exceeds configured file or byte limit")

type CheckoutOptions struct {
	// TargetBranchCommit, when non-empty (e.g. a PR head scan), enforces the
	// PR config trust boundary: .fouine.yaml, .fouineignore, and .fouine/
	// are stripped from commit and staged strictly from TargetBranchCommit.
	TargetBranchCommit string
	MaxCheckoutBytes   int64
	MaxFiles           int
	MaxFileBytes       int64
}

type CheckoutResult struct {
	FilesWritten    int
	BytesWritten    int64
	SkippedOversize int
	SkippedSpecial  int
}

type treeEntry struct {
	path string
	blob string
}

// CheckoutFromMirror streams regular files of commit from repo into dst (which
// must be a caller-owned 0700 directory). No Git checkout runs, so repository
// hooks, attributes, filters, symlinks, submodules and special entries never
// take effect.
func CheckoutFromMirror(ctx context.Context, repo gitexec.Config, dst, commit string, opts CheckoutOptions) (CheckoutResult, error) {
	if !validSHA(commit) {
		return CheckoutResult{}, fmt.Errorf("invalid commit %q", commit)
	}
	if opts.TargetBranchCommit != "" && !validSHA(opts.TargetBranchCommit) {
		return CheckoutResult{}, fmt.Errorf("invalid target branch commit %q", opts.TargetBranchCommit)
	}
	if opts.MaxCheckoutBytes <= 0 {
		opts.MaxCheckoutBytes = defaultMaxCheckoutBytes
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = defaultMaxFiles
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = defaultMaxFileBytes
	}

	entries, special, err := listRegularEntries(ctx, repo, commit, func(p string) bool {
		if opts.TargetBranchCommit != "" && isFouineConfigPath(p) {
			return false
		}
		return true
	})
	if err != nil {
		return CheckoutResult{}, err
	}
	res := CheckoutResult{SkippedSpecial: special}

	if opts.TargetBranchCommit != "" {
		cfgEntries, cfgSpecial, err := listRegularEntries(ctx, repo, opts.TargetBranchCommit, isFouineConfigPath)
		if err != nil {
			return CheckoutResult{}, fmt.Errorf("stage target-branch fouine config: %w", err)
		}
		res.SkippedSpecial += cfgSpecial
		entries = append(entries, cfgEntries...)
	}

	if len(entries) > opts.MaxFiles {
		return res, fmt.Errorf("%w: %d files exceeds limit %d", ErrCheckoutCapExceeded, len(entries), opts.MaxFiles)
	}

	if err := writeBoundedBlobs(ctx, repo, dst, entries, opts, &res); err != nil {
		return res, err
	}
	return res, nil
}

func isFouineConfigPath(p string) bool {
	return p == ".fouine.yaml" || p == ".fouine.yml" || p == ".fouineignore" || strings.HasPrefix(p, ".fouine/")
}

func validSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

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

func listRegularEntries(ctx context.Context, repo gitexec.Config, commit string, keep func(string) bool) ([]treeEntry, int, error) {
	cfg := repo
	cfg.LocalOnly = true
	cfg.StdoutLimit = maxListingBytes
	raw, err := gitexec.Run(ctx, cfg, nil, "ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return nil, 0, err
	}
	var out []treeEntry
	skippedSpecial := 0
	for _, record := range strings.Split(string(raw), "\x00") {
		if record == "" {
			continue
		}
		meta, p, ok := strings.Cut(record, "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 {
			continue
		}
		// Reject symlinks (120000), submodules (160000), and any non-regular blob.
		if fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") {
			skippedSpecial++
			continue
		}
		if !safeTreePath(p) {
			return nil, skippedSpecial, fmt.Errorf("unsafe tree path %q", p)
		}
		if keep != nil && !keep(p) {
			continue
		}
		out = append(out, treeEntry{path: p, blob: fields[2]})
	}
	return out, skippedSpecial, nil
}

func writeBoundedBlobs(ctx context.Context, repo gitexec.Config, dst string, entries []treeEntry, opts CheckoutOptions, res *CheckoutResult) error {
	if len(entries) == 0 {
		return nil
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
		if cerr := stdin.Close(); err == nil {
			err = cerr
		}
		writeErr <- err
	}()
	readErr := readBoundedBatch(bufio.NewReaderSize(stdout, 64<<10), dst, entries, opts, res)
	if readErr != nil {
		cancel()
	}
	_, _ = io.Copy(io.Discard, stdout)
	waitErr := cmd.Wait()
	sendErr := <-writeErr
	if readErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(readErr, ErrCheckoutCapExceeded) {
			return ctxErr
		}
		return readErr
	}
	if waitErr != nil {
		return fmt.Errorf("git cat-file: %w: %s", waitErr, strings.TrimSpace(stderr.String()))
	}
	return sendErr
}

func readBoundedBatch(r *bufio.Reader, dst string, entries []treeEntry, opts CheckoutOptions, res *CheckoutResult) error {
	for _, e := range entries {
		header, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("unexpected cat-file batch header: %w", err)
		}
		fields := strings.Fields(header)
		if len(fields) != 3 || fields[0] != e.blob || fields[1] != "blob" {
			return fmt.Errorf("unexpected cat-file batch entry for %s", e.path)
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			return errors.New("invalid blob size in cat-file batch")
		}
		if size > opts.MaxFileBytes {
			// Drain blob + trailing newline without writing to disk.
			if _, err := io.CopyN(io.Discard, r, size+1); err != nil {
				return err
			}
			res.SkippedOversize++
			continue
		}
		if res.FilesWritten+1 > opts.MaxFiles {
			return fmt.Errorf("%w: file count exceeds %d", ErrCheckoutCapExceeded, opts.MaxFiles)
		}
		if res.BytesWritten+size > opts.MaxCheckoutBytes {
			return fmt.Errorf("%w: checkout bytes exceed %d", ErrCheckoutCapExceeded, opts.MaxCheckoutBytes)
		}

		target := filepath.Join(dst, filepath.FromSlash(e.path))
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
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if b, err := r.ReadByte(); err != nil || b != '\n' {
			return errors.New("missing cat-file batch trailer")
		}
		res.FilesWritten++
		res.BytesWritten += size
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

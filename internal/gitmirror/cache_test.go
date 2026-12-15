//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package gitmirror

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/gitexec"
)

func fixture(t *testing.T) (*Cache, Key, string, Populate) {
	t.Helper()
	ctx := t.Context()
	root := t.TempDir()
	cache, err := New(filepath.Join(root, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "src")
	run := func(args ...string) string {
		t.Helper()
		out, err := gitexec.Run(ctx, gitexec.Config{Dir: root, LocalOnly: true}, nil, args...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "--template=", src)
	if err := os.WriteFile(filepath.Join(src, "file"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	run("-C", src, "add", "file")
	run("-C", src, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-m", "fixture")
	head := run("-C", src, "rev-parse", "HEAD")
	return cache, Key{uuid.New(), uuid.New(), "forge/owner/repo"}, head, func(ctx context.Context, dir, commit string) error {
		_, err := gitexec.Run(ctx, gitexec.Config{Dir: dir}, nil, "fetch", "--no-auto-maintenance", "--no-tags", "--refetch", src, commit)
		return err
	}
}

func noop(context.Context, gitexec.Config) error { return nil }

func TestIndependentReaders(t *testing.T) {
	c, k, sha, fill := fixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var fills atomic.Int32
	count := func(ctx context.Context, dir, commit string) error {
		fills.Add(1)
		return fill(ctx, dir, commit)
	}
	const n = 8
	ready := make(chan struct{}, n)
	release := make(chan struct{})
	done := make(chan error, n)
	for range n {
		go func() {
			done <- c.WithCommit(ctx, k, sha, count, func(ctx context.Context, cfg gitexec.Config) error {
				out, err := gitexec.Run(ctx, cfg, nil, "show", sha+":file")
				if err != nil {
					return fmt.Errorf("read file: %w", err)
				}
				if string(out) != "hello" {
					return fmt.Errorf("unexpected file content %q", out)
				}
				ready <- struct{}{}
				select {
				case <-release:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
		}()
	}
	for range n {
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("reader returned early: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if fills.Load() != 1 {
		t.Errorf("%d fills for identical requests", fills.Load())
	}
	if err := c.Trim(ctx, 0); !errors.Is(err, ErrCapacity) {
		t.Errorf("busy trim: %v", err)
	}
	close(release)
	for range n {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Trim(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := c.WithCommit(ctx, k, sha, count, noop); err != nil {
		t.Fatal(err)
	}
	if fills.Load() != 2 {
		t.Fatal("evicted mirror was not populated again")
	}
}

func TestLockAcrossProcesses(t *testing.T) {
	if root := os.Getenv("HIBOU_TEST_MIRROR_ROOT"); root != "" {
		c, err := New(root)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Trim(t.Context(), 0); !errors.Is(err, ErrCapacity) {
			t.Fatalf("expected a busy mirror, got %v", err)
		}
		return
	}
	c, k, sha, fill := fixture(t)
	err := c.WithCommit(t.Context(), k, sha, fill, func(ctx context.Context, cfg gitexec.Config) error {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLockAcrossProcesses$")
		cmd.Env = append(os.Environ(), "HIBOU_TEST_MIRROR_ROOT="+c.root)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCanceledWriterLeavesReaderIntact(t *testing.T) {
	c, k, sha, fill := fixture(t)
	err := c.WithCommit(t.Context(), k, sha, fill, func(ctx context.Context, cfg gitexec.Config) error {
		wait, cancel := context.WithTimeout(ctx, 75*time.Millisecond)
		defer cancel()
		err := c.WithCommit(wait, k, strings.Repeat("a", 40), fill, noop)
		if err == nil {
			return errors.New("writer did not time out")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("writer wait: %w", err)
		}
		if !available(ctx, cfg.Dir, sha) {
			return errors.New("reader lost its commit")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Trim(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityAndIncompleteTree(t *testing.T) {
	c, k, sha, fill := fixture(t)
	ctx := t.Context()
	if err := c.WithCommit(ctx, k, "HEAD", fill, noop); err == nil {
		t.Fatal("accepted a ref")
	}
	if err := c.WithCommit(ctx, Key{}, sha, fill, noop); err == nil {
		t.Fatal("accepted an empty key")
	}
	bad := func(context.Context, string, string) error { return nil }
	if err := c.WithCommit(ctx, k, sha, bad, noop); err == nil {
		t.Fatal("accepted an empty repository")
	}
	if err := c.WithCommit(ctx, k, sha, fill, noop); err != nil {
		t.Fatal(err)
	}
	for _, other := range []Key{{uuid.New(), k.Repository, k.Binding}, {k.Organization, uuid.New(), k.Binding}, {k.Organization, k.Repository, "changed"}} {
		if err := c.WithCommit(ctx, other, sha, bad, noop); err == nil {
			t.Fatal("reused a mirror for another identity")
		}
	}
	name, _ := k.name()
	dir := c.entry(name)
	if _, err := gitexec.Run(ctx, gitexec.Config{Dir: dir, LocalOnly: true}, nil, "update-ref", "refs/heads/test", sha); err != nil {
		t.Fatal(err)
	}
	blob, err := gitexec.Run(ctx, gitexec.Config{Dir: dir, LocalOnly: true}, nil, "rev-parse", sha+":file")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(string(blob))
	if err := os.Remove(filepath.Join(dir, "objects", id[:2], id[2:])); err != nil {
		t.Fatal(err)
	}
	if err := c.WithCommit(ctx, k, sha, bad, noop); err == nil {
		t.Fatal("accepted a tree with a missing blob")
	}
}

func TestEvictOldest(t *testing.T) {
	c, k, sha, fill := fixture(t)
	ctx := t.Context()
	newer := k
	newer.Repository = uuid.New()
	for _, key := range []Key{k, newer} {
		if err := c.WithCommit(ctx, key, sha, fill, noop); err != nil {
			t.Fatal(err)
		}
	}
	name, _ := k.name()
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(c.entry(name), old, old); err != nil {
		t.Fatal(err)
	}
	var total int64
	if err := filepath.Walk(filepath.Join(c.root, "entries"), func(_ string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Trim(ctx, total-1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.entry(name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest still present: %v", err)
	}
	if err := c.WithCommit(ctx, newer, sha, func(context.Context, string, string) error { return errors.New("unexpected cache miss") }, noop); err != nil {
		t.Fatal(err)
	}
}

func TestLockRejectsAliases(t *testing.T) {
	c, err := New(filepath.Join(t.TempDir(), "cache"))
	if err != nil {
		t.Fatal(err)
	}
	name := strings.Repeat("a", 64)
	if err := os.Symlink("trim", filepath.Join(c.root, "locks", name)); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"../outside", "entries/../trim", strings.Repeat("x", 64), name} {
		if f, err := c.lock(t.Context(), alias, true, false); err == nil {
			f.Close()
			t.Errorf("accepted lock alias %q", alias)
		}
	}
}

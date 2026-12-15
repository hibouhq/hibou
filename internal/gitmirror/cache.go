// Package gitmirror coordinates a local cache of immutable Git trees.
// Callers authorize each request and supply a trusted population function.
// Cache hits say nothing about current forge access or ref membership.
package gitmirror

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/gitexec"
)

// Key includes the verified forge binding so a transfer or rebind cannot
// silently reuse the previous owner's local repository.
type Key struct {
	Organization uuid.UUID
	Repository   uuid.UUID
	Binding      string
}

type Cache struct {
	root  string
	mu    sync.Mutex
	fills map[string]*flight
}

type flight struct {
	done chan struct{}
	err  error
}

// New requires a private, worker-owned directory on a local filesystem.
func New(root string) (*Cache, error) {
	if !filepath.IsAbs(root) {
		return nil, errors.New("mirror cache requires an absolute path")
	}
	root = filepath.Clean(root)
	for _, dir := range []string{root, filepath.Join(root, "locks"), filepath.Join(root, "entries")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return nil, fmt.Errorf("mirror cache directory must be private: %s", dir)
		}
	}
	return &Cache{root: root, fills: make(map[string]*flight)}, nil
}

func (k Key) name() (string, error) {
	if k.Organization == uuid.Nil || k.Repository == uuid.Nil || strings.TrimSpace(k.Binding) == "" {
		return "", errors.New("incomplete mirror identity")
	}
	sum := sha256.Sum256([]byte(k.Organization.String() + "/" + k.Repository.String() + "/" + k.Binding))
	return hex.EncodeToString(sum[:]), nil
}

func (c *Cache) entry(name string) string { return filepath.Join(c.root, "entries", name) }

// Populate must finish all mutations before returning. It receives a private
// bare repository and a full commit ID. A failed refresh retains existing data.
type Populate func(ctx context.Context, dir, commit string) error

// WithCommit holds an independent shared descriptor until read returns.
// The callback must finish reading before it returns and must not mutate
// the repository. Never upgrade or downgrade an existing lock in place.
func (c *Cache) WithCommit(ctx context.Context, key Key, commit string, populate Populate, read func(context.Context, gitexec.Config) error) error {
	name, err := key.name()
	if err != nil {
		return err
	}
	commit = strings.ToLower(commit)
	if _, err := hex.DecodeString(commit); err != nil || (len(commit) != 40 && len(commit) != 64) {
		return errors.New("expected a full commit ID")
	}
	if read == nil || populate == nil {
		return errors.New("missing mirror callback")
	}
	for {
		hit, err := c.tryRead(ctx, name, commit, read)
		if hit || err != nil {
			return err
		}
		if err := c.fill(ctx, name, commit, populate); err != nil {
			return err
		}
		// Eviction may have won the race between the two acquisitions.
	}
}

func (c *Cache) tryRead(ctx context.Context, name, commit string, read func(context.Context, gitexec.Config) error) (bool, error) {
	lock, err := c.lock(ctx, name, false, true)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	dir := c.entry(name)
	if !available(ctx, dir, commit) {
		return false, ctx.Err()
	}
	now := time.Now()
	if err := os.Chtimes(dir, now, now); err != nil {
		return false, err
	}
	return true, read(ctx, localConfig(dir))
}

// Only a writer is shared. Each waiter can cancel independently, and
// followers retry if the first caller lost its deadline.
func (c *Cache) fill(ctx context.Context, name, commit string, populate Populate) error {
	id := name + "/" + commit
	c.mu.Lock()
	if f := c.fills[id]; f != nil {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-f.done:
			if errors.Is(f.err, context.Canceled) || errors.Is(f.err, context.DeadlineExceeded) {
				return ctx.Err()
			}
			return f.err
		}
	}
	f := &flight{done: make(chan struct{})}
	c.fills[id] = f
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.fills, id)
		close(f.done)
		c.mu.Unlock()
	}()
	f.err = c.write(ctx, name, commit, populate)
	return f.err
}

func (c *Cache) write(ctx context.Context, name, commit string, populate Populate) error {
	// A peer may already have populated the entry and started a long
	// read. Do not queue behind that reader for an unnecessary write.
	lock, err := c.lock(ctx, name, true, false)
	if errors.Is(err, errBusy) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
			return nil // reacquire shared and verify again
		}
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	dir := c.entry(name)
	if available(ctx, dir, commit) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	format := "sha1"
	if len(commit) == 64 {
		format = "sha256"
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); errors.Is(err, os.ErrNotExist) {
		if _, err := gitexec.Run(ctx, gitexec.Config{LocalOnly: true}, nil, "init", "--bare", "--template=", "--object-format="+format, dir); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := populate(ctx, dir, commit); err != nil {
		return err
	}
	if !available(ctx, dir, commit) {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errors.New("mirror population did not provide the requested commit and tree")
	}
	return nil
}

func localConfig(dir string) gitexec.Config {
	return gitexec.Config{Dir: dir, LocalOnly: true, Env: []string{"GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1"}}
}

// Check the tree closure only, without traversing unrelated history or
// allowing Git to lazily fetch missing objects under the reader lock.
func available(ctx context.Context, dir, commit string) bool {
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		return false
	}
	cfg := localConfig(dir)
	kind, err := gitexec.Run(ctx, cfg, nil, "cat-file", "-t", commit)
	if err != nil || string(kind) != "commit\n" {
		return false
	}
	_, err = gitexec.Run(ctx, cfg, nil, "rev-list", "--objects", "--quiet", "--missing=error", commit+"^{tree}")
	return err == nil
}

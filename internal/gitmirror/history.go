package gitmirror

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (k Key) historyName() (string, error) {
	if k.Organization == uuid.Nil || k.Repository == uuid.Nil || strings.TrimSpace(k.Binding) == "" {
		return "", errors.New("incomplete mirror identity")
	}
	sum := sha256.Sum256([]byte(k.Organization.String() + "/" + k.Repository.String() + "/" + k.Binding + "\x00history"))
	return hex.EncodeToString(sum[:]), nil
}

// WithHistoryMirror runs populate under an exclusive lock on a history-mode
// bare mirror entry, then downgrades non-atomically to a shared reader lock
// for read. Concurrent readers share LOCK_SH once populated, and Trim/Maintain
// skip busy entries.
func (c *Cache) WithHistoryMirror(ctx context.Context, key Key, populate func(ctx context.Context, dir string) error, read func(ctx context.Context, dir string) error) error {
	name, err := key.historyName()
	if err != nil {
		return err
	}
	if populate == nil || read == nil {
		return errors.New("missing mirror callback")
	}
	for {
		if err := c.writeHistory(ctx, name, populate); err != nil {
			return err
		}
		hit, err := c.readHistory(ctx, name, read)
		if hit || err != nil {
			return err
		}
		// Eviction won the race between releasing LOCK_EX and acquiring LOCK_SH.
	}
}

func (c *Cache) writeHistory(ctx context.Context, name string, populate func(ctx context.Context, dir string) error) error {
	lock, err := c.lock(ctx, name, true, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := c.entry(name)
	if err := populate(ctx, dir); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		return err
	}
	now := time.Now()
	_ = os.Chtimes(dir, now, now)
	return nil
}

func (c *Cache) readHistory(ctx context.Context, name string, read func(ctx context.Context, dir string) error) (bool, error) {
	lock, err := c.lock(ctx, name, false, true)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	dir := c.entry(name)
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, ctx.Err()
		}
		return false, err
	}
	now := time.Now()
	if err := os.Chtimes(dir, now, now); err != nil {
		return false, err
	}
	return true, read(ctx, dir)
}

package gitmirror

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hibouhq/hibou/internal/gitexec"
)

const pinRefPrefix = "refs/hibou/commits/"

// UsageBytes returns the current regular-file byte total under entries/.
// Concurrent writes or evictions may race with the walk; missing files are skipped.
func (c *Cache) UsageBytes() int64 {
	if c == nil {
		return 0
	}
	entries, err := os.ReadDir(filepath.Join(c.root, "entries"))
	if err != nil {
		return 0
	}
	var total int64
	for _, entry := range entries {
		name := entry.Name()
		if _, err := hex.DecodeString(name); err != nil || len(name) != 64 || !entry.IsDir() {
			continue
		}
		_ = filepath.WalkDir(c.entry(name), func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.Type().IsRegular() {
				if info, err := d.Info(); err == nil {
					total += info.Size()
				}
			}
			return nil
		})
	}
	return total
}

// Maintain prunes expired refs/hibou/commits/* pins and runs `git gc --auto`
// across idle cache entries under exclusive locks. Busy entries are skipped.
// Directory modification times are preserved so maintenance does not skew LRU.
func (c *Cache) Maintain(ctx context.Context, maxPinAge time.Duration) error {
	if c == nil {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(c.root, "entries"))
	if err != nil {
		return err
	}
	now := time.Now()
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		if _, err := hex.DecodeString(name); err != nil || len(name) != 64 || !entry.IsDir() {
			continue
		}
		if err := c.maintainEntry(ctx, name, now, maxPinAge); err != nil && !errors.Is(err, errBusy) && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return ctx.Err()
}

func (c *Cache) maintainEntry(ctx context.Context, name string, now time.Time, maxPinAge time.Duration) error {
	lock, err := c.lock(ctx, name, true, false)
	if err != nil {
		return err
	}
	defer lock.Close()

	dir := c.entry(name)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		return err
	}
	origModTime := info.ModTime()
	defer func() { _ = os.Chtimes(dir, origModTime, origModTime) }()

	cfg := localConfig(dir)
	if maxPinAge > 0 {
		out, err := gitexec.Run(ctx, cfg, nil, "for-each-ref", "--format=%(refname)", pinRefPrefix)
		if err != nil {
			return err
		}
		var packedModTime *time.Time
		if pInfo, pErr := os.Stat(filepath.Join(dir, "packed-refs")); pErr == nil {
			t := pInfo.ModTime()
			packedModTime = &t
		}
		// Git can hold one lock file per ref during a transaction. Bound
		// the batch size even when thousands of pins expire together.
		const batchSize = 128
		var deletes strings.Builder
		pending := 0
		flush := func() error {
			if pending == 0 {
				return nil
			}
			_, err := gitexec.Run(ctx, cfg, []byte(deletes.String()), "update-ref", "--stdin")
			deletes.Reset()
			pending = 0
			return err
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if err := ctx.Err(); err != nil {
				return err
			}
			ref := strings.TrimSpace(line)
			if !strings.HasPrefix(ref, pinRefPrefix) {
				continue
			}
			rel := filepath.FromSlash(ref)
			var pinTime time.Time
			if rInfo, rErr := os.Stat(filepath.Join(dir, rel)); rErr == nil {
				pinTime = rInfo.ModTime()
			} else if packedModTime != nil {
				pinTime = *packedModTime
			} else {
				continue
			}
			if now.Sub(pinTime) > maxPinAge {
				deletes.WriteString("delete ")
				deletes.WriteString(ref)
				deletes.WriteByte('\n')
				pending++
				if pending == batchSize {
					if err := flush(); err != nil {
						return err
					}
				}
			}
		}
		if err := flush(); err != nil {
			return err
		}
	}
	// Background GC would outlive the exclusive file lock.
	_, err = gitexec.Run(ctx, cfg, nil, "-c", "gc.autoDetach=false", "gc", "--auto")
	return err
}

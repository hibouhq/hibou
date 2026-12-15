package gitmirror

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

var errBusy = errors.New("mirror in use")
var ErrCapacity = errors.New("mirror cache cannot meet the requested byte limit")

type candidate struct {
	name string
	last time.Time
	size int64
}

// Trim evicts idle mirrors in least-recently-used order. The caller budgets
// active scratch separately. Concurrent writes can increase usage again.
func (c *Cache) Trim(ctx context.Context, limit int64) error {
	_, err := c.TrimWithUsage(ctx, limit)
	return err
}

// TrimWithUsage returns the remaining byte estimate from the eviction pass.
// The estimate is valid on success and when busy entries cause ErrCapacity.
func (c *Cache) TrimWithUsage(ctx context.Context, limit int64) (int64, error) {
	if limit < 0 {
		return 0, ErrCapacity
	}
	guard, err := c.lock(ctx, "trim", true, true)
	if err != nil {
		return 0, err
	}
	defer guard.Close()
	root, err := os.OpenRoot(filepath.Join(c.root, "entries"))
	if err != nil {
		return 0, err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return 0, err
	}
	var total int64
	var candidates []candidate
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		name := entry.Name()
		if _, err := hex.DecodeString(name); err != nil || len(name) != 64 || !entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return 0, err
		}
		item := candidate{name: name, last: info.ModTime()}
		err = fs.WalkDir(root.FS(), name, func(_ string, d fs.DirEntry, err error) error {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			if d.Type().IsRegular() {
				info, err := d.Info()
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				if err != nil {
					return err
				}
				item.size += info.Size()
			}
			return ctx.Err()
		})
		if err != nil {
			return 0, err
		}
		candidates = append(candidates, item)
		total += item.size
	}
	if total <= limit {
		return total, ctx.Err()
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].last.Before(candidates[j].last) })
	for _, item := range candidates {
		if total <= limit {
			return total, nil
		}
		err := c.evict(ctx, root, item)
		if errors.Is(err, errBusy) {
			continue
		}
		if err != nil {
			return 0, err
		}
		total -= item.size
	}
	if total > limit {
		return total, ErrCapacity
	}
	return total, ctx.Err()
}

func (c *Cache) evict(ctx context.Context, root *os.Root, item candidate) error {
	lock, err := c.lock(ctx, item.name, true, false)
	if err != nil {
		return err
	}
	defer lock.Close()
	info, err := root.Lstat(item.name)
	if err != nil {
		return err
	}
	if !info.IsDir() || !item.last.Equal(info.ModTime()) {
		return errBusy
	}
	return root.RemoveAll(item.name)
}

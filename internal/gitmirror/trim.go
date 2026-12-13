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
	if limit < 0 {
		return ErrCapacity
	}
	guard, err := c.lock(ctx, "trim", true, true)
	if err != nil {
		return err
	}
	defer guard.Close()
	entries, err := os.ReadDir(filepath.Join(c.root, "entries"))
	if err != nil {
		return err
	}
	var total int64
	var candidates []candidate
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		if _, err := hex.DecodeString(name); err != nil || len(name) != 64 || !entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		item := candidate{name: name, last: info.ModTime()}
		err = filepath.WalkDir(c.entry(name), func(_ string, d fs.DirEntry, err error) error {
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
			return err
		}
		candidates = append(candidates, item)
		total += item.size
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].last.Before(candidates[j].last) })
	for _, item := range candidates {
		if total <= limit {
			return nil
		}
		err := c.evict(ctx, item)
		if errors.Is(err, errBusy) {
			continue
		}
		if err != nil {
			return err
		}
		total -= item.size
	}
	if total > limit {
		return ErrCapacity
	}
	return ctx.Err()
}

func (c *Cache) evict(ctx context.Context, item candidate) error {
	lock, err := c.lock(ctx, item.name, true, false)
	if err != nil {
		return err
	}
	defer lock.Close()
	dir := c.entry(item.name)
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || !item.last.Equal(info.ModTime()) {
		return errBusy
	}
	return os.RemoveAll(dir)
}

//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package gitmirror

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// The lock inode outlives the evictable entry. A fresh open file description
// per acquisition prevents a departing reader from unlocking a peer.
func (c *Cache) lock(ctx context.Context, name string, exclusive, wait bool) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if name != "trim" {
		if len(name) != 64 {
			return nil, os.ErrInvalid
		}
		if _, err := hex.DecodeString(name); err != nil {
			return nil, os.ErrInvalid
		}
	}
	// Do not follow even an in-directory symlink to another key's lock.
	lockPath := filepath.Clean(filepath.Join(c.root, "locks", name))
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	op := syscall.LOCK_SH
	if exclusive {
		op = syscall.LOCK_EX
	}
	for {
		if err = ctx.Err(); err != nil {
			break
		}
		err = syscall.Flock(int(file.Fd()), op|syscall.LOCK_NB)
		if err == nil {
			return file, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			break
		}
		if !wait {
			err = errBusy
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(15 * time.Millisecond):
		}
	}
	file.Close()
	return nil, err
}

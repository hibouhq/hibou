//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package gitmirror

import (
	"context"
	"errors"
	"os"
)

func (c *Cache) lock(context.Context, string, bool, bool) (*os.File, error) {
	return nil, errors.New("shared Git mirrors require file locking on this platform")
}

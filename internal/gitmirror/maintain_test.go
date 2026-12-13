//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package gitmirror

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/gitexec"
)

func TestMaintainExpiresPinsAndRunsGC(t *testing.T) {
	cache, key, commitA, fill := fixture(t)

	err := cache.WithCommit(context.Background(), key, commitA, func(ctx context.Context, dir, commit string) error {
		if err := fill(ctx, dir, commit); err != nil {
			return err
		}
		_, err := gitexec.Run(ctx, localConfig(dir), nil, "update-ref", "refs/hibou/commits/"+commit, commit)
		return err
	}, noop)
	if err != nil {
		t.Fatal(err)
	}

	name, _ := key.name()
	entryDir := cache.entry(name)
	pinFile := filepath.Join(entryDir, "refs", "hibou", "commits", commitA)
	old := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(pinFile, old, old); err != nil {
		t.Fatal(err)
	}
	entryOld := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(entryDir, entryOld, entryOld); err != nil {
		t.Fatal(err)
	}

	// Hold a shared reader lock: Maintain must skip the busy entry.
	lock, err := cache.lock(context.Background(), name, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Maintain(context.Background(), 7*24*time.Hour); err != nil {
		lock.Close()
		t.Fatal(err)
	}
	lock.Close()
	if _, err := os.Stat(pinFile); err != nil {
		t.Fatalf("pin pruned while reader lock held: %v", err)
	}

	// Now entry is idle: Maintain must prune the expired pin and preserve entry mtime.
	if err := cache.Maintain(context.Background(), 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pinFile); !os.IsNotExist(err) {
		t.Fatalf("expired pin still exists: %v", err)
	}
	info, err := os.Lstat(entryDir)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(entryOld) {
		t.Fatalf("Maintain altered LRU mtime: got %v, want %v", info.ModTime(), entryOld)
	}
	if cache.UsageBytes() <= 0 {
		t.Fatal("UsageBytes() = 0, want > 0")
	}
}

func TestWithHistoryMirrorConcurrentReadersAndIsolation(t *testing.T) {
	cache, key, commitA, _ := fixture(t)
	src := filepath.Join(filepath.Dir(cache.root), "src")

	cName, _ := key.name()
	hName, _ := key.historyName()
	if cName == hName {
		t.Fatal("commit and history mirror names collide")
	}

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- cache.WithHistoryMirror(context.Background(), key, func(ctx context.Context, dir string) error {
				if _, err := os.Stat(filepath.Join(dir, "HEAD")); err == nil {
					return nil
				}
				_, err := gitexec.Run(ctx, gitexec.Config{LocalOnly: false}, nil, "clone", "--mirror", src, dir)
				return err
			}, func(ctx context.Context, dir string) error {
				out, err := gitexec.Run(ctx, localConfig(dir), nil, "rev-parse", commitA)
				if err != nil {
					return err
				}
				if strings.TrimSpace(string(out)) != commitA {
					t.Errorf("rev-parse = %q, want %s", strings.TrimSpace(string(out)), commitA)
				}
				return nil
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

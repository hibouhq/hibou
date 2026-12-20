package fouineclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveFouineCachesByChecksum(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	t.Setenv("LOCALAPPDATA", cache)
	key := runtime.GOOS + "/" + runtime.GOARCH
	type release struct {
		checksum string
		body     string
	}
	var current atomic.Pointer[release]
	var downloads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := current.Load()
		switch r.URL.Path {
		case "/api/v1/bin/version":
			_, _ = fmt.Fprintf(w, `{"data":{"version":"same-hibou","fouine":{"version":"same-version","sha256":{%q:%q}}}}`, key, rel.checksum)
		case "/api/v1/bin/fouine/" + key:
			downloads.Add(1)
			_, _ = io.WriteString(w, rel.body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	checkCache := func(path, checksum, body string) error {
		if filepath.Base(filepath.Dir(path)) != checksum {
			return fmt.Errorf("cache path %q has the wrong checksum directory", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(data) != body {
			return fmt.Errorf("cache at %q contains %q, want %q", path, data, body)
		}
		return nil
	}
	first := release{checksum: sha256HexBytes([]byte("first binary")), body: "first binary"}
	second := release{checksum: sha256HexBytes([]byte("second binary")), body: "second binary"}
	current.Store(&first)
	firstPath, err := resolveFouineFromHibouServer(ctx, server.URL)
	if err != nil {
		t.Fatal(err)
	}

	current.Store(&second)
	const clients = 6
	results := make(chan error, clients)
	for range clients {
		go func() {
			path, err := resolveFouineFromHibouServer(ctx, server.URL)
			if err == nil {
				err = checkCache(path, second.checksum, second.body)
			}
			results <- err
		}()
	}
	for range clients {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if err := checkCache(firstPath, first.checksum, first.body); err != nil {
		t.Fatal(err)
	}

	// A rollback reuses the already verified artifact.
	fouineRoot := filepath.Dir(filepath.Dir(firstPath))
	secondPath := filepath.Join(fouineRoot, second.checksum, filepath.Base(firstPath))
	for i, path := range []string{firstPath, secondPath} {
		past := time.Unix(int64(100+i*10), 0)
		if err := os.Chtimes(path, past, past); err != nil {
			t.Fatal(err)
		}
	}
	count := downloads.Load()
	current.Store(&first)
	if path, err := resolveFouineFromHibouServer(ctx, server.URL); path != firstPath || err != nil {
		t.Fatalf("rollback returned %q, %v", path, err)
	}
	if path := findLatestCachedFouine(); path != firstPath {
		t.Fatalf("offline after rollback returned %q, want %q", path, firstPath)
	}
	current.Store(&release{checksum: strings.Repeat("../", 21) + "/", body: "invalid"})
	if _, err := resolveFouineFromHibouServer(ctx, server.URL); err == nil || !strings.Contains(err.Error(), "invalid fouine checksum") {
		t.Fatalf("malformed checksum returned %v", err)
	}
	if got := downloads.Load(); got != count {
		t.Fatalf("rollback or malformed checksum caused %d additional downloads", got-count)
	}
	current.Store(&release{checksum: sha256HexBytes([]byte("expected bytes")), body: "different bytes"})
	if path, err := Resolve(ctx, "", server.URL); path != "" || err == nil || !strings.Contains(err.Error(), "fouine checksum mismatch") {
		t.Fatalf("changed binary returned %q, %v", path, err)
	}

	legacy := filepath.Join(fouineRoot, "legacy-version")
	if err := os.Mkdir(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, filepath.Base(firstPath)), []byte("legacy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondPath, []byte("corrupted"), 0o700); err != nil {
		t.Fatal(err)
	}
	if path := findLatestCachedFouine(); path != firstPath {
		t.Fatalf("offline cache returned %q, want %q", path, firstPath)
	}
}

func sha256HexBytes(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func TestResolveRejectsCrossOriginRedirects(t *testing.T) {
	var externalRequests atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		externalRequests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer external.Close()

	for _, redirectMetadata := range []bool{true, false} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/bin/version" && !redirectMetadata {
				key := runtime.GOOS + "/" + runtime.GOARCH
				_, _ = fmt.Fprintf(w, `{"data":{"fouine":{"sha256":{%q:%q}}}}`, key, sha256HexBytes([]byte("redirected asset")))
				return
			}
			http.Redirect(w, r, external.URL, http.StatusTemporaryRedirect)
		}))
		t.Cleanup(server.Close)

		if path, err := Resolve(context.Background(), "", server.URL); path != "" || !errors.Is(err, errFouineIntegrity) {
			t.Fatalf("redirect returned %q, %v", path, err)
		}
	}
	if got := externalRequests.Load(); got != 0 {
		t.Fatalf("external origin received %d requests", got)
	}
}

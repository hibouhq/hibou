package cmd

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
)

func TestDiffGetsFouineFromConfiguredServerAndReusesItOffline(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("HIBOU_FOUINE_PATH", "")
	oldOffline, oldPath := diffOffline, diffFouinePath
	t.Cleanup(func() { diffOffline, diffFouinePath = oldOffline, oldPath })
	diffOffline, diffFouinePath = false, ""
	binary := []byte("fouine binary fixture")
	key := runtime.GOOS + "/" + runtime.GOARCH
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/api/v1/bin/version":
			_, _ = fmt.Fprintf(w, `{"data":{"fouine":{"sha256":{%q:"%x"}}}}`, key, sha256.Sum256(binary))
		case "/api/v1/bin/fouine/" + key:
			_, _ = w.Write(binary)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	t.Setenv("HIBOU_SERVER", server.URL)

	path, err := resolveCLIFouineBinary(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != string(binary) {
		t.Fatalf("cached bytes = %q, err = %v", data, err)
	}

	diffOffline = true
	offlinePath, err := resolveCLIFouineBinary(context.Background())
	if err != nil || offlinePath != path {
		t.Fatalf("offline resolution = %q, %v, want %q", offlinePath, err, path)
	}
	if count := requests.Load(); count != 2 {
		t.Fatalf("requests = %d, want 2", count)
	}
}

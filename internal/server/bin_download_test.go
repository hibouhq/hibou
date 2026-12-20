package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFouineDownloadRequiresVerifiedRelease(t *testing.T) {
	s := &Server{}
	res := httptest.NewRecorder()
	s.handleBinVersion(res, httptest.NewRequest(http.MethodGet, "/api/v1/bin/version", nil))
	var response struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if _, found := response.Data["fouine"]; found {
		t.Fatalf("unexpected Fouine metadata without a verified release: %s", res.Body)
	}
	res = httptest.NewRecorder()
	s.handleFouineBinDownload(res, httptest.NewRequest(http.MethodGet, "/api/v1/bin/fouine/linux/amd64", nil))
	if res.Code != http.StatusNotFound {
		t.Fatalf("download status = %d, want %d", res.Code, http.StatusNotFound)
	}
}

// The checksum is computed once per file version and follows a replaced
// binary (new size or mtime), so an upgrade never serves a stale digest.
func TestBinChecksumFollowsReplacedBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), binFilename("linux", "amd64"))
	want := func(content string) string {
		sum := sha256.Sum256([]byte(content))
		return hex.EncodeToString(sum[:])
	}
	if err := os.WriteFile(path, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if sum, ok := binChecksum(path); !ok || sum != want("v1") {
		t.Fatalf("first checksum = %q, %v", sum, ok)
	}
	if err := os.WriteFile(path, []byte("v2-longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if sum, ok := binChecksum(path); !ok || sum != want("v2-longer") {
		t.Fatalf("replaced binary checksum = %q, %v", sum, ok)
	}
	if _, ok := binChecksum(filepath.Join(filepath.Dir(path), "missing")); ok {
		t.Fatal("a missing binary has no checksum")
	}
}

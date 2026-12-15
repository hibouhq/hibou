package licenserecovery

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/licenseclassifier/v2/assets"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/hibouhq/hibou/internal/license"
)

func TestGoArchiveRecovery(t *testing.T) {
	dir := t.TempDir()
	const file = "example.org/!lib/@v/v1.2.3.zip"
	full := filepath.Join(dir, file)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		t.Fatal(err)
	}
	text, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	z := zip.NewWriter(&data)
	for name, body := range map[string][]byte{"LICENSE": text, "lib.go": []byte("package lib"), "nested/LICENSE": []byte("unrelated")} {
		f, err := z.Create("example.org/Lib@v1.2.3/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	sum, err := dirhash.HashZip(full, dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	c := Candidate{Name: "example.org/Lib", Version: "v1.2.3", Ecosystem: "go", PURL: "pkg:golang/example.org/Lib@v1.2.3", Binding: license.Binding{Origin: "go", Integrity: sum}}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/"+file || r.URL.RawQuery != "" {
			t.Errorf("path %s", r.URL)
		}
		_, _ = w.Write(data.Bytes())
	}))
	defer srv.Close()
	cfg := Config{GoProxyURL: srv.URL, GoArchiveDir: dir}
	check := func(want string, count int32) {
		t.Helper()
		res := New(cfg, nil).Recover(t.Context(), c)
		if res.Reason != want || calls.Load() != count {
			t.Fatalf("got %+v, calls %d", res, calls.Load())
		}
		if want == "" && (strings.Join(res.Licenses, ",") != "MIT" || res.Evidence["files"] == nil) {
			t.Fatal(res)
		}
		if want != "" && (len(res.Licenses) > 0 || res.Evidence["files"] != nil) {
			t.Fatal("unverified evidence")
		}
	}
	check("", 0)
	cfg.GoArchiveDir = ""
	check(ReasonNotFound, 0)
	c.GoProxyApproved = true
	check("", 1)
	c.Binding.Integrity = "h1:" + strings.Repeat("A", 43) + "="
	check(ReasonIntegrityMismatch, 2)
	c.Binding.Integrity = sum
	c.Name = "example.org/Other"
	c.PURL = "pkg:golang/example.org/Other@v1.2.3"
	cfg.GoArchiveDir = dir
	if _, _, ok := goArchiveEvidence(t.Context(), data.Bytes(), "example.org/Other@v1.2.3/"); ok {
		t.Fatal("wrong root accepted")
	}
	if res := New(cfg, []string{"*"}).Recover(t.Context(), c); res.Reason != "private_scope" || calls.Load() != 2 {
		t.Fatal(res)
	}
}

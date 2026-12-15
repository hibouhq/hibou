package licenserecovery

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/notices"
)

func TestPrefetchRegistryArchives(t *testing.T) {
	for _, tc := range []struct{ origin, name, purl, target, file string }{
		{"maven", "org.example:demo", "pkg:maven/org.example/demo@1", "/org/example/demo/1/demo-1.jar", "META-INF/LICENSE"},
		{"nuget", "demo", "pkg:nuget/demo@1", "/demo/1/demo.1.nupkg", "LICENSE"},
		{"pypi", "demo", "pkg:pypi/demo@1", "/demo.whl", "demo-1.dist-info/licenses/LICENSE"},
		{"rubygems", "demo", "pkg:gem/demo@1", "/gems/demo-1.gem", "LICENSE"},
	} {
		t.Run(tc.origin, func(t *testing.T) {
			var buf bytes.Buffer
			if tc.origin == "rubygems" {
				payload, _ := buildCrateArchive(t, []struct {
					name     string
					content  []byte
					typeflag byte
					size     int64
				}{{name: "LICENSE", content: []byte("Example")}})
				w := tar.NewWriter(&buf)
				if err := w.WriteHeader(&tar.Header{Name: "data.tar.gz", Size: int64(len(payload))}); err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write(payload); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				w := zip.NewWriter(&buf)
				for _, file := range []string{tc.file, "vendor/other/LICENSE"} {
					f, err := w.Create(file)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := f.Write([]byte("Example")); err != nil {
						t.Fatal(err)
					}
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
			}
			sum := sha256.Sum256(buf.Bytes())
			hash := hex.EncodeToString(sum[:])
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/pypi/demo/1/json":
					_, _ = fmt.Fprintf(w, `{"info":{"name":"demo","version":"1"},"urls":[{"digests":{"sha256":"%s"},"url":"http://%s/demo.whl"}]}`, hash, r.Host)
				case tc.target:
					_, _ = w.Write(buf.Bytes())
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
			}))
			defer server.Close()
			cfg := Config{MavenRegistryURL: server.URL, NuGetRegistryURL: server.URL, PyPIRegistryURL: server.URL, RubyGemsRegistryURL: server.URL}
			c := Candidate{RequireTexts: true, Name: tc.name, Version: "1", PURL: tc.purl, Ecosystem: tc.origin, Binding: license.Binding{Origin: tc.origin, Integrity: hash}}
			r := New(cfg, nil)
			got := r.Recover(t.Context(), c)
			files, _ := got.Evidence["files"].([]notices.File)
			if len(files) != 1 || files[0].Path != tc.file || files[0].Text != "Example" {
				t.Fatalf("files: %+v", got)
			}
			c.Binding.Integrity = strings.Repeat("a", 64)
			if bad := r.Recover(t.Context(), c); bad.Evidence["files"] != nil || bad.Reason == "" {
				t.Fatal("accepted wrong archive")
			}
		})
	}
}

func TestPrefetchPinnedGitPackage(t *testing.T) {
	commit := strings.Repeat("a", 40)
	sha := func(n int) string { return fmt.Sprintf("%040d", n) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/public/mono/git/trees/" + commit:
			_, _ = fmt.Fprintf(w, `{"tree":[
 {"type":"blob","mode":"100644","path":"one/package.json","sha":"%s"},
 {"type":"blob","mode":"100644","path":"two/package.json","sha":"%s"},
 {"type":"blob","mode":"100644","path":"one/LICENSE","sha":"%s"},
 {"type":"blob","mode":"100644","path":"two/LICENSE","sha":"%s"},
 {"type":"blob","mode":"120000","path":"two/NOTICE","sha":"%s"}]}`, sha(1), sha(2), sha(3), sha(4), sha(5))
		case "/repos/public/mono/git/blobs/" + sha(1):
			_, _ = w.Write([]byte(`{"name":"one","version":"1"}`))
		case "/repos/public/mono/git/blobs/" + sha(2):
			_, _ = w.Write([]byte(`{"name":"two","version":"1"}`))
		case "/repos/public/mono/git/blobs/" + sha(4):
			_, _ = w.Write([]byte("Second license"))
		default:
			t.Errorf("unexpected request %s", r.URL)
		}
	}))
	defer server.Close()
	c := Candidate{RequireTexts: true, Name: "two", Version: "1", PURL: "pkg:npm/two@1", Ecosystem: "npm", Binding: license.Binding{Origin: "github.com", Repository: "public/mono", Commit: commit, Path: "private/project/package-lock.json"}}
	got := New(Config{GitHubAPIURL: server.URL}, nil).Recover(t.Context(), c)
	files, _ := got.Evidence["files"].([]notices.File)
	if got.Evidence["path"] != "two/package.json" || len(files) != 1 || files[0].Text != "Second license" {
		t.Fatalf("git: %+v", got)
	}
}

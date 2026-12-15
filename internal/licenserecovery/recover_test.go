package licenserecovery

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/licenseresolve"
)

func buildCrateArchive(t *testing.T, entries []struct {
	name     string
	content  []byte
	typeflag byte
	size     int64
}) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		sz := int64(len(e.content))
		if e.size > 0 {
			sz = e.size
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     sz,
			Typeflag: tf,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.content) > 0 {
			if _, err := tw.Write(e.content); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestRecoverNoRoutesMakesZeroRequests(t *testing.T) {
	t.Parallel()
	r := New(Config{}, nil)
	res := r.Recover(t.Context(), Candidate{
		Name:      "serde",
		Version:   "1.0.219",
		Ecosystem: "cargo",
		PURL:      "pkg:cargo/serde@1.0.219",
		Binding:   license.Binding{Origin: "crates.io", Integrity: strings.Repeat("a", 64)},
	})
	if res.Reason != licenseresolve.ReasonProviderDisabled || len(res.Licenses) != 0 {
		t.Fatalf("got %+v, want provider_disabled", res)
	}
}

func TestRecoverRedirectRejected(t *testing.T) {
	t.Parallel()
	var targetHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/evil", http.StatusFound)
	}))
	defer primary.Close()

	r := New(Config{NpmRegistryURL: primary.URL}, nil)
	res := r.Recover(t.Context(), Candidate{
		Name:      "lodash",
		Version:   "4.17.21",
		Ecosystem: "npm",
		PURL:      "pkg:npm/lodash@4.17.21",
		Binding:   license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-4jS4tKklvgkRbvSCXtEs3XCBWMgaOS8Px0IPo+SFV2+rC2PS8aX/PNVqgM8Ibk8SlW09GlMp1IgKcYHjrpNifA=="},
	})
	if res.Reason != ReasonProviderUnavailable {
		t.Fatalf("got %+v, want provider_unavailable on cross-host redirect", res)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d requests, want 0", targetHits.Load())
	}
}

func TestRecoverCargoCases(t *testing.T) {
	t.Parallel()
	validCrate, validSum := buildCrateArchive(t, []struct {
		name     string
		content  []byte
		typeflag byte
		size     int64
	}{
		{name: "serde-1.0.219/Cargo.toml", content: []byte("[package]\nname = \"serde\"\nversion = \"1.0.219\"\nlicense = \"MIT/Apache-2.0\"\n")},
	})
	traversalCrate, traversalSum := buildCrateArchive(t, []struct {
		name     string
		content  []byte
		typeflag byte
		size     int64
	}{
		{name: "../evil.txt", content: []byte("oops")},
	})

	var requests []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		switch r.URL.Path {
		case "/index/se/rd/serde":
			fmt.Fprintf(w, "{\"name\":\"serde\",\"vers\":\"1.0.219\",\"cksum\":%q}\n", validSum)
		case "/dl/serde/serde-1.0.219.crate":
			_, _ = w.Write(validCrate)
		case "/index/tr/av/traversal":
			fmt.Fprintf(w, "{\"name\":\"traversal\",\"vers\":\"0.1.0\",\"cksum\":%q}\n", traversalSum)
		case "/dl/traversal/traversal-0.1.0.crate":
			_, _ = w.Write(traversalCrate)
		case "/index/bi/gb/bigbox":
			fmt.Fprintf(w, "{\"name\":\"bigbox\",\"vers\":\"0.1.0\",\"cksum\":%q}\n", strings.Repeat("b", 64))
		case "/dl/bigbox/bigbox-0.1.0.crate":
			// Exceed 20 MiB download cap.
			chunk := bytes.Repeat([]byte("A"), 1<<20)
			for range 21 {
				_, _ = w.Write(chunk)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := New(Config{
		CargoIndexURL:    srv.URL + "/index",
		CargoDownloadURL: srv.URL + "/dl",
	}, nil)

	// Success: only coordinates appear in paths, Cargo "/" normalizes to OR.
	res := r.Recover(t.Context(), Candidate{
		Name: "serde", Version: "1.0.219", Ecosystem: "cargo", PURL: "pkg:cargo/serde@1.0.219",
		Binding: license.Binding{Origin: "crates.io", Integrity: validSum},
	})
	if res.Reason != "" || len(res.Licenses) != 1 || res.Licenses[0] != "MIT OR Apache-2.0" {
		t.Fatalf("cargo success = %+v", res)
	}
	if len(requests) != 2 || requests[0] != "/index/se/rd/serde" || requests[1] != "/dl/serde/serde-1.0.219.crate" {
		t.Fatalf("unexpected cargo requests: %v", requests)
	}

	// Checksum mismatch vs index.
	res = r.Recover(t.Context(), Candidate{
		Name: "serde", Version: "1.0.219", Ecosystem: "cargo", PURL: "pkg:cargo/serde@1.0.219",
		Binding: license.Binding{Origin: "crates.io", Integrity: strings.Repeat("0", 64)},
	})
	if res.Reason != ReasonIntegrityMismatch || len(res.Licenses) != 0 {
		t.Fatalf("cargo mismatch = %+v, want integrity_mismatch", res)
	}

	// Tar traversal rejected.
	res = r.Recover(t.Context(), Candidate{
		Name: "traversal", Version: "0.1.0", Ecosystem: "cargo", PURL: "pkg:cargo/traversal@0.1.0",
		Binding: license.Binding{Origin: "crates.io", Integrity: traversalSum},
	})
	if res.Reason != ReasonArtifactUnavailable || len(res.Licenses) != 0 {
		t.Fatalf("cargo traversal = %+v, want artifact_unavailable", res)
	}

	// Oversized archive rejected.
	res = r.Recover(t.Context(), Candidate{
		Name: "bigbox", Version: "0.1.0", Ecosystem: "cargo", PURL: "pkg:cargo/bigbox@0.1.0",
		Binding: license.Binding{Origin: "crates.io", Integrity: strings.Repeat("b", 64)},
	})
	if res.Reason != ReasonArtifactUnavailable || len(res.Licenses) != 0 {
		t.Fatalf("cargo oversized = %+v, want artifact_unavailable", res)
	}
}

func TestRecoverNPMAndGitHubCases(t *testing.T) {
	t.Parallel()
	var npmCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.RawPath {
		case "/npm/@scope%2fname/1.0.0":
			npmCalls.Add(1)
			_, _ = w.Write([]byte(`{"name":"@scope/name","version":"1.0.0","license":{"type":"MIT"},"dist":{"integrity":"sha512-ECWb/hpBBY5GcdBaO5Yrd0xLFpRrQEC8BVBZ0YWdXxXsTX8Byj91YWMtAK3WEi0zcCKhURdOW5zr9DAlS46fpw=="}}`))
		default:
			switch r.URL.Path {
			case "/npm/throttled/1.0.0":
				w.WriteHeader(http.StatusTooManyRequests)
			case "/gh/repos/acme/crate/contents/Cargo.toml":
				_, _ = w.Write([]byte("[package]\nname = \"wrong-name\"\nversion = \"1.0.0\"\nlicense = \"MIT\"\n"))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}
	}))
	defer srv.Close()

	r := New(Config{
		NpmRegistryURL: srv.URL + "/npm",
		GitHubAPIURL:   srv.URL + "/gh",
	}, nil)

	// Scoped npm success.
	res := r.Recover(t.Context(), Candidate{
		Name: "@scope/name", Version: "1.0.0", Ecosystem: "npm", PURL: "pkg:npm/%40scope/name@1.0.0",
		Binding: license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-ECWb/hpBBY5GcdBaO5Yrd0xLFpRrQEC8BVBZ0YWdXxXsTX8Byj91YWMtAK3WEi0zcCKhURdOW5zr9DAlS46fpw=="},
	})
	if res.Reason != "" || len(res.Licenses) != 1 || res.Licenses[0] != "MIT" {
		t.Fatalf("npm scoped success = %+v", res)
	}

	// SHA-1 only rejected without HTTP call.
	before := npmCalls.Load()
	res = r.Recover(t.Context(), Candidate{
		Name: "@scope/name", Version: "1.0.0", Ecosystem: "npm", PURL: "pkg:npm/%40scope/name@1.0.0",
		Binding: license.Binding{Origin: "registry.npmjs.org", Integrity: "sha1-weak=="},
	})
	if res.Reason != licenseresolve.ReasonUnverifiedIdentity || npmCalls.Load() != before {
		t.Fatalf("npm sha1-only = %+v calls=%d/%d", res, npmCalls.Load(), before)
	}

	// Integrity mismatch.
	res = r.Recover(t.Context(), Candidate{
		Name: "@scope/name", Version: "1.0.0", Ecosystem: "npm", PURL: "pkg:npm/%40scope/name@1.0.0",
		Binding: license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-SoDN1KTIIw7BrNLOO2E5gZ6RT0203EbsYh0K3YjV4wVLQ4NZusWZ/B4QHaOenS/iO5/dViWJP2p5+YIScDRiKg=="},
	})
	if res.Reason != ReasonIntegrityMismatch {
		t.Fatalf("npm integrity mismatch = %+v, want integrity_mismatch", res)
	}

	// 429 -> provider_unavailable.
	res = r.Recover(t.Context(), Candidate{
		Name: "throttled", Version: "1.0.0", Ecosystem: "npm", PURL: "pkg:npm/throttled@1.0.0",
		Binding: license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-QNOA2S9TrRLPIZRZaHSpF58e4/kuj3yZS/lNsykau4nD/zUe0rkRMBV/x9MvhCztS5mKnebg4B2YeijZaTTmzA=="},
	})
	if res.Reason != ReasonProviderUnavailable {
		t.Fatalf("npm 429 = %+v, want provider_unavailable", res)
	}

	// GitHub manifest name mismatch.
	res = r.Recover(t.Context(), Candidate{
		Name: "expected", Version: "1.0.0", Ecosystem: "cargo", PURL: "pkg:cargo/expected@1.0.0",
		Binding: license.Binding{Origin: "github.com", Repository: "acme/crate", Commit: strings.Repeat("a", 40)},
	})
	if res.Reason != licenseresolve.ReasonUnverifiedIdentity {
		t.Fatalf("github mismatch = %+v, want unverified_identity", res)
	}
}

func TestInvalidRecoveryCoordinatesStayLocal(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer srv.Close()
	r := New(Config{NpmRegistryURL: srv.URL}, nil)
	c := Candidate{Name: "internal", Ecosystem: "npm", Version: "1", PURL: "pkg:npm/public@1", Binding: license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("A", 86) + "=="}}
	for _, name := range []string{"internal", "public"} {
		c.Name = name
		if name == "public" {
			c.Binding.Integrity = "sha512-invalid=="
		}
		if got := r.Recover(t.Context(), c); got.Reason != licenseresolve.ReasonUnverifiedIdentity || calls.Load() != 0 {
			t.Fatalf("unexpected result %+v calls %d", got, calls.Load())
		}
	}
}

func TestVerifiedNPMFileEvidence(t *testing.T) {
	data, _ := buildCrateArchive(t, []struct {
		name     string
		content  []byte
		typeflag byte
		size     int64
	}{
		{name: "package/package.json", content: []byte(`{"name":"demo","version":"1","license":"MIT"}`)},
		{name: "package/NOTICE", content: []byte("Copyright example")},
	})
	sum := sha512.Sum512(data)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/demo/1" {
			fmt.Fprintf(w, `{"name":"demo","version":"1","license":"SEE LICENSE IN LICENSE","dist":{"integrity":%q,"tarball":"http://%s/demo.tgz"}}`, sri, r.Host)
			return
		}
		w.Write(data)
	}))
	defer srv.Close()
	r := New(Config{NpmRegistryURL: srv.URL}, nil)
	c := Candidate{Name: "demo", Version: "1", Ecosystem: "npm", PURL: "pkg:npm/demo@1", Binding: license.Binding{Origin: "registry.npmjs.org", Integrity: sri}}
	got := r.Recover(t.Context(), c)
	if got.Reason != "" || len(got.Licenses) != 1 || got.Licenses[0] != "MIT" || got.Evidence["files"] == nil {
		t.Fatalf("archive %+v", got)
	}
	if res := r.npmArchive(t.Context(), c, srv.URL+"/demo.tgz", "sha512-wrong"); res.Reason != ReasonIntegrityMismatch {
		t.Fatalf("bad archive accepted %+v", res)
	}
}

package licenserecovery

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/licenseresolve"
)

func TestRegistryDeclarations(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, tc := range []struct {
		origin, name, purl, path, body, want, bad, reason string
	}{
		{"maven", "org.example:widget", "pkg:maven/org.example/widget@1.2.3", "/org/example/widget/1.2.3/widget-1.2.3.pom",
			`<project><parent><groupId>org.example</groupId><version>1.2.3</version></parent><artifactId>widget</artifactId><licenses><license><name>Eclipse Public License 1.0</name></license></licenses></project>`, "EPL-1.0",
			`<project><groupId>org.example</groupId><artifactId>widget</artifactId><version>1.2.4</version><licenses><license><name>MIT</name></license></licenses></project>`, licenseresolve.ReasonUnverifiedIdentity},
		{"nuget", "Example.Lib", "pkg:nuget/Example.Lib@1.2.3", "/example.lib/1.2.3/example.lib.nuspec",
			`<package><metadata><id>Example.Lib</id><version>1.2.3</version><license type="expression">MIT OR Apache-2.0</license></metadata></package>`, "MIT OR Apache-2.0",
			`<package><metadata><id>Example.Lib</id><version>1.2.3</version><license type="file">MIT</license></metadata></package>`, ReasonNoLicense},
		{"pypi", "Foo_Bar", "pkg:pypi/foo-bar@1.2.3", "/pypi/foo-bar/1.2.3/json",
			`{"info":{"name":"Foo.Bar","version":"1.2.3","license_expression":"MIT","license":"long prose"},"urls":[{"digests":{"sha256":"` + digest + `"}}]}`, "MIT",
			`{"info":{"name":"Foo.Bar","version":"1.2.3","license":"MIT"},"urls":[{"digests":{"sha256":"different"}}]}`, ReasonIntegrityMismatch},
		{"rubygems", "rake", "pkg:gem/rake@1.2.3", "/api/v2/rubygems/rake/versions/1.2.3.json",
			`{"name":"rake","version":"1.2.3","licenses":["MIT"],"sha":"` + digest + `"}`, "MIT",
			`{"name":"rake","version":"1.2.3","licenses":["MIT","Custom"],"sha":"` + digest + `"}`, ReasonNoLicense},
	} {
		t.Run(tc.origin, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() != tc.path {
					t.Errorf("path %s", r.URL)
				}
				if calls.Add(1) == 1 {
					_, _ = w.Write([]byte(tc.body))
				} else {
					_, _ = w.Write([]byte(tc.bad))
				}
			}))
			defer server.Close()
			cfg := Config{MavenRegistryURL: server.URL, NuGetRegistryURL: server.URL, PyPIRegistryURL: server.URL, RubyGemsRegistryURL: server.URL}
			c := Candidate{Name: tc.name, Version: "1.2.3", PURL: tc.purl, Ecosystem: tc.origin, Binding: license.Binding{Origin: tc.origin, Integrity: digest}}
			if licenseresolve.ValidPublicBinding(c.PURL, c.Binding) {
				t.Fatal("manual approval bypass")
			}
			if res := New(Config{}, nil).Recover(t.Context(), c); res.Reason != licenseresolve.ReasonProviderDisabled {
				t.Fatal(res)
			}
			if res := New(cfg, []string{"*"}).Recover(t.Context(), c); res.Reason != licenseresolve.ReasonPrivateScope {
				t.Fatal(res)
			}
			r := New(cfg, nil)
			invalid := c
			invalid.Binding.Integrity = "bad"
			if res := r.Recover(t.Context(), invalid); res.Reason != licenseresolve.ReasonUnverifiedIdentity {
				t.Fatal(res)
			}
			if calls.Load() != 0 {
				t.Fatal("unexpected disclosure")
			}
			if res := r.Recover(t.Context(), c); res.Reason != "" || strings.Join(res.Licenses, ",") != tc.want || res.Evidence["registry_verified"] != nil {
				t.Fatal(res)
			}
			if res := r.Recover(t.Context(), c); res.Reason != tc.reason || len(res.Licenses) != 0 {
				t.Fatal(res)
			}
		})
	}
}

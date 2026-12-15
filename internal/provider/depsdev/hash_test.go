package depsdev

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHashOnly(t *testing.T) {
	digest := base64.StdEncoding.EncodeToString(make([]byte, 64))
	for _, tc := range []struct {
		name            string
		status          int
		body            string
		matched, failed bool
	}{
		{"exact", 200, `{"results":[{"version":{"versionKey":{"system":"NPM","name":"other","version":"1"}}},{"version":{"versionKey":{"system":"NPM","name":"example","version":"1"},"licenses":["MIT"]}}]}`, true, false},
		{"alias", 200, `{"results":[{"version":{"versionKey":{"system":"NPM","name":"other","version":"1"}}}]}`, false, false},
		{"release", 200, `{"results":[{"version":{"versionKey":{"system":"NPM","name":"example","version":"2"}}}]}`, false, false},
		{"ecosystem", 200, `{"results":[{"version":{"versionKey":{"system":"CARGO","name":"example","version":"1"}}}]}`, false, false},
		{"miss", 404, "", false, false}, {"redirect", 302, "", false, true}, {"throttle", 429, "", false, true}, {"invalid", 200, "{}", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.URL.Path != "/v3/query" || len(q) != 2 || q.Get("hash.type") != "SHA512" || q.Get("hash.value") != digest {
					t.Errorf("unexpected request %s", r.URL)
				}
				w.Header().Set("Location", "/other")
				w.Header().Set("Retry-After", "90")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			got, err := New(srv.URL, nil).QueryHash(t.Context(), VersionKey{"NPM", "example", "1"}, "sha512-"+digest)
			if (err != nil) != tc.failed || got.Matched != tc.matched || (got.Matched && strings.Join(got.Licenses, ",") != "MIT") || (tc.status == 429 && (!got.Throttled || got.RetryAfter != 90*time.Second)) {
				t.Fatalf("got %+v %v", got, err)
			}
		})
	}
	if _, _, ok := ArtifactHash("NPM", "sha512-"+digest+" extra"); ok {
		t.Fatal("multiple tokens")
	}
}

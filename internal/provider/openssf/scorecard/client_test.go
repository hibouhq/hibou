package scorecard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProjectKey(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"https://github.com/Google/OSS-Fuzz.git", "github.com/google/oss-fuzz"},
		{"github.com/hibouhq/hibou", "github.com/hibouhq/hibou"},
		{"https://gitlab.com/group/project", ""},
		{"https://github.com/owner", ""},
		{"https://github.com/", ""},
	}
	for _, test := range tests {
		if got := ProjectKey(test.input); got != test.want {
			t.Errorf("ProjectKey(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestGetParsesScorecard(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/projects/github.com/hibouhq/hibou" {
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{
			"date":"2026-12-05T01:38:56Z",
			"repo":{"name":"github.com/hibouhq/hibou","commit":"abc123"},
			"scorecard":{"version":"v5.7.0"},
			"score":8.6,
			"checks":[{"name":"Maintained","score":10,"reason":"active"}]
		}`))
	}))
	defer server.Close()

	got, err := New(server.URL, server.Client()).Get(context.Background(), "https://github.com/hibouhq/hibou")
	if err != nil {
		t.Fatal(err)
	}
	if got.Score != 8.6 || got.ProjectKey != "github.com/hibouhq/hibou" || got.ScoredCommit != "abc123" {
		t.Fatalf("unexpected scorecard: %#v", got)
	}
	if len(got.Checks) != 1 || got.Checks[0].Name != "Maintained" || got.Checks[0].Score != 10 {
		t.Fatalf("unexpected checks: %#v", got.Checks)
	}
	if got.ScoredAt.UTC().Format(time.RFC3339) != "2026-12-05T01:38:56Z" {
		t.Fatalf("unexpected scored_at: %s", got.ScoredAt)
	}
}

func TestGetNotFoundIsDistinct(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()

	_, err := New(server.URL, server.Client()).Get(context.Background(), "github.com/hibouhq/hibou")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() error = %v, want ErrNotFound", err)
	}
}

func TestParseDateAcceptsCrawlDate(t *testing.T) {
	got, err := parseDate("2026-11-30")
	if err != nil {
		t.Fatal(err)
	}
	if got.Format(time.RFC3339) != "2026-11-30T00:00:00Z" {
		t.Fatalf("parseDate() = %s", got.Format(time.RFC3339))
	}
}

func TestGetDetailsExtractsNonEmptyCheckLines(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"date":"2026-12-05T01:38:56Z",
			"repo":{"name":"github.com/hibouhq/hibou","commit":"abc123"},
			"scorecard":{"version":"v5.7.0"},
			"score":8.6,
			"checks":[
				{"name":"Token-Permissions","score":0,"reason":"top-level write","details":["Warn: job permissions at .github/workflows/ci.yml:10",""]},
				{"name":"Maintained","score":10,"reason":"active","details":[]}
			]
		}`))
	}))
	defer server.Close()

	details, err := New(server.URL, server.Client()).GetDetails(context.Background(), "github.com/hibouhq/hibou")
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 1 || len(details["Token-Permissions"]) != 1 || details["Token-Permissions"][0] != "Warn: job permissions at .github/workflows/ci.yml:10" {
		t.Fatalf("unexpected details: %#v", details)
	}
}

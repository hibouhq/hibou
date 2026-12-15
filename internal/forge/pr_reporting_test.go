package forge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestGateDisplayText(t *testing.T) {
	for _, s := range []string{"(/ok-to-test)", "/q", "@bot", "atlantis plan", "BORS r+", "@équipe", "/123", "/-cmd", "/_action"} {
		got := neutralizeBotTriggers(s)
		if got == s || neutralizeBotTriggers(got) != got {
			t.Errorf("%q => %q", s, got)
		}
	}
	got := safeInlineCode("abc\r\n/\u202eq|`\u202e@bot")
	if strings.ContainsAny(got, "\n\r|\u202e") || strings.Count(got, "`") != 2 || strings.Contains(got, "/q") || strings.Contains(got, "@bot") {
		t.Error(got)
	}
	got = truncate(strings.Repeat("💡", 141), 140)
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) != 140 {
		t.Error("invalid truncated status")
	}
}

func TestGateCommentOwner(t *testing.T) {
	for _, tc := range []struct {
		key string
		get func(markedComment) int64
	}{
		{"performed_via_github_app", func(c markedComment) int64 { return c.App.ID }},
		{"author", func(c markedComment) int64 { return c.Author.ID }},
		{"user", func(c markedComment) int64 { return c.User.ID }},
	} {
		var comments []markedComment
		if err := json.Unmarshal([]byte(fmt.Sprintf(`[{"id":1,"body":"marker"},{"id":2,"body":"marker","%s":{"id":7}},{"id":3,"body":"marker","%s":{"id":8}}]`, tc.key, tc.key)), &comments); err != nil {
			t.Fatal(err)
		}
		if got := commentWithMarker(comments, "marker", 8, tc.get); got == nil || got.ID != 3 {
			t.Fatalf("%s: %+v", tc.key, got)
		}
		if commentWithMarker(comments, "marker", 0, tc.get) != nil {
			t.Fatal("missing author matched")
		}
	}
}

func TestGateCheckRunMatchesAppAndHead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") != "2" {
			w.Header().Set("Link", `</checks?page=2>; rel="next"`)
			fmt.Fprint(w, `{"check_runs":[{"id":1,"name":"hibou/security","head_sha":"abc","app":{"id":4}}]}`)
			return
		}
		fmt.Fprint(w, `{"check_runs":[{"id":1,"name":"hibou/security","head_sha":"abc","app":{"id":4}},{"id":2,"name":"hibou/security","head_sha":"old","app":{"id":1}},{"id":3,"name":"hibou/security","head_sha":"abc","app":{"id":1}}]}`)
	}))
	defer server.Close()
	g := NewGitHub("", "", "", WithAPIURL(server.URL), WithAppCredentials(1, testAppKeyPEM(t)))
	run, err := g.findCheckRun(context.Background(), "", "owner", "repo", "abc", securityStatusContext)
	if err != nil || run.ID != 3 {
		t.Fatalf("id=%d err=%v", run.ID, err)
	}
}

func TestGitLabPRReportingReads(t *testing.T) {
	branches, edits := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v4/user":
			fmt.Fprint(w, `{"id":7}`)
		case strings.HasSuffix(r.URL.Path, "/notes/2") && r.Method == http.MethodPut:
			edits++
			fmt.Fprint(w, "{}")
		case strings.HasSuffix(r.URL.Path, "/notes") && r.Method == http.MethodGet:
			if r.URL.Query().Get("page") == "1" {
				fmt.Fprint(w, `[{"id":1,"body":"marker","author":{"id":3}}]`)
				return
			}
			fmt.Fprint(w, `[{"id":2,"body":"marker","author":{"id":7}}]`)
		case strings.HasSuffix(r.URL.Path, "/merge_requests"):
			if r.URL.Query().Get("page") != "1" {
				fmt.Fprint(w, "[]")
				return
			}
			fmt.Fprint(w, `[{"iid":1,"state":"opened","sha":"a","target_branch":"main"},{"iid":2,"state":"opened","sha":"b","target_branch":"main"}]`)
		case strings.HasSuffix(r.URL.Path, "/branches/main"):
			branches++
			fmt.Fprint(w, `{"name":"main","commit":{"id":"target"}}`)
		default:
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	g := NewGitLab(server.URL, "", "", "")
	g.httpClient = server.Client()
	prs, err := g.ReadOpenPullRequests(context.Background(), "a", "b")
	if err != nil || len(prs) != 2 || prs[1].BaseSHA != "target" || branches != 1 {
		t.Fatalf("prs=%+v branches=%d err=%v", prs, branches, err)
	}
	if id, err := g.UpsertPRComment(context.Background(), "a", "b", 1, "marker", "body"); err != nil || id != "2" || edits != 1 {
		t.Fatalf("edits=%d err=%v", edits, err)
	}
}

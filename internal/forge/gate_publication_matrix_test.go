package forge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/store"
)

// The transport never dials a forge. These fixtures verify request shapes and
// persistence independently of live write access or installation permissions.
type publicationRecorder struct {
	t                             *testing.T
	kind                          string
	gate                          *gateContext
	calls, writes, creates, edits int
	owned                         string
	throttle, dropResponse        bool
}

func publicationProvider(kind string, client *http.Client) Provider {
	switch kind {
	case "github":
		return NewGitHub("fixture", "", "", WithHTTPClient(client), WithServerToken("fixture-token"))
	case "gitlab":
		p := NewGitLab("https://gitlab.example.org", "fixture", "", "", WithGitLabToken("fixture-token"))
		p.httpClient = client
		return p
	default:
		host := "https://forgejo.example.org"
		if kind == "codeberg" {
			host = "https://codeberg.org"
		}
		p := NewForgejo(host, "fixture", "", "", "fixture-token")
		p.httpClient = client
		return p
	}
}

func (rec *publicationRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	t, kind, g := rec.t, rec.kind, rec.gate
	if r.Body != nil {
		defer r.Body.Close()
	}
	path := "/api/v1/repos/acme/" + g.name
	self := "/api/v1/user"
	comments := path + "/issues/42/comments"
	update := path + "/issues/comments/71"
	method, author, field, state := "PATCH", "user", "context", "failure"
	switch kind {
	case "github":
		path = "/repos/acme/" + g.name
		self = "/user"
		comments = path + "/issues/42/comments"
		update = path + "/issues/comments/71"
	case "gitlab":
		path = "/api/v4/projects/acme%2F" + g.name
		self = "/api/v4/user"
		comments = path + "/merge_requests/42/notes"
		update = comments + "/71"
		method, author, field, state = "PUT", "author", "name", "failed"
	}
	statuses := path + "/statuses/" + g.snapshot.CommitSha
	rec.calls++
	uri := r.URL.EscapedPath()
	if kind == "codeberg" && r.URL.Host != "codeberg.org" {
		t.Fatalf("wrong host %s", r.URL.Host)
	}
	response := func(code int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	if rec.throttle {
		resp, _ := response(429, "busy")
		resp.Header.Set("Retry-After", "120")
		return resp, nil
	}
	var payload map[string]string
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
	}
	if uri == statuses && r.Method == http.MethodPost {
		if payload[field] != securityStatusContext || payload["state"] != state || payload["description"] != "blocked" {
			t.Fatalf("unexpected status %+v", payload)
		}
		rec.writes++
		return response(201, "{}")
	}
	switch {
	case uri == self && r.Method == http.MethodGet:
		return response(200, `{"id":7}`)
	case uri == comments && r.Method == http.MethodGet:
		page := r.URL.Query().Get("page")
		if kind == "github" && page == "" {
			page = "1"
		}
		switch page {
		case "1":
			// A different author copied the marker. Only the next page can
			// establish ownership, even if the body on page one matches.
			resp, err := response(200, fmt.Sprintf(`[{"id":51,"%s":{"id":9},"body":%q}]`, author, gateCommentMarker+"\nready"))
			if kind == "github" {
				resp.Header.Set("Link", fmt.Sprintf(`<https://api.github.com%s?page=2>; rel="next"`, comments))
			}
			return resp, err
		case "2":
			if rec.owned == "" {
				return response(200, "[]")
			}
			return response(200, fmt.Sprintf(`[{"id":%d,"%s":{"id":7},"body":%q}]`, 70+rec.creates, author, rec.owned))
		}
	case uri == comments && r.Method == http.MethodPost:
		if rec.owned != "" {
			t.Fatal("created a duplicate comment")
		}
		rec.creates++
		rec.owned = payload["body"]
		if rec.dropResponse {
			return nil, errors.New("response lost after creation")
		}
		return response(201, `{"id":71}`)
	case uri == update && r.Method == method:
		if rec.owned == "" {
			t.Fatal("edited missing comment")
		}
		rec.edits++
		rec.owned = payload["body"]
		return response(200, `{"id":71}`)
	}
	t.Fatalf("unexpected request %s %s", r.Method, r.URL)
	return nil, nil
}

func TestGatePublicationMatrix(t *testing.T) {
	for _, kind := range []string{"github", "gitlab", "forgejo", "codeberg"} {
		t.Run(kind, func(t *testing.T) {
			f := newPublicationFixture(t, kind)
			g := f.gate
			rec := &publicationRecorder{t: t, kind: kind, gate: g}
			client := &http.Client{Transport: rec}

			status := gateStatus{state: "failure", description: "blocked", summary: "ready"}
			publish := func() error {
				// A fresh provider and publisher for each call prevent process-local
				// caches from hiding a missing database acknowledgement.
				g.provider = publicationProvider(kind, client)
				pub := &GatePublisher{activation: store.NewQueries(f.db)}
				_, _, err := pub.pushGateToForge(f.ctx, g, status)
				return errors.Join(err, pub.upsertGateComment(f.ctx, g, status))
			}
			mustPublish := func() {
				t.Helper()
				if err := publish(); err != nil {
					t.Fatal(err)
				}
			}
			mustPublish()
			before := rec.calls
			mustPublish()
			if rec.calls != before || rec.writes != 1 {
				t.Fatalf("repeat contacted forge %d -> %d, statuses %d", before, rec.calls, rec.writes)
			}
			assertReceipt := func(want string) {
				t.Helper()
				var id string
				if err := f.db.QueryRow("SELECT external_id FROM forge_gate_publications WHERE repo_id=$1 AND surface='comment' AND destination='42' AND acknowledged_at IS NOT NULL", g.repo.ID).Scan(&id); err != nil || id != want {
					t.Fatalf("receipt id=%q err=%v", id, err)
				}
			}
			assertReceipt("71")
			if rec.creates != 1 || rec.owned != gateCommentMarker+"\nready" {
				t.Fatalf("initial comment %q creates=%d", rec.owned, rec.creates)
			}
			status.summary = "updated"
			mustPublish()
			if rec.edits != 1 || rec.owned != gateCommentMarker+"\nupdated" || rec.writes != 1 {
				t.Fatalf("comment-only edit %q edits=%d statuses=%d", rec.owned, rec.edits, rec.writes)
			}
			f.exec("UPDATE forge_gate_publications SET acknowledged_at=now()-interval '7 hours' WHERE repo_id=$1 AND surface='comment'", g.repo.ID)
			rec.owned = ""
			rec.dropResponse = true
			if err := publish(); err == nil {
				t.Fatal("lost create response was acknowledged")
			}
			rec.dropResponse = false
			mustPublish()
			if rec.creates != 2 || rec.edits != 1 || rec.writes != 1 {
				t.Fatalf("recovery created=%d edited=%d statuses=%d", rec.creates, rec.edits, rec.writes)
			}
			assertReceipt("72")
			// The first throttled surface must pause the other one and all replicas.
			rec.throttle = true
			before = rec.calls
			status.description = "retry"
			status.summary = "retry"
			var api *APIError
			err := publish()
			if !errors.As(err, &api) || api.Status != 429 || time.Until(api.RetryAt) < 110*time.Second || rec.calls != before+1 {
				t.Fatalf("cooldown %v calls=%d", err, rec.calls-before)
			}
			rec.throttle = false
			if err := publish(); err == nil || rec.calls != before+1 {
				t.Fatalf("replica ignored cooldown %v calls=%d", err, rec.calls-before)
			}
		})
	}
}

func TestPublicationRetryDeadlines(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		header string
		want   time.Time
	}{
		{"120", now.Add(2 * time.Minute)},
		{now.Add(time.Hour).Format(http.TimeFormat), now.Add(time.Hour)},
		{"-5", time.Time{}}, {"0", time.Time{}}, {"n/a", time.Time{}}, {"99999999999999999999", time.Time{}},
		{now.Add(-time.Hour).Format(http.TimeFormat), time.Time{}},
	} {
		if got := retryDeadline(tc.header, now); !got.Equal(tc.want) {
			t.Fatalf("%q got %v want %v", tc.header, got, tc.want)
		}
	}
}

func TestProviderBackoffFallback(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://forge.example.org/api/user", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{429, 503, 403} {
		resp := &http.Response{StatusCode: code, Header: make(http.Header)}
		resp.Header.Set("Retry-After", "invalid")
		now := time.Now()
		got := providerBackoff("gitlab", req, resp)
		if code == 429 {
			if got == nil || got.RetryAt.Before(now.Add(time.Minute)) || !strings.HasPrefix(got.Error(), "gitlab ") {
				t.Fatalf("missing fallback %v", got)
			}
		} else if got != nil {
			t.Fatalf("unexpected cooldown %v", got)
		}
	}
}

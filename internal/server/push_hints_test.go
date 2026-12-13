package server

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/pushhint"
	"github.com/hibouhq/hibou/internal/store"
)

func TestPushHintAdmission(t *testing.T) {
	s, repo, f := newReconciliationFixture(t)
	ctx := t.Context()
	org, err := s.queries.GetOrganizationByID(ctx, repo.OrgID)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"source":"cli","updates":[{"ref":"refs/heads/topic","to_commit":"` + strings.Repeat("a", 40) + `"}]}`
	send := func(payload, slug string, cap apitoken.Capability, status int) pushhint.Response {
		t.Helper()
		r := newOrgRequest(t, f.admin, "POST", "/", repo.Provider, org.Slug)
		chi.RouteContext(r.Context()).URLParams.Add("repoID", repo.ID.String())
		r.Body = io.NopCloser(strings.NewReader(payload))
		r = r.WithContext(auth.WithTokenAuth(r.Context(), &auth.TokenAuth{Scoped: true, Scope: apitoken.Scope{Org: org.Slug, Repos: apitoken.RepoSelector{Mode: apitoken.RepoList, Slugs: []string{slug}}, Permissions: map[apitoken.Capability]apitoken.AccessLevel{cap: apitoken.AccessRead}}}))
		w := httptest.NewRecorder()
		s.handlePushHints(w, r)
		if w.Code != status {
			t.Fatalf("status %d want %d %s", w.Code, status, w.Body.String())
		}
		var got struct{ Data pushhint.Response }
		if status == 202 {
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
		}
		return got.Data
	}
	for _, invalid := range []string{body + "{}", body + strings.Repeat(" ", 16384), strings.Replace(body, "topic", "../topic", 1), strings.Replace(body, "to_commit", "blob", 1), strings.Replace(body, strings.Repeat("a", 40), "abc", 1)} {
		send(invalid, repo.Slug, apitoken.CapCoverage, 400)
	}
	send(body, "another", apitoken.CapCoverage, 403)
	send(body, repo.Slug, apitoken.CapAdmin, 403)
	s.cfg.Forges[0].EventMode = "webhook"
	if got := send(body, repo.Slug, apitoken.CapSecrets, 202); got.Woken || got.DeliveryMode != "webhook" {
		t.Fatal(got)
	}
	s.cfg.Forges[0].EventMode = "hybrid"
	if got := send(body, repo.Slug, apitoken.CapCoverage, 202); !got.Woken || got.DeliveryMode != "hybrid" {
		t.Fatal(got)
	}
	s.cfg.Forges[0].EventMode = "poll"
	if got := send(body, repo.Slug, apitoken.CapSecrets, 202); got.Woken || got.DeliveryMode != "poll" {
		t.Fatal(got)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM refs WHERE repo_id=$1", repo.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
}

func TestPushHintBurst(t *testing.T) {
	s, repo, _ := newReconciliationFixture(t)
	ctx := t.Context()
	a, b := store.NewQueries(s.db), store.NewQueries(s.db)
	var wakes atomic.Int32
	var group sync.WaitGroup
	for i := range 200 {
		group.Go(func() {
			q := a
			if i%2 == 1 {
				q = b
			}
			ok, err := q.RequestPushWake(ctx, repo.ID)
			if err != nil {
				t.Error(err)
			}
			if ok {
				wakes.Add(1)
			}
		})
	}
	group.Wait()
	if wakes.Load() != 1 {
		t.Fatal(wakes.Load())
	}
	claim := func() *store.ForgeReconciliation {
		job, err := a.ClaimForgeReconciliation(ctx, []string{repo.Provider}, uuid.New(), time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	job := claim()
	if job == nil {
		t.Fatal("missing initial wake")
	}
	if _, err := s.db.Exec("UPDATE forge_push_wakeups SET next_wake_at=now() WHERE repo_id=$1 AND pending", repo.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.NewQueries(s.db).FlushPushWakes(ctx, repo.Provider); err != nil {
		t.Fatal(err)
	}
	if err := a.FinishForgeReconciliation(ctx, job, []byte("{}"), time.Now().Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for range 2 {
		j := claim()
		if j == nil {
			t.Fatal("lost wake during lease")
		}
		seen[j.Kind] = true
	}
	if !seen["refs"] || !seen["pull_requests"] || claim() != nil {
		t.Fatal(seen)
	}
}

func TestPushHintProviderBackoff(t *testing.T) {
	s, repo, _ := newReconciliationFixture(t)
	ctx := t.Context()
	if err := s.queries.DeferForgeProvider(ctx, repo.Provider, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if woke, err := s.queries.RequestPushWake(ctx, repo.ID); err != nil || woke {
		t.Fatal(woke, err)
	}
	if job, err := s.queries.ClaimForgeReconciliation(ctx, []string{repo.Provider}, uuid.New(), time.Now()); job != nil || err != nil {
		t.Fatal(job, err)
	}
}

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

func TestCommitCompletionStatusAndSupersededHead(t *testing.T) {
	s, repo, f := newReconciliationFixture(t)
	ctx := t.Context()
	org, err := s.queries.GetOrganizationByID(ctx, repo.OrgID)
	if err != nil {
		t.Fatal(err)
	}
	sha1 := strings.Repeat("a", 40)
	sha2 := strings.Repeat("b", 40)

	ref, err := s.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &sha1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.queries.CreateSnapshot(ctx, ref.ID, sha1, store.SnapshotStatusComplete); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO dep_extraction_jobs (repo_id, ref_name, commit_sha, status) VALUES ($1, 'main', $2, 'pending')`, repo.ID, sha1); err != nil {
		t.Fatal(err)
	}

	fetch := func(sha, refQuery string) store.CommitCompletionStatus {
		t.Helper()
		target := "/"
		if refQuery != "" {
			target = "/?ref=" + refQuery
		}
		r := newOrgRequest(t, f.admin, "GET", target, repo.Provider, org.Slug)
		chi.RouteContext(r.Context()).URLParams.Add("repoID", repo.ID.String())
		chi.RouteContext(r.Context()).URLParams.Add("commitSHA", sha)
		r = r.WithContext(auth.WithTokenAuth(r.Context(), &auth.TokenAuth{
			Scoped: true,
			Scope: apitoken.Scope{
				Org:         org.Slug,
				Repos:       apitoken.RepoSelector{Mode: apitoken.RepoList, Slugs: []string{repo.Slug}},
				Permissions: map[apitoken.Capability]apitoken.AccessLevel{apitoken.CapCoverage: apitoken.AccessRead},
			},
		}))
		w := httptest.NewRecorder()
		s.handleCommitCompletionStatus(w, r)
		if w.Code != 200 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		var got struct {
			Data store.CommitCompletionStatus `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got.Data
	}

	pending := fetch(sha1, "main")
	if pending.Complete || pending.Superseded || len(pending.Engines) != 1 || pending.Engines[0].Engine != "dependencies" || pending.Engines[0].Status != "pending" {
		t.Fatalf("pending completion = %+v", pending)
	}

	if _, err := s.db.ExecContext(ctx, `UPDATE dep_extraction_jobs SET status = 'complete', finished_at = now() WHERE repo_id = $1 AND commit_sha = $2`, repo.ID, sha1); err != nil {
		t.Fatal(err)
	}
	done := fetch(sha1, "main")
	if !done.Complete || done.Superseded || done.Engines[0].Status != "complete" {
		t.Fatalf("completed completion = %+v", done)
	}

	if _, err := s.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &sha2}); err != nil {
		t.Fatal(err)
	}
	superseded := fetch(sha1, "main")
	if !superseded.Superseded || superseded.Complete || superseded.LatestCommitSHA != sha2 {
		t.Fatalf("superseded completion = %+v", superseded)
	}

	// Freshly pushed sha3 not yet ingested on Hibou must NOT report Superseded=true.
	sha3 := strings.Repeat("c", 40)
	fresh := fetch(sha3, "main")
	if fresh.Superseded || fresh.Complete {
		t.Fatalf("uningested fresh commit reported superseded/complete: %+v", fresh)
	}

	// Processing snapshot must NOT report Complete=true even when one engine job finished.
	if _, err := s.queries.CreateSnapshot(ctx, ref.ID, sha2, store.SnapshotStatusProcessing); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO dep_extraction_jobs (repo_id, ref_name, commit_sha, status, finished_at) VALUES ($1, 'main', $2, 'complete', now())`, repo.ID, sha2); err != nil {
		t.Fatal(err)
	}
	processing := fetch(sha2, "main")
	if processing.Complete || processing.Superseded {
		t.Fatalf("processing snapshot reported complete: %+v", processing)
	}
}

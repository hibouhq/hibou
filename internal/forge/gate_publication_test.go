package forge

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type publicationFixture struct {
	ctx  context.Context
	db   *sql.DB
	gate *gateContext
	exec func(string, ...any)
}

func newPublicationFixture(t *testing.T, providerType string) publicationFixture {
	t.Helper()
	url := os.Getenv("HIBOU_DATABASE_URL")
	if url == "" {
		t.Skip("requires HIBOU_DATABASE_URL pointing to a test database")
	}
	db, err := store.New(url)
	if err != nil {
		t.Skipf("database not available: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err = store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	q := store.NewQueries(db)
	ctx := context.Background()
	name := "gate-" + uuid.NewString()
	org, err := q.CreateOrganization(ctx, name, name, name, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec("DELETE FROM forge_reconciliation_backoff WHERE provider=$1", name)
		_, _ = db.Exec("DELETE FROM organizations WHERE id=$1", org.ID)
	})
	repo, err := q.CreateRepository(ctx, org.ID, nil, name, name, name, "acme/"+name, "main", "active")
	if err != nil {
		t.Fatal(err)
	}
	head := strings.Repeat("a", 40)
	ref, err := q.CreateRef(ctx, repo.ID, PRRefName(providerType, 42), store.RefTypePullRequest, nil, nil, &head)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE repositories SET pr_checks_enabled_at=now(),pr_checks_generation=1 WHERE id=$1", repo.ID)
	exec("INSERT INTO pr_check_heads(repo_id,ref_name,head_sha,generation,admitted) VALUES($1,$2,$3,1,true)", repo.ID, ref.Name, head)
	ctx = context.WithValue(ctx, reportingKey{}, reportingRun{repo: repo.ID, state: store.PRCheckState{Generation: 1}})

	g := &gateContext{owner: "acme", name: name, repo: dbgen.Repository{ID: repo.ID, Provider: name, ProviderID: repo.ProviderID}, prRef: dbgen.Ref{ID: ref.ID, Name: ref.Name, RepoID: repo.ID}, snapshot: dbgen.Snapshot{CommitSha: head}}
	return publicationFixture{ctx: ctx, db: db, gate: g, exec: exec}
}

func TestGatePublicationReplicas(t *testing.T) {
	f := newPublicationFixture(t, "github")
	ctx, db, g, exec := f.ctx, f.db, f.gate, f.exec
	q := store.NewQueries(db)
	repo, ref, head, name := g.repo, g.prRef, g.snapshot.CommitSha, g.name
	var mu sync.Mutex
	var calls, checks, comments, annotations int
	var check, comment map[string]any
	var loseResponse bool
	tokens := new(tokenServer).handler(`{"checks":"write","pull_requests":"write"}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		path := r.URL.Path
		switch {
		case strings.HasPrefix(path, "/app/"):
			tokens.ServeHTTP(w, r)
		case strings.HasSuffix(path, "/check-runs") && r.Method == http.MethodGet:
			if check == nil {
				fmt.Fprint(w, `{"check_runs":[]}`)
				return
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"check_runs": []any{check}}); err != nil {
				t.Error(err)
			}
		case strings.Contains(path, "/check-runs"):
			checks++
			check = nil
			if err := json.NewDecoder(r.Body).Decode(&check); err != nil {
				t.Error(err)
				return
			}
			out := check["output"].(map[string]any)
			if batch, ok := out["annotations"].([]any); ok {
				annotations += len(batch)
			}
			out["annotations_count"] = annotations
			check["id"] = 7
			check["app"] = map[string]int{"id": 1}
			if loseResponse {
				loseResponse = false
				http.Error(w, "lost", http.StatusBadGateway)
				return
			}
			fmt.Fprint(w, `{"id":7}`)
		case strings.HasSuffix(path, "/comments") && r.Method == http.MethodGet:
			if comment == nil {
				fmt.Fprint(w, "[]")
				return
			}
			if err := json.NewEncoder(w).Encode([]any{comment}); err != nil {
				t.Error(err)
			}
		case strings.Contains(path, "/comments"):
			comments++
			if comments == 1 {
				http.Error(w, "failed", http.StatusBadRequest)
				return
			}
			if err := json.NewDecoder(r.Body).Decode(&comment); err != nil {
				t.Error(err)
				return
			}
			comment["id"] = 8
			comment["performed_via_github_app"] = map[string]int{"id": 1}
			fmt.Fprint(w, `{"id":8}`)
		default:
			t.Errorf("unexpected request %s", path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	provider := NewGitHub("", "", "", WithAPIURL(server.URL), WithAppCredentials(1, testAppKeyPEM(t)))
	g.provider = provider
	a := &GatePublisher{activation: q}
	b := &GatePublisher{activation: store.NewQueries(db)}
	status := gateStatus{summary: "ready", title: "gate", conclusion: "success", annotations: []CheckRunAnnotation{{StartLine: 1, Path: "go.mod", Message: "example"}}}
	push := func(a *GatePublisher) error {
		_, id, err := a.pushGateToForge(ctx, g, status)
		if err == nil && id != "7" {
			return fmt.Errorf("wrong check ID %q", id)
		}
		return err
	}
	results := make(chan error, 2)
	for _, publisher := range []*GatePublisher{a, b} {
		go func() { results <- push(publisher) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if err := a.upsertGateComment(ctx, g, status); err == nil {
		t.Fatal("expected comment error")
	}
	repeat := func() {
		t.Helper()
		if err := push(b); err != nil {
			t.Fatal(err)
		}
		if err := b.upsertGateComment(ctx, g, status); err != nil {
			t.Fatal(err)
		}
	}
	repeat()
	counts := func(wantChecks, wantComments int) int {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if annotations != 1 {
			t.Fatalf("received %d annotations", annotations)
		}
		if checks != wantChecks || comments != wantComments {
			t.Fatalf("writes checks=%d comments=%d", checks, comments)
		}
		return calls
	}
	before := counts(1, 2)
	repeat()
	if counts(1, 2) != before {
		t.Fatal("fresh repeat contacted forge")
	}
	changed := status
	changed.summary = "comment only"
	if err := a.upsertGateComment(ctx, g, changed); err != nil {
		t.Fatal(err)
	}
	counts(1, 3)
	mu.Lock()
	comment = nil
	mu.Unlock()
	exec("UPDATE forge_gate_publications SET acknowledged_at=now()-interval '7 hours',verify_at=now()-interval '1 minute' WHERE repo_id=$1", repo.ID)
	ids, err := q.DueGateVerifications(ctx)
	if err != nil || len(ids) != 1 || ids[0] != ref.ID {
		t.Fatalf("due=%v err=%v", ids, err)
	}
	if ids, err = q.DueGateVerifications(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("duplicate schedule %v %v", ids, err)
	}
	if err := push(a); err != nil {
		t.Fatal(err)
	}
	if err := a.upsertGateComment(ctx, g, changed); err != nil {
		t.Fatal(err)
	}
	counts(1, 4)
	mu.Lock()
	loseResponse = true
	mu.Unlock()
	status.title = "updated"
	if err := push(a); err == nil {
		t.Fatal("lost response counted as success")
	}
	if err := push(b); err != nil {
		t.Fatal(err)
	}
	before = counts(2, 4)
	// Append-only statuses must preserve pending -> terminal -> pending.
	fallback := new(mockForgeProvider)
	other := *g
	other.provider = fallback
	for _, state := range []string{"pending", "pending", "success", "pending"} {
		if _, _, err := a.pushGateToForge(ctx, &other, gateStatus{state: state}); err != nil {
			t.Fatal(err)
		}
	}
	if len(fallback.statuses) != 3 {
		t.Fatalf("status writes %d", len(fallback.statuses))
	}

	// A stalled worker cannot acknowledge a replacement worker's lease.
	key := store.GatePublication{RepoID: repo.ID, RefID: ref.ID, HeadSHA: head, Generation: 1, Provider: name, Surface: "status", Destination: head + "/test", Digest: "new"}
	first, err := q.ClaimGatePublication(ctx, key)
	if err != nil || first.Lease == uuid.Nil {
		t.Fatalf("first lease %v %v", first, err)
	}
	exec("UPDATE forge_gate_publications SET lease_until=now()-interval '1 second' WHERE lease_id=$1", first.Lease)
	next, err := q.ClaimGatePublication(ctx, key)
	if err != nil || next.Lease == uuid.Nil {
		t.Fatalf("replacement lease %v %v", next, err)
	}
	if err := q.FinishGatePublication(ctx, key, first.Lease, "old", true); err == nil {
		t.Fatal("stale worker acknowledged")
	}
	if err := q.FinishGatePublication(ctx, key, next.Lease, "", true); err != nil {
		t.Fatal(err)
	}

	_, err = a.publishSurface(ctx, g, "status", head+"/paused", "paused", func(context.Context) (string, error) {
		return "", &APIError{Provider: provider.ID(), Status: 429, RetryAt: time.Now().Add(time.Hour)}
	})
	if err == nil {
		t.Fatal("rate limit swallowed")
	}
	status.title = "paused"
	if err := push(b); err == nil || counts(2, 4) != before {
		t.Fatal("provider backoff ignored")
	}
}

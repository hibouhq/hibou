package server

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/forge"
)

func TestForgePollingRetiresUnintegratedChecksEvenWithoutNewGateIntent(t *testing.T) {
	s, repo, provider := newReconciliationFixture(t)
	ctx := context.Background()
	deltaStore := delta.NewStoreAdapter(s.queries)
	s.gatePublisher = forge.NewGatePublisher(s.forges, delta.NewService(deltaStore, s.log, deltaStore), s.bus,
		forge.NewGatePublisherStoreAdapter(s.queries), nil, nil, "", s.log)
	head := strings.Repeat("a", 40)
	provider.prs = []forge.PullRequestEvent{{
		Number: 1, Action: "opened", HeadSHA: head, SourceBranch: "docs", TargetBranch: "main", BaseSHA: strings.Repeat("b", 40),
	}}
	// Simulate the recovery inventory seeded by migration 92.
	if _, err := s.db.Exec(`INSERT INTO pr_check_heads(repo_id,ref_name,head_sha,generation,admitted,pending_sha)
 VALUES ($1,'refs/pull/1',$2,0,true,$2)`, repo.ID, head); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := reconcileTestScope(t, s, repo, "pull_requests"); err != nil {
			t.Fatal(err)
		}
		var pending bool
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE((state->>'gate_pending')::boolean,false)
			FROM forge_reconciliation WHERE repo_id=$1 AND kind='pull_requests'`, repo.ID).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending {
			t.Fatal("unintegrated repository kept a gate publication intent")
		}
	}
	if len(provider.checks) != 0 || len(provider.retired) != 1 || provider.retired[0] != head+"/hibou/security" {
		t.Fatalf("unexpected reporting side effects: checks=%+v retired=%v", provider.checks, provider.retired)
	}
	if _, err := s.db.Exec(`UPDATE pr_check_heads SET pending_sha=head_sha WHERE repo_id=$1`, repo.ID); err != nil {
		t.Fatal(err)
	}
	provider.retireErr = errors.New("check update denied")
	if err := reconcileTestScope(t, s, repo, "pull_requests"); err == nil {
		t.Fatal("polling swallowed cleanup failure instead of retrying")
	}
	provider.retireErr = nil
	if err := reconcileTestScope(t, s, repo, "pull_requests"); err != nil {
		t.Fatalf("cleanup retry failed: %v", err)
	}
}

func TestPRCheckActivationGeneration(t *testing.T) {
	s, repo, f := newReconciliationFixture(t)
	ctx := context.Background()
	d := delta.NewStoreAdapter(s.queries)
	s.gatePublisher = forge.NewGatePublisher(s.forges, delta.NewService(d, s.log, d), s.bus, forge.NewGatePublisherStoreAdapter(s.queries), nil, nil, "", s.log)
	org, err := s.queries.GetOrganizationByID(ctx, repo.OrgID)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, body string, want int) {
		t.Helper()
		r := newRepoRequest(t, f.admin, method, "/", repo.Provider, org.Slug, repo.Slug)
		r.Body = io.NopCloser(strings.NewReader(body))
		w := httptest.NewRecorder()
		s.handlePRChecks(w, r)
		if w.Code != want {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body.String())
		}
	}
	for i := 1; i <= 275; i++ {
		f.prs = append(f.prs, forge.PullRequestEvent{Number: i, Action: "opened", HeadSHA: strings.Repeat("a", 40), BaseSHA: strings.Repeat("b", 40), TargetBranch: "main"})
	}
	request("PUT", `{"pr_checks_mode":"enabled"}`, 200)
	old, state, err := s.gatePublisher.PrepareReporting(ctx, repo.ID)
	if err != nil || state.EnabledAt == nil {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	poll := func() {
		t.Helper()
		if err := reconcileTestScope(t, s, repo, "pull_requests"); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	f.prs[0].Title = "edited"
	poll()
	if len(f.checks) != 0 || len(f.retired) != 0 {
		t.Fatal("activated dormant PRs")
	}
	f.prs[0].HeadSHA = strings.Repeat("c", 40)
	poll()
	if len(f.checks) != 1 {
		t.Fatalf("expected one changed head, got %d checks", len(f.checks))
	}
	newPR := f.prs[0]
	newPR.Number = 276
	newPR.CreatedAt = state.EnabledAt.Add(time.Second)
	f.prs = append(f.prs, newPR)
	poll()
	request("POST", `{"number":2}`, 200)
	ids, err := s.queries.EligiblePRPage(ctx, repo.ID, uuid.Nil, uuid.Nil, state.Generation)
	if err != nil || len(ids) != 3 {
		t.Fatalf("eligible=%d err=%v", len(ids), err)
	}
	request("PUT", `{"pr_checks_mode":"disabled"}`, 200)
	request("PUT", `{"pr_checks_mode":"enabled"}`, 200)
	before := len(f.checks)
	s.gatePublisher.PublishGateForRef(old, ids[0])
	if len(f.checks) != before {
		t.Fatal("stale generation published")
	}
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE resource_id=$1 AND action IN ('repo.pr_checks_mode.updated','repo.pr_checks.backfill')`, repo.ID.String()).Scan(&count); err != nil || count != 4 {
		t.Fatalf("audit entries=%d err=%v", count, err)
	}
	if _, err := s.db.Exec(`UPDATE organizations SET settings='{"pr_checks_lock":"enabled"}' WHERE id=$1`, repo.OrgID); err != nil {
		t.Fatal(err)
	}
	request("PUT", `{"pr_checks_mode":"disabled"}`, 409)
	if _, err := s.db.Exec(`UPDATE organizations SET settings='{"pr_checks_lock":"disabled"}' WHERE id=$1`, repo.OrgID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE organizations SET settings='{}' WHERE id=$1`, repo.OrgID); err != nil {
		t.Fatal(err)
	}
	f.readErr = errors.New("baseline unavailable")
	if _, _, err := s.gatePublisher.PrepareReporting(ctx, repo.ID); err == nil {
		t.Fatal("baseline failure ignored")
	}
	disabled, err := s.queries.PRCheckState(ctx, repo.ID)
	if err != nil || disabled.EnabledAt != nil {
		t.Fatalf("failed activation persisted: %+v %v", disabled, err)
	}
	f.readErr = nil
	_, resumed, err := s.gatePublisher.PrepareReporting(ctx, repo.ID)
	if err != nil || resumed.EnabledAt == nil || resumed.Generation <= disabled.Generation {
		t.Fatalf("activation retry: %+v %v", resumed, err)
	}
}

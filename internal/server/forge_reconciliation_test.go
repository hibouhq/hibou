package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/events"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
)

type reconciliationTestForge struct {
	discoveryTestForgeProvider
	refs      []forge.RefObservation
	prs       []forge.PullRequestEvent
	releases  []forge.ReleaseObservation
	run       forge.WorkflowRun
	readErr   error
	admin     *store.User
	checks    []forge.CommitStatus
	retired   []string
	retireErr error
	prErrs    map[int]error
}

func (f *reconciliationTestForge) RetirePendingGate(_ context.Context, _, _, head, name string) error {
	f.retired = append(f.retired, head+"/"+name)
	return f.retireErr
}

func (f *reconciliationTestForge) CreateCommitStatus(_ context.Context, _, _, _ string, status forge.CommitStatus) error {
	f.checks = append(f.checks, status)
	return nil
}

func (f *reconciliationTestForge) ReadRefs(context.Context, string, string) ([]forge.RefObservation, error) {
	return f.refs, f.readErr
}
func (f *reconciliationTestForge) ReadOpenPullRequests(context.Context, string, string) ([]forge.PullRequestEvent, error) {
	return f.prs, f.readErr
}
func (f *reconciliationTestForge) ReadPullRequest(_ context.Context, _, _ string, n int) (forge.PullRequestEvent, error) {
	if err := f.prErrs[n]; err != nil {
		return forge.PullRequestEvent{}, err
	}
	for _, pr := range f.prs {
		if pr.Number == n {
			return pr, f.readErr
		}
	}
	return forge.PullRequestEvent{}, errors.New("PR inaccessible")
}
func (f *reconciliationTestForge) ReadReleases(context.Context, string, string) ([]forge.ReleaseObservation, error) {
	return f.releases, f.readErr
}
func (f *reconciliationTestForge) ReadWorkflowRun(context.Context, string, string, string) (forge.WorkflowRun, error) {
	return f.run, f.readErr
}
func (f *reconciliationTestForge) ListInstallationRepositories(context.Context, int64) ([]forge.Repository, error) {
	return f.repositories, f.readErr
}

func TestPollModeRejectsWebhookEvenInDevelopment(t *testing.T) {
	srv := &Server{cfg: config.Config{Development: true, Forges: []config.ForgeConfig{{ID: "github", EventMode: "poll"}}}, forges: map[string]forge.Provider{"github": forge.NewGitHub("", "", "configured")}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", strings.NewReader(`{}`))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("provider", "github")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, rctx))
	response := httptest.NewRecorder()
	srv.handleWebhook(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func newReconciliationFixture(t *testing.T) (*Server, *store.Repository, *reconciliationTestForge) {
	t.Helper()
	srv, org, admin, _ := newDiscoveryTestServer(t)
	provider := uniqueName(t, "poll-provider")
	if _, err := srv.db.Exec(`UPDATE organizations SET provider=$2 WHERE id=$1`, org.ID, provider); err != nil {
		t.Fatal(err)
	}
	if err := srv.queries.SetOrganizationForgeAccount(context.Background(), org.ID, org.ID.String(), "acme"); err != nil {
		t.Fatal(err)
	}
	repo, err := srv.queries.CreateRepository(context.Background(), org.ID, nil, "app", "app", provider, "acme/app", "main", "active")
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	if _, err := srv.queries.UpsertForgeRepository(context.Background(), store.ForgeRepository{Provider: provider, ProviderRepoID: &id, Owner: "acme", AccountLogin: "acme", Name: "app", FullName: "acme/app", DefaultBranch: "main"}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(`UPDATE forge_repositories SET account_id=$2 WHERE provider=$1`, provider, org.ID.String()); err != nil {
		t.Fatal(err)
	}
	if err := srv.queries.CaptureForgeRepositoryBinding(context.Background(), repo.ID); err != nil {
		t.Fatal(err)
	}
	fake := &reconciliationTestForge{discoveryTestForgeProvider: discoveryTestForgeProvider{id: "github"}, admin: admin}
	srv.forges = map[string]forge.Provider{provider: fake}
	srv.cfg.Forges = []config.ForgeConfig{{ID: provider, Type: "github", EventMode: "poll", PollInterval: time.Minute, InventoryInterval: 5 * time.Minute}}
	srv.cfg.SecretScan = config.SecretScanConfig{Enabled: true, OnPush: true}
	srv.bus = events.New(srv.log)
	t.Cleanup(func() { _, _ = srv.db.Exec(`DELETE FROM organizations WHERE id=$1`, org.ID) })
	return srv, repo, fake
}

func reconcileTestScope(t *testing.T, srv *Server, repo *store.Repository, kind string) error {
	t.Helper()
	ctx := context.Background()
	id := uuid.NullUUID{UUID: repo.ID, Valid: true}
	if err := srv.queries.EnsureForgeReconciliation(ctx, repo.Provider, repo.ID.String(), kind, id); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(`UPDATE forge_reconciliation SET next_due_at=now()-interval '1 second' WHERE provider=$1 AND kind=$2`, repo.Provider, kind); err != nil {
		t.Fatal(err)
	}
	job, err := srv.queries.ClaimForgeReconciliation(ctx, []string{repo.Provider}, uuid.New(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if job == nil {
		t.Fatal("no claimed scope")
	}
	err = srv.reconcileForgeScope(ctx, job)
	if err != nil {
		var committed *forgePostCommitError
		if errors.As(err, &committed) {
			return err
		}
		if finishErr := srv.queries.FinishForgeReconciliation(ctx, job, job.State, time.Now(), err.Error()); finishErr != nil {
			t.Fatal(finishErr)
		}
	}
	return err
}

func TestForgePollingRefIdempotencyAndAtomicFailure(t *testing.T) {
	srv, repo, fake := newReconciliationFixture(t)
	ctx := context.Background()
	head := strings.Repeat("a", 40)
	fake.refs = []forge.RefObservation{{Name: "main", SHA: head}}
	if err := reconcileTestScope(t, srv, repo, "refs"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := srv.db.QueryRow(`SELECT count(*) FROM secret_scan_jobs WHERE repo_id=$1`, repo.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("secret jobs=%d", count)
	}
	// Even after a job leaves pending, unchanged polls must not re-enqueue.
	if _, err := srv.db.Exec(`UPDATE secret_scan_jobs SET status='complete',finished_at=now() WHERE repo_id=$1`, repo.ID); err != nil {
		t.Fatal(err)
	}
	if err := reconcileTestScope(t, srv, repo, "refs"); err != nil {
		t.Fatal(err)
	}
	if err := srv.db.QueryRow(`SELECT count(*) FROM secret_scan_jobs WHERE repo_id=$1`, repo.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("duplicate jobs=%d err=%v", count, err)
	}
	// An invalid later observation rolls back an earlier head and enqueue.
	fake.refs = []forge.RefObservation{{Name: "main", SHA: strings.Repeat("b", 40)}, {Name: "invalid", SHA: "bad"}}
	if err := reconcileTestScope(t, srv, repo, "refs"); err == nil {
		t.Fatal("invalid batch succeeded")
	}
	ref, err := srv.queries.GetRefByRepoAndName(ctx, repo.ID, "main", store.RefTypeBranch)
	if err != nil || ref == nil || *ref.LatestCommitSHA != head {
		t.Fatalf("partial head committed: %+v %v", ref, err)
	}
	fake.readErr = errors.New("page 2 unavailable")
	if err := reconcileTestScope(t, srv, repo, "refs"); err == nil {
		t.Fatal("partial listing succeeded")
	}
	ref, err = srv.queries.GetRefByRepoAndName(ctx, repo.ID, "main", store.RefTypeBranch)
	if err != nil || ref.LatestCommitSHA == nil {
		t.Fatal("incomplete listing retired the ref")
	}
}

func TestForgePollingPRLifecycleAndUploadCannotRegressHead(t *testing.T) {
	srv, repo, fake := newReconciliationFixture(t)
	ctx := context.Background()
	pr := forge.PullRequestEvent{Number: 42, Action: "opened", HeadSHA: strings.Repeat("a", 40), BaseSHA: strings.Repeat("b", 40), SourceBranch: "feature", TargetBranch: "main", Title: "Change"}
	fake.prs = []forge.PullRequestEvent{pr}
	if err := reconcileTestScope(t, srv, repo, "pull_requests"); err != nil {
		t.Fatal(err)
	}
	ref, err := srv.queries.GetRefByRepoAndName(ctx, repo.ID, "refs/pull/42", store.RefTypePullRequest)
	if err != nil || ref == nil {
		t.Fatalf("PR ref=%+v err=%v", ref, err)
	}
	// A later upload of an older merge/head build cannot claim lifecycle authority.
	old := strings.Repeat("c", 40)
	if _, err := srv.queries.UpsertRef(ctx, repo.ID, ref.Name, ref.RefType, store.UpsertRefOptions{LatestCommitSHA: &old}); err != nil {
		t.Fatal(err)
	}
	ref, err = srv.queries.GetRefByID(ctx, ref.ID)
	if err != nil || *ref.LatestCommitSHA != pr.HeadSHA {
		t.Fatalf("upload regressed authoritative head: %+v %v", ref, err)
	}
	base := strings.Repeat("d", 40)
	pr.BaseSHA = base
	fake.prs = []forge.PullRequestEvent{pr}
	if err := reconcileTestScope(t, srv, repo, "pull_requests"); err != nil {
		t.Fatal(err)
	}
	target, err := srv.queries.GetRefByID(ctx, *ref.MergeTargetRefID)
	if err != nil || *target.LatestCommitSHA != base {
		t.Fatalf("base did not advance: %+v %v", target, err)
	}
	closed := time.Date(2026, 11, 9, 10, 0, 0, 0, time.UTC)
	pr.Action = "closed"
	pr.Merged = true
	pr.MergedAt = &closed
	pr.ClosedAt = &closed
	fake.prs = []forge.PullRequestEvent{pr}
	if err := reconcileTestScope(t, srv, repo, "pull_requests"); err != nil {
		t.Fatal(err)
	}
	ref, err = srv.queries.GetRefByID(ctx, ref.ID)
	if err != nil || ref.PrState == nil || *ref.PrState != "merged" || !ref.PrMergedAt.Equal(closed) {
		t.Fatalf("lifecycle=%+v err=%v", ref, err)
	}
	pr.Action = "opened"
	pr.Merged = false
	pr.MergedAt = nil
	pr.ClosedAt = nil
	fake.prs = []forge.PullRequestEvent{pr}
	if err := reconcileTestScope(t, srv, repo, "pull_requests"); err != nil {
		t.Fatal(err)
	}
	ref, err = srv.queries.GetRefByID(ctx, ref.ID)
	if err != nil || *ref.PrState != "open" || ref.PrMergedAt != nil {
		t.Fatalf("reopened=%+v err=%v", ref, err)
	}
}

func TestForgePollingUnreadablePRDoesNotBlockOrClose(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusGone, http.StatusTooManyRequests, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv, repo, fake := newReconciliationFixture(t)
			ctx := context.Background()
			pr := forge.PullRequestEvent{Number: 7, Action: "opened", HeadSHA: strings.Repeat("a", 40), BaseSHA: strings.Repeat("b", 40), SourceBranch: "feature", TargetBranch: "main", Title: "Fixture"}
			other := pr
			other.Number = 8
			fake.prs = []forge.PullRequestEvent{pr, other}
			if err := reconcileTestScope(t, srv, repo, "pull_requests"); err != nil {
				t.Fatal(err)
			}
			fake.prErrs = map[int]error{7: &forge.APIError{Provider: fake.ID(), Status: status}}
			closedAt := time.Date(2020, 1, 2, 12, 0, 0, 0, time.UTC)
			other.Action, other.ClosedAt = "closed", &closedAt
			fake.prs = []forge.PullRequestEvent{other}
			err := reconcileTestScope(t, srv, repo, "pull_requests")
			skip := status == http.StatusNotFound || status == http.StatusGone
			if (err == nil) != skip {
				t.Fatalf("status=%d err=%v", status, err)
			}
			ref, err := srv.queries.GetRefByRepoAndName(ctx, repo.ID, "refs/pull/7", store.RefTypePullRequest)
			if err != nil || ref == nil || ref.PrState == nil || *ref.PrState != "open" || ref.PrClosedAt != nil {
				t.Fatalf("unreadable PR state changed: %+v err=%v", ref, err)
			}
			if skip {
				ref, err = srv.queries.GetRefByRepoAndName(ctx, repo.ID, "refs/pull/8", store.RefTypePullRequest)
				if err != nil || ref == nil || ref.PrState == nil || *ref.PrState != "closed" {
					t.Fatalf("other PR not reconciled: %+v err=%v", ref, err)
				}
			}
		})
	}
}

func TestForgePollingSerializesHybridDeliveryAcrossConnections(t *testing.T) {
	srv, repo, _ := newReconciliationFixture(t)
	ctx := context.Background()
	first, err := srv.lockForgeDelivery(ctx, repo.Provider, true)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := srv.lockForgeDelivery(ctx, repo.Provider, true); err == nil {
		second()
		first()
		t.Fatal("two connections acquired the provider lock")
	}
	first()
	restarted, err := srv.lockForgeDelivery(ctx, repo.Provider, true)
	if err != nil {
		t.Fatal(err)
	}
	restarted()
}

func TestForgeReconciliationLeaseFencesTransaction(t *testing.T) {
	srv, repo, _ := newReconciliationFixture(t)
	ctx := context.Background()
	if err := srv.queries.EnsureForgeReconciliation(ctx, repo.Provider, "test", "refs", uuid.NullUUID{UUID: repo.ID, Valid: true}); err != nil {
		t.Fatal(err)
	}

	first, err := srv.queries.ClaimForgeReconciliation(ctx, []string{repo.Provider}, uuid.New(), time.Now())
	if err != nil || first == nil {
		t.Fatalf("claim=%+v %v", first, err)
	}
	if second, err := srv.queries.ClaimForgeReconciliation(ctx, []string{repo.Provider}, uuid.New(), time.Now()); err != nil || second != nil {
		t.Fatalf("duplicate claim=%+v %v", second, err)
	}
	if _, err := srv.db.Exec(`UPDATE forge_reconciliation SET claim_expires_at=now()-interval '1 second' WHERE id=$1`, first.ID); err != nil {
		t.Fatal(err)
	}
	tx, err := srv.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	q := srv.queries.WithTx(tx)
	if _, err := q.UpsertRef(ctx, repo.ID, "must-rollback", store.RefTypeBranch, store.UpsertRefOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := q.FinishForgeReconciliation(ctx, first, []byte(`{}`), time.Now(), ""); err == nil {
		t.Fatal("expired lease finished")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	ref, err := srv.queries.GetRefByRepoAndName(ctx, repo.ID, "must-rollback", store.RefTypeBranch)
	if err != nil || ref != nil {
		t.Fatalf("unfenced mutation persisted: %+v %v", ref, err)
	}
	reclaimed, err := srv.queries.ClaimForgeReconciliation(ctx, []string{repo.Provider}, uuid.New(), time.Now())
	if err != nil || reclaimed == nil {
		t.Fatalf("reclaim=%+v %v", reclaimed, err)
	}
}

func TestForgePollingInventoryRenameAndSuspension(t *testing.T) {
	srv, repo, fake := newReconciliationFixture(t)
	ctx := context.Background()
	inventory, err := srv.queries.GetForgeRepositoryByProviderKey(ctx, repo.Provider, "acme/app")
	if err != nil {
		t.Fatal(err)
	}
	fake.installations = []forge.Installation{{ID: 7, AccountID: repo.OrgID.String(), AccountName: "renamed"}}
	fake.repositories = []forge.Repository{{ProviderRepoID: *inventory.ProviderRepoID, Owner: "renamed", Name: "renamed-app", FullName: "renamed/renamed-app", DefaultBranch: "trunk"}}
	if err := reconcileTestScope(t, srv, repo, "inventory"); err != nil {
		t.Fatal(err)
	}
	current, err := srv.queries.GetForgeRepositoryByProviderRepoID(ctx, repo.Provider, *inventory.ProviderRepoID)
	if err != nil || current == nil || current.ID != inventory.ID {
		t.Fatalf("inventory identity changed: %+v %v", current, err)
	}
	enrolled, err := srv.queries.GetRepositoryByID(ctx, repo.ID)
	if err != nil || enrolled.ProviderID != "renamed/renamed-app" || enrolled.DefaultBranch != "trunk" {
		t.Fatalf("enrollment did not follow identity: %+v %v", enrolled, err)
	}
	fake.readErr = errors.New("repository page unavailable")
	if err := reconcileTestScope(t, srv, repo, "inventory"); err == nil {
		t.Fatal("incomplete inventory succeeded")
	}
	current, err = srv.queries.GetForgeRepositoryByProviderRepoID(ctx, repo.Provider, *inventory.ProviderRepoID)
	if err != nil || current == nil {
		t.Fatal("partial inventory removed repository")
	}
	fake.readErr = nil
	fake.installations[0].Suspended = true
	if err := reconcileTestScope(t, srv, repo, "inventory"); err != nil {
		t.Fatal(err)
	}
	current, err = srv.queries.GetForgeRepositoryByProviderRepoID(ctx, repo.Provider, *inventory.ProviderRepoID)
	if err != nil || current != nil {
		t.Fatalf("suspended inventory still active: %+v %v", current, err)
	}
	enrolled, err = srv.queries.GetRepositoryByID(ctx, repo.ID)
	if err != nil || enrolled == nil {
		t.Fatal("suspension destroyed enrollment/history")
	}
}

func TestForgePollingBuildMatchesRunAttemptAndCommit(t *testing.T) {
	srv, repo, fake := newReconciliationFixture(t)
	ctx := context.Background()
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ids := []uuid.UUID{}
	for i, identity := range []struct{ run, attempt string }{{"99", "1"}, {"99", "2"}, {"88", "2"}, {"", ""}} {
		sha := strings.Repeat(string(rune('a'+i)), 40)
		snapshot, err := srv.queries.CreateSnapshot(ctx, ref.ID, sha, store.SnapshotStatusPending)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.db.Exec(`UPDATE snapshots SET run_id=NULLIF($2,''),run_attempt=NULLIF($3,'') WHERE id=$1`, snapshot.ID, identity.run, identity.attempt); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, snapshot.ID)
	}
	fake.run = forge.WorkflowRun{ID: "99", Attempt: "2", SHA: strings.Repeat("b", 40), Status: "completed", Conclusion: "cancelled"}
	if err := reconcileTestScope(t, srv, repo, "builds"); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		snapshot, err := srv.queries.GetSnapshotByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		expected := store.SnapshotStatusPending
		if i == 1 {
			expected = store.SnapshotStatusFailed
		}
		if snapshot.Status != expected {
			t.Fatalf("snapshot %d status=%s want=%s", i, snapshot.Status, expected)
		}
	}
}

// A repository observed with more new refs than one run may apply is
// imported over several runs, each committing its batch, instead of one
// transaction that cannot finish in time and starts over on every attempt.
func TestForgePollingAppliesRefsInBatches(t *testing.T) {
	srv, repo, fake := newReconciliationFixture(t)
	const extra = 30
	for i := range forgeRefApplyBatch + extra {
		fake.refs = append(fake.refs, forge.RefObservation{Name: fmt.Sprintf("branch-%04d", i), SHA: fmt.Sprintf("%040x", i+1)})
	}
	// Tags never seen before must not cost a lookup each, nor fail the run.
	fake.refs = append(fake.refs, forge.RefObservation{Name: "v1.0.0", SHA: strings.Repeat("c", 40), Tag: true})

	branches := func() int {
		t.Helper()
		var count int
		if err := srv.db.QueryRow(`SELECT count(*) FROM refs WHERE repo_id=$1 AND ref_type='branch'`, repo.ID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	note := func() string {
		t.Helper()
		var value sql.NullString
		if err := srv.db.QueryRow(`SELECT state->>'note' FROM forge_reconciliation WHERE provider=$1 AND kind='refs'`, repo.Provider).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value.String
	}

	if err := reconcileTestScope(t, srv, repo, "refs"); err != nil {
		t.Fatal(err)
	}
	if got := branches(); got != forgeRefApplyBatch {
		t.Fatalf("first run applied %d branches, want one batch of %d", got, forgeRefApplyBatch)
	}
	if !strings.Contains(note(), "paged") {
		t.Fatalf("first run must say the import is paged, note=%q", note())
	}
	// The job comes back at the poll interval, not the inventory interval.
	var soon bool
	if err := srv.db.QueryRow(`SELECT next_due_at < now()+interval '3 minutes' FROM forge_reconciliation WHERE provider=$1 AND kind='refs'`, repo.Provider).Scan(&soon); err != nil || !soon {
		t.Fatalf("a paged import must be rescheduled at the poll interval: soon=%t err=%v", soon, err)
	}

	if err := reconcileTestScope(t, srv, repo, "refs"); err != nil {
		t.Fatal(err)
	}
	if got := branches(); got != forgeRefApplyBatch+extra {
		t.Fatalf("second run left %d branches, want all %d", got, forgeRefApplyBatch+extra)
	}
	if strings.Contains(note(), "paged") {
		t.Fatalf("nothing is deferred after the second run, note=%q", note())
	}

	// Converged: a third run changes nothing.
	if err := reconcileTestScope(t, srv, repo, "refs"); err != nil {
		t.Fatal(err)
	}
	if got := branches(); got != forgeRefApplyBatch+extra {
		t.Fatalf("third run changed the branches: %d", got)
	}
}

func TestSameAnalysisRevisionIgnoresLegacyVersionPrefix(t *testing.T) {
	srv := &Server{cfg: config.Config{
		SecretScan:   config.SecretScanConfig{Enabled: true, OnPush: true, Providers: []string{"gitleaks"}},
		DepInventory: config.DepInventoryConfig{Enabled: true, OnPush: true},
	}}
	current := srv.forgeAnalysisRevision()
	if !sameAnalysisRevision(current, current) {
		t.Fatal("identical revisions must match")
	}
	if !sameAnalysisRevision("v0.1.0-alpha.113|"+current, current) {
		t.Fatal("legacy version-prefixed checkpoint with identical scanner config must match")
	}
	if sameAnalysisRevision("", current) {
		t.Fatal("empty previous revision must not match")
	}
	srv.cfg.SecretScan.OnPush = false
	if sameAnalysisRevision(current, srv.forgeAnalysisRevision()) {
		t.Fatal("changed scanner config must invalidate the revision")
	}
	if sameAnalysisRevision("v0.1.0-alpha.113|"+current, srv.forgeAnalysisRevision()) {
		t.Fatal("legacy checkpoint with different scanner config must not match")
	}
}

// Ref reconciliation needs the repository's release tag policy for every known
// tag that has a finished snapshot, and for every new or moved tag. The policy
// lives in .hibou.yaml, read from the forge: it must be read once per run, not
// once per tag, or a repository with hundreds of release tags cannot finish
// inside the reconciliation timeout and the run rolls back forever.
func TestApplyObservedRefsReadsReleaseTagPolicyOncePerRun(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	fake := &scannerScopeForge{
		compareCountingForge: &compareCountingForge{discoveryTestForgeProvider: &discoveryTestForgeProvider{id: "github"}},
		config:               "version: 1\n",
	}
	srv.forges = map[string]forge.Provider{"github": fake}
	srv.repoConfigLoader = repoconfig.NewLoader(srv.forges, srv.log)
	srv.cfg.DepInventory = config.DepInventoryConfig{Enabled: true, OnPush: true}
	repo := createUploadTestRepository(t, srv, org)
	bindTestOrgToForgeAccount(t, srv, org, "acme")
	// Unique coordinates: the push path looks the repository up by provider
	// id, and other tests leave an acme/app behind in the shared database.
	if _, err := srv.db.Exec(`UPDATE repositories SET provider_id = $2 WHERE id = $1`, repo.ID, "acme/"+uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	repo, err := srv.queries.GetRepositoryByID(ctx, repo.ID)
	if err != nil || repo == nil {
		t.Fatalf("reload repository: %v", err)
	}

	// Known tags with a finished snapshot: the release loop.
	const known = 5
	observed := make([]forge.RefObservation, 0, 2*known)
	for i := range known {
		name := fmt.Sprintf("v1.0.%d", i)
		sha := fmt.Sprintf("%040x", i+1)
		ref, err := srv.queries.UpsertRef(ctx, repo.ID, name, store.RefTypeTag, store.UpsertRefOptions{LatestCommitSHA: &sha})
		if err != nil {
			t.Fatalf("UpsertRef(%s): %v", name, err)
		}
		snapshot, err := srv.queries.CreatePlaceholderSnapshot(ctx, ref.ID, sha)
		if err != nil || snapshot == nil {
			t.Fatalf("CreatePlaceholderSnapshot(%s): %v", name, err)
		}
		if _, err := srv.db.ExecContext(ctx, `UPDATE snapshots SET status = 'complete' WHERE id = $1`, snapshot.ID); err != nil {
			t.Fatalf("complete snapshot: %v", err)
		}
		observed = append(observed, forge.RefObservation{Name: name, SHA: sha, Tag: true})
	}
	// Tags seen for the first time: the push path, which asks the policy
	// whether the tag is a release to extract dependencies for.
	const fresh = 5
	for i := range fresh {
		observed = append(observed, forge.RefObservation{Name: fmt.Sprintf("v2.0.%d", i), SHA: fmt.Sprintf("%040x", 100+i), Tag: true})
	}

	fake.reads.Store(0)
	if _, _, _, err := srv.applyObservedRefs(ctx, repo, observed, nil, false); err != nil {
		t.Fatalf("applyObservedRefs: %v", err)
	}
	if got := fake.reads.Load(); got != 1 {
		t.Fatalf(".hibou.yaml reads = %d for %d known and %d new tags, want 1 per run", got, known, fresh)
	}
	var releases, extractions int
	if err := srv.db.QueryRowContext(ctx, `SELECT count(*) FROM releases WHERE repo_id = $1`, repo.ID).Scan(&releases); err != nil {
		t.Fatal(err)
	}
	if releases != known {
		t.Fatalf("releases derived = %d, want %d", releases, known)
	}
	if err := srv.db.QueryRowContext(ctx, `SELECT count(*) FROM dep_extraction_jobs WHERE repo_id = $1 AND ref_name LIKE 'v2.0.%'`, repo.ID).Scan(&extractions); err != nil {
		t.Fatal(err)
	}
	if extractions != fresh {
		t.Fatalf("dependency extractions enqueued for new tags = %d, want %d", extractions, fresh)
	}

	fake.reads.Store(0)
	if _, _, _, err := srv.applyObservedRefs(ctx, repo, observed, observed, true); err != nil {
		t.Fatal(err)
	}
	if got := fake.reads.Load(); got != 0 {
		t.Fatalf("converged tags caused %d policy reads", got)
	}
}

func TestReleaseTagPolicyContextError(t *testing.T) {
	srv := &Server{}
	ctx := withReleaseTagPolicyMemo(context.Background())
	id := uuid.New()
	if _, err := srv.releaseProductMatcherForRepo(ctx, id); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	expired, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	for _, done := range []context.Context{canceled, expired} {
		for _, repoID := range []uuid.UUID{id, uuid.New()} {
			if _, err := srv.releaseProductMatcherForRepo(done, repoID); !errors.Is(err, done.Err()) {
				t.Fatalf("got %v, want %v", err, done.Err())
			}
		}
	}
}

func TestApplyObservedRefsPagesUnchangedReleaseBacklog(t *testing.T) {
	srv, repo, _ := newReconciliationFixture(t)
	ctx := context.Background()
	tx, err := srv.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	domain := &Server{cfg: srv.cfg, queries: srv.queries.WithTx(tx), log: srv.log}
	const tags = 5000
	const missing = forgeRefApplyBatch + 1
	_, err = tx.ExecContext(ctx, `
		WITH heads AS (
			INSERT INTO refs(repo_id, name, ref_type, latest_commit_sha)
			SELECT $1, 'v1.0.' || i, 'tag', lpad(to_hex(i), 40, '0')
			FROM generate_series(1, $2::int) i
			RETURNING id, name, latest_commit_sha
		), finished AS (
			INSERT INTO snapshots(ref_id, commit_sha, status)
			SELECT id, latest_commit_sha, 'complete' FROM heads
			RETURNING id, ref_id
		)
		INSERT INTO releases(repo_id, ref_id, snapshot_id, version, source)
		SELECT $1, h.id, f.id, h.name, 'tag'
		FROM heads h JOIN finished f ON f.ref_id = h.id
		WHERE split_part(h.name, '.', 3)::int > $3`, repo.ID, tags, missing)
	if err != nil {
		t.Fatal(err)
	}
	observed := make([]forge.RefObservation, tags)
	for i := range tags {
		observed[i] = forge.RefObservation{Name: fmt.Sprintf("v1.0.%d", i+1), SHA: fmt.Sprintf("%040x", i+1), Tag: true}
	}
	for poll, want := range []int{1, 0, 0} {
		changed, deferred, checkpoint, err := domain.applyObservedRefs(ctx, repo, observed, observed, true)
		if err != nil || changed || deferred != want || len(checkpoint) != tags {
			t.Fatalf("poll %d: changed=%v deferred=%d want=%d checkpoint=%d err=%v", poll, changed, deferred, want, len(checkpoint), err)
		}
		candidates, err := domain.queries.ListTagReleaseCandidates(ctx, repo.ID)
		if err != nil || len(candidates) != want {
			t.Fatalf("poll %d: remaining=%d want=%d err=%v", poll, len(candidates), want, err)
		}
	}
}

type failingConfigForge struct {
	*compareCountingForge
	failReads atomic.Bool
}

func (f *failingConfigForge) GetFileContent(context.Context, string, string, string, string) ([]byte, error) {
	if f.failReads.Load() {
		return nil, &forge.APIError{Provider: f.ID(), Status: http.StatusBadGateway, Path: ".hibou.yaml"}
	}
	return []byte("version: 1\n"), nil
}

func TestApplyObservedRefsDoesNotCheckpointNewTagsWhenPolicyUnreadable(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	fake := &failingConfigForge{
		compareCountingForge: &compareCountingForge{discoveryTestForgeProvider: &discoveryTestForgeProvider{id: "github"}},
	}
	fake.failReads.Store(true)
	srv.forges = map[string]forge.Provider{"github": fake}
	srv.repoConfigLoader = repoconfig.NewLoader(srv.forges, srv.log)
	srv.cfg.DepInventory = config.DepInventoryConfig{Enabled: true, OnPush: true}
	repo := createUploadTestRepository(t, srv, org)
	bindTestOrgToForgeAccount(t, srv, org, "acme")
	if _, err := srv.db.Exec(`UPDATE repositories SET provider_id = $2 WHERE id = $1`, repo.ID, "acme/"+uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	repo, err := srv.queries.GetRepositoryByID(ctx, repo.ID)
	if err != nil || repo == nil {
		t.Fatalf("reload repository: %v", err)
	}

	observed := []forge.RefObservation{
		{Name: "v1.0.0", SHA: strings.Repeat("a", 40), Tag: true},
		{Name: "v1.0.1", SHA: strings.Repeat("b", 40), Tag: true},
	}

	tx, err := srv.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	domain := &Server{cfg: srv.cfg, queries: srv.queries.WithTx(tx), log: srv.log, forges: srv.forges, repoConfigLoader: srv.repoConfigLoader, bus: events.New(srv.log)}
	_, _, _, applyErr := domain.applyObservedRefs(ctx, repo, observed, nil, false)
	_ = tx.Rollback()
	if !errors.Is(applyErr, errReleaseTagPolicy) {
		t.Fatalf("applyObservedRefs error = %v, want %v", applyErr, errReleaseTagPolicy)
	}
	var apiErr *forge.APIError
	if !errors.As(applyErr, &apiErr) || apiErr.Status != http.StatusBadGateway {
		t.Fatalf("applyObservedRefs error %v lost underlying forge APIError cause", applyErr)
	}

	// Once the forge recovers, the next poll enqueues both release tags cleanly.
	fake.failReads.Store(false)
	_, _, applied, err := srv.applyObservedRefs(ctx, repo, observed, nil, false)
	if err != nil || len(applied) != len(observed) {
		t.Fatalf("recovery applyObservedRefs applied=%d err=%v", len(applied), err)
	}
	var queued int
	if err := srv.db.QueryRowContext(ctx, `SELECT count(*) FROM dep_extraction_jobs WHERE repo_id = $1 AND reason = 'release'`, repo.ID).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if queued != len(observed) {
		t.Fatalf("release dep extractions queued = %d, want %d", queued, len(observed))
	}
}

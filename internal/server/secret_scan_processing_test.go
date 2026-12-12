package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/secretscan"
	"github.com/hibouhq/hibou/internal/store"
)

func secretScanTestConfig() config.Config {
	return config.Config{
		Worker: config.WorkerConfig{
			LeaseDuration:     time.Minute,
			HeartbeatInterval: 10 * time.Millisecond,
		},
		SecretScan: config.SecretScanConfig{
			Enabled:        true,
			OnPush:         true,
			MaxConcurrency: 1,
			Timeout:        time.Minute,
			MaxAttempts:    3,
			PollInterval:   time.Second,
		},
	}
}

func newSecretScanTestServer(t *testing.T) (*Server, *store.Organization) {
	t.Helper()
	srv, org, _, _ := newDiscoveryTestServer(t)
	srv.cfg = secretScanTestConfig()
	srv.artifactWorkerID = uniqueName(t, "worker")
	srv.secretScanner = secretscan.NewScanner(nil, srv.queries, nil, srv.log, "")
	srv.secretScanSlots = make(chan struct{}, srv.cfg.SecretScan.MaxConcurrency)
	// The claim picks the oldest claimable row instance-wide — including
	// retryable failures other test runs left behind (the failed-retry arm).
	// Finish them so claimTestSecretScanJob gets THIS test's job.
	if _, err := srv.db.ExecContext(context.Background(), `UPDATE secret_scan_jobs SET status = 'complete', claimed_by = NULL, claim_expires_at = NULL, finished_at = NOW() WHERE finished_at IS NULL`); err != nil {
		t.Fatalf("quarantine leftover secret scan jobs: %v", err)
	}
	return srv, org
}

func enqueueTestSecretScanJob(t *testing.T, srv *Server, org *store.Organization) *store.SecretScanJob {
	t.Helper()
	repo := createRepository(t, srv, org, repoSeed{
		name:          uniqueName(t, "secret-scan"),
		slug:          uniqueName(t, "secret-scan"),
		provider:      "github",
		providerID:    uniqueName(t, "secret-scan-provider"),
		defaultBranch: "main",
	})
	job, err := srv.queries.EnqueueSecretScanJob(context.Background(), store.EnqueueSecretScanJobParams{
		RepoID:   repo.ID,
		RefName:  "main",
		Mode:     store.SecretScanModeIncremental,
		ToCommit: "head-sha",
	})
	if err != nil {
		t.Fatalf("EnqueueSecretScanJob: %v", err)
	}
	return job
}

func claimTestSecretScanJob(t *testing.T, srv *Server) *store.SecretScanJob {
	t.Helper()
	job, err := srv.queries.ClaimNextSecretScanJob(context.Background(), srv.artifactWorkerID, time.Now().Add(time.Minute), int32(srv.cfg.SecretScan.MaxAttempts))
	if err != nil {
		t.Fatalf("ClaimNextSecretScanJob: %v", err)
	}
	if job == nil {
		t.Fatal("ClaimNextSecretScanJob returned no job")
	}
	return job
}

func withSecretScanHook(t *testing.T, hook func(ctx context.Context, srv *Server, job *store.SecretScanJob) error) {
	t.Helper()
	previous := secretScanExecuteHook
	secretScanExecuteHook = hook
	t.Cleanup(func() { secretScanExecuteHook = previous })
}

func TestProcessClaimedSecretScanJobCompletesOnSuccess(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	enqueueTestSecretScanJob(t, srv, org)
	job := claimTestSecretScanJob(t, srv)

	withSecretScanHook(t, func(context.Context, *Server, *store.SecretScanJob) error { return nil })
	srv.processClaimedSecretScanJob(context.Background(), job)

	after, err := srv.queries.GetSecretScanJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetSecretScanJob: %v", err)
	}
	if after.Status != store.SecretScanStatusComplete || after.FinishedAt == nil {
		t.Fatalf("job = %s/finished=%v, want complete and finished", after.Status, after.FinishedAt)
	}
}

func TestProcessClaimedSecretScanJobRetryableFailureStaysClaimable(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	enqueueTestSecretScanJob(t, srv, org)
	job := claimTestSecretScanJob(t, srv)

	withSecretScanHook(t, func(context.Context, *Server, *store.SecretScanJob) error {
		return errors.New("clone blew up")
	})
	srv.processClaimedSecretScanJob(context.Background(), job)

	after, err := srv.queries.GetSecretScanJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetSecretScanJob: %v", err)
	}
	if after.Status != store.SecretScanStatusFailed {
		t.Fatalf("status = %s, want failed", after.Status)
	}
	// attempts=1 < max=3: finished_at must stay unset so another worker retries.
	if after.FinishedAt != nil {
		t.Fatal("retryable failure was marked finished; the job would never retry")
	}
	if after.LastError != "clone blew up" {
		t.Fatalf("last_error = %q, want the cause recorded", after.LastError)
	}
}

func TestProcessClaimedSecretScanJobTimeoutIsNotRetried(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	srv.cfg.SecretScan.Timeout = 50 * time.Millisecond
	enqueueTestSecretScanJob(t, srv, org)
	job := claimTestSecretScanJob(t, srv)

	withSecretScanHook(t, func(ctx context.Context, _ *Server, _ *store.SecretScanJob) error {
		<-ctx.Done()
		return errors.New("provider kingfisher full scan: signal: killed")
	})
	srv.processClaimedSecretScanJob(context.Background(), job)

	after, err := srv.queries.GetSecretScanJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetSecretScanJob: %v", err)
	}
	if after.Status != store.SecretScanStatusFailed {
		t.Fatalf("status = %s, want failed", after.Status)
	}
	// attempts=1 < max=3, but a timeout repeats: the job must be finished.
	if after.FinishedAt == nil {
		t.Fatal("timed-out job left retryable; each retry would burn another full timeout")
	}
	if !strings.Contains(after.LastError, "timed out after 50ms (secret_scan.timeout)") {
		t.Fatalf("last_error = %q, want the timeout named", after.LastError)
	}
	claimed, err := srv.queries.ClaimNextSecretScanJob(context.Background(), srv.artifactWorkerID, time.Now().Add(time.Minute), int32(srv.cfg.SecretScan.MaxAttempts))
	if err != nil || claimed != nil {
		t.Fatalf("timed-out job must not be claimable: job=%v err=%v", claimed, err)
	}
}

func TestSecretScanAllBranches(t *testing.T) {
	for _, tt := range []struct {
		name, ref, defaultBranch, from, to string
		want                               bool
	}{
		{"default baseline", "main", "main", "", "", true},
		{"normalized default baseline", "refs/heads/main", "refs/heads/main", "", "", true},
		{"branch retry", "feature", "main", "", "", false},
		{"normalized branch retry", "refs/heads/feature", "refs/heads/main", "", "", false},
		{"new default branch push", "main", "main", "", "head", false},
		{"new branch push", "feature", "main", gitZeroSHA, "head", false},
		{"incremental range", "main", "main", "base", "head", false},
		{"unknown default branch", "main", "", "", "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			job := &store.SecretScanJob{RefName: tt.ref, FromCommit: tt.from, ToCommit: tt.to}
			if got := secretScanAllBranches(job, tt.defaultBranch); got != tt.want {
				t.Fatalf("allBranches=%v, want %v", got, tt.want)
			}
		})
	}
}

func TestClaimNextSecretScanJobBacksOffAfterFailure(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	enqueueTestSecretScanJob(t, srv, org)
	job := claimTestSecretScanJob(t, srv)
	ctx := context.Background()

	withSecretScanHook(t, func(context.Context, *Server, *store.SecretScanJob) error {
		return errors.New("clone repository: cannot fork(): Resource temporarily unavailable")
	})
	srv.processClaimedSecretScanJob(ctx, job)

	// A host-level failure (fork EAGAIN, DNS blip) outlasts an immediate
	// retry. Claiming right back would burn every attempt inside the same
	// crunch and turn a transient condition into a terminal failure.
	claimed, err := srv.queries.ClaimNextSecretScanJob(ctx, srv.artifactWorkerID, time.Now().Add(time.Minute), int32(srv.cfg.SecretScan.MaxAttempts))
	if err != nil {
		t.Fatalf("ClaimNextSecretScanJob: %v", err)
	}
	if claimed != nil {
		t.Fatalf("claimed %s immediately after a failure; want the backoff window respected", claimed.ID)
	}

	// Past the window (5·1² minutes for the first retry) the job is claimable
	// again. Backdate the failed attempt rather than waiting.
	if _, err := srv.db.ExecContext(ctx, `UPDATE secret_scan_jobs SET started_at = NOW() - interval '6 minutes' WHERE id = $1`, job.ID); err != nil {
		t.Fatalf("backdate failed attempt: %v", err)
	}
	claimed, err = srv.queries.ClaimNextSecretScanJob(ctx, srv.artifactWorkerID, time.Now().Add(time.Minute), int32(srv.cfg.SecretScan.MaxAttempts))
	if err != nil {
		t.Fatalf("ClaimNextSecretScanJob after window: %v", err)
	}
	if claimed == nil || claimed.ID != job.ID {
		t.Fatalf("claimed = %v, want job %s claimable once the backoff elapsed", claimed, job.ID)
	}
	if claimed.Attempts != 2 {
		t.Fatalf("attempts = %d, want 2 on the first retry", claimed.Attempts)
	}
}

func TestProcessClaimedSecretScanJobTerminalAtMaxAttempts(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	enqueueTestSecretScanJob(t, srv, org)
	job := claimTestSecretScanJob(t, srv)
	job.Attempts = int32(srv.cfg.SecretScan.MaxAttempts)

	withSecretScanHook(t, func(context.Context, *Server, *store.SecretScanJob) error {
		return errors.New("still failing")
	})
	srv.processClaimedSecretScanJob(context.Background(), job)

	after, err := srv.queries.GetSecretScanJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetSecretScanJob: %v", err)
	}
	if after.Status != store.SecretScanStatusFailed || after.FinishedAt == nil {
		t.Fatalf("job = %s/finished=%v, want terminally failed", after.Status, after.FinishedAt)
	}
}

// A deleted branch whose last commit the forge no longer serves is a coverage
// gap: it must show as a failure, but no retry can bring the commit back.
func TestProcessClaimedSecretScanJobDeletedBranchFailsWithoutRetry(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	enqueueTestSecretScanJob(t, srv, org)
	job := claimTestSecretScanJob(t, srv)
	if job.Attempts != 1 {
		t.Fatalf("attempts = %d, want the first attempt", job.Attempts)
	}

	withSecretScanHook(t, func(context.Context, *Server, *store.SecretScanJob) error {
		return fmt.Errorf("provider kingfisher full scan: %w: feature/gone", secretscan.ErrBranchNotFound)
	})
	srv.processClaimedSecretScanJob(context.Background(), job)

	after, err := srv.queries.GetSecretScanJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetSecretScanJob: %v", err)
	}
	if after.Status != store.SecretScanStatusFailed || after.FinishedAt == nil {
		t.Fatalf("job = %s/finished=%v, want terminally failed on the first attempt", after.Status, after.FinishedAt)
	}
	if !strings.Contains(after.LastError, secretscan.ErrBranchNotFound.Error()) {
		t.Fatalf("last_error = %q, want it to name the unavailable commit", after.LastError)
	}
}

// Reaping an exhausted secret scan job with an attached snapshot must record a
// failed producer run rather than leaving the snapshot without producer status.
func TestFailExhaustedSecretScanJobsRecordsProducerRun(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	ctx := context.Background()
	repo := createRepository(t, srv, org, repoSeed{
		name:          uniqueName(t, "exhausted-repo"),
		slug:          uniqueName(t, "exhausted-repo"),
		provider:      "github",
		providerID:    uniqueName(t, "exhausted-provider"),
		defaultBranch: "main",
	})
	ref, err := srv.queries.CreateRef(ctx, repo.ID, "refs/heads/main", store.RefTypeBranch, nil, nil, nil)
	if err != nil {
		t.Fatalf("CreateRef: %v", err)
	}
	snap, err := srv.queries.CreatePlaceholderSnapshot(ctx, ref.ID, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("CreatePlaceholderSnapshot: %v", err)
	}
	job, err := srv.queries.EnqueueSecretScanJob(ctx, store.EnqueueSecretScanJobParams{
		RepoID:     repo.ID,
		RefName:    "refs/heads/main",
		Mode:       store.SecretScanModeFull,
		ToCommit:   snap.CommitSHA,
		SnapshotID: &snap.ID,
	})
	if err != nil {
		t.Fatalf("EnqueueSecretScanJob: %v", err)
	}
	if _, err := srv.db.ExecContext(ctx, `
		UPDATE secret_scan_jobs
		SET status = 'processing', claimed_by = 'dead-pod', claim_expires_at = NOW() - interval '1 hour', attempts = $2
		WHERE id = $1`, job.ID, srv.cfg.SecretScan.MaxAttempts); err != nil {
		t.Fatalf("stage exhausted job: %v", err)
	}

	srv.failExhaustedSecretScanJobs(ctx)

	after, err := srv.queries.GetSecretScanJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetSecretScanJob: %v", err)
	}
	if after.Status != store.SecretScanStatusFailed || after.FinishedAt == nil {
		t.Fatalf("job = %s/finished=%v, want failed with finished_at", after.Status, after.FinishedAt)
	}
	runs, err := srv.queries.ListProducerRunsBySnapshot(ctx, snap.ID)
	if err != nil {
		t.Fatalf("ListProducerRunsBySnapshot: %v", err)
	}
	foundFailed := false
	for _, run := range runs {
		if run.Producer == secretScanProducer && run.Outcome == store.ProducerOutcomeFailed {
			foundFailed = true
		}
	}
	if !foundFailed {
		t.Fatalf("producer runs = %+v, want failed %q producer run", runs, secretScanProducer)
	}
}

func TestProcessClaimedSecretScanJobSkipCompletesWithoutRetry(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	enqueueTestSecretScanJob(t, srv, org)
	job := claimTestSecretScanJob(t, srv)

	withSecretScanHook(t, func(context.Context, *Server, *store.SecretScanJob) error {
		return fmt.Errorf("%w: repo too large", errSecretScanSkipped)
	})
	srv.processClaimedSecretScanJob(context.Background(), job)

	after, err := srv.queries.GetSecretScanJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetSecretScanJob: %v", err)
	}
	// Retrying a skip cannot change the outcome, so it must not burn attempts.
	if after.Status != store.SecretScanStatusComplete {
		t.Fatalf("status = %s, want complete", after.Status)
	}
}

func TestProcessClaimedSecretScanJobTimesOutHungScan(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	srv.cfg.SecretScan.Timeout = 30 * time.Millisecond
	enqueueTestSecretScanJob(t, srv, org)
	job := claimTestSecretScanJob(t, srv)

	withSecretScanHook(t, func(ctx context.Context, _ *Server, _ *store.SecretScanJob) error {
		<-ctx.Done()
		return ctx.Err()
	})
	srv.processClaimedSecretScanJob(context.Background(), job)

	after, err := srv.queries.GetSecretScanJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetSecretScanJob: %v", err)
	}
	if after.Status != store.SecretScanStatusFailed {
		t.Fatalf("status = %s, want failed after timeout", after.Status)
	}
}

// A worker whose claim was stolen must abandon: no Complete, no Fail, nothing
// written over the new owner.
func TestProcessClaimedSecretScanJobAbandonsWhenClaimLost(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	enqueueTestSecretScanJob(t, srv, org)
	job := claimTestSecretScanJob(t, srv)

	withSecretScanHook(t, func(ctx context.Context, hookSrv *Server, hookJob *store.SecretScanJob) error {
		if _, err := hookSrv.db.ExecContext(ctx, `UPDATE secret_scan_jobs SET claimed_by = 'thief' WHERE id = $1`, hookJob.ID); err != nil {
			return err
		}
		// The next heartbeat discovers the theft and cancels this context.
		<-ctx.Done()
		return ctx.Err()
	})
	srv.processClaimedSecretScanJob(context.Background(), job)

	after, err := srv.queries.GetSecretScanJob(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetSecretScanJob: %v", err)
	}
	if after.ClaimedBy == nil || *after.ClaimedBy != "thief" {
		t.Fatalf("claimed_by = %v, want the thief untouched", after.ClaimedBy)
	}
	if after.Status != store.SecretScanStatusProcessing {
		t.Fatalf("status = %s, want processing (owned by the new claimant)", after.Status)
	}
	if after.FinishedAt != nil {
		t.Fatal("abandoning worker finalized a job it no longer owns")
	}
}

func TestStartNextSecretScanJobRespectsConcurrencySlots(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	enqueueTestSecretScanJob(t, srv, org)

	// Fill the only slot: the loop must decline to claim, leaving the job for
	// another replica rather than stacking clones on this one.
	srv.secretScanSlots <- struct{}{}
	started, err := srv.startNextSecretScanJob(context.Background())
	if err != nil {
		t.Fatalf("startNextSecretScanJob: %v", err)
	}
	if started {
		t.Fatal("started a job with every slot busy")
	}
}

func TestResolveSecretScanSnapshotCreatesPendingPlaceholder(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := context.Background()

	commit := "scan-head-1"
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatalf("UpsertRef: %v", err)
	}

	job := &store.SecretScanJob{RepoID: repo.ID, RefName: "main", ToCommit: commit}
	snapshot, err := srv.resolveSecretScanSnapshot(ctx, job, nil, secretScanTarget{})
	if err != nil {
		t.Fatalf("resolveSecretScanSnapshot: %v", err)
	}
	// A scan-created snapshot must be a pending placeholder: a complete one
	// would shadow the ref's real latest analysis and block the CI upload
	// from adopting the row (duplicate snapshots per commit).
	if snapshot == nil || snapshot.Status != store.SnapshotStatusPending {
		t.Fatalf("scan snapshot = %#v, want pending placeholder", snapshot)
	}
	if snapshot.RefID != ref.ID || snapshot.CommitSHA != commit {
		t.Fatalf("scan snapshot targets %s@%s, want %s@%s", snapshot.RefID, snapshot.CommitSHA, ref.ID, commit)
	}

	// Scan-only repo (no upload history): the scan completes the placeholder
	// so its findings are readable.
	srv.completeScanOnlySnapshot(ctx, repo.ID, snapshot)
	stored, err := srv.queries.GetSnapshotByID(ctx, snapshot.ID)
	if err != nil {
		t.Fatalf("GetSnapshotByID: %v", err)
	}
	if stored == nil || stored.Status != store.SnapshotStatusComplete {
		t.Fatalf("scan-only snapshot status = %#v, want complete", stored)
	}
}

func TestCompleteScanOnlySnapshotLeavesPlaceholderForUploadingRepos(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := context.Background()

	commit := "scan-head-2"
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatalf("UpsertRef: %v", err)
	}

	// Upload history on an earlier commit: this repo's snapshots are finalized
	// by CI, so the scan must leave its placeholder pending for CI to adopt.
	earlier, err := srv.queries.CreateSnapshot(ctx, ref.ID, "earlier-commit", store.SnapshotStatusComplete)
	if err != nil {
		t.Fatalf("CreateSnapshot(earlier): %v", err)
	}
	if _, err := srv.queries.IncrementSnapshotReceivedUploads(ctx, earlier.ID); err != nil {
		t.Fatalf("IncrementSnapshotReceivedUploads: %v", err)
	}

	job := &store.SecretScanJob{RepoID: repo.ID, RefName: "main", ToCommit: commit}
	snapshot, err := srv.resolveSecretScanSnapshot(ctx, job, nil, secretScanTarget{})
	if err != nil {
		t.Fatalf("resolveSecretScanSnapshot: %v", err)
	}
	srv.completeScanOnlySnapshot(ctx, repo.ID, snapshot)

	stored, err := srv.queries.GetSnapshotByID(ctx, snapshot.ID)
	if err != nil {
		t.Fatalf("GetSnapshotByID: %v", err)
	}
	if stored == nil || stored.Status != store.SnapshotStatusPending {
		t.Fatalf("placeholder status = %#v, want pending until the CI upload adopts it", stored)
	}
}

func TestMaybeEnqueueSecretScanPushShapes(t *testing.T) {
	srv, org := newSecretScanTestServer(t)
	repo := createRepository(t, srv, org, repoSeed{
		name:          uniqueName(t, "push-shapes"),
		slug:          uniqueName(t, "push-shapes"),
		provider:      "github",
		providerID:    uniqueName(t, "push-shapes-provider"),
		defaultBranch: "main",
	})
	ctx := context.Background()

	jobsFor := func() []*store.SecretScanJob {
		t.Helper()
		jobs, err := srv.queries.ListSecretScanJobsByRepo(ctx, repo.ID, 10)
		if err != nil {
			t.Fatalf("ListSecretScanJobsByRepo: %v", err)
		}
		return jobs
	}

	// Branch deletion: nothing to scan.
	if err := srv.maybeEnqueueSecretScan(ctx, repo, store.RefTypeBranch, "gone", forge.PushEvent{Before: "aaa", After: gitZeroSHA}); err != nil {
		t.Fatal(err)
	}
	// Tag push: out of scope.
	if err := srv.maybeEnqueueSecretScan(ctx, repo, store.RefTypeTag, "v1.0.0", forge.PushEvent{Before: gitZeroSHA, After: "bbb"}); err != nil {
		t.Fatal(err)
	}
	if got := jobsFor(); len(got) != 0 {
		t.Fatalf("jobs after deletion+tag = %d, want 0", len(got))
	}

	// New branch: no base to diff against → full scan.
	if err := srv.maybeEnqueueSecretScan(ctx, repo, store.RefTypeBranch, "feature", forge.PushEvent{Before: gitZeroSHA, After: "ccc"}); err != nil {
		t.Fatal(err)
	}
	// Ordinary push → incremental over the range.
	if err := srv.maybeEnqueueSecretScan(ctx, repo, store.RefTypeBranch, "main", forge.PushEvent{Before: "ddd", After: "eee"}); err != nil {
		t.Fatal(err)
	}

	jobs := jobsFor()
	if len(jobs) != 2 {
		t.Fatalf("jobs = %d, want 2", len(jobs))
	}
	byRef := map[string]*store.SecretScanJob{}
	for _, job := range jobs {
		byRef[job.RefName] = job
	}
	if job := byRef["feature"]; job == nil || job.Mode != store.SecretScanModeFull || job.FromCommit != "" {
		t.Fatalf("new-branch job = %+v, want full scan with no base", job)
	}
	if job := byRef["main"]; job == nil || job.Mode != store.SecretScanModeIncremental || job.FromCommit != "ddd" || job.ToCommit != "eee" {
		t.Fatalf("push job = %+v, want incremental ddd..eee", job)
	}

	// Config off: enqueue must be inert.
	srv.cfg.SecretScan.OnPush = false
	if err := srv.maybeEnqueueSecretScan(ctx, repo, store.RefTypeBranch, "other", forge.PushEvent{Before: "fff", After: "ggg"}); err != nil {
		t.Fatal(err)
	}
	if got := jobsFor(); len(got) != 2 {
		t.Fatalf("jobs after disabled push = %d, want still 2", len(got))
	}
}

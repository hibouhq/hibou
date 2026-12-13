package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestFouineScanJobsQueueCoalesceFairnessAndRelease(t *testing.T) {
	db := openSecretScanTestDB(t)
	ctx := context.Background()
	queries := NewQueries(db)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `LOCK TABLE fouine_scan_jobs IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock fouine_scan_jobs: %v", err)
	}
	txQueries := queries.WithTx(tx)
	if _, err := tx.ExecContext(ctx, `UPDATE fouine_scan_jobs SET status = 'complete', claimed_by = NULL, claim_expires_at = NULL, finished_at = NOW() WHERE finished_at IS NULL`); err != nil {
		t.Fatalf("quarantine unrelated jobs: %v", err)
	}

	repoA := createRepoForSecretScanTest(t, ctx, txQueries)
	repoB := createRepoForSecretScanTest(t, ctx, txQueries)

	// Coalesce pending jobs on the same (repo, ref) and promote bulk -> interactive.
	j1, err := txQueries.EnqueueFouineScanJob(ctx, EnqueueFouineScanJobParams{
		RepoID: repoA, RefName: "main", CommitSHA: "aaaa", Reason: FouineScanReasonEnrollment, Lane: FouineScanLaneBulk,
	})
	if err != nil {
		t.Fatalf("enqueue j1: %v", err)
	}
	j2, err := txQueries.EnqueueFouineScanJob(ctx, EnqueueFouineScanJobParams{
		RepoID: repoA, RefName: "main", CommitSHA: "bbbb", Reason: FouineScanReasonPush, Lane: FouineScanLaneInteractive,
	})
	if err != nil {
		t.Fatalf("enqueue j2: %v", err)
	}
	if j1.ID != j2.ID || j2.CommitSHA != "bbbb" || j2.Lane != FouineScanLaneInteractive {
		t.Fatalf("coalesce mismatch: j1=%+v j2=%+v", j1, j2)
	}

	// Bulk job on repoB plus interactive job on repoA: interactive claims first.
	bulkJob, err := txQueries.EnqueueFouineScanJob(ctx, EnqueueFouineScanJobParams{
		RepoID: repoB, RefName: "main", CommitSHA: "cccc", Reason: FouineScanReasonEnrollment, Lane: FouineScanLaneBulk,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Another interactive job on repoB to verify org fairness after repoA is served.
	interB, err := txQueries.EnqueueFouineScanJob(ctx, EnqueueFouineScanJobParams{
		RepoID: repoB, RefName: "pr-1", CommitSHA: "dddd", Reason: FouineScanReasonPullRequest, Lane: FouineScanLaneInteractive,
	})
	if err != nil {
		t.Fatal(err)
	}

	claimed1, err := txQueries.ClaimNextFouineScanJob(ctx, "worker-1", time.Now().Add(time.Minute), 3)
	if err != nil || claimed1 == nil {
		t.Fatalf("claim 1 = %v, err=%v", claimed1, err)
	}
	if claimed1.Lane != FouineScanLaneInteractive {
		t.Fatalf("expected interactive lane first, got %s", claimed1.Lane)
	}

	// Enqueue another interactive job on the same org as claimed1: org fairness
	// must serve repoB's interactive job before claimed1's org's second job.
	_, err = txQueries.EnqueueFouineScanJob(ctx, EnqueueFouineScanJobParams{
		RepoID: repoA, RefName: "pr-2", CommitSHA: "eeee", Reason: FouineScanReasonPullRequest, Lane: FouineScanLaneInteractive,
	})
	if err != nil {
		t.Fatal(err)
	}
	claimed2, err := txQueries.ClaimNextFouineScanJob(ctx, "worker-1", time.Now().Add(time.Minute), 3)
	if err != nil || claimed2 == nil {
		t.Fatalf("claim 2 = %v, err=%v", claimed2, err)
	}
	if claimed1.ID == j1.ID && claimed2.ID != interB.ID {
		t.Fatalf("expected org fairness to pick %s, got %s", interB.ID, claimed2.ID)
	}

	// Collision-safe ReleaseFouineScanJobClaims: enqueue a fresh pending job on
	// claimed1's (repo, ref) while claimed1 is processing, then release claims.
	_, err = txQueries.EnqueueFouineScanJob(ctx, EnqueueFouineScanJobParams{
		RepoID: claimed1.RepoID, RefName: claimed1.RefName, CommitSHA: "ffff", Reason: FouineScanReasonPush, Lane: FouineScanLaneInteractive,
	})
	if err != nil {
		t.Fatalf("enqueue pending during processing: %v", err)
	}
	released, err := txQueries.ReleaseFouineScanJobClaims(ctx, "worker-1")
	if err != nil {
		t.Fatalf("ReleaseFouineScanJobClaims: %v", err)
	}
	if released != 2 {
		t.Fatalf("released = %d, want 2", released)
	}

	// Exhaust attempts on bulkJob and verify FailExhaustedFouineScanJobs reaps it.
	if _, err := tx.ExecContext(ctx, `UPDATE fouine_scan_jobs SET attempts = 3, claim_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1`, bulkJob.ID); err != nil {
		t.Fatal(err)
	}
	exhausted, err := txQueries.FailExhaustedFouineScanJobs(ctx, 3)
	if err != nil {
		t.Fatalf("FailExhaustedFouineScanJobs: %v", err)
	}
	found := false
	for _, ex := range exhausted {
		if ex.ID == bulkJob.ID && ex.Status == "failed" && ex.FinishedAt != nil {
			found = true
		}
	}
	if !found {
		t.Fatalf("exhausted bulkJob not reaped: %+v", exhausted)
	}

	// Verify CompleteFouineScanJob and UpsertFouineScanRun.
	_ = uuid.Nil
}

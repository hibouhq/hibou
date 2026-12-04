package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestManagedRemediationLeaseRevisionAndCancellation(t *testing.T) {
	db := openSecretScanTestDB(t)
	q := NewQueries(db)
	ctx := t.Context()
	repo := createRepoForSecretScanTest(t, ctx, q)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM repositories WHERE id=$1`, repo) })

	job, err := q.CreateRemediationJob(ctx, RemediationJob{
		ID: uuid.New(), RepoID: repo, BaseSHA: strings.Repeat("a", 40),
		SourceRef: "main", Request: json.RawMessage(`{"selected":[]}`), ExpiresAt: time.Now().Add(time.Hour),
	}, nil)
	if err != nil || job.State != "queued_prepare" {
		t.Fatalf("create failed: %v %+v", err, job)
	}
	token := uuid.New()
	claimed, err := q.ClaimRemediationJob(ctx, token)
	if err != nil || claimed == nil || claimed.ID != job.ID || claimed.State != "preparing" {
		t.Fatalf("claim failed: %v %+v", err, claimed)
	}
	if ok, err := q.FinishRemediationJob(ctx, job.ID, token, "ready", json.RawMessage(`{}`), "", ""); err != nil || ok {
		t.Fatalf("wrong phase transition accepted from preparing->ready: %v %v", ok, err)
	}
	if ok, err := q.FinishRemediationJob(ctx, job.ID, token, "awaiting_selection", json.RawMessage(`{"units":["a"]}`), "", ""); err != nil || !ok {
		t.Fatalf("finish prepare failed: %v %v", ok, err)
	}
	if _, err := q.SelectRemediationUnits(ctx, repo, job.ID, job.Revision+1, json.RawMessage(`{}`)); !errors.Is(err, ErrRemediationConflict) {
		t.Fatalf("stale revision succeeded: %v", err)
	}
	selected, err := q.SelectRemediationUnits(ctx, repo, job.ID, job.Revision, json.RawMessage(`{"units":["a"]}`))
	if err != nil || selected.State != "queued_generate" || selected.Revision != job.Revision+1 {
		t.Fatalf("select failed: %v %+v", err, selected)
	}

	// Re-selecting a failed job with preserved modules advances revision and clears error.
	if _, err := db.ExecContext(ctx, `UPDATE remediation_jobs SET state='failed',error='verify unit web failed',artifact_key='k' WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	retried, err := q.SelectRemediationUnits(ctx, repo, job.ID, selected.Revision, json.RawMessage(`{"units":["b"]}`))
	if err != nil || retried.State != "queued_generate" || retried.Revision != selected.Revision+1 || retried.Error != "" || retried.ArtifactKey != "" {
		t.Fatalf("re-select from failed failed: err=%v job=%+v", err, retried)
	}

	genToken := uuid.New()
	claimed, err = q.ClaimRemediationJob(ctx, genToken)
	if err != nil || claimed == nil || claimed.State != "generating" {
		t.Fatalf("second claim failed: %v %+v", err, claimed)
	}
	if ok, err := q.RequeueRemediationJob(ctx, job.ID, genToken, "transient error"); err != nil || !ok {
		t.Fatalf("requeue failed: %v %v", ok, err)
	}
	reclaimed, err := q.ClaimRemediationJob(ctx, uuid.New())
	if err != nil || reclaimed == nil || reclaimed.State != "generating" || reclaimed.Attempts != 2 {
		t.Fatalf("reclaim failed: %v %+v", err, reclaimed)
	}
	if ok, err := q.RequeueRemediationJob(ctx, job.ID, reclaimed.LeaseToken.UUID, "second transient error"); err != nil || !ok {
		t.Fatalf("second requeue failed: %v %v", ok, err)
	}
	reclaimed, err = q.ClaimRemediationJob(ctx, uuid.New())
	if err != nil || reclaimed == nil || reclaimed.State != "generating" || reclaimed.Attempts != 3 {
		t.Fatalf("third claim failed: %v %+v", err, reclaimed)
	}
	if ok, err := q.RequeueRemediationJob(ctx, job.ID, reclaimed.LeaseToken.UUID, "third attempt"); err != nil || ok {
		t.Fatalf("requeue bypassed max attempts: %v %v", ok, err)
	}
	if cancelled, _, err := q.CancelRemediationJob(ctx, repo, job.ID); err != nil || !cancelled {
		t.Fatalf("cancel failed: %v %v", cancelled, err)
	}
	if ok, err := q.RenewRemediationLease(ctx, job.ID, reclaimed.LeaseToken.UUID); err != nil || ok {
		t.Fatalf("cancelled job renewed lease: %v %v", ok, err)
	}
	if ok, err := q.FinishRemediationJob(ctx, job.ID, reclaimed.LeaseToken.UUID, "ready", json.RawMessage(`{}`), "k", ""); err != nil || ok {
		t.Fatalf("cancelled job finished with stale token: %v %v", ok, err)
	}
}

func TestManagedPublicationFencesCancellationAndRecordsCommit(t *testing.T) {
	db := openSecretScanTestDB(t)
	q := NewQueries(db)
	ctx := t.Context()
	repo := createRepoForSecretScanTest(t, ctx, q)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM repositories WHERE id=$1`, repo) })

	job, err := q.CreateRemediationJob(ctx, RemediationJob{
		ID: uuid.New(), RepoID: repo, BaseSHA: strings.Repeat("a", 40),
		SourceRef: "main", TargetBranch: "main", Request: json.RawMessage(`{}`), ExpiresAt: time.Now().Add(time.Hour),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE remediation_jobs SET state='ready',artifact_key='private/key' WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	claimed, lease, err := q.ClaimRemediationPublication(ctx, repo, job.ID, job.Revision, time.Minute)
	if err != nil || claimed == nil || lease == uuid.Nil {
		t.Fatalf("claim publication failed: %v %+v", err, claimed)
	}
	if err := q.RecordRemediationEvent(ctx, job.ID, "publication_intent", nil); err != nil {
		t.Fatalf("audit event blocked by non-tx lease: %v", err)
	}
	if cancelled, _, cancelErr := q.CancelRemediationJob(ctx, repo, job.ID); !errors.Is(cancelErr, ErrRemediationConflict) || cancelled {
		t.Fatalf("cancellation overtook active publication lease: cancelled=%v err=%v", cancelled, cancelErr)
	}
	sha := strings.Repeat("b", 40)
	if err := q.RecordRemediationPublishedCommit(ctx, job.ID, lease, sha); err != nil {
		t.Fatalf("record published commit: %v", err)
	}
	if err := q.ReleaseRemediationPublication(ctx, job.ID, lease); err != nil {
		t.Fatal(err)
	}
	got, err := q.GetRemediationJob(ctx, repo, job.ID)
	if err != nil || got.PublishedCommitSHA != sha {
		t.Fatalf("published commit sha lost: %v %+v", err, got)
	}
	cancelled, artifactKey, err := q.CancelRemediationJob(ctx, repo, job.ID)
	if err != nil || !cancelled || artifactKey != "private/key" {
		t.Fatalf("cancel after lease release: cancelled=%v key=%q err=%v", cancelled, artifactKey, err)
	}
	if _, _, err := q.ClaimRemediationPublication(ctx, repo, job.ID, job.Revision, time.Minute); !errors.Is(err, ErrRemediationConflict) {
		t.Fatalf("cancelled draft claimed for publication: %v", err)
	}
}

func TestManagedRetryExhaustionExpiryAndMaintenanceLock(t *testing.T) {
	db := openSecretScanTestDB(t)
	q := NewQueries(db)
	ctx := t.Context()
	repo := createRepoForSecretScanTest(t, ctx, q)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM repositories WHERE id=$1`, repo) })

	job, err := q.CreateRemediationJob(ctx, RemediationJob{
		ID: uuid.New(), RepoID: repo, BaseSHA: strings.Repeat("a", 40),
		SourceRef: "main", Request: json.RawMessage(`{}`), ExpiresAt: time.Now().Add(time.Hour),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldToken := uuid.New()
	if _, err := db.ExecContext(ctx, `UPDATE remediation_jobs SET state='generating',attempts=3,lease_token=$2,lease_until=now()-interval '1 second' WHERE id=$1`, job.ID, oldToken); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExpireRemediationJobs(ctx); err != nil {
		t.Fatal(err)
	}
	current, err := q.GetRemediationJob(ctx, repo, job.ID)
	if err != nil || current.State != "failed" || current.LeaseToken.Valid {
		t.Fatalf("exhausted claim stuck active: %v %v", current, err)
	}
	if ok, err := q.FinishRemediationJob(ctx, job.ID, oldToken, "ready", json.RawMessage(`{}`), "unsafe", ""); err != nil || ok {
		t.Fatalf("exhausted stale worker completed: %v %v", ok, err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE remediation_jobs SET state='ready',expires_at=now()-interval '1 second',artifact_key='private/expiring' WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	keys, err := q.ExpireRemediationJobs(ctx)
	if err != nil || !slices.Contains(keys, "private/expiring") {
		t.Fatalf("expired artifact not returned: keys=%v err=%v", keys, err)
	}
	current, err = q.GetRemediationJob(ctx, repo, job.ID)
	if err != nil || current.State != "expired" || string(current.Request) != "{}" || current.ArtifactKey != "" {
		t.Fatalf("expired source metadata retained: %v %v", current, err)
	}
	if err := q.ClearExpiredRemediationArtifact(ctx, "private/expiring"); err != nil {
		t.Fatal(err)
	}

	ctrlID := uuid.New()
	t.Cleanup(func() { _ = q.RemoveRemediationController(context.Background(), ctrlID) })
	if err := q.HeartbeatRemediationController(ctx, ctrlID, "kubernetes-v2:node-22"); err != nil {
		t.Fatal(err)
	}
	if ready, err := q.RemediationControllerReady(ctx, "kubernetes-v2:node-22"); err != nil || !ready {
		t.Fatalf("healthy controller not ready: %v %v", ready, err)
	}
	if ready, err := q.RemediationControllerReady(ctx, "legacy"); err == nil || ready {
		t.Fatalf("non-kubernetes-v2 profile unexpectedly accepted: ready=%v err=%v", ready, err)
	}
	if err := q.RemoveRemediationController(ctx, ctrlID); err != nil {
		t.Fatal(err)
	}

	lockToken, err := q.AcquireMaintenanceLock(ctx, repo, "release/1.2", time.Minute)
	if err != nil || lockToken == uuid.Nil {
		t.Fatalf("acquire maintenance lock: %v", err)
	}
	if _, err := q.AcquireMaintenanceLock(ctx, repo, "release/1.2", time.Minute); !errors.Is(err, ErrRemediationConflict) {
		t.Fatalf("concurrent maintenance lock acquired: %v", err)
	}
	if err := q.ReleaseMaintenanceLock(ctx, repo, "release/1.2", lockToken); err != nil {
		t.Fatal(err)
	}
}

func TestManagedArtifactExpiryAndWorkloadIdentity(t *testing.T) {
	db := openSecretScanTestDB(t)
	q := NewQueries(db)
	ctx := t.Context()
	key := "remediation/orphan/" + uuid.NewString()
	t.Cleanup(func() { _ = q.ClearRemediationArtifactExpiry(context.Background(), key) })

	if err := q.RegisterRemediationArtifact(ctx, key, uuid.New(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := q.ScheduleRemediationArtifactCleanup(ctx, key); err != nil {
		t.Fatal(err)
	}
	keys, err := q.ListExpiredRemediationArtifacts(ctx)
	if err != nil || !slices.Contains(keys, key) {
		t.Fatalf("unfinalized object was not tracked for expiry: %v %v", keys, err)
	}
	if err := q.ClearRemediationArtifactExpiry(ctx, key); err != nil {
		t.Fatal(err)
	}
	keys, err = q.ListExpiredRemediationArtifacts(ctx)
	if err != nil || slices.Contains(keys, key) {
		t.Fatalf("completed cleanup was not cleared: %v %v", keys, err)
	}

	repo := createRepoForSecretScanTest(t, ctx, q)
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM repositories WHERE id=$1`, repo) })
	job, err := q.CreateRemediationJob(ctx, RemediationJob{
		ID: uuid.New(), RepoID: repo, BaseSHA: strings.Repeat("a", 40),
		SourceRef: "main", Request: json.RawMessage(`{}`), ExpiresAt: time.Now().Add(time.Hour),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	lease := uuid.New()
	if _, err := db.ExecContext(ctx, `UPDATE remediation_jobs SET state='generating',lease_token=$2,lease_until=now()+interval '60 seconds' WHERE id=$1`, job.ID, lease); err != nil {
		t.Fatal(err)
	}
	for _, pod := range []string{"", "pod-uid", "pod-uid"} {
		if err := q.BindRemediationWorkload(ctx, job.ID, lease, "attempt", "job-uid", pod); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []struct{ jobUID, podUID string }{
		{"different-job", "pod-uid"}, {"job-uid", "different-pod"},
	} {
		if err := q.BindRemediationWorkload(ctx, job.ID, lease, "attempt", id.jobUID, id.podUID); !errors.Is(err, ErrRemediationConflict) {
			t.Fatalf("identity changed within one attempt: %v", err)
		}
	}
	if err := q.BindRemediationWorkload(ctx, job.ID, uuid.New(), "attempt", "job-uid", "pod-uid"); !errors.Is(err, ErrRemediationConflict) {
		t.Fatalf("stale claim accessed broker: %v", err)
	}
	if _, _, err := q.CancelRemediationJob(ctx, repo, job.ID); err != nil {
		t.Fatal(err)
	}
	if err := q.BindRemediationWorkload(ctx, job.ID, lease, "attempt", "job-uid", "pod-uid"); !errors.Is(err, ErrRemediationConflict) {
		t.Fatalf("cancelled attempt accessed broker: %v", err)
	}
}

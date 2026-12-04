package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ErrRemediationConflict reports a stale revision, busy lease, or incompatible
// job state when mutating a managed remediation job or maintenance lock.
var ErrRemediationConflict = errors.New("remediation state or revision changed")

// RemediationJob represents a row in remediation_jobs.
type RemediationJob struct {
	ID                 uuid.UUID       `json:"id"`
	RepoID             uuid.UUID       `json:"repo_id"`
	CreatorID          uuid.NullUUID   `json:"-"`
	BaseSHA            string          `json:"base_sha"`
	SourceRef          string          `json:"source_ref"`
	TargetBranch       string          `json:"target_branch"`
	Revision           int             `json:"revision"`
	State              string          `json:"state"`
	Request            json.RawMessage `json:"-"`
	Result             json.RawMessage `json:"result"`
	Error              string          `json:"error,omitempty"`
	ArtifactKey        string          `json:"-"`
	LeaseToken         uuid.NullUUID   `json:"-"`
	LeaseUntil         sql.NullTime    `json:"-"`
	PublishLeaseToken  uuid.NullUUID   `json:"-"`
	PublishLeaseUntil  sql.NullTime    `json:"-"`
	PublishedCommitSHA string          `json:"-"`
	Attempts           int             `json:"-"`
	ExpiresAt          time.Time       `json:"expires_at"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

const remediationCols = `id, repo_id, creator_id, base_sha, source_ref, target_branch, revision, state, request, result, error, artifact_key, lease_token, lease_until, publish_lease_token, publish_lease_until, published_commit_sha, attempts, expires_at, created_at, updated_at`

func remediationColsWithAlias(alias string) string {
	cols := []string{
		"id", "repo_id", "creator_id", "base_sha", "source_ref", "target_branch",
		"revision", "state", "request", "result", "error", "artifact_key",
		"lease_token", "lease_until", "publish_lease_token", "publish_lease_until",
		"published_commit_sha", "attempts", "expires_at", "created_at", "updated_at",
	}
	var b strings.Builder
	b.Grow(len(cols) * 18)
	for i, col := range cols {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(alias)
		b.WriteByte('.')
		b.WriteString(col)
	}
	return b.String()
}

func scanRemediation(row interface{ Scan(...any) error }) (*RemediationJob, error) {
	var j RemediationJob
	err := row.Scan(
		&j.ID, &j.RepoID, &j.CreatorID, &j.BaseSHA, &j.SourceRef, &j.TargetBranch,
		&j.Revision, &j.State, &j.Request, &j.Result, &j.Error, &j.ArtifactKey,
		&j.LeaseToken, &j.LeaseUntil, &j.PublishLeaseToken, &j.PublishLeaseUntil,
		&j.PublishedCommitSHA, &j.Attempts, &j.ExpiresAt, &j.CreatedAt, &j.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &j, err
}

// CreateRemediationJob enqueues a new prepare-phase remediation job.
func (q *Queries) CreateRemediationJob(ctx context.Context, j RemediationJob, creator *uuid.UUID) (*RemediationJob, error) {
	return scanRemediation(q.sqlDB.QueryRowContext(ctx,
		`INSERT INTO remediation_jobs (id, repo_id, creator_id, base_sha, source_ref, target_branch, state, request, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, 'queued_prepare', $7, $8)
		 RETURNING `+remediationCols,
		j.ID, j.RepoID, creator, j.BaseSHA, j.SourceRef, j.TargetBranch, j.Request, j.ExpiresAt,
	))
}

// GetRemediationJob loads a single job scoped to repo, returning nil when missing.
func (q *Queries) GetRemediationJob(ctx context.Context, repo, id uuid.UUID) (*RemediationJob, error) {
	return scanRemediation(q.sqlDB.QueryRowContext(ctx,
		`SELECT `+remediationCols+` FROM remediation_jobs WHERE id = $1 AND repo_id = $2`,
		id, repo,
	))
}

// SelectRemediationUnits advances an awaiting_selection or failed job into
// queued_generate using optimistic concurrency on revision and resets attempts to
// 0 for the generate phase.
func (q *Queries) SelectRemediationUnits(ctx context.Context, repo, id uuid.UUID, revision int, request json.RawMessage) (*RemediationJob, error) {
	j, err := scanRemediation(q.sqlDB.QueryRowContext(ctx,
		`UPDATE remediation_jobs
		 SET revision = revision + 1,
		     state = 'queued_generate',
		     request = $4,
		     result = CASE WHEN jsonb_typeof(result) = 'object' THEN result - 'error' ELSE result END,
		     error = '',
		     artifact_key = '',
		     attempts = 0,
		     updated_at = now()
		 WHERE id = $1 AND repo_id = $2
		   AND revision = $3
		   AND state IN ('awaiting_selection', 'failed')
		   AND expires_at > now()
		 RETURNING `+remediationCols,
		id, repo, revision, request,
	))
	if err == nil && j == nil {
		err = ErrRemediationConflict
	}
	return j, err
}

// ClaimRemediationJob claims the oldest queued job with FOR UPDATE SKIP LOCKED.
func (q *Queries) ClaimRemediationJob(ctx context.Context, token uuid.UUID) (*RemediationJob, error) {
	return scanRemediation(q.sqlDB.QueryRowContext(ctx,
		`WITH next AS (
		    SELECT id
		    FROM remediation_jobs
		    WHERE state IN ('queued_prepare', 'queued_generate')
		      AND expires_at > now()
		    ORDER BY created_at
		    LIMIT 1
		    FOR UPDATE SKIP LOCKED
		)
		UPDATE remediation_jobs j
		SET state = CASE WHEN j.state = 'queued_prepare' THEN 'preparing' ELSE 'generating' END,
		    lease_token = $1,
		    lease_until = now() + interval '5 minutes',
		    attempts = j.attempts + 1,
		    updated_at = now()
		FROM next
		WHERE j.id = next.id
		RETURNING `+remediationColsWithAlias("j"),
		token,
	))
}

// RenewRemediationLease extends the active execution lease held by token.
func (q *Queries) RenewRemediationLease(ctx context.Context, id, token uuid.UUID) (bool, error) {
	res, err := q.sqlDB.ExecContext(ctx,
		`UPDATE remediation_jobs
		 SET lease_until = now() + interval '5 minutes', updated_at = now()
		 WHERE id = $1 AND lease_token = $2
		   AND state IN ('preparing', 'generating')
		   AND lease_until >= now()`,
		id, token,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// FinishRemediationJob completes a leased prepare or generate phase with a
// phase-matched state transition.
func (q *Queries) FinishRemediationJob(ctx context.Context, id, token uuid.UUID, state string, result json.RawMessage, key, message string) (bool, error) {
	res, err := q.sqlDB.ExecContext(ctx,
		`UPDATE remediation_jobs
		 SET state = $3,
		     result = $4,
		     artifact_key = $5,
		     error = $6,
		     lease_token = NULL,
		     lease_until = NULL,
		     updated_at = now()
		 WHERE id = $1 AND lease_token = $2
		   AND lease_until >= now()
		   AND (
		     ($3 = 'awaiting_selection' AND state = 'preparing')
		     OR ($3 = 'ready' AND state = 'generating')
		     OR ($3 = 'failed' AND state IN ('preparing', 'generating'))
		   )`,
		id, token, state, result, key, message,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RequeueRemediationJob returns a transiently interrupted leased job to its
// queue state when retry budget remains (attempts < 3).
func (q *Queries) RequeueRemediationJob(ctx context.Context, id, token uuid.UUID, message string) (bool, error) {
	res, err := q.sqlDB.ExecContext(ctx,
		`UPDATE remediation_jobs
		 SET state = CASE WHEN state = 'preparing' THEN 'queued_prepare' ELSE 'queued_generate' END,
		     error = $3,
		     lease_token = NULL,
		     lease_until = NULL,
		     updated_at = now()
		 WHERE id = $1 AND lease_token = $2
		   AND state IN ('preparing', 'generating')
		   AND attempts < 3
		   AND lease_until >= now()`,
		id, token, message,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CancelRemediationJob cancels a job unless an active publication lease holds
// it, returning any cleared artifact key so the caller can delete the object.
func (q *Queries) CancelRemediationJob(ctx context.Context, repo, id uuid.UUID) (bool, string, error) {
	var artifactKey string
	err := q.sqlDB.QueryRowContext(ctx,
		`WITH target AS (
		    SELECT id, artifact_key
		    FROM remediation_jobs
		    WHERE id = $1 AND repo_id = $2
		      AND state NOT IN ('cancelled', 'expired')
		      AND (publish_lease_until IS NULL OR publish_lease_until < now())
		    FOR UPDATE
		)
		UPDATE remediation_jobs j
		SET state = 'cancelled',
		    request = '{}',
		    result = '{}',
		    artifact_key = '',
		    lease_token = NULL,
		    lease_until = NULL,
		    publish_lease_token = NULL,
		    publish_lease_until = NULL,
		    updated_at = now()
		FROM target
		WHERE j.id = target.id
		RETURNING target.artifact_key`,
		id, repo,
	).Scan(&artifactKey)
	if err == nil {
		return true, artifactKey, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, "", err
	}
	var busy bool
	err = q.sqlDB.QueryRowContext(ctx,
		`SELECT publish_lease_until IS NOT NULL AND publish_lease_until >= now()
		 FROM remediation_jobs
		 WHERE id = $1 AND repo_id = $2 AND state NOT IN ('cancelled', 'expired')`,
		id, repo,
	).Scan(&busy)
	if err == nil && busy {
		return false, "", ErrRemediationConflict
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	return false, "", err
}

// ClaimRemediationPublication acquires a short-lived non-transactional lease to
// publish a ready remediation artifact without holding DB locks across HTTP.
func (q *Queries) ClaimRemediationPublication(ctx context.Context, repo, id uuid.UUID, revision int, ttl time.Duration) (*RemediationJob, uuid.UUID, error) {
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	token := uuid.New()
	j, err := scanRemediation(q.sqlDB.QueryRowContext(ctx,
		`UPDATE remediation_jobs
		 SET publish_lease_token = $4,
		     publish_lease_until = now() + ($5 * interval '1 second'),
		     updated_at = now()
		 WHERE id = $1 AND repo_id = $2
		   AND revision = $3
		   AND state = 'ready'
		   AND artifact_key <> ''
		   AND expires_at > now()
		   AND (publish_lease_until IS NULL OR publish_lease_until < now())
		 RETURNING `+remediationCols,
		id, repo, revision, token, ttl.Seconds(),
	))
	if err != nil {
		return nil, uuid.Nil, err
	}
	if j == nil {
		return nil, uuid.Nil, ErrRemediationConflict
	}
	return j, token, nil
}

// RecordRemediationPublishedCommit records the Git commit SHA created under an
// active publication lease so retries can reconcile partial forge operations.
func (q *Queries) RecordRemediationPublishedCommit(ctx context.Context, id, token uuid.UUID, commitSHA string) error {
	res, err := q.sqlDB.ExecContext(ctx,
		`UPDATE remediation_jobs
		 SET published_commit_sha = $3, updated_at = now()
		 WHERE id = $1 AND publish_lease_token = $2`,
		id, token, commitSHA,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrRemediationConflict
	}
	return nil
}

// ReleaseRemediationPublication releases an active publication lease.
func (q *Queries) ReleaseRemediationPublication(ctx context.Context, id, token uuid.UUID) error {
	_, err := q.sqlDB.ExecContext(ctx,
		`UPDATE remediation_jobs
		 SET publish_lease_token = NULL,
		     publish_lease_until = NULL,
		     updated_at = now()
		 WHERE id = $1 AND publish_lease_token = $2`,
		id, token,
	)
	return err
}

// ExpireRemediationJobs reclaims lapsed execution leases, expires overdue
// jobs (except those actively publishing), prunes old terminal rows and stale
// controllers, and returns artifact keys newly eligible for deletion.
func (q *Queries) ExpireRemediationJobs(ctx context.Context) ([]string, error) {
	tx, err := q.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`WITH reclaim AS (
		    SELECT id FROM remediation_jobs
		    WHERE state IN ('preparing', 'generating')
		      AND lease_until < now()
		      AND attempts < 3
		    FOR UPDATE SKIP LOCKED
		)
		UPDATE remediation_jobs j
		SET state = CASE WHEN j.state = 'preparing' THEN 'queued_prepare' ELSE 'queued_generate' END,
		    lease_token = NULL,
		    lease_until = NULL,
		    updated_at = now()
		FROM reclaim WHERE j.id = reclaim.id`); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`WITH exhausted AS (
		    SELECT id FROM remediation_jobs
		    WHERE state IN ('preparing', 'generating')
		      AND lease_until < now()
		      AND attempts >= 3
		    FOR UPDATE SKIP LOCKED
		)
		UPDATE remediation_jobs j
		SET state = 'failed',
		    lease_token = NULL,
		    lease_until = NULL,
		    error = 'remediation job timed out after maximum retry attempts',
		    updated_at = now()
		FROM exhausted WHERE j.id = exhausted.id`); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx,
		`WITH exp AS (
		    SELECT id, artifact_key
		    FROM remediation_jobs
		    WHERE state NOT IN ('failed', 'cancelled', 'expired')
		      AND expires_at < now()
		      AND (publish_lease_until IS NULL OR publish_lease_until < now())
		    FOR UPDATE SKIP LOCKED
		)
		UPDATE remediation_jobs j
		SET state = 'expired',
		    request = '{}',
		    result = '{}',
		    artifact_key = '',
		    lease_token = NULL,
		    lease_until = NULL,
		    publish_lease_token = NULL,
		    publish_lease_until = NULL,
		    updated_at = now()
		FROM exp WHERE j.id = exp.id
		RETURNING exp.artifact_key`,
	)
	if err != nil {
		return nil, err
	}
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if key != "" {
			keys = append(keys, key)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM remediation_jobs
		 WHERE state IN ('failed', 'cancelled', 'expired')
		   AND updated_at < now() - interval '30 days'`); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM remediation_controllers
		 WHERE heartbeat_at < now() - interval '1 hour'`); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return keys, nil
}

// ClearExpiredRemediationArtifact clears expiry tracking once key is removed
// from object storage.
func (q *Queries) ClearExpiredRemediationArtifact(ctx context.Context, key string) error {
	if _, err := q.sqlDB.ExecContext(ctx,
		`UPDATE remediation_jobs SET artifact_key = '' WHERE artifact_key = $1 AND state IN ('expired', 'cancelled')`,
		key,
	); err != nil {
		return err
	}
	return q.ClearRemediationArtifactExpiry(ctx, key)
}

// RegisterRemediationArtifact tracks an object-store key before upload so crashes
// cannot orphan private artifacts even after a repository is deleted.
func (q *Queries) RegisterRemediationArtifact(ctx context.Context, key string, job uuid.UUID, expires time.Time) error {
	_, err := q.sqlDB.ExecContext(ctx,
		`INSERT INTO remediation_artifact_expiry (artifact_key, job_id, expires_at)
		 VALUES ($1, $2, $3)
		 ON CONFLICT (artifact_key) DO UPDATE SET expires_at = GREATEST(remediation_artifact_expiry.expires_at, EXCLUDED.expires_at)`,
		key, job, expires,
	)
	return err
}

// ScheduleRemediationArtifactCleanup marks key immediately eligible for cleanup.
func (q *Queries) ScheduleRemediationArtifactCleanup(ctx context.Context, key string) error {
	_, err := q.sqlDB.ExecContext(ctx,
		`UPDATE remediation_artifact_expiry SET expires_at = now() WHERE artifact_key = $1`,
		key,
	)
	return err
}

// ListExpiredRemediationArtifacts lists due object-store keys not held by an
// active publication lease.
func (q *Queries) ListExpiredRemediationArtifacts(ctx context.Context) ([]string, error) {
	rows, err := q.sqlDB.QueryContext(ctx,
		`SELECT e.artifact_key
		 FROM remediation_artifact_expiry e
		 LEFT JOIN remediation_jobs j ON j.id = e.job_id
		 WHERE e.expires_at <= now()
		   AND (j.id IS NULL OR j.publish_lease_until IS NULL OR j.publish_lease_until < now())`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// ClearRemediationArtifactExpiry removes cleanup tracking for key.
func (q *Queries) ClearRemediationArtifactExpiry(ctx context.Context, key string) error {
	_, err := q.sqlDB.ExecContext(ctx, `DELETE FROM remediation_artifact_expiry WHERE artifact_key = $1`, key)
	return err
}

// RecordRemediationEvent writes an immutable audit trail entry for job id.
func (q *Queries) RecordRemediationEvent(ctx context.Context, id uuid.UUID, action string, detail any) error {
	raw, err := json.Marshal(detail)
	if err != nil || detail == nil {
		raw = json.RawMessage(`{}`)
	}
	_, err = q.sqlDB.ExecContext(ctx,
		`INSERT INTO remediation_events (job_id, action, detail) VALUES ($1, $2, $3)`,
		id, action, raw,
	)
	return err
}

// HeartbeatRemediationController records liveness for a remediation controller.
func (q *Queries) HeartbeatRemediationController(ctx context.Context, id uuid.UUID, profile string) error {
	_, err := q.sqlDB.ExecContext(ctx,
		`INSERT INTO remediation_controllers (id, profile, heartbeat_at) VALUES ($1, $2, now())
		 ON CONFLICT (id) DO UPDATE SET profile = EXCLUDED.profile, heartbeat_at = now()`,
		id, profile,
	)
	return err
}

// RemediationControllerReady returns whether a controller advertising an approved
// kubernetes-v2 profile heartbeated within the last 30 seconds.
func (q *Queries) RemediationControllerReady(ctx context.Context, profile string) (bool, error) {
	if !strings.HasPrefix(profile, "kubernetes-v2:") {
		return false, errors.New("an approved Kubernetes workload profile is required")
	}
	var ok bool
	err := q.sqlDB.QueryRowContext(ctx,
		`SELECT EXISTS(
		    SELECT 1 FROM remediation_controllers
		    WHERE profile = $1 AND heartbeat_at > now() - interval '30 seconds'
		)`,
		profile,
	).Scan(&ok)
	return ok, err
}

// RemoveRemediationController deletes a controller registration on shutdown.
func (q *Queries) RemoveRemediationController(ctx context.Context, id uuid.UUID) error {
	_, err := q.sqlDB.ExecContext(ctx, `DELETE FROM remediation_controllers WHERE id = $1`, id)
	return err
}

// BindRemediationWorkload binds (job, lease) permanently to one Kubernetes Job
// UID (and Pod UID once scheduled) for broker authentication.
func (q *Queries) BindRemediationWorkload(ctx context.Context, job, lease uuid.UUID, attempt, jobUID, podUID string) error {
	if job == uuid.Nil || lease == uuid.Nil || attempt == "" || jobUID == "" {
		return ErrRemediationConflict
	}
	tx, err := q.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var active bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(
		    SELECT 1 FROM remediation_jobs
		    WHERE id = $1 AND lease_token = $2
		      AND state IN ('preparing', 'generating')
		      AND lease_until >= now()
		)`, job, lease,
	).Scan(&active); err != nil {
		return err
	}
	if !active {
		return ErrRemediationConflict
	}
	var currentJob, currentPod string
	err = tx.QueryRowContext(ctx,
		`INSERT INTO remediation_workload_attempts (job_id, lease_token, attempt, job_uid, pod_uid)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (job_id, lease_token, attempt) DO UPDATE SET
		   pod_uid = CASE WHEN remediation_workload_attempts.pod_uid = '' THEN EXCLUDED.pod_uid ELSE remediation_workload_attempts.pod_uid END
		 RETURNING job_uid, pod_uid`,
		job, lease, attempt, jobUID, podUID,
	).Scan(&currentJob, &currentPod)
	if err != nil {
		return err
	}
	if currentJob != jobUID || (podUID != "" && currentPod != podUID) {
		return ErrRemediationConflict
	}
	return tx.Commit()
}

// SetManagedRemediationConsent toggles org-level PR creation consent.
func (q *Queries) SetManagedRemediationConsent(ctx context.Context, org uuid.UUID, enabled bool) error {
	_, err := q.sqlDB.ExecContext(ctx,
		`UPDATE organizations
		 SET settings = jsonb_set(COALESCE(settings, '{}'), '{managed_remediation_pr_consent}', to_jsonb($2::boolean))
		 WHERE id = $1`,
		org, enabled,
	)
	return err
}

// SetManagedMaintenanceSettings stores org-level maintenance target mappings.
func (q *Queries) SetManagedMaintenanceSettings(ctx context.Context, org uuid.UUID, settings json.RawMessage) error {
	_, err := q.sqlDB.ExecContext(ctx,
		`UPDATE organizations
		 SET settings = jsonb_set(COALESCE(settings, '{}'), '{managed_remediation_targets}', $2::jsonb)
		 WHERE id = $1`,
		org, settings,
	)
	return err
}

// AcquireMaintenanceLock acquires a time-bounded DB lease for creating a
// maintenance branch on (repo, target) without holding idle SQL transactions.
func (q *Queries) AcquireMaintenanceLock(ctx context.Context, repo uuid.UUID, target string, ttl time.Duration) (uuid.UUID, error) {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	token := uuid.New()
	res, err := q.sqlDB.ExecContext(ctx,
		`INSERT INTO remediation_maintenance_locks (repo_id, target_branch, lease_token, lease_until)
		 VALUES ($1, $2, $3, now() + ($4 * interval '1 second'))
		 ON CONFLICT (repo_id, target_branch) DO UPDATE
		   SET lease_token = EXCLUDED.lease_token,
		       lease_until = EXCLUDED.lease_until
		 WHERE remediation_maintenance_locks.lease_until < now()`,
		repo, target, token, ttl.Seconds(),
	)
	if err != nil {
		return uuid.Nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return uuid.Nil, err
	}
	if n == 0 {
		return uuid.Nil, ErrRemediationConflict
	}
	return token, nil
}

// ReleaseMaintenanceLock releases a maintenance branch creation lease.
func (q *Queries) ReleaseMaintenanceLock(ctx context.Context, repo uuid.UUID, target string, token uuid.UUID) error {
	_, err := q.sqlDB.ExecContext(ctx,
		`DELETE FROM remediation_maintenance_locks
		 WHERE repo_id = $1 AND target_branch = $2 AND lease_token = $3`,
		repo, target, token,
	)
	return err
}

// HasManagedMaintenanceIntent returns true if a maintenance branch creation
// intent audit entry for resource exists within the last 24 hours.
func (q *Queries) HasManagedMaintenanceIntent(ctx context.Context, org uuid.UUID, resource string) (bool, error) {
	var ok bool
	err := q.sqlDB.QueryRowContext(ctx,
		`SELECT EXISTS(
		    SELECT 1 FROM audit_logs
		    WHERE org_id = $1
		      AND resource_type = 'remediation_maintenance_target'
		      AND resource_id = $2
		      AND action = 'remediation.maintenance.intent'
		      AND created_at >= now() - interval '24 hours'
		)`,
		org, resource,
	).Scan(&ok)
	return ok, err
}

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	FouineScanReasonPush        = "push"
	FouineScanReasonPullRequest = "pull_request"
	FouineScanReasonPushHint    = "push_hint"
	FouineScanReasonEnrollment  = "enrollment"
	FouineScanReasonManual      = "manual"

	FouineScanLaneInteractive = "interactive"
	FouineScanLaneBulk        = "bulk"
)

type FouineScanJob struct {
	ID             uuid.UUID  `json:"id"`
	RepoID         uuid.UUID  `json:"repo_id"`
	RefName        string     `json:"ref_name"`
	CommitSHA      string     `json:"commit_sha,omitempty"`
	BaseRef        string     `json:"base_ref,omitempty"`
	Reason         string     `json:"reason"`
	Lane           string     `json:"lane"`
	SnapshotID     *uuid.UUID `json:"snapshot_id,omitempty"`
	Status         string     `json:"status"`
	ClaimedBy      *string    `json:"claimed_by,omitempty"`
	ClaimExpiresAt *time.Time `json:"claim_expires_at,omitempty"`
	Attempts       int32      `json:"attempts"`
	LastError      string     `json:"last_error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

type EnqueueFouineScanJobParams struct {
	RepoID     uuid.UUID
	RefName    string
	CommitSHA  string
	BaseRef    string
	Reason     string
	Lane       string
	SnapshotID *uuid.UUID
}

type FouineScanRun struct {
	ID             uuid.UUID `json:"id"`
	RepoID         uuid.UUID `json:"repo_id"`
	SnapshotID     uuid.UUID `json:"snapshot_id"`
	CommitSHA      string    `json:"commit_sha"`
	EngineBlake3   string    `json:"engine_blake3"`
	RulepackBlake3 string    `json:"rulepack_blake3"`
	FindingCount   int32     `json:"finding_count"`
	Outcome        string    `json:"outcome"`
	Detail         *string   `json:"detail,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

func fouineJobColumns() string {
	return `id, repo_id, ref_name, commit_sha, base_ref, reason, lane, snapshot_id, status, claimed_by, claim_expires_at, attempts, last_error, created_at, started_at, finished_at`
}

func fouineJobColumnsPrefixed(prefix string) string {
	cols := strings.Split(fouineJobColumns(), ", ")
	for i, c := range cols {
		cols[i] = prefix + "." + c
	}
	return strings.Join(cols, ", ")
}

func scanFouineScanJob(scanner interface{ Scan(...any) error }) (*FouineScanJob, error) {
	var j FouineScanJob
	var snapshotID uuid.NullUUID
	var claimedBy sql.NullString
	var claimExpiresAt, startedAt, finishedAt sql.NullTime
	err := scanner.Scan(
		&j.ID, &j.RepoID, &j.RefName, &j.CommitSHA, &j.BaseRef, &j.Reason, &j.Lane,
		&snapshotID, &j.Status, &claimedBy, &claimExpiresAt, &j.Attempts, &j.LastError,
		&j.CreatedAt, &startedAt, &finishedAt,
	)
	if err != nil {
		return nil, err
	}
	if snapshotID.Valid {
		j.SnapshotID = &snapshotID.UUID
	}
	if claimedBy.Valid {
		j.ClaimedBy = &claimedBy.String
	}
	if claimExpiresAt.Valid {
		j.ClaimExpiresAt = &claimExpiresAt.Time
	}
	if startedAt.Valid {
		j.StartedAt = &startedAt.Time
	}
	if finishedAt.Valid {
		j.FinishedAt = &finishedAt.Time
	}
	return &j, nil
}

// EnqueueFouineScanJob coalesces pending jobs for (repo_id, ref_name),
// updating commit_sha, base_ref, reason and promoting lane to interactive if needed.
func (q *Queries) EnqueueFouineScanJob(ctx context.Context, p EnqueueFouineScanJobParams) (*FouineScanJob, error) {
	reason := strings.TrimSpace(p.Reason)
	if reason == "" {
		reason = FouineScanReasonPush
	}
	lane := strings.TrimSpace(p.Lane)
	if lane == "" {
		if reason == FouineScanReasonEnrollment {
			lane = FouineScanLaneBulk
		} else {
			lane = FouineScanLaneInteractive
		}
	}
	query := `
INSERT INTO fouine_scan_jobs (repo_id, ref_name, commit_sha, base_ref, reason, lane, snapshot_id)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (repo_id, ref_name) WHERE status = 'pending' DO UPDATE
SET commit_sha = CASE WHEN EXCLUDED.commit_sha <> '' THEN EXCLUDED.commit_sha ELSE fouine_scan_jobs.commit_sha END,
    base_ref = CASE WHEN EXCLUDED.base_ref <> '' THEN EXCLUDED.base_ref ELSE fouine_scan_jobs.base_ref END,
    reason = CASE WHEN EXCLUDED.lane = 'interactive' THEN EXCLUDED.reason ELSE fouine_scan_jobs.reason END,
    lane = CASE WHEN fouine_scan_jobs.lane = 'interactive' OR EXCLUDED.lane = 'interactive' THEN 'interactive' ELSE 'bulk' END,
    snapshot_id = COALESCE(EXCLUDED.snapshot_id, fouine_scan_jobs.snapshot_id)
RETURNING ` + fouineJobColumns()
	row := q.rawDB().QueryRowContext(ctx, query, p.RepoID, p.RefName, strings.TrimSpace(p.CommitSHA), strings.TrimSpace(p.BaseRef), reason, lane, nullUUIDFromPtr(p.SnapshotID))
	return scanFouineScanJob(row)
}

// ClaimNextFouineScanJob claims the next eligible job, prioritizing interactive
// jobs over bulk enrollment backfills and round-robining across organizations.
func (q *Queries) ClaimNextFouineScanJob(ctx context.Context, workerID string, claimExpiresAt time.Time, maxAttempts int32) (*FouineScanJob, error) {
	return q.claimFouineScanJob(ctx, workerID, claimExpiresAt, maxAttempts, "")
}

// ClaimNextFouineScanJobForLane claims the next job in lane ('interactive' or 'bulk').
func (q *Queries) ClaimNextFouineScanJobForLane(ctx context.Context, workerID string, claimExpiresAt time.Time, maxAttempts int32, lane string) (*FouineScanJob, error) {
	return q.claimFouineScanJob(ctx, workerID, claimExpiresAt, maxAttempts, lane)
}

func (q *Queries) claimFouineScanJob(ctx context.Context, workerID string, claimExpiresAt time.Time, maxAttempts int32, laneFilter string) (*FouineScanJob, error) {
	query := `
WITH org_last_served AS (
	SELECT r.org_id, MAX(served.started_at) AS last_started_at
	FROM fouine_scan_jobs served
	JOIN repositories r ON r.id = served.repo_id
	WHERE served.started_at > NOW() - INTERVAL '1 day'
	GROUP BY r.org_id
),
candidate AS (
	SELECT j.id
	FROM fouine_scan_jobs j
	JOIN repositories repo ON repo.id = j.repo_id
	LEFT JOIN org_last_served ols ON ols.org_id = repo.org_id
	WHERE (
		j.status IN ('pending', 'processing')
		OR (
			j.status = 'failed' AND j.finished_at IS NULL
			AND (
				j.started_at IS NULL
				OR j.started_at < NOW() - make_interval(mins => 5 * j.attempts * j.attempts)
			)
		)
	)
	AND ($4 = '' OR j.lane = $4)
	AND j.attempts < $3
	AND (j.claim_expires_at IS NULL OR j.claim_expires_at < NOW())
	ORDER BY
		CASE WHEN j.lane = 'interactive' THEN 0 ELSE 1 END,
		ols.last_started_at ASC NULLS FIRST,
		j.created_at ASC
	LIMIT 1
	FOR UPDATE OF j SKIP LOCKED
)
UPDATE fouine_scan_jobs j
SET status = 'processing',
    claimed_by = $1,
    claim_expires_at = $2,
    attempts = j.attempts + 1,
    started_at = NOW()
FROM candidate
WHERE j.id = candidate.id
RETURNING ` + fouineJobColumnsPrefixed("j")
	row := q.rawDB().QueryRowContext(ctx, query, workerID, claimExpiresAt, maxAttempts, laneFilter)
	job, err := scanFouineScanJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return job, err
}

func (q *Queries) RenewFouineScanJobClaim(ctx context.Context, jobID uuid.UUID, workerID string, claimExpiresAt time.Time) (bool, error) {
	res, err := q.rawDB().ExecContext(ctx, `
UPDATE fouine_scan_jobs
SET claim_expires_at = $1
WHERE id = $2 AND claimed_by = $3 AND finished_at IS NULL`, claimExpiresAt, jobID, workerID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (q *Queries) CompleteFouineScanJob(ctx context.Context, jobID uuid.UUID, workerID string, snapshotID *uuid.UUID) (*FouineScanJob, error) {
	query := `
UPDATE fouine_scan_jobs
SET status = 'complete',
    snapshot_id = COALESCE($3, snapshot_id),
    claimed_by = NULL,
    claim_expires_at = NULL,
    finished_at = NOW(),
    last_error = ''
WHERE id = $1 AND claimed_by = $2 AND finished_at IS NULL
RETURNING ` + fouineJobColumns()
	job, err := scanFouineScanJob(q.rawDB().QueryRowContext(ctx, query, jobID, workerID, nullUUIDFromPtr(snapshotID)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return job, err
}

func (q *Queries) FailFouineScanJob(ctx context.Context, jobID uuid.UUID, workerID, lastError string, markFinished bool) (*FouineScanJob, error) {
	query := `
UPDATE fouine_scan_jobs
SET status = 'failed',
    claimed_by = NULL,
    claim_expires_at = NULL,
    finished_at = CASE WHEN $4 THEN NOW() ELSE NULL END,
    last_error = $3
WHERE id = $1 AND claimed_by = $2 AND finished_at IS NULL
RETURNING ` + fouineJobColumns()
	job, err := scanFouineScanJob(q.rawDB().QueryRowContext(ctx, query, jobID, workerID, lastError, markFinished))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return job, err
}

// ReleaseFouineScanJobClaims hands back live leases held by workerID on shutdown
// without colliding with fouine_scan_jobs_pending_key.
func (q *Queries) ReleaseFouineScanJobClaims(ctx context.Context, workerID string) (int64, error) {
	res, err := q.rawDB().ExecContext(ctx, `
WITH target AS (
	SELECT j.id,
		ROW_NUMBER() OVER (PARTITION BY j.repo_id, j.ref_name ORDER BY j.created_at DESC, j.id DESC) AS rn,
		EXISTS (
			SELECT 1 FROM fouine_scan_jobs p
			WHERE p.repo_id = j.repo_id
			  AND p.ref_name = j.ref_name
			  AND p.status = 'pending'
			  AND p.id <> j.id
		) AS has_pending
	FROM fouine_scan_jobs j
	WHERE j.claimed_by = $1 AND j.finished_at IS NULL
)
UPDATE fouine_scan_jobs j
SET status = CASE WHEN target.rn = 1 AND NOT target.has_pending THEN 'pending' ELSE j.status END,
    claimed_by = NULL,
    claim_expires_at = NULL,
    attempts = GREATEST(j.attempts - 1, 0)
FROM target
WHERE j.id = target.id`, workerID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// FailExhaustedFouineScanJobs terminates unfinished jobs that used all attempts
// and hold no live lease.
func (q *Queries) FailExhaustedFouineScanJobs(ctx context.Context, maxAttempts int32) ([]*FouineScanJob, error) {
	query := `
UPDATE fouine_scan_jobs
SET status = 'failed',
    claimed_by = NULL,
    claim_expires_at = NULL,
    finished_at = NOW(),
    last_error = CASE
        WHEN last_error = '' THEN 'attempts exhausted: the last worker stopped before reporting a result'
        ELSE last_error
    END
WHERE finished_at IS NULL
  AND status IN ('pending', 'processing', 'failed')
  AND attempts >= $1
  AND (claim_expires_at IS NULL OR claim_expires_at < NOW())
RETURNING ` + fouineJobColumns()
	rows, err := q.rawDB().QueryContext(ctx, query, maxAttempts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*FouineScanJob
	for rows.Next() {
		job, err := scanFouineScanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

func (q *Queries) UpsertFouineScanRun(ctx context.Context, run FouineScanRun) (*FouineScanRun, error) {
	query := `
INSERT INTO fouine_scan_runs (repo_id, snapshot_id, commit_sha, engine_blake3, rulepack_blake3, finding_count, outcome, detail)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (snapshot_id) DO UPDATE
SET commit_sha = EXCLUDED.commit_sha,
    engine_blake3 = EXCLUDED.engine_blake3,
    rulepack_blake3 = EXCLUDED.rulepack_blake3,
    finding_count = EXCLUDED.finding_count,
    outcome = EXCLUDED.outcome,
    detail = EXCLUDED.detail
RETURNING id, repo_id, snapshot_id, commit_sha, engine_blake3, rulepack_blake3, finding_count, outcome, detail, created_at`
	var detail sql.NullString
	if run.Detail != nil {
		detail = sql.NullString{String: *run.Detail, Valid: true}
	}
	var out FouineScanRun
	var outDetail sql.NullString
	err := q.rawDB().QueryRowContext(ctx, query,
		run.RepoID, run.SnapshotID, run.CommitSHA, run.EngineBlake3, run.RulepackBlake3, run.FindingCount, run.Outcome, detail,
	).Scan(&out.ID, &out.RepoID, &out.SnapshotID, &out.CommitSHA, &out.EngineBlake3, &out.RulepackBlake3, &out.FindingCount, &out.Outcome, &outDetail, &out.CreatedAt)
	if err != nil {
		return nil, err
	}
	if outDetail.Valid {
		out.Detail = &outDetail.String
	}
	return &out, nil
}

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Each admission and its scheduling change commit together. Only the first
// suppressed hint dirties the row. Later hints share the same trailing wake.
// No client-supplied refs or commits enter reconciliation state.
func (q *Queries) RequestPushWake(ctx context.Context, repoID uuid.UUID) (bool, error) {
	var woke bool
	err := q.rawDB().QueryRowContext(ctx, `WITH admission AS (
	INSERT INTO forge_push_wakeups AS w(repo_id,next_wake_at)
	VALUES ($1,clock_timestamp()+interval '10 seconds')
	ON CONFLICT(repo_id) DO UPDATE SET
	pending=w.next_wake_at>statement_timestamp(),
	next_wake_at=CASE WHEN w.next_wake_at>statement_timestamp() THEN w.next_wake_at
	ELSE clock_timestamp()+interval '10 seconds' END
	WHERE NOT w.pending OR w.next_wake_at<=statement_timestamp()
	RETURNING repo_id,pending
	), wake AS (SELECT repo_id FROM admission WHERE NOT pending)
	`+wakePushScopes+` SELECT EXISTS(SELECT FROM scheduled s
	WHERE NOT EXISTS (SELECT FROM forge_reconciliation_backoff b
	WHERE b.provider=s.provider AND b.retry_after>now()))`, repoID).Scan(&woke)
	return woke, err
}

// FlushPushWakes runs under the existing provider delivery lock. A new
// replica can drain pending wakes without replaying client requests.
func (q *Queries) FlushPushWakes(ctx context.Context, provider string) error {
	_, err := q.execer().ExecContext(ctx, `WITH due AS (
	SELECT w.repo_id FROM forge_push_wakeups w JOIN repositories r ON r.id=w.repo_id
	WHERE w.pending AND w.next_wake_at<=now() AND r.provider=$1
	ORDER BY w.next_wake_at LIMIT 32 FOR UPDATE OF w SKIP LOCKED
	), wake AS (
	UPDATE forge_push_wakeups w SET pending=false,next_wake_at=clock_timestamp()+interval '10 seconds'
	FROM due WHERE w.repo_id=due.repo_id RETURNING w.repo_id
	)`+wakePushScopes+` SELECT count(*) FROM scheduled`, provider)
	return err
}

// Use the same enrollment constraints as EnsureEnrolledForgeReconciliation.
// requested preserves a wake during a lease. Leave failed jobs on their
// existing retry schedule. ClaimForgeReconciliation enforces provider backoff.
const wakePushScopes = `, scheduled AS (
	INSERT INTO forge_reconciliation AS j(provider,scope,kind,repo_id)
	SELECT r.provider,r.id::text,k.kind,r.id FROM wake
	JOIN repositories r ON r.id=wake.repo_id
	JOIN forge_repository_bindings b ON b.repo_id=r.id AND b.provider=r.provider
	JOIN forge_repositories f ON f.provider=r.provider AND lower(f.provider_key)=lower(r.provider_id)
	JOIN organizations o ON o.id=r.org_id
	CROSS JOIN unnest(ARRAY['refs','pull_requests']) AS k(kind)
	WHERE f.removed_at IS NULL AND NOT f.archived
	AND b.account_id=o.forge_account_id AND f.account_id=b.account_id AND f.provider_repo_id=b.repository_id
	ON CONFLICT(provider,scope,kind) DO UPDATE SET requested=true,next_due_at=least(j.next_due_at,now())
	WHERE j.last_error=''
	RETURNING j.provider)`

// CommitEngineStatus reports the latest background engine job state for one commit.
type CommitEngineStatus struct {
	Engine     string     `json:"engine"`
	Status     string     `json:"status"`
	LastError  string     `json:"last_error,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// CommitCompletionStatus aggregates snapshot progress, superseded head checks,
// and per-engine job states for a single pushed commit (ADR-065).
type CommitCompletionStatus struct {
	RepoID          uuid.UUID            `json:"repo_id"`
	RefName         string               `json:"ref_name,omitempty"`
	CommitSHA       string               `json:"commit_sha"`
	LatestCommitSHA string               `json:"latest_commit_sha,omitempty"`
	Superseded      bool                 `json:"superseded"`
	SnapshotStatus  string               `json:"snapshot_status,omitempty"`
	Complete        bool                 `json:"complete"`
	Engines         []CommitEngineStatus `json:"engines"`
}

// GetCommitCompletionStatus summarizes per-engine completion and whether ref
// moved past commitSHA.
func (q *Queries) GetCommitCompletionStatus(ctx context.Context, repoID uuid.UUID, commitSHA, refName string) (CommitCompletionStatus, error) {
	sha := strings.ToLower(strings.TrimSpace(commitSHA))
	normalizedRef := strings.TrimSpace(refName)
	normalizedRef = strings.TrimPrefix(normalizedRef, "refs/heads/")
	normalizedRef = strings.TrimPrefix(normalizedRef, "refs/tags/")

	out := CommitCompletionStatus{
		RepoID:    repoID,
		RefName:   normalizedRef,
		CommitSHA: sha,
		Engines:   []CommitEngineStatus{},
	}

	var latestSHA sql.NullString
	var snapRef string
	var snapStatus string
	err := q.rawDB().QueryRowContext(ctx, `
		SELECT r.name, s.status::text, r.latest_commit_sha
		FROM snapshots s
		JOIN refs r ON r.id = s.ref_id
		WHERE r.repo_id = $1
		  AND lower(s.commit_sha) = $2
		  AND ($3 = '' OR r.name = $3)
		ORDER BY s.created_at DESC
		LIMIT 1`,
		repoID, sha, normalizedRef,
	).Scan(&snapRef, &snapStatus, &latestSHA)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	if err == nil {
		out.SnapshotStatus = snapStatus
		if out.RefName == "" {
			out.RefName = snapRef
		}
		if latestSHA.Valid {
			out.LatestCommitSHA = strings.TrimSpace(latestSHA.String)
		}
	} else if normalizedRef != "" {
		err = q.rawDB().QueryRowContext(ctx, `
			SELECT latest_commit_sha
			FROM refs
			WHERE repo_id = $1 AND name = $2
			ORDER BY updated_at DESC
			LIMIT 1`,
			repoID, normalizedRef,
		).Scan(&latestSHA)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return out, err
		}
		if latestSHA.Valid {
			out.LatestCommitSHA = strings.TrimSpace(latestSHA.String)
		}
	}

	type engineQuery struct {
		name string
		sql  string
	}
	engineQueries := []engineQuery{
		{
			name: "dependencies",
			sql: `SELECT status, last_error, finished_at
				FROM dep_extraction_jobs
				WHERE repo_id = $1 AND lower(commit_sha) = $2
				ORDER BY created_at DESC
				LIMIT 1`,
		},
		{
			name: "secrets",
			sql: `SELECT status, last_error, finished_at
				FROM secret_scan_jobs
				WHERE repo_id = $1 AND lower(to_commit) = $2
				ORDER BY created_at DESC
				LIMIT 1`,
		},
		{
			name: "fouine",
			sql: `SELECT status, last_error, finished_at
				FROM fouine_scan_jobs
				WHERE repo_id = $1 AND lower(commit_sha) = $2
				ORDER BY created_at DESC
				LIMIT 1`,
		},
	}

	anyRunning := false
	anyDone := false
	for _, eq := range engineQueries {
		var status, lastErr string
		var finished sql.NullTime
		err := q.rawDB().QueryRowContext(ctx, eq.sql, repoID, sha).Scan(&status, &lastErr, &finished)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return out, err
		}
		entry := CommitEngineStatus{
			Engine:    eq.name,
			Status:    status,
			LastError: lastErr,
		}
		if finished.Valid {
			t := finished.Time.UTC()
			entry.FinishedAt = &t
		}
		out.Engines = append(out.Engines, entry)
		switch status {
		case "pending", "processing":
			anyRunning = true
		case "complete", "failed":
			anyDone = true
		}
	}

	// Mark superseded only once the queried commit has actually been observed
	// by Hibou (snapshot or engine job exists); otherwise an uningested push
	// still pointing at the parent ref head would abort polling immediately.
	observed := out.SnapshotStatus != "" || len(out.Engines) > 0
	out.Superseded = observed && out.LatestCommitSHA != "" && !strings.EqualFold(out.LatestCommitSHA, sha)

	if !out.Superseded && !anyRunning {
		switch out.SnapshotStatus {
		case "complete", "active", "archived":
			out.Complete = true
		case "pending", "processing":
			out.Complete = false
		default:
			out.Complete = anyDone
		}
	}
	return out, nil
}

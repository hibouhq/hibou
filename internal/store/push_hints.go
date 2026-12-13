package store

import (
	"context"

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

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

func (q *Queries) RequestNoticePrefetch(ctx context.Context, repoID, snapshotID uuid.UUID) (bool, error) {
	result, err := q.execer().ExecContext(ctx, `
 INSERT INTO notice_prefetch(snapshot_id)
 SELECT id FROM snapshots WHERE repo_id=$1 AND id=$2 AND status!='purged' AND inventory_set_id IS NOT NULL
 ON CONFLICT(snapshot_id) DO UPDATE SET requested=true,due_at=now()`, repoID, snapshotID)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

type NoticePrefetch struct {
	SnapshotID, OrgID, RepoID uuid.UUID
	Lease                     time.Time
}

// Claim one inventory under the existing license leader lock. No transaction
// spans HTTP. Keep the claim durable for retries even if the ref moves.
func (q *Queries) ClaimNoticePrefetch(ctx context.Context, localGo bool) (*NoticePrefetch, error) {
	var job NoticePrefetch
	err := q.rawDB().QueryRowContext(ctx, `
 WITH heads AS (
 SELECT h.id FROM repositories r JOIN refs f ON f.repo_id=r.id AND f.ref_type='branch' AND f.name=r.default_branch
 CROSS JOIN LATERAL (SELECT id FROM snapshots WHERE ref_id=f.id AND status!='purged'
 AND inventory_set_id IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT 1) h
 WHERE $1 OR EXISTS(SELECT FROM license_lookup_approvals WHERE repo_id=r.id)
 OR EXISTS(SELECT FROM license_hash_checks WHERE repo_id=r.id AND outcome='matched' AND expires_at>now())
 ), next_job AS (
 SELECT ids.id FROM (
 SELECT id FROM heads UNION SELECT snapshot_id FROM notice_prefetch WHERE requested AND due_at<=now()
 ) ids LEFT JOIN notice_prefetch p ON p.snapshot_id=ids.id
 WHERE p.due_at IS NULL OR p.due_at<=now()
 ORDER BY COALESCE(p.requested,false) DESC,p.due_at NULLS FIRST,ids.id LIMIT 1
 ), claimed AS (
 INSERT INTO notice_prefetch(snapshot_id,due_at)
 SELECT id,now()+interval '1 minute' FROM next_job
 ON CONFLICT(snapshot_id) DO UPDATE SET requested=true,due_at=EXCLUDED.due_at
 WHERE notice_prefetch.due_at<=now() RETURNING snapshot_id,due_at
 )
 SELECT s.id,s.org_id,s.repo_id,c.due_at FROM claimed c JOIN snapshots s ON s.id=c.snapshot_id`, localGo).Scan(&job.SnapshotID, &job.OrgID, &job.RepoID, &job.Lease)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &job, err
}

// A newer explicit request supersedes this pass. Completed heads are checked
// again for newly approved identities and inventory changes.
func (q *Queries) FinishNoticePrefetch(ctx context.Context, job NoticePrefetch, more bool) error {
	_, err := q.execer().ExecContext(ctx, `UPDATE notice_prefetch SET requested=$3,
 due_at=CASE WHEN $3 THEN now() ELSE now()+interval '1 hour' END
 WHERE snapshot_id=$1 AND due_at=$2`, job.SnapshotID, job.Lease, more)
	return err
}

func (q *Queries) PendingNoticeTexts(ctx context.Context, snapshotID uuid.UUID, shipped []uuid.UUID, origins []string, limit int) ([]LicenseRecoveryCandidate, error) {
	if len(shipped) == 0 {
		return nil, nil
	}
	return q.licenseCandidates(ctx, []uuid.UUID{snapshotID}, origins, limit, false, shipped)
}

// A text miss has its own cooldown. It never replaces a metadata decision,
// extends its lifetime or blocks ordinary recovery. New placeholders start
// expired so neither the gate nor a download sees them as evidence.
func (q *Queries) DelayNoticeText(ctx context.Context, c LicenseRecoveryCandidate, until time.Time) error {
	_, err := q.execer().ExecContext(ctx, `
 INSERT INTO license_resolutions(repo_id,component_id,binding_digest,provider,licenses,evidence,expires_at,text_retry_at,attempts)
 VALUES($1,$2,$3,$4,'{}','{}',now(),$5,0)
 ON CONFLICT(repo_id,component_id,binding_digest) DO UPDATE SET text_retry_at=EXCLUDED.text_retry_at`,
		c.RepoID, c.ComponentID, c.BindingDigest, c.Binding.Origin, until)
	return err
}

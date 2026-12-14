package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
)

type GatePublication struct {
	RepoID, RefID                          uuid.UUID
	HeadSHA                                string
	Generation                             int64
	Surface, Destination, Digest, Provider string
}

type GateClaim struct {
	Lease      uuid.UUID
	Fresh      bool
	ExternalID string
}

// ClaimGatePublication returns a fresh acknowledgement, a fenced lease, or
// neither while another publisher owns the destination. No locks span HTTP.
func (q *Queries) ClaimGatePublication(ctx context.Context, p GatePublication) (GateClaim, error) {
	var c GateClaim
	var busy, paused bool
	var binding string
	err := q.rawDB().QueryRowContext(ctx, `
 SELECT b.identity, COALESCE(g.digest=$4 AND g.binding=b.identity AND g.acknowledged_at IS NOT NULL
 AND (g.surface='status' OR g.acknowledged_at > now()-interval '6 hours'),false),
 COALESCE(g.lease_until>now(),false), COALESCE(g.external_id,''),
 EXISTS(SELECT FROM forge_reconciliation_backoff WHERE provider=$5 AND retry_after>now())
 FROM (SELECT COALESCE((SELECT json_build_array(account_id,repository_id)::text
 FROM forge_repository_bindings WHERE repo_id=$1),'') AS identity) b LEFT JOIN forge_gate_publications g
 ON g.repo_id=$1 AND g.surface=$2 AND g.destination=$3`, p.RepoID, p.Surface, p.Destination, p.Digest, p.Provider).Scan(&binding, &c.Fresh, &busy, &c.ExternalID, &paused)
	if err != nil || c.Fresh {
		return c, err
	}
	if paused {
		return GateClaim{}, errors.New("forge publication deferred by provider backoff")
	}
	if busy {
		return GateClaim{}, nil
	}
	// Invalidate even the previous digest before I/O. A lost response can
	// mean that the remote has already changed from A to B.
	lease := uuid.New()
	err = q.rawDB().QueryRowContext(ctx, `
 INSERT INTO forge_gate_publications AS g(repo_id,surface,destination,digest,lease_id,lease_until,binding,ref_id,head_sha,generation,verify_at)
 VALUES($1,$2,$3,$4,$5,now()+interval '1 minute',$6,$7,$8,$9,now()+interval '10 minutes')
 ON CONFLICT(repo_id,surface,destination) DO UPDATE SET
 digest=excluded.digest,lease_id=excluded.lease_id,lease_until=excluded.lease_until,
 binding=excluded.binding,ref_id=excluded.ref_id,head_sha=excluded.head_sha,generation=excluded.generation,
 verify_at=excluded.verify_at,acknowledged_at=NULL,external_id=''
 WHERE (g.lease_until IS NULL OR g.lease_until<=now())
 AND (g.acknowledged_at IS NULL OR g.digest<>excluded.digest OR g.binding<>excluded.binding
 OR (g.surface<>'status' AND g.acknowledged_at<=now()-interval '6 hours'))
 RETURNING lease_id`, p.RepoID, p.Surface, p.Destination, p.Digest, lease, binding, p.RefID, p.HeadSHA, p.Generation).Scan(&c.Lease)
	if errors.Is(err, sql.ErrNoRows) {
		return GateClaim{}, nil
	}
	return c, err
}

func (q *Queries) FinishGatePublication(ctx context.Context, p GatePublication, lease uuid.UUID, id string, success bool) error {
	res, err := q.execer().ExecContext(ctx, `UPDATE forge_gate_publications SET
 lease_id=NULL, lease_until=NULL, external_id=CASE WHEN $6 THEN $5 ELSE '' END,
 acknowledged_at=CASE WHEN $6 THEN now() END,
 verify_at=CASE WHEN NOT $6 THEN now()+interval '10 minutes'
 WHEN surface<>'status' THEN now()+interval '6 hours' END
 WHERE repo_id=$1 AND surface=$2 AND destination=$3 AND lease_id=$4 AND lease_until>now()`, p.RepoID, p.Surface, p.Destination, lease, id, success)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return errors.New("lost forge publication lease")
	}
	return err
}

// DueGateVerifications distributes a bounded batch across workers. Defer the
// next attempt even if evaluation exits early so one PR cannot starve others.
func (q *Queries) DueGateVerifications(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
 WITH due AS (
 SELECT repo_id,surface,destination FROM forge_gate_publications
 WHERE verify_at<=now() ORDER BY verify_at LIMIT 50 FOR UPDATE SKIP LOCKED
 ), scheduled AS (
 UPDATE forge_gate_publications g SET verify_at=CASE WHEN EXISTS(
 SELECT FROM refs r JOIN repositories p ON p.id=r.repo_id
 WHERE r.id=g.ref_id AND r.repo_id=g.repo_id AND r.latest_commit_sha=g.head_sha
 AND p.pr_checks_generation=g.generation AND COALESCE(r.pr_state,'open')='open'
 ) THEN now()+interval '30 minutes' END
 FROM due d WHERE (g.repo_id,g.surface,g.destination)=(d.repo_id,d.surface,d.destination)
 RETURNING g.ref_id,g.verify_at
 ) SELECT DISTINCT r.id FROM scheduled s JOIN refs r ON r.id=s.ref_id
 `+eligiblePRJoin+`
 WHERE s.verify_at IS NOT NULL AND NOT EXISTS(
 SELECT FROM forge_reconciliation_backoff WHERE provider=p.provider AND retry_after>now())`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

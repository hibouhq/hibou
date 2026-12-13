package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

type PRCheckState struct {
	Mode       string     `json:"pr_checks_mode"`
	Lock       string     `json:"lock,omitempty"`
	EnabledAt  *time.Time `json:"pr_checks_enabled_at"`
	Generation int64      `json:"generation"`
}

func (q *Queries) PRCheckState(ctx context.Context, id uuid.UUID) (s PRCheckState, err error) {
	err = q.rawDB().QueryRowContext(ctx, `SELECT r.pr_checks_mode, COALESCE(o.settings->>'pr_checks_lock',''),r.pr_checks_enabled_at,r.pr_checks_generation
 FROM repositories r JOIN organizations o ON o.id=r.org_id WHERE r.id=$1`, id).Scan(&s.Mode, &s.Lock, &s.EnabledAt, &s.Generation)
	return
}

// TransitionPRChecks uses a compare-and-swap so no transaction spans a forge
// read. A failed or superseded baseline cannot partially enable publication.
func (q *Queries) TransitionPRChecks(ctx context.Context, id uuid.UUID, old PRCheckState, at *time.Time, baseline map[string]string) error {
	names, heads := []string{}, []string{}
	for n, h := range baseline {
		names = append(names, n)
		heads = append(heads, h)
	}
	var generation int64
	return q.rawDB().QueryRowContext(ctx, `WITH changed AS (
 UPDATE repositories r SET pr_checks_enabled_at=$4,pr_checks_generation=pr_checks_generation+1
 FROM organizations o WHERE r.id=$1 AND r.org_id=o.id AND r.pr_checks_mode=$2 AND r.pr_checks_generation=$3
 AND COALESCE(o.settings->>'pr_checks_lock','')=$7
 RETURNING r.id,r.pr_checks_generation
 ), capture AS (
 INSERT INTO pr_check_heads AS h(repo_id,ref_name,head_sha,generation,admitted)
 SELECT id,n,sha,pr_checks_generation,false FROM changed CROSS JOIN unnest($5::text[],$6::text[]) AS b(n,sha)
 ON CONFLICT(repo_id,ref_name) DO UPDATE SET synced_at=NULL, head_sha=excluded.head_sha,generation=excluded.generation,
 admitted=(h.generation=0 AND excluded.generation=1 AND $2='auto' AND $7='')
 ) SELECT pr_checks_generation FROM changed`, id, old.Mode, old.Generation, at, pq.Array(names), pq.Array(heads), old.Lock).Scan(&generation)
}

// ObservePRHeads is called only with forge observations, never from uploads
// or recomputes. A previously unseen PR needs verified creation time.
func (q *Queries) ObservePRHeads(ctx context.Context, id uuid.UUID, generation int64, heads map[string]string, newlyOpened map[string]bool) (map[string]bool, error) {
	admitted := map[string]bool{}
	if len(heads) == 0 {
		return admitted, nil
	}
	names, shas, opened := []string{}, []string{}, []bool{}
	for n, h := range heads {
		names = append(names, n)
		shas = append(shas, h)
		opened = append(opened, newlyOpened[n])
	}
	rows, err := q.rawDB().QueryContext(ctx, `WITH active AS (
 SELECT id FROM repositories WHERE id=$1 AND pr_checks_generation=$2 AND pr_checks_enabled_at IS NOT NULL FOR SHARE
 ), incoming AS (
 SELECT id,n,sha,is_new FROM active CROSS JOIN unnest($3::text[],$4::text[],$5::boolean[]) b(n,sha,is_new)
 ), changed AS (
 INSERT INTO pr_check_heads AS h(repo_id,ref_name,head_sha,generation,admitted)
 SELECT id,n,sha,$2,is_new FROM incoming ORDER BY n
 ON CONFLICT(repo_id,ref_name) DO UPDATE SET synced_at=NULL, generation=$2, head_sha=excluded.head_sha,
 admitted=excluded.admitted OR (h.generation=$2 AND (h.admitted OR h.head_sha<>excluded.head_sha))
 WHERE h.generation<>$2 OR h.head_sha<>excluded.head_sha OR (excluded.admitted AND NOT h.admitted)
 RETURNING ref_name,admitted
 )
 SELECT ref_name FROM changed WHERE admitted UNION ALL
 SELECT h.ref_name FROM pr_check_heads h JOIN incoming i ON h.repo_id=i.id AND h.ref_name=i.n AND h.head_sha=i.sha
 WHERE h.generation=$2 AND h.admitted`, id, generation, pq.Array(names), pq.Array(shas), pq.Array(opened))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		admitted[name] = true
	}
	return admitted, rows.Err()
}

const eligiblePRJoin = ` JOIN repositories p ON p.id=r.repo_id
 JOIN pr_check_heads h ON h.repo_id=r.repo_id AND h.ref_name=r.name AND h.head_sha=r.latest_commit_sha
 AND h.generation=p.pr_checks_generation AND h.admitted AND p.pr_checks_enabled_at IS NOT NULL
 JOIN organizations o ON o.id=p.org_id AND COALESCE(NULLIF(o.settings->>'pr_checks_lock',''),p.pr_checks_mode)<>'disabled' `

func (q *Queries) PRHeadEligible(ctx context.Context, refID uuid.UUID, sha string, generation int64) (bool, error) {
	var ok bool
	err := q.rawDB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM refs r`+eligiblePRJoin+`
 WHERE r.id=$1 AND r.latest_commit_sha=$2 AND h.generation=$3 AND COALESCE(r.pr_state,'open')='open')`, refID, sha, generation).Scan(&ok)
	return ok, err
}

func (q *Queries) EligiblePRPage(ctx context.Context, repoID, target, after uuid.UUID, generation int64) ([]uuid.UUID, error) {
	rows, err := q.rawDB().QueryContext(ctx, `SELECT r.id FROM refs r`+eligiblePRJoin+`
 WHERE r.repo_id=$1 AND ($2::uuid=$5 OR r.merge_target_ref_id=$2) AND r.id>$3 AND h.generation=$4
 AND r.ref_type='pull_request' AND COALESCE(r.pr_state,'open')='open' ORDER BY r.id LIMIT 100`, repoID, target, after, generation, uuid.Nil)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (q *Queries) SetPRCheckMode(ctx context.Context, id uuid.UUID, s PRCheckState, mode string) error {
	var saved string
	return q.rawDB().QueryRowContext(ctx, `UPDATE repositories r SET pr_checks_mode=$2,
 pr_checks_enabled_at=CASE WHEN $2='disabled' THEN NULL ELSE pr_checks_enabled_at END,
 pr_checks_generation=pr_checks_generation+CASE WHEN $2='disabled' OR (pr_checks_generation=0 AND $2='enabled') THEN 1 ELSE 0 END
 FROM organizations o WHERE r.id=$1 AND r.org_id=o.id AND COALESCE(o.settings->>'pr_checks_lock','')=''
 AND r.pr_checks_generation=$3 AND r.pr_checks_mode=$4 RETURNING r.pr_checks_mode`, id, mode, s.Generation, s.Mode).Scan(&saved)
}

// AdmitPRHead makes a manual backfill conditional on the exact tracked head.
func (q *Queries) AdmitPRHead(ctx context.Context, id uuid.UUID, generation int64, name, sha string) (uuid.UUID, error) {
	var refID uuid.UUID
	err := q.rawDB().QueryRowContext(ctx, `SELECT r.id FROM refs r JOIN repositories p ON p.id=r.repo_id
 WHERE r.repo_id=$1 AND p.pr_checks_generation=$2 AND p.pr_checks_enabled_at IS NOT NULL
 AND r.name=$3 AND r.latest_commit_sha=$4 AND r.ref_type='pull_request' AND COALESCE(r.pr_state,'open')='open' FOR UPDATE`, id, generation, name, sha).Scan(&refID)
	if err != nil {
		return uuid.Nil, err
	}
	ok, err := q.ObservePRHeads(ctx, id, generation, map[string]string{name: sha}, map[string]bool{name: true})
	if err == nil && !ok[name] {
		err = sql.ErrNoRows
	}
	return refID, err
}

// RecordPRPublication keeps a per-PR acknowledgement even on forges whose
// statuses are shared by all PRs at the same commit.
func (q *Queries) RecordPRPublication(ctx context.Context, id uuid.UUID, name, sha string, generation int64, pending bool) error {
	_, err := q.rawDB().ExecContext(ctx, `UPDATE pr_check_heads SET synced_at=clock_timestamp(),
 pending_sha=CASE WHEN $5 THEN head_sha ELSE NULL END
 WHERE repo_id=$1 AND ref_name=$2 AND head_sha=$3 AND generation=$4`, id, name, sha, generation, pending)
	return err
}

func (q *Queries) PendingPRChecks(ctx context.Context, id uuid.UUID) ([]string, error) {
	rows, err := q.rawDB().QueryContext(ctx, `SELECT DISTINCT pending_sha FROM pr_check_heads
 WHERE repo_id=$1 AND pending_sha IS NOT NULL ORDER BY pending_sha LIMIT 100`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var heads []string
	for rows.Next() {
		var head string
		if err := rows.Scan(&head); err != nil {
			return nil, err
		}
		heads = append(heads, head)
	}
	return heads, rows.Err()
}

func (q *Queries) ClearPendingPRCheck(ctx context.Context, id uuid.UUID, sha string, generation int64) error {
	_, err := q.rawDB().ExecContext(ctx, `UPDATE pr_check_heads SET pending_sha=NULL
 WHERE repo_id=$1 AND pending_sha=$2 AND generation<=$3`, id, sha, generation)
	return err
}

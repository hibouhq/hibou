package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type ReleaseNoticeRevision struct {
	ReleaseID   uuid.UUID       `json:"release_id"`
	Revision    int64           `json:"revision"`
	SnapshotID  uuid.UUID       `json:"snapshot_id"`
	ActorID     uuid.UUID       `json:"actor_id"`
	Reason      string          `json:"reason"`
	EvaluatedAt time.Time       `json:"evaluated_at"`
	InputSHA256 string          `json:"input_sha256"`
	Blocked     bool            `json:"blocked"`
	Payload     json.RawMessage `json:"payload,omitempty"`
}

// Read alongside ListNoticeEvidence in the same repeatable-read transaction.
// Keep binding fingerprints and source IDs without copying raw registry URLs.
func (q *Queries) NoticeProvenance(ctx context.Context, snapshotID uuid.UUID, ids []uuid.UUID) ([]json.RawMessage, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
 SELECT jsonb_strip_nulls(jsonb_build_object(
 'component_id',a.component_id,'source_id',a.source_id,'kind',a.source_kind,
 'occurrence',a.occurrence,'binding_sha256',encode(a.binding_digest,'hex'),'declared',a.licenses,
 'provider',CASE WHEN l.evidence ? 'files' THEN l.provider END,
 'reason',l.evidence->>'reason',
 'manifest_id',CASE WHEN f.component_id IS NOT NULL THEN i.manifest_id END,
 'classifier',coalesce(f.evidence,l.evidence)->>'classifier',
 'archive_sha256',coalesce(f.evidence,l.evidence)->>'sha256'))
 FROM active_license_assertions a
 LEFT JOIN license_resolutions l ON l.repo_id=a.repo_id AND l.component_id=a.component_id
 AND l.binding_digest=a.binding_digest AND l.expires_at>now()
 LEFT JOIN active_offline_license_files f ON f.snapshot_id=a.snapshot_id AND f.component_id=a.component_id
 AND f.binding_digest=a.binding_digest AND NOT coalesce(l.evidence ? 'files',false)
 AND l.evidence->>'reason' IS DISTINCT FROM 'integrity_mismatch'
 LEFT JOIN public_snapshot_imports i ON i.snapshot_id=f.snapshot_id
 WHERE a.snapshot_id=$1 AND a.component_id=ANY($2::uuid[])
 ORDER BY a.component_id,a.source_id,a.binding_digest,a.source_kind,a.occurrence,a.licenses`, snapshotID, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}

var ErrNoticeConflict = errors.New("release or notice revision changed")

// AppendReleaseNotice serializes only publication. The predecessor check must
// run in a separate statement after acquiring the lock under READ COMMITTED.
func (q *Queries) AppendReleaseNotice(ctx context.Context, orgID, repoID uuid.UUID, inventoryID int64, actor string, v ReleaseNoticeRevision) error {
	tx, err := q.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var id uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT r.id FROM releases r JOIN snapshots s ON s.id=r.snapshot_id
 WHERE r.id=$1 AND r.repo_id=$2 AND r.snapshot_id=$3 AND s.org_id=$4 AND s.repo_id=r.repo_id
 AND r.pending_snapshot_id IS NULL AND r.diverged_at IS NULL AND s.status='complete'
 AND s.inventory_set_id=$5 FOR UPDATE OF r FOR SHARE OF s`, v.ReleaseID, repoID, v.SnapshotID, orgID, inventoryID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoticeConflict
	}
	if err != nil {
		return err
	}
	var last int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(revision),0) FROM release_notice_history WHERE release_id=$1`, id).Scan(&last); err != nil {
		return err
	}
	if last != v.Revision-1 {
		return ErrNoticeConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO release_notice_history
 (release_id,revision,snapshot_id,actor_id,reason,evaluated_at,input_sha256,blocked,payload)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, v.Revision, v.SnapshotID, v.ActorID, v.Reason, v.EvaluatedAt, v.InputSHA256, v.Blocked, []byte(v.Payload))
	if err != nil {
		return err
	}
	v.Payload = nil
	detail, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = q.WithTx(tx).CreateAuditLog(ctx, dbgen.CreateAuditLogParams{
		ActorID: uuid.NullUUID{UUID: v.ActorID, Valid: true}, ActorType: audit.ActorUser, ActorDisplay: actor,
		Action: "release.notices.evaluate", ResourceType: "release", ResourceID: id.String(), OrgID: uuid.NullUUID{UUID: orgID, Valid: true}, Context: detail})
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ReleaseNoticeHistory returns 50 summaries before a cursor, or one exact revision.
func (q *Queries) ReleaseNoticeHistory(ctx context.Context, releaseID uuid.UUID, revision, before int64) ([]ReleaseNoticeRevision, error) {
	rows, err := q.rawDB().QueryContext(ctx, `SELECT revision,snapshot_id,actor_id,reason,evaluated_at,input_sha256,blocked,
 CASE WHEN $2::bigint>0 THEN payload END FROM release_notice_history
 WHERE release_id=$1 AND ($2::bigint=0 OR revision=$2) AND revision<$3
 ORDER BY revision DESC LIMIT 50`, releaseID, revision, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReleaseNoticeRevision{}
	for rows.Next() {
		v := ReleaseNoticeRevision{ReleaseID: releaseID}
		var payload []byte
		if err := rows.Scan(&v.Revision, &v.SnapshotID, &v.ActorID, &v.Reason, &v.EvaluatedAt, &v.InputSHA256, &v.Blocked, &payload); err != nil {
			return nil, err
		}
		v.Payload = payload
		out = append(out, v)
	}
	return out, rows.Err()
}

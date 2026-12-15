package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
)

type ReplaySource struct {
	ID                  int64
	SetID               sql.NullInt64
	OrgID, SnapshotID   uuid.UUID
	Key, Format, SHA256 string
}

// PendingLicenseSources uses the nullable checkpoint added by migration 100.
// Read original bytes outside the transaction and compare the source again
// under lock before publishing. Never rebuild a snapshot inventory here.
func (q *Queries) PendingLicenseSources(ctx context.Context, limit int) ([]ReplaySource, error) {
	rows, err := q.rawDB().QueryContext(ctx, `SELECT src.id,src.set_id,s.org_id,s.id,
 COALESCE(a.object_key,r.object_key,''),COALESCE(a.format,'cyclonedx-json'),COALESCE(a.sha256,r.sha256,'')
 FROM inventory_sources src JOIN snapshots s ON s.id=src.snapshot_id
 LEFT JOIN snapshot_artifacts a ON a.id=src.artifact_id
 LEFT JOIN dep_extraction_runs r ON r.id=src.extraction_run_id
 WHERE src.license_replay_state IS NULL AND (src.artifact_id IS NOT NULL OR src.extraction_run_id IS NOT NULL)
 AND (src.license_retry_after IS NULL OR src.license_retry_after <= now()) AND a.revoked_at IS NULL ORDER BY src.id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReplaySource
	for rows.Next() {
		var r ReplaySource
		if err := rows.Scan(&r.ID, &r.SetID, &r.OrgID, &r.SnapshotID, &r.Key, &r.Format, &r.SHA256); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type LicenseCoordinate struct{ PURL, Version string }

func (q *Queries) ReplaySourceLicenses(ctx context.Context, r ReplaySource, claims map[LicenseCoordinate][]InventoryLicenseAssertion, fallbackState string) error {
	if fallbackState == "" {
		fallbackState = "unknown"
	}
	tx, err := q.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var existing sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT src.license_set_id FROM inventory_sources src JOIN snapshots s ON s.id=src.snapshot_id
 LEFT JOIN snapshot_artifacts a ON a.id=src.artifact_id
 LEFT JOIN dep_extraction_runs run ON run.id=src.extraction_run_id
 WHERE src.id=$1 AND s.org_id=$2 AND s.id=$3 AND src.set_id IS NOT DISTINCT FROM $4
 AND src.license_replay_state IS NULL AND a.revoked_at IS NULL
 AND COALESCE(a.sha256,run.sha256,'')=$5 AND COALESCE(a.object_key,run.object_key,'')=$6 FOR UPDATE OF src`, r.ID, r.OrgID, r.SnapshotID, r.SetID, r.SHA256, r.Key).Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var doc InventoryDocument
	if len(claims) > 0 && r.SetID.Valid {
		rows, err := tx.QueryContext(ctx, `SELECT c.id,c.purl,c.version FROM inventory_set_components sc JOIN components c ON c.id=sc.component_id WHERE sc.set_id=$1`, r.SetID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var key LicenseCoordinate
			if err := rows.Scan(&id, &key.PURL, &key.Version); err != nil {
				return err
			}
			if list := claims[key]; len(list) > 0 {
				doc.Rows = append(doc.Rows, InventoryRow{ComponentID: id})
				for _, a := range list {
					a.ComponentID = id
					doc.LicenseAssertions = append(doc.LicenseAssertions, a)
				}
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	id, err := q.WithTx(tx).storeLicenseAssertions(ctx, r.OrgID, doc)
	if err != nil {
		return err
	}
	state := fallbackState
	if id != nil || existing.Valid {
		state = "rebuilt"
	}
	if _, err := tx.ExecContext(ctx, `UPDATE inventory_sources SET license_set_id=COALESCE($2,license_set_id),license_replay_state=$3 WHERE id=$1`, r.ID, id, state); err != nil {
		return err
	}
	return tx.Commit()
}

type LicenseReplayCount = struct {
	OrgID uuid.UUID
	State string
	Count int64
}

func (q *Queries) LicenseReplayCounts(ctx context.Context) ([]LicenseReplayCount, error) {
	rows, err := q.rawDB().QueryContext(ctx, `SELECT s.org_id,
 COALESCE(src.license_replay_state, CASE WHEN src.artifact_id IS NULL AND src.extraction_run_id IS NULL THEN 'no_original' ELSE 'pending' END) AS state,
 COUNT(*)::bigint
 FROM inventory_sources src
 JOIN snapshots s ON s.id = src.snapshot_id
 GROUP BY s.org_id, state
 ORDER BY s.org_id, state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LicenseReplayCount
	for rows.Next() {
		var c LicenseReplayCount
		if err := rows.Scan(&c.OrgID, &c.State, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (q *Queries) DelayLicenseReplay(ctx context.Context, id int64) error {
	_, err := q.execer().ExecContext(ctx, `UPDATE inventory_sources SET license_retry_after=now()+interval '10 minutes' WHERE id=$1 AND license_replay_state IS NULL`, id)
	return err
}

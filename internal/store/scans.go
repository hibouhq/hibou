package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// GetGateScanReadiness reports a snapshot's advisory-scan state for gate
// eligibility (PLAN §1); see the SQL comment for the semantics.
func (q *Queries) GetGateScanReadiness(ctx context.Context, snapshotID uuid.UUID) (dbgen.GetGateScanReadinessRow, error) {
	return q.db.GetGateScanReadiness(ctx, snapshotID)
}

func (q *Queries) FailUnfinishedScan(ctx context.Context, scanID uuid.UUID, detail string) error {
	return q.finishUnfinishedScan(ctx, scanID, "failed", detail)
}

func (q *Queries) CancelUnfinishedScan(ctx context.Context, scanID uuid.UUID, detail string) error {
	return q.finishUnfinishedScan(ctx, scanID, "cancelled", detail)
}

func (q *Queries) finishUnfinishedScan(ctx context.Context, scanID uuid.UUID, status, detail string) error {
	_, err := q.execer().ExecContext(ctx, `WITH finished AS (
		UPDATE scans SET status=$2::scan_status,error_message=$3,completed_at=now()
		WHERE id=$1 AND status IN ('pending','running') RETURNING id
	)
	UPDATE scan_providers SET status=$2::scan_status,error_message=$3,completed_at=now()
	WHERE scan_id IN (SELECT id FROM finished) AND status IN ('pending','running')`, scanID, status, detail)
	return err
}

// CancelAbandonedScans cancels the scans left pending or running for longer
// than olderThan and returns how many. A scan whose process died (restart,
// eviction, out of memory) keeps its status forever otherwise, and because
// at most one unfinished scan may exist per snapshot (the partial unique
// index CreateScan relies on), it blocks every later scan of that snapshot.
// olderThan must exceed the longest time a live scan can take.
func (q *Queries) CancelAbandonedScans(ctx context.Context, olderThan time.Duration, detail string) (int64, error) {
	var cancelled int64
	err := q.rawDB().QueryRowContext(ctx, `WITH finished AS (
		UPDATE scans SET status='cancelled',error_message=$2,completed_at=now()
		WHERE status IN ('pending','running')
		  AND COALESCE(started_at, created_at) < now() - make_interval(secs => $1)
		RETURNING id
	), providers AS (
		UPDATE scan_providers SET status='cancelled',error_message=$2,completed_at=now()
		WHERE scan_id IN (SELECT id FROM finished) AND status IN ('pending','running')
	)
	SELECT count(*) FROM finished`, olderThan.Seconds(), detail).Scan(&cancelled)
	return cancelled, err
}

// LastCompletedScanTimes returns, for each of the snapshots that has one,
// when its latest completed scan finished.
func (q *Queries) LastCompletedScanTimes(ctx context.Context, snapshotIDs []uuid.UUID) (map[uuid.UUID]time.Time, error) {
	if len(snapshotIDs) == 0 {
		return map[uuid.UUID]time.Time{}, nil
	}
	ids := make([]string, len(snapshotIDs))
	for i, id := range snapshotIDs {
		ids[i] = id.String()
	}
	rows, err := q.rawDB().QueryContext(ctx, `SELECT snapshot_id, max(completed_at) FROM scans
		WHERE status='complete' AND completed_at IS NOT NULL AND snapshot_id = ANY($1::uuid[])
		GROUP BY snapshot_id`, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[uuid.UUID]time.Time, len(snapshotIDs))
	for rows.Next() {
		var id uuid.UUID
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

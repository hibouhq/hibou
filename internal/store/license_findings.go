package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// RepoProductPosture holds the persisted per-product license profile and
// contamination summary for a repository's default branch (ADR-067 §4).
type RepoProductPosture struct {
	RepoID            uuid.UUID  `json:"repo_id"`
	Provider          string     `json:"provider,omitempty"`
	RepoSlug          string     `json:"repo_slug,omitempty"`
	RepoName          string     `json:"repo_name,omitempty"`
	ProductID         string     `json:"product_id"`
	SnapshotID        *uuid.UUID `json:"snapshot_id,omitempty"`
	Distribution      string     `json:"distribution"`
	ProfileSource     string     `json:"profile_source"`
	ProfileEvidence   string     `json:"profile_evidence,omitempty"`
	ContaminatedCount int        `json:"contaminated_count"`
	ReviewCount       int        `json:"review_count"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// SyncSnapshotLicenseFindings reconciles sparse type='license' findings for a
// snapshot in one transaction, upserting only active denials/reviews and
// removing stale snapshot_findings rows for that snapshot.
func (q *Queries) SyncSnapshotLicenseFindings(ctx context.Context, snapshotID uuid.UUID, items []dbgen.CreateVulnerabilityParams) error {
	tx, err := q.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	txQ := q.WithTx(tx)
	activeIDs := make([]uuid.UUID, 0, len(items))
	for _, item := range items {
		item.SnapshotID = snapshotID
		item.Type = string(VulnerabilityTypeLicense)
		id, err := txQ.db.CreateVulnerability(ctx, item)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE findings f
			SET component_id = $2,
			    component_name = $3,
			    component_version = $4,
			    component_purl = $5
			FROM snapshots s
			JOIN refs r ON r.id = s.ref_id
			JOIN repositories repo ON repo.id = r.repo_id
			WHERE f.id = $1
			  AND s.id = $6
			  AND r.ref_type = 'branch'
			  AND r.name = repo.default_branch`,
			id, item.ComponentID, item.ComponentName, item.ComponentVersion, item.ComponentPurl, snapshotID); err != nil {
			return err
		}
		activeIDs = append(activeIDs, id)
	}

	if len(activeIDs) == 0 {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM snapshot_findings sf
			USING findings f
			WHERE sf.finding_id = f.id
			  AND sf.snapshot_id = $1
			  AND f.type = 'license'`, snapshotID); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM snapshot_findings sf
			USING findings f
			WHERE sf.finding_id = f.id
			  AND sf.snapshot_id = $1
			  AND f.type = 'license'
			  AND sf.finding_id <> ALL($2::uuid[])`, snapshotID, pq.Array(activeIDs)); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// UpsertRepoProductPosture replaces the persisted default-branch product
// posture set for a repository atomically.
func (q *Queries) UpsertRepoProductPosture(ctx context.Context, repoID uuid.UUID, rows []RepoProductPosture) error {
	tx, err := q.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	productIDs := make([]string, 0, len(rows))
	for _, row := range rows {
		productIDs = append(productIDs, row.ProductID)
	}
	if len(productIDs) == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM repo_product_posture WHERE repo_id = $1`, repoID); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM repo_product_posture
			WHERE repo_id = $1 AND product_id <> ALL($2::text[])`, repoID, pq.Array(productIDs)); err != nil {
			return err
		}
	}

	for _, row := range rows {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO repo_product_posture (
				repo_id, product_id, snapshot_id, distribution, profile_source,
				profile_evidence, contaminated_count, review_count, updated_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
			ON CONFLICT (repo_id, product_id) DO UPDATE SET
				snapshot_id = EXCLUDED.snapshot_id,
				distribution = EXCLUDED.distribution,
				profile_source = EXCLUDED.profile_source,
				profile_evidence = EXCLUDED.profile_evidence,
				contaminated_count = EXCLUDED.contaminated_count,
				review_count = EXCLUDED.review_count,
				updated_at = now()`,
			repoID,
			row.ProductID,
			nullUUIDFromPtr(row.SnapshotID),
			row.Distribution,
			row.ProfileSource,
			row.ProfileEvidence,
			row.ContaminatedCount,
			row.ReviewCount,
		); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// ListRepoProductPostures returns the persisted product postures for one repository.
func (q *Queries) ListRepoProductPostures(ctx context.Context, repoID uuid.UUID) ([]RepoProductPosture, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
		SELECT p.repo_id, r.provider, r.slug, r.name, p.product_id, p.snapshot_id,
		       p.distribution, p.profile_source, p.profile_evidence,
		       p.contaminated_count, p.review_count, p.updated_at
		FROM repo_product_posture p
		JOIN repositories r ON r.id = p.repo_id
		WHERE p.repo_id = $1
		ORDER BY p.product_id ASC`, repoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProductPostures(rows)
}

// ListOrgProductPostures returns persisted product postures across an organization
// with zero forge requests.
func (q *Queries) ListOrgProductPostures(ctx context.Context, orgID uuid.UUID, contaminatedOnly bool, distribution string) ([]RepoProductPosture, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
		SELECT p.repo_id, r.provider, r.slug, r.name, p.product_id, p.snapshot_id,
		       p.distribution, p.profile_source, p.profile_evidence,
		       p.contaminated_count, p.review_count, p.updated_at
		FROM repo_product_posture p
		JOIN repositories r ON r.id = p.repo_id
		WHERE r.org_id = $1
		  AND ($2::boolean = false OR p.contaminated_count > 0)
		  AND ($3::text = '' OR p.distribution = $3)
		ORDER BY p.contaminated_count DESC, r.slug ASC, p.product_id ASC`,
		orgID, contaminatedOnly, distribution)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProductPostures(rows)
}

type postureRows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
}

func scanProductPostures(rows postureRows) ([]RepoProductPosture, error) {
	out := []RepoProductPosture{}
	for rows.Next() {
		var item RepoProductPosture
		var snapID uuid.NullUUID
		if err := rows.Scan(
			&item.RepoID, &item.Provider, &item.RepoSlug, &item.RepoName,
			&item.ProductID, &snapID, &item.Distribution, &item.ProfileSource,
			&item.ProfileEvidence, &item.ContaminatedCount, &item.ReviewCount, &item.UpdatedAt,
		); err != nil {
			return nil, err
		}
		item.SnapshotID = uuidPtrFromNull(snapID)
		out = append(out, item)
	}
	return out, rows.Err()
}

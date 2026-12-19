package sarif

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
)

// PGCategoryHistoryStore persists ADR-072 category occurrence history and
// watermarked bounded backfill in PostgreSQL.
type PGCategoryHistoryStore struct {
	db *sql.DB
}

func NewPGCategoryHistoryStore(db *sql.DB) *PGCategoryHistoryStore {
	return &PGCategoryHistoryStore{db: db}
}

func (s *PGCategoryHistoryStore) RecordOccurrence(ctx context.Context, orgID string, occ CategoryOccurrence) error {
	tags := occ.Tags
	if tags == nil {
		tags = []string{}
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return err
	}
	props := "null"
	if len(occ.ClaimedSARIFProperties) > 0 {
		props = string(occ.ClaimedSARIFProperties)
	}
	cat := occ.Category
	if cat == "" {
		cat = CategoryUnclassified
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO finding_category_occurrences (
			org_id, repo_id, finding_type, fingerprint, snapshot_id,
			category, tags, mapping_revision, evaluated_at_revision,
			rule_id, producer, pack_digest, producer_verified, claimed_sarif_properties
		) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12,$13,$14::jsonb)
	`, orgID, occ.RepoID, occ.FindingType, occ.Fingerprint, occ.SnapshotID,
		string(cat), string(tagsJSON), occ.MappingRevision, occ.EvaluatedAtRevision,
		occ.RuleID, occ.Producer, occ.PackDigest, occ.ProducerVerified, props)
	return err
}

func (s *PGCategoryHistoryStore) SnapshotOccurrences(ctx context.Context, orgID, repoID, snapshotID string) ([]CategoryOccurrence, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT repo_id, finding_type, fingerprint, snapshot_id, category, tags,
		       mapping_revision, evaluated_at_revision, rule_id, producer,
		       pack_digest, producer_verified, claimed_sarif_properties
		FROM finding_category_occurrences
		WHERE org_id = $1 AND repo_id = $2 AND snapshot_id = $3
		ORDER BY id ASC
	`, orgID, repoID, snapshotID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CategoryOccurrence
	for rows.Next() {
		var occ CategoryOccurrence
		var cat string
		var tagsRaw, propsRaw []byte
		if err := rows.Scan(
			&occ.RepoID, &occ.FindingType, &occ.Fingerprint, &occ.SnapshotID, &cat, &tagsRaw,
			&occ.MappingRevision, &occ.EvaluatedAtRevision, &occ.RuleID, &occ.Producer,
			&occ.PackDigest, &occ.ProducerVerified, &propsRaw,
		); err != nil {
			return nil, err
		}
		occ.Category = FindingCategory(cat)
		_ = json.Unmarshal(tagsRaw, &occ.Tags)
		if trimmed := bytes.TrimSpace(propsRaw); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			occ.ClaimedSARIFProperties = append(json.RawMessage(nil), trimmed...)
		}
		out = append(out, occ)
	}
	return out, rows.Err()
}

// BackfillBatch reclassifies up to limit Unclassified occurrences for orgID whose
// evaluated_at_revision is below resolver.MaxRevision() using FOR UPDATE SKIP LOCKED.
func (s *PGCategoryHistoryStore) BackfillBatch(ctx context.Context, resolver *CategoryResolver, orgID string, limit int) (processed int, remaining int, err error) {
	if resolver == nil {
		err = s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM finding_category_occurrences
			WHERE org_id = $1 AND category = $2
		`, orgID, string(CategoryUnclassified)).Scan(&remaining)
		return 0, remaining, err
	}
	targetRev := resolver.MaxRevision()
	if limit <= 0 {
		err = s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM finding_category_occurrences
			WHERE org_id = $1 AND category = $2 AND evaluated_at_revision < $3
		`, orgID, string(CategoryUnclassified), targetRev).Scan(&remaining)
		return 0, remaining, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	type rowItem struct {
		id               int64
		mappingRev       int64
		ruleID, producer string
		packDigest       string
		verified         bool
		claimed          json.RawMessage
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT id, mapping_revision, rule_id, producer, pack_digest, producer_verified, claimed_sarif_properties
		FROM finding_category_occurrences
		WHERE org_id = $1 AND category = $2 AND evaluated_at_revision < $3
		ORDER BY id ASC
		LIMIT $4
		FOR UPDATE SKIP LOCKED
	`, orgID, string(CategoryUnclassified), targetRev, limit)
	if err != nil {
		return 0, 0, err
	}
	var batch []rowItem
	for rows.Next() {
		var it rowItem
		var propsRaw []byte
		if err := rows.Scan(&it.id, &it.mappingRev, &it.ruleID, &it.producer, &it.packDigest, &it.verified, &propsRaw); err != nil {
			_ = rows.Close()
			return 0, 0, err
		}
		if trimmed := bytes.TrimSpace(propsRaw); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			it.claimed = trimmed
		}
		batch = append(batch, it)
	}
	if err := rows.Close(); err != nil {
		return 0, 0, err
	}

	for _, it := range batch {
		res := resolver.Resolve(ResolveInput{
			TenantID:               orgID,
			Producer:               it.producer,
			PackDigest:             it.packDigest,
			RuleID:                 it.ruleID,
			ProducerVerified:       it.verified,
			ClaimedSARIFProperties: it.claimed,
		})
		newCat := string(CategoryUnclassified)
		newRev := it.mappingRev
		if res.Category != CategoryUnclassified {
			newCat = string(res.Category)
			if res.MappingRevision > newRev {
				newRev = res.MappingRevision
			} else {
				newRev++
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE finding_category_occurrences
			SET category = $2, mapping_revision = $3, evaluated_at_revision = $4
			WHERE id = $1
		`, it.id, newCat, newRev, targetRev); err != nil {
			return 0, 0, err
		}
		processed++
	}

	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM finding_category_occurrences
		WHERE org_id = $1 AND category = $2 AND evaluated_at_revision < $3
	`, orgID, string(CategoryUnclassified), targetRev).Scan(&remaining); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return processed, remaining, nil
}

// ComputeSnapshotFacets returns deduplicated primary-category counts keyed by
// (repo_id, finding_type, fingerprint) for a snapshot.
func (s *PGCategoryHistoryStore) ComputeSnapshotFacets(ctx context.Context, orgID, repoID, snapshotID string) (map[FindingCategory]int, error) {
	rows, err := s.db.QueryContext(ctx, `
		WITH dedup AS (
			SELECT DISTINCT ON (repo_id, finding_type, fingerprint) category
			FROM finding_category_occurrences
			WHERE org_id = $1 AND repo_id = $2 AND snapshot_id = $3
			ORDER BY repo_id, finding_type, fingerprint, id ASC
		)
		SELECT category, COUNT(*) FROM dedup GROUP BY category
	`, orgID, repoID, snapshotID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[FindingCategory]int)
	for rows.Next() {
		var cat string
		var n int
		if err := rows.Scan(&cat, &n); err != nil {
			return nil, err
		}
		out[FindingCategory(cat)] = n
	}
	return out, rows.Err()
}

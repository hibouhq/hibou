package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/epss"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// Ratings and EPSS (ADR-038). Thin wrappers: the rules live in
// internal/advisory, the SQL in queries/ratings.sql.

func (q *Queries) SyncAdvisorySourceRatings(ctx context.Context, arg dbgen.SyncAdvisorySourceRatingsParams) error {
	return q.db.SyncAdvisorySourceRatings(ctx, arg)
}

func (q *Queries) ListAdvisoryRatings(ctx context.Context, advisoryIDs []uuid.UUID) ([]dbgen.ListAdvisoryRatingsRow, error) {
	return q.db.ListAdvisoryRatings(ctx, advisoryIDs)
}

func (q *Queries) SetAdvisoryRating(ctx context.Context, arg dbgen.SetAdvisoryRatingParams) (dbgen.Advisory, error) {
	return q.db.SetAdvisoryRating(ctx, arg)
}

func (q *Queries) ListFindingsForRating(ctx context.Context, advisoryIDs []uuid.UUID) ([]dbgen.ListFindingsForRatingRow, error) {
	return q.db.ListFindingsForRating(ctx, advisoryIDs)
}

func (q *Queries) SetFindingRating(ctx context.Context, arg dbgen.SetFindingRatingParams) error {
	return q.db.SetFindingRating(ctx, arg)
}

func (q *Queries) ListCVERatingsForAdvisory(ctx context.Context, advisoryID uuid.UUID) ([]dbgen.ListCVERatingsForAdvisoryRow, error) {
	return q.db.ListCVERatingsForAdvisory(ctx, advisoryID)
}

func (q *Queries) UpsertCVEAdvisorySource(ctx context.Context, arg dbgen.UpsertCVEAdvisorySourceParams) (uuid.UUID, error) {
	return q.db.UpsertCVEAdvisorySource(ctx, arg)
}

func (q *Queries) DeleteCVEAdvisorySource(ctx context.Context, advisoryID uuid.UUID) error {
	return q.db.DeleteCVEAdvisorySource(ctx, advisoryID)
}

func (q *Queries) ListAdvisorySourcesForRatings(ctx context.Context, arg dbgen.ListAdvisorySourcesForRatingsParams) ([]dbgen.ListAdvisorySourcesForRatingsRow, error) {
	return q.db.ListAdvisorySourcesForRatings(ctx, arg)
}

func (q *Queries) SetAdvisorySourceRatingsVersion(ctx context.Context, arg dbgen.SetAdvisorySourceRatingsVersionParams) error {
	return q.db.SetAdvisorySourceRatingsVersion(ctx, arg)
}

func (q *Queries) ListAdvisoriesWithStaleCVERating(ctx context.Context, batchSize int32) ([]uuid.UUID, error) {
	return q.db.ListAdvisoriesWithStaleCVERating(ctx, batchSize)
}

func (q *Queries) ListEPSSForAdvisories(ctx context.Context, advisoryIDs []uuid.UUID) ([]dbgen.ListEPSSForAdvisoriesRow, error) {
	return q.db.ListEPSSForAdvisories(ctx, advisoryIDs)
}

func (q *Queries) GetEPSSCatalog(ctx context.Context) (dbgen.EpssCatalog, error) {
	return q.db.GetEPSSCatalog(ctx)
}

// EPSSReplaceResult reports what ReplaceEPSS did.
type EPSSReplaceResult struct {
	Replaced bool
	Rows     int
}

// ReplaceEPSS syncs the EPSS mirror to catalog in one transaction, so readers
// see yesterday's scores or today's, never a mix. Scores are staged in a
// transaction-scoped temp table and applied as a diff (only removed, added, or
// changed rows are written), avoiding full-table deletes and dead-tuple churn.
// A catalog no newer than the mirror's is skipped: the file republishes the
// same day under the same URL.
func (q *Queries) ReplaceEPSS(ctx context.Context, db *sql.DB, catalog epss.Catalog) (EPSSReplaceResult, error) {
	if current, err := q.db.GetEPSSCatalog(ctx); err == nil && !catalog.ScoreDate.After(current.ScoreDate) {
		return EPSSReplaceResult{Rows: int(current.RowCount)}, nil
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return EPSSReplaceResult{}, fmt.Errorf("read epss catalog: %w", err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return EPSSReplaceResult{}, fmt.Errorf("begin epss tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	queries := q.db.WithTx(tx)

	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE epss_stage (
		cve_id text PRIMARY KEY,
		score numeric(6,5) NOT NULL,
		percentile numeric(6,5) NOT NULL
	) ON COMMIT DROP`); err != nil {
		return EPSSReplaceResult{}, fmt.Errorf("create epss stage: %w", err)
	}

	const batch = 10_000
	for start := 0; start < len(catalog.Scores); start += batch {
		end := min(start+batch, len(catalog.Scores))
		cveIDs := make([]string, 0, end-start)
		scores := make([]string, 0, end-start)
		percentiles := make([]string, 0, end-start)
		for _, score := range catalog.Scores[start:end] {
			cveIDs = append(cveIDs, score.CVEID)
			scores = append(scores, strconv.FormatFloat(score.Score, 'f', 5, 64))
			percentiles = append(percentiles, strconv.FormatFloat(score.Percentile, 'f', 5, 64))
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO epss_stage (cve_id, score, percentile)
			SELECT unnest($1::text[]), unnest($2::numeric[]), unnest($3::numeric[])
			ON CONFLICT (cve_id) DO UPDATE SET score = EXCLUDED.score, percentile = EXCLUDED.percentile`,
			pq.Array(cveIDs), pq.Array(scores), pq.Array(percentiles)); err != nil {
			return EPSSReplaceResult{}, fmt.Errorf("stage epss batch: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM epss_scores e
		WHERE NOT EXISTS (SELECT 1 FROM epss_stage s WHERE s.cve_id = e.cve_id)`); err != nil {
		return EPSSReplaceResult{}, fmt.Errorf("prune removed epss: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO epss_scores (cve_id, score, percentile)
		SELECT cve_id, score, percentile FROM epss_stage
		ON CONFLICT (cve_id) DO UPDATE SET
			score = EXCLUDED.score,
			percentile = EXCLUDED.percentile
		WHERE (epss_scores.score, epss_scores.percentile) IS DISTINCT FROM (EXCLUDED.score, EXCLUDED.percentile)`); err != nil {
		return EPSSReplaceResult{}, fmt.Errorf("upsert epss scores: %w", err)
	}
	if err := queries.SetEPSSCatalog(ctx, dbgen.SetEPSSCatalogParams{
		ModelVersion: catalog.ModelVersion,
		ScoreDate:    catalog.ScoreDate,
		RowCount:     int32(len(catalog.Scores)), // #nosec G115 -- bounded by the 64 MiB download limit
	}); err != nil {
		return EPSSReplaceResult{}, fmt.Errorf("record epss catalog: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return EPSSReplaceResult{}, fmt.Errorf("commit epss: %w", err)
	}
	return EPSSReplaceResult{Replaced: true, Rows: len(catalog.Scores)}, nil
}

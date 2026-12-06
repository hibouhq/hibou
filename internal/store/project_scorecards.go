package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/hibouhq/hibou/internal/provider/openssf/scorecard"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type ProjectScorecard = dbgen.ProjectScorecard
type ProjectScorecardHistory = dbgen.ProjectScorecardHistory

func (q *Queries) GetProjectScorecards(ctx context.Context, projectKeys []string) (map[string]ProjectScorecard, error) {
	out := make(map[string]ProjectScorecard, len(projectKeys))
	if len(projectKeys) == 0 {
		return out, nil
	}
	rows, err := q.db.GetProjectScorecards(ctx, projectKeys)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.ProjectKey] = row
	}
	return out, nil
}

func (q *Queries) UpsertProjectScorecard(ctx context.Context, result scorecard.Result, status string, nextFetch time.Time) error {
	if status != "ok" && status != "not_found" {
		return fmt.Errorf("invalid Scorecard status %q", status)
	}
	checks := result.Checks
	if checks == nil {
		checks = []scorecard.Check{}
	}
	checkJSON, err := json.Marshal(checks)
	if err != nil {
		return fmt.Errorf("encode Scorecard checks for %s: %w", result.ProjectKey, err)
	}
	scoreValue := sql.NullFloat64{}
	scoredAt := ""
	if status == "ok" {
		scoreValue = sql.NullFloat64{Float64: result.Score, Valid: true}
		scoredAt = result.ScoredAt.UTC().Format(time.RFC3339Nano)
	}

	tx := q.tx
	ownedTx := false
	if tx == nil {
		tx, err = q.sqlDB.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin Scorecard upsert: %w", err)
		}
		ownedTx = true
	}
	if ownedTx {
		defer func() { _ = tx.Rollback() }()
	}
	queries := q.db.WithTx(tx)
	if err := queries.UpsertProjectScorecard(ctx, dbgen.UpsertProjectScorecardParams{
		ProjectKey:       result.ProjectKey,
		Score:            scoreValue,
		Checks:           checkJSON,
		ScoredCommit:     result.ScoredCommit,
		ScorecardVersion: result.ScorecardVersion,
		ScoredAt:         scoredAt,
		Status:           status,
		NextFetchAt:      nextFetch.UTC(),
	}); err != nil {
		return fmt.Errorf("upsert Scorecard result for %s: %w", result.ProjectKey, err)
	}
	if status == "ok" {
		checkScores := make(map[string]int, len(result.Checks))
		for _, check := range result.Checks {
			checkScores[check.Name] = check.Score
		}
		checkScoresJSON, err := json.Marshal(checkScores)
		if err != nil {
			return fmt.Errorf("encode Scorecard check scores for %s: %w", result.ProjectKey, err)
		}
		if err := queries.RecordProjectScorecardHistory(ctx, dbgen.RecordProjectScorecardHistoryParams{
			ProjectKey:  result.ProjectKey,
			ScoredAt:    result.ScoredAt.UTC(),
			Score:       result.Score,
			CheckScores: checkScoresJSON,
		}); err != nil {
			return fmt.Errorf("record Scorecard history for %s: %w", result.ProjectKey, err)
		}
	}
	if ownedTx {
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit Scorecard result for %s: %w", result.ProjectKey, err)
		}
	}
	return nil
}

func (q *Queries) MarkProjectScorecardError(ctx context.Context, projectKey string, nextFetch time.Time) error {
	if err := q.db.MarkProjectScorecardError(ctx, dbgen.MarkProjectScorecardErrorParams{
		ProjectKey:  projectKey,
		NextFetchAt: nextFetch.UTC(),
	}); err != nil {
		return fmt.Errorf("mark Scorecard fetch failed for %s: %w", projectKey, err)
	}
	return nil
}

func (q *Queries) CountProjectScorecards(ctx context.Context) (int64, error) {
	return q.db.CountProjectScorecards(ctx)
}

func (q *Queries) TouchProjectScorecards(ctx context.Context, projectKeys []string) error {
	if len(projectKeys) == 0 {
		return nil
	}
	return q.db.TouchProjectScorecards(ctx, projectKeys)
}

func (q *Queries) DeleteUnusedProjectScorecards(ctx context.Context, olderThan time.Time) error {
	return q.db.DeleteUnusedProjectScorecards(ctx, olderThan)
}

func (q *Queries) ListProjectScorecardHistory(ctx context.Context, projectKey string) ([]ProjectScorecardHistory, error) {
	return q.db.ListProjectScorecardHistory(ctx, projectKey)
}

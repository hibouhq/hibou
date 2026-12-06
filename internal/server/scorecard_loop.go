package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hibouhq/hibou/internal/provider/openssf/scorecard"
	"github.com/hibouhq/hibou/internal/store"
)

const (
	scorecardSnapshotChunk = 200
	scorecardPurlChunk     = 1000
	scorecardProjectChunk  = 1000
	scorecardConcurrency   = 8
	scorecardRetryDelay    = 24 * time.Hour
	scorecardNotFoundTTL   = 7 * 24 * time.Hour
)

var scorecardSyncActive atomic.Bool

func (s *Server) runScorecardPass(ctx context.Context) {
	if !scorecardSyncActive.CompareAndSwap(false, true) {
		return
	}
	defer scorecardSyncActive.Store(false)
	_, err := store.WithLeaderLock(ctx, s.db, store.LockScorecardSync, s.scorecardPass)
	if err != nil {
		s.log.Error().Err(err).Msg("Scorecard sync pass failed")
	}
}

func (s *Server) scorecardPass(ctx context.Context) error {
	started := time.Now()
	health := scorecard.Health{Budget: s.cfg.OpenSSF.Scorecard.DailyBudget}
	raw, err := s.queries.GetInstanceSettingValue(ctx, scorecard.HealthSettingKey)
	if err != nil {
		s.log.Warn().Err(err).Msg("failed to load Scorecard health state")
	} else if len(raw) > 0 {
		if err := json.Unmarshal(raw, &health); err != nil {
			s.log.Warn().Err(err).Msg("failed to decode Scorecard health state")
		}
		health.Budget = s.cfg.OpenSSF.Scorecard.DailyBudget
	}
	health.IntervalSeconds = int(s.cfg.DepsDev.Interval / time.Second)
	health.URL = s.cfg.OpenSSF.Scorecard.URL
	if health.URL == "" {
		health.URL = scorecard.DefaultURL
	}

	stats, err := s.refreshScorecards(ctx)
	health.At = time.Now().UTC().Format(time.RFC3339)
	health.DurationMillis = time.Since(started).Milliseconds()
	health.Candidates = stats.candidates
	health.Unsupported = stats.unsupported
	health.LookedUp = stats.lookedUp
	health.NotFound = stats.notFound
	health.Deferred = stats.deferred
	health.BudgetUsed = stats.budgetUsed
	if count, countErr := s.queries.CountProjectScorecards(ctx); countErr == nil {
		health.Stored = count
	} else {
		s.log.Warn().Err(countErr).Msg("failed to count cached Scorecard projects")
	}
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		health.Error = err.Error()
		if health.FailingSince == "" {
			health.FailingSince = health.At
		}
		s.log.Error().Err(err).
			Int("looked_up", stats.lookedUp).
			Int("deferred", stats.deferred).
			Msg("Scorecard sync pass completed with errors")
	} else {
		health.Error = ""
		health.FailingSince = ""
		health.SucceededAt = health.At
		s.log.Info().
			Int("candidates", stats.candidates).
			Int("looked_up", stats.lookedUp).
			Int("unsupported", stats.unsupported).
			Int("deferred", stats.deferred).
			Msg("Scorecard sync pass completed")
	}
	encoded, marshalErr := json.Marshal(health)
	if marshalErr != nil {
		return marshalErr
	}
	if err := s.queries.SetInstanceSettingValue(ctx, scorecard.HealthSettingKey, encoded); err != nil {
		s.log.Warn().Err(err).Msg("failed to record Scorecard health")
	}
	return nil
}

type scorecardSyncStats struct {
	candidates  int
	unsupported int
	lookedUp    int
	notFound    int
	deferred    int
	budgetUsed  int
}

type scorecardDailyBudgetState struct {
	Date string `json:"date"`
	Used int    `json:"used"`
}

func (s *Server) refreshScorecards(ctx context.Context) (scorecardSyncStats, error) {
	stats := scorecardSyncStats{}
	snapshotIDs, err := s.listLatestSnapshotsForAdvisoryScan(ctx)
	if err != nil {
		return stats, err
	}
	projectKeys := make(map[string]struct{})
	for start := 0; start < len(snapshotIDs); start += scorecardSnapshotChunk {
		end := min(start+scorecardSnapshotChunk, len(snapshotIDs))
		purls, err := s.queries.ListDistinctComponentPurlsBySnapshots(ctx, snapshotIDs[start:end])
		if err != nil {
			return stats, err
		}
		for purlStart := 0; purlStart < len(purls); purlStart += scorecardPurlChunk {
			purlEnd := min(purlStart+scorecardPurlChunk, len(purls))
			signals, err := s.queries.GetPackageSignalsByPurls(ctx, purls[purlStart:purlEnd])
			if err != nil {
				return stats, err
			}
			for _, signal := range signals {
				if signal.SourceRepo == "" {
					continue
				}
				key := scorecard.ProjectKey(signal.SourceRepo)
				if key == "" {
					stats.unsupported++
					continue
				}
				projectKeys[key] = struct{}{}
			}
		}
	}
	stats.candidates = len(projectKeys) + stats.unsupported

	keys := make([]string, 0, len(projectKeys))
	for key := range projectKeys {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	now := time.Now().UTC()
	due := make([]string, 0, len(keys))
	freshness := make(map[string]store.ProjectScorecard, len(keys))
	for start := 0; start < len(keys); start += scorecardProjectChunk {
		end := min(start+scorecardProjectChunk, len(keys))
		if err := s.queries.TouchProjectScorecards(ctx, keys[start:end]); err != nil {
			return stats, err
		}
		cached, err := s.queries.GetProjectScorecards(ctx, keys[start:end])
		if err != nil {
			return stats, err
		}
		for key, row := range cached {
			freshness[key] = row
		}
	}
	if err := s.queries.DeleteUnusedProjectScorecards(ctx, now.Add(-30*24*time.Hour)); err != nil {
		return stats, err
	}
	for _, key := range keys {
		row, exists := freshness[key]
		if !exists || !row.NextFetchAt.After(now) {
			due = append(due, key)
		}
	}

	budgetRaw, err := s.queries.GetInstanceSettingValue(ctx, scorecard.BudgetSettingKey)
	if err != nil {
		return stats, fmt.Errorf("load Scorecard daily budget: %w", err)
	}
	budgetState := scorecardDailyBudgetState{Date: now.Format("2006-01-02")}
	if len(budgetRaw) > 0 {
		if err := json.Unmarshal(budgetRaw, &budgetState); err != nil {
			return stats, fmt.Errorf("decode Scorecard daily budget: %w", err)
		}
		if budgetState.Date != now.Format("2006-01-02") {
			budgetState = scorecardDailyBudgetState{Date: now.Format("2006-01-02")}
		}
	}
	if budgetState.Used < 0 || budgetState.Used > 100000 {
		return stats, fmt.Errorf("invalid Scorecard daily budget usage %d", budgetState.Used)
	}
	stats.budgetUsed = budgetState.Used
	remainingBudget := max(0, s.cfg.OpenSSF.Scorecard.DailyBudget-budgetState.Used)
	limit := min(len(due), remainingBudget)
	stats.deferred = len(due) - limit
	if limit == 0 {
		return stats, nil
	}
	cursorRaw, err := s.queries.GetInstanceSettingValue(ctx, scorecard.CursorSettingKey)
	if err != nil {
		return stats, fmt.Errorf("load Scorecard sync cursor: %w", err)
	}
	var cursor string
	if len(cursorRaw) > 0 {
		if err := json.Unmarshal(cursorRaw, &cursor); err != nil {
			return stats, fmt.Errorf("decode Scorecard sync cursor: %w", err)
		}
	}
	batch := scorecardBatch(due, cursor, limit)
	budgetState.Used += len(batch)
	budgetStateRaw, err := json.Marshal(budgetState)
	if err != nil {
		return stats, fmt.Errorf("encode Scorecard daily budget: %w", err)
	}
	if err := s.queries.SetInstanceSettingValue(ctx, scorecard.BudgetSettingKey, budgetStateRaw); err != nil {
		return stats, fmt.Errorf("save Scorecard daily budget: %w", err)
	}
	stats.budgetUsed = budgetState.Used
	nextCursor, err := json.Marshal(batch[len(batch)-1])
	if err != nil {
		return stats, fmt.Errorf("encode Scorecard sync cursor: %w", err)
	}
	if err := s.queries.SetInstanceSettingValue(ctx, scorecard.CursorSettingKey, nextCursor); err != nil {
		return stats, fmt.Errorf("save Scorecard sync cursor: %w", err)
	}
	client := scorecard.New(s.cfg.OpenSSF.Scorecard.URL, nil)
	type lookupResult struct {
		key    string
		result scorecard.Result
		err    error
	}
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan string)
	results := make(chan lookupResult, scorecardConcurrency)
	workerCount := min(scorecardConcurrency, limit)
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for key := range jobs {
				result, err := client.Get(workCtx, key)
				results <- lookupResult{key: key, result: result, err: err}
			}
		}()
	}
	go func() {
		for _, key := range batch {
			select {
			case jobs <- key:
			case <-workCtx.Done():
				close(jobs)
				return
			}
		}
		close(jobs)
	}()
	go func() {
		workers.Wait()
		close(results)
	}()
	var firstErr, writeErr error
	for item := range results {
		if ctx.Err() != nil || writeErr != nil {
			continue
		}
		result, err := item.result, item.err
		if errors.Is(err, scorecard.ErrNotFound) {
			result.ProjectKey = item.key
			if err := s.queries.UpsertProjectScorecard(ctx, result, "not_found", now.Add(scorecardNotFoundTTL)); err != nil {
				writeErr = err
				cancel()
				continue
			}
			stats.lookedUp++
			stats.notFound++
			continue
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if markErr := s.queries.MarkProjectScorecardError(ctx, item.key, time.Now().UTC().Add(scorecardRetryDelay)); markErr != nil {
				writeErr = markErr
				cancel()
			}
			continue
		}
		if err := s.queries.UpsertProjectScorecard(ctx, result, "ok", scorecardNextFetchAt(item.key, now)); err != nil {
			writeErr = err
			cancel()
			continue
		}
		stats.lookedUp++
	}
	if writeErr != nil {
		return stats, writeErr
	}
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	return stats, firstErr
}

func scorecardBatch(due []string, cursor string, limit int) []string {
	if limit <= 0 || len(due) == 0 {
		return nil
	}
	sort.Strings(due)
	start := sort.Search(len(due), func(i int) bool { return due[i] > cursor })
	if start == len(due) {
		start = 0
	}
	count := min(limit, len(due))
	batch := make([]string, count)
	for i := range count {
		batch[i] = due[(start+i)%len(due)]
	}
	return batch
}

func scorecardNextFetchAt(projectKey string, now time.Time) time.Time {
	// Spread a weekly refresh across the week to avoid synchronized bursts,
	// while keeping every project between six and eight days old.
	offset := time.Duration(crc32.ChecksumIEEE([]byte(projectKey))%uint32(48*time.Hour/time.Second)) * time.Second
	return now.Add(6*24*time.Hour + offset)
}

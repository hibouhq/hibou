package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hibouhq/hibou/internal/cvefeed"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// MaxCVEFeedRecordAttempts caps retries for a persistently unreadable CVE
// record so one corrupt upstream file cannot loop forever. Any subsequent
// upstream commit to that CVE resets attempts to 0 via EnqueueCVEFeedRecords.
const MaxCVEFeedRecordAttempts int32 = 5

func (q *Queries) replaceCVEPackageAdvisories(ctx context.Context, records []cvefeed.Projection) error {
	ids := make([]string, 0, len(records))
	type packageKey struct{ cveID, purl string }
	packages := make(map[packageKey]cvefeed.AffectedPackage)
	withdrawn := make(map[string]bool)
	for _, record := range records {
		ids = append(ids, record.ID)
		if record.Withdrawn() {
			withdrawn[record.ID] = true
			continue
		}
		for _, pkg := range record.Packages {
			key := packageKey{record.ID, pkg.Purl}
			if prior, exists := packages[key]; exists {
				combined := make([]cvefeed.VersionRange, 0, len(prior.Ranges)+len(pkg.Ranges))
				combined = append(combined, prior.Ranges...)
				combined = append(combined, pkg.Ranges...)
				prior.Ranges = combined
				if pkg.Error != "" {
					prior.Error = strings.TrimSpace(prior.Error + " " + pkg.Error)
				}
				packages[key] = prior
			} else {
				packages[key] = pkg
			}
		}
	}
	priorRows, err := q.db.ClearCVEPackageAdvisories(ctx, ids)
	if err != nil {
		return fmt.Errorf("clear CVE package advisories: %w", err)
	}
	type cacheKey struct{ ecosystem, packageName string }
	invalidatedCaches := make(map[cacheKey]bool, len(priorRows))
	hadRemoval := false
	for _, row := range priorRows {
		invalidatedCaches[cacheKey{row.Ecosystem, row.PackageName}] = true
		if withdrawn[row.CveID] {
			// ClearCVEPackageAdvisories preserves REJECTED rows and bumps their
			// updated_at so FindReusableScan invalidates only snapshots using
			// those packages, without bumping global removed_at.
			continue
		}
		if _, stillPresent := packages[packageKey{row.CveID, row.Purl}]; !stillPresent && row.HadRanges {
			// A non-rejected CVE deleted a previously affected package row, so
			// FindReusableScan can no longer join on it and needs removed_at.
			hadRemoval = true
		}
	}
	if len(packages) > 0 {
		params := dbgen.InsertCVEPackageAdvisoriesParams{
			CveIds:       make([]string, 0, len(packages)),
			Purls:        make([]string, 0, len(packages)),
			Ecosystems:   make([]string, 0, len(packages)),
			PackageNames: make([]string, 0, len(packages)),
			Ranges:       make([]string, 0, len(packages)),
			Errors:       make([]string, 0, len(packages)),
		}
		needsCacheInvalidation := false
		for key, pkg := range packages {
			ranges := pkg.Ranges
			if ranges == nil {
				ranges = []cvefeed.VersionRange{}
			}
			raw, err := json.Marshal(ranges)
			if err != nil {
				return fmt.Errorf("encode CVE package ranges for %s: %w", key.cveID, err)
			}
			params.CveIds = append(params.CveIds, key.cveID)
			params.Purls = append(params.Purls, pkg.Purl)
			params.Ecosystems = append(params.Ecosystems, pkg.Ecosystem)
			params.PackageNames = append(params.PackageNames, pkg.Name)
			params.Ranges = append(params.Ranges, string(raw))
			params.Errors = append(params.Errors, pkg.Error)
			if !invalidatedCaches[cacheKey{pkg.Ecosystem, pkg.Name}] {
				needsCacheInvalidation = true
			}
		}
		if err := q.db.InsertCVEPackageAdvisories(ctx, params); err != nil {
			return fmt.Errorf("insert CVE package advisories: %w", err)
		}
		if needsCacheInvalidation {
			if err := q.db.InvalidateCVEPackageCaches(ctx, ids); err != nil {
				return fmt.Errorf("invalidate CVE package caches: %w", err)
			}
		}
	}
	if len(priorRows) > 0 {
		if err := q.db.DeleteStaleCVEListAffectedRanges(ctx, ids); err != nil {
			return fmt.Errorf("delete stale cvelistv5 affected ranges: %w", err)
		}
	}
	if hadRemoval {
		if err := q.db.TouchCVEPackageRemovals(ctx); err != nil {
			return fmt.Errorf("mark CVE package index removal: %w", err)
		}
	} else if len(priorRows) > 0 || len(packages) > 0 {
		if err := q.db.TouchCVEPackageIndex(ctx); err != nil {
			return fmt.Errorf("mark CVE package index changed: %w", err)
		}
	}
	return nil
}

func (q *Queries) CVEPackageIndexReady(ctx context.Context) (bool, error) {
	return q.db.CVEPackageIndexReady(ctx)
}

func (q *Queries) MarkCVEPackageIndexReady(ctx context.Context) error {
	return q.db.MarkCVEPackageIndexReady(ctx)
}

func (q *Queries) CVEPackageFeedStatus(ctx context.Context) (dbgen.CVEPackageFeedStatusRow, error) {
	return q.db.CVEPackageFeedStatus(ctx, MaxCVEFeedRecordAttempts)
}

func (q *Queries) RecordCVEPackageFeedFailure(ctx context.Context, message string) error {
	return q.db.RecordCVEPackageFeedFailure(ctx, message)
}

func (q *Queries) ListCVEPackageAdvisories(ctx context.Context, ecosystems, names []string) ([]dbgen.ListCVEPackageAdvisoriesRow, error) {
	return q.db.ListCVEPackageAdvisories(ctx, dbgen.ListCVEPackageAdvisoriesParams{Ecosystems: ecosystems, PackageNames: names})
}

// BackfillCVEPackageIndex leaves existing product records and decision history
// untouched. New CVEs arrive through the normal durable feed queue.
func (q *Queries) BackfillCVEPackageIndex(ctx context.Context, records []cvefeed.Projection) error {
	if len(records) == 0 {
		return nil
	}
	return q.withCVEFeedTransaction(ctx, func(runCtx context.Context, queries *Queries) error {
		return queries.backfillCVEPackageIndexTx(runCtx, records)
	})
}

func (q *Queries) SaveCVEFeedRecords(ctx context.Context, records []cvefeed.Projection) error {
	if len(records) == 0 {
		return nil
	}
	return q.withCVEFeedTransaction(ctx, func(runCtx context.Context, queries *Queries) error {
		return queries.saveCVERecordsTx(runCtx, records)
	})
}

func (q *Queries) withCVEFeedTransaction(ctx context.Context, fn func(context.Context, *Queries) error) error {
	if q.tx != nil {
		return fn(ctx, q)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	tx, err := q.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	queries := q.WithTx(tx)
	if _, err := tx.ExecContext(ctx, `SET LOCAL statement_timeout = '5min'`); err != nil {
		return fmt.Errorf("set CVE feed statement timeout: %w", err)
	}
	if err := fn(ctx, queries); err != nil {
		return err
	}
	return tx.Commit()
}

func (q *Queries) backfillCVEPackageIndexTx(ctx context.Context, records []cvefeed.Projection) error {
	ids := make([]string, 0, len(records))
	for _, record := range records {
		ids = append(ids, record.ID)
	}
	existing, err := q.db.ListExistingCVERecordIDs(ctx, ids)
	if err != nil {
		return fmt.Errorf("find existing CVE records for package backfill: %w", err)
	}
	known := make(map[string]bool, len(existing))
	for _, id := range existing {
		known[id] = true
	}
	filtered := make([]cvefeed.Projection, 0, len(existing))
	for _, record := range records {
		if known[record.ID] {
			filtered = append(filtered, record)
		}
	}
	if len(filtered) > 0 {
		if err := q.replaceCVEPackageAdvisories(ctx, filtered); err != nil {
			return err
		}
	}
	return nil
}

// EnqueueCVEFeedChanges advances the cursor only in the same transaction that
// durably queues every changed record. Failed records can then retry separately.
func (q *Queries) EnqueueCVEFeedChanges(ctx context.Context, ids []string, revision string) error {
	for _, id := range ids {
		if !cvefeed.ValidCVEID(id) {
			return fmt.Errorf("invalid queued CVE id %q", id)
		}
	}
	tx, err := q.BeginTx(ctx)
	if err != nil {
		return fmt.Errorf("begin CVE feed checkpoint: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	queries := q.WithTx(tx)
	if len(ids) > 0 {
		if err := queries.db.EnqueueCVEFeedRecords(ctx, ids); err != nil {
			return fmt.Errorf("queue CVE feed records: %w", err)
		}
	}
	if revision != "" {
		raw, err := json.Marshal(revision)
		if err != nil {
			return err
		}
		if err := queries.SetInstanceSettingValue(ctx, cvefeed.RevisionSettingKey, raw); err != nil {
			return fmt.Errorf("checkpoint CVE feed revision: %w", err)
		}
		if err := queries.db.RecordCVEPackageFeedSync(ctx); err != nil {
			return fmt.Errorf("record CVE feed sync: %w", err)
		}
	}
	return tx.Commit()
}

func (q *Queries) ListPendingCVEFeedRecords(ctx context.Context, limit int32) ([]string, error) {
	return q.db.ListPendingCVEFeedRecords(ctx, dbgen.ListPendingCVEFeedRecordsParams{
		MaxAttempts: MaxCVEFeedRecordAttempts,
		RowLimit:    limit,
	})
}

func (q *Queries) CompleteCVEFeedRecord(ctx context.Context, id string) error {
	return q.db.DeletePendingCVEFeedRecord(ctx, id)
}

func (q *Queries) CompleteCVEFeedRecords(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return q.db.DeletePendingCVEFeedRecords(ctx, ids)
}

func (q *Queries) FailCVEFeedRecord(ctx context.Context, id, message string) error {
	tx, err := q.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	queries := q.WithTx(tx)
	if err := queries.db.FailPendingCVEFeedRecord(ctx, dbgen.FailPendingCVEFeedRecordParams{CveID: id, LastError: message}); err != nil {
		return err
	}
	if err := queries.db.InvalidateCVEPackageCaches(ctx, []string{id}); err != nil {
		return err
	}
	if err := queries.db.TouchCVEPackageRemovals(ctx); err != nil {
		return err
	}
	return tx.Commit()
}

func (q *Queries) PendingCVEFeedRecords(ctx context.Context) (int64, int64, error) {
	pending, err := q.db.CountPendingCVEFeedRecords(ctx, MaxCVEFeedRecordAttempts)
	if err != nil {
		return 0, 0, err
	}
	fresh, err := q.db.CountFreshPendingCVEFeedRecords(ctx)
	return pending, fresh, err
}

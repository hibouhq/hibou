package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/cvefeed"
	"github.com/hibouhq/hibou/internal/cvetriage"
	"github.com/hibouhq/hibou/internal/events"
	"github.com/hibouhq/hibou/internal/provider/osv"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// feedRevisionKey is where the sweeper's cursor lives. It is a single value in
// instance_settings rather than a table of its own: there is exactly one feed.
const feedRevisionKey = cvefeed.RevisionSettingKey

// autoApplyActorID attributes an auto-applied mapping to the mechanism rather
// than to a person who was not present for this particular advisory. The
// original decision keeps its own actor in the audit log.
var autoApplyActorID = uuid.MustParse("00000000-0000-0000-0000-000000000a11")

// feedHealthKey holds the last sweep's summary.
//
// It exists so "quiet week" and "broken poller" cannot look alike. An empty
// activity stream is ambiguous on its own; the same stream next to "last swept
// 8 minutes ago, 1,284 records seen, 0 matched" is not.
const feedHealthKey = "cve_feed_last_sweep"

// cveFeedDir is where the sweep keeps its blobless clone.
//
// Derived, not configured: the resume point lives in the database, so this is a
// pure cache — under 10 MB, seconds to rebuild. os.TempDir honours TMPDIR, which
// the chart points at a size-limited emptyDir; the root filesystem is read-only,
// and an unbounded clone in the container layer is how a node hits
// DiskPressure.
func cveFeedDir() string {
	return filepath.Join(os.TempDir(), "hibou-cvelist")
}

// FeedHealth is the stored summary of the most recent sweep.
type FeedHealth struct {
	At              string                  `json:"at"`
	Revision        string                  `json:"revision"`
	Seen            int                     `json:"seen"`
	Stored          int                     `json:"stored"`
	Queued          int                     `json:"queued"`
	Revised         int                     `json:"revised"`
	Withdrawn       int                     `json:"withdrawn"`
	Failed          int                     `json:"failed"`
	QueuedIDs       []string                `json:"queued_ids"`
	Pending         int64                   `json:"pending"`
	Failures        []cvetriage.FeedFailure `json:"failures,omitempty"`
	IntervalSeconds int64                   `json:"interval_seconds,omitempty"`

	// Error is the reason the most recent attempt failed, empty when it
	// succeeded. The success fields above are left in place when it is set, so
	// the reader sees both "last worked at X" and "failing since Y" — a feed
	// that stopped a week ago is otherwise indistinguishable from one that is
	// quiet because nothing changed.
	Error string `json:"error,omitempty"`
	// FailingSince is when the current run of failures started, not when the
	// latest one happened: the question a reader has is how long this has been
	// broken.
	FailingSince string `json:"failing_since,omitempty"`
}

var (
	cveFeedSweepActive atomic.Bool
	// cveFeedSweepTimeout bounds one leader-lock hold; cveFeedDrainBudget stops
	// draining fresh backlog with headroom left to checkpoint health and hand
	// off to the next immediate pass rather than failing with DeadlineExceeded.
	cveFeedSweepTimeout = 45 * time.Minute
	cveFeedDrainBudget  = 40 * time.Minute
)

// runCVEFeedLoop sweeps the CVE feed on an interval.
//
// The cadence is a compromise the upstream sets for us: the CVE list commits
// roughly 2.8 times an hour, so polling much faster than that only costs
// requests. Fifteen minutes keeps a queue item's age honest without pretending
// to a freshness the source does not have.
func (s *Server) runCVEFeedLoop(ctx context.Context, sweeper *cvetriage.Sweeper, interval time.Duration) {
	if sweeper == nil || sweeper.Source == nil {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Minute
	}

	for {
		wait := interval
		if s.runCVEFeedSweep(ctx, sweeper) {
			wait = time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *Server) runCVEFeedSweep(ctx context.Context, sweeper *cvetriage.Sweeper) bool {
	ctx, cancel := context.WithTimeout(ctx, cveFeedSweepTimeout)
	defer cancel()
	// In-process guard: a sweep that outruns its own tick would fetch the same
	// revision twice and race on the cursor.
	if !cveFeedSweepActive.CompareAndSwap(false, true) {
		s.log.Warn().Msg("cve feed sweep already running; skipping overlap")
		return false
	}
	defer cveFeedSweepActive.Store(false)

	// Cross-replica guard. Unlike the advisory scan this is not only about
	// quota: every replica shares one git working copy per pod but one cursor
	// in the database, so concurrent sweeps would advance it past records a
	// different replica never stored.
	drain := false
	ran, err := store.WithLeaderLock(ctx, s.db, store.LockCVEFeedSweep, func(runCtx context.Context) error {
		drainDeadline := time.Now().Add(cveFeedDrainBudget)
		// Inside the lock so one replica seeds and the others find it done.
		// Fail closed on seed/backfill error: falling through into Sweep would
		// advance cve_feed_revision past an unseeded corpus and mark the index
		// ready over empty data on the next pass.
		if seedErr := s.seedCVECorpusIfEmpty(runCtx, sweeper); seedErr != nil {
			return seedErr
		}
		result, sweepErr := sweeper.Sweep(runCtx)
		if sweepErr != nil {
			return sweepErr
		}
		s.publishTriageQueued(runCtx, result.Queued, result.QueuedIDs)
		s.recordCVEFeedHealth(runCtx, result)

		// Drain any remaining fresh backlog inside the same lock without
		// repeating git fetch, Review, or live OSV divergence calls per batch.
		// Stop cleanly at the soft drain budget so a multi-pass catch-up hands
		// off after 1s instead of failing with context deadline exceeded.
		for result.FreshPending > 0 && time.Now().Before(drainDeadline) && runCtx.Err() == nil {
			drainCtx, drainCancel := context.WithDeadline(runCtx, drainDeadline)
			batch, drainErr := sweeper.DrainPending(drainCtx)
			drainCancel()
			if drainErr != nil {
				if errors.Is(drainErr, context.DeadlineExceeded) && runCtx.Err() == nil {
					s.publishTriageQueued(runCtx, batch.Queued, batch.QueuedIDs)
					mergeSweepBatch(&result, batch)
					if pending, fresh, countErr := sweeper.Store.PendingFeedRecords(runCtx); countErr == nil {
						result.Pending = pending
						result.FreshPending = fresh
					}
					s.recordCVEFeedHealth(runCtx, result)
					break
				}
				return drainErr
			}
			s.publishTriageQueued(runCtx, batch.Queued, batch.QueuedIDs)
			mergeSweepBatch(&result, batch)
			s.recordCVEFeedHealth(runCtx, result)
			if batch.Stored == 0 && batch.Failed == 0 {
				break
			}
		}
		drain = result.FreshPending > 0
		if !drain {
			// A decision the world has moved past is worth re-opening in the same
			// pass that noticed the movement: waiting for a separate schedule means
			// a stale mapping keeps producing findings in the meantime.
			if review, reviewErr := cvetriage.Review(runCtx, &cveReviewStore{queries: s.queries}); reviewErr != nil {
				s.log.Warn().Err(reviewErr).Msg("advisory review pass failed")
			} else if review.Reopened > 0 || review.Withdrawn > 0 {
				s.log.Info().Int("reopened", review.Reopened).Int("withdrawn", review.Withdrawn).
					Msg("advisory review re-opened decisions the record moved past")
			}
			// Same pass: a superseded mapping keeps producing findings until
			// somebody notices, and that is not a mechanism.
			if divergence, divergenceErr := cvetriage.CheckDivergence(runCtx,
				&cveDivergenceStore{queries: s.queries}, s.upstreamCoordinates()); divergenceErr != nil {
				s.log.Warn().Err(divergenceErr).Msg("coordinate divergence check failed")
			} else if divergence.Superseded > 0 || divergence.Diverged > 0 {
				s.log.Info().
					Int("superseded", divergence.Superseded).
					Int("diverged", divergence.Diverged).
					Int("failed", divergence.Failed).
					Msg("upstream coordinates moved against mappings authored here")
			}
		}
		// Quiet upstream polls and pending retry work are separate signals.
		s.log.Info().
			Str("revision", result.Revision).
			Int("seen", result.Seen).
			Int("stored", result.Stored).
			Int("queued", result.Queued).
			Int("revised", result.Revised).
			Int("withdrawn", result.Withdrawn).
			Int("failed", result.Failed).
			Int("package_errors", result.PackageErrors).
			Int64("pending", result.Pending).
			Msg("cve feed sweep complete")
		return nil
	})
	if err != nil {
		s.log.Error().Err(err).Msg("cve feed sweep failed")
		healthCtx, healthCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer healthCancel()
		s.recordCVEFeedFailure(healthCtx, err)
		return false
	}
	if !ran {
		s.log.Debug().Msg("another replica is sweeping the cve feed; skipping this tick")
	}
	return drain
}

func mergeSweepBatch(dst *cvetriage.SweepResult, batch cvetriage.SweepResult) {
	dst.Stored += batch.Stored
	dst.Matched += batch.Matched
	dst.Queued += batch.Queued
	dst.Revised += batch.Revised
	dst.Withdrawn += batch.Withdrawn
	dst.Applied += batch.Applied
	dst.Failed += batch.Failed
	dst.PackageErrors += batch.PackageErrors
	dst.Pending = batch.Pending
	dst.FreshPending = batch.FreshPending
	dst.QueuedIDs = append(dst.QueuedIDs, batch.QueuedIDs...)
	for _, f := range batch.Failures {
		if len(dst.Failures) < 10 {
			dst.Failures = append(dst.Failures, f)
		}
	}
}

func (s *Server) publishTriageQueued(ctx context.Context, queued int, queuedIDs []string) {
	// One digest per pass, not one message per record. A well-targeted
	// subscription still bursts when a vendor publishes a batch, and a
	// channel that fires per record gets muted — which is indistinguishable
	// from having no queue at all.
	if queued > 0 && s.bus != nil {
		s.bus.Publish(ctx, events.Event{
			Type: events.TriageQueued,
			Payload: map[string]any{
				"identifiers": queuedIDs,
				"severity":    "medium",
			},
			Timestamp: time.Now().UTC(),
		})
	}
}

func (s *Server) recordCVEFeedHealth(ctx context.Context, result cvetriage.SweepResult) {
	if s.queries == nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	var previousFailingSince string
	if result.Failed > 0 {
		if raw, err := s.queries.GetInstanceSettingValue(ctx, feedHealthKey); err == nil && len(raw) > 0 {
			var prior FeedHealth
			if json.Unmarshal(raw, &prior) == nil {
				previousFailingSince = prior.FailingSince
			}
		}
	}
	health := FeedHealth{
		At:              now,
		Revision:        result.Revision,
		Seen:            result.Seen,
		Stored:          result.Stored,
		Queued:          result.Queued,
		Revised:         result.Revised,
		Withdrawn:       result.Withdrawn,
		Failed:          result.Failed,
		QueuedIDs:       result.QueuedIDs,
		Pending:         result.Pending,
		Failures:        result.Failures,
		IntervalSeconds: int64(s.cfg.CVEFeed.Interval / time.Second),
	}
	if result.Failed > 0 {
		if len(result.Failures) > 0 {
			first := result.Failures[0]
			health.Error = fmt.Sprintf("%d CVE records retained for retry; %s: %s", result.Failed, first.CVEID, first.Error)
		} else {
			health.Error = fmt.Sprintf("%d CVE records retained for retry", result.Failed)
		}
		health.FailingSince = previousFailingSince
		if health.FailingSince == "" {
			health.FailingSince = now
		}
	}
	if encoded, marshalErr := json.Marshal(health); marshalErr == nil {
		if setErr := s.queries.SetInstanceSettingValue(ctx, feedHealthKey, encoded); setErr != nil {
			s.log.Warn().Err(setErr).Msg("failed to record feed health")
		}
	}
}

// seedCVECorpusIfEmpty imports the corpus on the feed's first run.
//
// Without it every watch preview answers zero, including for correct product
// names — which looks like an answer. The commit is resolved first and used for
// both the snapshot and the resume point, so the two cannot disagree, and both
// come from the configured remote so a mirror works like any other.
func (s *Server) seedCVECorpusIfEmpty(ctx context.Context, sweeper *cvetriage.Sweeper) error {
	// Seeding needs a git remote to resolve the commit to snapshot, so it is the
	// git source or nothing. In production that is the only source there is; the
	// Not transport dispatch: this keeps a test's fake source off the network.
	source, canResolveCommit := sweeper.Source.(*cvefeed.GitSource)
	if !canResolveCommit {
		return nil
	}
	// Either marker means seeding is settled; re-seeding costs 380,000 records.
	state := &cveSweepStore{queries: s.queries}
	revision, err := state.FeedRevision(ctx)
	if err != nil {
		return fmt.Errorf("read feed revision: %w", err)
	}
	seed, err := state.FeedSeed(ctx)
	if err != nil {
		return fmt.Errorf("read feed seed: %w", err)
	}
	ready, err := s.queries.CVEPackageIndexReady(ctx)
	if err != nil {
		return fmt.Errorf("read CVE package index state: %w", err)
	}
	needsPackages := false
	for _, name := range s.advisoryProviders {
		needsPackages = needsPackages || name == "cvelistv5"
	}
	if (revision != "" || seed.Commit != "") && (!needsPackages || ready) {
		return nil
	}

	s.log.Info().Msg("seeding CVE corpus; this runs once and takes about fifteen minutes")

	started := time.Now()
	result, err := cvetriage.Seed(ctx, source,
		&cveSeedStore{queries: s.queries, packagesOnly: revision != "" || seed.Commit != ""},
		func(progress cvetriage.SeedResult) {
			s.log.Debug().Int("stored", progress.Stored).Msg("corpus seed progress")
		})
	if err != nil {
		return fmt.Errorf("seed corpus: %w", err)
	}

	encoded, err := json.Marshal(cvetriage.FeedSeed{
		Commit:      result.Commit,
		CommittedAt: result.CommittedAt,
	})
	if err != nil {
		return err
	}
	if revision == "" && seed.Commit == "" {
		if err := s.queries.SetInstanceSettingValue(ctx, cvetriage.FeedSeedSettingKey, encoded); err != nil {
			return fmt.Errorf("record seed commit: %w", err)
		}
	}
	if err := s.queries.EnqueueCVEFeedChanges(ctx, result.FailedIDs, ""); err != nil {
		return fmt.Errorf("retain failed seed records: %w", err)
	}
	if err := s.queries.MarkCVEPackageIndexReady(ctx); err != nil {
		return fmt.Errorf("mark CVE package index ready: %w", err)
	}
	s.log.Info().
		Str("commit", result.Commit).
		Time("committed_at", result.CommittedAt).
		Int("seen", result.Seen).
		Int("stored", result.Stored).
		Int("failed", result.Failed).
		Int("package_errors", result.PackageErrors).
		Dur("took", time.Since(started)).
		Msg("CVE corpus seeded")
	return nil
}

// cveSeedStore is the seed's write path. It exposes nothing that can queue.
type cveSeedStore struct {
	queries      *store.Queries
	packagesOnly bool
}

func (c *cveSeedStore) SaveCVERecords(ctx context.Context, records []cvefeed.Projection) error {
	if c.packagesOnly {
		return c.queries.BackfillCVEPackageIndex(ctx, records)
	}
	return c.queries.SaveCVEFeedRecords(ctx, records)
}

// recordCVEFeedFailure makes a broken sweep visible where a working one is.
//
// Left to logs alone, a feed that has been failing since boot looks exactly like
// one with nothing to report.
func (s *Server) recordCVEFeedFailure(ctx context.Context, cause error) {
	if s.queries == nil {
		return
	}
	if err := s.queries.RecordCVEPackageFeedFailure(ctx, cause.Error()); err != nil {
		s.log.Warn().Err(err).Msg("failed to record CVE package feed failure")
	}
	var health FeedHealth
	if raw, readErr := s.queries.GetInstanceSettingValue(ctx, feedHealthKey); readErr == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &health)
	}
	if pending, _, pendingErr := s.queries.PendingCVEFeedRecords(ctx); pendingErr == nil {
		health.Pending = pending
	}
	health.Error = cause.Error()
	if health.FailingSince == "" {
		// First failure of a run only: the question is how long it has been
		// broken, not when it was last retried.
		health.FailingSince = time.Now().UTC().Format(time.RFC3339)
	}
	encoded, marshalErr := json.Marshal(health)
	if marshalErr != nil {
		return
	}
	if setErr := s.queries.SetInstanceSettingValue(ctx, feedHealthKey, encoded); setErr != nil {
		s.log.Warn().Err(setErr).Msg("failed to record feed failure")
	}
}

// cveSweepStore adapts the store to the sweeper's needs.
type cveSweepStore struct {
	queries  *store.Queries
	ingester cvetriage.Ingester
	// autoApplyActor stands in for the person whose decision is being reused.
	// A synthetic id keeps Decision.Validate honest without pretending a human
	// was present for this particular advisory.
	autoApplyActor uuid.UUID
}

func (c *cveSweepStore) SaveCVERecord(ctx context.Context, record cvefeed.Projection) error {
	return c.queries.SaveCVEFeedRecords(ctx, []cvefeed.Projection{record})
}

func (c *cveSweepStore) SaveCVERecords(ctx context.Context, records []cvefeed.Projection) error {
	return c.queries.SaveCVEFeedRecords(ctx, records)
}

func (c *cveSweepStore) GetCVERecord(ctx context.Context, cveID string) (dbgen.CveRecord, error) {
	return c.queries.GetCVERecord(ctx, cveID)
}

// GetCVEAffected returns the stored affected products for a record.
func (c *cveSweepStore) GetCVEAffected(ctx context.Context, cveID string) ([]cvefeed.AffectedProduct, error) {
	rows, err := c.queries.ListCVEAffected(ctx, cveID)
	if err != nil {
		return nil, err
	}
	byProduct := map[string]int{}
	products := []cvefeed.AffectedProduct{}
	for _, row := range rows {
		index, seen := byProduct[row.ProductKey]
		if !seen {
			products = append(products, cvefeed.AffectedProduct{
				Vendor: row.Vendor, Product: row.Product,
				VendorKey: row.VendorKey, ProductKey: row.ProductKey,
			})
			index = len(products) - 1
			byProduct[row.ProductKey] = index
		}
		products[index].Ranges = append(products[index].Ranges, cvefeed.VersionRange{
			Introduced:   row.Introduced,
			Fixed:        row.Fixed,
			LastAffected: row.LastAffected,
		})
	}
	return products, nil
}

func (c *cveSweepStore) MatchSubscriptions(ctx context.Context, productKeys, vendorKeys []string) ([]dbgen.CveSubscription, error) {
	return c.queries.MatchSubscriptions(ctx, productKeys, vendorKeys)
}

func (c *cveSweepStore) QueueTriageItem(ctx context.Context, subscriptionID [16]byte, cveID string) error {
	return c.queries.QueueTriageItem(ctx, uuid.UUID(subscriptionID), cveID)
}

func (c *cveSweepStore) TouchSubscriptionMatched(ctx context.Context, subscriptionID [16]byte) error {
	return c.queries.TouchSubscriptionMatched(ctx, uuid.UUID(subscriptionID))
}

func (c *cveSweepStore) RecordAdvisoryEvent(ctx context.Context, event store.AdvisoryEvent) error {
	return c.queries.RecordAdvisoryEvent(ctx, event)
}

// FeedRevision reads the sweeper's cursor. A missing key means "never swept",
// which the sweeper treats as anchor-without-reporting rather than as a reason
// to queue the entire corpus.
// AutoApply returns a product's stored packages when its owner opted it in.
func (c *cveSweepStore) AutoApply(ctx context.Context, subscriptionID [16]byte) ([]cvetriage.Package, error) {
	mapping, err := c.queries.GetAutoApplyMapping(ctx, uuid.UUID(subscriptionID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	packages := []cvetriage.Package{}
	if err := json.Unmarshal(mapping.Packages, &packages); err != nil {
		// A stored mapping we cannot read is not a reason to fail the sweep,
		// and it must not silently apply either — fall through to the queue so
		// a person sees it.
		return nil, nil
	}
	return packages, nil
}

// ApplyMapping authors advisory data from a stored decision, attributed to
// whoever made that decision rather than to the sweep.
func (c *cveSweepStore) ApplyMapping(ctx context.Context, record cvefeed.Projection, packages []cvetriage.Package) error {
	if c.ingester == nil {
		return nil
	}
	_, err := cvetriage.Apply(ctx, c.ingester, cvetriage.Decision{
		CVEID:    record.ID,
		Packages: packages,
		ActorID:  c.autoApplyActor,
	}, record)
	return err
}

func (c *cveSweepStore) FeedRevision(ctx context.Context) (string, error) {
	raw, err := c.queries.GetInstanceSettingValue(ctx, feedRevisionKey)
	if err != nil || len(raw) == 0 {
		return "", err
	}
	var revision string
	if err := json.Unmarshal(raw, &revision); err != nil {
		// A corrupt cursor must not wedge ingestion: re-anchoring costs one
		// quiet pass, whereas returning an error here stalls the loop for ever.
		return "", nil
	}
	return revision, nil
}

// FeedSeed returns the commit the corpus was seeded from, and its date.
func (c *cveSweepStore) FeedSeed(ctx context.Context) (cvetriage.FeedSeed, error) {
	raw, err := c.queries.GetInstanceSettingValue(ctx, cvetriage.FeedSeedSettingKey)
	if err != nil || len(raw) == 0 {
		return cvetriage.FeedSeed{}, err
	}
	var seed cvetriage.FeedSeed
	if err := json.Unmarshal(raw, &seed); err != nil {
		// An unreadable record is one worth replacing, not one worth failing on.
		return cvetriage.FeedSeed{}, nil
	}
	return seed, nil
}

func (c *cveSweepStore) FeedRevisionAt(ctx context.Context) (time.Time, error) {
	status, err := c.queries.CVEPackageFeedStatus(ctx)
	if err != nil || !status.SyncedAt.Valid {
		return time.Time{}, err
	}
	return status.SyncedAt.Time, nil
}

func (c *cveSweepStore) EnqueueFeedChanges(ctx context.Context, ids []string, revision string) error {
	return c.queries.EnqueueCVEFeedChanges(ctx, ids, revision)
}

func (c *cveSweepStore) ListPendingFeedRecords(ctx context.Context, limit int32) ([]string, error) {
	return c.queries.ListPendingCVEFeedRecords(ctx, limit)
}

func (c *cveSweepStore) CompleteFeedRecord(ctx context.Context, id string) error {
	return c.queries.CompleteCVEFeedRecord(ctx, id)
}

func (c *cveSweepStore) CompleteFeedRecords(ctx context.Context, ids []string) error {
	return c.queries.CompleteCVEFeedRecords(ctx, ids)
}

func (c *cveSweepStore) FailFeedRecord(ctx context.Context, id, message string) error {
	return c.queries.FailCVEFeedRecord(ctx, id, message)
}

func (c *cveSweepStore) PendingFeedRecords(ctx context.Context) (int64, int64, error) {
	return c.queries.PendingCVEFeedRecords(ctx)
}

// cveDivergenceStore adapts the store to the divergence pass.
type cveDivergenceStore struct {
	queries *store.Queries
}

func (c *cveDivergenceStore) ListMappedCVEsForDivergenceCheck(ctx context.Context, limit int32) ([]dbgen.ListMappedCVEsForDivergenceCheckRow, error) {
	return c.queries.ListMappedCVEsForDivergenceCheck(ctx, limit)
}

func (c *cveDivergenceStore) RecordAdvisoryEvent(ctx context.Context, event store.AdvisoryEvent) error {
	return c.queries.RecordAdvisoryEvent(ctx, event)
}

// osvCoordinates asks OSV a narrower question than the scanner does: not "what
// affects this package" but "what packages does upstream name for this
// advisory".
type osvCoordinates struct {
	provider *osv.Provider
}

func (o *osvCoordinates) PackagesFor(ctx context.Context, cveID string) ([]cvetriage.Package, error) {
	coordinates, err := o.provider.PackagesForVuln(ctx, cveID)
	if err != nil {
		return nil, err
	}
	packages := make([]cvetriage.Package, 0, len(coordinates))
	for _, coordinate := range coordinates {
		packages = append(packages, cvetriage.Package{
			Ecosystem: coordinate.Ecosystem,
			Name:      coordinate.Name,
		})
	}
	return packages, nil
}

// upstreamCoordinates returns the database to compare authored mappings against.
//
// Built from the OSV URL, not the configured scan providers: coupling them would
// silently disable divergence on an instance that scans with Trivy alone.
func (s *Server) upstreamCoordinates() cvetriage.UpstreamCoordinates {
	return &osvCoordinates{provider: osv.New(s.cfg.OSVURL, s.log)}
}

// cveReviewStore adapts the store to the review pass.
type cveReviewStore struct {
	queries *store.Queries
}

func (c *cveReviewStore) ListTriageItemsNeedingReview(ctx context.Context) ([]dbgen.ListTriageItemsNeedingReviewRow, error) {
	return c.queries.ListTriageItemsNeedingReview(ctx)
}

func (c *cveReviewStore) ListWithdrawnMappedCVEs(ctx context.Context) ([]string, error) {
	return c.queries.ListWithdrawnMappedCVEs(ctx)
}

func (c *cveReviewStore) ReopenTriageItem(ctx context.Context, id [16]byte) error {
	return c.queries.ReopenTriageItem(ctx, uuid.UUID(id))
}

func (c *cveReviewStore) RecordAdvisoryEvent(ctx context.Context, event store.AdvisoryEvent) error {
	return c.queries.RecordAdvisoryEvent(ctx, event)
}

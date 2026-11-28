package cvetriage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/cvefeed"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// SweepResult reports new changes, pending work and failures separately.
// A pass without upstream changes can still drain a previously queued backlog.
type SweepResult struct {
	Revision      string
	Seen          int
	Stored        int
	Matched       int
	Queued        int
	Withdrawn     int
	Revised       int
	Applied       int
	Failed        int
	Pending       int64
	FreshPending  int64
	Failures      []FeedFailure
	PackageErrors int
	// QueuedIDs are the advisories this pass put in front of a person. Carried
	// so a notification can name them rather than only counting them.
	QueuedIDs []string
}

type FeedFailure struct {
	CVEID string `json:"cve_id"`
	Error string `json:"error"`
}

const feedWorkBatchSize = 1000

// SweepStore is the persistence the sweeper needs.
type SweepStore interface {
	SaveCVERecord(ctx context.Context, record cvefeed.Projection) error
	GetCVERecord(ctx context.Context, cveID string) (dbgen.CveRecord, error)
	// GetCVEAffected returns what we last stored for a record, so a revision can
	// say WHAT moved rather than only that something did.
	GetCVEAffected(ctx context.Context, cveID string) ([]cvefeed.AffectedProduct, error)
	MatchSubscriptions(ctx context.Context, productKeys, vendorKeys []string) ([]dbgen.CveSubscription, error)
	QueueTriageItem(ctx context.Context, subscriptionID [16]byte, cveID string) error
	TouchSubscriptionMatched(ctx context.Context, subscriptionID [16]byte) error
	RecordAdvisoryEvent(ctx context.Context, event store.AdvisoryEvent) error
	// AutoApply returns a subscription's stored packages when its owner has
	// opted that product into applying without a person, and nil otherwise.
	AutoApply(ctx context.Context, subscriptionID [16]byte) ([]Package, error)
	// ApplyMapping authors advisory data from a stored mapping.
	ApplyMapping(ctx context.Context, record cvefeed.Projection, packages []Package) error
	FeedRevision(ctx context.Context) (string, error)
	EnqueueFeedChanges(ctx context.Context, ids []string, revision string) error
	ListPendingFeedRecords(ctx context.Context, limit int32) ([]string, error)
	CompleteFeedRecord(ctx context.Context, id string) error
	FailFeedRecord(ctx context.Context, id, message string) error
	PendingFeedRecords(ctx context.Context) (pending, fresh int64, err error)
	// FeedSeed is the commit the corpus was seeded from, zero when no seed has
	// run. Used only to resume a first sweep exactly — see
	// cvefeed.GitSource.SeedCommit.
	FeedSeed(ctx context.Context) (FeedSeed, error)
}

// FeedSeedSettingKey stores the commit the corpus was seeded from, and when that
// commit was made.
//
// The sweeper's first run starts from the current head without reporting, so a
// fresh install does not queue the whole corpus. Right on its own, wrong next to
// a seed: the seed is a snapshot of one commit, so everything between it and the
// first sweep would be in neither. This lets the first sweep resume from exactly
// where the seed stopped.
//
// Written by the corpus seed on first run, read by the sweep loop.
const FeedSeedSettingKey = "cve_feed_seed"

// FeedSeed is what that setting holds.
type FeedSeed struct {
	// Commit the corpus was snapshotted at, and where the first sweep resumes.
	Commit string `json:"commit"`
	// CommittedAt is when that commit was made upstream. It answers "how current
	// is this corpus", which the time the seed ran does not: a seed that finished
	// an hour ago from a week-old commit is a week behind.
	CommittedAt time.Time `json:"committed_at,omitempty"`
}

// Sweeper pulls changed records from the feed and turns them into queue items
// and timeline entries.
//
// Product watches retain their decision workflow. Explicit package coordinates
// are indexed for the separate advisory provider; the sweeper creates no finding.
type Sweeper struct {
	Source cvefeed.Source
	Store  SweepStore
	Log    zerolog.Logger
}

// Sweep runs one pass.
//
// The cursor and changed-record queue are checkpointed atomically. Processing
// then removes successful records individually, so one bad record or a restart
// cannot force the entire catch-up backlog to be replayed.
func (s *Sweeper) Sweep(ctx context.Context) (SweepResult, error) {
	result := SweepResult{}

	previous, err := s.Store.FeedRevision(ctx)
	if err != nil {
		return result, fmt.Errorf("read feed revision: %w", err)
	}
	if source, ok := s.Source.(*cvefeed.GitSource); ok {
		source.Revision = previous
		seed, seedErr := s.Store.FeedSeed(ctx)
		if seedErr != nil {
			return result, fmt.Errorf("read feed seed: %w", seedErr)
		}
		source.SeedCommittedAt = seed.CommittedAt
		if previous == "" {
			// No cursor yet. If an import has run, resume from the release it
			// left the data current to rather than from now, or the window
			// between the two is lost.
			source.SeedCommit = seed.Commit
		} else if timed, ok := s.Store.(interface {
			FeedRevisionAt(context.Context) (time.Time, error)
		}); ok {
			if revAt, revErr := timed.FeedRevisionAt(ctx); revErr == nil {
				source.RevisionAt = revAt
			}
		}
	}

	ids, revision, err := s.Source.Changed(ctx)
	if err != nil {
		return result, fmt.Errorf("read feed changes: %w", err)
	}
	result.Revision = revision
	result.Seen = len(ids)

	if err := s.Store.EnqueueFeedChanges(ctx, ids, revision); err != nil {
		return result, fmt.Errorf("checkpoint feed changes: %w", err)
	}
	if err := s.drainBatch(ctx, &result); err != nil {
		return result, err
	}
	return result, nil
}

// DrainPending processes the next bounded batch of already-queued feed records
// without re-fetching from upstream.
func (s *Sweeper) DrainPending(ctx context.Context) (SweepResult, error) {
	result := SweepResult{}
	if revision, err := s.Store.FeedRevision(ctx); err == nil {
		result.Revision = revision
	}
	if err := s.drainBatch(ctx, &result); err != nil {
		return result, err
	}
	return result, nil
}

func (s *Sweeper) drainBatch(ctx context.Context, result *SweepResult) error {
	pending, err := s.Store.ListPendingFeedRecords(ctx, feedWorkBatchSize)
	if err != nil {
		return fmt.Errorf("read pending feed records: %w", err)
	}
	for _, cveID := range pending {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		recordCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err := s.handle(recordCtx, cveID, result)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Records over MaxRecordBytes cannot succeed until revised upstream;
			// drop them from the retry queue instead of re-downloading 20+ MB
			// on every sweep forever. A future upstream edit re-enqueues them.
			if errors.Is(err, cvefeed.ErrTooLarge) {
				s.Log.Warn().Err(err).Str("cve_id", cveID).Msg("skipping oversized CVE record until revised upstream")
				if completeErr := s.Store.CompleteFeedRecord(ctx, cveID); completeErr != nil {
					return fmt.Errorf("drop oversized feed record: %w", completeErr)
				}
				continue
			}
			result.Failed++
			if len(result.Failures) < 10 {
				result.Failures = append(result.Failures, FeedFailure{CVEID: cveID, Error: err.Error()})
			}
			s.Log.Warn().Err(err).Str("cve_id", cveID).Msg("retaining failed CVE record for retry")
			if err := s.Store.FailFeedRecord(ctx, cveID, err.Error()); err != nil {
				return fmt.Errorf("record feed retry failure: %w", err)
			}
			continue
		}
		if err := s.Store.CompleteFeedRecord(ctx, cveID); err != nil {
			return fmt.Errorf("complete feed record: %w", err)
		}
	}

	result.Pending, result.FreshPending, err = s.Store.PendingFeedRecords(ctx)
	if err != nil {
		return fmt.Errorf("count pending feed records: %w", err)
	}
	return nil
}

func (s *Sweeper) handle(ctx context.Context, cveID string, result *SweepResult) error {
	readCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	raw, err := s.Source.Record(readCtx, cveID)
	cancel()
	if err != nil {
		return err
	}
	record, err := cvefeed.Decode(raw)
	if err != nil {
		return err
	}
	if record.ID != cveID {
		return fmt.Errorf("CVE record %s contains different id %s", cveID, record.ID)
	}
	for _, problem := range record.PackageErrors {
		s.Log.Warn().Str("cve_id", record.ID).Str("error", problem).Msg("CVE package coordinate could not be indexed")
	}
	result.PackageErrors += len(record.PackageErrors)

	// What did we know before? Absence is not an error — most records are new.
	previous, previousErr := s.Store.GetCVERecord(ctx, record.ID)
	hadRecord := previousErr == nil

	var priorAffected []cvefeed.AffectedProduct
	if hadRecord {
		// Read before the write overwrites it. Best-effort: losing the diff
		// costs detail on one timeline entry, not the sweep.
		priorAffected, _ = s.Store.GetCVEAffected(ctx, record.ID)
	}

	if err := s.Store.SaveCVERecord(ctx, record); err != nil {
		return err
	}
	result.Stored++

	switch {
	case hadRecord && previous.State != cvefeed.StateRejected && record.Withdrawn():
		// The transition with teeth: findings derived from this must retire.
		result.Withdrawn++
		s.emit(ctx, record, store.EventWithdrawn)
	case hadRecord && recordRevised(previous, record):
		result.Revised++
		// A revision that does not say what changed is not actionable: a
		// corrected typo and a bound that now covers versions somebody runs
		// look identical without the diff.
		s.emitRevision(ctx, record, priorAffected)
	case !hadRecord:
		s.emit(ctx, record, store.EventPublished)
	}

	// A withdrawn record is not queued for triage: there is nothing to decide.
	if record.Withdrawn() {
		return nil
	}

	productKeys, vendorKeys := recordKeys(record)
	if len(productKeys) == 0 {
		return nil
	}
	subscriptions, err := s.Store.MatchSubscriptions(ctx, productKeys, vendorKeys)
	if err != nil {
		return err
	}
	for _, subscription := range subscriptions {
		result.Matched++
		if err := s.Store.TouchSubscriptionMatched(ctx, subscription.ID); err != nil {
			return err
		}

		// A product whose owner has opted in skips the queue: the identity
		// question was already answered for this product, and asking it again
		// per CVE is the cost this whole feature exists to avoid paying twice.
		// Everything else still waits for a person.
		packages, err := s.Store.AutoApply(ctx, subscription.ID)
		if err != nil {
			return err
		}
		if len(packages) > 0 {
			if err := s.Store.ApplyMapping(ctx, record, packages); err != nil {
				return err
			}
			result.Applied++
			s.emit(ctx, record, store.EventAuthored)
			continue
		}

		if err := s.Store.QueueTriageItem(ctx, subscription.ID, record.ID); err != nil {
			return err
		}
		result.Queued++
	}
	if len(subscriptions) > 0 {
		result.QueuedIDs = append(result.QueuedIDs, record.ID)
	}
	return nil
}

func (s *Sweeper) emit(ctx context.Context, record cvefeed.Projection, kind store.AdvisoryEventKind) {
	occurredAt := record.Updated
	if occurredAt.IsZero() {
		occurredAt = record.Published
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	event := store.AdvisoryEvent{
		CVEID:      record.ID,
		Kind:       kind,
		OccurredAt: occurredAt,
	}
	if err := s.Store.RecordAdvisoryEvent(ctx, event); err != nil {
		// The timeline is a narrative, not a ledger the pass depends on. Losing
		// one entry is worth a log line, not a failed sweep.
		s.Log.Warn().Err(err).Str("cve_id", record.ID).Str("kind", string(kind)).
			Msg("failed to record advisory event")
	}
}

// recordRevised reports whether the CNA moved the record since we stored it.
func recordRevised(previous dbgen.CveRecord, record cvefeed.Projection) bool {
	if !previous.RecordUpdatedAt.Valid || record.Updated.IsZero() {
		return false
	}
	return record.Updated.After(previous.RecordUpdatedAt.Time)
}

// recordKeys collects the normalized names a record could be watched under.
func recordKeys(record cvefeed.Projection) (productKeys, vendorKeys []string) {
	productSeen, vendorSeen := map[string]struct{}{}, map[string]struct{}{}
	for _, product := range record.Affected {
		if _, ok := productSeen[product.ProductKey]; !ok && product.ProductKey != "" {
			productSeen[product.ProductKey] = struct{}{}
			productKeys = append(productKeys, product.ProductKey)
		}
		if _, ok := vendorSeen[product.VendorKey]; !ok && product.VendorKey != "" {
			vendorSeen[product.VendorKey] = struct{}{}
			vendorKeys = append(vendorKeys, product.VendorKey)
		}
	}
	return productKeys, vendorKeys
}

// ErrNoSource is returned when a sweeper is started without a feed.
var ErrNoSource = errors.New("cvetriage: sweeper has no source")

// emitRevision records a CNA revision along with the ranges that moved.
func (s *Sweeper) emitRevision(ctx context.Context, record cvefeed.Projection, prior []cvefeed.AffectedProduct) {
	deltas := DiffRanges(cvefeed.Projection{ID: record.ID, Affected: prior}, record)
	detail := json.RawMessage(`{}`)
	if len(deltas) > 0 {
		if encoded, err := json.Marshal(map[string]any{"ranges": deltas}); err == nil {
			detail = encoded
		}
	}
	occurredAt := record.Updated
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	if err := s.Store.RecordAdvisoryEvent(ctx, store.AdvisoryEvent{
		CVEID:      record.ID,
		Kind:       store.EventCNARevised,
		OccurredAt: occurredAt,
		Detail:     detail,
	}); err != nil {
		s.Log.Warn().Err(err).Str("cve_id", record.ID).Msg("failed to record a revision event")
	}
}

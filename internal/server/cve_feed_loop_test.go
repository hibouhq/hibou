package server

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/cvefeed"
	"github.com/hibouhq/hibou/internal/cvetriage"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type slowDrainSource struct {
	ids        []string
	delay      time.Duration
	delayAfter int
	reads      int
	records    map[string][]byte
}

func (s *slowDrainSource) Changed(context.Context) ([]string, string, error) {
	ids := s.ids
	s.ids = nil
	return ids, "rev-budget", nil
}

func (s *slowDrainSource) Record(ctx context.Context, cveID string) ([]byte, error) {
	s.reads++
	if s.delay > 0 && s.reads > s.delayAfter {
		timer := time.NewTimer(s.delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return s.records[cveID], nil
}

type memSweepStore struct {
	revision string
	pending  map[string]int
	saved    int
}

func (m *memSweepStore) SaveCVERecord(context.Context, cvefeed.Projection) error {
	m.saved++
	return nil
}
func (m *memSweepStore) GetCVERecord(context.Context, string) (dbgen.CveRecord, error) {
	return dbgen.CveRecord{}, sql.ErrNoRows
}
func (m *memSweepStore) GetCVEAffected(context.Context, string) ([]cvefeed.AffectedProduct, error) {
	return nil, nil
}
func (m *memSweepStore) MatchSubscriptions(context.Context, []string, []string) ([]dbgen.CveSubscription, error) {
	return nil, nil
}
func (m *memSweepStore) QueueTriageItem(context.Context, [16]byte, string) error { return nil }
func (m *memSweepStore) TouchSubscriptionMatched(context.Context, [16]byte) error {
	return nil
}
func (m *memSweepStore) RecordAdvisoryEvent(context.Context, store.AdvisoryEvent) error { return nil }
func (m *memSweepStore) AutoApply(context.Context, [16]byte) ([]cvetriage.Package, error) {
	return nil, nil
}
func (m *memSweepStore) ApplyMapping(context.Context, cvefeed.Projection, []cvetriage.Package) error {
	return nil
}
func (m *memSweepStore) FeedRevision(context.Context) (string, error) { return m.revision, nil }
func (m *memSweepStore) FeedSeed(context.Context) (cvetriage.FeedSeed, error) {
	return cvetriage.FeedSeed{}, nil
}
func (m *memSweepStore) EnqueueFeedChanges(_ context.Context, ids []string, revision string) error {
	for _, id := range ids {
		m.pending[id] = 0
	}
	if revision != "" {
		m.revision = revision
	}
	return nil
}
func (m *memSweepStore) ListPendingFeedRecords(_ context.Context, limit int32) ([]string, error) {
	ids := make([]string, 0, len(m.pending))
	for id := range m.pending {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids[:min(len(ids), int(limit))], nil
}
func (m *memSweepStore) CompleteFeedRecord(_ context.Context, id string) error {
	delete(m.pending, id)
	return nil
}
func (m *memSweepStore) FailFeedRecord(_ context.Context, id, _ string) error {
	m.pending[id]++
	return nil
}
func (m *memSweepStore) PendingFeedRecords(context.Context) (int64, int64, error) {
	n := int64(len(m.pending))
	return n, n, nil
}

func TestRunCVEFeedSweepHandsOffCleanlyAtSoftDrainBudget(t *testing.T) {
	origTimeout, origBudget := cveFeedSweepTimeout, cveFeedDrainBudget
	cveFeedSweepTimeout = 5 * time.Second
	cveFeedDrainBudget = 40 * time.Millisecond
	t.Cleanup(func() {
		cveFeedSweepTimeout = origTimeout
		cveFeedDrainBudget = origBudget
	})

	// Queue > 1 batch (250 + 60 = 310 records). The first batch finishes quickly;
	// the second DrainPending batch hits the 40ms soft drain budget while the
	// outer 5s sweep context is still valid and must hand off (return true)
	// instead of recording a context deadline exceeded failure.
	const total = 310
	src := &slowDrainSource{
		ids:     make([]string, 0, total),
		records: make(map[string][]byte, total),
	}
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("CVE-2099-%05d", 10000+i)
		src.ids = append(src.ids, id)
		src.records[id] = []byte(`{"cveMetadata":{"cveId":"` + id + `","state":"PUBLISHED"}}`)
	}
	// First 250 records (Sweep's initial batch) complete immediately; subsequent
	// records in DrainPending take 5ms each so DrainPending hits the 40ms soft
	// drain budget mid-batch while the outer 5s sweep context is still valid.
	src.delayAfter = 250
	src.delay = 5 * time.Millisecond

	st := &memSweepStore{pending: make(map[string]int)}
	sweeper := &cvetriage.Sweeper{Source: src, Store: st, Log: zerolog.Nop()}
	srv := &Server{log: zerolog.Nop()}

	if more := srv.runCVEFeedSweep(context.Background(), sweeper); !more {
		t.Fatalf("expected runCVEFeedSweep to request immediate continuation (true) at soft drain budget; saved=%d remaining=%d", st.saved, len(st.pending))
	}
	if st.saved <= 250 || len(st.pending) == 0 {
		t.Fatalf("expected DrainPending to store partial progress before handing off: saved=%d remaining=%d", st.saved, len(st.pending))
	}
}

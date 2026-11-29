package server

import (
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Priority first; within a priority the snapshot scanned longest ago, a
// never-scanned one before all. A pass cut short by its time limit then
// resumes with what it did not reach instead of repeating its beginning.
func TestAdvisoryScanOrderPutsLeastRecentlyScannedFirst(t *testing.T) {
	now := time.Now()
	id := func(n byte) uuid.UUID { return uuid.UUID{15: n} }
	type candidate struct {
		id       uuid.UUID
		priority int
	}
	candidates := []candidate{
		{id(1), advisoryPriorityOtherRef},      // scanned a minute ago
		{id(2), advisoryPriorityOtherRef},      // never scanned
		{id(3), advisoryPriorityOtherRef},      // scanned yesterday
		{id(4), advisoryPriorityDefaultBranch}, // scanned a minute ago, but default branch
		{id(5), advisoryPriorityOtherRef},      // never scanned
	}
	last := map[uuid.UUID]time.Time{
		id(1): now.Add(-time.Minute),
		id(3): now.Add(-24 * time.Hour),
		id(4): now.Add(-time.Minute),
	}
	sort.Slice(candidates, func(i, j int) bool {
		return advisoryScanBefore(candidates[i].priority, candidates[j].priority, candidates[i].id, candidates[j].id, last)
	})
	want := []uuid.UUID{id(4), id(2), id(5), id(3), id(1)}
	for i, c := range candidates {
		if c.id != want[i] {
			t.Fatalf("position %d: got %s, want %s (full order %v)", i, c.id, want[i], candidates)
		}
	}

	// Without scan times the order is priority then id, as before.
	sort.Slice(candidates, func(i, j int) bool {
		return advisoryScanBefore(candidates[i].priority, candidates[j].priority, candidates[i].id, candidates[j].id, nil)
	})
	want = []uuid.UUID{id(4), id(1), id(2), id(3), id(5)}
	for i, c := range candidates {
		if c.id != want[i] {
			t.Fatalf("fallback position %d: got %s, want %s", i, c.id, want[i])
		}
	}
}

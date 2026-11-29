package server

import (
	"testing"

	"github.com/google/uuid"
)

func TestIncidentSweepQueueCoalescesRequestsPerRepository(t *testing.T) {
	var queue incidentSweepQueue
	repo, other := uuid.New(), uuid.New()

	if !queue.begin(repo) {
		t.Fatal("first request must start a sweep")
	}
	// Requests while the sweep runs start nothing, however many arrive.
	for range 50 {
		if queue.begin(repo) {
			t.Fatal("a request during a running sweep must not start another")
		}
	}
	// Another repository is independent.
	if !queue.begin(other) {
		t.Fatal("another repository must start its own sweep")
	}
	if queue.finish(other) {
		t.Fatal("nothing was asked for the other repository meanwhile")
	}

	// The fifty requests are served by exactly one more sweep.
	if !queue.finish(repo) {
		t.Fatal("requests received during the sweep must trigger one more")
	}
	if queue.finish(repo) {
		t.Fatal("one follow-up sweep serves every request received meanwhile")
	}

	// Idle again: the next request starts a sweep, and nothing is retained.
	if len(queue.again) != 0 {
		t.Fatalf("idle queue retains %d repositories", len(queue.again))
	}
	if !queue.begin(repo) {
		t.Fatal("a request after the sweeps finished must start a new one")
	}
}

func TestIncidentSweepQueueRequestDuringFollowUpIsNotLost(t *testing.T) {
	var queue incidentSweepQueue
	repo := uuid.New()

	queue.begin(repo)
	queue.begin(repo) // asked during the first sweep
	if !queue.finish(repo) {
		t.Fatal("want a follow-up sweep")
	}
	queue.begin(repo) // asked during the follow-up
	if !queue.finish(repo) {
		t.Fatal("a request during the follow-up must trigger a third sweep")
	}
	if queue.finish(repo) {
		t.Fatal("no request arrived during the third sweep")
	}
}

func TestIncidentSweepQueueDropClearsPendingMark(t *testing.T) {
	var queue incidentSweepQueue
	repo := uuid.New()

	queue.begin(repo)
	queue.begin(repo) // marks again=true
	queue.drop(repo)
	if len(queue.again) != 0 {
		t.Fatalf("drop must clear repository, got %d entries", len(queue.again))
	}
	if !queue.begin(repo) {
		t.Fatal("after drop, a new request must start a sweep")
	}
}

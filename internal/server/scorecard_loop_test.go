package server

import (
	"reflect"
	"testing"
	"time"
)

func TestScorecardBatchRotatesAfterCursor(t *testing.T) {
	due := []string{"github.com/c/d", "github.com/a/b", "github.com/e/f", "github.com/g/h"}

	got := scorecardBatch(due, "github.com/c/d", 2)
	want := []string{"github.com/e/f", "github.com/g/h"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scorecardBatch() = %v, want %v", got, want)
	}

	got = scorecardBatch(due, "github.com/g/h", 2)
	want = []string{"github.com/a/b", "github.com/c/d"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scorecardBatch() after wrap = %v, want %v", got, want)
	}
}

func TestScorecardNextFetchAtSpreadsRefreshesAcrossTwoDays(t *testing.T) {
	now := time.Date(2026, time.December, 5, 0, 0, 0, 0, time.UTC)

	for _, key := range []string{"github.com/a/b", "github.com/c/d", "github.com/e/f"} {
		next := scorecardNextFetchAt(key, now)
		if next.Before(now.Add(6*24*time.Hour)) || next.After(now.Add(8*24*time.Hour)) {
			t.Errorf("scorecardNextFetchAt(%q) = %s, want 6-8 days after %s", key, next, now)
		}
	}
}

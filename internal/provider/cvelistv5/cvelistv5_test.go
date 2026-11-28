package cvelistv5

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/provider"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type fakeIndex struct {
	ready     bool
	rows      []dbgen.ListCVEPackageAdvisoriesRow
	err       error
	syncedAt  time.Time
	pending   int64
	feedError string
}

func (f fakeIndex) CVEPackageFeedStatus(context.Context) (dbgen.CVEPackageFeedStatusRow, error) {
	synced := f.syncedAt
	if synced.IsZero() {
		synced = time.Now()
	}
	return dbgen.CVEPackageFeedStatusRow{
		Ready: f.ready, SyncedAt: sql.NullTime{Time: synced, Valid: true}, Pending: f.pending, LastError: f.feedError,
	}, f.err
}
func (f fakeIndex) ListCVEPackageAdvisories(context.Context, []string, []string) ([]dbgen.ListCVEPackageAdvisoriesRow, error) {
	return f.rows, f.err
}

func TestIncompleteOrUnsupportedIndexDoesNotReportClean(t *testing.T) {
	for _, test := range []struct {
		name  string
		index fakeIndex
	}{
		{"not imported", fakeIndex{}},
		{"database unavailable", fakeIndex{ready: true, err: errors.New("database unavailable")}},
		{"stale mirror", fakeIndex{ready: true, syncedAt: time.Now().Add(-2 * time.Hour)}},
		{"failed synchronization", fakeIndex{ready: true, feedError: "git fetch failed"}},
		{"catch-up backlog", fakeIndex{ready: true, pending: 1000}},
		{"unsupported applicability", fakeIndex{ready: true, rows: []dbgen.ListCVEPackageAdvisoriesRow{{
			CveID: "CVE-2026-120474", State: "PUBLISHED", Ecosystem: "npm", PackageName: "undici", Error: "unsupported versionType custom",
		}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.index).QueryPackages(context.Background(), []provider.PackageQuery{{Ecosystem: "npm", Name: "undici"}}); err == nil {
				t.Fatal("incomplete or ambiguous package data reported a successful empty answer")
			}
		})
	}
}

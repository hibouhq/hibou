package cvelistv5

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/provider"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type fakeIndex struct {
	ready         bool
	unsetSyncedAt bool
	rows          []dbgen.ListCVEPackageAdvisoriesRow
	err           error
	syncedAt      time.Time
	pending       int64
	feedError     string
	queriedEco    []string
	queriedPkg    []string
}

func (f *fakeIndex) CVEPackageFeedStatus(context.Context) (dbgen.CVEPackageFeedStatusRow, error) {
	synced := sql.NullTime{Time: f.syncedAt, Valid: !f.unsetSyncedAt}
	if !f.unsetSyncedAt && synced.Time.IsZero() {
		synced.Time = time.Now()
	}
	return dbgen.CVEPackageFeedStatusRow{
		Ready: f.ready, SyncedAt: synced, Pending: f.pending, LastError: f.feedError,
	}, f.err
}
func (f *fakeIndex) ListCVEPackageAdvisories(_ context.Context, ecosystems, names []string) ([]dbgen.ListCVEPackageAdvisoriesRow, error) {
	f.queriedEco = ecosystems
	f.queriedPkg = names
	return f.rows, f.err
}

func TestIncompleteOrRefreshFailedIndexDoesNotReportClean(t *testing.T) {
	for _, test := range []struct {
		name             string
		index            fakeIndex
		wantInitializing bool
	}{
		{"not imported", fakeIndex{}, true},
		{"ready before first sweep", fakeIndex{ready: true, unsetSyncedAt: true}, true},
		{"seed failed while not ready", fakeIndex{feedError: "git clone failed"}, false},
		{"database unavailable", fakeIndex{ready: true, err: errors.New("database unavailable")}, false},
		{"stale mirror", fakeIndex{ready: true, syncedAt: time.Now().Add(-2 * time.Hour)}, false},
		{"failed synchronization", fakeIndex{ready: true, feedError: "git fetch failed"}, false},
		{"catch-up backlog", fakeIndex{ready: true, pending: 1000}, false},
		{"failed record refresh", fakeIndex{ready: true, rows: []dbgen.ListCVEPackageAdvisoriesRow{{
			CveID: "CVE-2026-120474", State: "PUBLISHED", Ecosystem: "npm", PackageName: "undici",
			Error: "feed record could not be refreshed: database timeout",
		}}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			idx := test.index
			_, err := New(&idx).QueryPackages(context.Background(), []provider.PackageQuery{{Ecosystem: "npm", Name: "undici"}})
			if err == nil {
				t.Fatal("incomplete or failed package data reported a successful empty answer")
			}
			if gotInit := errors.Is(err, provider.ErrInitializing); gotInit != test.wantInitializing {
				t.Fatalf("errors.Is(err, ErrInitializing) = %v, want %v (err=%v)", gotInit, test.wantInitializing, err)
			}
		})
	}
}

func TestUnsupportedUpstreamApplicabilitySkippedWithoutPoisoningBatch(t *testing.T) {
	idx := &fakeIndex{ready: true, rows: []dbgen.ListCVEPackageAdvisoriesRow{
		{
			CveID: "CVE-2026-1", State: "PUBLISHED", Ecosystem: "npm", PackageName: "undici",
			Error: "unsupported versionType custom", Ranges: json.RawMessage(`[]`),
		},
		{
			CveID: "CVE-2026-2", State: "PUBLISHED", Ecosystem: "npm", PackageName: "undici",
			Summary: "Undici redirect cache leak.\nMore details.", ReferenceUrls: []string{"https://example.com/advisory"},
			Ranges: json.RawMessage(`[{"Introduced":"7.0.0","Fixed":"7.30.2"}]`),
		},
	}}
	results, err := New(idx).QueryPackages(context.Background(), []provider.PackageQuery{{Ecosystem: "npm", Name: "undici"}})
	if err != nil {
		t.Fatalf("unexpected batch failure from unsupported upstream entry: %v", err)
	}
	if len(results) != 1 || results[0].ProviderID != "CVE-2026-2" {
		t.Fatalf("results = %+v, want only CVE-2026-2", results)
	}
	if results[0].Title != "Undici redirect cache leak." {
		t.Errorf("Title = %q, want summarized description", results[0].Title)
	}
	if len(results[0].Ratings) != 0 {
		t.Errorf("Ratings = %+v, want nil (synced from shared cve rating source)", results[0].Ratings)
	}
	var raw struct {
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	}
	if err := json.Unmarshal(results[0].RawData, &raw); err != nil || len(raw.References) != 1 || raw.References[0].URL != "https://example.com/advisory" {
		t.Fatalf("RawData references = %s %v", results[0].RawData, err)
	}
}

func TestPyPINameNormalizationAndMultiPackagePreservation(t *testing.T) {
	idx := &fakeIndex{ready: true, rows: []dbgen.ListCVEPackageAdvisoriesRow{
		{
			CveID: "CVE-2026-9", State: "PUBLISHED", Ecosystem: "pypi", PackageName: "pyjwt",
			Ranges: json.RawMessage(`[{"Introduced":"1.0.0","Fixed":"2.9.0"}]`),
		},
		{
			CveID: "CVE-2026-9", State: "PUBLISHED", Ecosystem: "pypi", PackageName: "other-pkg",
			Ranges: json.RawMessage(`[{"Introduced":"1.0.0","Fixed":"1.1.0"}]`),
		},
	}}
	results, err := New(idx).QueryPackages(context.Background(), []provider.PackageQuery{{Ecosystem: "pypi", Name: "PyJWT"}})
	if err != nil {
		t.Fatalf("QueryPackages: %v", err)
	}
	if !reflect.DeepEqual(idx.queriedPkg, []string{"pyjwt"}) {
		t.Fatalf("queried canonical names = %v, want [pyjwt]", idx.queriedPkg)
	}
	if len(results) != 1 || len(results[0].AffectedRanges) != 2 {
		t.Fatalf("results = %+v, want 1 advisory with 2 package ranges", results)
	}
	if results[0].AffectedRanges[0].PackageName != "PyJWT" || results[0].AffectedRanges[1].PackageName != "other-pkg" {
		t.Fatalf("affected ranges = %+v, want caller spelling PyJWT plus sibling other-pkg", results[0].AffectedRanges)
	}
	if results[0].Title != "" {
		t.Fatalf("empty summary should yield empty Title so OSV/Trivy titles are preserved, got %q", results[0].Title)
	}
}

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/cvefeed"
	"github.com/hibouhq/hibou/internal/cvetriage"
)

func restoreCVEFeedSingletonState(t *testing.T, srv *Server) {
	t.Helper()
	ctx := context.Background()
	keys := []string{feedRevisionKey, feedHealthKey, cvetriage.FeedSeedSettingKey}
	priorSettings := make(map[string][]byte, len(keys))
	hadSetting := make(map[string]bool, len(keys))
	for _, key := range keys {
		raw, err := srv.queries.GetInstanceSettingValue(ctx, key)
		if err == nil && len(raw) > 0 {
			priorSettings[key] = append([]byte(nil), raw...)
			hadSetting[key] = true
		}
	}
	var ready bool
	var updatedAt, removedAt sql.NullTime
	var syncedAt sql.NullTime
	var lastError string
	hasState := srv.db.QueryRowContext(ctx, `SELECT ready, updated_at, removed_at, synced_at, last_error FROM cve_package_feed_state WHERE singleton`).
		Scan(&ready, &updatedAt, &removedAt, &syncedAt, &lastError) == nil

	t.Cleanup(func() {
		bg := context.Background()
		for _, key := range keys {
			if hadSetting[key] {
				_ = srv.queries.SetInstanceSettingValue(bg, key, priorSettings[key])
			} else {
				_, _ = srv.db.ExecContext(bg, `DELETE FROM instance_settings WHERE key=$1`, key)
			}
		}
		if hasState {
			_, _ = srv.db.ExecContext(bg, `UPDATE cve_package_feed_state SET ready=$1, updated_at=$2, removed_at=$3, synced_at=$4, last_error=$5 WHERE singleton`,
				ready, updatedAt, removedAt, syncedAt, lastError)
		}
	})
}

type retryFeedSource struct {
	ids     []string
	records map[string][]byte
}

func (f *retryFeedSource) Changed(context.Context) ([]string, string, error) {
	return f.ids, "retry-test-head", nil
}

func (f *retryFeedSource) Record(_ context.Context, id string) ([]byte, error) {
	if raw, ok := f.records[id]; ok {
		return raw, nil
	}
	return nil, errors.New("record temporarily unavailable")
}

func TestCVEFeedRetriesOneFailureWithoutStallingHealthyRecords(t *testing.T) {
	srv, _, _, _ := newDiscoveryTestServer(t)
	restoreCVEFeedSingletonState(t, srv)
	ctx := context.Background()
	good := "CVE-2099-" + suffixDigits(uuid.NewString()[:8])
	bad := "CVE-2099-" + suffixDigits(uuid.NewString()[:8])
	record := func(id string) []byte {
		return []byte(`{"cveMetadata":{"cveId":"` + id + `","state":"PUBLISHED"}}`)
	}
	source := &retryFeedSource{ids: []string{good, bad}, records: map[string][]byte{good: record(good)}}
	sweeper := &cvetriage.Sweeper{Source: source, Store: &cveSweepStore{queries: srv.queries}, Log: srv.log}
	t.Cleanup(func() {
		bg := context.Background()
		_ = srv.queries.CompleteCVEFeedRecord(bg, good)
		_ = srv.queries.CompleteCVEFeedRecord(bg, bad)
		_, _ = srv.db.ExecContext(bg, `DELETE FROM cve_records WHERE cve_id IN ($1, $2)`, good, bad)
	})
	srv.runCVEFeedSweep(ctx, sweeper)
	health := readFeedHealth(t, srv, ctx)
	if health.Failed != 1 || health.Pending != 1 || health.Stored != 1 || health.FailingSince == "" || !strings.Contains(health.Error, bad) {
		t.Fatalf("failed record not isolated and visible: %+v", health)
	}
	raw, err := srv.queries.GetInstanceSettingValue(ctx, feedRevisionKey)
	if err != nil || string(raw) != `"retry-test-head"` {
		t.Fatalf("durable queue did not let cursor advance: %s %v", raw, err)
	}
	source.ids = nil
	source.records[bad] = record(bad)
	srv.runCVEFeedSweep(ctx, sweeper)
	health = readFeedHealth(t, srv, ctx)
	if health.Failed != 0 || health.Pending != 0 || health.Stored != 1 || health.Error != "" {
		t.Fatalf("retry did not recover without replaying healthy record: %+v", health)
	}
}

func TestCVEPackageIndexBackfillsAnAlreadySeededInstance(t *testing.T) {
	srv, _, _, _ := newDiscoveryTestServer(t)
	restoreCVEFeedSingletonState(t, srv)
	ctx := context.Background()
	dir := t.TempDir()
	id := "CVE-2099-" + suffixDigits(uuid.NewString()[:8])
	packageName := "bootstrap-" + uuid.NewString()
	recordPath, err := cvefeed.RecordPath(id)
	if err != nil {
		t.Fatal(err)
	}
	fullPath := filepath.Join(dir, filepath.FromSlash(recordPath))
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o750); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"cveMetadata":{"cveId":"` + id + `","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"product":"bootstrap-fixture","packageURL":"pkg:npm/` + packageName + `","defaultStatus":"unaffected","versions":[{"version":"1.0.0","versionType":"semver","status":"affected","lessThan":"1.0.1"}]}]}}}`)
	if err := os.WriteFile(fullPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	original, err := cvefeed.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	original.Packages = nil
	original.Description = "Original product record must remain unchanged."
	if err := srv.queries.SaveCVERecord(ctx, srv.db, original); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := srv.db.ExecContext(context.Background(), `DELETE FROM cve_records WHERE cve_id=$1`, id); err != nil {
			t.Errorf("cleanup package bootstrap fixture: %v", err)
		}
	})
	for _, args := range [][]string{
		{"init", "--quiet", "--initial-branch=main"}, {"add", "."},
		{"-c", "user.name=Fixture", "-c", "user.email=fixture@example.com", "commit", "--quiet", "-m", "fixture"},
	} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git fixture: %v %s", err, out)
		}
	}
	if _, err := srv.db.ExecContext(ctx, `UPDATE cve_package_feed_state SET ready=false`); err != nil {
		t.Fatal(err)
	}
	seed, err := json.Marshal(cvetriage.FeedSeed{Commit: "already-seeded"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.queries.SetInstanceSettingValue(ctx, cvetriage.FeedSeedSettingKey, seed); err != nil {
		t.Fatal(err)
	}
	srv.advisoryProviders = []string{"cvelistv5"}
	sweeper := &cvetriage.Sweeper{Source: &cvefeed.GitSource{Dir: t.TempDir(), Remote: "file://" + filepath.ToSlash(dir)}}
	if err := srv.seedCVECorpusIfEmpty(ctx, sweeper); err != nil {
		t.Fatal(err)
	}
	ready, err := srv.queries.CVEPackageIndexReady(ctx)
	if err != nil || !ready {
		t.Fatalf("existing corpus prevented package index bootstrap: ready=%v err=%v", ready, err)
	}
	rows, err := srv.queries.ListCVEPackageAdvisories(ctx, []string{"npm"}, []string{packageName})
	if err != nil || len(rows) != 1 || rows[0].CveID != id {
		t.Fatalf("package index not backfilled: rows=%v err=%v", rows, err)
	}
	if rows[0].Summary != original.Description {
		t.Fatal("package backfill overwrote original product record metadata")
	}
	storedSeed, err := srv.queries.GetInstanceSettingValue(ctx, cvetriage.FeedSeedSettingKey)
	var preserved cvetriage.FeedSeed
	if err == nil {
		err = json.Unmarshal(storedSeed, &preserved)
	}
	if err != nil || preserved.Commit != "already-seeded" || !preserved.CommittedAt.IsZero() {
		t.Fatalf("package backfill changed original feed seed: %s %v", storedSeed, err)
	}
}

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/gitexec"
	"github.com/hibouhq/hibou/internal/gitmirror"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
)

func TestFouineWorkerScanDoesNotEnablePRReporting(t *testing.T) {
	s, org, _, _, inv := newSCAFixture(t)
	ctx := context.Background()

	origin := filepath.Join(t.TempDir(), "origin")
	runGit := func(dir string, args ...string) string {
		t.Helper()
		out, err := gitexec.Run(ctx, gitexec.Config{Dir: dir, LocalOnly: true}, nil, args...)
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("", "init", "-q", "-b", "main", origin)
	if err := os.WriteFile(filepath.Join(origin, "app.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(origin, "add", "app.go")
	runGit(origin, "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-q", "-m", "init")
	commit := runGit(origin, "rev-parse", "HEAD")

	// Write a fake fouine binary that verifies --managed and emits ADR-010 SARIF.
	eng := strings.Repeat("c", 64)
	rpk := strings.Repeat("d", 64)
	fakeBin := filepath.Join(t.TempDir(), "fouine")
	script := `#!/bin/sh
set -eu
sarif=""
prev=""
managed=0
for a in "$@"; do
  if [ "$a" = "--managed" ]; then managed=1; fi
  if [ "$prev" = "--sarif-output" ]; then sarif="$a"; fi
  prev="$a"
done
[ "$managed" = "1" ]
cat > "$sarif" << 'EOF'
{
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "fouine",
        "semanticVersion": "0.1.0",
        "properties": {
          "engineBlake3": "blake3:` + eng + `",
          "rulepackBlake3": "blake3:` + rpk + `"
        },
        "rules": [{
          "id": "H-GO-001",
          "name": "SQLInjection",
          "shortDescription": {"text": "SQL injection"},
          "defaultConfiguration": {"level": "error"}
        }]
      }
    },
    "properties": {
      "hibouCoverage": {
        "mode": "incremental-equivalent",
        "effectiveScope": "full", "rulepackDigest": "blake3:` + rpk + `"
      }
    },
    "invocations": [{"executionSuccessful": true}],
    "results": [{
      "ruleId": "H-GO-001",
      "ruleIndex": 0,
      "level": "error",
      "message": {"text": "tainted query"},
      "fingerprints": {"matchBasedId/v1": "fp-fouine-1"},
      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.go"}, "region": {"startLine": 2, "endLine": 2}}}]
    }]
  }]
}
EOF
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	mirrorRoot := filepath.Join(t.TempDir(), "mirror")
	cache, err := gitmirror.New(mirrorRoot)
	if err != nil {
		t.Fatal(err)
	}
	s.gitMirror = cache
	s.cfg.GitMirror.MaxBytes = 1 << 30
	s.cfg.FouineScan.Enabled = true
	s.cfg.Background.FouineScanEnabled = true
	s.cfg.FouineScan.BinaryPath = fakeBin
	s.cfg.FouineScan.TempDir = t.TempDir()
	s.cfg.FouineScan.RulePackPath = ""

	s.forges[org.Provider] = &scaContentForge{
		repository: forge.Repository{
			Owner:          org.Slug,
			Name:           inv.Name,
			OwnerID:        org.ForgeAccountID,
			ProviderRepoID: *inv.ProviderRepoID,
			DefaultBranch:  "main",
			CloneURL:       origin,
		},
	}
	s.repoConfigLoader = repoconfig.NewLoader(s.forges, s.log)

	_, repo, _, err := s.enableSCA(ctx, org, inv.ProviderKey)
	if err != nil {
		t.Fatalf("enableSCA: %v", err)
	}
	if _, err := s.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit}); err != nil {
		t.Fatal(err)
	}

	job, err := s.queries.EnqueueFouineScanJob(ctx, store.EnqueueFouineScanJobParams{
		RepoID:    repo.ID,
		RefName:   "main",
		CommitSHA: commit,
		Reason:    store.FouineScanReasonPush,
		Lane:      store.FouineScanLaneInteractive,
	})
	if err != nil {
		t.Fatal(err)
	}
	snapID, err := s.executeFouineScanJob(ctx, job)
	if err != nil {
		t.Fatalf("executeFouineScanJob: %v", err)
	}
	if snapID == nil {
		t.Fatal("expected snapshot ID")
	}

	snap, err := s.queries.GetSnapshotByID(ctx, *snapID)
	if err != nil || snap == nil {
		t.Fatalf("GetSnapshotByID: %v", err)
	}
	if snap.ReceivedUploads != 0 {
		t.Fatalf("received_uploads = %d, want 0 for server-origin Fouine scan", snap.ReceivedUploads)
	}
	if snap.Status != store.SnapshotStatusComplete {
		t.Fatalf("snapshot status = %s, want complete for scan-only repo", snap.Status)
	}

	hasUploads, err := s.queries.RepoHasUploadActivity(ctx, repo.ID)
	if err != nil || hasUploads {
		t.Fatalf("RepoHasUploadActivity = %v (err=%v), want false", hasUploads, err)
	}
	publisher := forge.NewGatePublisher(nil, nil, nil, forge.NewGatePublisherStoreAdapter(s.queries), nil, nil, "", s.log)
	reporting, err := publisher.RepositoryReportingEnabled(ctx, repo.ID)
	if err != nil || reporting {
		t.Fatalf("RepositoryReportingEnabled = %v (err=%v), want false", reporting, err)
	}

	var runCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fouine_scan_runs WHERE snapshot_id = $1 AND engine_blake3 = $2`, *snapID, eng).Scan(&runCount); err != nil || runCount != 1 {
		t.Fatalf("fouine_scan_runs count = %d (err=%v), want 1", runCount, err)
	}
	runs, err := s.queries.ListProducerRunsBySnapshot(ctx, *snapID)
	if err != nil || len(runs) != 1 || runs[0].Producer != "fouine" || runs[0].FindingCount != 1 {
		t.Fatalf("producer_runs = %+v (err=%v)", runs, err)
	}

	// Ensure eager PR Fouine enqueue is blocked while reporting is off.
	prRef, err := s.queries.UpsertRef(ctx, repo.ID, "pull/42", store.RefTypePullRequest, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.maybeEnqueuePRFouineScan(ctx, repo, prRef, commit); err != nil {
		t.Fatal(err)
	}
	var prJobs int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fouine_scan_jobs WHERE repo_id = $1 AND ref_name = 'pull/42'`, repo.ID).Scan(&prJobs); err != nil || prJobs != 0 {
		t.Fatalf("prJobs = %d (err=%v), want 0 when reporting is off", prJobs, err)
	}
}

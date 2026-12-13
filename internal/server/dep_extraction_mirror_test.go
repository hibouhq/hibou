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

func TestDepExtractionUsesSharedMirrorAndWarmCacheSkipsFetch(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(origin, "go.mod"), []byte("module example.com/mirror\n\ngo 1.22\n\nrequire golang.org/x/text v0.14.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(origin, "add", "go.mod")
	runGit(origin, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", "init")
	commit := runGit(origin, "rev-parse", "HEAD")

	mirrorRoot := filepath.Join(t.TempDir(), "mirror")
	cache, err := gitmirror.New(mirrorRoot)
	if err != nil {
		t.Fatal(err)
	}
	s.gitMirror = cache
	s.cfg.GitMirror.MaxBytes = 1 << 30
	s.cfg.DepInventory.TempDir = t.TempDir()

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
	job1, err := s.queries.EnqueueDepExtractionJob(ctx, store.EnqueueDepExtractionJobParams{
		RepoID: repo.ID, RefName: "main", CommitSHA: commit, Reason: store.DepExtractionReasonPush,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap1, err := s.executeDepExtractionJob(ctx, job1)
	if err != nil {
		t.Fatalf("cold mirror executeDepExtractionJob: %v", err)
	}
	if snap1 == nil {
		t.Fatal("expected snapshot ID from first extraction")
	}
	if cache.UsageBytes() <= 0 {
		t.Fatal("expected mirror cache to retain entry after first job")
	}

	// Remove the remote origin completely: a second job on another branch at the
	// same commit must hit the warm mirror without touching the remote.
	if err := os.RemoveAll(origin); err != nil {
		t.Fatal(err)
	}
	if _, err := s.queries.UpsertRef(ctx, repo.ID, "feature/warm", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit}); err != nil {
		t.Fatal(err)
	}
	job2, err := s.queries.EnqueueDepExtractionJob(ctx, store.EnqueueDepExtractionJobParams{
		RepoID: repo.ID, RefName: "feature/warm", CommitSHA: commit, Reason: store.DepExtractionReasonPush,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap2, err := s.executeDepExtractionJob(ctx, job2)
	if err != nil {
		t.Fatalf("warm mirror executeDepExtractionJob failed after origin removal: %v", err)
	}
	if snap2 == nil || *snap2 == *snap1 {
		t.Fatalf("expected distinct snapshot for second ref, got %v vs %v", snap2, snap1)
	}
}

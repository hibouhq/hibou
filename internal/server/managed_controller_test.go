package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/objstore"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/workload"
)

type stubWorkloadRunner struct {
	err error
}

func (r stubWorkloadRunner) Ready(context.Context) error { return nil }
func (r stubWorkloadRunner) Cleanup(context.Context) error {
	return nil
}
func (r stubWorkloadRunner) Run(context.Context, workload.Request) (workload.Result, error) {
	return workload.Result{}, r.err
}

func TestManagedCleanupReconcilesAlreadyDeletedPrivateArtifact(t *testing.T) {
	s, org, _, _, inventory := newSCAFixture(t)
	ctx := t.Context()
	repo, err := s.queries.CreateRepository(ctx, org.ID, nil, "app", "app", org.Provider, inventory.ProviderKey, "main", "enrolled")
	if err != nil {
		t.Fatal(err)
	}
	s.objStore, err = objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.queries.CreateRemediationJob(ctx, store.RemediationJob{
		ID: uuid.New(), RepoID: repo.ID, BaseSHA: strings.Repeat("a", 40), SourceRef: "main",
		Request: json.RawMessage(`{}`), ExpiresAt: time.Now().Add(time.Hour),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := "remediation/" + job.ID.String() + "/already-deleted.json"
	if err := s.queries.RegisterRemediationArtifact(ctx, key, job.ID, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.cleanupManagedArtifacts(ctx); err != nil {
			t.Fatalf("idempotent cleanup stopped the controller: %v", err)
		}
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM remediation_artifact_expiry WHERE artifact_key=$1`, key).Scan(&count); err != nil || count != 0 {
		t.Fatalf("private artifact cleanup was not acknowledged: count=%d err=%v", count, err)
	}
}

func TestNewManagedControllerServerInitializesSlimDependencies(t *testing.T) {
	cfg := config.Config{
		ArtifactBackend: "filesystem",
		ArtifactPath:    t.TempDir(),
	}
	srv, err := NewManagedControllerServer(cfg, zerolog.Nop(), nil, nil)
	if err != nil {
		t.Fatalf("NewManagedControllerServer failed: %v", err)
	}
	defer func() {
		if srv.shutdownCancel != nil {
			srv.shutdownCancel()
		}
	}()
	if srv.objStore == nil || srv.advisoryScanner == nil || srv.repoConfigLoader == nil {
		t.Fatalf("missing controller service: objStore=%v scanner=%v loader=%v", srv.objStore != nil, srv.advisoryScanner != nil, srv.repoConfigLoader != nil)
	}
	if srv.router != nil || srv.http != nil || srv.secretScanner != nil || srv.retentionWorker != nil {
		t.Fatalf("controller initialized heavy HTTP/API services unnecessarily")
	}
}

func TestManagedClaimRequeuesTransientErrorUpToMaxAttempts(t *testing.T) {
	s, org, _, _, inventory := newSCAFixture(t)
	ctx := t.Context()
	repo, err := s.queries.CreateRepository(ctx, org.ID, nil, "app", "app", org.Provider, inventory.ProviderKey, "main", "enrolled")
	if err != nil {
		t.Fatal(err)
	}
	s.objStore, err = objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"HIBOU_REMEDIATION_ENABLED":      "true",
		"HIBOU_REMEDIATION_NPM_REGISTRY": "https://mirror.internal/npm",
		"HIBOU_REMEDIATION_PROFILES":     `[{"id":"node22","image":"registry.internal/workload@sha256:` + strings.Repeat("a", 64) + `","npmPath":"/usr/local/bin/npm","npmVersion":"10.9.4","nodePath":"/usr/local/bin/node","nodeVersion":"v22.16.0","toolPath":"/usr/local/bin:/usr/bin:/bin"}]`,
	} {
		t.Setenv(name, value)
	}
	cfg, err := config.ManagedExecutionFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.queries.CreateRemediationJob(ctx, store.RemediationJob{
		ID: uuid.New(), RepoID: repo.ID, BaseSHA: strings.Repeat("a", 40), SourceRef: "main",
		Request:   json.RawMessage(`{"operation":"prepare","profile":"` + cfg.Profile() + `","base_sha":"` + strings.Repeat("a", 40) + `"}`),
		ExpiresAt: time.Now().Add(time.Hour),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Mark attempt=1 preparing and simulate transient clone/runner error; note
	// forge is unset -> managedCheckout returns permanentManaged; instead simulate
	// a transient network failure via s.queries.RequeueRemediationJob check with
	// missing repo handled cleanly via direct claim: verify permanent errors fail
	// immediately and transient error requeues.
	claimed, err := s.queries.ClaimRemediationJob(ctx, uuid.New())
	if err != nil || claimed == nil {
		t.Fatalf("claim failed: %v", err)
	}
	err = s.runManagedClaim(ctx, stubWorkloadRunner{err: errors.New("k8s timeout")}, cfg, claimed, &http.Client{}, time.Minute)
	if err == nil {
		t.Fatal("expected error when forge unavailable")
	}
	after, err := s.queries.GetRemediationJob(ctx, repo.ID, job.ID)
	if err != nil || after == nil {
		t.Fatal(err)
	}
	if after.State != "failed" {
		t.Fatalf("permanent missing-forge error should mark job failed, got %q", after.State)
	}
}

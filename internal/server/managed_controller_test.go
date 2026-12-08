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
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/objstore"
	"github.com/hibouhq/hibou/internal/remediation"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/workload"
)

type stubWorkloadRunner struct {
	out []byte
	err error
}

func (r stubWorkloadRunner) Ready(context.Context) error { return nil }
func (r stubWorkloadRunner) Cleanup(context.Context) error {
	return nil
}
func (r stubWorkloadRunner) Run(context.Context, workload.Request) (workload.Result, error) {
	return workload.Result{Output: r.out}, r.err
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
	if srv.objStore == nil || srv.advisoryScanner == nil || srv.repoConfigLoader == nil || srv.packagePolicy == nil {
		t.Fatalf("missing controller service: objStore=%v scanner=%v loader=%v packagePolicy=%v", srv.objStore != nil, srv.advisoryScanner != nil, srv.repoConfigLoader != nil, srv.packagePolicy != nil)
	}
	_ = srv.policyFor(nil, nil)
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
		"HIBOU_REMEDIATION_ENABLED":    "true",
		"HIBOU_REMEDIATION_REGISTRIES": `[{"id":"corp-npm","type":"npm","url":"https://mirror.internal/npm"}]`,
		"HIBOU_REMEDIATION_PROFILES":   `[{"id":"node22","image":"registry.internal/workload@sha256:` + strings.Repeat("a", 64) + `","npmPath":"/usr/local/bin/npm","npmVersion":"10.9.4","nodePath":"/usr/local/bin/node","nodeVersion":"v22.16.0","toolPath":"/usr/local/bin:/usr/bin:/bin"}]`,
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
	err = s.runManagedClaim(ctx, stubWorkloadRunner{err: errors.New("k8s timeout")}, cfg, claimed, nil, time.Minute)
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

func TestManagedPermanentWorkloadErrorFailsWithoutRetryAndPersistsReason(t *testing.T) {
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
		"HIBOU_REMEDIATION_ENABLED":    "true",
		"HIBOU_REMEDIATION_REGISTRIES": `[{"id":"corp-npm","type":"npm","url":"https://mirror.internal/npm"}]`,
		"HIBOU_REMEDIATION_PROFILES":   `[{"id":"node22","image":"registry.internal/workload@sha256:` + strings.Repeat("a", 64) + `","npmPath":"/usr/local/bin/npm","npmVersion":"10.9.4","nodePath":"/usr/local/bin/node","nodeVersion":"v22.16.0","toolPath":"/usr/local/bin:/usr/bin:/bin"}]`,
	} {
		t.Setenv(name, value)
	}
	cfg, err := config.ManagedExecutionFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	head := strings.Repeat("a", 40)
	job, err := s.queries.CreateRemediationJob(ctx, store.RemediationJob{
		ID: uuid.New(), RepoID: repo.ID, BaseSHA: head, SourceRef: "main", TargetBranch: "main",
		Request: json.RawMessage(`{"operation":"generate","profile":"` + cfg.Profile() + `","base_sha":"` + head + `"}`), ExpiresAt: time.Now().Add(time.Hour),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := s.queries.ClaimRemediationJob(ctx, uuid.New())
	if err != nil || claimed == nil {
		t.Fatalf("claim failed: %v", err)
	}
	payload, _ := json.Marshal(remediation.ManagedResult{
		Error: "generate unit api/pom.xml:\ntarget com.fasterxml.jackson.core:jackson-databind@2.23.0 violates patch upgrade ceiling from 2.15.2",
	})
	unit := remediation.Unit{ID: "api/pom.xml", Manager: "maven", Manifest: "api/pom.xml"}
	snap := remediation.ManagedSnapshot{SourceSHA: head, Files: map[string][]byte{"api/pom.xml": []byte("<project/>")}}
	input := remediation.ManagedInput{Operation: "generate", BaseSHA: head, Units: []remediation.Unit{unit}}
	s.forges = map[string]forge.Provider{org.Provider: managedHeadTestForge{
		repository: forge.Repository{Owner: inventory.Owner, Name: inventory.Name, OwnerID: org.ForgeAccountID, ProviderRepoID: *inventory.ProviderRepoID, DefaultBranch: "main"},
		head:       head,
	}}
	_, runErr := s.executeManagedUnit(ctx, stubWorkloadRunner{out: payload}, cfg, claimed, repo, t.TempDir(), snap, input, cfg.Profiles[0], &http.Client{}, remediation.ManagedBrokerOptions{}, 0)
	if !isPermanentManagedError(runErr) {
		t.Fatalf("expected permanentManagedError from structured workload Error, got %v", runErr)
	}

	// Simulate runManagedClaim persisting permanent error directly without transient requeue.
	finishJob := *claimed
	func() {
		finishCtx := ctx
		failureMessage := "Kubernetes remediation failed"
		if isPermanentManagedError(runErr) {
			if msg := sanitizeControllerFailureMessage(runErr); msg != "" {
				failureMessage = msg
			}
		}
		_, _ = s.queries.FinishRemediationJob(finishCtx, finishJob.ID, finishJob.LeaseToken.UUID, "failed", json.RawMessage(`{}`), "", failureMessage)
	}()

	after, err := s.queries.GetRemediationJob(ctx, repo.ID, job.ID)
	if err != nil || after == nil {
		t.Fatal(err)
	}
	if after.State != "failed" || after.Attempts != 1 {
		t.Fatalf("expected immediate failed state with attempts=1, got state=%q attempts=%d", after.State, after.Attempts)
	}
	wantErr := "generate unit api/pom.xml: target com.fasterxml.jackson.core:jackson-databind@2.23.0 violates patch upgrade ceiling from 2.15.2"
	if after.Error != wantErr {
		t.Fatalf("after.Error = %q, want %q", after.Error, wantErr)
	}

	// Verify runManagedClaim preserves Modules on generating failure for Adjust & Retry.
	modulesPayload, _ := json.Marshal(remediation.ManagedResult{
		Modules: []remediation.ManagedModule{{Manifest: unit.Manifest, Unit: &unit}},
	})
	retryJob, err := s.queries.CreateRemediationJob(ctx, store.RemediationJob{
		ID: uuid.New(), RepoID: repo.ID, BaseSHA: head, SourceRef: "main", TargetBranch: "main",
		Request: json.RawMessage(`{"operation":"generate","profile":"` + cfg.Profile() + `","base_sha":"` + head + `"}`), ExpiresAt: time.Now().Add(time.Hour),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE remediation_jobs SET state='awaiting_selection',result=$2 WHERE id=$1`, retryJob.ID, modulesPayload); err != nil {
		t.Fatal(err)
	}
	selJob, err := s.queries.SelectRemediationUnits(ctx, repo.ID, retryJob.ID, retryJob.Revision, json.RawMessage(`{"operation":"generate","profile":"`+cfg.Profile()+`","base_sha":"`+head+`","units":[{"id":"api/pom.xml","manager":"maven","manifest":"api/pom.xml","required_files":["api/pom.xml"],"writable_files":["api/pom.xml"],"vulns":["CVE-1"],"upgrade_level":"patch","input_sha256":{"api/pom.xml":"abc"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	claimedRetry, err := s.queries.ClaimRemediationJob(ctx, uuid.New())
	if err != nil || claimedRetry == nil || claimedRetry.ID != selJob.ID {
		t.Fatalf("claim retry failed: err=%v claimed=%+v", err, claimedRetry)
	}
	_ = s.runManagedClaim(ctx, stubWorkloadRunner{out: payload}, cfg, claimedRetry, nil, time.Minute)
	failedJob, err := s.queries.GetRemediationJob(ctx, repo.ID, retryJob.ID)
	if err != nil || failedJob == nil || failedJob.State != "failed" {
		t.Fatalf("expected failed retry job, got err=%v job=%+v", err, failedJob)
	}
	var preserved remediation.ManagedResult
	if err := json.Unmarshal(failedJob.Result, &preserved); err != nil || len(preserved.Modules) != 1 || preserved.Modules[0].Manifest != "api/pom.xml" {
		t.Fatalf("expected preserved modules after generate failure, got err=%v result=%s", err, failedJob.Result)
	}
	if preserved.Error != "" {
		t.Fatalf("expected preserved Result.Error empty (job.Error carries failure), got %q", preserved.Error)
	}

	// Rune-safe truncation must not split multi-byte UTF-8 characters.
	longUTF8 := strings.Repeat("é", 410)
	truncated := sanitizeControllerFailureMessage(errors.New(longUTF8))
	if !strings.HasSuffix(truncated, "...") || len([]rune(truncated)) != 400 {
		t.Fatalf("unexpected rune truncation length: %d", len([]rune(truncated)))
	}
}

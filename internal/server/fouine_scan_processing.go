package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/mod/semver"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/findings"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/fouinerun"
	"github.com/hibouhq/hibou/internal/gitexec"
	"github.com/hibouhq/hibou/internal/metrics"
	"github.com/hibouhq/hibou/internal/rulepackstore"
	"github.com/hibouhq/hibou/internal/sarif"
	"github.com/hibouhq/hibou/internal/secretscan"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/worker"
	"github.com/hibouhq/hibou/internal/workerbudget"
)

var errFouineScanSkipped = errors.New("fouine scan skipped")

func (s *Server) runFouineScanLoop(ctx context.Context) {
	bin := strings.TrimSpace(s.cfg.FouineScan.BinaryPath)
	if bin == "" {
		bin = "fouine"
	}
	if _, err := exec.LookPath(bin); err != nil {
		s.log.Warn().Str("binary", bin).Err(err).Msg("fouine binary not available; server-side fouine scan loop disabled")
		return
	}

	s.runFouineScanPass(ctx)
	ticker := time.NewTicker(s.cfg.FouineScan.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runFouineScanPass(ctx)
		}
	}
}

func (s *Server) runFouineScanPass(ctx context.Context) {
	s.failExhaustedFouineScanJobs(ctx)
	for {
		started, err := s.startNextFouineScanJob(ctx)
		if err != nil {
			s.log.Error().Err(err).Msg("fouine scan pass failed")
			return
		}
		if !started {
			return
		}
	}
}

func (s *Server) failExhaustedFouineScanJobs(ctx context.Context) {
	if s.queries == nil || s.fouineScanSlots == nil || s.isDraining() {
		return
	}
	maxAttempts := int32(s.cfg.FouineScan.MaxAttempts) // #nosec G115 -- validated 1..100 at config load
	closed, err := s.queries.FailExhaustedFouineScanJobs(ctx, maxAttempts)
	if err != nil {
		s.log.Warn().Err(err).Msg("fail exhausted fouine scan jobs")
		return
	}
	for _, job := range closed {
		if job.SnapshotID != nil {
			detail := job.LastError
			_, _ = s.queries.UpsertSnapshotProducerRun(ctx, *job.SnapshotID, store.ProducerRunInput{
				Producer: "fouine",
				Scope:    store.ProducerScopeFull,
				Outcome:  store.ProducerOutcomeFailed,
				Detail:   &detail,
			})
		}
	}
	if len(closed) > 0 {
		s.log.Warn().Int("jobs", len(closed)).Int32("max_attempts", maxAttempts).Msg("fouine scan jobs failed after exhausting attempts")
	}
}

func (s *Server) startNextFouineScanJob(ctx context.Context) (bool, error) {
	if s.fouineScanSlots == nil || s.isDraining() {
		return false, nil
	}
	select {
	case s.fouineScanSlots <- struct{}{}:
	default:
		return false, nil
	}
	release := func() { <-s.fouineScanSlots }

	releaseBudget, err := s.reserveWorkerBudget(fouineScanBudgetRequest())
	maxAttempts := int32(s.cfg.FouineScan.MaxAttempts) // #nosec G115 -- validated 1..100 at config load
	if errors.Is(err, workerbudget.ErrNoCapacity) {
		release()
		return false, nil
	}
	if errors.Is(err, workerbudget.ErrTooLarge) {
		job, claimErr := s.queries.ClaimNextFouineScanJob(ctx, s.artifactWorkerID, time.Now().Add(s.artifactProcessingLeaseDuration()), maxAttempts)
		release()
		if claimErr != nil || job == nil {
			return false, claimErr
		}
		_, _ = s.queries.FailFouineScanJob(ctx, job.ID, s.artifactWorkerID, err.Error(), true)
		return false, err
	}
	if err != nil {
		release()
		return false, err
	}

	job, err := s.queries.ClaimNextFouineScanJobForLane(ctx, s.artifactWorkerID, time.Now().Add(s.artifactProcessingLeaseDuration()), maxAttempts, store.FouineScanLaneInteractive)
	if err == nil && job == nil {
		job, err = s.queries.ClaimNextFouineScanJobForLane(ctx, s.artifactWorkerID, time.Now().Add(s.artifactProcessingLeaseDuration()), maxAttempts, store.FouineScanLaneBulk)
	}
	if err != nil || job == nil {
		releaseBudget()
		release()
		return false, err
	}
	metrics.WorkerQueueWait.WithLabelValues("fouine", job.Lane).Observe(time.Since(job.CreatedAt).Seconds())
	go func() {
		defer release()
		defer releaseBudget()
		started := time.Now()
		defer func() {
			metrics.WorkerJobDuration.WithLabelValues("fouine", job.Lane).Observe(time.Since(started).Seconds())
		}()
		s.processClaimedFouineScanJob(ctx, job)
	}()
	return true, nil
}

func (s *Server) processClaimedFouineScanJob(ctx context.Context, job *store.FouineScanJob) {
	lease := worker.LeaseFunc(func(leaseCtx context.Context, expiresAt time.Time) (bool, error) {
		return s.queries.RenewFouineScanJobClaim(leaseCtx, job.ID, s.artifactWorkerID, expiresAt)
	})
	var snapshotID *uuid.UUID
	err := worker.Run(ctx, lease, worker.Config{
		LeaseDuration:     s.cfg.Worker.LeaseDuration,
		HeartbeatInterval: s.cfg.Worker.HeartbeatInterval,
	}, func(runCtx context.Context) error {
		jobCtx, cancel := context.WithTimeout(runCtx, s.cfg.FouineScan.Timeout)
		defer cancel()
		var runErr error
		snapshotID, runErr = s.executeFouineScanJob(jobCtx, job)
		if runErr != nil && errors.Is(jobCtx.Err(), context.DeadlineExceeded) && runCtx.Err() == nil {
			return fmt.Errorf("fouine scan timed out after %s (fouine_scan.timeout): %w", s.cfg.FouineScan.Timeout, runErr)
		}
		return runErr
	})

	logger := s.log.With().Str("job_id", job.ID.String()).Str("repo_id", job.RepoID.String()).Str("ref", job.RefName).Logger()
	switch {
	case worker.IsClaimLost(err):
		logger.Warn().Msg("fouine scan abandoned after claim ownership was lost")
	case errors.Is(err, errFouineScanSkipped):
		if _, completeErr := s.queries.CompleteFouineScanJob(ctx, job.ID, s.artifactWorkerID, snapshotID); completeErr != nil {
			logger.Error().Err(completeErr).Msg("finalize skipped fouine scan")
		}
		logger.Info().Err(err).Msg("fouine scan skipped")
	case err != nil:
		markFinished := int(job.Attempts) >= s.cfg.FouineScan.MaxAttempts
		if _, failErr := s.queries.FailFouineScanJob(ctx, job.ID, s.artifactWorkerID, truncateSecretScanError(err), markFinished); failErr != nil {
			logger.Error().Err(failErr).Msg("mark fouine scan failed")
		}
		logger.Warn().Err(err).Int32("attempts", job.Attempts).Msg("fouine scan failed")
	default:
		if _, completeErr := s.queries.CompleteFouineScanJob(ctx, job.ID, s.artifactWorkerID, snapshotID); completeErr != nil {
			logger.Error().Err(completeErr).Msg("finalize completed fouine scan")
		}
	}
}

func (s *Server) executeFouineScanJob(ctx context.Context, job *store.FouineScanJob) (*uuid.UUID, error) {
	repo, err := s.queries.GetRepositoryByID(ctx, job.RepoID)
	if err != nil {
		return nil, fmt.Errorf("load repository: %w", err)
	}
	if repo == nil {
		return nil, fmt.Errorf("%w: repository %s no longer exists", errFouineScanSkipped, job.RepoID)
	}

	refType := refTypeFromName(job.RefName)
	trigger := fouineTriggerForJob(job, repo, refType)
	allowed, reason, err := s.fouineScanAllowed(ctx, repo, trigger, job.RefName)
	if err != nil {
		return nil, fmt.Errorf("check sast policy: %w", err)
	}
	if !allowed {
		return nil, fmt.Errorf("%w: %s", errFouineScanSkipped, reason)
	}

	bound, err := s.queries.HasForgeRepositoryBinding(ctx, repo.ID)
	if err != nil {
		return nil, fmt.Errorf("load fouine repository binding: %w", err)
	}
	var binding *store.ForgeRepositoryTarget
	if bound {
		binding, err = s.queries.VerifiedForgeRepositoryTarget(ctx, repo.ID)
		if err != nil {
			return nil, fmt.Errorf("verify fouine repository identity: %w", err)
		}
	}

	provider, ok := s.forges[repo.Provider]
	if !ok {
		return nil, fmt.Errorf("no forge provider configured for %q", repo.Provider)
	}
	target, err := s.resolveSecretScanTarget(ctx, provider, repo)
	if err != nil {
		if errors.Is(err, errSecretScanSkipped) {
			return nil, fmt.Errorf("%w: %w", errFouineScanSkipped, err)
		}
		return nil, err
	}
	if binding != nil {
		live, err := provider.GetRepository(ctx, binding.Owner, binding.Name)
		if err != nil {
			return nil, fmt.Errorf("verify live fouine repository identity: %w", err)
		}
		if live == nil || live.OwnerID != binding.AccountID || live.ProviderRepoID != binding.RepositoryID {
			return nil, errors.New("live repository identity differs from enrollment")
		}
		if live.Archived {
			return nil, fmt.Errorf("%w: repository was archived", errFouineScanSkipped)
		}
		target.owner, target.name, target.cloneURL = live.Owner, live.Name, live.CloneURL
	}
	cloneURL, err := trustedCloneURL(provider, target.owner, target.name, target.cloneURL)
	if err != nil {
		return nil, fmt.Errorf("verified repository clone URL rejected: %w", err)
	}
	var token string
	if auth, ok := provider.(forge.CloneAuthProvider); ok {
		token, err = auth.CloneToken(ctx, target.owner, target.name)
		if err != nil {
			return nil, fmt.Errorf("mint fouine clone token: %w", err)
		}
	}

	storedRefName := normalizeStoredRefName(job.RefName)
	ref, err := s.queries.GetRefByRepoAndName(ctx, repo.ID, storedRefName, refType)
	if err != nil {
		return nil, fmt.Errorf("load ref %s: %w", job.RefName, err)
	}
	commit := strings.TrimSpace(job.CommitSHA)
	if commit == "" && ref != nil && ref.LatestCommitSHA != nil {
		commit = strings.TrimSpace(*ref.LatestCommitSHA)
	}
	if commit == "" || commit == gitZeroSHA {
		return nil, fmt.Errorf("%w: ref %s has no commit", errFouineScanSkipped, job.RefName)
	}
	if !isFullCommitID(strings.ToLower(commit)) {
		return nil, fmt.Errorf("%w: ref %s has non-SHA commit %q", errFouineScanSkipped, job.RefName, commit)
	}
	commit = strings.ToLower(commit)

	if ref == nil {
		ref, err = s.queries.UpsertRef(ctx, repo.ID, storedRefName, refType, store.UpsertRefOptions{LatestCommitSHA: &commit})
		if err != nil {
			return nil, fmt.Errorf("create ref %s: %w", job.RefName, err)
		}
	}
	snapshot, err := s.resolveFouineSnapshot(ctx, job, ref, commit)
	if err != nil {
		return nil, err
	}

	// PR config trust boundary (ADR-066 §2): when scanning a PR or non-default
	// branch, stage .fouine.yaml/.fouineignore/.fouine/ strictly from the
	// default/target branch commit.
	var targetBranchCommit string
	defaultBranch := normalizeStoredRefName(strings.TrimSpace(repo.DefaultBranch))
	if defaultBranch != "" && (refType == store.RefTypePullRequest || storedRefName != defaultBranch) {
		if defRef, defErr := s.queries.GetRefByRepoAndName(ctx, repo.ID, defaultBranch, store.RefTypeBranch); defErr == nil && defRef != nil && defRef.LatestCommitSHA != nil {
			cand := strings.ToLower(strings.TrimSpace(*defRef.LatestCommitSHA))
			if isFullCommitID(cand) && cand != commit {
				targetBranchCommit = cand
			}
		}
	}

	// Only live default/protected branch heads may populate the shared .fpack CAS.
	protected := false
	if refType == store.RefTypeBranch && ref.LatestCommitSHA != nil && strings.EqualFold(strings.TrimSpace(*ref.LatestCommitSHA), commit) {
		if storedRefName == defaultBranch {
			protected = true
		}
	}

	scratch := strings.TrimSpace(s.cfg.FouineScan.TempDir)
	if scratch == "" {
		scratch = strings.TrimSpace(s.cfg.DepInventory.TempDir)
	}
	if scratch == "" {
		scratch = os.TempDir()
	}
	slot, err := os.MkdirTemp(scratch, "hibou-fouine-slot-*")
	if err != nil {
		return &snapshot.ID, fmt.Errorf("create fouine scratch slot: %w", err)
	}
	defer func() { _ = os.RemoveAll(slot) }()

	// Resolve active tenant stack binding, verified engine state, and target-branch
	// effective policy before coordination so retry keys and .fpack cache trust match
	// the exact policy revision and stack digest executed by this worker.
	tenantExec, releaseHolds, err := s.resolveTenantFouineExecution(ctx, repo, refType, storedRefName, defaultBranch, slot)
	if err != nil {
		return &snapshot.ID, err
	}
	defer releaseHolds()

	coordKey := rulepackstore.ScanDispatchKey{
		RepoID:         repo.ID.String(),
		CommitSHA:      commit,
		PolicyRevision: tenantExec.PolicyRevision,
		StackDigest:    tenantExec.StackDigest,
	}
	if coord := s.scanCoordinator(); coord != nil {
		shouldRun, _, coordErr := coord.RegisterOrCheck(ctx, coordKey, "server")
		if coordErr != nil {
			return &snapshot.ID, fmt.Errorf("coordinate fouine scan: %w", coordErr)
		}
		if !shouldRun {
			return &snapshot.ID, fmt.Errorf("%w: duplicate or CI-owned scan for %s", errFouineScanSkipped, commit)
		}
	}
	markFailed := func() {
		if coord := s.scanCoordinator(); coord != nil {
			_, _ = coord.MarkFailed(context.Background(), coordKey, "server")
		}
	}

	srcDir := filepath.Join(slot, "src")
	cacheDir := filepath.Join(slot, "fpack")
	for _, d := range []string{srcDir, cacheDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			markFailed()
			return &snapshot.ID, err
		}
	}

	checkoutOpts := fouinerun.CheckoutOptions{
		TargetBranchCommit: targetBranchCommit,
		MaxCheckoutBytes:   s.cfg.FouineScan.MaxCheckoutBytes,
		MaxFiles:           s.cfg.FouineScan.MaxFiles,
		MaxFileBytes:       s.cfg.FouineScan.MaxFileBytes,
	}
	if err := s.checkoutFouineSource(ctx, repo, binding, scratch, cloneURL, token, srcDir, commit, checkoutOpts); err != nil {
		markFailed()
		return &snapshot.ID, err
	}

	prevEng, prevRpk := s.lastFouineDigests(ctx, repo.ID)
	cacheEng := prevEng
	cacheRpk := prevRpk
	if tenantExec.CachePackDigest != "" {
		cacheRpk = tenantExec.CachePackDigest
	}
	if err := s.hydrateFouineCache(ctx, repo, cacheEng, cacheRpk, cacheDir); err != nil {
		s.log.Warn().Err(err).Str("repo_id", repo.ID.String()).Msg("hydrate fouine .fpack cache")
	}

	rulePackPath := s.cfg.FouineScan.RulePackPath
	if tenantExec.RulePackPath != "" {
		rulePackPath = tenantExec.RulePackPath
	}
	noRepoRules := tenantExec.ForceNoRepoRules || (refType == store.RefTypePullRequest && targetBranchCommit == "")

	if s.fouineRelease != nil {
		if err := s.fouineRelease.VerifyRuntime(); err != nil {
			markFailed()
			return &snapshot.ID, fmt.Errorf("verify Fouine runtime: %w", err)
		}
	}
	exclusions := s.cfg.FouineScan.RepositoryExclusions[repo.ID.String()]
	if exclusions.ExcludeRustTests && s.fouineRelease != nil && semver.Compare("v"+s.fouineRelease.Version, "v0.5.1") < 0 {
		// Older releases predate the inline Rust test flag.
		exclusions.ExcludeRustTests = false
	}
	runRes, runErr := fouinerun.Run(ctx, fouinerun.RunConfig{
		BinaryPath:       s.cfg.FouineScan.BinaryPath,
		RulePackPath:     rulePackPath,
		SourceDir:        srcDir,
		CacheDir:         cacheDir,
		ScratchDir:       slot,
		Jobs:             s.cfg.FouineScan.Jobs,
		MaxMemory:        s.cfg.FouineScan.MaxMemory,
		NoRepoRules:      noRepoRules,
		ExcludePaths:     exclusions.Paths,
		ExcludeRustTests: exclusions.ExcludeRustTests,
	})
	// Immediately discard the unpacked repository tree as required by ADR-066 §2.
	_ = os.RemoveAll(srcDir)
	if runErr != nil {
		markFailed()
		return &snapshot.ID, runErr
	}

	eng, rpk, err := s.ingestFouineSARIF(ctx, repo, snapshot, commit, runRes.SARIF)
	if err != nil {
		markFailed()
		return &snapshot.ID, err
	}
	if coord := s.scanCoordinator(); coord != nil {
		_, _ = coord.MarkCompleted(ctx, coordKey, "server")
	}
	if eng == "" {
		eng = cacheEng
	}
	if rpk == "" {
		rpk = cacheRpk
	}
	if err := s.persistFouineCache(ctx, repo, eng, rpk, cacheDir, protected && tenantExec.AllowCacheWrite); err != nil {
		s.log.Warn().Err(err).Str("repo_id", repo.ID.String()).Msg("persist fouine .fpack cache")
	}
	return &snapshot.ID, nil
}

func (s *Server) checkoutFouineSource(
	ctx context.Context,
	repo *store.Repository,
	binding *store.ForgeRepositoryTarget,
	scratch, cloneURL, token, dst, commit string,
	opts fouinerun.CheckoutOptions,
) error {
	if s.canUseGitMirror(binding, commit) {
		key := gitMirrorKey(repo, binding)
		populate := func(ctx context.Context, dir, c string) error {
			if err := secretscan.FetchMirrorCommit(ctx, dir, scratch, cloneURL, token, c); err != nil {
				return err
			}
			if opts.TargetBranchCommit != "" {
				if err := secretscan.FetchMirrorCommit(ctx, dir, scratch, cloneURL, token, opts.TargetBranchCommit); err != nil {
					return err
				}
			}
			return nil
		}
		err := s.gitMirror.WithCommit(ctx, key, commit, populate, func(ctx context.Context, repoCfg gitexec.Config) error {
			if opts.TargetBranchCommit != "" {
				if _, err := gitexec.Run(ctx, repoCfg, nil, "cat-file", "-e", opts.TargetBranchCommit+"^{tree}"); err != nil {
					opts.TargetBranchCommit = ""
				}
			}
			_, err := fouinerun.CheckoutFromMirror(ctx, repoCfg, dst, commit, opts)
			return err
		})
		s.trimGitMirror(ctx)
		return err
	}

	// Disposable bare clone fallback when mirror cache is disabled or repo unbound.
	work, err := os.MkdirTemp(scratch, "hibou-fouine-bare-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	bareDir := filepath.Join(work, "bare.git")
	format := "sha1"
	if len(commit) == 64 {
		format = "sha256"
	}
	if _, err := gitexec.Run(ctx, gitexec.Config{LocalOnly: true}, nil, "init", "--bare", "--template=", "--object-format="+format, bareDir); err != nil {
		return err
	}
	if err := secretscan.FetchMirrorCommit(ctx, bareDir, scratch, cloneURL, token, commit); err != nil {
		return err
	}
	if opts.TargetBranchCommit != "" {
		if err := secretscan.FetchMirrorCommit(ctx, bareDir, scratch, cloneURL, token, opts.TargetBranchCommit); err != nil {
			opts.TargetBranchCommit = ""
		}
	}
	repoCfg := gitexec.Config{Dir: bareDir, LocalOnly: true, Env: []string{"GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1"}}
	_, err = fouinerun.CheckoutFromMirror(ctx, repoCfg, dst, commit, opts)
	return err
}

func (s *Server) ingestFouineSARIF(ctx context.Context, repo *store.Repository, snapshot *store.Snapshot, commit string, sarifBytes []byte) (engineBlake3, rulepackBlake3 string, err error) {
	doc, err := sarif.Parse(bytes.NewReader(sarifBytes))
	if err != nil {
		return "", "", fmt.Errorf("parse fouine sarif: %w", err)
	}
	if len(doc.Runs) != 1 || !strings.EqualFold(strings.TrimSpace(doc.Runs[0].Tool.Driver.Name), "fouine") {
		return "", "", errors.New("expected exactly one Fouine SARIF run")
	}
	parsedFindings, err := sarif.ExtractFindings(doc, repo.ID.String())
	if err != nil {
		return "", "", fmt.Errorf("extract fouine findings: %w", err)
	}
	genericFindings := make([]findings.GenericFinding, 0, len(parsedFindings))
	for _, finding := range parsedFindings {
		if sarif.IsAdvisoryFinding(finding.RuleID, finding.Rule) || sarif.IsSecretFinding(finding.Rule) {
			continue
		}
		genericFindings = append(genericFindings, findings.GenericFinding{
			Tool:                     finding.Tool,
			ToolVersion:              finding.ToolVersion,
			TraceFiles:               finding.TraceFiles,
			RuleID:                   finding.RuleID,
			Severity:                 finding.Severity,
			FilePath:                 finding.FilePath,
			StartLine:                finding.StartLine,
			EndLine:                  finding.EndLine,
			Message:                  finding.Message,
			Fingerprint:              finding.Fingerprint,
			Rule:                     scanRuleInput(finding.Rule),
			ResultCWEs:               finding.ResultCWEs,
			Suppressed:               finding.Suppressed,
			SuppressionKind:          finding.SuppressionKind,
			SuppressionJustification: finding.SuppressionJustification,
			FouineDependencies:       finding.Dependencies,
		})
	}

	toolName := "fouine"
	format := "sarif"
	syntheticArtifact := store.SnapshotArtifact{
		SnapshotID: snapshot.ID,
		Kind:       "sarif",
		Format:     &format,
		ToolName:   &toolName,
		Filename:   "fouine.sarif.json",
		Origin:     store.ArtifactOriginServer,
	}
	runs := sarifProducerRuns(doc, syntheticArtifact, nil)
	evidence := sarif.ExtractRunEvidence(doc)[0]
	engineBlake3, rulepackBlake3 = evidence.EngineBlake3, evidence.RulepackBlake3
	totalFound := int32(evidence.FindingCount) // #nosec G115 -- SARIF result count
	outcome, detail := runs[0].Outcome, runs[0].Detail

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	q := s.queries.WithTx(tx)
	if _, err := findings.NewIngester(q, s.log).Ingest(ctx, snapshot.ID, genericFindings); err != nil {
		_ = tx.Rollback()
		return "", "", fmt.Errorf("ingest fouine findings: %w", err)
	}
	for _, run := range runs {
		if run.Producer == "" {
			run.Producer = toolName
		}
		if _, err := q.UpsertSnapshotProducerRun(ctx, snapshot.ID, run); err != nil {
			_ = tx.Rollback()
			return "", "", fmt.Errorf("record fouine producer run: %w", err)
		}
		if err := q.SetProducerRunSourceMetadata(ctx, snapshot.ID, run.Producer, store.ProducerSourceWorker, nil, nil); err != nil {
			_ = tx.Rollback()
			return "", "", fmt.Errorf("record fouine producer source metadata: %w", err)
		}
	}
	if _, err := q.UpsertFouineScanRun(ctx, store.FouineScanRun{
		RepoID:         repo.ID,
		SnapshotID:     snapshot.ID,
		CommitSHA:      commit,
		EngineBlake3:   engineBlake3,
		RulepackBlake3: rulepackBlake3,
		FindingCount:   totalFound,
		Outcome:        outcome,
		Detail:         detail,
	}); err != nil {
		_ = tx.Rollback()
		return "", "", fmt.Errorf("record fouine scan run: %w", err)
	}
	if err := tx.Commit(); err != nil {
		_ = tx.Rollback()
		return "", "", err
	}

	s.afterArtifactIngest(ctx, snapshot)
	s.completeScanOnlySnapshot(ctx, repo.ID, snapshot)
	return engineBlake3, rulepackBlake3, nil
}

func (s *Server) resolveFouineSnapshot(ctx context.Context, job *store.FouineScanJob, ref *store.Ref, commit string) (*store.Snapshot, error) {
	if job.SnapshotID != nil {
		snapshot, err := s.queries.GetSnapshotByID(ctx, *job.SnapshotID)
		if err != nil {
			return nil, fmt.Errorf("load fouine job snapshot: %w", err)
		}
		if snapshot != nil && strings.EqualFold(snapshot.CommitSHA, commit) {
			return snapshot, nil
		}
	}
	snapshot, err := s.queries.GetSnapshotByRefCommit(ctx, ref.ID, commit)
	if err != nil {
		return nil, fmt.Errorf("load snapshot at %s: %w", shortSHA(commit), err)
	}
	if snapshot != nil {
		return snapshot, nil
	}
	snapshot, err = s.queries.CreatePlaceholderSnapshot(ctx, ref.ID, commit)
	if err != nil {
		return nil, fmt.Errorf("create snapshot at %s: %w", shortSHA(commit), err)
	}
	if snapshot == nil {
		snapshot, err = s.queries.GetSnapshotByRefCommit(ctx, ref.ID, commit)
		if err != nil || snapshot == nil {
			return nil, fmt.Errorf("load raced snapshot at %s: %w", shortSHA(commit), err)
		}
	}
	return snapshot, nil
}

func (s *Server) lastFouineDigests(ctx context.Context, repoID uuid.UUID) (string, string) {
	if s.queries == nil {
		return "", ""
	}
	var eng, rpk string
	_ = s.db.QueryRowContext(ctx, `SELECT engine_blake3, rulepack_blake3 FROM fouine_scan_runs WHERE repo_id = $1 AND engine_blake3 <> '' AND rulepack_blake3 <> '' ORDER BY created_at DESC LIMIT 1`, repoID).Scan(&eng, &rpk)
	return eng, rpk
}

func fouineTriggerForJob(job *store.FouineScanJob, repo *store.Repository, refType store.RefType) sastTrigger {
	switch job.Reason {
	case store.FouineScanReasonManual:
		return sastTriggerManual
	case store.FouineScanReasonEnrollment:
		return sastTriggerEnrollment
	case store.FouineScanReasonPushHint:
		return sastTriggerPushHint
	case store.FouineScanReasonPullRequest:
		return sastTriggerPullRequest
	}
	if refType == store.RefTypeTag {
		return sastTriggerTag
	}
	if refType == store.RefTypePullRequest {
		return sastTriggerPullRequest
	}
	def := normalizeStoredRefName(strings.TrimSpace(repo.DefaultBranch))
	if def != "" && normalizeStoredRefName(job.RefName) == def {
		return sastTriggerDefaultBranch
	}
	return sastTriggerBranch
}

func (s *Server) maybeEnqueueFouineScan(ctx context.Context, repo *store.Repository, refType store.RefType, refName string, event forge.PushEvent) error {
	if !s.cfg.FouineScan.Enabled || repo == nil || s.queries == nil {
		return nil
	}
	commit := strings.TrimSpace(event.After)
	if commit == "" || commit == gitZeroSHA {
		return nil
	}
	trigger := sastTriggerBranch
	switch refType {
	case store.RefTypeTag:
		trigger = sastTriggerTag
	case store.RefTypePullRequest:
		trigger = sastTriggerPullRequest
	default:
		if def := normalizeStoredRefName(strings.TrimSpace(repo.DefaultBranch)); def != "" && normalizeStoredRefName(refName) == def {
			trigger = sastTriggerDefaultBranch
		}
	}
	allowed, _, err := s.fouineScanAllowed(ctx, repo, trigger, refName)
	if err != nil || !allowed {
		return err
	}
	_, err = s.queries.EnqueueFouineScanJob(ctx, store.EnqueueFouineScanJobParams{
		RepoID:    repo.ID,
		RefName:   normalizeStoredRefName(refName),
		CommitSHA: commit,
		Reason:    store.FouineScanReasonPush,
		Lane:      store.FouineScanLaneInteractive,
	})
	return err
}

func (s *Server) maybeEnqueuePRFouineScan(ctx context.Context, repo *store.Repository, ref *store.Ref, headSHA string) error {
	if !s.cfg.FouineScan.Enabled || repo == nil || ref == nil || s.queries == nil {
		return nil
	}
	allowed, _, err := s.fouineScanAllowed(ctx, repo, sastTriggerPullRequest, ref.Name)
	if err != nil || !allowed {
		return err
	}
	_, err = s.queries.EnqueueFouineScanJob(ctx, store.EnqueueFouineScanJobParams{
		RepoID:    repo.ID,
		RefName:   ref.Name,
		CommitSHA: headSHA,
		Reason:    store.FouineScanReasonPullRequest,
		Lane:      store.FouineScanLaneInteractive,
	})
	return err
}

func (s *Server) enqueueEnrollmentFouineScan(ctx context.Context, repo *store.Repository) {
	if !s.cfg.FouineScan.Enabled || repo == nil || s.queries == nil {
		return
	}
	refName := normalizeStoredRefName(strings.TrimSpace(repo.DefaultBranch))
	if refName == "" {
		return
	}
	allowed, _, err := s.fouineScanAllowed(ctx, repo, sastTriggerEnrollment, refName)
	if err != nil || !allowed {
		return
	}
	if _, err := s.queries.EnqueueFouineScanJob(ctx, store.EnqueueFouineScanJobParams{
		RepoID:  repo.ID,
		RefName: refName,
		Reason:  store.FouineScanReasonEnrollment,
		Lane:    store.FouineScanLaneBulk,
	}); err != nil {
		s.log.Error().Err(err).Str("repo_id", repo.ID.String()).Msg("enqueue enrollment fouine scan")
	}
}

func (s *Server) handleTriggerFouineScan(w http.ResponseWriter, r *http.Request) {
	_, repo, _, ok := s.loadAuthorizedRepoWithUser(w, r, true)
	if !ok {
		return
	}
	if !s.cfg.FouineScan.Enabled {
		api.JSONError(w, http.StatusConflict, "server-side fouine scanning is disabled on this instance")
		return
	}
	refName := normalizeStoredRefName(strings.TrimSpace(r.URL.Query().Get("ref")))
	if refName == "" {
		refName = normalizeStoredRefName(strings.TrimSpace(repo.DefaultBranch))
	}
	if refName == "" {
		api.JSONError(w, http.StatusBadRequest, "no ref to scan: pass ?ref= or set a default branch")
		return
	}
	allowed, reason, err := s.fouineScanAllowed(r.Context(), repo, sastTriggerManual, refName)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to evaluate SAST policy")
		return
	}
	if !allowed {
		api.JSONError(w, http.StatusConflict, reason)
		return
	}
	job, err := s.queries.EnqueueFouineScanJob(r.Context(), store.EnqueueFouineScanJobParams{
		RepoID:  repo.ID,
		RefName: refName,
		Reason:  store.FouineScanReasonManual,
		Lane:    store.FouineScanLaneInteractive,
	})
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to enqueue fouine scan")
		return
	}
	api.JSON(w, http.StatusAccepted, job)
}

func (s *Server) releaseFouineScanClaims(ctx context.Context) error {
	if s.queries == nil || s.fouineScanSlots == nil || strings.TrimSpace(s.artifactWorkerID) == "" {
		return nil
	}
	released, err := s.queries.ReleaseFouineScanJobClaims(ctx, s.artifactWorkerID)
	if err != nil {
		return fmt.Errorf("release fouine scan claims: %w", err)
	}
	if released > 0 {
		s.log.Info().Int64("jobs", released).Msg("released claimed fouine scan jobs on shutdown")
	}
	return nil
}

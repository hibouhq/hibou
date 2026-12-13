package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/gitmirror"
	"github.com/hibouhq/hibou/internal/metrics"
	"github.com/hibouhq/hibou/internal/secretscan"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/version"
	"github.com/hibouhq/hibou/internal/worker"
	"github.com/hibouhq/hibou/internal/workerbudget"
)

const (
	maxSecretScanErrorLen = 500
	gitZeroSHA            = "0000000000000000000000000000000000000000"
)

// errSecretScanSkipped marks a job that completes without scanning (repo too
// large, ref gone). Recorded as complete, never retried — retrying cannot
// change the outcome.
var errSecretScanSkipped = errors.New("secret scan skipped")

// errSecretScanTimedOut marks a job stopped by secret_scan.timeout. The same
// clone scanned with the same limits times out again, so it is not retried:
// the fix is a larger timeout or more CPU, not another attempt.
var errSecretScanTimedOut = errors.New("secret scan timed out")

// secretScanExecuteHook lets tests intercept job execution; production always
// runs executeSecretScanJob.
var secretScanExecuteHook = func(ctx context.Context, srv *Server, job *store.SecretScanJob) error {
	return srv.executeSecretScanJob(ctx, job)
}

func buildSecretScanProviders(cfg config.Config, log zerolog.Logger) []secretscan.SecretScanProvider {
	providers := make([]secretscan.SecretScanProvider, 0, len(cfg.SecretScan.Providers))
	for _, name := range cfg.SecretScan.Providers {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "kingfisher":
			provider, err := secretscan.NewKingfisherProvider(log, secretscan.KingfisherOptions{
				Jobs:         cfg.SecretScan.KingfisherJobs,
				RuleCacheDir: cfg.SecretScan.RuleCacheDir,
				Validate:     cfg.SecretScan.ValidateOnScan,
			})
			if err != nil {
				// Missing binary must not fail startup: an API-only pod without
				// kingfisher still serves; the worker image carries the binary.
				log.Warn().Err(err).Msg("secret scan provider kingfisher unavailable, skipping")
				continue
			}
			providers = append(providers, provider)
		case "gitleaks", "betterleaks", "trufflehog":
			log.Warn().Str("provider", name).Msg("legacy secret scan provider was removed in ADR-063; configure \"kingfisher\" instead")
			continue
		default:
			log.Warn().Str("provider", name).Msg("unknown secret scan provider, skipping")
		}
	}
	if len(providers) > 0 {
		providers = append(providers, secretscan.NewHibouTokenProvider(log))
	}
	return providers
}

func (s *Server) runSecretScanLoop(ctx context.Context) {
	s.runSecretScanPass(ctx)

	ticker := time.NewTicker(s.cfg.SecretScan.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runSecretScanPass(ctx)
		}
	}
}

// runSecretScanPass dispatches jobs until the queue is empty or every
// concurrency slot is busy. Scale-out is worker replicas, not goroutines: the
// slots bound clone disk and CPU per pod.
func (s *Server) runSecretScanPass(ctx context.Context) {
	s.failExhaustedSecretScanJobs(ctx)
	for {
		started, err := s.startNextSecretScanJob(ctx)
		if err != nil {
			s.log.Error().Err(err).Msg("secret scan pass failed")
			return
		}
		if !started {
			return
		}
	}
}

// failExhaustedSecretScanJobs closes jobs that ran out of attempts without a
// worker ever reporting a result and records terminal failure telemetry on any
// attached placeholder snapshot. Best effort: a failure here must not stop the
// pass from claiming work.
func (s *Server) failExhaustedSecretScanJobs(ctx context.Context) {
	if s.queries == nil || s.secretScanner == nil || s.isDraining() {
		return
	}
	maxAttempts := int32(s.cfg.SecretScan.MaxAttempts) // #nosec G115 -- validated 1..100 at config load
	closed, err := s.queries.FailExhaustedSecretScanJobs(ctx, maxAttempts)
	if err != nil {
		s.log.Warn().Err(err).Msg("fail exhausted secret scan jobs")
		return
	}
	if len(closed) == 0 {
		return
	}
	for _, job := range closed {
		metrics.SecretScansTotal.WithLabelValues(job.Mode, "failed").Inc()
		if job.SnapshotID != nil {
			incremental := job.Mode == store.SecretScanModeIncremental && job.FromCommit != "" && job.FromCommit != gitZeroSHA
			s.recordSecretScanRun(ctx, *job.SnapshotID, job, incremental, 0, errors.New(job.LastError))
			s.reconcileFindingPresenceLate(ctx, *job.SnapshotID)
		}
	}
	s.log.Warn().Int("jobs", len(closed)).Int32("max_attempts", maxAttempts).Msg("secret scan jobs failed after exhausting attempts without a result")
}

func (s *Server) startNextSecretScanJob(ctx context.Context) (bool, error) {
	if s.secretScanner == nil || s.secretScanSlots == nil || s.isDraining() {
		return false, nil
	}

	// Acquire an overall worker slot before hitting PostgreSQL, then acquire a
	// lane slot BEFORE claiming from SQL so we never claim a job only to find
	// its lane full (and never risk releasing claims owned by sibling workers).
	select {
	case s.secretScanSlots <- struct{}{}:
	default:
		return false, nil
	}
	releaseOverall := func() { <-s.secretScanSlots }

	releaseBudget, err := s.reserveWorkerBudget(secretScanBudgetRequest())
	maxAttempts := int32(s.cfg.SecretScan.MaxAttempts) // #nosec G115 -- validated 1..100 at config load
	if errors.Is(err, workerbudget.ErrNoCapacity) {
		releaseOverall()
		return false, nil
	}
	if errors.Is(err, workerbudget.ErrTooLarge) {
		job, claimErr := s.queries.ClaimNextSecretScanJob(ctx, s.artifactWorkerID, time.Now().Add(s.artifactProcessingLeaseDuration()), maxAttempts)
		releaseOverall()
		if claimErr != nil || job == nil {
			return false, claimErr
		}
		_, _ = s.queries.FailSecretScanJob(ctx, job.ID, s.artifactWorkerID, err.Error(), true)
		return false, err
	}
	if err != nil {
		releaseOverall()
		return false, err
	}

	if s.secretScanInteractiveSlots == nil && s.secretScanBulkSlots == nil {
		job, err := s.queries.ClaimNextSecretScanJob(ctx, s.artifactWorkerID, time.Now().Add(s.artifactProcessingLeaseDuration()), maxAttempts)
		if err != nil || job == nil {
			releaseBudget()
			releaseOverall()
			return false, err
		}
		metrics.WorkerQueueWait.WithLabelValues("secret_scan", job.Mode).Observe(time.Since(job.CreatedAt).Seconds())
		go func() {
			defer releaseOverall()
			defer releaseBudget()
			s.processClaimedSecretScanJob(ctx, job)
		}()
		return true, nil
	}

	if s.secretScanInteractiveSlots != nil {
		select {
		case s.secretScanInteractiveSlots <- struct{}{}:
			job, err := s.queries.ClaimNextSecretScanJobForMode(ctx, s.artifactWorkerID, time.Now().Add(s.artifactProcessingLeaseDuration()), maxAttempts, store.SecretScanModeIncremental)
			if err != nil {
				<-s.secretScanInteractiveSlots
				releaseBudget()
				releaseOverall()
				return false, err
			}
			if job != nil {
				metrics.WorkerQueueWait.WithLabelValues("secret_scan", job.Mode).Observe(time.Since(job.CreatedAt).Seconds())
				go func() {
					defer releaseOverall()
					defer releaseBudget()
					defer func() { <-s.secretScanInteractiveSlots }()
					s.processClaimedSecretScanJob(ctx, job)
				}()
				return true, nil
			}
			<-s.secretScanInteractiveSlots
		default:
		}
	}

	if s.secretScanBulkSlots != nil {
		select {
		case s.secretScanBulkSlots <- struct{}{}:
			job, err := s.queries.ClaimNextSecretScanJobForMode(ctx, s.artifactWorkerID, time.Now().Add(s.artifactProcessingLeaseDuration()), maxAttempts, store.SecretScanModeFull)
			if err != nil {
				<-s.secretScanBulkSlots
				releaseBudget()
				releaseOverall()
				return false, err
			}
			if job != nil {
				metrics.WorkerQueueWait.WithLabelValues("secret_scan", job.Mode).Observe(time.Since(job.CreatedAt).Seconds())
				go func() {
					defer releaseOverall()
					defer releaseBudget()
					defer func() { <-s.secretScanBulkSlots }()
					s.processClaimedSecretScanJob(ctx, job)
				}()
				return true, nil
			}
			<-s.secretScanBulkSlots
		default:
		}
	}

	releaseBudget()
	releaseOverall()
	return false, nil
}

func (s *Server) processClaimedSecretScanJob(ctx context.Context, job *store.SecretScanJob) {
	started := time.Now()
	// Recorded on every exit path, including abandonment, so a worker that keeps
	// losing claims is visible instead of just quiet.
	defer func() { metrics.SecretScanDuration.WithLabelValues(job.Mode).Observe(time.Since(started).Seconds()) }()

	lease := worker.LeaseFunc(func(leaseCtx context.Context, expiresAt time.Time) (bool, error) {
		return s.queries.RenewSecretScanJobClaim(leaseCtx, job.ID, s.artifactWorkerID, expiresAt)
	})

	err := worker.Run(ctx, lease, worker.Config{
		LeaseDuration:     s.cfg.Worker.LeaseDuration,
		HeartbeatInterval: s.cfg.Worker.HeartbeatInterval,
	}, func(runCtx context.Context) error {
		// The timeout bounds a hung-but-alive scan; the lease covers a dead
		// worker. Independent — a long scan renews its lease and is legal.
		scanCtx, cancel := context.WithTimeout(runCtx, s.cfg.SecretScan.Timeout)
		defer cancel()
		err := secretScanExecuteHook(scanCtx, s, job)
		// exec.CommandContext kills the scanner with SIGKILL on the deadline,
		// so its error only says "signal: killed". Name the real cause.
		if err != nil && errors.Is(scanCtx.Err(), context.DeadlineExceeded) && runCtx.Err() == nil {
			return fmt.Errorf("%w after %s (secret_scan.timeout): %w", errSecretScanTimedOut, s.cfg.SecretScan.Timeout, err)
		}
		return err
	})

	switch {
	case worker.IsClaimLost(err):
		metrics.SecretScansTotal.WithLabelValues(job.Mode, "abandoned").Inc()
		s.log.Warn().Str("job_id", job.ID.String()).Str("worker_id", s.artifactWorkerID).Msg("secret scan abandoned after claim ownership was lost")
	case errors.Is(err, errSecretScanSkipped):
		metrics.SecretScansTotal.WithLabelValues(job.Mode, "skipped").Inc()
		if _, completeErr := s.queries.CompleteSecretScanJob(ctx, job.ID, s.artifactWorkerID); completeErr != nil {
			s.log.Error().Err(completeErr).Str("job_id", job.ID.String()).Msg("finalize skipped secret scan")
		}
		s.log.Warn().Err(err).Str("job_id", job.ID.String()).Str("repo_id", job.RepoID.String()).Msg("secret scan skipped")
	case err != nil:
		metrics.SecretScansTotal.WithLabelValues(job.Mode, "failed").Inc()
		// ErrBranchNotFound: the branch is gone and its last commit is no longer
		// served. A real coverage gap, so it stays a visible failure, but no
		// retry can bring the commit back.
		markFinished := int(job.Attempts) >= s.cfg.SecretScan.MaxAttempts || errors.Is(err, errSecretScanTimedOut) || errors.Is(err, secretscan.ErrBranchNotFound)
		if _, failErr := s.queries.FailSecretScanJob(ctx, job.ID, s.artifactWorkerID, truncateSecretScanError(err), markFinished); failErr != nil {
			s.log.Error().Err(failErr).Str("job_id", job.ID.String()).Msg("finalize failed secret scan")
		}
		s.log.Error().Err(err).Str("job_id", job.ID.String()).Str("repo_id", job.RepoID.String()).Bool("mark_finished", markFinished).Msg("secret scan failed")
	default:
		metrics.SecretScansTotal.WithLabelValues(job.Mode, "complete").Inc()
		if _, completeErr := s.queries.CompleteSecretScanJob(ctx, job.ID, s.artifactWorkerID); completeErr != nil {
			s.log.Error().Err(completeErr).Str("job_id", job.ID.String()).Msg("finalize completed secret scan")
		}
	}
}

func (s *Server) executeSecretScanJob(ctx context.Context, job *store.SecretScanJob) error {
	repo, err := s.queries.GetRepositoryByID(ctx, job.RepoID)
	if err != nil {
		return fmt.Errorf("load repository: %w", err)
	}
	if repo == nil {
		return fmt.Errorf("%w: repository %s no longer exists", errSecretScanSkipped, job.RepoID)
	}

	provider, ok := s.forges[repo.Provider]
	if !ok {
		return fmt.Errorf("no forge provider configured for %q", repo.Provider)
	}

	target, err := s.resolveSecretScanTarget(ctx, provider, repo)
	if err != nil {
		return err
	}

	if maxMB := s.cfg.SecretScan.MaxRepoMB; maxMB > 0 && target.sizeKB > 0 && target.sizeKB/1024 > int64(maxMB) {
		return fmt.Errorf("%w: repository %s is %dMB, over the secret_scan.max_repo_mb limit of %dMB", errSecretScanSkipped, repo.Slug, target.sizeKB/1024, maxMB)
	}

	var token string
	if auth, ok := provider.(forge.CloneAuthProvider); ok {
		token, err = auth.CloneToken(ctx, target.owner, target.name)
		if err != nil {
			// Minting can fail while the clone still succeeds (public repo,
			// installation missing or renamed). The clone is the authority:
			// attempt it tokenless and let a private repo fail with the
			// clone's own auth error instead of dying here.
			s.log.Warn().Err(err).Str("repo", repo.Slug).Str("owner", target.owner).Msg("clone token minting failed, attempting tokenless clone")
			token = ""
		}
	}

	snapshot, err := s.resolveSecretScanSnapshot(ctx, job, provider, target)
	if err != nil {
		return err
	}

	var mirrorCache *gitmirror.Cache
	var mirrorKey gitmirror.Key
	if s.gitMirror != nil {
		if bound, bindErr := s.queries.HasForgeRepositoryBinding(ctx, repo.ID); bindErr == nil && bound {
			binding, bindErr := s.queries.VerifiedForgeRepositoryTarget(ctx, repo.ID)
			if bindErr != nil {
				return fmt.Errorf("verify secret scan repository identity: %w", bindErr)
			}
			if strings.TrimSpace(binding.AccountID) != "" && strings.TrimSpace(binding.RepositoryID) != "" {
				mirrorCache = s.gitMirror
				mirrorKey = gitMirrorKey(repo, binding)
			}
		}
	}

	branch := strings.TrimPrefix(normalizeStoredRefName(job.RefName), "refs/heads/")
	incremental := job.Mode == store.SecretScanModeIncremental && job.FromCommit != "" && job.FromCommit != gitZeroSHA
	var created int
	if incremental {
		created, err = s.secretScanner.RunIncrementalScanWithOptions(ctx, repo.ID, snapshot.ID, secretscan.IncrementalScanOptions{
			CloneURL:      target.cloneURL,
			Branch:        branch,
			DefaultBranch: repo.DefaultBranch,
			FromCommit:    job.FromCommit,
			ToCommit:      job.ToCommit,
			AuthToken:     token,
			MirrorCache:   mirrorCache,
			MirrorKey:     mirrorKey,
		})
	} else {
		// A full job with no commit range on the default branch is a baseline
		// (enrolment, manual rescan): scan every branch so branch-only history
		// isn't dark forever. A rescan requested for another branch, and a
		// new-branch push, stay scoped to that branch: re-walking every branch
		// for one branch's retry repeats the baseline's work.
		allBranches := secretScanAllBranches(job, repo.DefaultBranch)
		//
		// The snapshot's commit is the branch head the job was queued for
		// (to_commit, else the ref's last known head). If the branch was
		// deleted before this claim — every merged PR branch behind a backlog —
		// that commit is scanned instead: deleting a branch does not delete its
		// commits from the forge, and after a squash merge no branch reaches them.
		created, err = s.secretScanner.RunFullScanWithOptions(ctx, repo.ID, snapshot.ID, secretscan.FullScanOptions{
			CloneURL:        target.cloneURL,
			Branch:          branch,
			DefaultBranch:   repo.DefaultBranch,
			AuthToken:       token,
			AllBranches:     allBranches,
			MirrorCache:     mirrorCache,
			MirrorKey:       mirrorKey,
			LastKnownCommit: snapshot.CommitSHA,
		})
	}
	if mirrorCache != nil {
		s.trimGitMirror(ctx)
	}
	s.recordSecretScanRun(ctx, snapshot.ID, job, incremental, created, err)
	s.reconcileFindingPresenceLate(ctx, snapshot.ID)
	if err != nil {
		return err
	}
	s.completeScanOnlySnapshot(ctx, repo.ID, snapshot)
	return nil
}

func secretScanAllBranches(job *store.SecretScanJob, defaultBranch string) bool {
	branch := strings.TrimPrefix(normalizeStoredRefName(job.RefName), "refs/heads/")
	defaultBranch = strings.TrimPrefix(normalizeStoredRefName(defaultBranch), "refs/heads/")
	return strings.TrimSpace(job.FromCommit) == "" && strings.TrimSpace(job.ToCommit) == "" &&
		(defaultBranch == "" || branch == defaultBranch)
}

// secretScanProducer is the producer key of server-side secret scanning
// (ADR-034 §2). One producer for all configured providers: findings are
// de-duplicated across providers, so a secret's scanner_name depends on which
// provider saw it first and cannot key its producer.
const secretScanProducer = "secret-scanning"

// recordSecretScanRun stores the scan's producer run. An incremental scan
// only looks at the pushed commits, so it is partial: secrets found earlier
// were not re-checked by it.
func (s *Server) recordSecretScanRun(ctx context.Context, snapshotID uuid.UUID, job *store.SecretScanJob, incremental bool, created int, scanErr error) {
	run := store.ProducerRunInput{
		Producer:      secretScanProducer,
		Scope:         store.ProducerScopeFull,
		ScopeDeclared: true,
		Outcome:       store.ProducerOutcomeCompleted,
		FindingCount:  created,
	}
	if incremental {
		run.Scope = store.ProducerScopePartial
		run.Outcome = store.ProducerOutcomePartial
		detail := fmt.Sprintf("incremental scan of commits %s..%s", shortSHA(job.FromCommit), shortSHA(job.ToCommit))
		run.Detail = &detail
	}
	if scanErr != nil {
		run.Outcome = store.ProducerOutcomeFailed
		detail := truncateSecretScanError(scanErr)
		run.Detail = &detail
	}
	if _, err := s.queries.UpsertSnapshotProducerRun(ctx, snapshotID, run); err != nil {
		s.log.Warn().Err(err).Str("snapshot", snapshotID.String()).Msg("record secret scan producer run")
	}
}

func shortSHA(sha string) string {
	sha = strings.TrimSpace(sha)
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

type secretScanTarget struct {
	owner    string
	name     string
	cloneURL string
	sizeKB   int64
}

// resolveSecretScanTarget prefers the mirrored forge_repositories row and falls
// back to a live provider call, which also supplies the size when the forge
// reports one.
//
// The owner decides which installation token clones the repository, so it is
// checked against the org's bound forge account before any forge call and
// again after the live refresh: an enrolment row pointing at another tenant's
// repository must never get a full-history clone (security audit §3.1/§3.2).
func (s *Server) resolveSecretScanTarget(ctx context.Context, provider forge.Provider, repo *store.Repository) (secretScanTarget, error) {
	org, err := s.queries.GetOrganizationByID(ctx, repo.OrgID)
	if err != nil {
		return secretScanTarget{}, fmt.Errorf("load organization: %w", err)
	}
	if org == nil {
		return secretScanTarget{}, fmt.Errorf("%w: organization %s no longer exists", errSecretScanSkipped, repo.OrgID)
	}
	target, err := s.mirroredSecretScanTarget(ctx, org, repo)
	if err != nil {
		return secretScanTarget{}, err
	}
	if err := secretScanOwnerBound(org, repo, target.owner); err != nil {
		return secretScanTarget{}, err
	}

	// No mirrored URL: derive it from owner/name before asking the forge API.
	// The API call must never be load-bearing here — it runs anonymous when
	// token minting fails, and anonymous GitHub is 60 requests/hour, which
	// terminally failed every scan of a repo that had no mirrored row.
	if target.cloneURL == "" {
		if derivable, ok := provider.(forge.CloneURLProvider); ok {
			target.cloneURL = derivable.CloneURL(target.owner, target.name)
		}
	}

	needsLive := target.cloneURL == "" || s.cfg.SecretScan.MaxRepoMB > 0
	if needsLive {
		if err := s.refreshSecretScanTargetFromForge(ctx, provider, repo, &target); err != nil {
			return secretScanTarget{}, err
		}
		// A transferred repository reports its new owner: re-check it.
		if err := secretScanOwnerBound(org, repo, target.owner); err != nil {
			return secretScanTarget{}, err
		}
	}
	cloneURL, err := trustedCloneURL(provider, target.owner, target.name, target.cloneURL)
	if err != nil {
		return secretScanTarget{}, fmt.Errorf("resolve clone url for repository %s: %w", repo.Slug, err)
	}
	target.cloneURL = cloneURL
	return target, nil
}

// trustedCloneURL derives the canonical clone URL from provider when it
// implements forge.CloneURLProvider and verifies any candidate URL shares the
// exact configured scheme and host (with no embedded credentials) before a
// clone token is ever attached.
func trustedCloneURL(provider forge.Provider, owner, name, candidate string) (string, error) {
	if derivable, ok := provider.(forge.CloneURLProvider); ok {
		derived := derivable.CloneURL(owner, name)
		if derived == "" {
			return "", errors.New("unable to derive trusted clone URL from forge provider")
		}
		if candidate != "" {
			du, derr := url.Parse(derived)
			cu, cerr := url.Parse(candidate)
			if derr != nil || cerr != nil || cu.User != nil ||
				!strings.EqualFold(du.Scheme, cu.Scheme) ||
				!strings.EqualFold(du.Host, cu.Host) {
				return "", fmt.Errorf("clone URL %q does not match trusted forge origin", candidate)
			}
		}
		return derived, nil
	}
	if strings.TrimSpace(candidate) == "" {
		return "", errors.New("repository has no clone URL")
	}
	return candidate, nil
}

func secretScanOwnerBound(org *store.Organization, repo *store.Repository, owner string) error {
	if org.OwnsForgeOwner(owner) {
		return nil
	}
	return fmt.Errorf("%w: repository %s owner %q is not the forge account bound to organization %s", errSecretScanSkipped, repo.Slug, owner, org.Slug)
}

// mirroredSecretScanTarget reads owner/name from the inventory row, else from
// the owner/name provider id, else from the org's bound forge account. Never
// from the org's display name, which any org admin can edit.
func (s *Server) mirroredSecretScanTarget(ctx context.Context, org *store.Organization, repo *store.Repository) (secretScanTarget, error) {
	target := secretScanTarget{}
	forgeRepo, err := s.queries.GetForgeRepositoryByProviderRepoID(ctx, repo.Provider, repo.ProviderID)
	if err != nil {
		return target, fmt.Errorf("load forge repository: %w", err)
	}
	if forgeRepo == nil {
		forgeRepo, err = s.queries.GetForgeRepositoryByProviderKey(ctx, repo.Provider, repo.ProviderID)
		if err != nil {
			return target, fmt.Errorf("load forge repository: %w", err)
		}
	}
	if forgeRepo != nil {
		target.owner = forgeRepo.Owner
		target.name = forgeRepo.Name
		if forgeRepo.HTMLURL != "" {
			target.cloneURL = strings.TrimRight(forgeRepo.HTMLURL, "/") + ".git"
		}
	}
	if target.owner == "" {
		if owner, name, ok := repoCoordinates(repo.ProviderID); ok {
			target.owner = owner
			if target.name == "" {
				target.name = name
			}
		}
	}
	if target.owner == "" {
		target.owner = org.BoundForgeAccount()
	}
	if target.name == "" {
		target.name = repo.Name
	}
	return target, nil
}

func (s *Server) refreshSecretScanTargetFromForge(ctx context.Context, provider forge.Provider, repo *store.Repository, target *secretScanTarget) error {
	live, err := provider.GetRepository(ctx, target.owner, target.name)
	if err != nil {
		if target.cloneURL == "" {
			return fmt.Errorf("resolve clone url for %s: %w", repo.Slug, err)
		}
		// Size stays unknown; the scan proceeds with the mirrored URL.
		s.log.Warn().Err(err).Str("repo", repo.Slug).Msg("could not fetch live repository for secret scan, using mirrored clone url")
		return nil
	}
	if live.CloneURL != "" {
		target.cloneURL = live.CloneURL
	}
	if live.Owner != "" {
		target.owner = live.Owner
	}
	if live.Name != "" {
		target.name = live.Name
	}
	target.sizeKB = live.SizeKB
	return nil
}

// resolveSecretScanSnapshot finds or creates the snapshot findings hang on.
// A push-triggered job usually has no snapshot: secret scans are not CI
// uploads. The snapshot is created as a pending placeholder — the same shape
// the PR webhook uses — so the CI upload for the commit adopts the row
// (uploads reuse pending run-less snapshots) instead of racing it with a
// duplicate, and so a just-pushed commit never masquerades as the ref's
// latest complete analysis. Scan-only repos complete the placeholder when
// the scan finishes (completeScanOnlySnapshot).
//
// An enrolment job knows even less: no ref row and no head SHA exist yet, so
// both are resolved from the forge rather than skipped.
func (s *Server) resolveSecretScanSnapshot(ctx context.Context, job *store.SecretScanJob, provider forge.Provider, target secretScanTarget) (*store.Snapshot, error) {
	if job.SnapshotID != nil {
		snapshot, err := s.queries.GetSnapshotByID(ctx, *job.SnapshotID)
		if err != nil {
			return nil, fmt.Errorf("load job snapshot: %w", err)
		}
		if snapshot != nil {
			return snapshot, nil
		}
	}

	ref, err := s.queries.GetRefByRepoAndName(ctx, job.RepoID, job.RefName, refTypeFromName(job.RefName))
	if err != nil {
		return nil, fmt.Errorf("load ref %s: %w", job.RefName, err)
	}

	commit, err := s.resolveSecretScanCommit(ctx, job, ref, provider, target)
	if err != nil {
		return nil, err
	}

	if ref == nil {
		ref, err = s.queries.UpsertRef(ctx, job.RepoID, job.RefName, refTypeFromName(job.RefName), store.UpsertRefOptions{LatestCommitSHA: &commit})
		if err != nil {
			return nil, fmt.Errorf("create ref %s: %w", job.RefName, err)
		}
	}

	snapshot, err := s.queries.GetSnapshotByRefCommit(ctx, ref.ID, commit)
	if err != nil {
		return nil, fmt.Errorf("load snapshot at %s: %w", commit, err)
	}
	if snapshot != nil {
		return snapshot, nil
	}
	snapshot, err = s.queries.CreatePlaceholderSnapshot(ctx, ref.ID, commit)
	if err != nil {
		return nil, fmt.Errorf("create snapshot at %s: %w", commit, err)
	}
	if snapshot == nil {
		// Lost a creation race (CI upload or another webhook); adopt the row.
		snapshot, err = s.queries.GetSnapshotByRefCommit(ctx, ref.ID, commit)
		if err != nil || snapshot == nil {
			return nil, fmt.Errorf("load raced snapshot at %s: %w", commit, err)
		}
	}
	return snapshot, nil
}

// completeScanOnlySnapshot keeps scan findings readable on repos that never
// upload: with no CI to adopt and finalize the pending placeholder, the
// findings would hang on a snapshot data views never resolve. On repos with
// upload history the placeholder is left pending for CI to adopt — that is
// what keeps a just-pushed commit out of the "latest complete" data views
// until its analysis actually lands.
func (s *Server) completeScanOnlySnapshot(ctx context.Context, repoID uuid.UUID, snapshot *store.Snapshot) {
	if snapshot == nil || snapshot.Status != store.SnapshotStatusPending {
		return
	}
	hasUploads, err := s.queries.RepoHasUploadActivity(ctx, repoID)
	if err != nil {
		s.log.Warn().Err(err).Str("repo_id", repoID.String()).Str("snapshot_id", snapshot.ID.String()).Msg("check repo upload activity after secret scan")
		return
	}
	if hasUploads {
		return
	}
	if _, err := s.queries.CompleteSnapshot(ctx, snapshot.ID); err != nil && !errors.Is(err, store.ErrSnapshotNotCompletable) {
		s.log.Warn().Err(err).Str("snapshot_id", snapshot.ID.String()).Msg("complete scan-only snapshot")
	}
}

// maybeEnqueueSecretScan records a job for a push; the clone happens on
// whichever worker claims it, never on the webhook path. Enqueue is gated on
// config alone — the API pod may lack the kingfisher binary, the worker has it.
func (s *Server) maybeEnqueueSecretScan(ctx context.Context, repo *store.Repository, refType store.RefType, refName string, event forge.PushEvent) error {
	if !s.cfg.SecretScan.Enabled || !s.cfg.SecretScan.OnPush {
		return nil
	}
	if refType != store.RefTypeBranch {
		return nil
	}
	after := strings.TrimSpace(event.After)
	if after == "" || after == gitZeroSHA {
		// Branch deletion: nothing to scan.
		return nil
	}

	mode := store.SecretScanModeIncremental
	from := strings.TrimSpace(event.Before)
	if from == "" || from == gitZeroSHA {
		// New branch or unknown base: no range to diff against.
		mode = store.SecretScanModeFull
		from = ""
	}

	if err := s.queries.EnqueueObservedSecretScan(ctx, store.EnqueueSecretScanJobParams{
		RepoID:     repo.ID,
		RefName:    refName,
		Mode:       mode,
		FromCommit: from,
		ToCommit:   after,
	}, version.Version+":"+strings.Join(s.cfg.SecretScan.Providers, ",")); err != nil {
		s.log.Error().Err(err).Str("repo_id", repo.ID.String()).Str("ref", refName).Msg("enqueue secret scan job")
		return err
	}
	return nil
}

func (s *Server) resolveSecretScanCommit(ctx context.Context, job *store.SecretScanJob, ref *store.Ref, provider forge.Provider, target secretScanTarget) (string, error) {
	if commit := strings.TrimSpace(job.ToCommit); commit != "" {
		return commit, nil
	}
	if ref != nil && ref.LatestCommitSHA != nil {
		if commit := strings.TrimSpace(*ref.LatestCommitSHA); commit != "" {
			return commit, nil
		}
	}
	branch, err := provider.GetBranch(ctx, target.owner, target.name, strings.TrimPrefix(job.RefName, "refs/heads/"))
	if err != nil {
		return "", fmt.Errorf("resolve head of %s: %w", job.RefName, err)
	}
	if branch == nil || strings.TrimSpace(branch.SHA) == "" {
		return "", fmt.Errorf("%w: branch %s has no head commit", errSecretScanSkipped, job.RefName)
	}
	return strings.TrimSpace(branch.SHA), nil
}

// enqueueEnrollmentSecretScan baselines a newly enrolled repository with one
// full-history scan of its default branch. Best-effort: enrolment must succeed
// regardless, and the first push covers the gap.
func (s *Server) enqueueEnrollmentSecretScan(ctx context.Context, repo *store.Repository) {
	if !s.cfg.SecretScan.Enabled || repo == nil {
		return
	}
	refName := normalizeStoredRefName(strings.TrimSpace(repo.DefaultBranch))
	if refName == "" {
		return
	}
	if _, err := s.queries.EnqueueSecretScanJob(ctx, store.EnqueueSecretScanJobParams{
		RepoID:  repo.ID,
		RefName: refName,
		Mode:    store.SecretScanModeFull,
	}); err != nil {
		s.log.Error().Err(err).Str("repo_id", repo.ID.String()).Msg("enqueue enrolment secret scan")
	}
}

// handleTriggerSecretScan enqueues a full scan of a branch (default branch
// unless ?ref= names another). It only records the job — the clone happens on
// whichever worker claims it, so this stays cheap on the API pod.
func (s *Server) handleTriggerSecretScan(w http.ResponseWriter, r *http.Request) {
	org, repo, user, ok := s.loadAuthorizedRepoWithUser(w, r, true)
	if !ok {
		return
	}

	if !s.cfg.SecretScan.Enabled {
		api.JSONError(w, http.StatusConflict, "secret scanning is not enabled")
		return
	}

	refName := strings.TrimSpace(r.URL.Query().Get("ref"))
	if refName == "" {
		refName = repo.DefaultBranch
	}
	refName = normalizeStoredRefName(refName)
	if refName == "" || refTypeFromName(refName) != store.RefTypeBranch {
		api.JSONError(w, http.StatusBadRequest, "secret scans run on branches; pass a branch ref")
		return
	}

	job, err := s.queries.EnqueueSecretScanJob(r.Context(), store.EnqueueSecretScanJobParams{
		RepoID:  repo.ID,
		RefName: refName,
		Mode:    store.SecretScanModeFull,
	})
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to enqueue secret scan")
		return
	}

	s.writeRepositoryAuditLog(r, user, org.ID, repo.ID, audit.ActionScanTrigger, map[string]any{
		"job_id": job.ID.String(), "ref": refName, "mode": job.Mode,
	})

	api.JSON(w, http.StatusAccepted, struct {
		JobID  uuid.UUID `json:"job_id"`
		Ref    string    `json:"ref"`
		Mode   string    `json:"mode"`
		Status string    `json:"status"`
	}{JobID: job.ID, Ref: refName, Mode: job.Mode, Status: job.Status})
}

// handleListSecretScanJobs surfaces recent jobs so a queued-but-failing scan
// is visible (binary missing, clone auth, oversized repo) instead of silently
// producing no findings.
func (s *Server) handleListSecretScanJobs(w http.ResponseWriter, r *http.Request) {
	_, repo, ok := s.loadAuthorizedRepo(r, w)
	if !ok {
		return
	}
	jobs, err := s.queries.ListSecretScanJobsByRepo(r.Context(), repo.ID, 20)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to list secret scan jobs")
		return
	}
	api.JSON(w, http.StatusOK, jobs)
}

const maxSecretCheckPatchBytes = 1 << 20

// handleSecretScanCheck is the synchronous push-check path (ADR-010): a
// pre-receive hook or the CLI submits the patch content — the commits exist
// nowhere Hibou can clone — and gets a verdict. Persists nothing.
func (s *Server) handleSecretScanCheck(w http.ResponseWriter, r *http.Request) {
	if !s.hasPrincipal(r) {
		api.JSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	// Deliberately unbound to an org/repo: the verdict concerns only the
	// caller's own submitted patch and nothing is persisted, so secrets:read is
	// the whole requirement — pre-receive hooks cannot reliably name hibou
	// slugs. This makes secrets:read include push-check compute; documented in
	// docs/api-tokens.md.
	if !s.enforceTokenCapability(w, r, apitoken.CapSecrets, apitoken.AccessRead, "", "") {
		return
	}
	if s.secretScanner == nil {
		api.JSONError(w, http.StatusConflict, "secret scanning is not available on this server")
		return
	}

	patch, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSecretCheckPatchBytes))
	if err != nil {
		api.JSONError(w, http.StatusRequestEntityTooLarge, "patch exceeds the 1MB check limit; rely on the post-push scan")
		return
	}

	// The caller's push is blocked waiting, so this path gets its own small
	// limiter — never the worker slots — and refuses instead of queueing.
	// Fail-open vs fail-closed on a refusal is the hook's decision.
	select {
	case s.secretCheckSlots <- struct{}{}:
		defer func() { <-s.secretCheckSlots }()
	default:
		api.JSONError(w, http.StatusServiceUnavailable, "secret check is at capacity, retry or fail open")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.SecretScan.Timeout)
	defer cancel()
	findings, err := s.secretScanner.CheckPatch(ctx, patch)
	if errors.Is(err, secretscan.ErrPatchTooLarge) {
		api.JSONError(w, http.StatusRequestEntityTooLarge, "patch touches too many files or lines for a pre-push check; rely on the post-push scan")
		return
	}
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "secret check failed: "+truncateSecretScanError(err))
		return
	}

	results := make([]secretCheckFinding, 0, len(findings))
	for _, finding := range findings {
		results = append(results, secretCheckFinding{
			Tool:       finding.Tool,
			RuleID:     finding.RuleID,
			Severity:   finding.Severity,
			FilePath:   finding.FilePath,
			Line:       finding.StartLine,
			SecretType: finding.SecretType,
			Verified:   finding.Verified,
		})
	}
	api.JSON(w, http.StatusOK, secretCheckResponse{Block: len(results) > 0, Findings: results})
}

// secretCheckFinding never carries the secret itself, nor its hash: the
// pusher already has the secret, and a hash would only feed offline guessing.
type secretCheckFinding struct {
	Tool       string `json:"tool"`
	RuleID     string `json:"rule_id"`
	Severity   string `json:"severity"`
	FilePath   string `json:"file_path"`
	Line       int32  `json:"line"`
	SecretType string `json:"secret_type"`
	Verified   bool   `json:"verified"`
}

type secretCheckResponse struct {
	Block    bool                 `json:"block"`
	Findings []secretCheckFinding `json:"findings"`
}

// releaseSecretScanClaims hands unfinished jobs back on shutdown. In-flight
// scans are already cancelled with the runtime context; a late owner-guarded
// Complete/Fail no-ops once the claim is cleared, and a re-run is safe because
// ingest dedups by fingerprint.
func (s *Server) releaseSecretScanClaims(ctx context.Context) error {
	if s.queries == nil || s.secretScanner == nil || strings.TrimSpace(s.artifactWorkerID) == "" {
		return nil
	}
	count, err := s.queries.ReleaseSecretScanJobClaims(ctx, s.artifactWorkerID)
	if err != nil {
		return fmt.Errorf("release secret scan claims: %w", err)
	}
	if count > 0 {
		s.log.Info().Int64("released_claims", count).Str("worker_id", s.artifactWorkerID).Msg("released secret scan claims during shutdown")
	}
	return nil
}

func truncateSecretScanError(err error) string {
	message := err.Error()
	if len(message) > maxSecretScanErrorLen {
		return message[:maxSecretScanErrorLen]
	}
	return message
}

package server

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hibouhq/hibou/internal/gitexec"
	"github.com/hibouhq/hibou/internal/gitmirror"
	"github.com/hibouhq/hibou/internal/metrics"
	"github.com/hibouhq/hibou/internal/secretscan"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/workerbudget"
)

// mirrorTrimTimeout bounds the post-job LRU sweep so a slow disk walk
// cannot hold a worker slot long after its job finished.
const mirrorTrimTimeout = 30 * time.Second

const mirrorMaintainInterval = 1 * time.Hour

var scratchHighWaterBytes atomic.Int64

// gitMirrorKey binds a cache entry to the organization, repository and
// verified forge identity. A transfer or rebind lands on a fresh entry.
func gitMirrorKey(repo *store.Repository, binding *store.ForgeRepositoryTarget) gitmirror.Key {
	return gitmirror.Key{
		Organization: repo.OrgID,
		Repository:   repo.ID,
		Binding:      repo.Provider + "\x00" + binding.AccountID + "\x00" + binding.RepositoryID,
	}
}

// canUseGitMirror reports whether a request may go through the shared
// cache: it is configured, the repository has a verified forge binding,
// and the target is a full immutable commit ID.
func (s *Server) canUseGitMirror(binding *store.ForgeRepositoryTarget, commit string) bool {
	if s.gitMirror == nil || binding == nil {
		return false
	}
	if strings.TrimSpace(binding.AccountID) == "" || strings.TrimSpace(binding.RepositoryID) == "" {
		return false
	}
	return isFullCommitID(commit)
}

func isFullCommitID(commit string) bool {
	if len(commit) != 40 && len(commit) != 64 {
		return false
	}
	for _, c := range commit {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// mirrorManifests materializes the selected files of commit from the shared
// mirror, fetching the commit under the writer lock on a miss. The caller
// has already verified the live forge identity and minted token for this
// job; a cache hit proves object availability only.
func (s *Server) mirrorManifests(ctx context.Context, key gitmirror.Key, scratch, cloneURL, token, commit string, selectPath func(string) bool) (*secretscan.ManifestCheckout, error) {
	return s.mirrorCheckout(ctx, "dep_extraction", key, scratch, cloneURL, token, commit, selectPath, secretscan.ManifestsFromMirror)
}

// mirrorManagedRepo materializes a minimal local Git repository at commit
// from the shared mirror for managed remediation.
func (s *Server) mirrorManagedRepo(ctx context.Context, key gitmirror.Key, scratch, cloneURL, token, commit string, selectPath func(string) bool) (*secretscan.ManifestCheckout, error) {
	return s.mirrorCheckout(ctx, "managed_remediation", key, scratch, cloneURL, token, commit, selectPath, secretscan.ManagedRepoFromMirror)
}

func (s *Server) mirrorCheckout(
	ctx context.Context,
	engine string,
	key gitmirror.Key,
	scratch, cloneURL, token, commit string,
	selectPath func(string) bool,
	materialize func(context.Context, gitexec.Config, string, string, func(string) bool) (*secretscan.ManifestCheckout, error),
) (*secretscan.ManifestCheckout, error) {
	started := time.Now()
	var fetched atomic.Bool
	populate := func(ctx context.Context, dir, commit string) error {
		fetched.Store(true)
		return secretscan.FetchMirrorCommit(ctx, dir, scratch, cloneURL, token, commit)
	}
	var checkout *secretscan.ManifestCheckout
	err := s.gitMirror.WithCommit(ctx, key, commit, populate, func(ctx context.Context, repo gitexec.Config) error {
		var err error
		checkout, err = materialize(ctx, repo, scratch, commit, selectPath)
		return err
	})
	metrics.GitMirrorLockWait.WithLabelValues(engine).Observe(time.Since(started).Seconds())
	switch {
	case err != nil:
		metrics.GitMirrorRequests.WithLabelValues(engine, "error").Inc()
	case fetched.Load():
		metrics.GitMirrorRequests.WithLabelValues(engine, "miss").Inc()
	default:
		metrics.GitMirrorRequests.WithLabelValues(engine, "hit").Inc()
	}
	s.trimGitMirror(ctx)
	if err != nil {
		checkout.Close()
		return nil, err
	}
	return checkout, nil
}

// trimGitMirror evicts idle entries above the configured byte budget.
// Busy entries are skipped; a budget that cannot be met is logged rather
// than failing the job that already holds its result.
func (s *Server) trimGitMirror(ctx context.Context) {
	if s.gitMirror == nil {
		return
	}
	trimCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mirrorTrimTimeout)
	defer cancel()
	if err := s.gitMirror.Trim(trimCtx, s.cfg.GitMirror.MaxBytes); err != nil {
		event := s.log.Warn().Err(err).Int64("max_bytes", s.cfg.GitMirror.MaxBytes)
		if errors.Is(err, gitmirror.ErrCapacity) {
			event.Msg("git mirror cache above budget; busy entries were kept")
		} else {
			event.Msg("git mirror cache trim failed")
		}
	}
	metrics.GitMirrorUsageBytes.Set(float64(s.gitMirror.UsageBytes()))
}

func (s *Server) runGitMirrorMaintenanceLoop(ctx context.Context) {
	s.maintainGitMirror(ctx)
	ticker := time.NewTicker(mirrorMaintainInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.maintainGitMirror(ctx)
		}
	}
}

func (s *Server) maintainGitMirror(ctx context.Context) {
	if s.gitMirror == nil {
		return
	}
	if err := s.gitMirror.Maintain(ctx, s.cfg.GitMirror.PinMaxAge); err != nil && !errors.Is(err, context.Canceled) {
		s.log.Warn().Err(err).Msg("git mirror maintenance failed")
	}
	metrics.GitMirrorUsageBytes.Set(float64(s.gitMirror.UsageBytes()))
}

func (s *Server) reserveWorkerBudget(req workerbudget.Request) (func(), error) {
	if s.workerBudget == nil {
		return func() {}, nil
	}
	rel, err := s.workerBudget.TryReserve(req)
	if err != nil {
		return nil, err
	}
	used, _ := s.workerBudget.Snapshot()
	totalDisk := used.DiskBytes + s.gitMirror.UsageBytes()
	for {
		prev := scratchHighWaterBytes.Load()
		if totalDisk <= prev || scratchHighWaterBytes.CompareAndSwap(prev, totalDisk) {
			break
		}
	}
	if totalDisk > 0 {
		metrics.WorkerScratchHighWaterBytes.Set(float64(scratchHighWaterBytes.Load()))
	}
	return rel, nil
}

func depExtractionBudgetRequest() workerbudget.Request {
	return workerbudget.Request{
		Engine:    "dep_extraction",
		MilliCPU:  250,
		MemBytes:  256 << 20,
		DiskBytes: 128 << 20,
	}
}

func secretScanBudgetRequest() workerbudget.Request {
	return workerbudget.Request{
		Engine:    "secret_scan",
		MilliCPU:  500,
		MemBytes:  512 << 20,
		DiskBytes: 512 << 20,
	}
}

func fouineScanBudgetRequest() workerbudget.Request {
	return workerbudget.Request{
		Engine:    "fouine",
		MilliCPU:  1000,
		MemBytes:  1 << 30,
		DiskBytes: 512 << 20,
	}
}

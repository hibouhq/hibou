package server

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/depinventory"
	"github.com/hibouhq/hibou/internal/events"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/store"
)

type forgeCheckpoint struct {
	Cache            forge.ResponseCache               `json:"cache,omitempty"`
	Refs             []forge.RefObservation            `json:"refs,omitempty"`
	PRs              []forge.PullRequestEvent          `json:"prs,omitempty"`
	UnreadablePRs    []int                             `json:"unreadable_prs,omitempty"`
	Releases         []forge.ReleaseObservation        `json:"releases,omitempty"`
	Installations    []store.ForgeInstallationSnapshot `json:"installations,omitempty"`
	Note             string                            `json:"note,omitempty"`
	GatePending      bool                              `json:"gate_pending,omitempty"`
	BuildOffset      int                               `json:"build_offset,omitempty"`
	Initialized      bool                              `json:"initialized,omitempty"`
	AnalysisRevision string                            `json:"analysis_revision,omitempty"`
}

// forgeAnalysisRevision identifies the scanner settings that decide whether
// already-tracked refs need new background jobs queued. It intentionally omits
// the binary version so routine upgrades do not re-queue full secret scans for
// every branch of every repository.
func (s *Server) forgeAnalysisRevision() string {
	return fmt.Sprintf("%t|%t|%q|%t|%t|%s",
		s.cfg.SecretScan.Enabled, s.cfg.SecretScan.OnPush, s.cfg.SecretScan.Providers,
		s.cfg.DepInventory.Enabled, s.cfg.DepInventory.OnPush, depinventory.Version)
}

// sameAnalysisRevision reports whether a stored checkpoint's revision matches
// the current one, treating legacy "<version>|<config>" checkpoints as equal
// when the scanner configuration portion is unchanged.
func sameAnalysisRevision(previous, current string) bool {
	if previous == current {
		return true
	}
	if _, rest, ok := strings.Cut(previous, "|"); ok && rest == current {
		return true
	}
	return false
}

type forgeObservationSourceKey struct{}

const forgeDeliveryLockTimeout = 5 * time.Second

// errForgeDeliveryBusy: the provider's delivery lock is held by another
// connection. For the poller this is not a failure, only "not now".
var errForgeDeliveryBusy = errors.New("another replica is processing this forge")

// forgeRefApplyBatch bounds how many new or moved refs one refs
// reconciliation applies. Each one is handled like a push (ref, snapshot
// lookups, secret scan and dependency extraction jobs) inside the run's
// single transaction and time limit; a repository observed for the first
// time with thousands of branches and tags could never finish, rolled back
// and started over on every attempt. The rest is applied by the next runs.
const forgeRefApplyBatch = 200

func (s *Server) forgeEventConfig(id string) config.ForgeConfig {
	for _, fc := range s.cfg.Forges {
		if fc.ID == id {
			return fc
		}
	}
	return config.ForgeConfig{ID: id}
}

func (s *Server) lockForgeDelivery(ctx context.Context, provider string, try bool) (func(), error) {
	if s.db == nil || !s.forgeEventConfig(provider).PollingEnabled() {
		return func() {}, nil
	}
	acquire, cancel := context.WithTimeout(ctx, forgeDeliveryLockTimeout)
	defer cancel()
	conn, err := s.db.Conn(acquire)
	if err != nil {
		return nil, err
	}
	key := "forge-delivery:" + provider
	if try {
		var locked bool
		err = conn.QueryRowContext(acquire, `SELECT pg_try_advisory_lock(hashtextextended($1,0))`, key).Scan(&locked)
		if err == nil && !locked {
			_ = conn.Close()
			return nil, errForgeDeliveryBusy
		}
	} else {
		_, err = conn.ExecContext(acquire, `SELECT pg_advisory_lock(hashtextextended($1,0))`, key)
	}
	if err != nil {
		// A cancelled query may already have acquired the session lock.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = conn.Close()
		return nil, fmt.Errorf("acquire forge delivery lock: %w", errors.Join(err, acquire.Err()))
	}
	return func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), store.AdvisoryLockCleanupTimeout)
		defer cancel()
		var released bool
		err := conn.QueryRowContext(cleanup, `SELECT pg_advisory_unlock(hashtextextended($1,0))`, key).Scan(&released)
		if err == nil && !released {
			err = errors.New("connection no longer owns forge delivery lock")
		}
		if err != nil {
			s.log.Error().Err(err).Str("provider", provider).Msg("release forge delivery lock")
			// A connection with a session lock must never return to the pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
	}, nil
}

func (s *Server) runForgeReconciliationLoop(ctx context.Context) {
	providers := []string{}
	for _, fc := range s.cfg.Forges {
		if !fc.PollingEnabled() {
			continue
		}
		providers = append(providers, fc.ID)
	}
	if len(providers) == 0 {
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	initialized := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		for _, provider := range providers {
			if initialized[provider] {
				continue
			}
			if err := s.queries.EnsureForgeReconciliation(ctx, provider, "app", "inventory", uuid.NullUUID{}); err != nil {
				s.log.Error().Err(err).Str("provider", provider).Msg("initialize forge reconciliation; will retry")
			} else {
				initialized[provider] = true
			}
		}
		// One bounded scope per replica; per-provider locks also serialize
		// hybrid deliveries.
		job, unlock := s.claimForgeReconciliation(ctx, providers)
		if job != nil {
			s.processForgeReconciliation(ctx, job, unlock)
		}
		if job != nil {
			timer.Reset(0)
		} else {
			timer.Reset(time.Second)
		}
	}
}

// claimForgeReconciliation takes a provider's delivery lock first and claims
// a due job of that provider only once it holds the lock. It returns the job
// with the function releasing the lock, or nil when nothing is due on a
// provider this replica can work on.
//
// The order matters. Claiming first and locking afterwards made every replica
// but one fail its claim whenever they shared a provider: the job was recorded
// as failed with "another replica is processing this forge", its attempt
// counter grew and it was pushed back by up to five minutes, although nothing
// had gone wrong.
func (s *Server) claimForgeReconciliation(ctx context.Context, providers []string) (*store.ForgeReconciliation, func()) {
	for _, provider := range providers {
		unlock, err := s.lockForgeDelivery(ctx, provider, true)
		if errors.Is(err, errForgeDeliveryBusy) {
			continue
		}
		if err != nil {
			s.log.Error().Err(err).Str("provider", provider).Msg("lock forge for reconciliation")
			continue
		}
		if err := s.queries.FlushPushWakes(ctx, provider); err != nil {
			s.log.Error().Err(err).Str("provider", provider).Msg("flush pending push hints")
		}
		job, err := s.queries.ClaimForgeReconciliation(ctx, []string{provider}, uuid.New(), time.Now().UTC())
		if err != nil {
			s.log.Error().Err(err).Str("provider", provider).Msg("claim forge reconciliation")
		}
		if job != nil {
			return job, unlock
		}
		unlock()
	}
	return nil, nil
}

// processForgeReconciliation runs a claimed job. The caller holds the
// provider's delivery lock; unlock releases it.
func (s *Server) processForgeReconciliation(parent context.Context, job *store.ForgeReconciliation, unlock func()) {
	defer unlock()
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	err := s.reconcileForgeScope(ctx, job)
	if err == nil {
		return
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && parent.Err() == nil {
		err = fmt.Errorf("forge reconciliation (%s %s) timed out after 2m: %w", job.Provider, job.Kind, err)
	}
	s.log.Warn().Err(err).Str("provider", job.Provider).Str("scope", job.Scope).Str("kind", job.Kind).Msg("forge reconciliation incomplete")
	delay := time.Duration(min(job.Attempts, 10)) * 30 * time.Second
	due := time.Now().Add(delay + forgePollJitter(10*time.Second))
	var apiErr *forge.APIError
	if errors.As(err, &apiErr) && apiErr.RetryAt.After(due) {
		due = apiErr.RetryAt.Add(forgePollJitter(10 * time.Second))
	}
	finishCtx, finishCancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer finishCancel()
	if apiErr != nil && !apiErr.RetryAt.IsZero() {
		if err := s.queries.DeferForgeProvider(finishCtx, job.Provider, due); err != nil {
			s.log.Error().Err(err).Str("provider", job.Provider).Msg("persist shared forge API backoff")
		}
	}
	var committed *forgePostCommitError
	if errors.As(err, &committed) {
		return
	}
	if finishErr := s.queries.FinishForgeReconciliation(finishCtx, job, job.State, due, truncateSecretScanError(err)); finishErr != nil {
		s.log.Error().Err(finishErr).Str("job", job.ID.String()).Msg("record forge reconciliation failure")
	}
}

// A forge write after the observation transaction cannot finish the already
// released lease again. The error is logged and the next PR poll retries it.
type forgePostCommitError struct{ err error }

func (e *forgePostCommitError) Error() string { return e.err.Error() }
func (e *forgePostCommitError) Unwrap() error { return e.err }

func (s *Server) reconcileForgeScope(ctx context.Context, job *store.ForgeReconciliation) error {
	ctx = context.WithValue(ctx, forgeObservationSourceKey{}, "poll")
	provider := s.forges[job.Provider]
	if provider == nil {
		return errors.New("reconciliation provider not configured")
	}
	var previous forgeCheckpoint
	if err := json.Unmarshal(job.State, &previous); err != nil {
		return fmt.Errorf("decode forge checkpoint: %w", err)
	}
	next := forgeCheckpoint{Cache: forge.ResponseCache{}, Initialized: true,
		AnalysisRevision: s.forgeAnalysisRevision()}
	// Copy cached pages so a failed observation cannot change the prior
	// checkpoint before the transaction commits.
	for path, value := range previous.Cache {
		next.Cache[path] = value
	}
	ctx = forge.WithResponseCache(ctx, next.Cache)
	var repo *store.Repository
	var pending []store.PendingForgeBuild
	var runs []forge.WorkflowRun
	var reportingState store.PRCheckState
	if job.Kind == "inventory" {
		reader, ok := provider.(forge.InstallationRepositoryReader)
		if !ok {
			return errors.New("forge lacks installation repository reads")
		}
		installations, err := provider.Installations(ctx)
		if err != nil {
			return err
		}
		for _, inst := range installations {
			observed := store.ForgeInstallationSnapshot{ID: inst.ID, AccountID: inst.AccountID, Account: inst.AccountName, Suspended: inst.Suspended}
			if !inst.Suspended {
				repositories, err := reader.ListInstallationRepositories(ctx, inst.ID)
				if err != nil {
					return err
				}
				for _, r := range repositories {
					id := r.ProviderRepoID
					if id == "" {
						return errors.New("repository listing omitted immutable identity")
					}
					observed.Repositories = append(observed.Repositories, store.ForgeRepository{ProviderRepoID: &id, Owner: r.Owner, Name: r.Name, FullName: r.FullName, DefaultBranch: r.DefaultBranch, Private: r.Private, Archived: r.Archived, HTMLURL: r.HTMLURL})
				}
			}
			next.Installations = append(next.Installations, observed)
		}
		slices.SortFunc(next.Installations, func(a, b store.ForgeInstallationSnapshot) int {
			if a.ID < b.ID {
				return -1
			}
			if a.ID > b.ID {
				return 1
			}
			return 0
		})
		for i := range next.Installations {
			slices.SortFunc(next.Installations[i].Repositories, func(a, b store.ForgeRepository) int { return strings.Compare(a.FullName, b.FullName) })
		}
	} else {
		var err error
		repo, err = s.queries.GetRepositoryByID(ctx, job.RepoID.UUID)
		if err != nil {
			return err
		}
		if repo == nil {
			return errors.New("enrolled repository no longer exists")
		}
		target, err := s.queries.VerifiedForgeRepositoryTarget(ctx, repo.ID)
		if err != nil {
			return err
		}
		owner, name := target.Owner, target.Name
		ctx = forge.WithRepositoryIdentity(ctx, target.AccountID, target.RepositoryID)
		switch job.Kind {
		case "refs":
			reader, ok := provider.(forge.RefReader)
			if !ok {
				return errors.New("forge lacks authoritative ref reads")
			}
			next.Refs, err = reader.ReadRefs(ctx, owner, name)
		case "pull_requests":
			reader, ok := provider.(forge.PullRequestReader)
			if !ok {
				return errors.New("forge lacks pull request reads")
			}
			if s.gatePublisher != nil {
				ctx, reportingState, err = s.gatePublisher.PrepareReporting(ctx, repo.ID)
				if err != nil {
					return err
				}
			}
			next.PRs, err = reader.ReadOpenPullRequests(ctx, owner, name)
			if err != nil {
				return err
			}
			seen := map[int]bool{}
			for _, pr := range next.PRs {
				seen[pr.Number] = true
			}
			refs, err := s.allReconciliationRefs(ctx, repo.ID)
			if err != nil {
				return err
			}
			for _, ref := range refs {
				if ref.RefType != store.RefTypePullRequest || ref.PrState != nil && *ref.PrState != "open" {
					continue
				}
				number, e := strconv.Atoi(strings.TrimPrefix(strings.TrimPrefix(ref.Name, "refs/pull/"), "refs/merge-requests/"))
				if e != nil {
					return fmt.Errorf("invalid canonical PR ref %q", ref.Name)
				}
				if seen[number] {
					continue
				}
				pr, e := reader.ReadPullRequest(ctx, owner, name, number)
				if e != nil {
					var apiErr *forge.APIError
					if errors.As(e, &apiErr) && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusGone) {
						// Inaccessibility is not evidence that a PR closed.
						// Warn once when a PR becomes unreadable; keep later polls at debug.
						logEvent := s.log.Warn()
						if slices.Contains(previous.UnreadablePRs, number) {
							logEvent = s.log.Debug()
						}
						logEvent.Str("repo_id", repo.ID.String()).Int("number", number).Int("status", apiErr.Status).
							Msg("pull request unreadable; preserving local state and continuing reconciliation")
						next.UnreadablePRs = append(next.UnreadablePRs, number)
						next.Note = "Some pull requests are unreadable; their local state was preserved"
						continue
					}
					return e
				}
				next.PRs = append(next.PRs, pr)
			}
		case "releases":
			reader, ok := provider.(forge.ReleaseReader)
			if !ok {
				return errors.New("forge lacks release reads")
			}
			next.Releases, err = reader.ReadReleases(ctx, owner, name)
		case "builds":
			reader, ok := provider.(forge.WorkflowReader)
			if !ok {
				return errors.New("forge lacks Actions reads; pending builds rely on timeout")
			}
			pending, err = s.queries.PendingForgeBuilds(ctx, repo.ID, previous.BuildOffset)
			if err != nil {
				return err
			}
			if len(pending) > 100 {
				pending = pending[:100]
				next.BuildOffset = previous.BuildOffset + 100
				next.Note = "Pending build reconciliation is paged; additional identities are scheduled for the next cycle"
			}
			seen := map[string]bool{}
			for _, build := range pending {
				if build.RunID == "" || build.Attempt == "" {
					next.Note = "Some pending snapshots lack a workflow run/attempt identity; timeout policy applies"
					continue
				}
				if seen[build.RunID] {
					continue
				}
				seen[build.RunID] = true
				run, e := reader.ReadWorkflowRun(ctx, owner, name, build.RunID)
				if e != nil {
					return e
				}
				runs = append(runs, run)
			}
		default:
			return fmt.Errorf("unknown reconciliation kind %q", job.Kind)
		}
		if err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.queries.WithTx(tx)
	// A transaction-bound facade reuses lifecycle operations without copying
	// Server's mutexes or starting asynchronous work against a finished tx.
	domain := &Server{cfg: s.cfg, queries: q, log: s.log, forges: s.forges, repoConfigLoader: s.repoConfigLoader, bus: events.New(s.log)}
	changed := false
	var deferred int
	inventoryChanged := !previous.Initialized || !reflect.DeepEqual(previous.Installations, next.Installations)
	switch job.Kind {
	case "inventory":
		if inventoryChanged {
			if err := q.ApplyForgeInventory(ctx, job.Provider, next.Installations); err != nil {
				return err
			}
			changed = true
		} else if err := q.TouchForgeInventory(ctx, job.Provider); err != nil {
			return err
		}
		if err := q.EnsureEnrolledForgeReconciliation(ctx, job.Provider); err != nil {
			return err
		}
	case "refs":
		var appliedRefs []forge.RefObservation
		changed, deferred, appliedRefs, err = domain.applyObservedRefs(ctx, repo, next.Refs, previous.Refs, previous.Initialized && sameAnalysisRevision(previous.AnalysisRevision, next.AnalysisRevision))
		if deferred > 0 {
			// Store only converged/applied refs so the next run picks up
			// deferred ones (both new/moved refs and revision re-enqueues).
			next.Refs = appliedRefs
			next.Note = fmt.Sprintf("Ref reconciliation is paged; %d refs are scheduled for the next cycles", deferred)
		}
	case "pull_requests":
		var admitted map[string]bool
		if reportingState.EnabledAt != nil {
			heads, opened := map[string]string{}, map[string]bool{}
			for _, pr := range next.PRs {
				if pr.Merged || pr.Action == "closed" {
					continue
				}
				key := forge.PRRefName(provider.ID(), pr.Number)
				heads[key] = pr.HeadSHA
				opened[key] = pr.CreatedAt.After(*reportingState.EnabledAt)
			}
			admitted, err = q.ObservePRHeads(ctx, repo.ID, reportingState.Generation, heads, opened)
			if err != nil {
				return err
			}
		}
		ctx = context.WithValue(ctx, observedPRKey{}, admitted)
		for i := range next.PRs {
			pr := next.PRs[i]
			pr.Repo = forge.Repository{ProviderID: repo.ProviderID, FullName: repo.ProviderID}
			if !isWebhookCommitSHA(pr.HeadSHA) || !isWebhookCommitSHA(pr.BaseSHA) {
				return errors.New("PR observation omitted valid head/base commits")
			}
			if pr.Number <= 0 || pr.TargetBranch == "" || pr.Action == "closed" && pr.ClosedAt == nil || pr.Merged && pr.MergedAt == nil {
				return errors.New("PR observation omitted authoritative identity, target or lifecycle timestamps")
			}
			old := findObservedPR(previous.PRs, pr.Number)
			// A previously closed PR is only revisited when it reappears
			// in the open list. Terminal observations remain checkpointed.
			if old != nil && reflect.DeepEqual(*old, next.PRs[i]) {
				continue
			}
			request, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
			if err = domain.handlePullRequestWebhookEvent(request, job.Provider, provider.ID(), pr); err != nil {
				return err
			}
			changed = true
		}
	case "releases":
		err = domain.applyObservedReleases(ctx, repo, previous.Releases, next.Releases)
		if len(previous.Releases) > 0 || len(next.Releases) > 0 {
			changed = !reflect.DeepEqual(previous.Releases, next.Releases)
		}
	case "builds":
		for _, run := range runs {
			if run.Status != "completed" || run.Conclusion == "success" || run.Conclusion == "" {
				continue
			}
			for _, build := range pending {
				if run.ID == build.RunID && run.Attempt == build.Attempt && run.SHA == build.SHA {
					var affected int64
					if affected, err = q.FailObservedBuild(ctx, repo.ID, run.ID, run.Attempt, run.SHA); err != nil {
						return err
					}
					changed = changed || affected > 0
				} else if run.ID == build.RunID {
					next.Note = "Some workflow observations do not match the pending snapshot's attempt/commit; timeout policy applies"
				}
			}
		}
	}
	if err != nil {
		return err
	}
	if changed && repo != nil {
		if err := q.RecordForgeReconciliationChange(ctx, job.Provider, repo.ID.String(), "forge."+job.Kind+".reconciled"); err != nil {
			return err
		}
	}
	forge.PruneResponseCache(ctx)
	if len(next.Cache) == 0 {
		next.Cache = nil
	}
	if len(next.Refs) == 0 {
		next.Refs = nil
	}
	if len(next.PRs) == 0 {
		next.PRs = nil
	}
	if len(next.UnreadablePRs) == 0 {
		next.UnreadablePRs = nil
	} else {
		slices.Sort(next.UnreadablePRs)
		next.UnreadablePRs = slices.Compact(next.UnreadablePRs)
	}
	if len(next.Releases) == 0 {
		next.Releases = nil
	}
	if len(next.Installations) == 0 {
		next.Installations = nil
	}
	next.GatePending = previous.GatePending || changed && (job.Kind == "refs" || job.Kind == "pull_requests")
	job.RecordRun = changed
	job.StateUnchanged = reflect.DeepEqual(previous, next)
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if len(encoded) > 16<<20 {
		return errors.New("reconciliation checkpoint exceeds 16 MiB; scope needs partitioning")
	}
	interval := s.forgeEventConfig(job.Provider).InventoryInterval
	if job.Kind == "pull_requests" && len(next.PRs) > 0 || job.Kind == "builds" && len(pending) > 0 || next.GatePending || deferred > 0 {
		interval = s.forgeEventConfig(job.Provider).PollInterval
	}
	if interval <= 0 {
		interval = 30 * time.Minute
	}
	due := time.Now().Add(interval + forgePollJitter(interval/10))
	if err := q.FinishForgeReconciliation(ctx, job, encoded, due, ""); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if job.Kind == "inventory" && inventoryChanged {
		if invalidator, ok := provider.(forge.CredentialInvalidator); ok {
			invalidator.InvalidateInstallationCredentials()
		}
	}
	if (next.GatePending || job.Kind == "pull_requests") && repo != nil && s.gatePublisher != nil {
		ctx, state, err := s.gatePublisher.PrepareReporting(ctx, repo.ID)
		if err != nil {
			return &forgePostCommitError{err}
		}
		if state.EnabledAt == nil {
			if err := s.gatePublisher.RetireUnintegratedChecks(ctx, repo.ID); err != nil {
				return &forgePostCommitError{err}
			}
			if next.GatePending {
				return s.clearForgeGatePending(ctx, job.ID)
			}
			return nil
		}
		if !next.GatePending {
			return nil
		}
		started := time.Now().UTC()
		if err := s.gatePublisher.RecomputeEligible(ctx, repo.ID, uuid.Nil); err != nil {
			return &forgePostCommitError{err}
		}
		// Clear the durable intent only after the publisher's persisted
		// acknowledgement. A crash or denied check write retries next cycle.
		fresh, err := s.queries.ForgeGatePublicationFresh(ctx, repo.ID, started)
		if err != nil {
			return err
		}
		if fresh {
			return s.clearForgeGatePending(ctx, job.ID)
		}
	}
	return nil
}

func findObservedPR(prs []forge.PullRequestEvent, number int) *forge.PullRequestEvent {
	for i := range prs {
		if prs[i].Number == number {
			return &prs[i]
		}
	}
	return nil
}

func forgePollJitter(limit time.Duration) time.Duration {
	return time.Duration(rand.Int64N(max(int64(limit), 1))) //nolint:gosec // Scheduling jitter is not security-sensitive.
}

func (s *Server) allReconciliationRefs(ctx context.Context, repoID uuid.UUID) ([]store.Ref, error) {
	result := []store.Ref{}
	for offset := 0; ; {
		rows, total, err := s.queries.ListRefsByRepo(ctx, repoID, 200, offset)
		if err != nil {
			return nil, err
		}
		result = append(result, rows...)
		offset += len(rows)
		if offset >= total {
			return result, nil
		}
		if len(rows) == 0 {
			return nil, errors.New("ref pagination ended before total")
		}
		if offset >= 10000 {
			return nil, errors.New("tracked ref scope exceeds 10000 rows")
		}
	}
}

// applyObservedRefs brings the stored refs in line with the forge's listing.
// At most forgeRefApplyBatch new, moved, or re-enqueued refs are applied;
// release repairs have a separate batch of the same size. deferred counts
// both kinds of remaining work. appliedObserved tracks push progress only.
func (s *Server) applyObservedRefs(ctx context.Context, repo *store.Repository, observed, previous []forge.RefObservation, sameRevision bool) (changed bool, deferred int, appliedObserved []forge.RefObservation, err error) {
	// One release tag policy read for the whole run. Resolving it per tag cost
	// a forge request for every known tag with a finished snapshot, and for
	// every new or moved tag: on a repository with hundreds of release tags
	// the run could not finish inside the reconciliation timeout, rolled back,
	// and repeated the same requests on every attempt.
	ctx = withReleaseTagPolicyMemo(ctx)
	refs, err := s.allReconciliationRefs(ctx, repo.ID)
	if err != nil {
		return false, 0, nil, err
	}
	seen := map[string]bool{}
	priorByKey := map[string]*store.Ref{}
	for i := range refs {
		priorByKey[string(refs[i].RefType)+":"+refs[i].Name] = &refs[i]
	}
	previousHeads := map[string]string{}
	if sameRevision {
		for _, ref := range previous {
			kind := store.RefTypeBranch
			if ref.Tag {
				kind = store.RefTypeTag
			}
			previousHeads[string(kind)+":"+ref.Name] = ref.SHA
		}
	}
	applied := 0
	appliedObserved = make([]forge.RefObservation, 0, len(observed))
	for _, ref := range observed {
		if ref.Name == "" || !isWebhookCommitSHA(ref.SHA) || isDeletedRefSHA(ref.SHA) {
			return false, 0, nil, errors.New("ref listing omitted a valid name or commit")
		}
		kind := store.RefTypeBranch
		prefix := "refs/heads/"
		if ref.Tag {
			kind = store.RefTypeTag
			prefix = "refs/tags/"
		}
		key := string(kind) + ":" + ref.Name
		seen[key] = true
		prior := priorByKey[key]
		if prior != nil && prior.LatestCommitSHA != nil && *prior.LatestCommitSHA == ref.SHA {
			if previousHeads[key] == ref.SHA {
				appliedObserved = append(appliedObserved, ref)
				continue
			}
			needsEnqueue := (s.cfg.SecretScan.Enabled && s.cfg.SecretScan.OnPush && kind == store.RefTypeBranch) ||
				(s.cfg.DepInventory.Enabled && s.cfg.DepInventory.OnPush) ||
				s.cfg.Background.FouineScanEnabled
			if needsEnqueue && applied >= forgeRefApplyBatch {
				deferred++
				continue
			}
			event := forge.PushEvent{After: ref.SHA}
			if err := s.maybeEnqueueSecretScan(ctx, repo, kind, ref.Name, event); err != nil {
				return false, 0, nil, err
			}
			if err := s.maybeEnqueueDepExtraction(ctx, repo, kind, ref.Name, event); err != nil {
				return false, 0, nil, err
			}
			if err := s.maybeEnqueueFouineScan(ctx, repo, kind, ref.Name, event); err != nil {
				return false, 0, nil, err
			}
			if needsEnqueue {
				applied++
				changed = true
			}
			appliedObserved = append(appliedObserved, ref)
			continue
		}
		if applied >= forgeRefApplyBatch {
			deferred++
			continue
		}
		event := forge.PushEvent{Ref: prefix + ref.Name, After: ref.SHA, Repo: forge.Repository{ProviderID: repo.ProviderID, FullName: repo.ProviderID}}
		request, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
		if err := s.handlePushWebhookEvent(request, repo.Provider, event); err != nil {
			return false, 0, nil, err
		}
		applied++
		changed = true
		appliedObserved = append(appliedObserved, ref)
	}
	for _, ref := range refs {
		if ref.RefType != store.RefTypeBranch && ref.RefType != store.RefTypeTag || ref.LatestCommitSHA == nil {
			continue
		}
		if seen[string(ref.RefType)+":"+ref.Name] {
			continue
		}
		if ref.RefType == store.RefTypeTag {
			release, err := s.queries.GetReleaseByRepoVersion(ctx, repo.ID, ref.Name)
			if err != nil {
				return false, 0, nil, err
			}
			if release != nil {
				if err := s.removeDerivedRelease(ctx, repo, release, "poll_tag_absent"); err != nil {
					return false, 0, nil, err
				}
			}
		}
		if err := s.queries.RetireObservedRef(ctx, ref.ID); err != nil {
			return false, 0, nil, err
		}
		changed = true
	}
	// Release repair has its own budget. Keep applied refs checkpointed even
	// when their release is deferred: the next poll rediscovers missing links
	// from the database without replaying pushes.
	pending, err := s.repairTagReleases(ctx, repo.ID, appliedObserved)
	if err != nil {
		return false, 0, nil, err
	}
	return changed, deferred + pending, appliedObserved, nil
}

func (s *Server) repairTagReleases(ctx context.Context, repoID uuid.UUID, applied []forge.RefObservation) (int, error) {
	heads := make(map[string]string)
	for _, ref := range applied {
		if ref.Tag {
			heads[ref.Name] = ref.SHA
		}
	}
	if len(heads) == 0 {
		return 0, nil
	}
	candidates, err := s.queries.ListTagReleaseCandidates(ctx, repoID)
	if err != nil {
		return 0, err
	}
	work := 0
	for _, c := range candidates {
		if heads[c.Name] != c.CommitSHA {
			continue
		}
		matcher, err := s.releaseProductMatcherForRepo(ctx, repoID)
		if err != nil {
			return 0, err
		}
		_, matched, err := matcher.Match(c.Name)
		if err != nil {
			return 0, err
		}
		// Forge releases can adopt a snapshot even outside the tag pattern.
		// Filter other excluded tags before counting against the batch.
		if !c.NeedsAttachment && !matched {
			continue
		}
		work++
		if work <= forgeRefApplyBatch {
			if err := s.reconcileReleaseSnapshot(ctx, c.SnapshotID); err != nil {
				return 0, err
			}
		}
	}
	return max(0, work-forgeRefApplyBatch), nil
}

func (s *Server) applyObservedReleases(ctx context.Context, repo *store.Repository, previous, current []forge.ReleaseObservation) error {
	ctx = withReleaseTagPolicyMemo(ctx)
	seen := map[string]bool{}
	for _, release := range current {
		if release.ID == "" || strings.TrimSpace(release.Event.TagName) == "" {
			return errors.New("release observation omitted identity or tag")
		}
		seen[release.Event.TagName] = true
		same := false
		for _, old := range previous {
			if reflect.DeepEqual(old, release) {
				same = true
				break
			}
		}
		if same {
			continue
		}
		event := release.Event
		event.Repo = forge.Repository{ProviderID: repo.ProviderID, FullName: repo.ProviderID}
		request, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
		if err := s.handleReleaseWebhookEvent(request, repo.Provider, event); err != nil {
			return err
		}
	}
	all := []store.Release{}
	for offset := 0; ; {
		releases, total, err := s.queries.ListReleasesByRepo(ctx, repo.ID, 200, offset)
		if err != nil {
			return err
		}
		all = append(all, releases...)
		offset += len(releases)
		if offset >= total {
			break
		}
		if len(releases) == 0 || offset >= 10000 {
			return errors.New("release listing incomplete or exceeds 10000 rows")
		}
	}
	for i := range all {
		if all[i].Source == store.ReleaseSourceForge && !seen[all[i].Version] {
			if err := s.removeDerivedRelease(ctx, repo, &all[i], "poll_release_absent"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) clearForgeGatePending(ctx context.Context, id uuid.UUID) error {
	_, err := s.db.ExecContext(ctx, `UPDATE forge_reconciliation SET state=jsonb_set(state,'{gate_pending}','false') WHERE id=$1`, id)
	return err
}

// @Summary      Forge event delivery status
// @Description  Delivery mode and durable reconciliation freshness/errors per scope. Instance administrators only.
// @Tags         instance
// @Produce      json
// @Success      200 {object} api.Response{data=[]forgeDeliveryStatus}
// @Failure      401 {object} api.Response
// @Failure      403 {object} api.Response
// @Failure      500 {object} api.Response
// @Security     BearerAuth
// @Router       /instance/forges/events [get]
func (s *Server) handleForgeDeliveryStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireInstanceAdmin(w, r) {
		return
	}
	jobs, err := s.queries.ListForgeReconciliation(r.Context())
	if err != nil {
		s.log.Error().Err(err).Msg("read forge reconciliation status")
		api.JSONError(w, 500, "failed to read forge reconciliation status")
		return
	}
	result := []forgeDeliveryStatus{}
	for _, fc := range s.cfg.Forges {
		row := forgeDeliveryStatus{
			Provider:    fc.ID,
			Mode:        fc.DeliveryMode(),
			Publication: forge.ProviderPublicationCapabilities(s.forges[fc.ID]),
			Scopes:      []forgeDeliveryScope{},
		}
		for _, job := range jobs {
			if job.Provider == fc.ID {
				var checkpoint forgeCheckpoint
				if err := json.Unmarshal(job.State, &checkpoint); err != nil {
					s.log.Error().Err(err).Msg("decode forge status checkpoint")
					api.JSONError(w, 500, "invalid forge reconciliation checkpoint")
					return
				}
				row.Scopes = append(row.Scopes, forgeDeliveryScope{ForgeReconciliation: job, Note: checkpoint.Note, GatePending: checkpoint.GatePending})
			}
		}
		result = append(result, row)
	}
	api.JSON(w, 200, result)
}

type forgeDeliveryScope struct {
	store.ForgeReconciliation
	Note        string `json:"note,omitempty"`
	GatePending bool   `json:"gate_pending"`
}
type forgeDeliveryStatus struct {
	Provider    string                        `json:"provider"`
	Mode        string                        `json:"mode"`
	Publication forge.PublicationCapabilities `json:"publication"`
	Scopes      []forgeDeliveryScope          `json:"scopes"`
}

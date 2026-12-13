package forge

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/events"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

const (
	DefaultCIDiscoveryWindow = 30 * time.Second
	DefaultCIBuildDeadline   = 15 * time.Minute
)

// BuildRunStatus summarizes a forge CI build matching a PR head SHA.
type BuildRunStatus struct {
	RunID      string
	Attempt    int32
	Status     string // queued | in_progress | completed | skipped
	Conclusion string // success | failure | skipped | cancelled
}

// CIBuildInspector is optionally implemented by forge providers to look up
// matching CI runs for a head SHA during anti-flicker discovery/waiting.
type CIBuildInspector interface {
	InspectMatchingCIBuild(ctx context.Context, owner, repo, headSHA string) (*BuildRunStatus, error)
}

// GateCoexistenceStore persists anti-flicker state and exposes SAST policy
// and source-precedence metadata to GatePublisher.
type GateCoexistenceStore interface {
	GetRepoSASTPolicy(ctx context.Context, repoID uuid.UUID) (store.RepoSASTPolicy, error)
	RepoHasPRUploadActivity(ctx context.Context, repoID uuid.UUID) (bool, error)
	GetPRGateState(ctx context.Context, repoID uuid.UUID, refName string) (*store.PRGateState, error)
	UpsertPRGateState(ctx context.Context, st store.PRGateState) (*store.PRGateState, error)
	ListProducerRunSourceMeta(ctx context.Context, snapshotID uuid.UUID) (map[string]store.ProducerRunSourceMeta, error)
}

type ProducerCandidate struct {
	Run          store.ProducerRun
	SourceKind   string // worker_source | ci_build
	BuildRunID   string
	BuildAttempt int32
}

// SelectEffectiveProducerRuns applies ADR-066 §4 scoped producer precedence:
//   - In auto: a completed ci_build supersedes worker_source only for the same
//     producer and overlapping scope; disjoint coverage and failed/partial CI
//     builds leave worker_source intact. Older build attempts cannot supersede
//     a newer selected attempt.
//   - In worker: worker_source takes precedence when present.
func SelectEffectiveProducerRuns(candidates []ProducerCandidate, sastMode string) []store.ProducerRun {
	byProducer := make(map[string][]ProducerCandidate)
	var order []string
	for _, c := range candidates {
		if _, seen := byProducer[c.Run.Producer]; !seen {
			order = append(order, c.Run.Producer)
		}
		byProducer[c.Run.Producer] = append(byProducer[c.Run.Producer], c)
	}

	out := make([]store.ProducerRun, 0, len(candidates))
	for _, prod := range order {
		group := byProducer[prod]
		if sastMode == store.SASTModeWorker && isFouineProducerName(prod) {
			var workerRuns, ciRuns []store.ProducerRun
			for _, c := range group {
				if c.SourceKind == store.ProducerSourceWorker {
					workerRuns = append(workerRuns, c.Run)
				} else {
					ciRuns = append(ciRuns, c.Run)
				}
			}
			if len(workerRuns) > 0 {
				out = append(out, workerRuns...)
				continue
			}
			out = append(out, ciRuns...)
			continue
		}

		// Find newest completed ci_build attempt in this producer group.
		var maxAttempt int32 = -1
		var winningCI []ProducerCandidate
		for _, c := range group {
			if c.SourceKind != store.ProducerSourceCI || c.Run.Outcome != store.ProducerOutcomeCompleted {
				continue
			}
			if c.BuildAttempt > maxAttempt {
				maxAttempt = c.BuildAttempt
				winningCI = []ProducerCandidate{c}
			} else if c.BuildAttempt == maxAttempt {
				winningCI = append(winningCI, c)
			}
		}

		if len(winningCI) == 0 {
			// No completed CI run: keep worker_source (and any partial/failed records).
			for _, c := range group {
				out = append(out, c.Run)
			}
			continue
		}

		ciCoversFull := false
		var ciPaths []string
		for _, c := range winningCI {
			out = append(out, c.Run)
			if c.Run.Scope == store.ProducerScopeFull || len(c.Run.ScopePaths) == 0 {
				ciCoversFull = true
			} else {
				ciPaths = append(ciPaths, c.Run.ScopePaths...)
			}
		}
		if ciCoversFull {
			continue
		}

		// CI had partial scope: retain worker_source for disjoint coverage.
		for _, c := range group {
			if c.SourceKind == store.ProducerSourceWorker && !scopeFullyCovered(c.Run, ciPaths) {
				out = append(out, c.Run)
			}
		}
	}
	return out
}

func isFouineProducerName(p string) bool {
	p = strings.ToLower(strings.TrimSpace(p))
	return p == "fouine" || p == "sast:fouine" || p == "iac:fouine"
}

func scopeFullyCovered(workerRun store.ProducerRun, ciPaths []string) bool {
	if workerRun.Scope == store.ProducerScopeFull || len(workerRun.ScopePaths) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(ciPaths))
	for _, p := range ciPaths {
		set[p] = struct{}{}
	}
	for _, p := range workerRun.ScopePaths {
		if _, ok := set[p]; !ok {
			return false
		}
	}
	return true
}

type GateTransitionInput struct {
	Now                time.Time
	HeadSHA            string
	SASTMode           string
	HasWorkerResult    bool
	HasCIUpload        bool
	UploadBuildRunID   string
	UploadBuildAttempt int32
	CIRequired         bool
	CIExpected         bool
	PriorState         *store.PRGateState
	LiveBuild          *BuildRunStatus
	DiscoveryWindow    time.Duration
	BuildDeadline      time.Duration
}

type GateTransitionDecision struct {
	Phase              string
	Wait               bool
	IncompleteRequired bool
	StaleAttempt       bool
	WaitReason         string
	NextState          store.PRGateState
	RecomputeAfter     time.Duration
}

// AdvanceGateState computes the next anti-flicker gate state (ADR-066 §4).
func AdvanceGateState(in GateTransitionInput) GateTransitionDecision {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	discWin := in.DiscoveryWindow
	if discWin <= 0 {
		discWin = DefaultCIDiscoveryWindow
	}
	bldLimit := in.BuildDeadline
	if bldLimit <= 0 {
		bldLimit = DefaultCIBuildDeadline
	}

	firstObserved := now
	var priorRunID *string
	var priorAttempt *int32
	sameHead := in.PriorState != nil && strings.EqualFold(in.PriorState.HeadSHA, in.HeadSHA)
	if sameHead {
		firstObserved = in.PriorState.FirstObservedAt
		priorRunID = in.PriorState.SelectedBuildRunID
		priorAttempt = in.PriorState.SelectedBuildAttempt
	}
	discDeadline := firstObserved.Add(discWin)
	bldDeadline := firstObserved.Add(bldLimit)
	if discDeadline.After(bldDeadline) {
		discDeadline = bldDeadline
	}

	next := store.PRGateState{
		HeadSHA:              in.HeadSHA,
		FirstObservedAt:      firstObserved,
		DiscoveryDeadlineAt:  &discDeadline,
		BuildDeadlineAt:      &bldDeadline,
		SelectedBuildRunID:   priorRunID,
		SelectedBuildAttempt: priorAttempt,
	}

	// Reject a late retry from an older build attempt if a newer attempt was already selected.
	if in.HasCIUpload && priorAttempt != nil && in.UploadBuildAttempt > 0 && in.UploadBuildAttempt < *priorAttempt {
		next.State = store.GatePhasePublished
		if sameHead {
			next.State = in.PriorState.State
		}
		return GateTransitionDecision{
			Phase:        next.State,
			StaleAttempt: true,
			NextState:    next,
		}
	}

	if in.HasCIUpload {
		if in.UploadBuildRunID != "" {
			r := in.UploadBuildRunID
			next.SelectedBuildRunID = &r
		}
		if in.UploadBuildAttempt > 0 {
			a := in.UploadBuildAttempt
			next.SelectedBuildAttempt = &a
		}
		next.State = store.GatePhasePublished
		return GateTransitionDecision{
			Phase:     store.GatePhasePublished,
			NextState: next,
		}
	}

	// 1. Scanning: wait for worker engine when expected and not done yet.
	if !in.HasWorkerResult && in.SASTMode != store.SASTModeCI && in.SASTMode != store.SASTModeDisabled {
		next.State = store.GatePhaseScanning
		return GateTransitionDecision{
			Phase:      store.GatePhaseScanning,
			Wait:       true,
			WaitReason: "worker analysis in progress",
			NextState:  next,
		}
	}

	// Track matching active CI build if forge inspector sees one.
	buildActive := in.LiveBuild != nil && (in.LiveBuild.Status == "queued" || in.LiveBuild.Status == "in_progress")
	buildSkipped := in.LiveBuild != nil && (in.LiveBuild.Status == "skipped" || in.LiveBuild.Conclusion == "skipped")
	buildDoneNoUpload := in.LiveBuild != nil && in.LiveBuild.Status == "completed" && !in.HasCIUpload
	if in.LiveBuild != nil && in.LiveBuild.RunID != "" {
		r := in.LiveBuild.RunID
		next.SelectedBuildRunID = &r
		if in.LiveBuild.Attempt > 0 {
			a := in.LiveBuild.Attempt
			next.SelectedBuildAttempt = &a
		}
	}

	// 2. Waiting for explicitly required CI (e.g. sast_mode == ci).
	if in.CIRequired {
		if buildSkipped || buildDoneNoUpload || !now.Before(bldDeadline) {
			next.State = store.GatePhaseEvaluating
			return GateTransitionDecision{
				Phase:              store.GatePhaseEvaluating,
				IncompleteRequired: true,
				NextState:          next,
			}
		}
		if buildActive || now.Before(discDeadline) {
			phase := store.GatePhaseWaitingForCI
			if !buildActive && now.Before(discDeadline) {
				phase = store.GatePhaseDiscoveringCI
			}
			next.State = phase
			return GateTransitionDecision{
				Phase:          phase,
				Wait:           true,
				WaitReason:     "waiting for required CI analysis",
				NextState:      next,
				RecomputeAfter: time.Until(discDeadline),
			}
		}
		// Discovery elapsed with no matching run and no upload: wait up to build deadline
		// if a build is expected, else fail incomplete when build deadline passes.
		next.State = store.GatePhaseEvaluating
		return GateTransitionDecision{
			Phase:              store.GatePhaseEvaluating,
			IncompleteRequired: true,
			NextState:          next,
		}
	}

	// 3. Optional CI discovery for upload-active trigger class.
	if in.CIExpected {
		if buildActive && now.Before(bldDeadline) {
			next.State = store.GatePhaseWaitingForCI
			return GateTransitionDecision{
				Phase:      store.GatePhaseWaitingForCI,
				Wait:       true,
				WaitReason: "waiting for matching CI run",
				NextState:  next,
			}
		}
		if !buildSkipped && !buildDoneNoUpload && now.Before(discDeadline) {
			next.State = store.GatePhaseDiscoveringCI
			return GateTransitionDecision{
				Phase:          store.GatePhaseDiscoveringCI,
				Wait:           true,
				WaitReason:     "discovering CI workflows",
				NextState:      next,
				RecomputeAfter: discDeadline.Sub(now),
			}
		}
	}

	// 4. Evaluating -> Published.
	next.State = store.GatePhasePublished
	return GateTransitionDecision{
		Phase:     store.GatePhasePublished,
		NextState: next,
	}
}

func HasFouineConfigChanges(paths []string) bool {
	for _, p := range paths {
		p = strings.TrimPrefix(strings.TrimSpace(p), "/")
		if p == ".fouine.yaml" || p == ".fouine.yml" || p == ".fouineignore" || strings.HasPrefix(p, ".fouine/") {
			return true
		}
	}
	return false
}

// evaluateCoexistencePhase checks anti-flicker discovery/waiting transitions for
// a PR evaluation and persists state across restarts. When handled is true, the
// publisher already updated the pending check status and must not publish a final
// verdict yet.
func (a *GatePublisher) evaluateCoexistencePhase(ctx context.Context, annotation *gateContext) (GateTransitionDecision, bool) {
	if a.coexistence == nil || annotation == nil {
		return GateTransitionDecision{}, false
	}
	policy, err := a.coexistence.GetRepoSASTPolicy(ctx, annotation.repo.ID)
	if err != nil {
		return GateTransitionDecision{}, false
	}
	ciExpected, err := a.coexistence.RepoHasPRUploadActivity(ctx, annotation.repo.ID)
	if err != nil {
		ciExpected = false
	}
	prior, _ := a.coexistence.GetPRGateState(ctx, annotation.repo.ID, annotation.prRef.Name)

	var liveBuild *BuildRunStatus
	if inspector, ok := annotation.provider.(CIBuildInspector); ok {
		liveBuild, _ = inspector.InspectMatchingCIBuild(ctx, annotation.owner, annotation.name, annotation.snapshot.CommitSha)
	}

	var attempt int32
	if annotation.snapshot.RunAttempt.Valid {
		if parsed, parseErr := strconv.ParseInt(strings.TrimSpace(annotation.snapshot.RunAttempt.String), 10, 32); parseErr == nil {
			attempt = int32(parsed)
		}
	}

	ciRequired := policy.EffectiveMode == store.SASTModeCI
	hasCIUpload := annotation.snapshot.ReceivedUploads > 0
	hasWorkerResult := annotation.snapshot.Status == dbgen.SnapshotStatusComplete || annotation.snapshot.Status == dbgen.SnapshotStatusActive

	decision := AdvanceGateState(GateTransitionInput{
		Now:                time.Now(),
		HeadSHA:            annotation.snapshot.CommitSha,
		SASTMode:           policy.EffectiveMode,
		HasWorkerResult:    hasWorkerResult,
		HasCIUpload:        hasCIUpload,
		UploadBuildRunID:   annotation.snapshot.RunID.String,
		UploadBuildAttempt: attempt,
		CIRequired:         ciRequired,
		CIExpected:         ciExpected,
		PriorState:         prior,
		LiveBuild:          liveBuild,
	})
	decision.NextState.RepoID = annotation.repo.ID
	decision.NextState.RefName = annotation.prRef.Name
	if _, err := a.coexistence.UpsertPRGateState(ctx, decision.NextState); err != nil {
		a.log.Warn().Err(err).Str("repo_id", annotation.repo.ID.String()).Msg("persist pr_gate_states")
	}

	if decision.StaleAttempt {
		return decision, true
	}
	if decision.Wait {
		status := gatePendingStatus()
		switch decision.Phase {
		case store.GatePhaseDiscoveringCI:
			status.description = "Discovering CI workflows for " + shortCommit(annotation.snapshot.CommitSha)
			status.title = "Quality gate — discovering CI workflows"
			status.summary = fmt.Sprintf("Worker analysis completed for %s; checking for matching CI runs before publishing the verdict.", shortCommit(annotation.snapshot.CommitSha))
		case store.GatePhaseWaitingForCI:
			status.description = "Waiting for CI analysis of " + shortCommit(annotation.snapshot.CommitSha)
			status.title = "Quality gate — waiting for CI analysis"
			status.summary = fmt.Sprintf("Matching CI build is running for %s; the quality gate will update automatically once results arrive.", shortCommit(annotation.snapshot.CommitSha))
		default:
			status.description = "Scanning " + shortCommit(annotation.snapshot.CommitSha)
			status.title = "Quality gate — scanning in progress"
			status.summary = fmt.Sprintf("Server-side analysis is running for %s.", shortCommit(annotation.snapshot.CommitSha))
		}
		a.publishGateStatusOnly(ctx, annotation, status)
		if decision.RecomputeAfter > 0 && a.bus != nil {
			refID := annotation.prRef.ID
			time.AfterFunc(decision.RecomputeAfter+100*time.Millisecond, func() {
				a.bus.Publish(context.Background(), events.Event{
					Type:    events.GateRecomputeRequested,
					Payload: map[string]any{"ref_id": refID.String()},
				})
			})
		}
		return decision, true
	}
	return decision, false
}

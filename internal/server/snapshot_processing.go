package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/events"
	"github.com/hibouhq/hibou/internal/findings"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/sarif"
	"github.com/hibouhq/hibou/internal/sbom"
	"github.com/hibouhq/hibou/internal/store"
)

const (
	artifactProcessingInterval    = 5 * time.Second
	artifactProcessingMaxAttempts = int32(3)
	maxArtifactProcessingErrorLen = 500
)

type artifactProcessingRun struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	done   chan struct{}
}

var processClaimedSnapshotHook = func(ctx context.Context, srv *Server, snapshot *store.Snapshot) (*artifactProcessingResult, error) {
	return srv.processClaimedArtifactSnapshotBase(ctx, snapshot)
}

type loadedSnapshotArtifact struct {
	artifact store.SnapshotArtifact
	content  []byte
}

type artifactProcessingResult struct {
	warning            string
	componentsIngested int
}

type artifactProcessingFailure struct {
	artifactID uuid.UUID
	kind       string
	err        error
}

func (s *Server) runArtifactProcessingLoop(ctx context.Context) {
	s.runArtifactProcessingPass(ctx)

	ticker := time.NewTicker(artifactProcessingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runArtifactProcessingPass(ctx)
		}
	}
}

func (s *Server) runArtifactProcessingPass(ctx context.Context) {
	// Close out what the claimer can no longer reach, or it shows as
	// in-progress for ever.
	if finalized, err := s.queries.FinalizeUnreachableArtifactProcessing(ctx, artifactProcessingMaxAttempts); err != nil {
		s.log.Warn().Err(err).Msg("failed to finalize unreachable artifact processing")
	} else if finalized > 0 {
		s.log.Info().Int64("snapshots", finalized).
			Msg("recorded snapshots as failed after artifact processing stopped without finishing")
	}

	for {
		processed, err := s.processNextArtifactSnapshot(ctx)
		if err != nil {
			s.log.Error().Err(err).Msg("artifact processing pass failed")
			return
		}
		if !processed {
			return
		}
	}
}

func (s *Server) processNextArtifactSnapshot(ctx context.Context) (bool, error) {
	if s.objStore == nil {
		// Defensive only: server startup now fails if the configured artifact store cannot initialize.
		return false, nil
	}
	if s.isDraining() {
		return false, nil
	}
	if strings.TrimSpace(s.artifactWorkerID) == "" {
		s.artifactWorkerID = newArtifactWorkerID()
	}

	snapshot, err := s.queries.ClaimNextArtifactProcessingSnapshot(ctx, s.artifactWorkerID, time.Now().Add(s.artifactProcessingLeaseDuration()), artifactProcessingMaxAttempts)
	if err != nil {
		return false, err
	}
	if snapshot == nil {
		return false, nil
	}
	if !s.tryStartArtifactProcessing(snapshot.ID) {
		return false, nil
	}
	defer s.finishArtifactProcessing(snapshot.ID)
	run := s.startArtifactProcessingRun(ctx, snapshot.ID)
	defer s.stopArtifactProcessingRun(run)

	result, err := s.processClaimedArtifactSnapshot(run.ctx, snapshot)
	if err != nil {
		if s.shouldAbandonArtifactProcessing(run, err, snapshot.ID) {
			return true, nil
		}
		markFinished := snapshot.ArtifactProcessingAttempts >= int(artifactProcessingMaxAttempts)
		message := truncateArtifactProcessingError(err)
		if _, failErr := s.queries.FailArtifactProcessingSnapshot(ctx, snapshot.ID, s.artifactWorkerID, markFinished, message); failErr != nil {
			return true, errors.Join(
				fmt.Errorf("process snapshot %s: %w", snapshot.ID, err),
				fmt.Errorf("finalize failure: %w", failErr),
			)
		}
		s.log.Error().Err(err).Str("snapshot_id", snapshot.ID.String()).Bool("mark_finished", markFinished).Msg("artifact processing failed")
		return true, nil
	}

	if result == nil {
		result = &artifactProcessingResult{}
	}
	if err := s.completeArtifactProcessingSnapshot(ctx, run, snapshot.ID, result.warning, result.componentsIngested); err != nil {
		if run.ctx.Err() != nil || errors.Is(context.Cause(run.ctx), store.ErrArtifactProcessingClaimLost) {
			return true, nil
		}
		return true, err
	}
	return true, nil
}

func (s *Server) shouldAbandonArtifactProcessing(run *artifactProcessingRun, err error, snapshotID uuid.UUID) bool {
	if errors.Is(err, store.ErrArtifactProcessingClaimLost) || errors.Is(context.Cause(run.ctx), store.ErrArtifactProcessingClaimLost) {
		s.log.Warn().Str("snapshot_id", snapshotID.String()).Str("worker_id", s.artifactWorkerID).Msg("artifact processing abandoned after claim ownership was lost")
		return true
	}
	if run.ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	s.log.Warn().Str("snapshot_id", snapshotID.String()).Str("worker_id", s.artifactWorkerID).Msg("artifact processing abandoned after processing context was canceled")
	return true
}

func (s *Server) processClaimedArtifactSnapshot(ctx context.Context, snapshot *store.Snapshot) (*artifactProcessingResult, error) {
	if processClaimedSnapshotHook == nil {
		return s.processClaimedArtifactSnapshotBase(ctx, snapshot)
	}
	return processClaimedSnapshotHook(ctx, s, snapshot)
}

func (s *Server) processClaimedArtifactSnapshotBase(ctx context.Context, snapshot *store.Snapshot) (*artifactProcessingResult, error) {
	artifacts, err := s.loadClaimableSnapshotArtifacts(ctx, snapshot.ID)
	if err != nil {
		return nil, err
	}
	result := &artifactProcessingResult{}
	// Read before any transaction: it may ask the forge.
	scopes := s.resolveConfiguredScopes(ctx, snapshot, artifacts)

	failures := make([]artifactProcessingFailure, 0)
	for _, artifact := range artifacts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		componentsIngested, err := s.processClaimableSnapshotArtifact(ctx, snapshot, artifact, scopes)
		if err != nil {
			if shouldAbortArtifactProcessing(err) {
				return nil, err
			}
			failures = append(failures, artifactProcessingFailure{
				artifactID: artifact.ID,
				kind:       artifact.Kind,
				err:        err,
			})
			s.recordFailedArtifactRun(ctx, snapshot, artifact, err)
			continue
		}
		result.componentsIngested += componentsIngested
	}

	if len(failures) == 0 {
		// Empty claimable sets can still happen if artifacts disappear after claim but before load.
		// Treat that the same as an all-success pass so the caller completes the owned snapshot.
		s.afterArtifactIngest(ctx, snapshot)
		return result, nil
	}
	message := truncateArtifactProcessingMessage(formatArtifactProcessingFailures(failures))
	if len(failures) == len(artifacts) {
		return nil, errors.New(message)
	}
	s.afterArtifactIngest(ctx, snapshot)
	result.warning = message
	return result, nil
}

func (s *Server) processClaimableSnapshotArtifact(ctx context.Context, snapshot *store.Snapshot, artifact store.SnapshotArtifact, scopes *configuredScopes) (int, error) {
	loadedArtifact, err := s.loadSnapshotArtifact(ctx, artifact)
	if err != nil {
		return 0, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	queries := s.queries.WithTx(tx)
	componentsIngested := 0
	switch loadedArtifact.artifact.Kind {
	case "sarif":
		if err := s.ingestSARIFArtifact(ctx, queries, snapshot, loadedArtifact, scopes); err != nil {
			_ = tx.Rollback()
			return 0, err
		}
	case "sbom":
		componentsIngested, err = s.ingestSBOMArtifact(ctx, queries, snapshot, loadedArtifact)
		if err != nil {
			_ = tx.Rollback()
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	return componentsIngested, nil
}

func (s *Server) completeArtifactProcessingSnapshot(ctx context.Context, run *artifactProcessingRun, snapshotID uuid.UUID, warning string, componentsIngested int) error {
	var err error
	if warning == "" {
		_, err = s.queries.CompleteArtifactProcessingSnapshot(ctx, snapshotID, s.artifactWorkerID)
	} else {
		_, err = s.queries.CompleteArtifactProcessingSnapshotWithWarning(ctx, snapshotID, s.artifactWorkerID, warning)
		if err != nil && run != nil && s.shouldAbandonArtifactProcessing(run, err, snapshotID) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	if componentsIngested > 0 {
		s.enqueueAdvisoryScan(snapshotID, "system")
	}
	s.reconcileLicenseFindingsForSnapshot(ctx, snapshotID)
	s.reconcileReleasesForSnapshot(ctx, snapshotID)
	s.refreshScanCoverageForSnapshot(ctx, snapshotID)
	// Incident rules and scopes (ADR-053): new findings may open incidents, a
	// new release may add scope to existing ones.
	if snapshot, err := s.queries.GetSnapshotByID(ctx, snapshotID); err == nil && snapshot != nil {
		if ref, err := s.queries.GetRefByID(ctx, snapshot.RefID); err == nil && ref != nil {
			s.queueIncidentSweep(ref.RepoID)
		}
	}
	// The gate must not depend on the advisory scan happening. ScanCompleted is
	// published only by the advisory scanner, and that only runs when components
	// were ingested — so a coverage-only or SARIF-only PR never got a gate check
	// at all, and a failing provider silently suppressed it. Processing finished,
	// so ask for a recompute regardless; the publisher decides whether the
	// snapshot's ref is gate-eligible.
	if s.bus != nil {
		s.bus.Publish(context.WithoutCancel(ctx), events.Event{
			Type:    events.GateRecomputeRequested,
			Payload: map[string]any{"snapshot_id": snapshotID.String()},
		})
	}
	return nil
}

var errReleaseTagPolicy = errors.New("release tag policy could not be loaded")

// Only cache successful reads. An absent configuration selects the default,
// but an unreadable or invalid configuration leaves the repository's intent unknown.
func (s *Server) releaseProductMatcherForRepo(ctx context.Context, repoID uuid.UUID) (*repoconfig.ProductMatcher, error) {
	memo, _ := ctx.Value(releaseTagPolicyMemoKey{}).(*releaseTagPolicyMemo)
	if memo != nil {
		memo.mu.Lock()
		defer memo.mu.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if memo != nil {
		if matcher, hit := memo.matchers[repoID]; hit {
			return matcher, nil
		}
	}
	matcher, err := s.loadReleaseProductMatcher(ctx, repoID)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		return nil, err
	}
	if memo != nil {
		memo.matchers[repoID] = matcher
	}
	return matcher, nil
}

type releaseTagPolicyMemoKey struct{}

type releaseTagPolicyMemo struct {
	mu       sync.Mutex
	matchers map[uuid.UUID]*repoconfig.ProductMatcher
}

func hasReleaseTagPolicyMemo(ctx context.Context) bool {
	memo, _ := ctx.Value(releaseTagPolicyMemoKey{}).(*releaseTagPolicyMemo)
	return memo != nil
}

// withReleaseTagPolicyMemo makes releaseProductMatcherForRepo resolve each
// repository's matcher once for the lifetime of ctx. Resolving it reads
// .hibou.yaml from the forge, so a caller that handles many tags of one
// repository in a row must not pay one forge request per tag. A failed read
// is not remembered: the next tag asks again, as it did before.
func withReleaseTagPolicyMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, releaseTagPolicyMemoKey{}, &releaseTagPolicyMemo{matchers: map[uuid.UUID]*repoconfig.ProductMatcher{}})
}

func (s *Server) loadReleaseProductMatcher(ctx context.Context, repoID uuid.UUID) (*repoconfig.ProductMatcher, error) {
	defaultMatcher, _ := (*repoconfig.RepoConfig)(nil).CompileProductMatcher()
	if s.repoConfigLoader == nil {
		return defaultMatcher, nil
	}
	repo, err := s.queries.GetRepositoryByID(ctx, repoID)
	if err != nil {
		return nil, err
	}
	if repo == nil {
		return nil, fmt.Errorf("%w: repository %s not found", errReleaseTagPolicy, repoID)
	}
	owner, name, ok := s.boundRepoCoordinates(ctx, repo)
	if !ok {
		return defaultMatcher, nil
	}
	cfg, err := s.repoConfigLoader.LoadForReporting(ctx, repo.Provider, owner, name, repo.DefaultBranch)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errReleaseTagPolicy, err)
	}
	s.persistRepoIncidentConfig(ctx, repo.ID, configOrEmpty(cfg))
	matcher, err := cfg.CompileProductMatcher()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errReleaseTagPolicy, err)
	}
	return matcher, nil
}

// reconcileReleasesForSnapshot derives release state from a freshly completed
// snapshot (ADR-024 §5). Releases are never hand-created:
//   - a snapshot-less release of this ref (forge webhook landed before the
//     upload) adopts the snapshot;
//   - a version tag with no release row derives one;
//   - a re-tagged version (same tag, different commit) repoints silently only
//     while no client runs the release — otherwise it flags a divergence for a
//     release manager to adopt or keep.
func (s *Server) reconcileReleasesForSnapshot(ctx context.Context, snapshotID uuid.UUID) {
	if err := s.reconcileReleaseSnapshot(ctx, snapshotID); err != nil {
		s.log.Warn().Err(err).Str("snapshot_id", snapshotID.String()).Msg("release derivation deferred")
	}
}

func (s *Server) reconcileReleaseSnapshot(ctx context.Context, snapshotID uuid.UUID) error {
	snapshot, err := s.queries.GetSnapshotByID(ctx, snapshotID)
	if err != nil || snapshot == nil {
		return err
	}
	attached, err := s.queries.AttachSnapshotToReleasesByRef(ctx, snapshot.RefID, snapshotID)
	if err != nil {
		s.log.Warn().Err(err).Str("snapshot_id", snapshotID.String()).Msg("failed to attach snapshot to releases")
		return err
	}
	if attached > 0 {
		if err := s.pinReleaseSnapshot(ctx, snapshotID); err != nil {
			s.log.Warn().Err(err).Str("snapshot_id", snapshotID.String()).Msg("failed to pin release snapshot; retention may prune it")
			return err
		}
	}

	ref, err := s.queries.GetRefByID(ctx, snapshot.RefID)
	if err != nil || ref == nil {
		return err
	}
	if ref.RefType != store.RefTypeTag {
		return nil
	}
	matcher, err := s.releaseProductMatcherForRepo(ctx, ref.RepoID)
	if err != nil {
		return err
	}
	productID, matched, err := matcher.Match(ref.Name)
	if err != nil {
		return err
	}
	if !matched {
		return nil
	}

	release, err := s.queries.GetReleaseByRepoVersion(ctx, ref.RepoID, ref.Name)
	if err != nil {
		s.log.Warn().Err(err).Str("tag", ref.Name).Msg("failed to load release for tag snapshot")
		return err
	}

	if release == nil {
		if _, err := s.queries.UpsertRelease(ctx, store.UpsertReleaseParams{
			RepoID:      ref.RepoID,
			RefID:       ref.ID,
			SnapshotID:  &snapshotID,
			Version:     ref.Name,
			ProductID:   productID,
			Source:      store.ReleaseSourceTag,
			PublishedAt: &snapshot.CreatedAt,
		}); err != nil {
			s.log.Warn().Err(err).Str("tag", ref.Name).Msg("failed to derive release from tag snapshot")
			return err
		}
		s.log.Info().Str("tag", ref.Name).Str("snapshot_id", snapshotID.String()).Msg("release derived from version tag")
		s.pinAfterRepoint(ctx, snapshotID, nil, uuid.Nil)
		return s.pinReleaseSnapshot(ctx, snapshotID)
	}

	if release.SnapshotID == nil || *release.SnapshotID == snapshotID {
		// attach above covered the nil case; identical snapshot needs nothing.
		return nil
	}

	current, err := s.queries.GetSnapshotByID(ctx, *release.SnapshotID)
	if err != nil {
		return err
	}
	if current == nil || current.CommitSHA == snapshot.CommitSHA {
		// Same code, newer analysis — follow it.
		if _, err := s.queries.SetReleaseSnapshot(ctx, release.ID, snapshotID); err != nil {
			s.log.Warn().Err(err).Str("tag", ref.Name).Msg("failed to refresh release snapshot")
			return err
		}
		s.pinAfterRepoint(ctx, snapshotID, release.SnapshotID, release.ID)
		return s.pinReleaseSnapshot(ctx, snapshotID)
	}

	// The tag moved to another commit.
	if release.DismissedCommitSHA == snapshot.CommitSHA {
		return nil
	}
	activeDeployments, err := s.queries.CountActiveDeploymentsByRelease(ctx, release.ID)
	if err != nil {
		return err
	}
	if activeDeployments == 0 {
		// Nobody runs it: the re-tag is a correction, follow it silently.
		if _, err := s.queries.SetReleaseSnapshot(ctx, release.ID, snapshotID); err != nil {
			s.log.Warn().Err(err).Str("tag", ref.Name).Msg("failed to repoint re-tagged release")
			return err
		}
		s.log.Info().Str("tag", ref.Name).Str("old_commit", current.CommitSHA).Str("new_commit", snapshot.CommitSHA).Msg("release repointed after re-tag (no active deployments)")
		s.pinAfterRepoint(ctx, snapshotID, release.SnapshotID, release.ID)
		return s.pinReleaseSnapshot(ctx, snapshotID)
	}
	if release.PendingSnapshotID != nil && *release.PendingSnapshotID == snapshotID {
		return nil
	}
	if _, err := s.queries.SetReleaseDivergence(ctx, release.ID, snapshotID); err != nil {
		s.log.Warn().Err(err).Str("tag", ref.Name).Msg("failed to flag release divergence")
		return err
	}
	s.log.Warn().Str("tag", ref.Name).Str("shipped_commit", current.CommitSHA).Str("tag_commit", snapshot.CommitSHA).Int64("active_deployments", activeDeployments).Msg("release diverged: tag recreated on another commit while clients run it")
	return nil
}

// pinAfterRepoint pins the snapshot a release now references and unpins the
// one it left, when no other release still needs it.
func (s *Server) pinAfterRepoint(ctx context.Context, newSnapshotID uuid.UUID, previousSnapshotID *uuid.UUID, releaseID uuid.UUID) {
	if err := s.pinReleaseSnapshot(ctx, newSnapshotID); err != nil {
		s.log.Warn().Err(err).Str("snapshot_id", newSnapshotID.String()).Msg("failed to pin release snapshot; retention may prune it")
	}
	if previousSnapshotID != nil && releaseID != uuid.Nil {
		s.unpinSnapshotIfUnreferenced(ctx, *previousSnapshotID, releaseID)
	}
}

func (s *Server) artifactProcessingLeaseDuration() time.Duration {
	if s.cfg.Worker.LeaseDuration > 0 {
		return s.cfg.Worker.LeaseDuration
	}
	return 5 * time.Minute
}

func (s *Server) artifactProcessingHeartbeatInterval() time.Duration {
	if s.cfg.Worker.HeartbeatInterval > 0 {
		return s.cfg.Worker.HeartbeatInterval
	}
	return s.artifactProcessingLeaseDuration() / 3
}

func (s *Server) startArtifactProcessingRun(ctx context.Context, snapshotID uuid.UUID) *artifactProcessingRun {
	runCtx, cancel := context.WithCancelCause(ctx)
	run := &artifactProcessingRun{ctx: runCtx, cancel: cancel, done: make(chan struct{})}
	interval := s.artifactProcessingHeartbeatInterval()
	if interval <= 0 {
		close(run.done)
		return run
	}
	go s.runArtifactProcessingHeartbeat(run, snapshotID, interval)
	return run
}

func (s *Server) stopArtifactProcessingRun(run *artifactProcessingRun) {
	run.cancel(nil)
	<-run.done
}

func (s *Server) runArtifactProcessingHeartbeat(run *artifactProcessingRun, snapshotID uuid.UUID, interval time.Duration) {
	defer close(run.done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-run.ctx.Done():
			return
		case <-ticker.C:
			renewed, err := s.queries.RenewArtifactProcessingSnapshotClaim(run.ctx, snapshotID, s.artifactWorkerID, time.Now().Add(s.artifactProcessingLeaseDuration()))
			if err != nil {
				if run.ctx.Err() != nil {
					return
				}
				run.cancel(fmt.Errorf("renew artifact processing claim: %w", err))
				return
			}
			if renewed == 0 {
				run.cancel(store.ErrArtifactProcessingClaimLost)
				return
			}
		}
	}
}

func (s *Server) loadClaimableSnapshotArtifacts(ctx context.Context, snapshotID uuid.UUID) ([]store.SnapshotArtifact, error) {
	artifacts, err := s.queries.ListSnapshotArtifactsBySnapshot(ctx, snapshotID)
	if err != nil {
		return nil, err
	}

	claimable := make([]store.SnapshotArtifact, 0, len(artifacts))
	for _, artifact := range artifacts {
		if !isClaimableSnapshotArtifact(artifact) {
			continue
		}
		claimable = append(claimable, artifact)
	}

	return claimable, nil
}

func (s *Server) loadSnapshotArtifact(ctx context.Context, artifact store.SnapshotArtifact) (loadedSnapshotArtifact, error) {
	reader, err := s.objStore.Get(ctx, artifact.ObjectKey)
	if err != nil {
		return loadedSnapshotArtifact{}, fmt.Errorf("load artifact %s: %w", artifact.ObjectKey, err)
	}
	content, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil {
		return loadedSnapshotArtifact{}, fmt.Errorf("read artifact %s: %w", artifact.ObjectKey, readErr)
	}
	if closeErr != nil {
		return loadedSnapshotArtifact{}, fmt.Errorf("close artifact %s: %w", artifact.ObjectKey, closeErr)
	}
	return loadedSnapshotArtifact{artifact: artifact, content: content}, nil
}

func (s *Server) ingestSARIFArtifact(ctx context.Context, queries *store.Queries, snapshot *store.Snapshot, artifact loadedSnapshotArtifact, scopes *configuredScopes) error {
	doc, err := sarif.Parse(bytes.NewReader(artifact.content))
	if err != nil {
		return fmt.Errorf("parse sarif artifact %s: %w", artifact.artifact.ID, err)
	}
	// The fallback identity (results without a scanner or content
	// fingerprint) is scoped to the repo, not the ref: a ref-scoped key gave
	// the same finding different fingerprints on a PR and on its target, so
	// triage recorded on main did not apply in the PR.
	ref, err := queries.GetRefByID(ctx, snapshot.RefID)
	if err != nil {
		return fmt.Errorf("load ref for sarif artifact %s: %w", artifact.artifact.ID, err)
	}
	if ref == nil {
		return fmt.Errorf("load ref for sarif artifact %s: ref %s not found", artifact.artifact.ID, snapshot.RefID)
	}
	parsedFindings, err := sarif.ExtractFindings(doc, ref.RepoID.String())
	if err != nil {
		return fmt.Errorf("extract sarif findings %s: %w", artifact.artifact.ID, err)
	}
	genericFindings := make([]findings.GenericFinding, 0, len(parsedFindings))
	droppedAdvisories, droppedSecrets := 0, 0
	for _, finding := range parsedFindings {
		// Scanners that also do dependency scanning interleave advisories
		// (rule ID = CVE/GHSA/…) with real SAST results; the SBOM pipeline
		// already reports those with component context, so keeping them would
		// double-count every dependency vulnerability as a SAST finding.
		if sarif.IsAdvisoryFinding(finding.RuleID, finding.Rule) {
			droppedAdvisories++
			continue
		}
		// Trivy also interleaves secret detections; the secret scanner owns
		// those, so a SAST copy would duplicate every leaked credential.
		if sarif.IsSecretFinding(finding.Rule) {
			droppedSecrets++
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
	if droppedAdvisories > 0 {
		s.log.Info().
			Str("snapshot", snapshot.ID.String()).
			Int("dropped", droppedAdvisories).
			Msg("skipped dependency advisories reported as SAST findings")
	}
	if droppedSecrets > 0 {
		s.log.Info().
			Str("snapshot", snapshot.ID.String()).
			Int("dropped", droppedSecrets).
			Msg("skipped secret detections reported as SAST findings")
	}
	_, err = findings.NewIngester(queries, s.log).Ingest(ctx, snapshot.ID, genericFindings)
	if err != nil {
		return fmt.Errorf("ingest sarif findings %s: %w", artifact.artifact.ID, err)
	}
	runs := sarifProducerRuns(doc, artifact.artifact, scopes)
	if err := queries.ReplaceArtifactProducerRuns(ctx, snapshot.ID, artifact.artifact.ID, runs); err != nil {
		return fmt.Errorf("record producer runs %s: %w", artifact.artifact.ID, err)
	}
	sourceKind := store.ProducerSourceCI
	if artifact.artifact.Origin == store.ArtifactOriginServer {
		sourceKind = store.ProducerSourceWorker
	}
	var attemptPtr *int32
	if snapshot.RunAttempt != nil {
		if n, parseErr := strconv.ParseInt(strings.TrimSpace(*snapshot.RunAttempt), 10, 32); parseErr == nil {
			a := int32(n)
			attemptPtr = &a
		}
	}
	for _, run := range runs {
		if err := queries.SetProducerRunSourceMetadata(ctx, snapshot.ID, run.Producer, sourceKind, snapshot.RunID, attemptPtr); err != nil {
			return fmt.Errorf("record producer source metadata %s: %w", artifact.artifact.ID, err)
		}
		if sourceKind == store.ProducerSourceCI && run.Outcome == store.ProducerOutcomeCompleted &&
			(run.Producer == "fouine" || run.Producer == "sast:fouine" || run.Producer == "iac:fouine") {
			if err := queries.RecordFouineCIActivity(ctx, ref.RepoID, ref.RefType == store.RefTypePullRequest, time.Now()); err != nil {
				return fmt.Errorf("record fouine ci activity: %w", err)
			}
		}
	}
	if artifact.artifact.PlanID != nil && artifact.artifact.PlanJobID != nil {
		if err := queries.BindArtifactToPlanJob(ctx, artifact.artifact.ID, *artifact.artifact.PlanID, *artifact.artifact.PlanJobID); err != nil {
			return fmt.Errorf("bind producer runs to plan job %s: %w", artifact.artifact.ID, err)
		}
	}
	return nil
}

// afterArtifactIngest runs the cross-snapshot steps once every artifact is
// ingested, before the snapshot completes and the gate reads it: triage
// follows re-keyed findings first (its pairing must see only reported rows),
// then findings the producers did not re-check are carried forward.
func (s *Server) afterArtifactIngest(ctx context.Context, snapshot *store.Snapshot) {
	s.carryTriageAcrossRekeys(ctx, snapshot)
	s.reconcileFindingPresence(ctx, snapshot.ID)
}

// sarifProducerRuns turns each SARIF run into its producer_runs row (ADR-034
// §2): the run's own evidence, completed by what the uploader declared.
// SARIF wins for the version. Scope comes from the upload's declaration,
// else from .hibou.yaml's scanners section, else it is an assumed full run.
func sarifProducerRuns(doc *sarif.Document, artifact store.SnapshotArtifact, scopes *configuredScopes) []store.ProducerRunInput {
	evidence := sarif.ExtractRunEvidence(doc)
	runs := make([]store.ProducerRunInput, 0, len(evidence))
	for _, run := range evidence {
		producer := run.Producer
		if producer == "" && artifact.ToolName != nil {
			producer = strings.ToLower(strings.TrimSpace(*artifact.ToolName))
		}
		input := store.ProducerRunInput{
			Producer:      producer,
			Version:       artifact.ToolVersion,
			ConfigDigest:  artifact.ConfigDigest,
			Scope:         store.ProducerScopeFull,
			ScopeDeclared: artifact.Scope != nil,
			ScopePaths:    artifact.ScopePaths,
			Outcome:       run.Outcome,
			FindingCount:  run.FindingCount,
		}
		if run.Version != "" {
			version := run.Version
			input.Version = &version
		}
		// Retain the reporting identity even for partial scans. Only a
		// completed full scan can use it to establish absence.
		if run.EngineBlake3 != "" && run.RulepackBlake3 != "" {
			digest := "fouine-det:" + run.EngineBlake3 + ":" + run.RulepackBlake3
			if artifact.ConfigDigest != nil && *artifact.ConfigDigest != "" {
				digest += ":" + *artifact.ConfigDigest
			}
			input.ConfigDigest = &digest
		}
		var extScope string
		var extPaths []string
		var extDeclared bool
		if artifact.Scope != nil {
			extScope = *artifact.Scope
			extDeclared = true
			if extScope == store.ProducerScopePartial {
				extPaths = artifact.ScopePaths
			}
		} else {
			extScope, extPaths, extDeclared = scopes.runScope(producer)
		}
		if run.EffectiveScope == store.ProducerScopePartial {
			input.Scope = store.ProducerScopePartial
			input.ScopeDeclared = true
			switch {
			case len(run.TargetPaths) == 0:
				input.ScopePaths = nil
			case extScope == store.ProducerScopePartial && len(extPaths) == 0:
				input.ScopePaths = nil
			case extScope == store.ProducerScopePartial:
				input.ScopePaths = intersectScopePaths(run.TargetPaths, extPaths)
			default:
				input.ScopePaths = run.TargetPaths
			}
		} else {
			input.Scope = extScope
			input.ScopePaths = extPaths
			input.ScopeDeclared = extDeclared
		}
		if input.Scope == store.ProducerScopePartial && input.Outcome == store.ProducerOutcomeCompleted {
			input.Outcome = store.ProducerOutcomePartial
		}
		if run.Detail != "" {
			detail := run.Detail
			input.Detail = &detail
		}
		input.SkippedFiles = make([]store.SkippedFile, len(run.Skipped))
		for i, skipped := range run.Skipped {
			input.SkippedFiles[i] = store.SkippedFile{Path: skipped.Path, Reason: skipped.Reason}
		}
		covMeta := store.ProducerCoverageMetadata{
			GlobalGap:     run.GlobalGap,
			ExcludedPaths: run.ExcludedPaths,
		}
		if len(run.Boundaries) > 0 {
			covMeta.Boundaries = make([]store.CoverageBoundary, len(run.Boundaries))
			for i, b := range run.Boundaries {
				covMeta.Boundaries[i] = store.CoverageBoundary{ID: b.ID, Path: b.Path}
			}
		}
		input.CoverageMetadata = covMeta
		runs = append(runs, input)
	}
	return runs
}

func normScopePrefix(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "file://")
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	p = strings.TrimSuffix(p, "/")
	if p == "." {
		return ""
	}
	return p
}

// intersectScopePaths returns the narrower overlapping path prefixes between
// two partial scope declarations, or nil when they are disjoint.
func intersectScopePaths(aPaths, bPaths []string) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(p string) {
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	for _, a := range aPaths {
		na := normScopePrefix(a)
		for _, b := range bPaths {
			nb := normScopePrefix(b)
			switch {
			case na == "" && nb == "":
				add(".")
			case na == "":
				add(nb)
			case nb == "":
				add(na)
			case na == nb || strings.HasPrefix(na, nb+"/"):
				add(na)
			case strings.HasPrefix(nb, na+"/"):
				add(nb)
			}
		}
	}
	return out
}

// recordFailedArtifactRun marks a SARIF artifact that could not be ingested
// as a failed run of its producer, so its findings read as not re-checked
// instead of fixed. Best effort, outside the rolled-back ingest transaction.
func (s *Server) recordFailedArtifactRun(ctx context.Context, snapshot *store.Snapshot, artifact store.SnapshotArtifact, cause error) {
	if artifact.Kind != "sarif" || s.queries == nil {
		return
	}
	producer := "unknown"
	if artifact.ToolName != nil && strings.TrimSpace(*artifact.ToolName) != "" {
		producer = strings.ToLower(strings.TrimSpace(*artifact.ToolName))
	}
	detail := truncateArtifactProcessingMessage(cause.Error())
	if err := s.queries.ReplaceArtifactProducerRuns(ctx, snapshot.ID, artifact.ID, []store.ProducerRunInput{{
		Producer:      producer,
		Version:       artifact.ToolVersion,
		ConfigDigest:  artifact.ConfigDigest,
		Scope:         store.ProducerScopeFull,
		ScopeDeclared: artifact.Scope != nil,
		Outcome:       store.ProducerOutcomeFailed,
		Detail:        &detail,
	}}); err != nil {
		s.log.Warn().Err(err).Str("artifact", artifact.ID.String()).Msg("record failed producer run")
	}
}

// scanRuleInput maps a parsed SARIF rule descriptor onto the generic ingest
// input consumed by the findings package (keeps sarif and findings decoupled).
func scanRuleInput(rule *sarif.RuleDescriptor) *findings.ScanRuleInput {
	if rule == nil {
		return nil
	}
	return &findings.ScanRuleInput{
		Name:             rule.Name,
		ShortDescription: rule.ShortDescription,
		FullDescription:  rule.FullDescription,
		HelpURI:          rule.HelpURI,
		HelpMarkdown:     rule.HelpMarkdown,
		DefaultLevel:     rule.DefaultLevel,
		SecuritySeverity: rule.SecuritySeverity,
		Precision:        rule.Precision,
		CWEs:             rule.CWEs,
		Tags:             rule.Tags,
		Properties:       rule.Properties,
	}
}

func (s *Server) ingestSBOMArtifact(ctx context.Context, queries *store.Queries, snapshot *store.Snapshot, artifact loadedSnapshotArtifact) (int, error) {
	format := optionalStringValue(artifact.artifact.Format)
	componentsBefore, err := queries.CountComponentsBySnapshot(ctx, snapshot.ID)
	if err != nil {
		return 0, fmt.Errorf("count snapshot components before ingest %s: %w", snapshot.ID, err)
	}
	switch format {
	case "cyclonedx-json":
		if err := s.ingestCycloneDXSBOMArtifact(ctx, queries, snapshot, artifact); err != nil {
			return 0, err
		}
	case "spdx-json":
		if err := s.ingestSPDXSBOMArtifact(ctx, queries, snapshot, artifact); err != nil {
			return 0, err
		}
	default:
		return 0, nil
	}
	componentsAfter, err := queries.CountComponentsBySnapshot(ctx, snapshot.ID)
	if err != nil {
		return 0, fmt.Errorf("count snapshot components after ingest %s: %w", snapshot.ID, err)
	}
	if componentsAfter <= componentsBefore {
		return 0, nil
	}
	return int(componentsAfter - componentsBefore), nil
}

// componentProvenanceLabels records WHICH uploaded artifact a component came
// from. A snapshot routinely ingests several SBOMs (one per language tree, plus
// a container image), and after ingest they collapse into one flat component
// set — so today there is no way to tell a Go dependency from a frontend one, or
// a shipped image layer from a source-tree scan. Storing the artifact's own
// filename is the smallest thing that makes that recoverable, and it is the
// prerequisite for ever attaching a distribution ("shipped" vs "source") to an
// upload.
//
// The key set is flat because the column is merged with jsonb `||`; see the
// AttachComponentToSnapshot query.
func componentProvenanceLabels(artifact store.SnapshotArtifact) json.RawMessage {
	label := inventorySourceLabel(artifact)
	if label == "" {
		return nil
	}
	labels := map[string]any{label: true}
	if kind := strings.TrimSpace(artifact.Kind); kind != "" {
		labels["sbom_kind:"+kind] = true
	}
	encoded, err := json.Marshal(labels)
	if err != nil {
		// A map of strings cannot fail to marshal; degrade to no labels rather
		// than failing an ingest over provenance metadata.
		return nil
	}
	return encoded
}

func (s *Server) ingestCycloneDXSBOMArtifact(ctx context.Context, queries *store.Queries, snapshot *store.Snapshot, artifact loadedSnapshotArtifact) error {
	components, dependencies, rootBomRef, bomRefIndex, err := sbom.ParseCycloneDXJSONGraph(artifact.content)
	if err != nil {
		return fmt.Errorf("parse sbom artifact %s: %w", artifact.artifact.ID, err)
	}
	componentIDsByBomRef := make(map[string]uuid.UUID, len(bomRefIndex))
	provenance := componentProvenanceLabels(artifact.artifact)
	doc := store.InventoryDocument{Rows: make([]store.InventoryRow, 0, len(components))}
	for _, component := range components {
		storedComponent, err := queries.UpsertComponent(ctx, component.PURL, component.Name, component.Version, component.Ecosystem)
		if err != nil {
			return fmt.Errorf("upsert component %s: %w", component.PURL, err)
		}
		// The built-in extractor's properties (relationship, scope, module,
		// registry, layer) become labels next to the artifact's own (ADR-045 §5).
		appendLicenseClaims(&doc, storedComponent.ID, component.LicenseClaims)
		doc.Rows = append(doc.Rows, store.InventoryRow{ComponentID: storedComponent.ID, Labels: componentLabelsWithProperties(provenance, component)})
		for _, bomRef := range component.BomRefs {
			componentIDsByBomRef[bomRef] = storedComponent.ID
		}
	}
	if rootBomRef != "" {
		if componentID, ok := componentIDsByBomRef[rootBomRef]; ok {
			doc.Root = &componentID
		}
	}
	doc.Edges = cycloneDXEdges(dependencies, componentIDsByBomRef)
	return ingestInventoryDocument(ctx, queries, snapshot, artifact.artifact, doc)
}

func (s *Server) ingestSPDXSBOMArtifact(ctx context.Context, queries *store.Queries, snapshot *store.Snapshot, artifact loadedSnapshotArtifact) error {
	components, err := sbom.ParseSPDXJSON(artifact.content)
	if err != nil {
		return fmt.Errorf("parse sbom artifact %s: %w", artifact.artifact.ID, err)
	}
	provenance := componentProvenanceLabels(artifact.artifact)
	doc := store.InventoryDocument{Rows: make([]store.InventoryRow, 0, len(components))}
	for _, component := range components {
		storedComponent, err := queries.UpsertComponent(ctx, component.PURL, component.Name, component.Version, component.Ecosystem)
		if err != nil {
			return fmt.Errorf("upsert component %s: %w", component.PURL, err)
		}
		appendLicenseClaims(&doc, storedComponent.ID, component.LicenseClaims)
		doc.Rows = append(doc.Rows, store.InventoryRow{ComponentID: storedComponent.ID, Labels: provenance})
	}
	return ingestInventoryDocument(ctx, queries, snapshot, artifact.artifact, doc)
}

func appendLicenseClaims(doc *store.InventoryDocument, id uuid.UUID, claims []sbom.LicenseClaim) {
	for _, c := range claims {
		doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{
			Binding: c.Binding, ComponentID: id, SourceKind: c.SourceKind, Occurrence: c.Occurrence, Relationship: c.Relationship, Raw: c.Raw, Licenses: c.Licenses,
		})
	}
}

// ingestInventoryDocument stores the artifact's rows as its own inventory
// set, records it as a source of the snapshot and recomputes the
// snapshot's effective inventory (ADR-045, Database section).
func ingestInventoryDocument(ctx context.Context, queries *store.Queries, snapshot *store.Snapshot, artifact store.SnapshotArtifact, doc store.InventoryDocument) error {
	label := inventorySourceLabel(artifact)
	if label == "" {
		return nil
	}
	if len(doc.Rows) == 0 {
		// An empty or unrecognized document cannot establish removals.
		// It also cannot vouch for declarations from a previous import.
		return queries.ClearSourceLicenseAssertions(ctx, snapshot.ID, label)
	}
	var artifactID *uuid.UUID
	if artifact.ID != uuid.Nil {
		id := artifact.ID
		artifactID = &id
	}
	if _, err := queries.IngestInventorySource(ctx, snapshot.ID, label, artifactID, nil, doc); err != nil {
		return fmt.Errorf("ingest inventory source %s: %w", label, err)
	}
	return nil
}

// inventorySourceLabel is the provenance key an artifact's rows carry: its
// filename, or its id for an unnamed upload, since every source of a
// snapshot is known by a label (ADR-045 §5).
func inventorySourceLabel(artifact store.SnapshotArtifact) string {
	if filename := strings.TrimSpace(artifact.Filename); filename != "" {
		return "sbom:" + filename
	}
	if artifact.ID != uuid.Nil {
		return "sbom:" + artifact.ID.String()
	}
	return ""
}

func cycloneDXEdges(dependencies []sbom.ParsedDependency, componentIDsByBomRef map[string]uuid.UUID) []store.InventoryEdge {
	var edges []store.InventoryEdge
	for _, dependency := range dependencies {
		componentID, ok := componentIDsByBomRef[dependency.Ref]
		if !ok {
			continue
		}
		for _, dependsOnRef := range dependency.DependsOn {
			dependsOnID, ok := componentIDsByBomRef[dependsOnRef]
			if !ok || dependsOnID == componentID {
				continue
			}
			edges = append(edges, store.InventoryEdge{ComponentID: componentID, DependsOnComponentID: dependsOnID})
		}
	}
	return edges
}

func isClaimableSnapshotArtifact(artifact store.SnapshotArtifact) bool {
	switch artifact.Kind {
	case "sarif":
		return true
	case "sbom":
		format := optionalStringValue(artifact.Format)
		return format == "cyclonedx-json" || format == "spdx-json"
	default:
		return false
	}
}

func optionalStringValue(value *string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(*value)
}

func truncateArtifactProcessingError(err error) string {
	if err == nil {
		return ""
	}
	return truncateArtifactProcessingMessage(err.Error())
}

func truncateArtifactProcessingMessage(message string) string {
	message = strings.TrimSpace(message)
	if len(message) <= maxArtifactProcessingErrorLen {
		return message
	}
	return message[:maxArtifactProcessingErrorLen]
}

func shouldAbortArtifactProcessing(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, store.ErrArtifactProcessingClaimLost)
}

func formatArtifactProcessingFailures(failures []artifactProcessingFailure) string {
	parts := make([]string, 0, len(failures))
	for _, failure := range failures {
		parts = append(parts, fmt.Sprintf("%s %s: %v", failure.kind, failure.artifactID, failure.err))
	}
	if len(parts) == 1 {
		return "artifact ingest warning: " + parts[0]
	}
	return "artifact ingest warnings: " + strings.Join(parts, "; ")
}

// refreshScanCoverageForSnapshot updates the scanner coverage inventory
// (ADR-035 §6) when a default-branch snapshot finishes: its runs are the
// inventory's evidence.
func (s *Server) refreshScanCoverageForSnapshot(ctx context.Context, snapshotID uuid.UUID) {
	if s.scanCatalog == nil {
		return
	}
	snapshot, err := s.queries.GetSnapshotByID(ctx, snapshotID)
	if err != nil || snapshot == nil {
		return
	}
	ref, err := s.queries.GetRefByID(ctx, snapshot.RefID)
	if err != nil || ref == nil {
		return
	}
	repo, err := s.queries.GetRepositoryByID(ctx, ref.RepoID)
	if err != nil || repo == nil || ref.Name != repo.DefaultBranch {
		return
	}
	s.refreshScanCoverageAsync(repo)
}

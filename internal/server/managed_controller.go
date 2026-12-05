package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/remediation"
	"github.com/hibouhq/hibou/internal/secretscan"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/toolchain"
	"github.com/hibouhq/hibou/internal/workload"
)

// ManagedWorkloadRunner executes isolated remediation prepare/generate/verify jobs.
type ManagedWorkloadRunner interface {
	Ready(context.Context) error
	Run(context.Context, workload.Request) (workload.Result, error)
	Cleanup(context.Context) error
}

type permanentManagedError struct{ err error }

func (e permanentManagedError) Error() string { return e.err.Error() }
func (e permanentManagedError) Unwrap() error { return e.err }

func permanentManaged(err error) error {
	if err == nil {
		return nil
	}
	return permanentManagedError{err: err}
}

func isPermanentManagedError(err error) bool {
	var perm permanentManagedError
	return errors.As(err, &perm)
}

func sanitizeControllerFailureMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, err.Error())
	msg = strings.Join(strings.Fields(msg), " ")
	const maxLen = 400
	runes := []rune(msg)
	if len(runes) > maxLen {
		msg = string(runes[:maxLen-3]) + "..."
	}
	return msg
}

// RunManagedController belongs to the separately deployed controller, never
// the API background loops. Only the shared runner creates Kubernetes Jobs.
func (s *Server) RunManagedController(ctx context.Context, runner ManagedWorkloadRunner, cfg config.ManagedExecutionConfig, jobTimeout time.Duration) error {
	if !cfg.Enabled || runner == nil || s.objStore == nil || jobTimeout <= 0 {
		return errors.New("managed controller requires enabled execution, a runner and private artifact storage")
	}
	if err := runner.Ready(ctx); err != nil {
		return err
	}
	if err := runner.Cleanup(ctx); err != nil {
		return err
	}
	registry, err := remediation.NewNPMMirrorClient(remediation.NPMMirrorConfig{
		URL: cfg.RegistryURL, CAFile: cfg.RegistryCAFile, TokenFile: cfg.RegistryTokenFile,
	})
	if err != nil {
		return err
	}
	defer registry.CloseIdleConnections()

	id := uuid.New()
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.queries.RemoveRemediationController(cleanupCtx, id); err != nil {
			s.log.Error().Err(err).Msg("remove Kubernetes remediation controller heartbeat")
		}
	}()

	group, runCtx := errgroup.WithContext(ctx)
	group.Go(func() error {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		readyCheckTick := 0
		for {
			// Probe Kubernetes workload readiness every ~30s (and on tick 0) so
			// routine heartbeats avoid hammering the API server while still
			// withholding heartbeats whenever readiness drops.
			ready := true
			if readyCheckTick%3 == 0 {
				if err := runner.Ready(runCtx); err != nil {
					ready = false
					s.log.Warn().Err(err).Msg("kubernetes workload readiness check failed")
				}
			}
			readyCheckTick++
			if ready {
				if err := s.queries.HeartbeatRemediationController(runCtx, id, cfg.Profile()); err != nil && runCtx.Err() == nil {
					s.log.Warn().Err(err).Msg("remediation controller heartbeat failed")
				}
			}
			select {
			case <-runCtx.Done():
				return nil
			case <-ticker.C:
			}
		}
	})
	group.Go(func() error {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			if err := s.cleanupManagedArtifacts(runCtx); err != nil && runCtx.Err() == nil {
				s.log.Warn().Err(err).Msg("managed remediation artifact cleanup failed")
			}
			if err := runner.Cleanup(runCtx); err != nil && runCtx.Err() == nil {
				s.log.Warn().Err(err).Msg("managed workload runner cleanup failed")
			}
			select {
			case <-runCtx.Done():
				return nil
			case <-ticker.C:
			}
		}
	})
	group.Go(func() error {
		for {
			job, err := s.queries.ClaimRemediationJob(runCtx, uuid.New())
			if err != nil {
				if runCtx.Err() != nil {
					return nil
				}
				s.log.Warn().Err(err).Msg("claim remediation job failed")
			} else if job != nil {
				if err := s.runManagedClaim(runCtx, runner, cfg, job, registry, jobTimeout); err != nil {
					s.log.Error().Err(err).Str("job_id", job.ID.String()).Msg("managed Kubernetes remediation failed")
				}
				continue
			}
			timer := time.NewTimer(2 * time.Second)
			select {
			case <-runCtx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
	})
	return group.Wait()
}

func (s *Server) runManagedClaim(ctx context.Context, runner ManagedWorkloadRunner, cfg config.ManagedExecutionConfig, job *store.RemediationJob, registry *http.Client, jobTimeout time.Duration) (returnErr error) {
	var request remediation.ManagedInput
	if job.State == "generating" && json.Unmarshal(job.Request, &request) == nil &&
		len(request.Units) > 1 && len(request.Units) <= remediation.MaxUnits {
		jobTimeout *= time.Duration(len(request.Units))
	}
	workCtx, cancel := context.WithTimeout(ctx, min(jobTimeout, time.Until(job.ExpiresAt)))
	defer cancel()

	renewDone := make(chan struct{})
	go func() {
		defer close(renewDone)
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-workCtx.Done():
				return
			case <-ticker.C:
				ok, err := s.queries.RenewRemediationLease(workCtx, job.ID, job.LeaseToken.UUID)
				if err != nil || !ok {
					if err != nil {
						s.log.Error().Err(err).Str("job_id", job.ID.String()).Msg("renew remediation claim")
					}
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-renewDone }()
	defer func() {
		if returnErr == nil || ctx.Err() != nil {
			return
		}
		finishCtx, finishCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer finishCancel()
		if !isPermanentManagedError(returnErr) && job.Attempts < 3 {
			requeued, requeueErr := s.queries.RequeueRemediationJob(finishCtx, job.ID, job.LeaseToken.UUID, "transient remediation failure; retrying")
			if requeueErr == nil && requeued {
				_ = s.queries.RecordRemediationEvent(finishCtx, job.ID, "requeued", map[string]any{"attempts": job.Attempts})
				return
			}
			returnErr = errors.Join(returnErr, requeueErr)
		}
		failureMessage := "Kubernetes remediation failed; inspect the controller audit/logs and prepare a new draft."
		if isPermanentManagedError(returnErr) {
			if msg := sanitizeControllerFailureMessage(returnErr); msg != "" {
				failureMessage = msg
			}
		}
		failedResult := json.RawMessage(`{}`)
		if job.State == "generating" && len(job.Result) > 0 {
			var prev remediation.ManagedResult
			if json.Unmarshal(job.Result, &prev) == nil && len(prev.Modules) > 0 {
				prev.Artifact = nil
				prev.Files = nil
				prev.Error = ""
				if encoded, err := json.Marshal(prev); err == nil {
					failedResult = encoded
				}
			}
		}
		_, finishErr := s.queries.FinishRemediationJob(finishCtx, job.ID, job.LeaseToken.UUID, "failed", failedResult, "", failureMessage)
		returnErr = errors.Join(returnErr, finishErr)
	}()

	result, err := s.executeManagedClaim(workCtx, runner, cfg, job, registry)
	if workCtx.Err() != nil {
		return workCtx.Err()
	}
	if err != nil {
		return err
	}
	if result == nil {
		return permanentManaged(errors.New("managed remediation returned no result"))
	}

	state, key := "awaiting_selection", ""
	if job.State == "generating" {
		if result.Artifact == nil {
			return permanentManaged(errors.New("verified generation returned no artifact"))
		}
		state = "ready"
		payload, err := json.Marshal(result)
		if err != nil || len(payload) > remediation.MaxInputBytes {
			return permanentManaged(errors.New("verified private artifact exceeds storage limits"))
		}
		key = "remediation/" + job.RepoID.String() + "/" + job.ID.String() + "/" + job.LeaseToken.UUID.String() + ".json"
		if err := s.queries.RegisterRemediationArtifact(workCtx, key, job.ID, job.ExpiresAt); err != nil {
			return err
		}
		if err := s.objStore.Put(workCtx, key, bytes.NewReader(payload), "application/json"); err != nil {
			return err
		}
		result.Files = nil
		result.Artifact.Patch = nil
		if len(job.Result) > 0 {
			var prev remediation.ManagedResult
			if json.Unmarshal(job.Result, &prev) == nil && len(prev.Modules) > 0 {
				result.Modules = prev.Modules
			}
		}
		result.Error = ""
	}

	data, err := json.Marshal(result)
	if err != nil {
		return permanentManaged(err)
	}
	ok, err := s.queries.FinishRemediationJob(workCtx, job.ID, job.LeaseToken.UUID, state, data, key, "")
	if err != nil || !ok {
		if key != "" {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cleanupCancel()
			if cleanupErr := s.queries.ScheduleRemediationArtifactCleanup(cleanupCtx, key); cleanupErr != nil {
				s.log.Error().Err(cleanupErr).Msg("schedule rejected remediation artifact cleanup")
			}
		}
		return errors.Join(err, store.ErrRemediationConflict)
	}
	return nil
}

func (s *Server) executeManagedClaim(ctx context.Context, runner ManagedWorkloadRunner, cfg config.ManagedExecutionConfig, job *store.RemediationJob, registry *http.Client) (*remediation.ManagedResult, error) {
	var input remediation.ManagedInput
	if err := json.Unmarshal(job.Request, &input); err != nil {
		return nil, permanentManaged(err)
	}
	if input.BaseSHA != job.BaseSHA || input.Profile != cfg.Profile() {
		return nil, permanentManaged(errors.New("managed source/profile changed; prepare a new draft"))
	}
	input.Profiles = cfg.Profiles
	input.Tool.RegistryOrigin = cfg.RegistryURL

	repo, err := s.queries.GetRepositoryByID(ctx, job.RepoID)
	if err != nil || repo == nil {
		return nil, permanentManaged(errors.New("managed repository unavailable"))
	}
	scratch, err := os.MkdirTemp("", "hibou-controller-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(scratch) }()

	checkout, err := s.managedCheckout(ctx, repo, job, scratch)
	if err != nil {
		return nil, err
	}
	defer checkout.Close()

	snapshot, err := remediation.CaptureManagedSnapshot(ctx, checkout.Dir, job.BaseSHA)
	if err != nil {
		return nil, err
	}
	match := s.managedMatch(repo)
	if job.State == "preparing" {
		return remediation.PrepareManagedModules(ctx, checkout.Dir, input, snapshot, match)
	}
	if job.State != "generating" || input.Operation != "generate" {
		return nil, permanentManaged(errors.New("managed job is not an executable generation claim"))
	}
	if len(input.Units) == 0 || len(input.Units) > remediation.MaxUnits {
		return nil, permanentManaged(errors.New("managed generation requires bounded selected units"))
	}
	profiles := make([]toolchain.Profile, len(input.Units))
	for i, unit := range input.Units {
		switch unit.Manager {
		case "npm":
			profiles[i], err = remediation.ValidateUnitToolchain(snapshot, unit, cfg.Profiles)
			if err != nil {
				return nil, permanentManaged(err)
			}
		case "maven", "python":
			if len(cfg.Profiles) == 0 {
				return nil, permanentManaged(errors.New("no approved remediation profile configured"))
			}
			profiles[i] = cfg.Profiles[0]
		default:
			return nil, permanentManaged(fmt.Errorf("unsupported remediation manager %q", unit.Manager))
		}
	}
	parts := make([]*remediation.ManagedResult, 0, len(input.Units))
	for i, unit := range input.Units {
		single := input
		single.Units = []remediation.Unit{unit}
		if unit.Manager == "npm" {
			single.Tool = remediation.ProfileTool(profiles[i], cfg.RegistryURL)
		} else {
			single.Tool = remediation.Tool{}
		}
		part, err := s.executeManagedUnit(ctx, runner, cfg, job, repo, checkout.Dir, snapshot, single, profiles[i], registry, i)
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
	}
	if _, _, _, err := s.managedLiveTarget(ctx, repo); err != nil {
		return nil, permanentManaged(err)
	}
	return remediation.MergeManagedResults(ctx, checkout.Dir, input, parts)
}

func (s *Server) executeManagedUnit(ctx context.Context, runner ManagedWorkloadRunner, cfg config.ManagedExecutionConfig, job *store.RemediationJob, repo *store.Repository, repository string, snapshot remediation.ManagedSnapshot, input remediation.ManagedInput, profile toolchain.Profile, registry *http.Client, index int) (*remediation.ManagedResult, error) {
	match := s.managedMatch(repo)
	var err error
	snapshot, err = remediation.SelectManagedSnapshot(snapshot, input.Units)
	if err != nil {
		return nil, permanentManaged(err)
	}
	managers := make([]string, 0, len(input.Units))
	for _, u := range input.Units {
		managers = append(managers, u.Manager)
	}
	handler, closeBroker, err := remediation.ManagedBrokerHandlerWithOptions(ctx, match, registry, remediation.ManagedBrokerOptions{
		Managers:              managers,
		AllowPublicRegistries: cfg.AllowPublicRegistries || s.cfg.IsDevelopment(),
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := closeBroker(); err != nil {
			s.log.Error().Err(err).Str("job_id", job.ID.String()).Msg("close managed registry broker")
		}
	}()

	request := remediation.ManagedWorkload{Input: input, Snapshot: snapshot}
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, permanentManaged(err)
	}
	run := workload.Request{
		ID: fmt.Sprintf("%s-%d", job.ID, index), Fence: job.LeaseToken.UUID.String(), Class: workload.ClassRemediation, Image: profile.Image, Input: payload, Handler: handler,
		OnIdentity: func(ctx context.Context, identity workload.Identity) error {
			return s.queries.BindRemediationWorkload(ctx, job.ID, job.LeaseToken.UUID, identity.Attempt, identity.JobUID, identity.PodUID)
		},
	}
	completed, err := runner.Run(ctx, run)
	if err != nil {
		return nil, err
	}
	var result remediation.ManagedResult
	if err := json.Unmarshal(completed.Output, &result); err != nil {
		return nil, err
	}
	if result.Error != "" {
		return nil, permanentManaged(errors.New(result.Error))
	}
	if result.Artifact == nil {
		return nil, permanentManaged(errors.New("managed generator returned no candidate artifact"))
	}
	if err := s.queries.RecordRemediationEvent(ctx, job.ID, "candidate_checked", map[string]string{
		"job_uid": completed.JobUID, "pod_uid": completed.PodUID, "catalog": cfg.Profile(), "toolchain": profile.Fingerprint(),
	}); err != nil {
		return nil, err
	}

	request.Input.Operation, request.Input.Candidate = "verify", &result
	run.ID += "-verify"
	run.Input, err = json.Marshal(request)
	if err != nil {
		return nil, permanentManaged(err)
	}
	verified, err := runner.Run(ctx, run)
	if err != nil {
		return nil, err
	}
	var verification remediation.ManagedResult
	if err := json.Unmarshal(verified.Output, &verification); err != nil {
		return nil, err
	}
	if verification.Error != "" {
		return nil, permanentManaged(errors.New(verification.Error))
	}
	if verification.Artifact == nil || verification.Artifact.SHA256 != result.Artifact.SHA256 {
		return nil, permanentManaged(errors.New("independent Kubernetes verifier did not confirm the reviewed candidate"))
	}
	if err := remediation.ValidateManagedArtifact(input, verification.Artifact); err != nil {
		return nil, permanentManaged(err)
	}
	backend := remediation.NPMBackend{Tool: input.Tool, Match: match}
	if err := remediation.VerifyManagedCandidate(ctx, repository, input, &result, backend, false); err != nil {
		return nil, permanentManaged(err)
	}
	if err := s.queries.RecordRemediationEvent(ctx, job.ID, "verified", map[string]string{
		"job_uid": verified.JobUID, "pod_uid": verified.PodUID, "catalog": cfg.Profile(), "toolchain": profile.Fingerprint(),
	}); err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *Server) managedCheckout(ctx context.Context, repo *store.Repository, job *store.RemediationJob, scratch string) (*secretscan.ManifestCheckout, error) {
	ctx, provider, live, err := s.managedLiveTarget(ctx, repo)
	if err != nil {
		return nil, permanentManaged(errors.New("managed immutable source unavailable"))
	}
	cloneURL, err := trustedCloneURL(provider, live.Owner, live.Name, live.CloneURL)
	if err != nil {
		return nil, permanentManaged(errors.New("managed immutable source unavailable"))
	}
	var token string
	if auth, ok := provider.(forge.CloneAuthProvider); ok {
		token, err = auth.CloneToken(ctx, live.Owner, live.Name)
		if err != nil {
			return nil, err
		}
	}
	checkout, err := secretscan.CheckoutManifests(ctx, scratch, cloneURL, job.SourceRef, job.BaseSHA, token, remediation.IsInputPath)
	if err != nil {
		return nil, err
	}
	if checkout.TreeTruncated || !strings.EqualFold(checkout.Commit, job.BaseSHA) {
		checkout.Close()
		return nil, permanentManaged(errors.New("managed source checkout is incomplete or differs from pinned SHA"))
	}
	return checkout, nil
}

func (s *Server) cleanupManagedArtifacts(ctx context.Context) error {
	keys, err := s.queries.ExpireRemediationJobs(ctx)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if err := s.queries.ScheduleRemediationArtifactCleanup(ctx, key); err != nil {
			return err
		}
	}
	expired, err := s.queries.ListExpiredRemediationArtifacts(ctx)
	if err != nil {
		return err
	}
	for _, key := range expired {
		if err := s.objStore.Delete(ctx, key); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := s.queries.ClearExpiredRemediationArtifact(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

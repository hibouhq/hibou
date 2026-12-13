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

type managedRegistryPool map[string]*http.Client

func (p managedRegistryPool) key(regType, origin string) string {
	return config.CanonicalRegistryType(regType) + "\x00" + origin
}

func (p managedRegistryPool) get(regType, origin string) *http.Client {
	return p[p.key(regType, origin)]
}

func (p managedRegistryPool) closeAll() {
	for _, client := range p {
		if client != nil {
			client.CloseIdleConnections()
		}
	}
}

func buildManagedRegistryPool(cfg config.ManagedExecutionConfig) (managedRegistryPool, error) {
	pool := make(managedRegistryPool, len(cfg.Registries))
	for _, reg := range cfg.Registries {
		var client *http.Client
		var err error
		switch reg.Type {
		case config.RegistryTypeNPM:
			client, err = remediation.NewNPMMirrorClient(remediation.NPMMirrorConfig{
				URL: reg.URL, CAFile: reg.CAFile, TokenFile: reg.TokenFile, AllowPublic: reg.AllowPublic,
			})
		case config.RegistryTypeMaven, config.RegistryTypePyPI:
			client, err = remediation.NewUpstreamRegistryClient(remediation.UpstreamRegistryConfig{
				URL: reg.URL, CAFile: reg.CAFile, TokenFile: reg.TokenFile, AllowPublic: reg.AllowPublic,
			})
		default:
			pool.closeAll()
			return nil, fmt.Errorf("unsupported managed remediation registry type %q", reg.Type)
		}
		if err != nil {
			pool.closeAll()
			return nil, err
		}
		pool[pool.key(reg.Type, reg.URL)] = client
	}
	return pool, nil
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
	registries, err := buildManagedRegistryPool(cfg)
	if err != nil {
		return err
	}
	defer registries.closeAll()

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
	workers := 1
	if concurrent, ok := runner.(interface{ MaxConcurrent() int }); ok && concurrent.MaxConcurrent() > 0 {
		workers = concurrent.MaxConcurrent()
	}
	for range workers {
		group.Go(func() error {
			for {
				job, err := s.queries.ClaimRemediationJob(runCtx, uuid.New())
				if err != nil {
					if runCtx.Err() != nil {
						return nil
					}
					s.log.Warn().Err(err).Msg("claim remediation job failed")
				} else if job != nil {
					if err := s.runManagedClaim(runCtx, runner, cfg, job, registries, jobTimeout); err != nil {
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
	}
	return group.Wait()
}

func (s *Server) runManagedClaim(ctx context.Context, runner ManagedWorkloadRunner, cfg config.ManagedExecutionConfig, job *store.RemediationJob, registries managedRegistryPool, jobTimeout time.Duration) (returnErr error) {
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

	result, err := s.executeManagedClaim(workCtx, runner, cfg, job, registries)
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

func (s *Server) executeManagedClaim(ctx context.Context, runner ManagedWorkloadRunner, cfg config.ManagedExecutionConfig, job *store.RemediationJob, registries managedRegistryPool) (*remediation.ManagedResult, error) {
	var input remediation.ManagedInput
	if err := json.Unmarshal(job.Request, &input); err != nil {
		return nil, permanentManaged(err)
	}
	if input.BaseSHA != job.BaseSHA || input.Profile != cfg.Profile() {
		return nil, permanentManaged(errors.New("managed source/profile changed; prepare a new draft"))
	}
	input.Profiles = cfg.Profiles
	input.AllowedRegistries = map[string][]string{
		config.RegistryTypeNPM:   cfg.AllowedOrigins(config.RegistryTypeNPM),
		config.RegistryTypeMaven: cfg.AllowedOrigins(config.RegistryTypeMaven),
		config.RegistryTypePyPI:  cfg.AllowedOrigins(config.RegistryTypePyPI),
	}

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
	unitClients := make([]*http.Client, len(input.Units))
	for i := range input.Units {
		unit := &input.Units[i]
		eco := config.CanonicalRegistryType(unit.Manager)
		allowed := input.AllowedRegistries[eco]
		var fallbackOrigin string
		if unit.RegistryOrigin != "" {
			reg, ok := cfg.FindRegistry(eco, unit.RegistryOrigin)
			if !ok {
				return nil, permanentManaged(fmt.Errorf("unit %s uses unapproved %s registry %q", unit.ID, eco, unit.RegistryOrigin))
			}
			fallbackOrigin = reg.URL
		}
		switch unit.Manager {
		case "npm":
			npmrcOrigin, reason := remediation.InspectManagedNPMControls(unit.Manifest, snapshot.Files, allowed)
			if reason != "" {
				return nil, permanentManaged(errors.New(reason))
			}
			lockBytes, ok := snapshot.Files[unit.Lockfile]
			if !ok {
				return nil, permanentManaged(fmt.Errorf("managed unit %s is missing %s in committed snapshot", unit.ID, unit.Lockfile))
			}
			detectedOrigin, regErr := remediation.DetectNPMRegistryOrigin(lockBytes, allowed, npmrcOrigin, fallbackOrigin)
			if regErr != nil {
				return nil, permanentManaged(regErr)
			}
			if unit.RegistryOrigin != "" && detectedOrigin != fallbackOrigin {
				return nil, permanentManaged(fmt.Errorf("unit %s lockfile origin differs from prepared registry", unit.ID))
			}
			unit.RegistryOrigin = detectedOrigin
			unitClients[i] = registries.get(config.RegistryTypeNPM, detectedOrigin)
			if unitClients[i] == nil {
				return nil, permanentManaged(errors.New("managed npm remediation requires an approved npm registry client"))
			}
			profiles[i], err = remediation.ValidateUnitToolchain(snapshot, *unit, cfg.Profiles)
			if err != nil {
				return nil, permanentManaged(err)
			}
		case "maven":
			manifestBytes, ok := snapshot.Files[unit.Manifest]
			if !ok {
				return nil, permanentManaged(fmt.Errorf("managed unit %s is missing %s in committed snapshot", unit.ID, unit.Manifest))
			}
			detectedOrigin, regErr := remediation.DetectMavenRegistryOrigin(manifestBytes, allowed, fallbackOrigin)
			if regErr != nil {
				return nil, permanentManaged(regErr)
			}
			if unit.RegistryOrigin != "" && detectedOrigin != fallbackOrigin {
				return nil, permanentManaged(fmt.Errorf("unit %s pom.xml repository differs from prepared registry", unit.ID))
			}
			unit.RegistryOrigin = detectedOrigin
			unitClients[i] = registries.get(config.RegistryTypeMaven, detectedOrigin)
			if unitClients[i] == nil {
				return nil, permanentManaged(errors.New("managed Maven remediation requires an approved Maven registry client"))
			}
			profiles[i], err = toolchain.SelectBase(cfg.Profiles)
			if err != nil {
				return nil, permanentManaged(err)
			}
		case "python":
			manifestBytes, ok := snapshot.Files[unit.Manifest]
			if !ok {
				return nil, permanentManaged(fmt.Errorf("managed unit %s is missing %s in committed snapshot", unit.ID, unit.Manifest))
			}
			detectedOrigin, regErr := remediation.DetectPythonRegistryOrigin(manifestBytes, allowed, fallbackOrigin)
			if regErr != nil {
				return nil, permanentManaged(regErr)
			}
			if unit.RegistryOrigin != "" && detectedOrigin != fallbackOrigin {
				return nil, permanentManaged(fmt.Errorf("unit %s requirements index URL differs from prepared registry", unit.ID))
			}
			unit.RegistryOrigin = detectedOrigin
			unitClients[i] = registries.get(config.RegistryTypePyPI, detectedOrigin)
			if unitClients[i] == nil {
				return nil, permanentManaged(errors.New("managed Python remediation requires an approved PyPI registry client"))
			}
			profiles[i], err = toolchain.SelectBase(cfg.Profiles)
			if err != nil {
				return nil, permanentManaged(err)
			}
		default:
			return nil, permanentManaged(fmt.Errorf("unsupported remediation manager %q", unit.Manager))
		}
	}
	parts := make([]*remediation.ManagedResult, 0, len(input.Units))
	for i, unit := range input.Units {
		single := input
		single.Units = []remediation.Unit{unit}
		brokerOpts := remediation.ManagedBrokerOptions{
			Managers:              []string{unit.Manager},
			AllowPublicRegistries: cfg.AllowPublicRegistries || s.cfg.IsDevelopment(),
		}
		var npmUpstream *http.Client
		switch unit.Manager {
		case "npm":
			single.Tool = remediation.ProfileTool(profiles[i], unit.RegistryOrigin)
			npmUpstream = unitClients[i]
		case "maven":
			single.Tool = remediation.Tool{}
			brokerOpts.MavenOrigin = unit.RegistryOrigin
			brokerOpts.MavenClient = unitClients[i]
		case "python":
			single.Tool = remediation.Tool{}
			brokerOpts.PyPIOrigin = unit.RegistryOrigin
			brokerOpts.PyPIClient = unitClients[i]
		}
		part, err := s.executeManagedUnit(ctx, runner, cfg, job, repo, checkout.Dir, snapshot, single, profiles[i], npmUpstream, brokerOpts, i)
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

func (s *Server) executeManagedUnit(ctx context.Context, runner ManagedWorkloadRunner, cfg config.ManagedExecutionConfig, job *store.RemediationJob, repo *store.Repository, repository string, snapshot remediation.ManagedSnapshot, input remediation.ManagedInput, profile toolchain.Profile, registry *http.Client, brokerOpts remediation.ManagedBrokerOptions, index int) (*remediation.ManagedResult, error) {
	match := s.managedMatch(repo)
	var err error
	snapshot, err = remediation.SelectManagedSnapshot(snapshot, input.Units)
	if err != nil {
		return nil, permanentManaged(err)
	}
	if len(brokerOpts.Managers) == 0 {
		for _, u := range input.Units {
			brokerOpts.Managers = append(brokerOpts.Managers, u.Manager)
		}
	}
	handler, closeBroker, err := remediation.ManagedBrokerHandlerWithOptions(ctx, match, registry, brokerOpts)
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
	var checkout *secretscan.ManifestCheckout
	if bound, bindErr := s.queries.HasForgeRepositoryBinding(ctx, repo.ID); bindErr == nil && bound {
		binding, bindErr := s.queries.VerifiedForgeRepositoryTarget(ctx, repo.ID)
		if bindErr == nil && s.canUseGitMirror(binding, job.BaseSHA) {
			checkout, err = s.mirrorManagedRepo(ctx, gitMirrorKey(repo, binding), scratch, cloneURL, token, job.BaseSHA, remediation.IsInputPath)
		} else {
			checkout, err = secretscan.CheckoutManifests(ctx, scratch, cloneURL, job.SourceRef, job.BaseSHA, token, remediation.IsInputPath)
		}
	} else {
		checkout, err = secretscan.CheckoutManifests(ctx, scratch, cloneURL, job.SourceRef, job.BaseSHA, token, remediation.IsInputPath)
	}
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

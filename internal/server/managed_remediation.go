package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/advisorydb"
	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/cooldown"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/packagepolicy"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
	"github.com/hibouhq/hibou/internal/remediation"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

var (
	managedFullCommitSHA  = regexp.MustCompile(`^[a-fA-F0-9]{40}([a-fA-F0-9]{24})?$`)
	managedLowerCommitSHA = regexp.MustCompile(`^[a-f0-9]{40}([a-f0-9]{24})?$`)
	managedPyNormRE       = regexp.MustCompile(`[-_.]+`)
)

func normalizeTargetKey(manager, name string) string {
	if strings.EqualFold(manager, "python") || strings.EqualFold(manager, "pypi") {
		return strings.ToLower(managedPyNormRE.ReplaceAllString(strings.TrimSpace(name), "-"))
	}
	return name
}

// ManagedRemediationPrepareRequest pins an existing branch head or exact release snapshot.
type ManagedRemediationPrepareRequest struct {
	ReleaseID          string            `json:"release_id,omitempty"`
	TargetBranch       string            `json:"target_branch,omitempty"`
	MaintenanceTarget  bool              `json:"maintenance_target,omitempty"`
	ExpectedHeadSHA    string            `json:"expected_head_sha,omitempty"`
	Vulns              []string          `json:"vulns,omitempty" maxItems:"5000"`
	FallbackRegistries map[string]string `json:"fallback_registries,omitempty"`
}

// ManagedRemediationRegistryInfo summarizes one operator-approved registry without secret paths.
type ManagedRemediationRegistryInfo struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	URL  string `json:"url"`
}

// ManagedRemediationGenerateRequest selects server-discovered remediation units.
type ManagedRemediationGenerateRequest struct {
	Revision int                `json:"revision"`
	Units    []managedSelection `json:"units" minItems:"1" maxItems:"50"`
}

// ManagedRemediationRevisionRequest binds publication to the reviewed revision.
type ManagedRemediationRevisionRequest struct {
	Revision int `json:"revision"`
}

// ManagedRemediationConsent toggles organization-wide branch and PR consent.
type ManagedRemediationConsent struct {
	Enabled bool `json:"enabled"`
}

// ManagedRemediationJobResponse documents the public durable job projection.
type ManagedRemediationJobResponse struct {
	ID           uuid.UUID                        `json:"id"`
	RepoID       uuid.UUID                        `json:"repo_id"`
	BaseSHA      string                           `json:"base_sha"`
	SourceRef    string                           `json:"source_ref"`
	TargetBranch string                           `json:"target_branch"`
	Revision     int                              `json:"revision"`
	State        string                           `json:"state" enums:"queued_prepare,preparing,awaiting_selection,queued_generate,generating,ready,failed,cancelled,expired"`
	Result       ManagedRemediationResultResponse `json:"result"`
	Error        string                           `json:"error,omitempty"`
	ExpiresAt    time.Time                        `json:"expires_at"`
}

// ManagedRemediationResultResponse carries prepared modules and verified artifact summaries.
type ManagedRemediationResultResponse struct {
	Modules     []remediation.ManagedModule         `json:"modules,omitempty"`
	Artifact    *ManagedRemediationArtifactResponse `json:"artifact,omitempty"`
	Unavailable string                              `json:"unavailable,omitempty"`
	Error       string                              `json:"error,omitempty"`
}

// ManagedRemediationArtifactResponse exposes verification digests and change summaries.
type ManagedRemediationArtifactResponse struct {
	BaseSHA      string                     `json:"base_sha"`
	SHA256       string                     `json:"sha256"`
	Patch        *string                    `json:"patch" extensions:"x-nullable"`
	Changes      []remediation.Change       `json:"changes"`
	Units        []remediation.UnitResult   `json:"units"`
	Verification []remediation.Verification `json:"verification"`
}

// ManagedRemediationCapabilitiesResponse reports readiness and caller permissions.
type ManagedRemediationCapabilitiesResponse struct {
	Available                    bool                             `json:"available"`
	Reason                       string                           `json:"reason"`
	Profile                      string                           `json:"profile"`
	CanGenerate                  bool                             `json:"can_generate"`
	GenerationReason             string                           `json:"generation_reason"`
	CanConsent                   bool                             `json:"can_consent"`
	PublicationAvailable         bool                             `json:"publication_available"`
	PublicationReason            string                           `json:"publication_reason"`
	MaintenanceCreationAvailable bool                             `json:"maintenance_creation_available"`
	MaintenanceCreationReason    string                           `json:"maintenance_creation_reason"`
	TargetSuggestionsURL         string                           `json:"target_suggestions_url"`
	TargetSuggestionsReason      string                           `json:"target_suggestions_reason"`
	ApprovedRegistries           []ManagedRemediationRegistryInfo `json:"approved_registries,omitempty"`
	Limits                       []string                         `json:"limits"`
}

// ManagedRemediationCancelResponse confirms job lease revocation and artifact cleanup.
type ManagedRemediationCancelResponse struct {
	State string `json:"state" enums:"cancelled"`
}

type managedSelection struct {
	ID             string                      `json:"id"`
	UpgradeLevel   string                      `json:"upgrade_level"`
	VersionTargets []remediation.VersionTarget `json:"version_targets,omitempty"`
}

func toManagedJobResponse(job *store.RemediationJob) ManagedRemediationJobResponse {
	var res ManagedRemediationResultResponse
	if len(job.Result) > 0 && string(job.Result) != "{}" {
		_ = json.Unmarshal(job.Result, &res)
		if res.Artifact != nil {
			res.Artifact.Patch = nil
		}
	}
	return ManagedRemediationJobResponse{
		ID:           job.ID,
		RepoID:       job.RepoID,
		BaseSHA:      job.BaseSHA,
		SourceRef:    job.SourceRef,
		TargetBranch: job.TargetBranch,
		Revision:     job.Revision,
		State:        job.State,
		Result:       res,
		Error:        job.Error,
		ExpiresAt:    job.ExpiresAt,
	}
}

func (s *Server) managedRoutes(r chi.Router) {
	r.Get("/{repoSlug}/remediation/capabilities", s.handleRemediationCapabilities)
	s.managedMaintenanceRoutes(r)
	r.Post("/{repoSlug}/remediation/prepare", s.handleRemediationPrepare)
	r.Get("/{repoSlug}/remediation/{jobID}", s.handleRemediationJob)
	r.Get("/{repoSlug}/remediation/{jobID}/versions", s.handleRemediationVersions)
	r.Post("/{repoSlug}/remediation/{jobID}/generate", s.handleRemediationGenerate)
	r.Post("/{repoSlug}/remediation/{jobID}/cancel", s.handleRemediationCancel)
	r.Get("/{repoSlug}/remediation/{jobID}/patch", s.handleRemediationPatch)
	r.Post("/{repoSlug}/remediation/{jobID}/publish", s.handleRemediationPublish)
}

func (s *Server) managedAuthorized(w http.ResponseWriter, r *http.Request, mutation bool) (*store.Organization, *store.Repository, *store.User, bool) {
	org, repo, user, ok := s.loadAuthorizedRepoWithUser(w, r, false)
	if !ok {
		return nil, nil, nil, false
	}
	access := apitoken.AccessRead
	if mutation {
		access = apitoken.AccessWrite
	}
	if !s.enforceTokenCapability(w, r, apitoken.CapVulnerabilities, access, org.Slug, repo.Slug) {
		return nil, nil, nil, false
	}
	return org, repo, user, true
}

func (s *Server) requireManagedExecution(w http.ResponseWriter, r *http.Request) (config.ManagedExecutionConfig, bool) {
	ready, reason, cfg := s.managedExecutionReady(r.Context())
	if !ready {
		api.JSONError(w, http.StatusServiceUnavailable, reason)
		return cfg, false
	}
	return cfg, true
}

func (s *Server) managedExecutionReady(ctx context.Context) (bool, string, config.ManagedExecutionConfig) {
	cfg, err := config.ManagedExecutionFromEnv()
	if err != nil {
		return false, err.Error(), cfg
	}
	if !cfg.Enabled {
		return false, remediation.ErrManagedExecutionUnavailable.Error(), cfg
	}
	ready, err := s.queries.RemediationControllerReady(ctx, cfg.Profile())
	if err != nil {
		s.log.Error().Err(err).Msg("check managed Kubernetes controller readiness")
		return false, "Managed Kubernetes controller readiness is unavailable.", cfg
	}
	if !ready {
		return false, "No ready Kubernetes controller for the configured toolchain catalog and mirror (ADR-056).", cfg
	}
	return true, "", cfg
}

func checkManagedExpectedHead(w http.ResponseWriter, expected, current string) bool {
	if expected == "" {
		return true
	}
	if !managedFullCommitSHA.MatchString(expected) {
		api.JSONError(w, http.StatusBadRequest, "expected_head_sha must be a full 40- or 64-character hexadecimal commit SHA")
		return false
	}
	if !strings.EqualFold(expected, current) {
		api.JSONError(w, http.StatusConflict, "target head differs from expected_head_sha; refresh and review the current commit before preparing")
		return false
	}
	return true
}

// handleRemediationCapabilities reports managed execution and mutation readiness.
// @Summary      Get managed remediation capabilities
// @Description  Reports Kubernetes workload readiness, profile constraints, and caller permissions for dependency remediation and PR publication.
// @Tags         remediation
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Success      200 {object} api.Response{data=ManagedRemediationCapabilitiesResponse}
// @Failure      401,403,404,500 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/capabilities [get]
func (s *Server) handleRemediationCapabilities(w http.ResponseWriter, r *http.Request) {
	org, repo, _, ok := s.managedAuthorized(w, r, false)
	if !ok {
		return
	}
	available, reason, execCfg := s.managedExecutionReady(r.Context())
	binding, bindErr := s.queries.VerifiedForgeRepositoryTarget(r.Context(), repo.ID)
	if bindErr != nil || binding == nil {
		available = false
		if reason != "" {
			reason += "; "
		}
		reason += "repository has no current immutable forge enrollment"
	}
	role, roleErr := s.principalOrgRole(r, org.ID)
	access, accessErr := s.principalRepoAccess(r, org.ID, role)
	mayGenerate, canPublish, canConsent := managedPermissions(r, org.Slug, repo.Slug, repo.ID, role, access)
	if roleErr != nil || accessErr != nil {
		mayGenerate, canPublish, canConsent = false, false, false
	}
	publicationReason := "Requires organization consent, repository admin authorization, and forge write permissions."
	publisher, atomic := s.forges[repo.Provider].(forge.RemediationPublicationCapability)
	publicationAvailable := false
	if atomic && canPublish && managedOrgConsent(org) && binding != nil && bindErr == nil {
		ctx := forge.WithRepositoryIdentity(forge.WithInstallationOwner(r.Context(), binding.Owner), binding.AccountID, binding.RepositoryID)
		if err := publisher.CheckRemediationPublication(ctx, binding.Owner, binding.Name); err == nil {
			publicationAvailable = true
			publicationReason = ""
		} else {
			s.log.Debug().Err(err).Str("repo_id", repo.ID.String()).Msg("remediation publication check failed")
			publicationReason = "Forge integration lacks required repository contents or pull-request write permissions."
		}
	}
	generationReason := reason
	if !mayGenerate {
		generationReason = "Repository write authorization and vulnerabilities:write capability are required for managed generation."
	}
	maintenanceSettings, maintenanceErr := parseManagedMaintenanceSettings(org)
	maintenanceReason := "Organization maintenance mappings are invalid."
	if maintenanceErr == nil {
		maintenanceReason = s.managedMaintenanceCreationReason(r, org, repo, maintenanceSettings)
	}
	var approvedRegistries []ManagedRemediationRegistryInfo
	if execCfg.Enabled && len(execCfg.Registries) > 0 {
		approvedRegistries = make([]ManagedRemediationRegistryInfo, 0, len(execCfg.Registries))
		for _, reg := range execCfg.Registries {
			approvedRegistries = append(approvedRegistries, ManagedRemediationRegistryInfo{
				ID:   reg.ID,
				Type: reg.Type,
				URL:  reg.URL,
			})
		}
	}
	api.JSON(w, http.StatusOK, ManagedRemediationCapabilitiesResponse{
		Available:                    available,
		Reason:                       reason,
		Profile:                      "npm package-lock v3, Maven (pom.xml), and Python (requirements*.txt)",
		CanGenerate:                  mayGenerate && available,
		GenerationReason:             generationReason,
		CanConsent:                   canConsent,
		PublicationAvailable:         publicationAvailable,
		PublicationReason:            publicationReason,
		MaintenanceCreationAvailable: maintenanceReason == "",
		MaintenanceCreationReason:    maintenanceReason,
		TargetSuggestionsURL:         "maintenance-targets?release_id=<release UUID>",
		TargetSuggestionsReason:      "Suggestions require explicit organization release-tag mappings and live tag/ancestry evidence; inventory branch patterns are not maintenance mappings.",
		ApprovedRegistries:           approvedRegistries,
		Limits: []string{
			"Supports npm (package-lock v3), Maven (pom.xml), and Python (requirements*.txt) modules",
			"npm modules select from approved Node/npm profiles matching committed constraints; Maven and Python resolve via approved registry APIs without build scripts",
			"Every repository automatically matches an operator-approved registry or explicit manual fallback without rewriting lockfile origins; unapproved registries, private namespaces, workspaces and zero-network execution are unsupported",
			"Builds/application tests are not run; every selected unit and the combined patch must pass independent verification",
		},
	})
}

func managedPermissions(r *http.Request, org, repo string, repoID uuid.UUID, role string, access repoAccess) (generate, publish, consent bool) {
	effectiveRole := access.repoRole(role, repoID)
	generate = roleCanWrite(effectiveRole) && auth.RequireCapability(r.Context(), apitoken.CapVulnerabilities, apitoken.AccessWrite, org, repo) == nil
	publish = effectiveRole == "admin" && generate
	consent = role == "admin" && !access.scoped && auth.RequireOrgWideCapability(r.Context(), apitoken.CapAdmin, apitoken.AccessWrite, org) == nil
	return
}

func decodeManaged(w http.ResponseWriter, r *http.Request, value any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid remediation request")
		return false
	}
	if d.Decode(&struct{}{}) != io.EOF {
		api.JSONError(w, http.StatusBadRequest, "exactly one JSON request is required")
		return false
	}
	return true
}

func (s *Server) managedLiveTarget(ctx context.Context, repo *store.Repository) (context.Context, forge.Provider, *forge.Repository, error) {
	binding, err := s.queries.VerifiedForgeRepositoryTarget(ctx, repo.ID)
	if err != nil {
		return ctx, nil, nil, err
	}
	provider := s.forges[repo.Provider]
	if provider == nil {
		return ctx, nil, nil, errors.New("forge unavailable")
	}
	ctx = forge.WithInstallationOwner(ctx, binding.Owner)
	ctx = forge.WithRepositoryIdentity(ctx, binding.AccountID, binding.RepositoryID)
	live, err := provider.GetRepository(ctx, binding.Owner, binding.Name)
	if err != nil {
		return ctx, nil, nil, err
	}
	if live == nil || live.Archived || live.OwnerID != binding.AccountID || live.ProviderRepoID != binding.RepositoryID {
		return ctx, nil, nil, errors.New("live repository identity differs from enrollment")
	}
	return ctx, provider, live, nil
}

// handleRemediationPrepare creates an immutable, durable discovery draft.
// @Summary      Prepare a managed dependency remediation draft
// @Description  Enqueues module discovery pinned to an existing target branch head or exact shipped release snapshot.
// @Tags         remediation
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Param        payload body ManagedRemediationPrepareRequest true "Immutable source and optional advisory selection"
// @Success      202 {object} api.Response{data=ManagedRemediationJobResponse}
// @Failure      400,401,403,404,409,500,503 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/prepare [post]
func (s *Server) handleRemediationPrepare(w http.ResponseWriter, r *http.Request) {
	_, repo, user, ok := s.managedAuthorized(w, r, true)
	if !ok {
		return
	}
	execCfg, ok := s.requireManagedExecution(w, r)
	if !ok {
		return
	}
	var req ManagedRemediationPrepareRequest
	if !decodeManaged(w, r, &req) {
		return
	}
	if req.MaintenanceTarget && strings.TrimSpace(req.TargetBranch) == "" {
		api.JSONError(w, http.StatusBadRequest, "an explicit existing maintenance branch is required")
		return
	}
	if req.ExpectedHeadSHA != "" {
		if !managedFullCommitSHA.MatchString(req.ExpectedHeadSHA) {
			api.JSONError(w, http.StatusBadRequest, "expected_head_sha must be a full 40- or 64-character hexadecimal commit SHA")
			return
		}
		if req.ReleaseID != "" && !req.MaintenanceTarget {
			api.JSONError(w, http.StatusBadRequest, "expected_head_sha applies to branch-source drafts, not exact shipped release sources")
			return
		}
	}
	if len(req.Vulns) > 5000 {
		api.JSONError(w, http.StatusBadRequest, "too many selected advisories")
		return
	}
	for _, v := range req.Vulns {
		if v == "" || len(v) > 128 || strings.ContainsAny(v, "\x00\r\n\t ") {
			api.JSONError(w, http.StatusBadRequest, "invalid advisory identifier")
			return
		}
	}
	var fallbackRegistries map[string]string
	if len(req.FallbackRegistries) > 16 {
		api.JSONError(w, http.StatusBadRequest, "too many fallback registries")
		return
	}
	if len(req.FallbackRegistries) > 0 {
		fallbackRegistries = make(map[string]string, len(req.FallbackRegistries))
		for rawEco, rawReg := range req.FallbackRegistries {
			eco := config.CanonicalRegistryType(rawEco)
			if eco == "" {
				api.JSONError(w, http.StatusBadRequest, "unsupported fallback registry ecosystem")
				return
			}
			if _, dup := fallbackRegistries[eco]; dup {
				api.JSONError(w, http.StatusBadRequest, "duplicate fallback registry ecosystem")
				return
			}
			reg, found := execCfg.FindRegistry(eco, rawReg)
			if !found {
				api.JSONError(w, http.StatusBadRequest, "fallback registry is not in the operator-approved allowlist")
				return
			}
			fallbackRegistries[eco] = reg.URL
		}
	}
	ctx, provider, live, err := s.managedLiveTarget(r.Context(), repo)
	if err != nil {
		api.JSONError(w, http.StatusConflict, "repository binding is unavailable")
		return
	}
	target := strings.TrimSpace(req.TargetBranch)
	if target == "" {
		target = live.DefaultBranch
	}
	if err := forge.ValidateMaintenanceRef(target); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid target branch")
		return
	}
	head, err := provider.GetBranch(ctx, live.Owner, live.Name, target)
	if err != nil || head == nil {
		api.JSONError(w, http.StatusConflict, "select an existing target branch")
		return
	}
	if !checkManagedExpectedHead(w, req.ExpectedHeadSHA, head.SHA) {
		return
	}
	base, source := head.SHA, target
	if req.ReleaseID != "" && !req.MaintenanceTarget {
		id, err := uuid.Parse(req.ReleaseID)
		if err != nil {
			api.JSONError(w, http.StatusBadRequest, "invalid release")
			return
		}
		release, err := s.queries.GetReleaseByID(ctx, id)
		if err != nil || release == nil || release.RepoID != repo.ID || release.SnapshotID == nil {
			api.JSONError(w, http.StatusConflict, "release has no exact shipped source snapshot")
			return
		}
		snapshot, err := s.queries.GetSnapshotByID(ctx, *release.SnapshotID)
		if err != nil || snapshot == nil {
			api.JSONError(w, http.StatusConflict, "shipped source unavailable")
			return
		}
		ref, err := s.queries.GetRefByID(ctx, release.RefID)
		if err != nil || ref == nil || ref.RepoID != repo.ID || snapshot.RefID != release.RefID {
			api.JSONError(w, http.StatusConflict, "release source mismatch")
			return
		}
		base, source = snapshot.CommitSHA, "refs/tags/"+strings.TrimPrefix(ref.Name, "refs/tags/")
	}
	if !managedLowerCommitSHA.MatchString(base) {
		api.JSONError(w, http.StatusConflict, "forge did not provide a full immutable commit")
		return
	}
	input := remediation.ManagedInput{Operation: "prepare", Profile: execCfg.Profile(), BaseSHA: base, Vulns: req.Vulns, FallbackRegistries: fallbackRegistries}
	data, err := json.Marshal(input)
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, "unable to encode remediation request")
		return
	}
	var creator *uuid.UUID
	if user != nil {
		creator = &user.ID
	}
	job, err := s.queries.CreateRemediationJob(ctx, store.RemediationJob{
		ID: uuid.New(), RepoID: repo.ID, BaseSHA: base, SourceRef: source, TargetBranch: target, Request: data, ExpiresAt: time.Now().Add(24 * time.Hour),
	}, creator)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "unable to persist remediation draft")
		return
	}
	_ = s.queries.RecordRemediationEvent(ctx, job.ID, "prepare_requested", map[string]any{
		"creator": creator, "base_sha": base, "target": target, "expected_head_sha": req.ExpectedHeadSHA,
	})
	api.JSON(w, http.StatusAccepted, toManagedJobResponse(job))
}

func (s *Server) loadManagedJobByID(w http.ResponseWriter, r *http.Request, repoID uuid.UUID) (*store.RemediationJob, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "jobID"))
	if err != nil {
		api.JSONError(w, http.StatusNotFound, "draft not found")
		return nil, false
	}
	job, err := s.queries.GetRemediationJob(r.Context(), repoID, id)
	if err != nil || job == nil {
		api.JSONError(w, http.StatusNotFound, "draft not found")
		return nil, false
	}
	if !job.ExpiresAt.After(time.Now()) || job.State == "expired" {
		api.JSONError(w, http.StatusGone, "draft expired; prepare again")
		return nil, false
	}
	return job, true
}

func (s *Server) managedLoadJob(w http.ResponseWriter, r *http.Request, mutation bool) (*store.Organization, *store.Repository, *store.RemediationJob, bool) {
	org, repo, _, ok := s.managedAuthorized(w, r, mutation)
	if !ok {
		return nil, nil, nil, false
	}
	job, ok := s.loadManagedJobByID(w, r, repo.ID)
	if !ok {
		return nil, nil, nil, false
	}
	return org, repo, job, true
}

// handleRemediationJob returns repository-authorized durable job state.
// @Summary      Get a managed remediation draft
// @Description  Returns preparation/generation status, discovered units, and verified artifact summaries.
// @Tags         remediation
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Param        jobID path string true "Managed draft UUID"
// @Success      200 {object} api.Response{data=ManagedRemediationJobResponse}
// @Failure      401,403,404,410,500 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/{jobID} [get]
func (s *Server) handleRemediationJob(w http.ResponseWriter, r *http.Request) {
	_, _, job, ok := s.managedLoadJob(w, r, false)
	if !ok {
		return
	}
	api.JSON(w, http.StatusOK, toManagedJobResponse(job))
}

func selectManagedUnits(result remediation.ManagedResult, selections []managedSelection) ([]remediation.Unit, error) {
	if len(selections) == 0 || len(selections) > remediation.MaxUnits {
		return nil, errors.New("select at least one supported module")
	}
	units := map[string]remediation.Unit{}
	for _, module := range result.Modules {
		if module.Unit != nil {
			units[module.Unit.ID] = *module.Unit
		}
	}
	selected := make([]remediation.Unit, 0, len(selections))
	seen := map[string]bool{}
	for _, selection := range selections {
		unit, ok := units[selection.ID]
		if !ok || seen[selection.ID] {
			return nil, errors.New("unknown or duplicate selected module")
		}
		if !slices.Contains([]string{"patch", "minor", "major"}, selection.UpgradeLevel) {
			return nil, errors.New("invalid upgrade policy")
		}
		if len(selection.VersionTargets) > 50 {
			return nil, errors.New("too many version targets")
		}
		directNames := make(map[string]bool, len(unit.DirectPackages))
		for _, dp := range unit.DirectPackages {
			directNames[normalizeTargetKey(unit.Manager, dp.Name)] = true
		}
		seenTargets := make(map[string]bool, len(selection.VersionTargets))
		for _, vt := range selection.VersionTargets {
			normName := normalizeTargetKey(unit.Manager, vt.Name)
			if vt.Name == "" || len(vt.Name) > 256 || strings.ContainsAny(vt.Name, "\x00\r\n\t ") || seenTargets[normName] {
				return nil, errors.New("invalid or duplicate version target package")
			}
			if !slices.Contains([]string{"exact", "gossip", "skip"}, vt.Mode) || len(vt.Version) > 128 || strings.ContainsAny(vt.Mode+vt.Version, "\x00\r\n\t ") {
				return nil, errors.New("invalid version target mode or version")
			}
			if vt.Mode == "skip" {
				if vt.Version != "" || vt.AllowPrerelease || vt.AllowPartial {
					return nil, errors.New("skipped version target cannot specify version, prerelease, or partial flags")
				}
			} else if vt.Version == "" {
				return nil, errors.New("version target requires a version")
			}
			if vt.AllowPartial && vt.Mode != "exact" {
				return nil, errors.New("partial remediation requires an explicit exact version target")
			}
			if len(directNames) > 0 && !directNames[normName] {
				return nil, errors.New("version target must refer to a direct dependency in this module")
			}
			seenTargets[normName] = true
		}
		unit.UpgradeLevel, unit.VersionTargets = selection.UpgradeLevel, selection.VersionTargets
		selected = append(selected, unit)
		seen[unit.ID] = true
	}
	return selected, nil
}

// handleRemediationGenerate enqueues an explicitly selected draft revision.
// @Summary      Generate and verify selected remediation units
// @Description  Selects server-discovered unit IDs and upgrade ceilings to run isolated candidate generation and verification.
// @Tags         remediation
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Param        jobID path string true "Prepared managed draft UUID"
// @Param        payload body ManagedRemediationGenerateRequest true "Current revision and selected normalized units"
// @Success      202 {object} api.Response{data=ManagedRemediationJobResponse}
// @Failure      400,401,403,404,409,410,500,503 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/{jobID}/generate [post]
func (s *Server) handleRemediationGenerate(w http.ResponseWriter, r *http.Request) {
	_, repo, job, ok := s.managedLoadJob(w, r, true)
	if !ok {
		return
	}
	execCfg, ok := s.requireManagedExecution(w, r)
	if !ok {
		return
	}
	var req ManagedRemediationGenerateRequest
	if !decodeManaged(w, r, &req) {
		return
	}
	var result remediation.ManagedResult
	if json.Unmarshal(job.Result, &result) != nil || len(result.Modules) == 0 {
		api.JSONError(w, http.StatusConflict, "draft has no normalized modules")
		return
	}
	units, err := selectManagedUnits(result, req.Units)
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Refuse a stale maintenance/default target before costly execution.
	if job.SourceRef == job.TargetBranch {
		ctx, provider, live, err := s.managedLiveTarget(r.Context(), repo)
		if err != nil {
			api.JSONError(w, http.StatusConflict, "repository identity unavailable")
			return
		}
		head, err := provider.GetBranch(ctx, live.Owner, live.Name, job.TargetBranch)
		if err != nil || head == nil || head.SHA != job.BaseSHA {
			api.JSONError(w, http.StatusConflict, "target head moved; prepare a new draft")
			return
		}
	}
	var prepared remediation.ManagedInput
	if json.Unmarshal(job.Request, &prepared) != nil || prepared.Profile != execCfg.Profile() {
		api.JSONError(w, http.StatusConflict, "managed workload profile changed; prepare a new draft")
		return
	}
	input := remediation.ManagedInput{Operation: "generate", Profile: prepared.Profile, BaseSHA: job.BaseSHA, Units: units}
	data, _ := json.Marshal(input)
	updated, err := s.queries.SelectRemediationUnits(r.Context(), repo.ID, job.ID, req.Revision, data)
	if errors.Is(err, store.ErrRemediationConflict) {
		api.JSONError(w, http.StatusConflict, "draft revision or phase changed; refresh")
		return
	}
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "unable to enqueue generation")
		return
	}
	_ = s.queries.RecordRemediationEvent(r.Context(), job.ID, "generate_requested", map[string]any{
		"revision": updated.Revision, "selected_units": len(units), "total_units": len(result.Modules),
	})
	api.JSON(w, http.StatusAccepted, toManagedJobResponse(updated))
}

// handleRemediationCancel revokes a draft's claim and schedules private cleanup.
// @Summary      Cancel a managed remediation draft
// @Description  Revokes any active claim, cancels the draft, and deletes stored private artifacts.
// @Tags         remediation
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Param        jobID path string true "Managed draft UUID"
// @Success      200 {object} api.Response{data=ManagedRemediationCancelResponse}
// @Failure      401,403,404,409,410,500 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/{jobID}/cancel [post]
func (s *Server) handleRemediationCancel(w http.ResponseWriter, r *http.Request) {
	_, repo, job, ok := s.managedLoadJob(w, r, true)
	if !ok {
		return
	}
	cancelled, artifactKey, err := s.queries.CancelRemediationJob(r.Context(), repo.ID, job.ID)
	if errors.Is(err, store.ErrRemediationConflict) {
		api.JSONError(w, http.StatusConflict, "draft publication is in progress; retry shortly")
		return
	}
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "unable to cancel draft")
		return
	}
	if !cancelled {
		api.JSONError(w, http.StatusConflict, "draft is already closed")
		return
	}
	if artifactKey != "" {
		_ = s.queries.ScheduleRemediationArtifactCleanup(r.Context(), artifactKey)
		if s.objStore != nil {
			_ = s.objStore.Delete(r.Context(), artifactKey)
		}
	}
	_ = s.queries.RecordRemediationEvent(r.Context(), job.ID, "cancelled", nil)
	api.JSON(w, http.StatusOK, ManagedRemediationCancelResponse{State: "cancelled"})
}

func (s *Server) managedArtifact(ctx context.Context, job *store.RemediationJob) (*remediation.ManagedResult, error) {
	if s.objStore == nil {
		return nil, errors.New("artifact storage is unavailable")
	}
	if job.State != "ready" || job.ArtifactKey == "" || !job.ExpiresAt.After(time.Now()) {
		return nil, errors.New("verified artifact is not ready")
	}
	reader, err := s.objStore.Get(ctx, job.ArtifactKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, remediation.MaxInputBytes+1))
	if err != nil || len(data) > remediation.MaxInputBytes {
		return nil, errors.New("invalid artifact size")
	}
	var result remediation.ManagedResult
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	var input remediation.ManagedInput
	if err := json.Unmarshal(job.Request, &input); err != nil {
		return nil, err
	}
	if err := remediation.ValidateManagedArtifact(input, result.Artifact); err != nil {
		return nil, err
	}
	if err := remediation.ValidateManagedFiles(result.Artifact, result.Files); err != nil {
		return nil, err
	}
	return &result, nil
}

// handleRemediationPatch downloads the verified patch without a JSON envelope.
// @Summary      Download a verified dependency patch
// @Description  Returns raw UTF-8 unified diff bytes for a verified ready remediation draft.
// @Tags         remediation
// @Produce      text/x-diff,json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Param        jobID path string true "Ready managed draft UUID"
// @Success      200 {string} string "Raw verified UTF-8 unified dependency patch"
// @Header       200 {string} Content-Disposition "attachment; filename=hibou-remediation.patch"
// @Header       200 {string} Cache-Control "private, no-store"
// @Failure      401,403,404,409,410,500 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/{jobID}/patch [get]
func (s *Server) handleRemediationPatch(w http.ResponseWriter, r *http.Request) {
	_, _, job, ok := s.managedLoadJob(w, r, false)
	if !ok {
		return
	}
	result, err := s.managedArtifact(r.Context(), job)
	if err != nil {
		api.JSONError(w, http.StatusConflict, "verified patch is not available")
		return
	}
	w.Header().Set("Content-Type", "text/x-diff; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="hibou-remediation.patch"`)
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write(result.Artifact.Patch)
}

func managedOrgConsent(org *store.Organization) bool {
	var settings map[string]json.RawMessage
	if json.Unmarshal(org.Settings, &settings) != nil {
		return false
	}
	var consent bool
	_ = json.Unmarshal(settings["managed_remediation_pr_consent"], &consent)
	return consent
}

// handleRemediationConsent updates explicit organization branch/PR consent.
// @Summary      Set organization managed remediation consent
// @Description  Updates explicit organization-wide consent required before publishing remediation pull requests or maintenance branches.
// @Tags         remediation
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        payload body ManagedRemediationConsent true "Explicit consent state"
// @Success      200 {object} api.Response{data=ManagedRemediationConsent}
// @Failure      400,401,403,404,500 {object} api.Response
// @Router       /orgs/{provider}/{slug}/remediation/consent [put]
func (s *Server) handleRemediationConsent(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok {
		return
	}
	if !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	if role != "admin" {
		api.JSONError(w, http.StatusForbidden, "organization-wide admin authorization is required to consent")
		return
	}
	if !s.enforceOrgWideCapability(w, r, apitoken.CapAdmin, apitoken.AccessWrite, org.Slug) {
		return
	}
	var req ManagedRemediationConsent
	if !decodeManaged(w, r, &req) {
		return
	}
	if err := s.queries.SetManagedRemediationConsent(r.Context(), org.ID, req.Enabled); err != nil {
		api.JSONError(w, http.StatusInternalServerError, "unable to save organization consent")
		return
	}
	user := UserFromContext(r.Context())
	s.writeAuditLog(r, user, orgAuditID(org.ID), auditEntry{
		Action:       audit.ActionConfigChange,
		ResourceType: "organization",
		ResourceID:   org.ID.String(),
		Context:      map[string]any{"managed_remediation_pr_consent": req.Enabled},
	})
	api.JSON(w, http.StatusOK, ManagedRemediationConsent{Enabled: req.Enabled})
}

// handleRemediationPublish explicitly creates/reconciles a verified branch+PR.
// @Summary      Publish a managed remediation pull request
// @Description  Atomically commits verified dependency files to a deterministic hibou/ branch and opens or reconciles a pull request.
// @Tags         remediation
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Param        jobID path string true "Ready managed draft UUID"
// @Param        payload body ManagedRemediationRevisionRequest true "Reviewed current draft revision"
// @Success      200 {object} api.Response{data=forge.PullRequest}
// @Failure      400,401,403,404,409,410,500,503 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/{jobID}/publish [post]
func (s *Server) handleRemediationPublish(w http.ResponseWriter, r *http.Request) {
	org, repo, _, ok := s.managedAuthorized(w, r, true)
	if !ok {
		return
	}
	role, roleErr := s.principalOrgRole(r, org.ID)
	access, accessErr := s.principalRepoAccess(r, org.ID, role)
	if roleErr != nil || accessErr != nil || access.repoRole(role, repo.ID) != "admin" {
		api.JSONError(w, http.StatusForbidden, "repository admin authorization is required to publish")
		return
	}
	job, ok := s.loadManagedJobByID(w, r, repo.ID)
	if !ok {
		return
	}
	if !managedOrgConsent(org) {
		api.JSONError(w, http.StatusForbidden, "organization has not consented to managed remediation pull requests")
		return
	}
	var req ManagedRemediationRevisionRequest
	if !decodeManaged(w, r, &req) {
		return
	}
	if req.Revision != job.Revision {
		api.JSONError(w, http.StatusConflict, "draft revision changed")
		return
	}
	result, err := s.managedArtifact(r.Context(), job)
	if err != nil {
		api.JSONError(w, http.StatusConflict, "verified patch is not ready")
		return
	}
	ctx, provider, live, err := s.managedLiveTarget(r.Context(), repo)
	if err != nil {
		api.JSONError(w, http.StatusConflict, "repository forge identity unavailable")
		return
	}
	publisher, ok := provider.(forge.AtomicRemediationPublisher)
	if !ok {
		api.JSONError(w, http.StatusServiceUnavailable, "atomic remediation publication is unavailable for this forge")
		return
	}
	branch, err := remediation.BranchName(job.TargetBranch, job.BaseSHA, result.Artifact.SHA256)
	if err != nil {
		api.JSONError(w, http.StatusConflict, "invalid target branch")
		return
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	locked, leaseToken, err := s.queries.ClaimRemediationPublication(ctx, repo.ID, job.ID, req.Revision, 2*time.Minute)
	if err != nil {
		if errors.Is(err, store.ErrRemediationConflict) {
			api.JSONError(w, http.StatusConflict, "draft is unavailable or another publication is already in progress")
			return
		}
		api.JSONError(w, http.StatusInternalServerError, "unable to acquire publication lease")
		return
	}
	defer func() {
		releaseCtx, releaseCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer releaseCancel()
		if relErr := s.queries.ReleaseRemediationPublication(releaseCtx, job.ID, leaseToken); relErr != nil {
			s.log.Error().Err(relErr).Str("job_id", job.ID.String()).Msg("release remediation publication lease")
		}
	}()

	currentOrg, err := s.queries.GetOrganizationByID(ctx, org.ID)
	if err != nil || currentOrg == nil || !managedOrgConsent(currentOrg) {
		api.JSONError(w, http.StatusForbidden, "organization consent was revoked")
		return
	}
	if locked.ArtifactKey != job.ArtifactKey {
		api.JSONError(w, http.StatusConflict, "draft artifact changed; refresh")
		return
	}

	published, err := publisher.PublishRemediation(ctx, live.Owner, live.Name, forge.AtomicRemediationRequest{
		BaseSHA:           job.BaseSHA,
		Target:            job.TargetBranch,
		Branch:            branch,
		ArtifactSHA:       result.Artifact.SHA256,
		ExpectedCommitSHA: locked.PublishedCommitSHA,
		Files:             result.Files,
		Audit: func(action string, detail any) error {
			return s.queries.RecordRemediationEvent(ctx, job.ID, action, detail)
		},
		RecordCommitSHA: func(cbCtx context.Context, commitSHA string) error {
			return s.queries.RecordRemediationPublishedCommit(cbCtx, job.ID, leaseToken, commitSHA)
		},
	})
	if err != nil {
		s.log.Warn().Err(err).Str("job_id", job.ID.String()).Msg("remediation publication failed")
		api.JSONError(w, http.StatusConflict, "publication refused or incomplete; retry reconciles without overwriting existing commits")
		return
	}
	api.JSON(w, http.StatusOK, published)
}

// managedMatch uses stored advisories and cached package signals without
// triggering live external package-policy lookups in mirror-only deployments.
func (s *Server) managedMatch(repo *store.Repository) remediation.MatchPackages {
	var (
		ctxMu     sync.Mutex
		cachedOrg *store.Organization
		cachedCfg *repoconfig.RepoConfig
		haveBound bool
	)
	loadBound := func(ctx context.Context) (*store.Organization, *repoconfig.RepoConfig, error) {
		ctxMu.Lock()
		defer ctxMu.Unlock()
		if haveBound {
			return cachedOrg, cachedCfg, nil
		}
		org, err := s.queries.GetOrganizationByID(ctx, repo.OrgID)
		if err != nil || org == nil {
			return nil, nil, remediation.ErrAdvisoryEvidence
		}
		cfg, resolved, err := s.loadBoundRepoConfig(ctx, repo)
		if err != nil || !resolved {
			return nil, nil, errors.New("bound repository policy unavailable")
		}
		cachedOrg, cachedCfg, haveBound = org, cfg, true
		return org, cfg, nil
	}
	return func(ctx context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		if s.advisoryScanner == nil || s.queries == nil {
			return nil, remediation.ErrAdvisoryEvidence
		}
		org, cfg, err := loadBound(ctx)
		if err != nil {
			return nil, err
		}
		policy := s.policyFor(org, cfg)
		freshFor := s.cfg.DepsDev.Interval
		if freshFor <= 0 {
			freshFor = 24 * time.Hour
		}
		evaluator := packagepolicy.New(s.queries, packagepolicy.Options{
			FreshFor:           freshFor,
			InstanceNamespaces: s.cfg.DepsDev.PrivateNamespaces,
		})
		decisions, err := evaluator.Evaluate(ctx, packagepolicy.Request{OrgID: org.ID, RepoID: &repo.ID, Purls: purls, Policy: policy})
		if err != nil {
			return nil, err
		}
		byPurl := make(map[string]packagepolicy.Decision, len(decisions))
		for _, decision := range decisions {
			byPurl[decision.Purl] = decision
		}
		matches, err := s.advisoryScanner.MatchPurls(ctx, purls)
		if err != nil {
			return nil, err
		}

		var ids []uuid.UUID
		seenIDs := map[uuid.UUID]struct{}{}
		for _, match := range matches {
			for _, advisory := range match.Advisories {
				if _, seen := seenIDs[advisory.AdvisoryID]; !seen {
					seenIDs[advisory.AdvisoryID] = struct{}{}
					ids = append(ids, advisory.AdvisoryID)
				}
			}
		}
		ranges := map[uuid.UUID][]advisorydb.Range{}
		if len(ids) > 0 {
			rows, err := s.queries.ListAffectedRangesByAdvisoryIDs(ctx, ids)
			if err != nil {
				return nil, err
			}
			for _, row := range rows {
				ranges[row.AdvisoryID] = append(ranges[row.AdvisoryID], exportedAffectedRange(row))
			}
		}
		signals, err := s.queries.GetPackageSignalsByPurls(ctx, purls)
		if err != nil {
			return nil, err
		}

		hasVEX := false
		if len(ids) > 0 {
			statements, err := s.queries.ListVEXStatementsByOrg(ctx, dbgen.ListVEXStatementsByOrgParams{
				OrgID: org.ID, Limit: 1, Offset: 0,
			})
			if err != nil {
				return nil, err
			}
			hasVEX = len(statements) > 0
		}
		type vexCacheKey struct {
			advisoryID uuid.UUID
			purl       string
		}
		vexCache := map[vexCacheKey]string{}

		policyRequired := s.cfg.DepsDev.Enabled && policy.WindowMode != cooldown.WindowOff
		namespaces := append(append([]string(nil), s.cfg.DepsDev.PrivateNamespaces...), policy.PrivateNamespaces...)
		result := make([]remediation.AdvisoryMatch, 0, len(matches))
		for _, match := range matches {
			private := depsdev.IsPrivate(match.Purl, namespaces)
			decision, exists := byPurl[match.Purl]
			if !exists {
				return nil, remediation.ErrAdvisoryEvidence
			}
			row, hasRow := signals[match.Purl]
			fresh := hasRow && time.Since(row.FetchedAt) >= 0 && time.Since(row.FetchedAt) <= freshFor
			entry := remediation.AdvisoryMatch{
				Purl:             match.Purl,
				Supported:        match.Supported,
				PrivateNamespace: &private,
				Reason:           decision.Reason,
				Advisories:       []remediation.MatchedAdvisory{},
			}
			if decision.Evaluated {
				if decision.Decision != packagepolicy.DecisionAllow || !policyRequired || fresh || decision.Accepted {
					entry.Decision = decision.Decision
				} else {
					entry.Reason = "package policy evidence is stale"
				}
			} else if !policyRequired && !private && match.Supported {
				entry.Decision = packagepolicy.DecisionAllow
			}
			if fresh {
				entry.Signals = &remediation.MatchSignals{RecommendedVersion: row.RecommendedVersion, FetchedAt: row.FetchedAt}
			}
			for _, advisory := range match.Advisories {
				var vexStatus string
				if hasVEX {
					k := vexCacheKey{advisoryID: advisory.AdvisoryID, purl: match.Purl}
					if cached, ok := vexCache[k]; ok {
						vexStatus = cached
					} else {
						vex, err := s.queries.GetEffectiveVEXStatus(ctx, dbgen.GetEffectiveVEXStatusParams{
							OrgID:         org.ID,
							RepoID:        uuid.NullUUID{UUID: repo.ID, Valid: true},
							AdvisoryID:    advisory.AdvisoryID,
							ComponentPurl: sql.NullString{String: match.Purl, Valid: true},
						})
						if err != nil && !errors.Is(err, sql.ErrNoRows) {
							return nil, err
						}
						vexStatus = string(vex.Status)
						vexCache[k] = vexStatus
					}
				}
				entry.Advisories = append(entry.Advisories, remediation.MatchedAdvisory{
					CanonicalID:   advisory.CanonicalID,
					Title:         advisory.Title,
					Severity:      advisory.Severity,
					CVSSScore:     advisory.CVSSScore,
					IsMalware:     advisory.IsMalware,
					FixedVersions: slices.Clone(advisory.FixedVersions),
					VEXStatus:     vexStatus,
					Ranges:        ranges[advisory.AdvisoryID],
				})
			}
			result = append(result, entry)
		}
		return result, nil
	}
}

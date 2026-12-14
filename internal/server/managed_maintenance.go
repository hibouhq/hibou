package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/gitoid"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type managedMaintenanceMapping struct {
	ID             string `json:"id"`
	TagPattern     string `json:"tag_pattern"`
	TargetTemplate string `json:"target_template"`
}

type managedMaintenanceSettings struct {
	AllowCreation bool                        `json:"allow_creation"`
	Mappings      []managedMaintenanceMapping `json:"mappings"`
}

// ManagedMaintenanceSettingsResponse carries organization maintenance policy
// and current branch-creation readiness.
type ManagedMaintenanceSettingsResponse struct {
	Settings          managedMaintenanceSettings `json:"settings"`
	CanConfigure      bool                       `json:"can_configure"`
	BranchPRConsent   bool                       `json:"branch_pr_consent"`
	CreationAvailable bool                       `json:"creation_available"`
	CreationReason    string                     `json:"creation_reason"`
}

// ManagedMaintenanceSuggestionsResponse pairs declared mappings with live tag
// and ancestry evidence.
type ManagedMaintenanceSuggestionsResponse struct {
	Source         *managedReleaseSource          `json:"source"`
	Suggestions    []managedMaintenanceSuggestion `json:"suggestions"`
	Reason         string                         `json:"reason"`
	CreationReason string                         `json:"creation_reason"`
}

// ManagedMaintenanceCreateRequest confirms an explicit mapping and exact release source.
type ManagedMaintenanceCreateRequest struct {
	ReleaseID    uuid.UUID `json:"release_id"`
	MappingID    string    `json:"mapping_id"`
	TargetBranch string    `json:"target_branch"`
	SourceTag    string    `json:"source_tag"`
	SourceSHA    string    `json:"source_sha"`
}

type managedReleaseSource struct {
	ReleaseID uuid.UUID `json:"release_id"`
	Version   string    `json:"version"`
	Tag       string    `json:"tag"`
	SHA       string    `json:"sha"`
}

type managedMaintenanceSuggestion struct {
	Mapping      managedMaintenanceMapping  `json:"mapping"`
	TargetBranch string                     `json:"target_branch"`
	CanCreate    bool                       `json:"can_create"`
	Reason       string                     `json:"reason"`
	Evidence     *forge.MaintenanceEvidence `json:"evidence,omitempty"`
}

var (
	managedMappingID      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	managedReleaseVersion = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
)

func (s managedMaintenanceSettings) validate() error {
	if len(s.Mappings) > 50 {
		return errors.New("at most 50 explicit maintenance mappings are allowed")
	}
	seen := map[string]bool{}
	for _, mapping := range s.Mappings {
		if !managedMappingID.MatchString(mapping.ID) || seen[mapping.ID] {
			return errors.New("mapping IDs must be unique alphanumeric identifiers")
		}
		seen[mapping.ID] = true
		if len(mapping.TagPattern) == 0 || len(mapping.TagPattern) > 200 || strings.ContainsAny(mapping.TagPattern, "\x00\r\n") {
			return errors.New("a bounded source tag pattern is required")
		}
		if _, err := path.Match(mapping.TagPattern, "v1.2.3"); err != nil {
			return errors.New("invalid source tag pattern")
		}
		if len(mapping.TargetTemplate) == 0 || len(mapping.TargetTemplate) > 200 {
			return errors.New("a bounded explicit target template is required")
		}
		template := strings.NewReplacer("{major}", "1", "{minor}", "2", "{patch}", "3", "{tag}", "v1.2.3").Replace(mapping.TargetTemplate)
		if err := forge.ValidateMaintenanceRef(template); err != nil {
			return errors.New("target template must be a safe branch name using only {major}, {minor}, {patch}, or {tag}")
		}
	}
	return nil
}

func parseManagedMaintenanceSettings(org *store.Organization) (managedMaintenanceSettings, error) {
	settings := managedMaintenanceSettings{Mappings: []managedMaintenanceMapping{}}
	if len(org.Settings) == 0 {
		return settings, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(org.Settings, &raw); err != nil {
		return settings, err
	}
	if body := raw["managed_remediation_targets"]; len(body) > 0 {
		if err := json.Unmarshal(body, &settings); err != nil {
			return settings, err
		}
	}
	if settings.Mappings == nil {
		settings.Mappings = []managedMaintenanceMapping{}
	}
	return settings, settings.validate()
}

func (mapping managedMaintenanceMapping) target(tag string) (string, bool, error) {
	matched, err := path.Match(mapping.TagPattern, tag)
	if err != nil || !matched {
		return "", matched, err
	}
	template := strings.ReplaceAll(mapping.TargetTemplate, "{tag}", tag)
	version := managedReleaseVersion.FindStringSubmatch(path.Base(tag))
	if strings.Contains(template, "{major}") || strings.Contains(template, "{minor}") || strings.Contains(template, "{patch}") {
		if len(version) != 4 {
			return "", true, errors.New("this mapping requires a semantic-version source tag")
		}
		template = strings.NewReplacer("{major}", version[1], "{minor}", version[2], "{patch}", version[3]).Replace(template)
	}
	if err := forge.ValidateMaintenanceRef(template); err != nil {
		return "", true, err
	}
	return template, true, nil
}

func (s *Server) managedMaintenanceRoutes(r chi.Router) {
	r.Get("/{repoSlug}/remediation/maintenance-targets", s.handleManagedMaintenanceSuggestions)
	r.Post("/{repoSlug}/remediation/maintenance-targets", s.handleManagedMaintenanceCreate)
}

func (s *Server) managedMaintenancePermissions(r *http.Request, org *store.Organization, repo *store.Repository) (publish, configure bool) {
	role, err := s.principalOrgRole(r, org.ID)
	if err != nil {
		return false, false
	}
	access, err := s.principalRepoAccess(r, org.ID, role)
	if err != nil {
		return false, false
	}
	if repo == nil {
		configure = role == "admin" && !access.scoped && auth.RequireOrgWideCapability(r.Context(), apitoken.CapAdmin, apitoken.AccessWrite, org.Slug) == nil
		publish = role == "admin" && auth.RequireOrgWideCapability(r.Context(), apitoken.CapVulnerabilities, apitoken.AccessWrite, org.Slug) == nil
		return publish, configure
	}
	_, publish, configure = managedPermissions(r, org.Slug, repo.Slug, repo.ID, role, access)
	return publish, configure
}

func (s *Server) managedMaintenanceCreationReason(r *http.Request, org *store.Organization, repo *store.Repository, settings managedMaintenanceSettings) string {
	patterns := config.ManagedMaintenanceBranchAllowlist()
	if len(patterns) == 0 {
		return "Operator maintenance-branch creation allowlist is empty."
	}
	if err := forge.ValidateMaintenancePatterns(patterns); err != nil {
		return err.Error()
	}
	if !settings.AllowCreation {
		return "Organization maintenance-target creation consent is disabled."
	}
	if !managedOrgConsent(org) {
		return "Organization managed branch/PR consent is required."
	}
	publish, _ := s.managedMaintenancePermissions(r, org, repo)
	if !publish {
		return "Repository admin authorization and vulnerabilities:write capability are required."
	}
	provider, ok := s.forges[org.Provider].(forge.MaintenanceProvider)
	if !ok {
		return "This forge does not implement create-only, release-confirmed maintenance targets."
	}
	if repo == nil {
		return ""
	}
	binding, err := s.queries.VerifiedForgeRepositoryTarget(r.Context(), repo.ID)
	if err != nil || binding == nil {
		return "Immutable repository enrollment is unavailable."
	}
	ctx := forge.WithRepositoryIdentity(forge.WithInstallationOwner(r.Context(), binding.Owner), binding.AccountID, binding.RepositoryID)
	if err := provider.CheckMaintenanceCreation(ctx, binding.Owner, binding.Name); err != nil {
		s.log.Debug().Err(err).Str("repo_id", repo.ID.String()).Msg("maintenance creation forge check failed")
		return "Forge installation lacks required contents write permission or GitHub App propose tier."
	}
	return ""
}

func (s *Server) managedMaintenanceReadRepo(w http.ResponseWriter, r *http.Request) (*store.Organization, *store.Repository, bool) {
	org, repo, _, ok := s.loadAuthorizedRepoWithUser(w, r, false)
	if !ok {
		return nil, nil, false
	}
	if auth.RequireCapability(r.Context(), apitoken.CapVulnerabilities, apitoken.AccessRead, org.Slug, repo.Slug) != nil &&
		auth.RequireCapability(r.Context(), apitoken.CapAdmin, apitoken.AccessRead, org.Slug, repo.Slug) != nil {
		api.JSONError(w, http.StatusForbidden, "vulnerabilities:read or admin:read capability is required")
		return nil, nil, false
	}
	return org, repo, true
}

// handleManagedMaintenanceSettings returns org-wide release-line mappings.
// @Summary      Get explicit release-line maintenance mappings
// @Description  Reads organization release-tag to maintenance-branch mappings and current creation readiness.
// @Tags         remediation
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Success      200 {object} api.Response{data=ManagedMaintenanceSettingsResponse}
// @Failure      401,403,404,500,503 {object} api.Response
// @Router       /orgs/{provider}/{slug}/remediation/maintenance-settings [get]
func (s *Server) handleManagedMaintenanceSettings(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok {
		return
	}
	if !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	if auth.RequireOrgWideCapability(r.Context(), apitoken.CapAdmin, apitoken.AccessRead, org.Slug) != nil &&
		auth.RequireOrgWideCapability(r.Context(), apitoken.CapVulnerabilities, apitoken.AccessRead, org.Slug) != nil {
		api.JSONError(w, http.StatusForbidden, "admin:read or vulnerabilities:read capability is required")
		return
	}
	settings, err := parseManagedMaintenanceSettings(org)
	if err != nil {
		api.JSONError(w, http.StatusServiceUnavailable, "organization maintenance mappings are invalid")
		return
	}
	_, configure := s.managedMaintenancePermissions(r, org, nil)
	reason := s.managedMaintenanceCreationReason(r, org, nil, settings)
	api.JSON(w, http.StatusOK, ManagedMaintenanceSettingsResponse{
		Settings:          settings,
		CanConfigure:      configure,
		BranchPRConsent:   managedOrgConsent(org),
		CreationAvailable: reason == "",
		CreationReason:    reason,
	})
}

func (s *Server) strictManagedMaintenanceAudit(r *http.Request, user *store.User, org uuid.UUID, resource, action string, details map[string]any) error {
	actor := requestAuditActor(r, user)
	ip, agent := audit.RequestContext(r)
	_, err := s.queries.CreateAuditLog(r.Context(), dbgen.CreateAuditLogParams{
		ActorID: actor.ID, ActorType: actor.Type, ActorDisplay: actor.Display,
		Action: action, ResourceType: "remediation_maintenance_target", ResourceID: resource,
		OrgID: orgAuditID(org), Context: auditContextJSON(details, actor.Extra), IpAddress: ip, UserAgent: agent,
	})
	return err
}

// handleManagedMaintenanceSettingsUpdate persists audited organization mappings.
// @Summary      Configure explicit release-line maintenance mappings
// @Description  Saves up to 50 explicit tag glob patterns and safe branch templates for organization maintenance branches.
// @Tags         remediation
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        payload body managedMaintenanceSettings true "Organization maintenance policy, separate from dependencies.branches"
// @Success      200 {object} api.Response{data=ManagedMaintenanceSettingsResponse}
// @Failure      400,401,403,404,500,503 {object} api.Response
// @Router       /orgs/{provider}/{slug}/remediation/maintenance-settings [put]
func (s *Server) handleManagedMaintenanceSettingsUpdate(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok {
		return
	}
	if !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	if role != "admin" {
		api.JSONError(w, http.StatusForbidden, "organization-wide admin authorization is required")
		return
	}
	if !s.enforceOrgWideCapability(w, r, apitoken.CapAdmin, apitoken.AccessWrite, org.Slug) {
		return
	}
	_, configure := s.managedMaintenancePermissions(r, org, nil)
	if !configure {
		api.JSONError(w, http.StatusForbidden, "organization-wide admin authorization is required")
		return
	}
	var settings managedMaintenanceSettings
	if !decodeManaged(w, r, &settings) {
		return
	}
	if settings.Mappings == nil {
		settings.Mappings = []managedMaintenanceMapping{}
	}
	if err := settings.validate(); err != nil {
		api.JSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	data, err := json.Marshal(settings)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "unable to encode maintenance settings")
		return
	}
	user := UserFromContext(r.Context())
	details := map[string]any{"settings": settings, "scope": "organization"}
	if err := s.strictManagedMaintenanceAudit(r, user, org.ID, org.ID.String(), "remediation.maintenance.settings_intent", details); err != nil {
		api.JSONError(w, http.StatusServiceUnavailable, "durable configuration audit is unavailable")
		return
	}
	if err := s.queries.SetManagedMaintenanceSettings(r.Context(), org.ID, data); err != nil {
		api.JSONError(w, http.StatusInternalServerError, "unable to persist maintenance mappings")
		return
	}
	if err := s.strictManagedMaintenanceAudit(r, user, org.ID, org.ID.String(), "remediation.maintenance.settings_saved", details); err != nil {
		api.JSONError(w, http.StatusServiceUnavailable, "settings saved; audit completion failed, reload to reconcile")
		return
	}
	reason := s.managedMaintenanceCreationReason(r, org, nil, settings)
	api.JSON(w, http.StatusOK, ManagedMaintenanceSettingsResponse{
		Settings:          settings,
		CanConfigure:      true,
		BranchPRConsent:   managedOrgConsent(org),
		CreationAvailable: reason == "",
		CreationReason:    reason,
	})
}

func (s *Server) managedReleaseSource(ctx context.Context, repo *store.Repository, id uuid.UUID) (*managedReleaseSource, error) {
	release, err := s.queries.GetReleaseByID(ctx, id)
	if err != nil || release == nil || release.RepoID != repo.ID || release.SnapshotID == nil {
		return nil, errors.New("release has no exact shipped source snapshot")
	}
	snapshot, err := s.queries.GetSnapshotByID(ctx, *release.SnapshotID)
	if err != nil || snapshot == nil {
		return nil, errors.New("shipped source unavailable")
	}
	ref, err := s.queries.GetRefByID(ctx, release.RefID)
	if err != nil || ref == nil || ref.RepoID != repo.ID || snapshot.RefID != release.RefID {
		return nil, errors.New("release source mismatch")
	}
	tag := strings.TrimPrefix(ref.Name, "refs/tags/")
	if err := forge.ValidateMaintenanceRef(tag); err != nil {
		return nil, err
	}
	if !gitoid.IsLower(snapshot.CommitSHA) {
		return nil, errors.New("release does not pin a full commit digest")
	}
	return &managedReleaseSource{ReleaseID: release.ID, Version: release.Version, Tag: tag, SHA: snapshot.CommitSHA}, nil
}

// handleManagedMaintenanceSuggestions renders declared mappings with live forge evidence.
// @Summary      List maintenance branch suggestions for a release
// @Description  Evaluates declared organization mappings against live release tag and branch ancestry evidence.
// @Tags         remediation
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Param        release_id query string true "Release UUID with an exact shipped snapshot"
// @Success      200 {object} api.Response{data=ManagedMaintenanceSuggestionsResponse}
// @Failure      400,401,403,404,409,500,503 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/maintenance-targets [get]
func (s *Server) handleManagedMaintenanceSuggestions(w http.ResponseWriter, r *http.Request) {
	org, repo, ok := s.managedMaintenanceReadRepo(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.URL.Query().Get("release_id"))
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, "a release_id is required")
		return
	}
	source, err := s.managedReleaseSource(r.Context(), repo, id)
	if err != nil {
		api.JSONError(w, http.StatusConflict, err.Error())
		return
	}
	settings, err := parseManagedMaintenanceSettings(org)
	if err != nil {
		api.JSONError(w, http.StatusServiceUnavailable, "organization maintenance mappings are invalid")
		return
	}
	ctx, provider, live, err := s.managedLiveTarget(r.Context(), repo)
	if err != nil {
		api.JSONError(w, http.StatusConflict, "immutable live repository identity is unavailable")
		return
	}
	maintenance, supported := provider.(forge.MaintenanceProvider)
	creationReason := s.managedMaintenanceCreationReason(r, org, repo, settings)
	patterns := config.ManagedMaintenanceBranchAllowlist()
	suggestions := []managedMaintenanceSuggestion{}
	for _, mapping := range settings.Mappings {
		target, matched, renderErr := mapping.target(source.Tag)
		if !matched {
			continue
		}
		candidate := managedMaintenanceSuggestion{Mapping: mapping, TargetBranch: target}
		switch {
		case renderErr != nil:
			candidate.Reason = renderErr.Error()
		case !supported:
			candidate.Reason = "Forge tag/ancestry evidence is unavailable; manual existing targets remain supported."
		default:
			candidate.Evidence, err = maintenance.InspectMaintenanceTarget(ctx, live.Owner, live.Name, source.Tag, source.SHA, target)
			if err != nil {
				s.log.Debug().Err(err).Str("repo_id", repo.ID.String()).Str("target", target).Msg("inspect maintenance target failed")
				candidate.Reason = "Unable to inspect remote maintenance target."
			} else if candidate.Evidence.Exists {
				if candidate.Evidence.SourceAncestor {
					candidate.Reason = "Declared mapping; confirmed source tag is an ancestor of the existing target."
				} else {
					candidate.Reason = "Declared mapping, but the existing target does not contain the pinned release; inspect before choosing."
				}
			} else if creationReason != "" {
				candidate.Reason = creationReason
			} else if target == live.DefaultBranch {
				candidate.Reason = "Default branch creation is not supported."
			} else if err := forge.CheckMaintenanceBranch(target, patterns); err != nil {
				candidate.Reason = err.Error()
			} else {
				candidate.CanCreate = true
				candidate.Reason = "Explicit mapping and confirmed source tag; create only at this pinned SHA."
			}
		}
		suggestions = append(suggestions, candidate)
	}
	reason := ""
	if len(suggestions) == 0 {
		reason = "No explicit organization release-tag mapping matches this source. Manual existing branch selection remains available."
	}
	api.JSON(w, http.StatusOK, ManagedMaintenanceSuggestionsResponse{
		Source:         source,
		Suggestions:    suggestions,
		Reason:         reason,
		CreationReason: creationReason,
	})
}

// handleManagedMaintenanceCreate creates only an explicitly confirmed target.
// @Summary      Create a mapped maintenance target at a confirmed release SHA
// @Description  Creates a missing maintenance branch at a confirmed release tag and source SHA after verifying consent, mappings, and operator allowlists.
// @Tags         remediation
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Param        payload body ManagedMaintenanceCreateRequest true "Confirmed mapped target and exact shipped source"
// @Success      200 {object} api.Response{data=forge.MaintenanceCreated}
// @Failure      400,401,403,404,409,500,503 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/maintenance-targets [post]
func (s *Server) handleManagedMaintenanceCreate(w http.ResponseWriter, r *http.Request) {
	org, repo, user, ok := s.loadAuthorizedRepoWithUser(w, r, true)
	if !ok {
		return
	}
	if !s.enforceTokenCapability(w, r, apitoken.CapVulnerabilities, apitoken.AccessWrite, org.Slug, repo.Slug) {
		return
	}
	publish, _ := s.managedMaintenancePermissions(r, org, repo)
	if !publish {
		api.JSONError(w, http.StatusForbidden, "repository admin authorization and vulnerabilities:write capability are required")
		return
	}
	initialSettings, err := parseManagedMaintenanceSettings(org)
	if err != nil {
		api.JSONError(w, http.StatusServiceUnavailable, "organization maintenance mappings are invalid")
		return
	}
	if !initialSettings.AllowCreation || !managedOrgConsent(org) {
		api.JSONError(w, http.StatusForbidden, "organization maintenance-target creation consent and PR consent are required")
		return
	}

	var req ManagedMaintenanceCreateRequest
	if !decodeManaged(w, r, &req) {
		return
	}
	if req.ReleaseID == uuid.Nil || !gitoid.IsFull(req.SourceSHA) {
		api.JSONError(w, http.StatusBadRequest, "an exact release and full confirmed source SHA are required")
		return
	}
	if !managedMappingID.MatchString(req.MappingID) {
		api.JSONError(w, http.StatusBadRequest, "a declared mapping ID is required")
		return
	}
	if err := forge.ValidateMaintenanceRef(req.TargetBranch); err != nil {
		api.JSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := forge.ValidateMaintenanceRef(req.SourceTag); err != nil {
		api.JSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	r = r.WithContext(ctx)

	lockToken, err := s.queries.AcquireMaintenanceLock(ctx, repo.ID, req.TargetBranch, time.Minute)
	if err != nil {
		if errors.Is(err, store.ErrRemediationConflict) {
			api.JSONError(w, http.StatusConflict, "another maintenance branch creation is already in progress for this target")
			return
		}
		api.JSONError(w, http.StatusInternalServerError, "unable to acquire maintenance target lock")
		return
	}
	defer func() {
		releaseCtx, releaseCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer releaseCancel()
		if relErr := s.queries.ReleaseMaintenanceLock(releaseCtx, repo.ID, req.TargetBranch, lockToken); relErr != nil {
			s.log.Error().Err(relErr).Str("repo_id", repo.ID.String()).Str("target", req.TargetBranch).Msg("release maintenance lock")
		}
	}()

	created, status, clientErr := s.executeMaintenanceCreate(ctx, r, user, org.ID, repo, req)
	if clientErr != "" {
		api.JSONError(w, status, clientErr)
		return
	}
	api.JSON(w, http.StatusOK, created)
}

func (s *Server) executeMaintenanceCreate(ctx context.Context, r *http.Request, user *store.User, orgID uuid.UUID, repo *store.Repository, req ManagedMaintenanceCreateRequest) (*forge.MaintenanceCreated, int, string) {
	current, err := s.queries.GetOrganizationByID(ctx, orgID)
	if err != nil || current == nil {
		return nil, http.StatusConflict, "organization authorization is unavailable"
	}
	settings, err := parseManagedMaintenanceSettings(current)
	if err != nil {
		return nil, http.StatusConflict, "organization maintenance mappings are invalid"
	}
	if !settings.AllowCreation || !managedOrgConsent(current) {
		return nil, http.StatusForbidden, "organization maintenance-target creation consent was disabled"
	}
	if reason := s.managedMaintenanceCreationReason(r, current, repo, settings); reason != "" {
		return nil, http.StatusConflict, reason
	}
	source, err := s.managedReleaseSource(ctx, repo, req.ReleaseID)
	if err != nil {
		return nil, http.StatusConflict, err.Error()
	}
	if source.Tag != req.SourceTag || !strings.EqualFold(source.SHA, req.SourceSHA) {
		return nil, http.StatusConflict, "confirmed release tag/source changed; refresh the suggestion"
	}
	approved := false
	for _, mapping := range settings.Mappings {
		if mapping.ID != req.MappingID {
			continue
		}
		target, matched, err := mapping.target(source.Tag)
		if err != nil {
			return nil, http.StatusConflict, err.Error()
		}
		approved = matched && target == req.TargetBranch
	}
	if !approved {
		return nil, http.StatusConflict, "target no longer equals an explicit release mapping"
	}
	patterns := config.ManagedMaintenanceBranchAllowlist()
	if err := forge.CheckMaintenanceBranch(req.TargetBranch, patterns); err != nil {
		return nil, http.StatusConflict, err.Error()
	}
	boundCtx, provider, live, err := s.managedLiveTarget(ctx, repo)
	if err != nil {
		s.log.Warn().Err(err).Str("repo_id", repo.ID.String()).Msg("maintenance creation live target check failed")
		return nil, http.StatusConflict, "immutable live repository identity is unavailable"
	}
	maintenance, ok := provider.(forge.MaintenanceProvider)
	if !ok {
		return nil, http.StatusConflict, "forge maintenance creation is unavailable"
	}
	if req.TargetBranch == live.DefaultBranch {
		return nil, http.StatusConflict, "default branch creation is not supported"
	}
	resourceHash := sha256.Sum256([]byte(repo.ID.String() + "\x00" + source.ReleaseID.String() + "\x00" + source.Tag + "\x00" + source.SHA + "\x00" + req.TargetBranch))
	resource := hex.EncodeToString(resourceHash[:])
	prior, err := s.queries.HasManagedMaintenanceIntent(ctx, current.ID, resource)
	if err != nil {
		return nil, http.StatusInternalServerError, "unable to verify prior maintenance creation intent"
	}
	created, err := maintenance.CreateApprovedMaintenanceTarget(boundCtx, live.Owner, live.Name, forge.MaintenanceCreation{
		SourceTag:         source.Tag,
		SourceSHA:         source.SHA,
		TargetBranch:      req.TargetBranch,
		ApprovedPatterns:  patterns,
		ReconcileExisting: prior,
		Audit: func(step string, event any) error {
			action := "remediation.maintenance." + step
			if step == "ref_intent" {
				action = "remediation.maintenance.intent"
			}
			return s.strictManagedMaintenanceAudit(r, user, current.ID, resource, action, map[string]any{
				"repo_id": repo.ID, "release": source, "mapping_id": req.MappingID, "target_branch": req.TargetBranch, "event": event,
			})
		},
	})
	if err != nil {
		s.log.Warn().Err(err).Str("repo_id", repo.ID.String()).Str("target", req.TargetBranch).Msg("maintenance branch creation failed")
		return nil, http.StatusConflict, "maintenance target was not repointed; creation refused or requires retry/reconciliation"
	}
	return created, http.StatusOK, ""
}

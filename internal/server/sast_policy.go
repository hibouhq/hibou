package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// SAST execution policy (ADR-066 §4).

type sastTrigger string

const (
	sastTriggerDefaultBranch sastTrigger = "default_branch"
	sastTriggerTag           sastTrigger = "tag"
	sastTriggerBranch        sastTrigger = "branch"
	sastTriggerPullRequest   sastTrigger = "pull_request"
	sastTriggerPushHint      sastTrigger = "push_hint"
	sastTriggerEnrollment    sastTrigger = "enrollment"
	sastTriggerManual        sastTrigger = "manual"
)

// fouineScanAllowed reports whether a worker Fouine scan may be scheduled
// for repo under trigger. reason explains a refusal for logs and the UI.
func (s *Server) fouineScanAllowed(ctx context.Context, repo *store.Repository, trigger sastTrigger, refName string) (bool, string, error) {
	if repo == nil || s.queries == nil {
		return false, "repository unavailable", nil
	}
	policy, err := s.queries.GetRepoSASTPolicy(ctx, repo.ID)
	if err != nil {
		return false, "", err
	}
	switch policy.EffectiveMode {
	case store.SASTModeDisabled:
		return false, "sast_mode is disabled", nil
	case store.SASTModeCI:
		return false, "sast_mode is ci", nil
	}

	// Enforce the 275-PR reporting-off guard and ADR-018 §0 forward-only
	// activation before allowing eager PR scans even in worker mode.
	if trigger == sastTriggerPullRequest {
		var reporting bool
		if s.gatePublisher != nil {
			reporting, err = s.gatePublisher.RepositoryReportingEnabled(ctx, repo.ID)
			if err != nil {
				return false, "", err
			}
		} else {
			st, err := s.queries.PRCheckState(ctx, repo.ID)
			if err != nil {
				return false, "", err
			}
			reporting = st.EnabledAt != nil
		}
		if !reporting {
			return false, "PR reporting is disabled", nil
		}
		if refName != "" && s.db != nil {
			var admitted bool
			err := s.db.QueryRowContext(ctx, `SELECT admitted FROM pr_check_heads WHERE repo_id = $1 AND ref_name = $2`, repo.ID, refName).Scan(&admitted)
			if err == nil && !admitted {
				return false, "dormant PR head is not admitted for PR checks", nil
			}
		}
	}

	if policy.EffectiveMode == store.SASTModeWorker {
		return true, "", nil
	}

	// EffectiveMode == auto: pause only the trigger class with fresh Fouine CI activity.
	switch trigger {
	case sastTriggerPullRequest:
		if policy.CIPausedPR {
			return false, "worker paused for pull requests by active Fouine CI", nil
		}
	case sastTriggerDefaultBranch, sastTriggerEnrollment, sastTriggerTag:
		if policy.CIPausedDefault {
			return false, "worker paused for default branch by active Fouine CI", nil
		}
	}
	return true, "", nil
}

// fpackWriteAllowed reports whether a CI upload may write the shared
// .fpack cache for commit on refName. The worker itself never calls this:
// it is the sole writer in auto and worker modes.
func (s *Server) fpackWriteAllowed(ctx context.Context, repo *store.Repository, refName, commit string) (bool, error) {
	if repo == nil || s.queries == nil {
		return false, nil
	}
	commit = strings.ToLower(strings.TrimSpace(commit))
	if !isFullCommitID(commit) {
		return false, nil
	}
	policy, err := s.queries.GetRepoSASTPolicy(ctx, repo.ID)
	if err != nil {
		return false, err
	}
	if policy.EffectiveMode != store.SASTModeCI {
		return false, nil
	}

	defBranch := strings.TrimPrefix(normalizeStoredRefName(strings.TrimSpace(repo.DefaultBranch)), "refs/heads/")
	reqBranch := strings.TrimPrefix(normalizeStoredRefName(strings.TrimSpace(refName)), "refs/heads/")
	if reqBranch == "" {
		reqBranch = defBranch
	}

	if owner, name, bound := s.boundRepoCoordinates(ctx, repo); bound {
		if provider := s.forges[repo.Provider]; provider != nil && reqBranch != "" {
			br, err := provider.GetBranch(forgeOwnerContext(ctx, owner), owner, name, reqBranch)
			if err == nil && br != nil {
				if (br.Protected || (defBranch != "" && reqBranch == defBranch)) && strings.EqualFold(strings.TrimSpace(br.SHA), commit) {
					return true, nil
				}
				return false, nil
			}
		}
	}

	if defBranch == "" {
		return false, nil
	}
	defRef, err := s.queries.GetRefByRepoAndName(ctx, repo.ID, defBranch, store.RefTypeBranch)
	if err != nil || defRef == nil || defRef.LatestCommitSHA == nil {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(*defRef.LatestCommitSHA), commit), nil
}

func (s *Server) handleRepoSASTPolicy(w http.ResponseWriter, r *http.Request) {
	write := r.Method != http.MethodGet
	org, repo, user, ok := s.loadAuthorizedRepoWithUser(w, r, write)
	if !ok {
		return
	}
	if write && !s.enforceTokenCapability(w, r, apitoken.CapAdmin, apitoken.AccessWrite, org.Slug, repo.Slug) {
		return
	}
	ctx := r.Context()
	if !write {
		policy, err := s.queries.GetRepoSASTPolicy(ctx, repo.ID)
		if err != nil {
			api.JSONError(w, http.StatusInternalServerError, "cannot load SAST policy")
			return
		}
		api.JSON(w, http.StatusOK, policy)
		return
	}

	var input struct {
		Mode string `json:"sast_mode"`
	}
	if json.NewDecoder(r.Body).Decode(&input) != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid SAST policy request")
		return
	}
	input.Mode = strings.ToLower(strings.TrimSpace(input.Mode))
	if !store.ValidSASTMode(input.Mode) {
		api.JSONError(w, http.StatusBadRequest, store.ErrInvalidSASTMode.Error())
		return
	}
	prev, err := s.queries.GetRepoSASTPolicy(ctx, repo.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "cannot load SAST policy")
		return
	}
	updated, err := s.queries.SetRepoSASTMode(ctx, repo.ID, input.Mode)
	if err != nil {
		if errors.Is(err, store.ErrSASTPolicyLocked) {
			api.JSONError(w, http.StatusConflict, err.Error())
			return
		}
		api.JSONError(w, http.StatusInternalServerError, "cannot save SAST policy")
		return
	}
	actor := requestAuditActor(r, user)
	ip, ua := audit.RequestContext(r)
	detail := map[string]any{"previous": prev.Mode, "mode": updated.Mode, "effective": updated.EffectiveMode}
	_, _ = s.queries.CreateAuditLog(ctx, dbgen.CreateAuditLogParams{
		ActorID: actor.ID, ActorType: actor.Type, ActorDisplay: actor.Display,
		Action: "repo.sast_mode.updated", ResourceType: "repository", ResourceID: repo.ID.String(),
		OrgID: orgAuditID(org.ID), Context: auditContextJSON(detail, actor.Extra), IpAddress: ip, UserAgent: ua,
	})
	api.JSON(w, http.StatusOK, updated)
}

func (s *Server) handleResumeRepoSASTWorker(w http.ResponseWriter, r *http.Request) {
	org, repo, user, ok := s.loadAuthorizedRepoWithUser(w, r, true)
	if !ok {
		return
	}
	if !s.enforceTokenCapability(w, r, apitoken.CapAdmin, apitoken.AccessWrite, org.Slug, repo.Slug) {
		return
	}
	ctx := r.Context()
	updated, err := s.queries.ResumeRepoSASTWorker(ctx, repo.ID, time.Now())
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "cannot resume SAST worker")
		return
	}
	actor := requestAuditActor(r, user)
	ip, ua := audit.RequestContext(r)
	_, _ = s.queries.CreateAuditLog(ctx, dbgen.CreateAuditLogParams{
		ActorID: actor.ID, ActorType: actor.Type, ActorDisplay: actor.Display,
		Action: "repo.sast_worker.resumed", ResourceType: "repository", ResourceID: repo.ID.String(),
		OrgID: orgAuditID(org.ID), Context: auditContextJSON(map[string]any{"effective": updated.EffectiveMode}, actor.Extra),
		IpAddress: ip, UserAgent: ua,
	})
	api.JSON(w, http.StatusOK, updated)
}

func (s *Server) handleOrgSASTPolicy(w http.ResponseWriter, r *http.Request) {
	write := r.Method != http.MethodGet
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok {
		return
	}
	user := UserFromContext(r.Context())
	if write && role != "admin" {
		api.JSONError(w, http.StatusForbidden, "admin access required")
		return
	}
	if write && !s.enforceOrgWideCapability(w, r, apitoken.CapAdmin, apitoken.AccessWrite, org.Slug) {
		return
	}
	ctx := r.Context()
	if !write {
		policy, err := s.queries.GetOrgSASTPolicy(ctx, org.ID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				api.JSONError(w, http.StatusNotFound, "organization not found")
				return
			}
			api.JSONError(w, http.StatusInternalServerError, "cannot load organization SAST policy")
			return
		}
		api.JSON(w, http.StatusOK, policy)
		return
	}

	var input struct {
		DefaultMode string `json:"sast_mode_default"`
		Locked      bool   `json:"sast_mode_locked"`
	}
	if json.NewDecoder(r.Body).Decode(&input) != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid organization SAST policy request")
		return
	}
	input.DefaultMode = strings.ToLower(strings.TrimSpace(input.DefaultMode))
	if !store.ValidSASTMode(input.DefaultMode) {
		api.JSONError(w, http.StatusBadRequest, store.ErrInvalidSASTMode.Error())
		return
	}
	prev, _ := s.queries.GetOrgSASTPolicy(ctx, org.ID)
	updated, err := s.queries.SetOrgSASTPolicy(ctx, org.ID, input.DefaultMode, input.Locked)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "cannot save organization SAST policy")
		return
	}
	actor := requestAuditActor(r, user)
	ip, ua := audit.RequestContext(r)
	detail := map[string]any{
		"previous_default": prev.DefaultMode, "previous_locked": prev.Locked,
		"default": updated.DefaultMode, "locked": updated.Locked,
	}
	_, _ = s.queries.CreateAuditLog(ctx, dbgen.CreateAuditLogParams{
		ActorID: actor.ID, ActorType: actor.Type, ActorDisplay: actor.Display,
		Action: "org.sast_mode.updated", ResourceType: "organization", ResourceID: org.ID.String(),
		OrgID: orgAuditID(org.ID), Context: auditContextJSON(detail, actor.Extra), IpAddress: ip, UserAgent: ua,
	})
	api.JSON(w, http.StatusOK, updated)
}

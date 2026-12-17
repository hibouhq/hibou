package server

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/pushhint"
)

var pushHintCommitPattern = regexp.MustCompile(`^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$`)

func decodePushHint(r io.Reader) bool {
	// Distinguish an explicit deletion ("") from a missing or null target.
	var body struct {
		Source  string `json:"source"`
		Updates []struct {
			Ref  string  `json:"ref"`
			From string  `json:"from_commit"`
			To   *string `json:"to_commit"`
		} `json:"updates"`
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || len(body.Updates) < 1 || len(body.Updates) > 8 {
		return false
	}
	switch body.Source {
	case "cli", "lsp", "hook":
	default:
		return false
	}
	for _, u := range body.Updates {
		if u.To == nil || !(pushhint.Update{Ref: u.Ref, From: u.From, To: *u.To}).Valid() {
			return false
		}
	}
	return true
}

func (s *Server) authorizePushRepoByID(w http.ResponseWriter, r *http.Request) (uuid.UUID, string, bool) {
	ctx := r.Context()
	if !s.hasPrincipal(r) {
		api.JSONError(w, http.StatusUnauthorized, "authentication required")
		return uuid.Nil, "", false
	}
	id, err := uuid.Parse(chi.URLParam(r, "repoID"))
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid repository id")
		return uuid.Nil, "", false
	}
	repo, err := s.queries.GetRepositoryByID(ctx, id)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load repository")
		return uuid.Nil, "", false
	}
	if repo == nil {
		api.JSONError(w, http.StatusNotFound, "repository not found")
		return uuid.Nil, "", false
	}
	role, err := s.principalOrgRole(r, repo.OrgID)
	if err != nil || role == "" {
		api.JSONError(w, http.StatusNotFound, "repository not found")
		return uuid.Nil, "", false
	}
	// This route only resolves repo access and forge state. It grants no write to the repo.
	access, err := s.principalRepoAccess(r, repo.OrgID, role)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load repository access")
		return uuid.Nil, "", false
	}
	if !access.allows(id) {
		api.JSONError(w, http.StatusNotFound, "repository not found")
		return uuid.Nil, "", false
	}
	org, err := s.queries.GetOrganizationByID(ctx, repo.OrgID)
	if err != nil || org == nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load organization")
		return uuid.Nil, "", false
	}
	if auth.RequireCapability(ctx, apitoken.CapCoverage, apitoken.AccessRead, org.Slug, repo.Slug) != nil &&
		auth.RequireCapability(ctx, apitoken.CapSecrets, apitoken.AccessRead, org.Slug, repo.Slug) != nil {
		api.JSONError(w, http.StatusForbidden, "repository coverage or secrets read access required")
		return uuid.Nil, "", false
	}
	return id, repo.Provider, true
}

func (s *Server) handlePushHints(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.hasPrincipal(r) {
		api.JSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "repoID"))
	if err != nil || !decodePushHint(http.MaxBytesReader(w, r.Body, 16<<10)) {
		api.JSONError(w, http.StatusBadRequest, "invalid push hint")
		return
	}
	_, provider, ok := s.authorizePushRepoByID(w, r)
	if !ok {
		return
	}
	cfg := s.forgeEventConfig(provider)
	result := pushhint.Response{DeliveryMode: cfg.DeliveryMode(), CooldownSeconds: 10}
	if cfg.PollingEnabled() {
		result.Woken, err = s.queries.RequestPushWake(ctx, id)
		if err != nil {
			s.log.Error().Err(err).Msg("request forge wake")
			api.JSONError(w, http.StatusInternalServerError, "failed to request reconciliation")
			return
		}
	}
	api.JSON(w, http.StatusAccepted, result)
}

// @Summary      Commit scan completion status
// @Description  Returns per-engine completion status and superseded head information for a pushed commit.
// @Tags         repositories
// @Produce      json
// @Param        repoID     path   string  true   "Repository ID"
// @Param        commitSHA  path   string  true   "Commit SHA"
// @Param        ref        query  string  false  "Optional branch or tag name"
// @Success      200  {object}  api.Response{data=store.CommitCompletionStatus}
// @Failure      400  {object}  api.Response
// @Failure      401  {object}  api.Response
// @Failure      403  {object}  api.Response
// @Failure      404  {object}  api.Response
// @Failure      500  {object}  api.Response
// @Security     BearerAuth
// @Router       /repos/{repoID}/commits/{commitSHA}/completion [get]
func (s *Server) handleCommitCompletionStatus(w http.ResponseWriter, r *http.Request) {
	repoID, _, ok := s.authorizePushRepoByID(w, r)
	if !ok {
		return
	}
	sha := strings.TrimSpace(chi.URLParam(r, "commitSHA"))
	if !pushHintCommitPattern.MatchString(sha) {
		api.JSONError(w, http.StatusBadRequest, "invalid commit sha")
		return
	}
	status, err := s.queries.GetCommitCompletionStatus(r.Context(), repoID, sha, r.URL.Query().Get("ref"))
	if err != nil {
		s.log.Error().Err(err).Msg("load commit completion status")
		api.JSONError(w, http.StatusInternalServerError, "failed to load commit completion status")
		return
	}
	api.JSON(w, http.StatusOK, status)
}

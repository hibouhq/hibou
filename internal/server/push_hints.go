package server

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/pushhint"
)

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
	repo, err := s.queries.GetRepositoryByID(ctx, id)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load repository")
		return
	}
	if repo == nil {
		api.JSONError(w, http.StatusNotFound, "repository not found")
		return
	}
	role, err := s.principalOrgRole(r, repo.OrgID)
	if err != nil || role == "" {
		api.JSONError(w, http.StatusNotFound, "repository not found")
		return
	}
	// This POST requests a read of forge state. It grants no write to the repo.
	access, err := s.principalRepoAccess(r, repo.OrgID, role)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load repository access")
		return
	}
	if !access.allows(id) {
		api.JSONError(w, http.StatusNotFound, "repository not found")
		return
	}
	org, err := s.queries.GetOrganizationByID(ctx, repo.OrgID)
	if err != nil || org == nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load organization")
		return
	}
	if auth.RequireCapability(ctx, apitoken.CapCoverage, apitoken.AccessRead, org.Slug, repo.Slug) != nil &&
		auth.RequireCapability(ctx, apitoken.CapSecrets, apitoken.AccessRead, org.Slug, repo.Slug) != nil {
		api.JSONError(w, http.StatusForbidden, "repository coverage or secrets read access required")
		return
	}
	cfg := s.forgeEventConfig(repo.Provider)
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

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/secretscan"
	"github.com/hibouhq/hibou/internal/store"
)

type secretLifecycleContext struct {
	org        *store.Organization
	repo       *store.Repository
	user       *store.User
	vuln       *store.Vulnerability
	ruleID     string
	kingfisher *secretscan.KingfisherProvider
}

func (s *Server) loadSecretLifecycleContext(w http.ResponseWriter, r *http.Request, requireUser bool) (*secretLifecycleContext, bool) {
	org, repo, user, ok := s.loadAuthorizedRepoWithUser(w, r, false)
	if !ok {
		return nil, false
	}
	if requireUser && user == nil {
		api.JSONError(w, http.StatusForbidden, "human user authentication is required for secret revocation")
		return nil, false
	}
	vulnID, err := uuid.Parse(chi.URLParam(r, "vulnID"))
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid vulnerability ID")
		return nil, false
	}
	vuln, err := s.queries.GetVulnerabilityByID(r.Context(), vulnID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load finding")
		return nil, false
	}
	if vuln == nil || vuln.Type != "secret" {
		api.JSONError(w, http.StatusNotFound, "secret finding not found")
		return nil, false
	}
	snap, err := s.queries.GetSnapshotByID(r.Context(), vuln.SnapshotID)
	if err != nil || snap == nil {
		api.JSONError(w, http.StatusNotFound, "finding snapshot not found")
		return nil, false
	}
	ref, err := s.queries.GetRefByID(r.Context(), snap.RefID)
	if err != nil || ref == nil || ref.RepoID != repo.ID {
		api.JSONError(w, http.StatusNotFound, "secret finding not found in this repository")
		return nil, false
	}
	kf := s.secretScanner.Kingfisher()
	if kf == nil {
		api.JSONError(w, http.StatusConflict, "kingfisher provider is not available on this pod")
		return nil, false
	}
	ruleID := strings.TrimSpace(vuln.PrimaryIdentifierValue)
	if ruleID == "" {
		ruleID = "unknown"
	}
	return &secretLifecycleContext{
		org:        org,
		repo:       repo,
		user:       user,
		vuln:       vuln,
		ruleID:     ruleID,
		kingfisher: kf,
	}, true
}

func strPtrValue(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func (s *Server) resolveLifecycleSecret(ctx context.Context, lctx *secretLifecycleContext, supplied string) (string, int, string) {
	if secret := strings.TrimSpace(supplied); secret != "" {
		return secret, 0, ""
	}
	commitSHA := strPtrValue(lctx.vuln.CommitSHA)
	filePath := strPtrValue(lctx.vuln.FilePath)
	secretHash := strPtrValue(lctx.vuln.SecretHash)
	if commitSHA == "" || filePath == "" || secretHash == "" {
		return "", http.StatusBadRequest, "secret value is required because this finding has no commit_sha, file_path, or secret_hash for mirror extraction"
	}

	provider, ok := s.forges[lctx.repo.Provider]
	if !ok {
		return "", http.StatusBadGateway, "no forge provider configured for repository"
	}
	target, err := s.resolveSecretScanTarget(ctx, provider, lctx.repo)
	if err != nil {
		return "", http.StatusBadGateway, "resolve repository target for mirror extraction: " + truncateSecretScanError(err)
	}
	var token string
	if auth, ok := provider.(forge.CloneAuthProvider); ok {
		if minted, err := auth.CloneToken(ctx, target.owner, target.name); err == nil {
			token = minted
		}
	}

	secret, err := lctx.kingfisher.ExtractSecretAtCommit(ctx, secretscan.ExtractSecretOptions{
		TempDir:    s.cfg.SecretScan.TempDir,
		RepoKey:    lctx.repo.ID.String(),
		CloneURL:   target.cloneURL,
		AuthToken:  token,
		CommitSHA:  commitSHA,
		FilePath:   filePath,
		RuleID:     lctx.ruleID,
		SecretHash: secretHash,
	})
	if err != nil {
		if errors.Is(err, secretscan.ErrSecretNotFoundInBlob) {
			return "", http.StatusUnprocessableEntity, "could not re-extract matching secret from git mirror; supply the secret manually"
		}
		return "", http.StatusBadGateway, "mirror extraction failed: " + truncateSecretScanError(err)
	}
	return secret, 0, ""
}

// handleSecretValidate runs on-demand live validation of a secret finding
// using Kingfisher without persisting raw credential bytes.
func (s *Server) handleSecretValidate(w http.ResponseWriter, r *http.Request) {
	lctx, ok := s.loadSecretLifecycleContext(w, r, false)
	if !ok {
		return
	}
	var req struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		api.JSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	secret, code, errMsg := s.resolveLifecycleSecret(r.Context(), lctx, req.Secret)
	if errMsg != "" {
		api.JSONError(w, code, errMsg)
		return
	}

	res, err := lctx.kingfisher.ValidateSecret(r.Context(), lctx.ruleID, secret)
	if err != nil {
		api.JSONError(w, http.StatusBadGateway, "validation failed: "+truncateSecretScanError(err))
		return
	}
	s.writeRepositoryAuditLog(r, lctx.user, lctx.org.ID, lctx.repo.ID, "secret.validated", map[string]any{
		"vuln_id": lctx.vuln.ID.String(),
		"rule_id": lctx.ruleID,
		"valid":   res.Valid,
		"outcome": res.Outcome,
	})
	api.JSON(w, http.StatusOK, res)
}

// handleSecretBlastRadius maps an exposed credential's identity, scopes, and
// permissions using `kingfisher blast-radius`.
func (s *Server) handleSecretBlastRadius(w http.ResponseWriter, r *http.Request) {
	lctx, ok := s.loadSecretLifecycleContext(w, r, false)
	if !ok {
		return
	}
	var req struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		api.JSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	secret, code, errMsg := s.resolveLifecycleSecret(r.Context(), lctx, req.Secret)
	if errMsg != "" {
		api.JSONError(w, code, errMsg)
		return
	}

	res, err := lctx.kingfisher.BlastRadius(r.Context(), lctx.ruleID, secret)
	if err != nil {
		api.JSONError(w, http.StatusBadGateway, "blast-radius inspection failed: "+truncateSecretScanError(err))
		return
	}
	s.writeRepositoryAuditLog(r, lctx.user, lctx.org.ID, lctx.repo.ID, "secret.blast_radius", map[string]any{
		"vuln_id":  lctx.vuln.ID.String(),
		"rule_id":  lctx.ruleID,
		"provider": res.Provider,
		"risk":     res.Risk,
	})
	api.JSON(w, http.StatusOK, res)
}

// handleSecretRevoke executes an explicit user-confirmed revocation via
// `kingfisher revoke` and records a mandatory audit entry (ADR-063 §4).
func (s *Server) handleSecretRevoke(w http.ResponseWriter, r *http.Request) {
	lctx, ok := s.loadSecretLifecycleContext(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Secret  string `json:"secret"`
		Confirm bool   `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !req.Confirm {
		api.JSONError(w, http.StatusBadRequest, "explicit confirmation (confirm: true) is required to revoke a credential")
		return
	}
	secret, code, errMsg := s.resolveLifecycleSecret(r.Context(), lctx, req.Secret)
	if errMsg != "" {
		api.JSONError(w, code, errMsg)
		return
	}

	res, err := lctx.kingfisher.RevokeSecret(r.Context(), lctx.ruleID, secret)
	if err != nil {
		api.JSONError(w, http.StatusBadGateway, "revocation failed: "+truncateSecretScanError(err))
		return
	}
	s.writeRepositoryAuditLog(r, lctx.user, lctx.org.ID, lctx.repo.ID, audit.ActionSecretRevoked, map[string]any{
		"vuln_id": lctx.vuln.ID.String(),
		"rule_id": lctx.ruleID,
		"revoked": res.Revoked,
		"status":  res.Status,
	})
	api.JSON(w, http.StatusOK, res)
}

package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

func (s *Server) handlePRChecks(w http.ResponseWriter, r *http.Request) {
	write := r.Method != http.MethodGet
	org, repo, user, ok := s.loadAuthorizedRepoWithUser(w, r, write)
	if !ok {
		return
	}
	if write && !s.enforceTokenCapability(w, r, apitoken.CapAdmin, apitoken.AccessWrite, org.Slug, repo.Slug) {
		return
	}
	ctx := r.Context()
	state, err := s.queries.PRCheckState(ctx, repo.ID)
	if err != nil {
		api.JSONError(w, 500, "cannot load PR check settings")
		return
	}
	if !write {
		api.JSON(w, 200, state)
		return
	}
	var input struct {
		Mode   string `json:"pr_checks_mode"`
		Number int    `json:"number"`
	}
	if json.NewDecoder(r.Body).Decode(&input) != nil {
		api.JSONError(w, 400, "invalid PR check request")
		return
	}
	if s.gatePublisher == nil {
		api.JSONError(w, 503, "gate publisher unavailable")
		return
	}
	manual := r.Method == http.MethodPost
	action := "repo.pr_checks_mode.updated"
	detail := map[string]any{"previous": state.Mode, "mode": input.Mode}
	var head forge.PullRequestEvent
	var refName string
	if manual {
		if input.Number <= 0 {
			api.JSONError(w, 400, "positive pull request number required")
			return
		}
		ctx, state, err = s.gatePublisher.PrepareReporting(ctx, repo.ID)
		if err != nil {
			api.JSONError(w, 502, "PR baseline unavailable")
			return
		}
		if state.EnabledAt == nil {
			api.JSONError(w, 409, "PR checks are disabled")
			return
		}
		owner, name, bound := s.boundRepoCoordinates(ctx, repo)
		provider := s.forges[repo.Provider]
		reader, ok := provider.(forge.PullRequestReader)
		if !bound || !ok {
			api.JSONError(w, 409, "cannot verify pull request")
			return
		}
		head, err = reader.ReadPullRequest(ctx, owner, name, input.Number)
		if err != nil || head.Number != input.Number || head.Action != "opened" || head.Merged || !isWebhookCommitSHA(head.HeadSHA) {
			api.JSONError(w, 409, "cannot verify open pull request head")
			return
		}
		refName = forge.PRRefName(provider.ID(), head.Number)
		action = "repo.pr_checks.backfill"
		detail = map[string]any{"number": head.Number, "head": head.HeadSHA, "generation": state.Generation}
	} else {
		if state.Lock != "" {
			api.JSONError(w, 409, "organization policy locks PR checks")
			return
		}
		if input.Mode != "auto" && input.Mode != "disabled" && input.Mode != "enabled" {
			api.JSONError(w, 400, "pr_checks_mode must be auto, enabled or disabled")
			return
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		api.JSONError(w, 500, "cannot start PR check update")
		return
	}
	defer func() { _ = tx.Rollback() }()
	q := s.queries.WithTx(tx)
	var refID uuid.UUID
	if manual {
		refID, err = q.AdmitPRHead(ctx, repo.ID, state.Generation, refName, head.HeadSHA)
		if err == nil {
			err = (&Server{queries: q, cfg: s.cfg, log: s.log}).maybeEnqueuePRDepExtraction(ctx, repo, &store.Ref{Name: refName}, head.HeadSHA)
		}
		if err == nil {
			err = (&Server{queries: q, cfg: s.cfg, log: s.log}).maybeEnqueuePRFouineScan(ctx, repo, &store.Ref{Name: refName}, head.HeadSHA)
		}
	} else {
		err = q.SetPRCheckMode(ctx, repo.ID, state, input.Mode)
	}
	if errors.Is(err, sql.ErrNoRows) {
		api.JSONError(w, 409, "PR settings or tracked head changed, refresh and retry")
		return
	}
	if err == nil {
		actor := requestAuditActor(r, user)
		ip, ua := audit.RequestContext(r)
		_, err = q.CreateAuditLog(ctx, dbgen.CreateAuditLogParams{ActorID: actor.ID, ActorType: actor.Type, ActorDisplay: actor.Display, Action: action, ResourceType: "repository", ResourceID: repo.ID.String(), OrgID: orgAuditID(org.ID), Context: auditContextJSON(detail, actor.Extra), IpAddress: ip, UserAgent: ua})
	}
	if err != nil || tx.Commit() != nil {
		api.JSONError(w, 500, "cannot save PR check update")
		return
	}
	if manual {
		s.gatePublisher.PublishGateForRef(ctx, refID)
	} else {
		ctx, state, err = s.gatePublisher.PrepareReporting(ctx, repo.ID)
		if err == nil && state.EnabledAt == nil {
			err = s.gatePublisher.RetireUnintegratedChecks(ctx, repo.ID)
		}
		if err != nil {
			s.log.Warn().Err(err).Str("repo_id", repo.ID.String()).Msg("PR check setting saved, reconciliation pending")
			api.JSONError(w, 502, "setting saved, forge synchronization pending. Retry to synchronize")
			return
		}
	}
	api.JSON(w, 200, state)
}

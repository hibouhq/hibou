package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/licenserecovery"
	"github.com/hibouhq/hibou/internal/store"
)

// @Summary Queue missing licence texts for shipped dependencies
// @Description Organization admins can queue a snapshot for the license worker. This grants no public lookup permissions.
// @Tags dependencies
// @Param provider path string true "Forge provider"
// @Param slug path string true "Organization slug"
// @Param repoSlug path string true "Repository slug"
// @Param snapshot query string false "Snapshot ID (default: latest on the ref)"
// @Param ref query string false "Ref name (default: default branch)"
// @Success 202 {object} api.Response
// @Failure 403 {object} api.Response
// @Failure 404 {object} api.Response
// @Security BearerAuth
// @Router /orgs/{provider}/{slug}/repos/{repoSlug}/notices/prefetch [post]
func (s *Server) handlePrefetchNotices(w http.ResponseWriter, r *http.Request) {
	org, repo, _, ok := s.loadAuthorizedRepoWithUser(w, r, true)
	if !ok || !s.enforceOrgWideCapability(w, r, apitoken.CapAdmin, apitoken.AccessWrite, org.Slug) {
		return
	}
	snap, ok := s.resolveSnapshotForRequestWithFallback(r, w, repo, s.queries.GetLatestSnapshotWithComponentsByRef)
	if !ok {
		return
	}
	if snap == nil {
		api.JSONError(w, http.StatusNotFound, "no dependency inventory for this ref")
		return
	}
	queued, err := s.queries.RequestNoticePrefetch(r.Context(), repo.ID, snap.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "could not queue notice prefetch")
		return
	}
	if !queued {
		api.JSONError(w, http.StatusNotFound, "no dependency inventory for this snapshot")
		return
	}
	api.JSON(w, http.StatusAccepted, map[string]uuid.UUID{"snapshot_id": snap.ID})
}

// Run under the license leader lock, separately from metadata recovery.
func (s *Server) prefetchNoticePage(ctx context.Context) error {
	recoverer := licenserecovery.New(s.licenseRecoveryConfig(), s.cfg.DepsDev.PrivateNamespaces)
	r := recoverer.Routes()
	origins := recoveryOrigins(r)
	if len(origins) == 0 {
		return nil
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < time.Second {
		return nil
	}
	job, err := s.queries.ClaimNoticePrefetch(ctx, r.GoLocal)
	if err != nil || job == nil {
		return err
	}
	const limit = 16
	candidates, err := s.noticeCandidates(ctx, *job, origins, limit)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if len(candidates) > 0 {
		if err := s.recoverCandidates(ctx, recoverer, candidates, true); err != nil {
			return err
		}
	}
	return s.queries.FinishNoticePrefetch(ctx, *job, len(candidates) == limit)
}

func (s *Server) noticeCandidates(ctx context.Context, job store.NoticePrefetch, origins []string, limit int) ([]store.LicenseRecoveryCandidate, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.queries.WithTx(tx)
	org, err := q.GetOrganizationByID(ctx, job.OrgID)
	if err != nil || org == nil {
		return nil, err
	}
	repo, err := q.GetRepositoryByID(ctx, job.RepoID)
	if err != nil || repo == nil || repo.OrgID != job.OrgID {
		return nil, err
	}
	saved, err := readPersistedRepoConfig(ctx, q, repo.ID)
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	switch {
	case saved.ProductsSet && len(saved.Products) == 0:
		return nil, nil
	case saved.ProductsSet && len(saved.Products) > 1:
		seen := make(map[uuid.UUID]struct{})
		for _, p := range saved.Products {
			_, pIDs, err := s.shippedNoticeInput(ctx, q, org, repo, job.SnapshotID, p.ID, nil, nil)
			if err != nil {
				return nil, err
			}
			for _, id := range pIDs {
				if _, dup := seen[id]; dup {
					continue
				}
				seen[id] = struct{}{}
				ids = append(ids, id)
			}
		}
	default:
		_, ids, err = s.shippedNoticeInput(ctx, q, org, repo, job.SnapshotID, "", nil, nil)
		if err != nil {
			return nil, err
		}
	}
	return q.PendingNoticeTexts(ctx, job.SnapshotID, ids, origins, limit)
}

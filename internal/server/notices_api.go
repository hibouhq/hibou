package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/provenance"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/shipped"
	"github.com/hibouhq/hibou/internal/store"
)

var noticesClassifier = sync.OnceValues(notices.NewClassifier)

// noticesBlockedResponse is the body of a refused download.
type noticesBlockedResponse struct {
	// Blocking holds the same lines `hibou deps notices` reports for
	// the same evidence.
	Blocking []string `json:"blocking"`
}

// noticesInput assembles what a snapshot's notices depend on from what the
// server already holds: the shipped components, their snapshot-local
// declarations, the licence texts recovered from verified archives and the
// repository's overrides. It makes no network request (ADR-064 §1).
//
// `notices.include` names files of the repository; the server does not hold
// them, so they are appended by the CLI only.
func (s *Server) noticesInput(ctx context.Context, org *store.Organization, repo *store.Repository, snapshotID uuid.UUID) (notices.Input, error) {
	return s.readNoticeInput(ctx, org, repo, snapshotID, nil)
}

func (s *Server) readNoticeInput(ctx context.Context, org *store.Organization, repo *store.Repository, snapshotID uuid.UUID, pin *noticePin) (notices.Input, error) {
	// Inventory replacement and recovery can commit while a download is
	// being prepared. Read policy, bindings and texts at one revision and
	// release the connection before classification or writing the response.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return notices.Input{}, err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.queries.WithTx(tx)
	if pin != nil {
		err = tx.QueryRowContext(ctx, `SELECT inventory_set_id,commit_sha,now() FROM snapshots
			WHERE id=$1 AND repo_id=$2 AND org_id=$3 AND status='complete' AND inventory_set_id IS NOT NULL
			AND (SELECT coalesce(max(revision),0) FROM release_notice_history WHERE release_id=$4)=$5`,
			snapshotID, repo.ID, org.ID, pin.ReleaseID, pin.previous).Scan(&pin.InventoryID, &pin.Commit, &pin.at)
		if err != nil {
			return notices.Input{}, err
		}
	}
	in, ids, err := s.shippedNoticeInput(ctx, q, org, repo, snapshotID, pin)
	if err != nil {
		return notices.Input{}, err
	}
	rows, err := q.ListNoticeEvidence(ctx, org.ID, snapshotID, ids)
	if err != nil {
		return notices.Input{}, err
	}
	if pin != nil {
		pin.Sources, err = q.NoticeProvenance(ctx, snapshotID, ids)
		if err != nil {
			return notices.Input{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return notices.Input{}, err
	}
	for _, row := range rows {
		files := make([]notices.File, 0, len(row.Files))
		for _, f := range row.Files {
			files = append(files, notices.File{Path: f.Path, Text: f.Text, License: f.License, Confidence: f.Confidence, ClassifiedBy: f.ClassifiedBy})
		}
		in.Evidence[row.Purl] = notices.StoredEvidence("recovered evidence", row.Declared, files)
	}
	return in, nil
}

// shippedNoticeInput keeps prefetch and rendering on one distribution policy.
// The prefetch path needs IDs only, so it never loads existing archive texts.
func (s *Server) shippedNoticeInput(ctx context.Context, q *store.Queries, org *store.Organization, repo *store.Repository, snapshotID uuid.UUID, pin *noticePin) (notices.Input, []uuid.UUID, error) {
	saved, err := readPersistedRepoConfig(ctx, q, repo.ID)
	if err != nil {
		return notices.Input{}, nil, err
	}
	components, labels, err := q.ListNoticeComponents(ctx, org.ID, repo.ID, snapshotID)
	if err != nil {
		return notices.Input{}, nil, err
	}
	cfg := &repoconfig.RepoConfig{Notices: saved.Notices, Dependencies: saved.Dependencies, Licenses: saved.Licenses}
	shipping := s.buildShippingPolicyWithQueries(ctx, q, org, repo, cfg, labels)
	if shipping.loadErr != nil {
		return notices.Input{}, nil, shipping.loadErr
	}
	policy := shipping.policy
	policy.TrustedScopes = map[string]bool{}
	if cfg.Notices.DevScopesValue() == "skip" {
		for _, c := range components {
			policy.TrustedScopes[strings.ToLower(strings.TrimSpace(c.Ecosystem))] = true
		}
	}
	in := notices.Input{Evidence: map[string]notices.Evidence{}}
	var excludePatterns []string
	if cfg.Licenses != nil {
		for _, o := range cfg.Licenses.Overrides {
			in.Overrides = append(in.Overrides, notices.Override{Purl: o.Purl, License: o.License, Copyright: o.Copyright, Choose: o.Choose, Reason: o.Reason})
		}
	}
	if cfg.Notices != nil {
		for _, e := range cfg.Notices.Exclude {
			excludePatterns = append(excludePatterns, e.Purl)
		}
	}
	excluded, err := shipped.Parse(excludePatterns)
	if err != nil {
		return notices.Input{}, nil, err
	}

	if pin != nil {
		pin.Exclusions = excludePatterns
		pin.Shipped = policy.Overrides.Patterns()
		for _, src := range policy.Sources {
			pin.Lists = append(pin.Lists, noticeList{src.Name, src.List.Patterns()})
		}
		pin.TrustedScopes = policy.TrustedScopes
		pin.Covers = policy.Covers
		pin.UploadedSBOM = policy.UploadedSBOM
	}
	var ids []uuid.UUID
	for _, c := range components {
		prov := provenance.FromLabels(labels[c.ID])
		decision := policy.Decide(shippedCandidate(c.Purl, c.Ecosystem, prov))
		if pin != nil {
			pin.Scope[c.Purl] = decision
		}
		if !decision.Shipped {
			continue
		}
		if pattern, skip := excluded.Match(c.Purl, c.Ecosystem, append(append([]string{}, prov.Modules...), prov.Paths...)); skip {
			if pin != nil {
				pin.Scope[c.Purl] = shipped.Decision{Reason: "notices.exclude: " + pattern}
			}
			continue
		}
		ids = append(ids, c.ID)
		in.Components = append(in.Components, notices.Component{Purl: c.Purl, Name: c.Name, Version: c.Version, Ecosystem: c.Ecosystem})
	}
	return in, ids, nil
}

// handleGetRepoNotices renders the third-party notices of a snapshot from
// stored evidence, through the path the CLI uses (ADR-051, ADR-064).
//
// @Summary      Third-party notices of a snapshot
// @Description  Renders the notices of the shipped components from stored licence evidence. Incomplete documents return 409 with blocking reasons unless draft=true requests a labeled preview.
// @Tags         dependencies
// @Produce      plain
// @Param        provider  path   string  true   "Forge provider"
// @Param        slug      path   string  true   "Organization slug"
// @Param        repoSlug  path   string  true   "Repository slug"
// @Param        snapshot  query  string  false  "Snapshot ID (default: latest on the ref)"
// @Param        ref       query  string  false  "Ref name (default: default branch)"
// @Param        format    query  string  false  "markdown (default) or text"
// @Param        draft     query  bool    false  "Allow a labeled preview with gaps"
// @Success      200  {string}  string
// @Failure      404  {object}  api.Response
// @Failure      409  {object}  api.Response{data=server.noticesBlockedResponse}
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/notices [get]
func (s *Server) handleGetRepoNotices(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	org, repo, ok := s.loadAuthorizedRepo(r, w)
	if !ok {
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	contentType := "text/markdown; charset=utf-8"
	switch format {
	case "", "md", notices.FormatMarkdown:
		format = notices.FormatMarkdown
	case "txt", notices.FormatText:
		format, contentType = notices.FormatText, "text/plain; charset=utf-8"
	default:
		api.JSONError(w, http.StatusBadRequest, "unknown notices format (markdown, text)")
		return
	}
	draft := false
	if raw := strings.TrimSpace(r.URL.Query().Get("draft")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			api.JSONError(w, http.StatusBadRequest, "invalid draft value")
			return
		}
		draft = parsed
	}
	snapshot, ok := s.resolveSnapshotForRequestWithFallback(r, w, repo, s.queries.GetLatestSnapshotWithComponentsByRef)
	if !ok {
		return
	}
	if snapshot == nil {
		api.JSONError(w, http.StatusNotFound, "no dependency inventory for this ref")
		return
	}
	in, err := s.noticesInput(r.Context(), org, repo, snapshot.ID)
	if errors.Is(err, sql.ErrNoRows) {
		api.JSONError(w, http.StatusNotFound, "no dependency inventory for this snapshot")
		return
	}
	if err != nil {
		s.log.Error().Err(err).Str("snapshot_id", snapshot.ID.String()).Msg("assemble notices input")
		api.JSONError(w, http.StatusInternalServerError, "failed to load notices evidence")
		return
	}
	classifier, err := noticesClassifier()
	if err != nil {
		s.log.Error().Err(err).Msg("load licence classifier")
		api.JSONError(w, http.StatusInternalServerError, "failed to load the licence classifier")
		return
	}
	in.Draft = draft
	out, err := notices.BuildContext(r.Context(), in, classifier, format)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to render notices")
		return
	}
	if !draft && len(out.Blocking) > 0 {
		api.JSON(w, http.StatusConflict, noticesBlockedResponse{Blocking: out.Blocking})
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Hibou-Notices-Gaps", strconv.Itoa(out.Document.GapCount()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(out.Rendered))
}

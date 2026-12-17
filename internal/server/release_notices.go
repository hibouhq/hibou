package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/shipped"
	"github.com/hibouhq/hibou/internal/store"
)

type noticeList struct {
	Name     string
	Patterns []string
}

// Keep the evaluation time outside the input digest. Identical reads of
// the same evidence should have the same fingerprint.
type noticePin struct {
	previous                    int64
	ReleaseID                   uuid.UUID
	SnapshotID                  uuid.UUID
	ProductID                   string
	Profile                     string
	FileClassifiers             map[string][]string
	at                          time.Time
	InventoryID                 int64
	Commit                      string
	Version                     string
	Classifier                  string
	Input                       notices.Input
	Scope                       map[string]shipped.Decision
	Sources                     []json.RawMessage
	Lists                       []noticeList
	Exclusions, Shipped, Covers []string
	TrustedScopes               map[string]bool
	UploadedSBOM                bool
}

type evaluateNoticesRequest struct {
	SnapshotID uuid.UUID `json:"snapshot_id"`
	Previous   *int64    `json:"previous_revision"`
	Reason     string    `json:"reason"`
}

// @Summary Review release notice history
// @Tags releases
// @Produce json
// @Param provider path string true "Forge provider"
// @Param slug path string true "Organization slug"
// @Param repoSlug path string true "Repository slug"
// @Param releaseID path string true "Release ID"
// @Param revision query int false "Exact revision including evidence and outcome"
// @Param before query int false "Summaries before revision, newest first, limit 50"
// @Success 200 {object} api.Response{data=[]store.ReleaseNoticeRevision}
// @Security BearerAuth
// @Router /orgs/{provider}/{slug}/repos/{repoSlug}/releases/{releaseID}/notice-evaluations [get]
func (s *Server) handleReleaseNotices(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	org, repo, ok := s.loadAuthorizedRepo(r, w)
	if !ok || !s.requireReleaseManager(r, w, org.ID) {
		return
	}
	user := UserFromContext(r.Context())
	if user == nil {
		api.JSONError(w, 403, "user session required")
		return
	}
	rel, ok := s.loadReleaseByParam(w, r, repo)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		s.evaluateReleaseNotices(w, r, org, repo, rel, user)
		return
	}
	query := r.URL.Query()
	var revision int64
	before := int64(math.MaxInt64)
	for key, dst := range map[string]*int64{"revision": &revision, "before": &before} {
		if !query.Has(key) {
			continue
		}
		n, err := strconv.ParseInt(query.Get(key), 10, 64)
		if err != nil || n < 1 || len(query[key]) != 1 || len(query) > 1 {
			api.JSONError(w, 400, "specify one positive revision or before cursor")
			return
		}
		*dst = n
	}
	rows, err := s.queries.ReleaseNoticeHistory(r.Context(), rel.ID, revision, before)
	if err != nil {
		api.JSONError(w, 500, "failed to read release history")
		return
	}
	if revision > 0 && len(rows) == 0 {
		api.JSONError(w, 404, "revision not found")
		return
	}
	api.JSON(w, 200, rows)
}

// @Summary Record a strict release notice evaluation
// @Tags releases
// @Accept json
// @Produce json
// @Param provider path string true "Forge provider"
// @Param slug path string true "Organization slug"
// @Param repoSlug path string true "Repository slug"
// @Param releaseID path string true "Release ID"
// @Param request body evaluateNoticesRequest true "Expected snapshot, previous revision (zero initially) and reason"
// @Success 201 {object} api.Response{data=store.ReleaseNoticeRevision}
// @Failure 409 {object} api.Response
// @Security BearerAuth
// @Router /orgs/{provider}/{slug}/repos/{repoSlug}/releases/{releaseID}/notice-evaluations [post]
func (s *Server) evaluateReleaseNotices(w http.ResponseWriter, r *http.Request, org *store.Organization, repo *store.Repository, rel *store.Release, user *store.User) {
	var req evaluateNoticesRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || req.Previous == nil || *req.Previous < 0 || *req.Previous >= math.MaxInt64-1 || req.SnapshotID == uuid.Nil || strings.TrimSpace(req.Reason) == "" || len(req.Reason) > 500 || strings.ContainsRune(req.Reason, 0) {
		api.JSONError(w, 400, "expected snapshot_id, previous_revision and reason (1–500 bytes)")
		return
	}
	if rel.SnapshotID == nil || *rel.SnapshotID != req.SnapshotID || rel.PendingSnapshotID != nil || rel.DivergedAt != nil {
		api.JSONError(w, 409, "release must have the requested snapshot and no unresolved divergence")
		return
	}
	v := store.ReleaseNoticeRevision{ReleaseID: rel.ID, Revision: *req.Previous + 1, SnapshotID: req.SnapshotID, Reason: strings.TrimSpace(req.Reason), ActorID: user.ID}
	err := s.pinNoticeEvaluation(r, org, repo, rel.Version, rel.ProductID, user.DisplayName, &v)
	switch {
	case errors.Is(err, errNoticeProductNotFound):
		api.JSONError(w, http.StatusConflict, "release product stream is missing from repository configuration")
	case errors.Is(err, store.ErrNoticeConflict), errors.Is(err, sql.ErrNoRows):
		api.JSONError(w, 409, "check release inventory and previous revision")
	case err != nil:
		s.log.Error().Err(err).Str("release_id", rel.ID.String()).Msg("record release notices")
		api.JSONError(w, 500, "failed to record release evaluation")
	default:
		v.Payload = nil
		api.JSON(w, 201, v)
	}
}

func (s *Server) pinNoticeEvaluation(r *http.Request, org *store.Organization, repo *store.Repository, version, productID, actor string, v *store.ReleaseNoticeRevision) error {
	ctx := r.Context()
	pin := noticePin{previous: v.Revision - 1, ReleaseID: v.ReleaseID, SnapshotID: v.SnapshotID, ProductID: productID, Version: version, Scope: map[string]shipped.Decision{}}
	in, err := s.readNoticeInput(ctx, org, repo, v.SnapshotID, productID, &pin)
	if err != nil {
		return err
	}
	classifier, err := noticesClassifier()
	if err != nil {
		return err
	}
	slices.SortFunc(in.Components, func(a, b notices.Component) int { return strings.Compare(a.Purl, b.Purl) })
	pin.Input = in
	// File.ClassifiedBy is intentionally omitted from untrusted JSON inputs.
	// Preserve classifier provenance alongside the ordered files for review.
	pin.FileClassifiers = make(map[string][]string)
	for purl, e := range in.Evidence {
		for _, file := range e.Files {
			pin.FileClassifiers[purl] = append(pin.FileClassifiers[purl], file.ClassifiedBy)
		}
	}
	pin.Classifier = classifier.Version()
	v.EvaluatedAt = pin.at
	raw, err := json.Marshal(pin)
	if err != nil {
		return err
	}
	v.InputSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	out, err := notices.BuildContext(ctx, in, classifier, notices.FormatMarkdown)
	if err != nil {
		return err
	}
	v.Blocked = len(out.Blocking) > 0
	v.Payload, err = json.Marshal(struct {
		Inputs   json.RawMessage `json:"inputs"`
		Blocking []string        `json:"blocking,omitempty"`
		Markdown string          `json:"markdown,omitempty"`
	}{raw, out.Blocking, out.Rendered})
	if err != nil {
		return err
	}
	return s.queries.AppendReleaseNotice(ctx, org.ID, repo.ID, pin.InventoryID, actor, *v)
}

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/provenance"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/shipped"
	"github.com/hibouhq/hibou/internal/store"
)

var noticesClassifier = sync.OnceValues(notices.NewClassifier)

var (
	errNoticeProductNotFound  = errors.New("product not found")
	errNoticeProductAmbiguous = errors.New("multiple products configured; specify product")
)

// noticesBlockedResponse is the body of a refused download.
type noticesBlockedResponse struct {
	// Blocking holds the same lines `hibou deps notices` reports for
	// the same evidence.
	Blocking       []string                `json:"blocking"`
	Contaminations []notices.Contamination `json:"contaminations,omitempty"`
	Profile        string                  `json:"profile,omitempty"`
	ProductID      string                  `json:"product_id,omitempty"`
}

// noticesInput assembles what a snapshot's notices depend on from what the
// server already holds: the shipped components, their snapshot-local
// declarations, the licence texts recovered from verified archives and the
// repository's overrides. It makes no network request (ADR-064 §1).
//
// `notices.include` names files of the repository; the server does not hold
// them, so they are appended by the CLI only.
func (s *Server) noticesInput(ctx context.Context, org *store.Organization, repo *store.Repository, snapshotID uuid.UUID, productID string) (notices.Input, error) {
	return s.readNoticeInput(ctx, org, repo, snapshotID, productID, nil)
}

func (s *Server) readNoticeInput(ctx context.Context, org *store.Organization, repo *store.Repository, snapshotID uuid.UUID, productID string, pin *noticePin) (notices.Input, error) {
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
	var orgPolicy *license.Policy
	if orgSpec, err := q.GetOrgLicensePolicy(ctx, org.ID); err != nil {
		return notices.Input{}, err
	} else if orgSpec != nil && !orgSpec.Empty() {
		p := orgSpec.Policy()
		orgPolicy = &p
	}
	in, ids, err := s.shippedNoticeInput(ctx, q, org, repo, snapshotID, productID, orgPolicy, pin)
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
func (s *Server) shippedNoticeInput(ctx context.Context, q *store.Queries, org *store.Organization, repo *store.Repository, snapshotID uuid.UUID, productID string, orgPolicy *license.Policy, pin *noticePin) (notices.Input, []uuid.UUID, error) {
	saved, err := readPersistedRepoConfig(ctx, q, repo.ID)
	if err != nil {
		return notices.Input{}, nil, err
	}
	components, labels, err := q.ListNoticeComponents(ctx, org.ID, repo.ID, snapshotID)
	if err != nil {
		return notices.Input{}, nil, err
	}
	cfg := &repoconfig.RepoConfig{
		Distribution: saved.Distribution,
		Products:     saved.Products,
		ProductsSet:  saved.ProductsSet,
		Notices:      saved.Notices,
		Dependencies: saved.Dependencies,
		Licenses:     saved.Licenses,
	}
	product, err := resolveNoticeProduct(cfg, strings.TrimSpace(productID))
	if err != nil {
		return notices.Input{}, nil, err
	}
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
	snap, err := q.GetSnapshotByID(ctx, snapshotID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return notices.Input{}, nil, err
	}
	infraEvidence := computeInfraInventoryEvidence(snap != nil && snap.Status == store.SnapshotStatusComplete, components, labels, policy)
	profileRes, err := license.ResolveProfile(license.ProfileResolutionInput{
		ProductDistribution:    license.DistributionProfile(strings.TrimSpace(product.Distribution)),
		RepoConfigDistribution: license.DistributionProfile(strings.TrimSpace(cfg.Distribution)),
		ProductLicense:         strings.TrimSpace(product.License),
		Inventory:              infraEvidence,
	})
	if err != nil {
		return notices.Input{}, nil, err
	}
	in := notices.Input{
		Evidence: map[string]notices.Evidence{},
		Policy: &notices.PolicyInput{
			ProductID:      product.ID,
			Profile:        profileRes.Profile,
			ProjectLicense: strings.TrimSpace(product.License),
			OrgPolicy:      orgPolicy,
		},
	}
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

	productPolicy := policyForProduct(policy, product, components, labels)
	if pin != nil {
		pin.ProductID = product.ID
		pin.Profile = string(profileRes.Profile)
		pin.Exclusions = excludePatterns
		pin.Shipped = productPolicy.Overrides.Patterns()
		for _, src := range productPolicy.Sources {
			pin.Lists = append(pin.Lists, noticeList{src.Name, src.List.Patterns()})
		}
		pin.TrustedScopes = productPolicy.TrustedScopes
		pin.Covers = productPolicy.Covers
		pin.UploadedSBOM = productPolicy.UploadedSBOM
	}
	var ids []uuid.UUID
	for _, c := range components {
		prov := provenance.FromLabels(labels[c.ID])
		if len(product.Paths) > 0 && !matchesAnyProductPath(product.Paths, prov.Modules, prov.Paths) {
			if pin != nil {
				pin.Scope[c.Purl] = shipped.Decision{Reason: "product.paths: excluded"}
			}
			continue
		}
		scopedProv := scopeProvenanceToProduct(prov, product.Paths)
		decision := productPolicy.Decide(shippedCandidate(c.Purl, c.Ecosystem, scopedProv))
		if pin != nil {
			pin.Scope[c.Purl] = decision
		}
		if !decision.Shipped {
			continue
		}
		if pattern, skip := excluded.Match(c.Purl, c.Ecosystem, append(append([]string{}, scopedProv.Modules...), scopedProv.Paths...)); skip {
			if pin != nil {
				pin.Scope[c.Purl] = shipped.Decision{Reason: "notices.exclude: " + pattern}
			}
			continue
		}
		ids = append(ids, c.ID)
		var mod string
		if len(scopedProv.Modules) > 0 {
			mod = scopedProv.Modules[0]
		}
		in.Components = append(in.Components, notices.Component{
			Purl:          c.Purl,
			Name:          c.Name,
			Version:       c.Version,
			Ecosystem:     c.Ecosystem,
			Module:        mod,
			BrowserBundle: isBrowserNPMModule(c.Ecosystem, scopedProv.Modules, scopedProv.Paths),
		})
	}
	return in, ids, nil
}

func resolveNoticeProduct(cfg *repoconfig.RepoConfig, productID string) (*repoconfig.ProductConfig, error) {
	if productID != "" {
		if cfg != nil && cfg.ProductsSet && len(cfg.Products) > 0 {
			if p, ok := cfg.ProductByID(productID); ok {
				return p, nil
			}
			return nil, errNoticeProductNotFound
		}
		if productID == repoconfig.DefaultProductID {
			return &repoconfig.ProductConfig{ID: repoconfig.DefaultProductID}, nil
		}
		return nil, errNoticeProductNotFound
	}
	if cfg != nil && cfg.ProductsSet && len(cfg.Products) == 1 {
		return &cfg.Products[0], nil
	}
	if cfg != nil && cfg.ProductsSet && len(cfg.Products) > 1 {
		return nil, errNoticeProductAmbiguous
	}
	return &repoconfig.ProductConfig{ID: repoconfig.DefaultProductID}, nil
}

func policyForProduct(base *shipped.Policy, product *repoconfig.ProductConfig, components []store.NoticeComponent, labels map[uuid.UUID]json.RawMessage) *shipped.Policy {
	if base == nil || product == nil || (len(product.SBOMCovers) == 0 && len(product.Paths) == 0) {
		return base
	}
	copied := *base
	if len(product.SBOMCovers) > 0 {
		copied.Covers = product.SBOMCovers
	}
	if len(product.Paths) > 0 && copied.UploadedSBOM {
		copied.UploadedSBOM = hasUploadedSBOMForProduct(components, labels, product.Paths, copied.ExtractorSource)
	}
	return &copied
}

func hasUploadedSBOMForProduct(components []store.NoticeComponent, labels map[uuid.UUID]json.RawMessage, productPaths []string, extractorSource string) bool {
	for _, c := range components {
		prov := provenance.FromLabels(labels[c.ID])
		if !matchesAnyProductPath(productPaths, prov.Modules, prov.Paths) {
			continue
		}
		for _, source := range prov.InventorySources {
			if source != extractorSource {
				return true
			}
		}
	}
	return false
}

func scopeProvenanceToProduct(prov provenance.Provenance, productPaths []string) provenance.Provenance {
	if len(productPaths) == 0 {
		return prov
	}
	scoped := prov
	scoped.Modules = filterProductPaths(prov.Modules, productPaths)
	scoped.Paths = filterProductPaths(prov.Paths, productPaths)
	return scoped
}

func filterProductPaths(values, productPaths []string) []string {
	if len(values) == 0 {
		return nil
	}
	var kept []string
	for _, value := range values {
		if repoconfig.MatchProductPath(productPaths, value) {
			kept = append(kept, value)
		}
	}
	return kept
}

func matchesAnyProductPath(patterns, modules, paths []string) bool {
	for _, m := range modules {
		if repoconfig.MatchProductPath(patterns, m) {
			return true
		}
	}
	for _, p := range paths {
		if repoconfig.MatchProductPath(patterns, p) {
			return true
		}
	}
	return false
}

func isBrowserNPMModule(ecosystem string, modules, paths []string) bool {
	if !strings.EqualFold(strings.TrimSpace(ecosystem), "npm") {
		return false
	}
	for _, candidate := range append(append([]string(nil), modules...), paths...) {
		lower := strings.ToLower(strings.TrimSpace(candidate))
		for _, hint := range []string{"site", "web", "frontend", "ui", "client", "browser", "app"} {
			if lower == hint || strings.HasPrefix(lower, hint+"/") || strings.Contains(lower, "/"+hint+"/") || strings.HasSuffix(lower, "/"+hint) {
				return true
			}
		}
	}
	return false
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
// @Param        product   query  string  false  "Product stream ID"
// @Param        format    query  string  false  "markdown (default) or text"
// @Param        draft     query  bool    false  "Allow a labeled preview with gaps"
// @Success      200  {string}  string
// @Failure      400  {object}  api.Response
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
	productID := strings.TrimSpace(r.URL.Query().Get("product"))
	in, err := s.noticesInput(r.Context(), org, repo, snapshot.ID, productID)
	if errors.Is(err, errNoticeProductAmbiguous) {
		api.JSONError(w, http.StatusBadRequest, "multiple products configured; specify ?product=<id>")
		return
	}
	if errors.Is(err, errNoticeProductNotFound) {
		api.JSONError(w, http.StatusNotFound, "product not found in repository configuration")
		return
	}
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
	var resolvedProfile, resolvedProduct string
	if in.Policy != nil {
		resolvedProfile = string(in.Policy.Profile)
		resolvedProduct = in.Policy.ProductID
		w.Header().Set("X-Hibou-Notices-Profile", resolvedProfile)
	}
	if len(out.Contaminations) > 0 {
		api.JSON(w, http.StatusConflict, noticesBlockedResponse{
			Blocking:       out.Blocking,
			Contaminations: out.Contaminations,
			Profile:        resolvedProfile,
			ProductID:      resolvedProduct,
		})
		return
	}
	if !draft && len(out.Blocking) > 0 {
		api.JSON(w, http.StatusConflict, noticesBlockedResponse{
			Blocking:  out.Blocking,
			Profile:   resolvedProfile,
			ProductID: resolvedProduct,
		})
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Hibou-Notices-Gaps", strconv.Itoa(out.Document.GapCount()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(out.Rendered))
}

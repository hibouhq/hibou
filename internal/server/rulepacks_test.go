package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	internalauth "github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/rulepackstore"
	"github.com/hibouhq/hibou/internal/sarif"
	"github.com/hibouhq/hibou/internal/store"
)

func newRulepackReq(method, path string, body []byte, user *store.User, params map[string]string) *http.Request {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	ctx := internalauth.WithUser(req.Context(), user)
	rctx := chi.NewRouteContext()
	for k, v := range params {
		rctx.URLParams.Add(k, v)
	}
	return req.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rctx))
}

func TestRulepackHTTPHandlers_EndToEnd(t *testing.T) {
	srv, org, admin, viewer := newDiscoveryTestServer(t)
	baseParams := map[string]string{"provider": org.Provider, "slug": org.Slug}

	rt := []byte("FRPK-http-test-v1")
	rtSum := sha256.Sum256(rt)
	rtHex := hex.EncodeToString(rtSum[:])

	pubBody, _ := json.Marshal(publishRulepackReleaseRequest{
		Namespace:      "acme",
		Name:           "sec",
		Version:        "1.0.0",
		ManifestDigest: "m-http-1",
		RuntimeBase64:  base64.StdEncoding.EncodeToString(rt),
	})

	// Viewer cannot publish.
	wViewer := httptest.NewRecorder()
	srv.handlePublishRulepackRelease(wViewer, newRulepackReq(http.MethodPost, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/releases", pubBody, viewer, baseParams))
	if wViewer.Code != http.StatusForbidden {
		t.Fatalf("viewer publish status = %d, want 403", wViewer.Code)
	}

	// Admin publishes successfully.
	wPub := httptest.NewRecorder()
	srv.handlePublishRulepackRelease(wPub, newRulepackReq(http.MethodPost, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/releases", pubBody, admin, baseParams))
	if wPub.Code != http.StatusCreated {
		t.Fatalf("admin publish status = %d body=%s", wPub.Code, wPub.Body.String())
	}

	// Viewer can read blob.
	getParams := map[string]string{"provider": org.Provider, "slug": org.Slug, "digest": rtHex}
	wGet := httptest.NewRecorder()
	srv.handleGetRulepackBlob(wGet, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/blobs/"+rtHex, nil, viewer, getParams))
	if wGet.Code != http.StatusOK || !bytes.Equal(wGet.Body.Bytes(), rt) {
		t.Fatalf("get blob status=%d body=%q", wGet.Code, wGet.Body.String())
	}

	// Activate fails before verification, succeeds after verification.
	stackParams := map[string]string{"provider": org.Provider, "slug": org.Slug, "stackID": "default"}
	actBody, _ := json.Marshal(activateRulepackStackRequest{
		ExpectedRevision: 0,
		CandidateDigest:  "m-http-1",
		EngineDigest:     "eng-1",
		SuiteDigest:      "suite-1",
		PolicyRevision:   1,
		RuleIDs:          []string{"acme/R1"},
	})
	wUnver := httptest.NewRecorder()
	srv.handleActivateRulepackStack(wUnver, newRulepackReq(http.MethodPost, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/stacks/default/activate", actBody, admin, stackParams))
	if wUnver.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unverified activate status = %d, want 422", wUnver.Code)
	}

	rpStore := srv.rulepackStore()
	if _, err := rpStore.RecordVerification(t.Context(), rulepackstore.VerificationRecord{
		Key: rulepackstore.VerificationKey{
			OrgID: org.ID.String(), ManifestDigest: "m-http-1", EngineDigest: "eng-1", SuiteDigest: "suite-1", PolicyRevision: 1,
		},
		Status: rulepackstore.StatusPassed,
	}); err != nil {
		t.Fatalf("RecordVerification: %v", err)
	}
	wAct := httptest.NewRecorder()
	srv.handleActivateRulepackStack(wAct, newRulepackReq(http.MethodPost, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/stacks/default/activate", actBody, admin, stackParams))
	if wAct.Code != http.StatusOK {
		t.Fatalf("verified activate status = %d body=%s", wAct.Code, wAct.Body.String())
	}

	// Cutover evaluation endpoint fails closed on unsupported construct.
	cutBody, _ := json.Marshal(evaluateCutoverRequest{
		Manifest: rulepackstore.TaskSupportManifest{
			Version: "1",
			Entries: []rulepackstore.TaskSupportEntry{{Family: "terraform", Construct: "dyn", Status: rulepackstore.SupportUnsupported}},
		},
		Family:        "terraform",
		LegacyScanner: "checkov",
		HealthOK:      true,
		GateParityOK:  true,
	})
	wCut := httptest.NewRecorder()
	srv.handleEvaluateRulepackCutover(wCut, newRulepackReq(http.MethodPost, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/cutover/evaluate", cutBody, viewer, baseParams))
	if wCut.Code != http.StatusOK {
		t.Fatalf("cutover status = %d body=%s", wCut.Code, wCut.Body.String())
	}
	var env struct {
		Data rulepackstore.CutoverDecision `json:"data"`
	}
	if err := json.Unmarshal(wCut.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal cutover: %v", err)
	}
	dec := env.Data
	if dec.ActiveScanner != "checkov" || !dec.RetainedFallback {
		t.Fatalf("unexpected cutover decision: %+v", dec)
	}

	// Server scan coordinator skips CI-owned revisions.
	coord := srv.scanCoordinator()
	key := rulepackstore.ScanDispatchKey{RepoID: "repo-http", CommitSHA: "abc123", PolicyRevision: 1, StackDigest: "default"}
	if run, _, err := coord.RegisterOrCheck(t.Context(), key, "ci"); err != nil || !run {
		t.Fatalf("ci register failed: run=%v err=%v", run, err)
	}
	shouldRun, err := srv.shouldRunServerFouineScan(t.Context(), "repo-http", "abc123", 1, "default")
	if err != nil || shouldRun {
		t.Fatalf("server should skip CI-owned scan, got (%v, %v)", shouldRun, err)
	}

	// List releases & stacks.
	wRels := httptest.NewRecorder()
	srv.handleListRulepackReleases(wRels, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/releases", nil, viewer, baseParams))
	if wRels.Code != http.StatusOK || !bytes.Contains(wRels.Body.Bytes(), []byte("m-http-1")) {
		t.Fatalf("list releases = %d body=%s", wRels.Code, wRels.Body.String())
	}
	wStacks := httptest.NewRecorder()
	srv.handleListRulepackStacks(wStacks, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/stacks", nil, viewer, baseParams))
	if wStacks.Code != http.StatusOK || !bytes.Contains(wStacks.Body.Bytes(), []byte("default")) {
		t.Fatalf("list stacks = %d body=%s", wStacks.Code, wStacks.Body.String())
	}

	// Tenant engine/stack routing stages active tenant .rpack blob into isolated slot.
	slot := t.TempDir()
	fakeRepo := &store.Repository{OrgID: org.ID}
	execPlan, releaseHolds, err := srv.resolveTenantFouineExecution(t.Context(), fakeRepo, store.RefTypeBranch, "main", "main", slot)
	if err != nil {
		t.Fatalf("resolveTenantFouineExecution: %v", err)
	}
	defer releaseHolds()
	if execPlan.RulePackPath == "" || execPlan.StackDigest == "default" {
		t.Fatalf("expected active tenant stack routing, got %+v", execPlan)
	}
	staged, err := os.ReadFile(execPlan.RulePackPath)
	if err != nil || !bytes.Equal(staged, rt) {
		t.Fatalf("staged tenant rpack mismatch: err=%v len=%d", err, len(staged))
	}

	// Trust policy RBAC, persistence, CLI JSON export, and unsigned publish refusal.
	pubKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tpBody, _ := json.Marshal(trustPolicyPayload{
		AllowedRegistries: []string{"ghcr.io"},
		NamespaceOwners:   map[string]string{"acme": "acme-pub"},
		TrustedKeysHex:    map[string]string{"k-http": hex.EncodeToString(pubKey)},
		MinSnapshotEpoch:  1,
	})
	wTPViewer := httptest.NewRecorder()
	srv.handlePutRulepackTrustPolicy(wTPViewer, newRulepackReq(http.MethodPut, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/trust-policy", tpBody, viewer, baseParams))
	if wTPViewer.Code != http.StatusForbidden {
		t.Fatalf("viewer put trust policy = %d, want 403", wTPViewer.Code)
	}
	wTPAdmin := httptest.NewRecorder()
	srv.handlePutRulepackTrustPolicy(wTPAdmin, newRulepackReq(http.MethodPut, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/trust-policy", tpBody, admin, baseParams))
	if wTPAdmin.Code != http.StatusOK {
		t.Fatalf("admin put trust policy = %d body=%s", wTPAdmin.Code, wTPAdmin.Body.String())
	}
	wTPGet := httptest.NewRecorder()
	srv.handleGetRulepackTrustPolicy(wTPGet, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/trust-policy", nil, viewer, baseParams))
	if wTPGet.Code != http.StatusOK || !bytes.Contains(wTPGet.Body.Bytes(), []byte(`"allowedRegistries"`)) {
		t.Fatalf("get trust policy = %d body=%s", wTPGet.Code, wTPGet.Body.String())
	}
	wUnsigned := httptest.NewRecorder()
	srv.handlePublishRulepackRelease(wUnsigned, newRulepackReq(http.MethodPost, "/api/v1/orgs/github/"+org.Slug+"/rulepacks/releases", pubBody, admin, baseParams))
	if wUnsigned.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsigned publish with active trust policy = %d, want 422 body=%s", wUnsigned.Code, wUnsigned.Body.String())
	}

	// Category backfill RBAC and snapshot facets.
	catStore := srv.categoryHistoryStore()
	if err := catStore.RecordOccurrence(t.Context(), org.ID.String(), sarif.CategoryOccurrence{
		RepoID: "repo-cat", FindingType: "sast", Fingerprint: "fp-http-cat", SnapshotID: "snap-1",
		Category: sarif.CategoryUnclassified, MappingRevision: 1, RuleID: "acme/C1", Producer: "fouine", PackDigest: "p-1", ProducerVerified: true,
	}); err != nil {
		t.Fatalf("RecordOccurrence: %v", err)
	}
	bfBody, _ := json.Marshal(map[string]any{
		"limit": 100,
		"mappings": []map[string]any{
			{"producer": "fouine", "pack_digest": "p-1", "rule_id": "acme/C1", "category": "reliability", "tags": []string{"stability"}, "revision": 3},
		},
	})
	wBFViewer := httptest.NewRecorder()
	srv.handleBackfillFindingCategories(wBFViewer, newRulepackReq(http.MethodPost, "/api/v1/orgs/github/"+org.Slug+"/categories/backfill", bfBody, viewer, baseParams))
	if wBFViewer.Code != http.StatusForbidden {
		t.Fatalf("viewer backfill = %d, want 403", wBFViewer.Code)
	}
	wBFAdmin := httptest.NewRecorder()
	srv.handleBackfillFindingCategories(wBFAdmin, newRulepackReq(http.MethodPost, "/api/v1/orgs/github/"+org.Slug+"/categories/backfill", bfBody, admin, baseParams))
	if wBFAdmin.Code != http.StatusOK || !bytes.Contains(wBFAdmin.Body.Bytes(), []byte(`"processed":1`)) {
		t.Fatalf("admin backfill = %d body=%s", wBFAdmin.Code, wBFAdmin.Body.String())
	}
	wFacets := httptest.NewRecorder()
	srv.handleGetCategoryFacets(wFacets, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/categories/facets?repo_id=repo-cat&snapshot_id=snap-1", nil, viewer, baseParams))
	if wFacets.Code != http.StatusOK || !bytes.Contains(wFacets.Body.Bytes(), []byte(`"reliability":1`)) {
		t.Fatalf("facets = %d body=%s", wFacets.Code, wFacets.Body.String())
	}
}

func TestFindingCategories_FilterFacetsTagsAndRollback(t *testing.T) {
	srv, org, admin, viewer := newDiscoveryTestServer(t)
	ctx := t.Context()
	slug := uniqueName(t, "cat-inbox")
	repo := createRepository(t, srv, org, repoSeed{name: slug, slug: slug, provider: "github", providerID: "acme/" + slug, defaultBranch: "main"})

	var refID, snapID uuid.UUID
	if err := srv.db.QueryRowContext(ctx, `INSERT INTO refs (repo_id, name, ref_type) VALUES ($1, 'main', 'branch') RETURNING id`, repo.ID).Scan(&refID); err != nil {
		t.Fatalf("insert ref: %v", err)
	}
	if err := srv.db.QueryRowContext(ctx, `INSERT INTO snapshots (ref_id, commit_sha, status) VALUES ($1, 'deadbeef', 'complete') RETURNING id`, refID).Scan(&snapID); err != nil {
		t.Fatalf("insert snapshot: %v", err)
	}
	insertFinding := func(fType, fp, sev, title string) {
		var fid uuid.UUID
		if err := srv.db.QueryRowContext(ctx, `
			INSERT INTO findings (org_id, repo_id, type, fingerprint, title, severity, status)
			VALUES ($1, $2, $3, $4, $5, $6, 'detected') RETURNING id
		`, org.ID, repo.ID, fType, fp, title, sev).Scan(&fid); err != nil {
			t.Fatalf("insert finding %s: %v", fp, err)
		}
		if _, err := srv.db.ExecContext(ctx, `
			INSERT INTO snapshot_findings (snapshot_id, finding_id, severity, scan_status)
			VALUES ($1, $2, $3, 'detected')
		`, snapID, fid, sev); err != nil {
			t.Fatalf("insert snapshot_finding %s: %v", fp, err)
		}
	}

	insertFinding("dependency", "fp-dep-1", "critical", "CVE-2026-0001")
	insertFinding("secret", "fp-sec-1", "high", "Leaked token")
	insertFinding("sast", "fp-rel-1", "high", "Missing HEALTHCHECK")
	insertFinding("sast", "fp-unm-1", "medium", "Unmapped rule")

	catStore := srv.categoryHistoryStore()
	if err := catStore.RecordOccurrence(ctx, org.ID.String(), sarif.CategoryOccurrence{
		RepoID: repo.ID.String(), FindingType: "sast", Fingerprint: "fp-rel-1", SnapshotID: snapID.String(),
		Category: sarif.CategoryReliability, Tags: []string{"performance"}, MappingRevision: 1, EvaluatedAtRevision: 1,
		RuleID: "H-DOCKER-HC", Producer: "fouine", PackDigest: "p-cat", ProducerVerified: true,
	}); err != nil {
		t.Fatalf("RecordOccurrence: %v", err)
	}

	repoParams := map[string]string{"provider": org.Provider, "slug": org.Slug, "repoSlug": repo.Slug}
	baseParams := map[string]string{"provider": org.Provider, "slug": org.Slug}

	// 1. Invalid category filter must return 400 (ADR-072).
	wBad := httptest.NewRecorder()
	srv.handleGetRefFindings(wBad, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/repos/"+repo.Slug+"/vulnerabilities?snapshot="+snapID.String()+"&category=bogus", nil, viewer, repoParams))
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid category status = %d, want 400 body=%s", wBad.Code, wBad.Body.String())
	}

	// 2. Facets sum to All (4) even with secondary tag `performance` on reliability finding.
	wFacets := httptest.NewRecorder()
	srv.handleGetRefFindingFacets(wFacets, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/repos/"+repo.Slug+"/vulnerabilities/facets?snapshot="+snapID.String(), nil, viewer, repoParams))
	if wFacets.Code != http.StatusOK {
		t.Fatalf("facets status = %d body=%s", wFacets.Code, wFacets.Body.String())
	}
	var facetResp struct {
		Data store.VulnerabilityFacets `json:"data"`
	}
	if err := json.Unmarshal(wFacets.Body.Bytes(), &facetResp); err != nil {
		t.Fatalf("decode facets: %v", err)
	}
	if facetResp.Data.Category["security"] != 2 || facetResp.Data.Category["reliability"] != 1 || facetResp.Data.Category["other"] != 1 || facetResp.Data.Category["performance"] != 0 {
		t.Fatalf("unexpected category facets: %+v", facetResp.Data.Category)
	}
	sum := 0
	for _, n := range facetResp.Data.Category {
		sum += n
	}
	if sum != 4 {
		t.Fatalf("category facet sum = %d, want 4", sum)
	}

	// 3. Repeated ?category=security&category=reliability ORs categories and ANDs severity=high.
	wList := httptest.NewRecorder()
	srv.handleGetRefFindings(wList, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/repos/"+repo.Slug+"/vulnerabilities?snapshot="+snapID.String()+"&category=security&category=reliability&severity=high", nil, viewer, repoParams))
	if wList.Code != http.StatusOK {
		t.Fatalf("filtered list status = %d body=%s", wList.Code, wList.Body.String())
	}
	var listResp struct {
		Data []store.Vulnerability `json:"data"`
	}
	if err := json.Unmarshal(wList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listResp.Data) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(listResp.Data), listResp.Data)
	}

	// 4. q=tag:performance matches the reliability finding without moving it to performance category.
	wTag := httptest.NewRecorder()
	srv.handleGetRefFindings(wTag, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/repos/"+repo.Slug+"/vulnerabilities?snapshot="+snapID.String()+"&q=tag:performance", nil, viewer, repoParams))
	if wTag.Code != http.StatusOK {
		t.Fatalf("tag query status = %d body=%s", wTag.Code, wTag.Body.String())
	}
	var tagResp struct {
		Data []store.Vulnerability `json:"data"`
	}
	if err := json.Unmarshal(wTag.Body.Bytes(), &tagResp); err != nil {
		t.Fatalf("decode tag list: %v", err)
	}
	if len(tagResp.Data) != 1 || tagResp.Data[0].Fingerprint != "fp-rel-1" || tagResp.Data[0].Category != "reliability" {
		t.Fatalf("unexpected tag query result: %+v", tagResp.Data)
	}

	// 5. Live rollback hides category facet & row category while preserving stored classifications & shadow parity.
	wRBViewer := httptest.NewRecorder()
	srv.handlePutCategoryRollout(wRBViewer, newRulepackReq(http.MethodPut, "/api/v1/orgs/github/"+org.Slug+"/categories/rollout", []byte(`{"category_facet_enabled":false}`), viewer, baseParams))
	if wRBViewer.Code != http.StatusForbidden {
		t.Fatalf("viewer rollback toggle = %d, want 403", wRBViewer.Code)
	}
	wRBAdmin := httptest.NewRecorder()
	srv.handlePutCategoryRollout(wRBAdmin, newRulepackReq(http.MethodPut, "/api/v1/orgs/github/"+org.Slug+"/categories/rollout", []byte(`{"category_facet_enabled":false}`), admin, baseParams))
	if wRBAdmin.Code != http.StatusOK || !bytes.Contains(wRBAdmin.Body.Bytes(), []byte(`"category_facet_enabled":false`)) {
		t.Fatalf("admin rollback toggle = %d body=%s", wRBAdmin.Code, wRBAdmin.Body.String())
	}
	t.Cleanup(func() { srv.SetCategoryFacetEnabled(true) })

	wFacetsRB := httptest.NewRecorder()
	srv.handleGetRefFindingFacets(wFacetsRB, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/repos/"+repo.Slug+"/vulnerabilities/facets?snapshot="+snapID.String(), nil, viewer, repoParams))
	if wFacetsRB.Code != http.StatusOK || bytes.Contains(wFacetsRB.Body.Bytes(), []byte(`"category"`)) {
		t.Fatalf("rolled-back facets should omit category: status=%d body=%s", wFacetsRB.Code, wFacetsRB.Body.String())
	}
	wListRB := httptest.NewRecorder()
	srv.handleGetRefFindings(wListRB, newRulepackReq(http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/repos/"+repo.Slug+"/vulnerabilities?snapshot="+snapID.String()+"&category=bogus", nil, viewer, repoParams))
	if wListRB.Code != http.StatusOK {
		t.Fatalf("rolled-back list should ignore category query param: status=%d body=%s", wListRB.Code, wListRB.Body.String())
	}
	if occs, err := catStore.SnapshotOccurrences(ctx, org.ID.String(), repo.ID.String(), snapID.String()); err != nil || len(occs) != 1 || occs[0].Category != sarif.CategoryReliability {
		t.Fatalf("rollback must preserve stored occurrences: occs=%+v err=%v", occs, err)
	}
	shadow := sarif.CompareShadowRollout([]string{"fp-dep-1"}, []string{"fp-dep-1"}, 4, 4)
	if !shadow.Consistent {
		t.Fatalf("expected shadow parity ok: %+v", shadow)
	}
}

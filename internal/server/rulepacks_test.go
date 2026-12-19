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

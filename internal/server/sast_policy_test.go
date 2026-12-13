package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/hibouhq/hibou/internal/apitoken"
	internalauth "github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/store"
)

func newSASTPolicyReq(t *testing.T, user *store.User, method, path, provider, orgSlug, repoSlug string, body any) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	ctx := internalauth.WithUser(req.Context(), user)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("provider", provider)
	rctx.URLParams.Add("slug", orgSlug)
	if repoSlug != "" {
		rctx.URLParams.Add("repoSlug", repoSlug)
	}
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	return req.WithContext(ctx)
}

func TestSASTPolicyOrgLockRBACAndAudit(t *testing.T) {
	s, org, admin, viewer, inv := newSCAFixture(t)
	ctx := context.Background()
	_, repo, _, err := s.enableSCA(ctx, org, inv.ProviderKey)
	if err != nil {
		t.Fatalf("enableSCA: %v", err)
	}

	// Non-admin viewer cannot mutate repo SAST policy.
	w := httptest.NewRecorder()
	s.handleRepoSASTPolicy(w, newSASTPolicyReq(t, viewer, http.MethodPut, "/sast-policy", org.Provider, org.Slug, repo.Slug, map[string]any{"sast_mode": "worker"}))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT status = %d, want 403", w.Code)
	}

	// Token lacking CapAdmin:AccessWrite is rejected.
	readScope, ok := apitoken.MembershipScope(admin.ID.String(), apitoken.PresetReadOnly)
	if !ok {
		t.Fatal("expected read-only membership scope")
	}
	readOnlyReq := newSASTPolicyReq(t, admin, http.MethodPut, "/sast-policy", org.Provider, org.Slug, repo.Slug, map[string]any{"sast_mode": "worker"})
	readOnlyReq = readOnlyReq.WithContext(internalauth.WithTokenAuth(readOnlyReq.Context(), &internalauth.TokenAuth{
		Scoped: true,
		Scope:  readScope,
	}))
	w = httptest.NewRecorder()
	s.handleRepoSASTPolicy(w, readOnlyReq)
	if w.Code != http.StatusForbidden {
		t.Fatalf("read-only token PUT status = %d, want 403", w.Code)
	}

	// Admin locks org SAST mode to worker.
	w = httptest.NewRecorder()
	s.handleOrgSASTPolicy(w, newSASTPolicyReq(t, admin, http.MethodPut, "/sast-policy", org.Provider, org.Slug, "", map[string]any{
		"sast_mode_default": "worker",
		"sast_mode_locked":  true,
	}))
	if w.Code != http.StatusOK {
		t.Fatalf("org PUT status = %d body=%s", w.Code, w.Body)
	}

	// Repo cannot downgrade below locked worker floor.
	for _, downgrade := range []string{"auto", "ci", "disabled"} {
		w = httptest.NewRecorder()
		s.handleRepoSASTPolicy(w, newSASTPolicyReq(t, admin, http.MethodPut, "/sast-policy", org.Provider, org.Slug, repo.Slug, map[string]any{"sast_mode": downgrade}))
		if w.Code != http.StatusConflict {
			t.Fatalf("repo downgrade to %q status = %d, want 409", downgrade, w.Code)
		}
	}

	// Unlock org policy and allow repo switch to auto, verifying audit log.
	w = httptest.NewRecorder()
	s.handleOrgSASTPolicy(w, newSASTPolicyReq(t, admin, http.MethodPut, "/sast-policy", org.Provider, org.Slug, "", map[string]any{
		"sast_mode_default": "auto",
		"sast_mode_locked":  false,
	}))
	if w.Code != http.StatusOK {
		t.Fatalf("org unlock status = %d", w.Code)
	}
	w = httptest.NewRecorder()
	s.handleRepoSASTPolicy(w, newSASTPolicyReq(t, admin, http.MethodPut, "/sast-policy", org.Provider, org.Slug, repo.Slug, map[string]any{"sast_mode": "auto"}))
	if w.Code != http.StatusOK {
		t.Fatalf("repo PUT auto status = %d", w.Code)
	}

	var auditCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE org_id = $1 AND action IN ('org.sast_mode.updated', 'repo.sast_mode.updated')`, org.ID).Scan(&auditCount); err != nil || auditCount < 3 {
		t.Fatalf("auditCount = %d (err=%v), want >= 3", auditCount, err)
	}
}

func TestSASTPolicySeparateClassPauseReportingGuardAndFpackWrite(t *testing.T) {
	s, org, admin, _, inv := newSCAFixture(t)
	ctx := context.Background()
	_, repo, _, err := s.enableSCA(ctx, org, inv.ProviderKey)
	if err != nil {
		t.Fatalf("enableSCA: %v", err)
	}
	headSHA := strings.Repeat("a", 40)
	if _, err := s.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &headSHA}); err != nil {
		t.Fatal(err)
	}

	// Record Fouine CI activity ONLY on pull requests: PR worker scans pause,
	// while default-branch worker scans stay active.
	if err := s.queries.RecordFouineCIActivity(ctx, repo.ID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := s.fouineScanAllowed(ctx, repo, sastTriggerDefaultBranch, "main"); err != nil || !ok {
		t.Fatalf("default_branch should remain allowed when only PR CI is active (ok=%v err=%v)", ok, err)
	}

	// Turn reporting on (P1 pr_checks_mode=enabled) and admit PR head so the
	// PR class CI pause (rather than reporting-off) is what gates PR worker scans.
	s.forges[org.Provider] = &scaPRContentForge{scaContentForge: &scaContentForge{
		repository: forge.Repository{Owner: org.Slug, Name: inv.Name, OwnerID: org.ForgeAccountID, ProviderRepoID: *inv.ProviderRepoID, DefaultBranch: "main"},
	}}
	st, err := s.queries.PRCheckState(ctx, repo.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.queries.SetPRCheckMode(ctx, repo.ID, st, "enabled"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	st, _ = s.queries.PRCheckState(ctx, repo.ID)
	if err := s.queries.TransitionPRChecks(ctx, repo.ID, st, &now, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.queries.UpsertRef(ctx, repo.ID, "pull/7", store.RefTypePullRequest, store.UpsertRefOptions{LatestCommitSHA: &headSHA}); err != nil {
		t.Fatal(err)
	}
	st, _ = s.queries.PRCheckState(ctx, repo.ID)
	if _, err := s.queries.AdmitPRHead(ctx, repo.ID, st.Generation, "pull/7", headSHA); err != nil {
		t.Fatal(err)
	}

	if ok, reason, err := s.fouineScanAllowed(ctx, repo, sastTriggerPullRequest, "pull/7"); err != nil || ok {
		t.Fatalf("PR trigger should be paused by active PR Fouine CI: ok=%v reason=%q err=%v", ok, reason, err)
	}

	// Resume worker control restores PR worker scans.
	w := httptest.NewRecorder()
	s.handleResumeRepoSASTWorker(w, newSASTPolicyReq(t, admin, http.MethodPost, "/sast-policy/resume", org.Provider, org.Slug, repo.Slug, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("resume status = %d", w.Code)
	}
	if ok, reason, err := s.fouineScanAllowed(ctx, repo, sastTriggerPullRequest, "pull/7"); err != nil || !ok {
		t.Fatalf("PR trigger should resume after handleResumeRepoSASTWorker: ok=%v reason=%q err=%v", ok, reason, err)
	}

	// fpackWriteAllowed: denied in auto/worker, allowed in ci ONLY for live default-branch head.
	if ok, err := s.fpackWriteAllowed(ctx, repo, "main", headSHA); err != nil || ok {
		t.Fatalf("auto mode must forbid external fpack writes: ok=%v err=%v", ok, err)
	}
	if _, err := s.queries.SetRepoSASTMode(ctx, repo.ID, store.SASTModeCI); err != nil {
		t.Fatal(err)
	}
	// Spoofed ref="refs/heads/main" with a PR commit must be rejected!
	prCommit := strings.Repeat("b", 40)
	if ok, err := s.fpackWriteAllowed(ctx, repo, "refs/heads/main", prCommit); err != nil || ok {
		t.Fatalf("spoofed PR commit on refs/heads/main must be rejected: ok=%v err=%v", ok, err)
	}
	// Live default-branch head commit in ci mode is allowed.
	if ok, err := s.fpackWriteAllowed(ctx, repo, "refs/heads/main", headSHA); err != nil || !ok {
		t.Fatalf("live default-branch head in ci mode must be allowed: ok=%v err=%v", ok, err)
	}
}

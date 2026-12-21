package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/repoinventory"
	"github.com/hibouhq/hibou/internal/store"
)

func TestHandleWebhookReturnsSuccessForUnregisteredEvent(t *testing.T) {
	t.Parallel()

	provider := &discoveryTestForgeProvider{id: "github", webhookPayload: []byte(`{}`), webhookEvent: testWebhookEvent{eventType: "repository"}}
	srv := &Server{forges: map[string]forge.Provider{"github": provider}, log: zerolog.New(io.Discard)}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", http.NoBody)
	req.Header.Set("X-GitHub-Event", "repository")
	req = req.WithContext(withProviderRoute(req, "github").Context())
	recorder := httptest.NewRecorder()

	srv.handleWebhook(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, recorder.Code, recorder.Body.String())
	}
}

func TestHandleWebhookDispatchesRegisteredHandler(t *testing.T) {
	t.Parallel()

	provider := &discoveryTestForgeProvider{id: "github", webhookPayload: []byte(`{}`), webhookEvent: testWebhookEvent{eventType: "repository"}}
	srv := &Server{forges: map[string]forge.Provider{"github": provider}, log: zerolog.New(io.Discard), webhookHandlers: map[string][]forgeEventHandler{}}
	called := false
	srv.registerWebhookHandler("repository", func(_ context.Context, providerID string, event forge.WebhookEvent) error {
		called = providerID == "github" && event.EventType() == "repository"
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", http.NoBody)
	req.Header.Set("X-GitHub-Event", "repository")
	req = req.WithContext(withProviderRoute(req, "github").Context())
	recorder := httptest.NewRecorder()

	srv.handleWebhook(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, recorder.Code, recorder.Body.String())
	}
	if !called {
		t.Fatal("expected registered webhook handler to be called")
	}
}

func TestHandleWebhookReturnsServerErrorWhenRegisteredHandlerFails(t *testing.T) {
	t.Parallel()

	provider := &discoveryTestForgeProvider{id: "github", webhookPayload: []byte(`{}`), webhookEvent: testWebhookEvent{eventType: "repository"}}
	srv := &Server{forges: map[string]forge.Provider{"github": provider}, log: zerolog.New(io.Discard), webhookHandlers: map[string][]forgeEventHandler{}}
	srv.registerWebhookHandler("repository", func(_ context.Context, _ string, _ forge.WebhookEvent) error {
		return errors.New("boom")
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", http.NoBody)
	req.Header.Set("X-GitHub-Event", "repository")
	req = req.WithContext(withProviderRoute(req, "github").Context())
	recorder := httptest.NewRecorder()

	srv.handleWebhook(recorder, req)

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d, got %d: %s", http.StatusInternalServerError, recorder.Code, recorder.Body.String())
	}
}

func TestHandleWebhookTreatsUnsupportedProviderEventAsNoop(t *testing.T) {
	t.Parallel()

	provider := &discoveryTestForgeProvider{id: "github", webhookPayload: []byte(`{}`), webhookErr: forge.ErrUnsupportedWebhookEvent}
	srv := &Server{forges: map[string]forge.Provider{"github": provider}, log: zerolog.New(io.Discard)}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", http.NoBody)
	req.Header.Set("X-GitHub-Event", "unknown")
	req = req.WithContext(withProviderRoute(req, "github").Context())
	recorder := httptest.NewRecorder()

	srv.handleWebhook(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, recorder.Code, recorder.Body.String())
	}
}

func TestHandleSyncReposRequiresAdmin(t *testing.T) {
	srv, org, _, member := newDiscoveryTestServer(t)
	provider := discoveryProviderForTest(t, srv, org.Provider)
	provider.installations = []forge.Installation{{ID: 7, AccountName: org.Slug, AccountType: "Organization"}}
	provider.repositories = []forge.Repository{{Owner: org.Slug, Name: "api", FullName: org.Slug + "/api"}}
	srv.inventorySvc = repoinventory.NewService(srv.queries, srv.forges, srv.log)

	req := newSyncReposRequest(t, member, org.Provider, org.Slug)
	recorder := httptest.NewRecorder()

	srv.handleSyncRepos(recorder, req)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected status %d, got %d: %s", http.StatusForbidden, recorder.Code, recorder.Body.String())
	}
}

func TestHandleSyncReposReturnsRepositoryCount(t *testing.T) {
	srv, org, admin, _ := newDiscoveryTestServer(t)
	provider := discoveryProviderForTest(t, srv, org.Provider)
	provider.installations = []forge.Installation{{ID: 7, AccountName: org.Slug, AccountType: "Organization"}}
	provider.repositories = []forge.Repository{{Owner: org.Slug, Name: "api", FullName: org.Slug + "/api"}, {Owner: "other", Name: "skip", FullName: "other/skip"}}
	srv.inventorySvc = repoinventory.NewService(srv.queries, srv.forges, srv.log)

	req := newSyncReposRequest(t, admin, org.Provider, org.Slug)
	recorder := httptest.NewRecorder()

	srv.handleSyncRepos(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data syncReposResponse `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Data.RepoCount != 1 {
		t.Fatalf("expected repo_count 1, got %d", response.Data.RepoCount)
	}
}

type testWebhookEvent struct{ eventType string }

func (e testWebhookEvent) EventType() string { return e.eventType }

func withProviderRoute(req *http.Request, provider string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("provider", provider)
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
	return req.WithContext(ctx)
}

func TestWebhookCommitSHAAndDeletedSentinels(t *testing.T) {
	t.Parallel()

	sha1 := strings.Repeat("a", 40)
	sha256 := strings.Repeat("b", 64)
	zero40 := strings.Repeat("0", 40)
	zero64 := strings.Repeat("0", 64)

	for _, valid := range []string{sha1, sha256, zero40, zero64} {
		if !isWebhookCommitSHA(valid) {
			t.Errorf("isWebhookCommitSHA(%q) = false, want true", valid)
		}
	}

	for _, invalid := range []string{"", "abc1234", strings.Repeat("a", 41), strings.Repeat("a", 63), strings.Repeat("A", 64), "--upload-pack=sh"} {
		if isWebhookCommitSHA(invalid) {
			t.Errorf("isWebhookCommitSHA(%q) = true, want false", invalid)
		}
	}

	for _, deleted := range []string{"", "  ", zero40, zero64} {
		if !isDeletedRefSHA(deleted) {
			t.Errorf("isDeletedRefSHA(%q) = false, want true", deleted)
		}
	}
	for _, nonDeleted := range []string{sha1, sha256, "0000", strings.Repeat("0", 41), strings.Repeat("0", 63)} {
		if isDeletedRefSHA(nonDeleted) {
			t.Errorf("isDeletedRefSHA(%q) = true, want false", nonDeleted)
		}
	}

	// Verify handleWebhook accepts SHA-256 push payloads and rejects invalid lengths.
	for _, tc := range []struct {
		name       string
		before     string
		after      string
		wantStatus int
	}{
		{name: "sha256 push", before: sha256, after: strings.Repeat("c", 64), wantStatus: http.StatusOK},
		{name: "sha256 branch creation", before: zero64, after: sha256, wantStatus: http.StatusOK},
		{name: "sha256 branch deletion", before: sha256, after: zero64, wantStatus: http.StatusOK},
		{name: "invalid 41-char after", before: sha1, after: strings.Repeat("a", 41), wantStatus: http.StatusBadRequest},
		{name: "invalid 63-char before", before: strings.Repeat("a", 63), after: sha256, wantStatus: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &discoveryTestForgeProvider{
				id:             "github",
				webhookPayload: []byte(`{"ref":"refs/heads/main"}`),
				webhookEvent: forge.PushEvent{
					Ref:    "refs/heads/main",
					Before: tc.before,
					After:  tc.after,
				},
			}
			srv := &Server{forges: map[string]forge.Provider{"github": provider}, log: zerolog.New(io.Discard)}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", http.NoBody)
			req.Header.Set("X-GitHub-Event", "push")
			req = req.WithContext(withProviderRoute(req, "github").Context())
			recorder := httptest.NewRecorder()
			srv.handleWebhook(recorder, req)
			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", recorder.Code, tc.wantStatus, recorder.Body.String())
			}
		})
	}
}

func TestHandlePushWebhookEventRetiresDeletedBranch(t *testing.T) {
	srv, repo, _ := newReconciliationFixture(t)
	const refName = "feature"
	commit := strings.Repeat("a", 64)
	ref, err := srv.queries.UpsertRef(context.Background(), repo.ID, refName, store.RefTypeBranch, store.UpsertRefOptions{
		LatestCommitSHA: &commit,
	})
	if err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/", http.NoBody)
	err = srv.handlePushWebhookEvent(request, repo.Provider, forge.PushEvent{
		Repo:   forge.Repository{ProviderID: repo.ProviderID},
		Ref:    "refs/heads/" + refName,
		Before: commit,
		After:  strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatalf("handlePushWebhookEvent: %v", err)
	}

	retired, err := srv.queries.GetRefByID(context.Background(), ref.ID)
	if err != nil {
		t.Fatal(err)
	}
	if retired == nil || retired.LatestCommitSHA != nil {
		t.Fatalf("deleted branch ref = %+v, want latest commit cleared", retired)
	}
}

package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/hibouhq/hibou/internal/apitoken"
	internalauth "github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/fpackcas"
	"github.com/hibouhq/hibou/internal/objstore"
	"github.com/hibouhq/hibou/internal/store"
)

func newFpackReq(t *testing.T, user *store.User, preset apitoken.Preset, method, target, provider, orgSlug, repoSlug, digest string, body []byte) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	ctx := internalauth.WithUser(req.Context(), user)
	if preset != "" {
		scope, ok := apitoken.MembershipScope(user.ID.String(), preset)
		if !ok {
			t.Fatalf("MembershipScope(%s) failed", preset)
		}
		ctx = internalauth.WithTokenAuth(ctx, &internalauth.TokenAuth{
			Scoped: true,
			Scope:  scope,
		})
	}
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("provider", provider)
	rctx.URLParams.Add("slug", orgSlug)
	rctx.URLParams.Add("repoSlug", repoSlug)
	rctx.URLParams.Add("digest", digest)
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	return req.WithContext(ctx)
}

func TestFpackProxyRBACWriteAuthorityAndNoUploadsCounted(t *testing.T) {
	s, org, admin, viewer, inv := newSCAFixture(t)
	fs, err := objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.objStore = fs
	s.fpackStore = fpackcas.NewStore(fs)

	ctx := context.Background()
	_, repo, _, err := s.enableSCA(ctx, org, inv.ProviderKey)
	if err != nil {
		t.Fatalf("enableSCA: %v", err)
	}
	mainHead := strings.Repeat("a", 40)
	prHead := strings.Repeat("b", 40)
	ref, err := s.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &mainHead})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.queries.CreatePlaceholderSnapshot(ctx, ref.ID, mainHead)
	if err != nil {
		t.Fatal(err)
	}

	raw := []byte("summary-bytes")
	pack, err := fpackcas.EncodePack(map[[32]byte][]byte{fpackcas.ObjectDigest(raw): raw}, true)
	if err != nil {
		t.Fatal(err)
	}
	digest := fpackcas.PackDigestHex(pack)

	// 1. In default auto mode, external CLI token with CapUploads:Write cannot PUT.
	w := httptest.NewRecorder()
	req := newFpackReq(t, admin, apitoken.PresetCLI, http.MethodPut, "/fouine-cache/packs/"+digest, org.Provider, org.Slug, repo.Slug, digest, pack)
	req.Header.Set("X-Hibou-Ref", "refs/heads/main")
	req.Header.Set("X-Hibou-Commit", mainHead)
	s.handlePutFouineCachePack(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("PUT in auto mode = %d, want 403", w.Code)
	}

	// 2. Switch repo to sast_mode=ci. ReadOnly/Triage presets remain forbidden on PUT.
	if _, err := s.queries.SetRepoSASTMode(ctx, repo.ID, store.SASTModeCI); err != nil {
		t.Fatal(err)
	}
	for _, preset := range []apitoken.Preset{apitoken.PresetReadOnly, apitoken.PresetTriage} {
		w = httptest.NewRecorder()
		req = newFpackReq(t, admin, preset, http.MethodPut, "/fouine-cache/packs/"+digest, org.Provider, org.Slug, repo.Slug, digest, pack)
		req.Header.Set("X-Hibou-Ref", "refs/heads/main")
		req.Header.Set("X-Hibou-Commit", mainHead)
		s.handlePutFouineCachePack(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("PUT with preset %s = %d, want 403", preset, w.Code)
		}
	}

	// 3. Spoofed PR commit claiming refs/heads/main is denied (403).
	w = httptest.NewRecorder()
	req = newFpackReq(t, admin, apitoken.PresetCLI, http.MethodPut, "/fouine-cache/packs/"+digest, org.Provider, org.Slug, repo.Slug, digest, pack)
	req.Header.Set("X-Hibou-Ref", "refs/heads/main")
	req.Header.Set("X-Hibou-Commit", prHead)
	s.handlePutFouineCachePack(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("spoofed PR commit PUT = %d, want 403", w.Code)
	}

	// 4. Verified live main head with CapUploads:Write succeeds.
	w = httptest.NewRecorder()
	req = newFpackReq(t, admin, apitoken.PresetCLI, http.MethodPut, "/fouine-cache/packs/"+digest, org.Provider, org.Slug, repo.Slug, digest, pack)
	req.Header.Set("X-Hibou-Ref", "refs/heads/main")
	req.Header.Set("X-Hibou-Commit", mainHead)
	s.handlePutFouineCachePack(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("verified ci PUT = %d body=%s", w.Code, w.Body)
	}

	// 5. ReadOnly, Triage, and CLI presets can all GET the verified pack.
	for _, preset := range []apitoken.Preset{apitoken.PresetReadOnly, apitoken.PresetTriage, apitoken.PresetCLI} {
		w = httptest.NewRecorder()
		req = newFpackReq(t, viewer, preset, http.MethodGet, "/fouine-cache/packs/"+digest, org.Provider, org.Slug, repo.Slug, digest, nil)
		s.handleGetFouineCachePack(w, req)
		if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), pack) {
			t.Fatalf("GET with preset %s = %d len=%d", preset, w.Code, w.Body.Len())
		}
	}

	// 6. Verify .fpack upload did NOT touch snapshots.received_uploads or create artifacts.
	reloaded, err := s.queries.GetSnapshotByID(ctx, snap.ID)
	if err != nil || reloaded.ReceivedUploads != 0 {
		t.Fatalf("received_uploads = %d (err=%v), want 0", reloaded.ReceivedUploads, err)
	}
}

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/objstore"
	"github.com/hibouhq/hibou/internal/remediation"
	"github.com/hibouhq/hibou/internal/store"
)

type managedHeadTestForge struct {
	forge.Provider
	repository forge.Repository
	head       string
}

func (f managedHeadTestForge) GetRepository(context.Context, string, string) (*forge.Repository, error) {
	return &f.repository, nil
}

func (f managedHeadTestForge) GetBranch(_ context.Context, _, _, name string) (*forge.Branch, error) {
	return &forge.Branch{Name: name, SHA: f.head}, nil
}

func TestManagedSelectionUsesServerBoundUnits(t *testing.T) {
	unit := remediation.Unit{
		ID: "module", Manifest: "module/package.json",
		RequiredFiles: []string{"module/package-lock.json"},
		InputSHA256:   map[string]string{"module/package-lock.json": "trusted"},
	}
	result := remediation.ManagedResult{Modules: []remediation.ManagedModule{
		{Manifest: unit.Manifest, Unit: &unit},
		{Manifest: "unavailable/package.json", Unavailable: "unsupported manager"},
	}}
	selected, err := selectManagedUnits(result, []managedSelection{{
		ID: "module", UpgradeLevel: "minor",
		VersionTargets: []remediation.VersionTarget{{Name: "pkg", Mode: "exact", Version: "2.0.0"}},
	}})
	if err != nil || len(selected) != 1 || selected[0].InputSHA256["module/package-lock.json"] != "trusted" || selected[0].Manifest != unit.Manifest {
		t.Fatalf("server binding lost: %v %v", selected, err)
	}
	for _, input := range [][]managedSelection{
		nil,
		{{ID: "unavailable", UpgradeLevel: "patch"}},
		{{ID: "module", UpgradeLevel: "anything"}},
		{{ID: "module", UpgradeLevel: "patch"}, {ID: "module", UpgradeLevel: "minor"}},
		{{ID: "module", UpgradeLevel: "patch", VersionTargets: []remediation.VersionTarget{{Name: "bad pkg", Mode: "exact", Version: "1.0.0"}}}},
		{{ID: "module", UpgradeLevel: "patch", VersionTargets: []remediation.VersionTarget{{Name: "pkg", Mode: "", Version: "1.0.0"}}}},
	} {
		if _, err := selectManagedUnits(result, input); err == nil {
			t.Fatalf("invalid selection accepted: %v", input)
		}
	}
}

func TestManagedArtifactReadRefusesNonReady(t *testing.T) {
	srv := &Server{}
	for _, state := range []string{"failed", "generating", "cancelled", "awaiting_selection", "expired"} {
		_, err := srv.managedArtifact(context.Background(), &store.RemediationJob{State: state, ArtifactKey: "not-read", ExpiresAt: time.Now().Add(time.Hour)})
		if err == nil {
			t.Fatalf("non-ready %s could be downloaded or published", state)
		}
	}
}

func TestManagedDecodeRejectsInjectedExecutionFields(t *testing.T) {
	var req struct {
		Revision int                `json:"revision"`
		Units    []managedSelection `json:"units"`
	}
	for _, body := range []string{
		`{"revision":1,"repository":"/host","units":[]}`,
		`{"revision":1,"units":[]} {}`,
		`{"units":[{"id":"x","upgrade_level":"patch","required_files":["secret"]}]}`,
		`{"units":[{"id":"x","upgrade_level":"patch","toolchain":{"id":"unapproved","image":"attacker/image:latest"}}]}`,
	} {
		w := httptest.NewRecorder()
		if decodeManaged(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)), &req) {
			t.Fatalf("execution fields accepted: %s", body)
		}
	}
}

func TestManagedConsentIsExplicitAndOrgBound(t *testing.T) {
	org := &store.Organization{ID: uuid.New(), Settings: json.RawMessage(`{"other":true}`)}
	if managedOrgConsent(org) {
		t.Fatal("missing consent allowed publication")
	}
	org.Settings = json.RawMessage(`{"managed_remediation_pr_consent":true}`)
	if !managedOrgConsent(org) {
		t.Fatal("explicit consent missing")
	}
}

func TestManagedOrgConsentEndpointRequiresOrgWideAdmin(t *testing.T) {
	s, org, admin, viewer, inventory := newSCAFixture(t)
	ctx := t.Context()
	repo, err := s.queries.CreateRepository(ctx, org.ID, nil, "app", "app", org.Provider, inventory.ProviderKey, "main", "enrolled")
	if err != nil {
		t.Fatal(err)
	}
	// Non-admin rejected.
	w := httptest.NewRecorder()
	s.handleRemediationConsent(w, newEnrollRequest(t, viewer, org.Provider, org.Slug, map[string]any{"enabled": true}))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer updated org consent: %d %s", w.Code, w.Body.String())
	}
	// Repo-scoped token rejected on org-level route.
	scopedReq := newEnrollRequest(t, admin, org.Provider, org.Slug, map[string]any{"enabled": true})
	scopedReq = scopedReq.WithContext(auth.WithTokenAuth(scopedReq.Context(), &auth.TokenAuth{
		Scoped: true,
		Scope: apitoken.Scope{
			Org:         org.Slug,
			Repos:       apitoken.RepoSelector{Mode: apitoken.RepoList, Slugs: []string{repo.Slug}},
			Permissions: map[apitoken.Capability]apitoken.AccessLevel{apitoken.CapAdmin: apitoken.AccessWrite},
		},
	}))
	w = httptest.NewRecorder()
	s.handleRemediationConsent(w, scopedReq)
	if w.Code != http.StatusForbidden {
		t.Fatalf("repo-scoped admin updated org consent: %d %s", w.Code, w.Body.String())
	}
	// Org-wide admin succeeds.
	w = httptest.NewRecorder()
	s.handleRemediationConsent(w, newEnrollRequest(t, admin, org.Provider, org.Slug, map[string]any{"enabled": true}))
	if w.Code != http.StatusOK {
		t.Fatalf("org admin consent update failed: %d %s", w.Code, w.Body.String())
	}
	updated, err := s.queries.GetOrganizationByID(ctx, org.ID)
	if err != nil || !managedOrgConsent(updated) {
		t.Fatalf("consent not persisted: %v %+v", err, updated)
	}
}

func TestManagedCancelDeletesArtifactAndFencesBusyPublish(t *testing.T) {
	s, org, admin, _, inventory := newSCAFixture(t)
	ctx := t.Context()
	repo, err := s.queries.CreateRepository(ctx, org.ID, nil, "app", "app", org.Provider, inventory.ProviderKey, "main", "enrolled")
	if err != nil {
		t.Fatal(err)
	}
	s.objStore, err = objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.queries.CreateRemediationJob(ctx, store.RemediationJob{
		ID: uuid.New(), RepoID: repo.ID, BaseSHA: strings.Repeat("a", 40), SourceRef: "main",
		Request: json.RawMessage(`{}`), ExpiresAt: time.Now().Add(time.Hour),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := "remediation/" + repo.ID.String() + "/" + job.ID.String() + "/ready.json"
	if err := s.objStore.Put(ctx, key, strings.NewReader(`{}`), "application/json"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE remediation_jobs SET state='ready',artifact_key=$2 WHERE id=$1`, job.ID, key); err != nil {
		t.Fatal(err)
	}
	_, leaseToken, err := s.queries.ClaimRemediationPublication(ctx, repo.ID, job.ID, job.Revision, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	reqCancel := func() *httptest.ResponseRecorder {
		r := newEnrollRequest(t, admin, org.Provider, org.Slug, nil)
		chi.RouteContext(r.Context()).URLParams.Add("repoSlug", repo.Slug)
		chi.RouteContext(r.Context()).URLParams.Add("jobID", job.ID.String())
		w := httptest.NewRecorder()
		s.handleRemediationCancel(w, r)
		return w
	}
	if w := reqCancel(); w.Code != http.StatusConflict {
		t.Fatalf("cancel while publishing returned %d want 409: %s", w.Code, w.Body.String())
	}
	if err := s.queries.ReleaseRemediationPublication(ctx, job.ID, leaseToken); err != nil {
		t.Fatal(err)
	}
	if w := reqCancel(); w.Code != http.StatusOK {
		t.Fatalf("cancel after release returned %d: %s", w.Code, w.Body.String())
	}
	if _, err := s.objStore.Get(ctx, key); err == nil {
		t.Fatal("cancelled artifact was not deleted from objStore")
	}
}

func TestManagedCapabilityPermissions(t *testing.T) {
	repoID := uuid.New()
	for _, tt := range []struct {
		name, role                 string
		access                     repoAccess
		generate, publish, consent bool
	}{
		{name: "admin", role: "admin", generate: true, publish: true, consent: true},
		{name: "developer", role: "developer", generate: true},
		{name: "viewer", role: "viewer"},
		{name: "repo viewer cannot use organization write role", role: "developer", access: repoAccess{scoped: true, repos: map[uuid.UUID]string{repoID: "viewer"}}},
		{name: "scoped admin cannot consent for organization", role: "admin", access: repoAccess{scoped: true, repos: map[uuid.UUID]string{repoID: "admin"}}, generate: true, publish: true},
		{name: "scoped developer cannot publish", role: "admin", access: repoAccess{scoped: true, repos: map[uuid.UUID]string{repoID: "developer"}}, generate: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			g, p, c := managedPermissions(r, "acme", "app", repoID, tt.role, tt.access)
			if g != tt.generate || p != tt.publish || c != tt.consent {
				t.Fatalf("permissions %v %v %v", g, p, c)
			}
		})
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r = r.WithContext(auth.WithTokenAuth(r.Context(), &auth.TokenAuth{
		Scoped: true,
		Scope: apitoken.Scope{
			Org:         "acme",
			Repos:       apitoken.RepoSelector{Mode: apitoken.RepoList, Slugs: []string{"app"}},
			Permissions: map[apitoken.Capability]apitoken.AccessLevel{apitoken.CapAdmin: apitoken.AccessWrite, apitoken.CapVulnerabilities: apitoken.AccessRead},
		},
	}))
	g, p, c := managedPermissions(r, "acme", "app", repoID, "admin", repoAccess{})
	if g || p || c {
		t.Fatalf("read-only vulnerabilities/repo-scoped token gained mutation: %v %v %v", g, p, c)
	}
}

func TestManagedExecutionRemainsDisabledPendingApprovedBackend(t *testing.T) {
	t.Setenv("HIBOU_REMEDIATION_CONTROLLER", "true")
	t.Setenv("HIBOU_REMEDIATION_ENABLED", "false")
	recorder := httptest.NewRecorder()
	if _, ok := (&Server{}).requireManagedExecution(recorder, httptest.NewRequest(http.MethodPost, "/", nil)); ok {
		t.Fatal("legacy controller configuration enabled an unapproved executor")
	}
	if recorder.Code != http.StatusServiceUnavailable || !strings.Contains(recorder.Body.String(), "ADR-056") {
		t.Fatalf("managed execution did not fail explicitly: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestManagedExpectedHeadRejectsStaleAndInvalidSHA(t *testing.T) {
	for _, tt := range []struct {
		name, expected, current string
		want                    int
	}{
		{"omitted remains backward compatible", "", strings.Repeat("a", 40), http.StatusOK},
		{"exact branch head", strings.Repeat("a", 40), strings.Repeat("a", 40), http.StatusOK},
		{"case normalized", strings.Repeat("A", 40), strings.Repeat("a", 40), http.StatusOK},
		{"sha256 commit", strings.Repeat("a", 64), strings.Repeat("a", 64), http.StatusOK},
		{"stale branch head", strings.Repeat("a", 40), strings.Repeat("b", 40), http.StatusConflict},
		{"abbreviated SHA", "abcdef", strings.Repeat("a", 40), http.StatusBadRequest},
		{"non hexadecimal", strings.Repeat("z", 40), strings.Repeat("a", 40), http.StatusBadRequest},
		{"unexpected SHA length", strings.Repeat("a", 41), strings.Repeat("a", 40), http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			proceed := checkManagedExpectedHead(w, tt.expected, tt.current)
			if proceed != (tt.want == http.StatusOK) || w.Code != tt.want {
				t.Fatalf("head guard proceed=%v status=%d body=%s", proceed, w.Code, w.Body.String())
			}
		})
	}
}

func TestRetiredControllerCannotEnableManagedExecution(t *testing.T) {
	s, org, admin, _, inventory := newSCAFixture(t)
	ctx := t.Context()
	repo, err := s.queries.CreateRepository(ctx, org.ID, nil, "app", "app", org.Provider, inventory.ProviderKey, "main", "enrolled")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.queries.CaptureForgeRepositoryBinding(ctx, repo.ID); err != nil {
		t.Fatal(err)
	}
	controller := uuid.New()
	if err := s.queries.HeartbeatRemediationController(ctx, controller, "approved-test-profile"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.queries.RemoveRemediationController(context.Background(), controller) })
	head := strings.Repeat("a", 40)
	s.forges = map[string]forge.Provider{org.Provider: managedHeadTestForge{
		repository: forge.Repository{Owner: inventory.Owner, Name: inventory.Name, OwnerID: org.ForgeAccountID, ProviderRepoID: *inventory.ProviderRepoID, DefaultBranch: "main"},
		head:       head,
	}}
	for _, tt := range []struct {
		name, expected string
		status         int
	}{
		{"stale", strings.Repeat("b", 40), http.StatusServiceUnavailable},
		{"abbreviated", "abcdef", http.StatusServiceUnavailable},
		{"exact", head, http.StatusServiceUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var before int
			if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM remediation_jobs WHERE repo_id=$1`, repo.ID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			request := newEnrollRequest(t, admin, org.Provider, org.Slug, map[string]any{"target_branch": "main", "expected_head_sha": tt.expected})
			chi.RouteContext(request.Context()).URLParams.Add("repoSlug", repo.Slug)
			w := httptest.NewRecorder()
			s.handleRemediationPrepare(w, request)
			if w.Code != tt.status {
				t.Fatalf("prepare status=%d want=%d body=%s", w.Code, tt.status, w.Body.String())
			}
			var after int
			if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM remediation_jobs WHERE repo_id=$1`, repo.ID).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if after != before || !strings.Contains(w.Body.String(), "ADR-056") {
				t.Fatalf("unapproved backend enqueued work: before=%d after=%d body=%s", before, after, w.Body.String())
			}
		})
	}
	t.Run("capabilities", func(t *testing.T) {
		request := newEnrollRequest(t, admin, org.Provider, org.Slug, nil)
		chi.RouteContext(request.Context()).URLParams.Add("repoSlug", repo.Slug)
		w := httptest.NewRecorder()
		s.handleRemediationCapabilities(w, request)
		var response struct {
			Data ManagedRemediationCapabilitiesResponse `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusOK || response.Data.Available || response.Data.CanGenerate || !strings.Contains(response.Data.Reason, "ADR-056") {
			t.Fatalf("retired controller advertised an available backend: %d %s", w.Code, w.Body.String())
		}
	})
	t.Run("generate", func(t *testing.T) {
		job, err := s.queries.CreateRemediationJob(ctx, store.RemediationJob{
			ID: uuid.New(), RepoID: repo.ID, BaseSHA: head, SourceRef: "main", TargetBranch: "main",
			Request: json.RawMessage(`{}`), ExpiresAt: time.Now().Add(time.Hour),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE remediation_jobs SET state='awaiting_selection' WHERE id=$1`, job.ID); err != nil {
			t.Fatal(err)
		}
		request := newEnrollRequest(t, admin, org.Provider, org.Slug, map[string]any{"revision": job.Revision, "units": []any{}})
		chi.RouteContext(request.Context()).URLParams.Add("repoSlug", repo.Slug)
		chi.RouteContext(request.Context()).URLParams.Add("jobID", job.ID.String())
		w := httptest.NewRecorder()
		s.handleRemediationGenerate(w, request)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ADR-056") {
			t.Fatalf("generation did not fail explicitly: %d %s", w.Code, w.Body.String())
		}
		after, err := s.queries.GetRemediationJob(ctx, repo.ID, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after == nil || after.State != "awaiting_selection" || after.Revision != job.Revision {
			t.Fatalf("unapproved backend changed draft state: %+v", after)
		}
	})
}

func TestManagedKubernetesAPIRequiresMatchingProfileAndPinsDraft(t *testing.T) {
	for name, value := range map[string]string{
		"HIBOU_REMEDIATION_ENABLED":      "true",
		"HIBOU_REMEDIATION_NPM_REGISTRY": "https://mirror.internal/npm",
		"HIBOU_REMEDIATION_PROFILES":     `[{"id":"node22","image":"registry.internal/workload@sha256:` + strings.Repeat("a", 64) + `","npmPath":"/usr/local/bin/npm","npmVersion":"10.9.4","nodePath":"/usr/local/bin/node","nodeVersion":"v22.16.0","toolPath":"/usr/local/bin:/usr/bin:/bin"}]`,
	} {
		t.Setenv(name, value)
	}
	cfg, err := config.ManagedExecutionFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	s, org, admin, viewer, inventory := newSCAFixture(t)
	ctx := t.Context()
	repo, err := s.queries.CreateRepository(ctx, org.ID, nil, "app", "app", org.Provider, inventory.ProviderKey, "main", "enrolled")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.queries.CaptureForgeRepositoryBinding(ctx, repo.ID); err != nil {
		t.Fatal(err)
	}
	head := strings.Repeat("a", 40)
	s.forges = map[string]forge.Provider{org.Provider: managedHeadTestForge{
		repository: forge.Repository{Owner: inventory.Owner, Name: inventory.Name, OwnerID: org.ForgeAccountID, ProviderRepoID: *inventory.ProviderRepoID, DefaultBranch: "main"},
		head:       head,
	}}
	controller := uuid.New()
	t.Cleanup(func() { _ = s.queries.RemoveRemediationController(context.Background(), controller) })
	if err := s.queries.HeartbeatRemediationController(ctx, controller, "retired-profile"); err != nil {
		t.Fatal(err)
	}
	if ready, _, _ := s.managedExecutionReady(ctx); ready {
		t.Fatal("historical heartbeat enabled configured Kubernetes execution")
	}
	if err := s.queries.HeartbeatRemediationController(ctx, controller, cfg.Profile()); err != nil {
		t.Fatal(err)
	}
	if ready, reason, _ := s.managedExecutionReady(ctx); !ready {
		t.Fatalf("matching controller not ready: %s", reason)
	}
	for _, caller := range []struct {
		user   *store.User
		status int
	}{{viewer, http.StatusForbidden}, {admin, http.StatusAccepted}} {
		request := newEnrollRequest(t, caller.user, org.Provider, org.Slug, map[string]any{"target_branch": "main", "expected_head_sha": head})
		chi.RouteContext(request.Context()).URLParams.Add("repoSlug", repo.Slug)
		w := httptest.NewRecorder()
		s.handleRemediationPrepare(w, request)
		if w.Code != caller.status {
			t.Fatalf("prepare authorization: status=%d want=%d body=%s", w.Code, caller.status, w.Body.String())
		}
		if caller.user != admin {
			continue
		}
		var response struct {
			Data store.RemediationJob `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		job, err := s.queries.GetRemediationJob(ctx, repo.ID, response.Data.ID)
		if err != nil || job == nil {
			t.Fatalf("queued job unavailable: %v", err)
		}
		var input remediation.ManagedInput
		if err := json.Unmarshal(job.Request, &input); err != nil || input.Profile != cfg.Profile() || input.BaseSHA != head {
			t.Fatalf("draft source/profile not pinned: %+v %v", input, err)
		}
		unit := remediation.Unit{
			ID: ".", Manager: "npm", Manifest: "package.json", Lockfile: "package-lock.json",
			RequiredFiles: []string{"package.json", "package-lock.json"},
			WritableFiles: []string{"package.json", "package-lock.json"},
			Vulns:         []string{"TEST-1"},
		}
		result, err := json.Marshal(remediation.ManagedResult{Modules: []remediation.ManagedModule{{Manifest: unit.Manifest, Unit: &unit}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE remediation_jobs SET state='awaiting_selection',result=$2 WHERE id=$1`, job.ID, result); err != nil {
			t.Fatal(err)
		}
		updatedCatalog := strings.ReplaceAll(os.Getenv("HIBOU_REMEDIATION_PROFILES"), `"10.9.4"`, `"11.0.0"`)
		t.Setenv("HIBOU_REMEDIATION_PROFILES", updatedCatalog)
		newProfile, err := config.ManagedExecutionFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.queries.HeartbeatRemediationController(ctx, controller, newProfile.Profile()); err != nil {
			t.Fatal(err)
		}
		generate := newEnrollRequest(t, admin, org.Provider, org.Slug, map[string]any{"revision": job.Revision, "units": []map[string]string{{"id": ".", "upgrade_level": "patch"}}})
		chi.RouteContext(generate.Context()).URLParams.Add("repoSlug", repo.Slug)
		chi.RouteContext(generate.Context()).URLParams.Add("jobID", job.ID.String())
		w = httptest.NewRecorder()
		s.handleRemediationGenerate(w, generate)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "profile changed") {
			t.Fatalf("draft silently changed workload profiles: %d %s", w.Code, w.Body.String())
		}
	}
}

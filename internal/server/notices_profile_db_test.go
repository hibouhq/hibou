package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/licenseclassifier/v2/assets"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
)

func TestNoticesProfileEnforcementAndProductScoping(t *testing.T) {
	srv, org, admin, member := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()
	commit := strings.Repeat("e", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "agent/v1.0.0", store.RefTypeTag, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := srv.queries.UpsertRelease(ctx, store.UpsertReleaseParams{
		RepoID: repo.ID, RefID: ref.ID, SnapshotID: &snap.ID, Version: "agent/v1.0.0", ProductID: "agent",
	})
	if err != nil {
		t.Fatal(err)
	}

	gplBytes, err := assets.ReadLicenseFile("License/GPL-2.0/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	mitBytes, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	gplText := "Copyright (c) 2025 GPL Authors\n\n" + string(gplBytes)
	mitText := "Copyright (c) 2025 MIT Authors\n\n" + string(mitBytes)

	gplComp, err := srv.queries.UpsertComponent(ctx, "pkg:npm/gpl-agent@1.0.0", "gpl-agent", "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	mitComp, err := srv.queries.UpsertComponent(ctx, "pkg:npm/mit-cloud@1.0.0", "mit-cloud", "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}

	binding := &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("B", 86) + "=="}
	doc := store.InventoryDocument{
		Rows: []store.InventoryRow{
			{ComponentID: gplComp.ID, Labels: []byte(`{"module:cmd/agent":true,"path:cmd/agent/package-lock.json":true}`)},
			{ComponentID: mitComp.ID, Labels: []byte(`{"module:cmd/server":true,"path:cmd/server/package-lock.json":true}`)},
		},
		LicenseAssertions: []store.InventoryLicenseAssertion{
			{ComponentID: gplComp.ID, Binding: binding, SourceKind: "inventory:npm", Occurrence: "a", Relationship: "expression", Raw: []string{"GPL-2.0"}, Licenses: []string{"GPL-2.0"}},
			{ComponentID: mitComp.ID, Binding: binding, SourceKind: "inventory:npm", Occurrence: "b", Relationship: "expression", Raw: []string{"MIT"}, Licenses: []string{"MIT"}},
		},
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "depinventory:lockfiles", nil, nil, doc); err != nil {
		t.Fatal(err)
	}

	assertions, err := srv.queries.ListSourceLicenseAssertions(ctx, org.ID, snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range assertions {
		raw, err := json.Marshal(a.InventoryLicenseAssertion)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		lic, text := "GPL-2.0", gplText
		if a.ComponentID == mitComp.ID {
			lic, text = "MIT", mitText
		}
		evidence := map[string]any{
			"origin":        "registry.npmjs.org",
			"files":         []notices.File{{Path: "LICENSE", Text: text}},
			"file_licenses": []string{lic},
		}
		if err := srv.queries.UpsertLicenseResolution(ctx, repo.ID, a.ComponentID, digest[:], "registry.npmjs.org", []string{lic}, evidence, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Version:     repoconfig.CurrentVersion,
		ProductsSet: true,
		Products: []repoconfig.ProductConfig{
			{ID: "agent", Tags: repoconfig.TagPatterns{"agent/v*"}, Distribution: "proprietary-distributed", Paths: []string{"cmd/agent/**"}},
			{ID: "cloud", Tags: repoconfig.TagPatterns{"cloud/v*"}, Distribution: "proprietary-network", Paths: []string{"cmd/server/**"}},
		},
	})

	noticesPath := "/api/v1/orgs/github/" + org.Slug + "/repos/" + repo.Slug + "/notices"
	getNotices := func(query string) *httptest.ResponseRecorder {
		req := newRepoRequest(t, member, http.MethodGet, noticesPath+"?snapshot="+snap.ID.String()+query, "github", org.Slug, repo.Slug)
		rec := httptest.NewRecorder()
		srv.handleGetRepoNotices(rec, req)
		return rec
	}

	// Unknown product returns 404.
	if got := getNotices("&product=missing"); got.Code != http.StatusNotFound {
		t.Fatalf("unknown product = %d, want 404", got.Code)
	}

	// Contaminated agent returns 409 even when draft=true.
	for _, q := range []string{"&product=agent", "&product=agent&draft=true"} {
		got := getNotices(q)
		if got.Code != http.StatusConflict {
			t.Fatalf("%s = %d %s, want 409", q, got.Code, got.Body.String())
		}
		if got.Header().Get("X-Hibou-Notices-Profile") != "proprietary-distributed" || !strings.Contains(got.Body.String(), "contaminations") {
			t.Fatalf("%s missing contamination payload: headers=%v body=%s", q, got.Header(), got.Body.String())
		}
	}

	// Cloud product scopes to cmd/server/** and succeeds cleanly.
	cloudRec := getNotices("&product=cloud")
	if cloudRec.Code != http.StatusOK || !strings.Contains(cloudRec.Body.String(), "mit-cloud") || strings.Contains(cloudRec.Body.String(), "gpl-agent") {
		t.Fatalf("cloud notices = %d %s", cloudRec.Code, cloudRec.Body.String())
	}

	// Release notice evaluation records blocked: true for contaminated agent release.
	evalReq := newRepoRequest(t, admin, http.MethodPost, "/notice-evaluations", "github", org.Slug, repo.Slug)
	chi.RouteContext(evalReq.Context()).URLParams.Add("releaseID", rel.ID.String())
	evalReq.Body = io.NopCloser(strings.NewReader(fmt.Sprintf(`{"snapshot_id":"%s","previous_revision":0,"reason":"check agent"}`, snap.ID)))
	evalRec := httptest.NewRecorder()
	srv.handleReleaseNotices(evalRec, evalReq)
	if evalRec.Code != http.StatusCreated || !strings.Contains(evalRec.Body.String(), `"blocked":true`) {
		t.Fatalf("release evaluation = %d %s", evalRec.Code, evalRec.Body.String())
	}

	// LicenseRef-Commercial override clears contamination on both /notices and revision 2.
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Version:     repoconfig.CurrentVersion,
		ProductsSet: true,
		Products: []repoconfig.ProductConfig{
			{ID: "agent", Tags: repoconfig.TagPatterns{"agent/v*"}, Distribution: "proprietary-distributed", Paths: []string{"cmd/agent/**"}},
		},
		Licenses: &repoconfig.LicensesConfig{
			Overrides: []repoconfig.LicenseOverride{{
				Purl:      "pkg:npm/gpl-agent@1.0.0",
				License:   "LicenseRef-Commercial",
				Copyright: "Copyright (c) 2026 Commercial Vendor",
				Reason:    "Commercial agreement #123",
			}},
		},
	})
	if cleared := getNotices("&product=agent"); cleared.Code != http.StatusOK || !strings.Contains(cleared.Body.String(), "LicenseRef-Commercial") || strings.Contains(cleared.Body.String(), "Obligations beyond attribution") {
		t.Fatalf("commercial cleared notices = %d %s", cleared.Code, cleared.Body.String())
	}
}

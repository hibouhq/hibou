package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/licenseclassifier/v2/assets"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/store"
)

func TestReleaseNoticeHistory(t *testing.T) {
	srv, org, admin, viewer := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()
	commit := strings.Repeat("c", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "v1.0.0", store.RefTypeTag, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := srv.queries.UpsertRelease(ctx, store.UpsertReleaseParams{RepoID: repo.ID, RefID: ref.ID, SnapshotID: &snap.ID, Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	name := "notice-" + uuid.NewString()
	c, err := srv.queries.UpsertComponent(ctx, "pkg:npm/"+name+"@1.0.0", name, "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	doc := store.InventoryDocument{Rows: []store.InventoryRow{{ComponentID: c.ID, Labels: []byte(`{"sbom:ci":true}`)}}, LicenseAssertions: []store.InventoryLicenseAssertion{{
		ComponentID: c.ID, Binding: &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("A", 86) + "=="}, SourceKind: "inventory:npm", Occurrence: "a", Relationship: "expression", Raw: []string{"MIT"}, Licenses: []string{"MIT"},
	}}}
	if _, err = srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:ci", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	call := func(user *store.User, query, body string) *httptest.ResponseRecorder {
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req := newRepoRequest(t, user, method, "/notice-evaluations"+query, "github", org.Slug, repo.Slug)
		chi.RouteContext(req.Context()).URLParams.Add("releaseID", rel.ID.String())
		req.Body = io.NopCloser(strings.NewReader(body))
		w := httptest.NewRecorder()
		srv.handleReleaseNotices(w, req)
		return w
	}
	body := fmt.Sprintf(`{"snapshot_id":"%s","previous_revision":0,"reason":"first review"}`, snap.ID)
	if got := call(viewer, "", body); got.Code != 403 {
		t.Fatalf("viewer %d", got.Code)
	}
	if got := call(admin, "", strings.Replace(body, snap.ID.String(), uuid.NewString(), 1)); got.Code != 409 {
		t.Fatalf("wrong snapshot %d", got.Code)
	}
	if got := call(admin, "", body); got.Code != 201 || !strings.Contains(got.Body.String(), `"blocked":true`) {
		t.Fatalf("initial %d %s", got.Code, got.Body)
	}
	first := call(admin, "?revision=1", "").Body.String()
	if !strings.Contains(first, "binding_sha256") || !strings.Contains(first, "blocking") {
		t.Fatal(first)
	}
	assertions, err := srv.queries.ListSourceLicenseAssertions(ctx, org.ID, snap.ID)
	if err != nil || len(assertions) != 1 {
		t.Fatalf("assertions %v %v", assertions, err)
	}
	raw, err := json.Marshal(assertions[0].InventoryLicenseAssertion)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	mit, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	files := []notices.File{{Path: "LICENSE", Text: "Copyright (c) 2021 Example Authors\n\n" + string(mit)}}
	if err = srv.queries.UpsertLicenseResolution(ctx, repo.ID, c.ID, digest[:], "registry.npmjs.org", []string{"MIT"}, map[string]any{"files": files, "file_licenses": []string{"MIT"}}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := call(admin, "", body); got.Code != 409 {
		t.Fatalf("stale %d", got.Code)
	}
	next := strings.Replace(body, "revision\":0", "revision\":1", 1)
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- call(admin, "", next).Code }()
	}
	a, b := <-results, <-results
	if min(a, b) != 201 || max(a, b) != 409 {
		t.Fatalf("competing evaluations %d %d", a, b)
	}
	if got := call(admin, "?revision=1", "").Body.String(); got != first {
		t.Fatal("history changed after recovery")
	}
	if got := call(admin, "?revision=2", "").Body.String(); !strings.Contains(got, `"markdown"`) || !strings.Contains(got, `"blocked":false`) {
		t.Fatal(got)
	}
	if got := call(admin, "", "").Body.String(); strings.Contains(got, "payload") || strings.Count(got, "input_sha256") != 2 {
		t.Fatal(got)
	}
	if got := call(viewer, "?revision=2", ""); got.Code != 403 {
		t.Fatal("viewer read evidence")
	}
	var count int
	if err = srv.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs WHERE resource_id=$1 AND action='release.notices.evaluate' AND actor_id=$2`, rel.ID.String(), admin.ID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("audit %d %v", count, err)
	}
	for _, stmt := range []string{"UPDATE release_notice_history SET reason='edit'", "DELETE FROM release_notice_history"} {
		if _, err = srv.db.ExecContext(ctx, stmt+" WHERE release_id=$1", rel.ID); err == nil {
			t.Fatalf("permitted %s", stmt)
		}
	}
	if _, err = srv.db.ExecContext(ctx, "DELETE FROM releases WHERE id=$1", rel.ID); err != nil {
		t.Fatal(err)
	}
}

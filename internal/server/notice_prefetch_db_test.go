package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/licenseclassifier/v2/assets"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
)

func TestNoticePrefetchDeclaredPackage(t *testing.T) {
	srv, org, admin, member := newDiscoveryTestServer(t)
	ctx := t.Context()
	repo := createUploadTestRepository(t, srv, org)
	commit := strings.Repeat("a", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	name := "notice-" + uuid.NewString()[:8]
	mit, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{"name": name, "version": "1.0.0", "license": "MIT"}
	pkg, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for file, data := range map[string][]byte{"package.json": pkg, "LICENSE": append([]byte("Copyright (c) 2025 Example Authors\n\n"), mit...)} {
		if err := tw.WriteHeader(&tar.Header{Name: "package/" + file, Size: int64(len(data)), Mode: 0644}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	hash := sha512.Sum512(archive.Bytes())
	sri := "sha512-" + base64.StdEncoding.EncodeToString(hash[:])
	c, err := srv.queries.UpsertComponent(ctx, "pkg:npm/"+name+"@1.0.0", name, "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	doc := store.InventoryDocument{Rows: []store.InventoryRow{{ComponentID: c.ID, Labels: []byte(`{"sbom:ci":true}`)}}}
	for _, loc := range []string{"a", "b"} {
		doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{ComponentID: c.ID, Binding: &license.Binding{Origin: "registry.npmjs.org", Integrity: sri, Path: loc}, SourceKind: "inventory:npm", Occurrence: loc, Relationship: "expression", Raw: []string{"MIT"}, Licenses: []string{"MIT"}})
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:ci", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/orgs/github/" + org.Slug + "/repos/" + repo.Slug + "/notices"
	call := func(user *store.User, method string, want int) string {
		t.Helper()
		url := path
		if method == http.MethodPost {
			url += "/prefetch"
		}
		req := newRepoRequest(t, user, method, url+"?snapshot="+snap.ID.String(), "github", org.Slug, repo.Slug)
		rec := httptest.NewRecorder()
		if method == http.MethodPost {
			srv.handlePrefetchNotices(rec, req)
		} else {
			srv.handleGetRepoNotices(rec, req)
		}
		if rec.Code != want {
			t.Fatalf("%s got %d want %d: %s", method, rec.Code, want, rec.Body.String())
		}
		return rec.Body.String()
	}
	var calls atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/" + name + "/1.0.0":
			response := map[string]any{"name": name, "version": "1.0.0", "license": "MIT", "dist": map[string]string{"integrity": sri, "tarball": "http://" + r.Host + "/pkg.tgz"}}
			_ = json.NewEncoder(w).Encode(response)
		case "/pkg.tgz":
			_, _ = w.Write(archive.Bytes())
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()
	srv.cfg.LicenseRecovery.NpmRegistryURL = mirror.URL
	run := func() {
		t.Helper()
		if err := srv.prefetchNoticePage(ctx); err != nil {
			t.Fatal(err)
		}
	}
	call(member, http.MethodGet, http.StatusConflict)
	call(member, http.MethodPost, http.StatusForbidden)
	call(admin, http.MethodPost, http.StatusAccepted)
	run()
	if calls.Load() != 0 {
		t.Fatal("unapproved lookup")
	}
	if err := srv.queries.SaveLicenseHashChecks(ctx, []store.LicenseHashCheck{{OrgID: org.ID, RepoID: repo.ID, ComponentID: c.ID, Origin: "registry.npmjs.org", Integrity: sri, Outcome: "matched", Licenses: []string{"MIT"}, Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	// A public identity does not override the repository's shipping rules.
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Dependencies: &repoconfig.DependenciesConfig{NotShipped: []string{c.Purl}},
	})
	call(admin, http.MethodPost, http.StatusAccepted)
	run()
	if calls.Load() != 0 {
		t.Fatal("looked up an excluded component")
	}
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Dependencies: &repoconfig.DependenciesConfig{Shipped: []string{c.Purl}},
	})
	call(admin, http.MethodPost, http.StatusAccepted)
	if err := srv.recoverLicensePage(ctx); err != nil || calls.Load() != 0 {
		t.Fatalf("metadata path made %d calls: %v", calls.Load(), err)
	}
	// A lost worker leaves a bounded lease. Two workers racing after
	// expiry must not both download the same archive.
	job, err := srv.queries.ClaimNoticePrefetch(ctx, false)
	if err != nil || job == nil || job.SnapshotID != snap.ID {
		t.Fatalf("claim: %v %v", job, err)
	}
	if _, err := srv.db.ExecContext(ctx, "UPDATE notice_prefetch SET due_at=now()-interval '1 minute' WHERE snapshot_id=$1", snap.ID); err != nil {
		t.Fatal(err)
	}
	if err := srv.queries.FinishNoticePrefetch(ctx, *job, false); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- srv.prefetchNoticePage(ctx) }()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("got %d requests, want one registry read and one archive", calls.Load())
	}
	call(admin, http.MethodPost, http.StatusAccepted)
	run()
	if calls.Load() != 2 {
		t.Fatal("repeated download")
	}
	mirror.Close()
	if !strings.Contains(call(member, http.MethodGet, http.StatusOK), "Example Authors") {
		t.Fatal("missing verified text")
	}
}

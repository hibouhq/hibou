package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/licenseclassifier/v2/assets"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
)

// The notices endpoint renders stored evidence through notices.Build, the path
// the CLI uses. For the same evidence the bytes and the blocking reasons are
// the same (ADR-064 §1).
func TestRepoNoticesMatchTheCLIPathOnStoredEvidence(t *testing.T) {
	srv, org, _, member := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()
	commit := strings.Repeat("d", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	// Before inventory ingestion a download must not certify an
	// apparently empty document.
	path := "/api/v1/orgs/github/" + org.Slug + "/repos/" + repo.Slug + "/notices"
	call := func(query string) *httptest.ResponseRecorder {
		req := newRepoRequest(t, member, http.MethodGet, path+"?snapshot="+snap.ID.String()+query, "github", org.Slug, repo.Slug)
		recorder := httptest.NewRecorder()
		srv.handleGetRepoNotices(recorder, req)
		return recorder
	}
	if got := call(""); got.Code != http.StatusNotFound {
		t.Fatalf("no inventory: got %d", got.Code)
	}
	mit, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	mitText := "Copyright (c) 2021 Example Authors\n\n" + string(mit)

	suffix := uuid.NewString()[:8]
	type pkg struct {
		purl, name string
		declared   []string
		files      []store.NoticeEvidenceFile
	}
	packages := []pkg{
		{purl: "pkg:npm/with-text-" + suffix + "@1.0.0", name: "with-text-" + suffix, declared: []string{"MIT"},
			files: []store.NoticeEvidenceFile{{Path: "LICENSE", Text: mitText}, {Path: "NOTICE", Text: "Example notice\n"}}},
		{purl: "pkg:npm/declared-only-" + suffix + "@2.0.0", name: "declared-only-" + suffix, declared: []string{"MIT"}},
		{purl: "pkg:npm/unknown-" + suffix + "@3.0.0", name: "unknown-" + suffix},
	}
	doc := store.InventoryDocument{}
	ids := map[string]uuid.UUID{}
	binding := &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("A", 86) + "=="}
	for i, p := range packages {
		version := p.purl[strings.LastIndex(p.purl, "@")+1:]
		c, err := srv.queries.UpsertComponent(ctx, p.purl, p.name, version, "npm")
		if err != nil {
			t.Fatal(err)
		}
		ids[p.purl] = c.ID
		doc.Rows = append(doc.Rows, store.InventoryRow{ComponentID: c.ID, Labels: []byte(`{"sbom:notices.cdx.json":true}`)})
		assertion := store.InventoryLicenseAssertion{ComponentID: c.ID, Binding: binding, SourceKind: "inventory:npm", Occurrence: string(rune('a' + i)), Relationship: "unspecified"}
		if len(p.declared) > 0 {
			assertion.Relationship, assertion.Raw, assertion.Licenses = "expression", p.declared, p.declared
		}
		doc.LicenseAssertions = append(doc.LicenseAssertions, assertion)
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:notices", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	assertions, err := srv.queries.ListSourceLicenseAssertions(ctx, org.ID, snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range assertions {
		for _, p := range packages {
			if ids[p.purl] != a.ComponentID || len(p.files) == 0 {
				continue
			}
			raw, err := json.Marshal(a.InventoryLicenseAssertion)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(raw)
			var stored []notices.File
			for _, f := range p.files {
				stored = append(stored, notices.File{Path: f.Path, Text: f.Text})
			}
			// The shape licenserecovery writes.
			evidence := map[string]any{"origin": "registry.npmjs.org", "files": stored, "file_licenses": []string{"MIT"}}
			if err := srv.queries.UpsertLicenseResolution(ctx, repo.ID, a.ComponentID, digest[:], "registry.npmjs.org", []string{"MIT"}, evidence, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// The CLI path on the same evidence: supplied input, same Build.
	classifier, err := notices.NewClassifier()
	if err != nil {
		t.Fatal(err)
	}
	in := notices.Input{Evidence: map[string]notices.Evidence{}}
	for _, p := range packages {
		version := p.purl[strings.LastIndex(p.purl, "@")+1:]
		in.Components = append(in.Components, notices.Component{Purl: p.purl, Name: p.name, Version: version, Ecosystem: "npm"})
		if len(p.declared) == 0 && len(p.files) == 0 {
			continue
		}
		var files []notices.File
		for _, f := range p.files {
			files = append(files, notices.File{Path: f.Path, Text: f.Text})
		}
		in.Evidence[p.purl] = notices.StoredEvidence("recovered evidence", p.declared, files)
	}

	for format, contentType := range map[string]string{"markdown": "text/markdown; charset=utf-8", "text": "text/plain; charset=utf-8"} {
		in.Draft = true
		want, err := notices.Build(in, classifier, format)
		if err != nil {
			t.Fatal(err)
		}
		got := call("&draft=true&format=" + format)
		if got.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", format, got.Code, got.Body.String())
		}
		if got.Header().Get("Cache-Control") != "private, no-store" || got.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("missing response protections")
		}
		if got.Header().Get("Content-Type") != contentType {
			t.Errorf("%s: content type %q", format, got.Header().Get("Content-Type"))
		}
		if !strings.Contains(got.Body.String(), "DRAFT") || got.Body.String() != want.Rendered {
			t.Errorf("%s: API notices differ from the CLI path on the same evidence", format)
		}
		if !strings.Contains(got.Body.String(), "Copyright (c) 2021 Example Authors") || !strings.Contains(got.Body.String(), "Example notice") {
			t.Errorf("%s: recovered licence and notice text are missing from the document", format)
		}
		if got.Header().Get("X-Hibou-Notices-Gaps") != "2" {
			t.Errorf("%s: gaps header %q, want 2", format, got.Header().Get("X-Hibou-Notices-Gaps"))
		}

		blocked := call("&format=" + format)
		if blocked.Code != http.StatusConflict {
			t.Fatalf("%s default: status %d, want 409", format, blocked.Code)
		}
		var body struct {
			Data noticesBlockedResponse `json:"data"`
		}
		if err := json.Unmarshal(blocked.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(body.Data.Blocking, want.Blocking) || len(want.Blocking) == 0 {
			t.Errorf("%s default: blocking reasons\n%v\nwant\n%v", format, body.Data.Blocking, want.Blocking)
		}
	}

	if bad := call("&draft=maybe"); bad.Code != http.StatusBadRequest {
		t.Errorf("invalid draft: %d", bad.Code)
	}
	if bad := call("&format=pdf"); bad.Code != http.StatusBadRequest {
		t.Errorf("unknown format: status %d", bad.Code)
	}

	// A notices read must work without a forge loader, using the settings
	// saved during the last default-branch configuration read.
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Notices:      &repoconfig.NoticesConfig{Exclude: []repoconfig.NoticesExclude{{Purl: packages[1].purl, Reason: "first party"}}},
		Dependencies: &repoconfig.DependenciesConfig{NotShipped: []string{packages[2].purl}},
	})
	srv.repoConfigLoader = nil
	got := call("")
	if got.Code != http.StatusOK || strings.Contains(got.Body.String(), "DRAFT") || !strings.Contains(got.Body.String(), "Example notice") || strings.Contains(got.Body.String(), packages[1].name) || strings.Contains(got.Body.String(), packages[2].name) {
		t.Fatalf("stored notice settings: %d %.300s", got.Code, got.Body.String())
	}

	// Exercise the shared classifier and force every transaction to use its
	// own connection for all reads. A pool lookup inside it would stall.
	prev := srv.db.Stats().MaxOpenConnections
	srv.db.SetMaxOpenConns(1)
	defer srv.db.SetMaxOpenConns(prev)
	deadline := time.Now().Add(10 * time.Second)
	const readers = 4
	results := make(chan *httptest.ResponseRecorder, readers)
	for range readers {
		req := newRepoRequest(t, member, http.MethodGet, path+"?snapshot="+snap.ID.String(), "github", org.Slug, repo.Slug)
		reqCtx, cancel := context.WithDeadline(req.Context(), deadline)
		go func() {
			defer cancel()
			rec := httptest.NewRecorder()
			srv.handleGetRepoNotices(rec, req.WithContext(reqCtx))
			results <- rec
		}()
	}
	for range readers {
		rec := <-results
		if rec.Code != http.StatusOK || rec.Body.String() != got.Body.String() {
			t.Errorf("concurrent read: %d, expected identical notices", rec.Code)
		}
	}
}

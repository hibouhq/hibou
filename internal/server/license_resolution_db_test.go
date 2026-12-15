package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/objstore"
	"github.com/hibouhq/hibou/internal/store"
)

func TestLicenseReplayRebuiltUnavailableAndCounts(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	ctx := t.Context()
	obj, err := objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv.objStore = obj

	repo := createUploadTestRepository(t, srv, org)
	ref, err := srv.queries.CreateRef(ctx, repo.ID, "main", store.RefTypeBranch, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	snap1, err := srv.queries.CreateSnapshot(ctx, ref.ID, "sha-r1", store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	snap2, err := srv.queries.CreateSnapshot(ctx, ref.ID, "sha-r2", store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}

	purl := "pkg:npm/replay-pkg-" + uuid.NewString()[:8] + "@1.0.0"
	comp, err := srv.queries.UpsertComponent(ctx, purl, "replay-pkg", "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}

	sbomBytes := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","bom-ref":"c1","name":"replay-pkg","version":"1.0.0","purl":` + jsonString(t, purl) + `,"licenses":[{"license":{"id":"MIT"}}]}]}`)
	sum := sha256.Sum256(sbomBytes)
	key1 := "sboms/" + uuid.NewString() + ".cdx.json"
	if err := obj.Put(ctx, key1, strings.NewReader(string(sbomBytes)), "application/json"); err != nil {
		t.Fatal(err)
	}
	format := "cyclonedx-json"
	sha1 := hex.EncodeToString(sum[:])
	art1, err := srv.queries.CreateSnapshotArtifact(ctx, store.CreateSnapshotArtifactParams{
		SnapshotID: snap1.ID, Kind: "sbom", Format: &format, ObjectKey: key1,
		SHA256: &sha1, SizeBytes: int64(len(sbomBytes)), Filename: "bom.cdx.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap1.ID, "sbom:bom.cdx.json", &art1.ID, nil, store.InventoryDocument{
		Rows: []store.InventoryRow{{ComponentID: comp.ID}},
	}); err != nil {
		t.Fatal(err)
	}

	sha2 := strings.Repeat("0", 64)
	art2, err := srv.queries.CreateSnapshotArtifact(ctx, store.CreateSnapshotArtifactParams{
		SnapshotID: snap2.ID, Kind: "sbom", Format: &format, ObjectKey: "sboms/missing-" + uuid.NewString() + ".cdx.json",
		SHA256: &sha2, SizeBytes: 10, Filename: "missing.cdx.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap2.ID, "sbom:missing.cdx.json", &art2.ID, nil, store.InventoryDocument{
		Rows: []store.InventoryRow{{ComponentID: comp.ID}},
	}); err != nil {
		t.Fatal(err)
	}

	// Reset replay state to NULL so pending replay picks up both pre-migration-style sources.
	if _, err := srv.db.ExecContext(ctx, `UPDATE inventory_sources SET license_replay_state=NULL WHERE snapshot_id IN ($1,$2)`, snap1.ID, snap2.ID); err != nil {
		t.Fatal(err)
	}

	if err := srv.replayLicensePage(ctx); err != nil {
		t.Fatalf("replayLicensePage: %v", err)
	}

	comps, err := srv.queries.ListComponentsBySnapshot(ctx, snap1.ID)
	if err != nil || len(comps) != 1 || !slices.Equal(comps[0].Licenses, []string{"MIT"}) {
		t.Fatalf("replayed snap1 components = %+v err=%v", comps, err)
	}

	counts, err := srv.queries.LicenseReplayCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]int64{}
	for _, c := range counts {
		if c.OrgID == org.ID {
			states[c.State] = c.Count
		}
	}
	if states["rebuilt"] < 1 || states["unavailable"] < 1 {
		t.Fatalf("replay counts for org %s = %+v, want rebuilt>=1 and unavailable>=1", org.ID, states)
	}
}

func TestLicenseRecoveryEndToEnd(t *testing.T) {
	srv, org, admin, _ := newDiscoveryTestServer(t)
	ctx := t.Context()
	repo := createUploadTestRepository(t, srv, org)
	commit := strings.Repeat("a", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}

	suffix := uuid.NewString()[:8]
	okName := "recover-ok-" + suffix
	badName := "recover-bad-" + suffix
	cOK, err := srv.queries.UpsertComponent(ctx, "pkg:npm/"+okName+"@1.0.0", okName, "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	cBad, err := srv.queries.UpsertComponent(ctx, "pkg:npm/"+badName+"@1.0.0", badName, "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}

	doc := store.InventoryDocument{
		Rows: []store.InventoryRow{{ComponentID: cOK.ID}, {ComponentID: cBad.ID}},
		LicenseAssertions: []store.InventoryLicenseAssertion{
			{ComponentID: cOK.ID, Binding: &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-n7u7Wg8yn5eC4jVvpB2Jz5s2lDJ8GpNNavKp3y1/k2zoNxf7UTGWpM5VSEcXCM1xNMKumbPDV7yrsur8e5t1cA=="}, SourceKind: "inventory:npm", Occurrence: "1", Relationship: "unspecified"},
			{ComponentID: cBad.ID, Binding: &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-+dkw8zJ/SgaD6IJf5hjUwzG6IsYpTHUZgBK23gxn1TkMP871i4gGsC2azKI+leN2bbedMREO6nSD2C8q/CsLoQ=="}, SourceKind: "inventory:npm", Occurrence: "2", Relationship: "unspecified"},
		},
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:rec-e2e", nil, nil, doc); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	var badReturnsMatch atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/" + okName + "/1.0.0":
			_, _ = w.Write([]byte(`{"name":` + jsonString(t, okName) + `,"version":"1.0.0","license":"Apache-2.0","dist":{"integrity":"sha512-n7u7Wg8yn5eC4jVvpB2Jz5s2lDJ8GpNNavKp3y1/k2zoNxf7UTGWpM5VSEcXCM1xNMKumbPDV7yrsur8e5t1cA=="}}`))
		case "/" + badName + "/1.0.0":
			integrity := "sha512-SoDN1KTIIw7BrNLOO2E5gZ6RT0203EbsYh0K3YjV4wVLQ4NZusWZ/B4QHaOenS/iO5/dViWJP2p5+YIScDRiKg=="
			if badReturnsMatch.Load() {
				integrity = "sha512-+dkw8zJ/SgaD6IJf5hjUwzG6IsYpTHUZgBK23gxn1TkMP871i4gGsC2azKI+leN2bbedMREO6nSD2C8q/CsLoQ=="
			}
			_, _ = w.Write([]byte(`{"name":` + jsonString(t, badName) + `,"version":"1.0.0","license":"MIT","dist":{"integrity":` + jsonString(t, integrity) + `}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	// Offline / no routes: zero HTTP requests.
	if err := srv.recoverLicensePage(ctx); err != nil {
		t.Fatalf("offline recoverLicensePage: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("offline mode made %d requests, want 0", calls.Load())
	}

	// Enable npm route and recover.
	srv.cfg.LicenseRecovery.NpmRegistryURL = ts.URL
	if err := srv.recoverLicensePage(ctx); err != nil || calls.Load() != 0 {
		t.Fatalf("unapproved lookup %d %v", calls.Load(), err)
	}
	listLookups := func(approved string) []store.LicenseApproval {
		t.Helper()
		req := newOrgRequest(t, admin, http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/licenses/lookups?q="+okName+"&approved="+approved, "github", org.Slug)
		rec := httptest.NewRecorder()
		srv.handleLicenseLookups(rec, req)
		var response struct {
			Data struct{ Items []store.LicenseApproval }
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &response) != nil || len(response.Data.Items) != 1 {
			t.Fatalf("suggestions: %d %s", rec.Code, rec.Body.String())
		}
		return response.Data.Items
	}
	items := listLookups("false")
	setLookup := func(item store.LicenseApproval, allow bool, want int) {
		t.Helper()
		req := newOrgRequest(t, admin, http.MethodPut, "/api/v1/orgs/github/"+org.Slug+"/licenses/lookups", "github", org.Slug)
		data, _ := json.Marshal(map[string]any{"items": []store.LicenseApproval{item}, "allow": allow})
		req.Body = io.NopCloser(strings.NewReader(string(data)))
		rec := httptest.NewRecorder()
		srv.handleLicenseLookups(rec, req)
		if rec.Code != want {
			t.Fatalf("lookup %d %s", rec.Code, rec.Body.String())
		}
	}
	altered := items[0]
	altered.PURL = "pkg:npm/other@1.0.0"
	setLookup(altered, true, 409)
	setLookup(items[0], true, 200)
	approved, err := srv.queries.ApprovedPackages(ctx, []uuid.UUID{snap.ID})
	if err != nil || len(approved) != 1 || approved[0].PURL != cOK.Purl {
		t.Fatalf("approval %v %v", approved, err)
	}
	setLookup(listLookups("true")[0], false, 200)
	if err := srv.recoverLicensePage(ctx); err != nil || calls.Load() != 0 {
		t.Fatalf("revoked lookup %v %d", err, calls.Load())
	}
	choices, _, err := srv.queries.LicenseApprovals(ctx, org.ID, false, suffix, 0)
	if err != nil || len(choices) != 2 {
		t.Fatalf("expected both packages for approval: %v %v", choices, err)
	}
	for _, choice := range choices {
		setLookup(choice, true, 200)
	}
	if !srv.licensePending(ctx, snap.ID, []uuid.UUID{cOK.ID, cBad.ID}) {
		t.Fatal("approved recovery did not enter pending")
	}
	if _, err := srv.db.ExecContext(ctx, "UPDATE license_gate_waits SET deadline=now()-interval '1 second' WHERE snapshot_id=$1", snap.ID); err != nil {
		t.Fatal(err)
	}
	if srv.licensePending(ctx, snap.ID, []uuid.UUID{cOK.ID}) {
		t.Fatal("recompute extended the deadline")
	}
	due, err := srv.queries.ExpireLicenseWaits(ctx)
	if err != nil || !slices.Contains(due, repo.ID) {
		t.Fatalf("missing deadline recompute %v %v", due, err)
	}
	due, err = srv.queries.ExpireLicenseWaits(ctx)
	if err != nil || slices.Contains(due, repo.ID) {
		t.Fatalf("duplicate deadline recompute %v %v", due, err)
	}
	if err := srv.recoverLicensePage(ctx); err != nil {
		t.Fatalf("recoverLicensePage: %v", err)
	}
	if calls.Load() == 0 {
		t.Fatal("expected HTTP recovery requests")
	}

	comps, err := srv.queries.ListComponentsBySnapshot(ctx, snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[uuid.UUID][]string{}
	for _, c := range comps {
		byID[c.ID] = c.Licenses
	}
	if !slices.Equal(byID[cOK.ID], []string{"Apache-2.0"}) {
		t.Fatalf("recover-ok licenses = %v, want [Apache-2.0]", byID[cOK.ID])
	}
	if len(byID[cBad.ID]) != 0 {
		t.Fatalf("recover-bad licenses = %v, want empty on integrity_mismatch", byID[cBad.ID])
	}

	var reason string
	if err := srv.db.QueryRowContext(ctx, `SELECT COALESCE(evidence->>'reason','') FROM license_resolutions WHERE repo_id=$1 AND component_id=$2`, repo.ID, cBad.ID).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason != "integrity_mismatch" {
		t.Fatalf("stored reason = %q, want integrity_mismatch", reason)
	}

	// Even if registry later returns matching integrity, unexpired integrity_mismatch stays intact.
	badReturnsMatch.Store(true)
	if err := srv.recoverLicensePage(ctx); err != nil {
		t.Fatalf("second recoverLicensePage: %v", err)
	}
	comps, err = srv.queries.ListComponentsBySnapshot(ctx, snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range comps {
		if c.ID == cBad.ID && len(c.Licenses) != 0 {
			t.Fatalf("integrity_mismatch was cleared on second pass: %v", c.Licenses)
		}
	}
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLicenseReplayInvalidDocumentIsTerminal(t *testing.T) {
	srv, _, _, _ := newDiscoveryTestServer(t)
	obj, err := objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv.objStore = obj
	data := "{"
	sum := sha256.Sum256([]byte(data))
	if err := obj.Put(t.Context(), "invalid.json", strings.NewReader(data), "application/json"); err != nil {
		t.Fatal(err)
	}
	var source store.ReplaySource
	source.Key = "invalid.json"
	source.SHA256 = hex.EncodeToString(sum[:])
	source.SetID.Valid = true
	source.Format = "cyclonedx-json"
	claims, state, err := srv.originalLicenseClaims(t.Context(), source)
	if err != nil || state != "unavailable" || claims != nil {
		t.Fatalf("invalid replay %v %q %v", claims, state, err)
	}
}

func TestLicenseLookupBatchAndVersionRefresh(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()
	commit := strings.Repeat("b", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	const sri = "sha512-n7u7Wg8yn5eC4jVvpB2Jz5s2lDJ8GpNNavKp3y1/k2zoNxf7UTGWpM5VSEcXCM1xNMKumbPDV7yrsur8e5t1cA=="
	doc := store.InventoryDocument{}
	add := func(name, version, path string) {
		c, err := srv.queries.UpsertComponent(ctx, "pkg:npm/"+name+"@"+version, name, version, "npm")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(doc.Rows, func(r store.InventoryRow) bool { return r.ComponentID == c.ID }) {
			doc.Rows = append(doc.Rows, store.InventoryRow{ComponentID: c.ID})
		}
		doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{ComponentID: c.ID, Binding: &license.Binding{Origin: "registry.npmjs.org", Integrity: sri, Path: path}, SourceKind: "inventory:npm", Occurrence: path, Relationship: "unspecified", Licenses: []string{"MIT"}, Raw: []string{"MIT"}})
	}
	add("example", "1.0.0", "a")
	add("example", "1.0.0", "b")
	add("example", "2.0.0", "c")
	add("example", "3.0.0", "d")
	add("second", "1.0.0", "e")
	add("amber-internal", "1.0.0", "f")
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:batch", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	items, _, err := srv.queries.LicenseApprovals(ctx, org.ID, false, "", 0)
	if err != nil || len(items) != 3 {
		t.Fatalf("grouped choices %v %v", items, err)
	}
	items = items[1:]
	stale := slices.Clone(items)
	stale[1].ComponentID = uuid.New()
	if ok, err := srv.queries.SetLicenseApprovals(ctx, org.ID, stale, true); err != nil || ok {
		t.Fatalf("stale batch %v %v", ok, err)
	}
	check := func(want int) {
		t.Helper()
		got, err := srv.queries.ApprovedPackages(ctx, []uuid.UUID{snap.ID})
		if err != nil || len(got) != want {
			t.Fatalf("approved %v want %d err %v", got, want, err)
		}
		for _, item := range got {
			if strings.Contains(item.PURL, "amber") || strings.Contains(item.PURL, "3.0.0") {
				t.Fatalf("unverified %s", item.PURL)
			}
		}
	}
	check(0)
	if ok, err := srv.queries.SetLicenseApprovals(ctx, org.ID, items, true); err != nil || !ok {
		t.Fatalf("batch %v %v", ok, err)
	}
	check(2)
	var requests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/example" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"name":"example","versions":{"2.0.0":{"name":"example","version":"2.0.0","dist":{"integrity":"`+sri+`"},"license":"ISC"},"3.0.0":{"name":"example","version":"3.0.0","dist":{"integrity":"wrong"}}}}`)
	}))
	defer ts.Close()
	srv.cfg.LicenseRecovery.NpmRegistryURL = ts.URL
	if err := srv.recoverLicensePage(ctx); err != nil {
		t.Fatal(err)
	}
	check(3)
	if requests.Load() != 1 {
		t.Fatalf("expected one name-only registry request, got %d", requests.Load())
	}
	if ok, err := srv.queries.SetLicenseApprovals(ctx, org.ID, items, false); err != nil || !ok {
		t.Fatalf("revoke %v %v", ok, err)
	}
	check(0)
}

func TestLicenseHashDiscovery(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()
	commit := strings.Repeat("c", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	doc := store.InventoryDocument{}
	for i, name := range []string{"example", "amber", "private", "unknown", "git"} {
		c, err := srv.queries.UpsertComponent(ctx, "pkg:cargo/"+name+"@1.2.3", name, "1.2.3", "cargo")
		if err != nil {
			t.Fatal(err)
		}
		doc.Rows = append(doc.Rows, store.InventoryRow{ComponentID: c.ID})
		b := license.Binding{Origin: []string{"crates.io", "crates.io", "private", "unknown", "github.com"}[i], Integrity: strings.Repeat("0", 64)}
		doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{ComponentID: c.ID, Binding: &b, SourceKind: "inventory:cargo", Occurrence: name, Relationship: "unspecified"})
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:hash", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v3/query" || r.URL.Query().Get("hash.type") != "SHA256" || r.URL.Query().Get("hash.value") != base64.StdEncoding.EncodeToString(make([]byte, 32)) || len(r.URL.Query()) != 2 {
			t.Errorf("unexpected request %s", r.URL)
		}
		_, _ = io.WriteString(w, `{"results":[{"version":{"versionKey":{"system":"CARGO","name":"example","version":"1.2.3"},"licenses":["MIT"]}}]}`)
	}))
	defer ts.Close()
	cfg := &srv.cfg.DepsDev
	cfg.URL = ts.URL
	cfg.PrivateNamespaces = []string{"pkg:cargo/amber"}
	cfg.HashLookup = true
	cfg.Enabled = false
	if err := srv.recoverLicenseHashes(ctx); err != nil || calls.Load() != 0 {
		t.Fatalf("disabled: %v", err)
	}
	cfg.Enabled = true
	heads, err := srv.queries.LicenseHashHeads(ctx)
	if err != nil || !slices.Contains(heads, snap.ID) {
		t.Fatalf("missing head %v", err)
	}
	if !srv.licensePending(ctx, snap.ID, []uuid.UUID{doc.Rows[0].ComponentID}) {
		t.Fatal("not pending")
	}
	for range 2 {
		if err := srv.checkLicenseHashes(ctx, []uuid.UUID{snap.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d", calls.Load())
	}
	got, err := srv.queries.ApprovedPackages(ctx, []uuid.UUID{snap.ID})
	if err != nil || len(got) != 1 || got[0].PURL != "pkg:cargo/example@1.2.3" {
		t.Fatalf("approved: %v %v", got, err)
	}
	comps, err := srv.queries.ListComponentsBySnapshot(ctx, snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range comps {
		if (c.ID == doc.Rows[0].ComponentID) != slices.Equal(c.Licenses, []string{"MIT"}) {
			t.Fatalf("license %v", c)
		}
	}
	if err := srv.queries.PurgeLicenseProviderMetadata(ctx, "depsdev"); err != nil {
		t.Fatal(err)
	}
	got, err = srv.queries.ApprovedPackages(ctx, []uuid.UUID{snap.ID})
	if err != nil || len(got) != 0 {
		t.Fatalf("purge: %v %v", got, err)
	}
	checks, err := srv.queries.LicenseHashCandidates(ctx, []uuid.UUID{snap.ID}, nil, 10)
	if err != nil || len(checks) != 2 {
		t.Fatalf("candidates %v %v", checks, err)
	}
	// Shared test databases can outlive a process. Scope cleanup to this fixture
	// so its simulated provider backoff cannot block subsequent worker tests.
	t.Cleanup(func() {
		if _, err := srv.db.Exec("DELETE FROM license_hash_checks WHERE repo_id=$1", repo.ID); err != nil {
			t.Error(err)
		}
	})
	checks[0].Outcome = "throttled"
	checks[0].Expires = time.Now().Add(2 * time.Minute)
	if err := srv.queries.SaveLicenseHashChecks(ctx, checks[:1]); err != nil {
		t.Fatal(err)
	}
	if err := srv.checkLicenseHashes(ctx, []uuid.UUID{snap.ID}); err != nil || calls.Load() != 1 {
		t.Fatalf("backoff %v calls %d", err, calls.Load())
	}
}

func TestLicenseHashAdditionalEcosystems(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()
	commit := strings.Repeat("a", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, "main", store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	doc := store.InventoryDocument{}
	type artifact struct{ purl, origin, system, name, spdx string }
	replies := map[string]artifact{}
	expected := map[string]string{}
	for i, pkg := range []artifact{
		{"pkg:pypi/requests@1.2.3", "pypi", "PYPI", "requests", "Apache-2.0"},
		{"pkg:gem/rake@1.2.3", "rubygems", "RUBYGEMS", "rake", "MIT"},
		{"pkg:maven/junit/junit@1.2.3", "maven", "MAVEN", "junit:junit", "non-standard"},
		{"pkg:maven/org.example/widget@1.2.3", "maven", "MAVEN", "org.example:widget", "Apache-2.0"},
		{"pkg:nuget/Newtonsoft.Json@1.2.3", "nuget", "NUGET", "newtonsoft.json", "MIT"},
	} {
		digest := sha256.Sum256([]byte(pkg.name))
		integrity := hex.EncodeToString(digest[:])
		algorithm := "SHA256"
		value := base64.StdEncoding.EncodeToString(digest[:])
		if i >= 3 {
			algorithm = "SHA512"
			value = base64.StdEncoding.EncodeToString(append(digest[:], digest[:]...))
			integrity = "sha512-" + value
		}
		replies[algorithm+value] = pkg
		if pkg.spdx != "non-standard" {
			expected[pkg.purl] = pkg.spdx
		}
		c, err := srv.queries.UpsertComponent(ctx, pkg.purl, pkg.name, "1.2.3", pkg.origin)
		if err != nil {
			t.Fatal(err)
		}
		doc.Rows = append(doc.Rows, store.InventoryRow{ComponentID: c.ID})
		doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{ComponentID: c.ID, Binding: &license.Binding{Origin: pkg.origin, Integrity: integrity}, SourceKind: "inventory:fixture", Occurrence: pkg.name, Relationship: "unspecified"})
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:additional", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		pkg, ok := replies[q.Get("hash.type")+q.Get("hash.value")]
		if !ok || len(q) != 2 || r.URL.Path != "/v3/query" {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{map[string]any{"version": map[string]any{"versionKey": map[string]string{"system": pkg.system, "name": pkg.name, "version": "1.2.3"}, "licenses": []string{pkg.spdx}}}}})
	}))
	defer ts.Close()
	srv.cfg.DepsDev.URL = ts.URL
	srv.cfg.DepsDev.Enabled = true
	srv.cfg.DepsDev.HashLookup = true
	var requests atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/junit/junit/1.2.3/junit-1.2.3.pom" {
			t.Errorf("unexpected registry request %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`<project><groupId>junit</groupId><artifactId>junit</artifactId><version>1.2.3</version><licenses><license><name>Eclipse Public License 1.0</name></license></licenses></project>`))
	}))
	defer registry.Close()
	cfg := &srv.cfg.LicenseRecovery
	cfg.MavenRegistryURL = registry.URL
	cfg.PyPIRegistryURL = registry.URL
	cfg.RubyGemsRegistryURL = registry.URL
	cfg.NuGetRegistryURL = registry.URL
	recoverPage := func(want int32) {
		t.Helper()
		if err := srv.recoverLicensePage(ctx); err != nil {
			t.Fatal(err)
		}
		if requests.Load() != want {
			t.Fatalf("registry requests=%d, want %d", requests.Load(), want)
		}
	}
	recoverPage(0)
	for range 2 {
		if err := srv.checkLicenseHashes(ctx, []uuid.UUID{snap.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if int(calls.Load()) != len(replies) {
		t.Fatalf("calls=%d", calls.Load())
	}
	comps, err := srv.queries.ListComponentsBySnapshot(ctx, snap.ID)
	if err != nil || len(comps) != len(replies) {
		t.Fatalf("components %v err %v", comps, err)
	}
	for _, c := range comps {
		if strings.Join(c.Licenses, ",") != expected[c.Purl] {
			t.Errorf("%s licenses=%v", c.Purl, c.Licenses)
		}
	}

	srv.cfg.DepsDev.HashLookup = false
	recoverPage(0)
	srv.cfg.DepsDev.HashLookup = true
	recoverPage(1)
	recoverPage(1)
	comps, err = srv.queries.ListComponentsBySnapshot(ctx, snap.ID)
	if err != nil || len(comps) != len(replies) {
		t.Fatalf("components %v err %v", comps, err)
	}
	expected["pkg:maven/junit/junit@1.2.3"] = "EPL-1.0"
	for _, c := range comps {
		if strings.Join(c.Licenses, ",") != expected[c.Purl] {
			t.Errorf("after recovery %s licenses=%v", c.Purl, c.Licenses)
		}
	}
}

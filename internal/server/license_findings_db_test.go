package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hibouhq/hibou/internal/incident"
	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
)

func TestSparseLicenseFindingsAndProductPosture(t *testing.T) {
	srv, org, _, member := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()
	commit := strings.Repeat("f", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}

	mitComp, err := srv.queries.UpsertComponent(ctx, "pkg:golang/example.com/ok@v1.0.0", "ok", "v1.0.0", "golang")
	if err != nil {
		t.Fatal(err)
	}
	gplComp, err := srv.queries.UpsertComponent(ctx, "pkg:golang/example.com/gpllib@v1.2.0", "gpllib", "v1.2.0", "golang")
	if err != nil {
		t.Fatal(err)
	}

	binding := &license.Binding{Origin: "proxy.golang.org", Integrity: "h1:abcdef"}
	doc := store.InventoryDocument{
		Rows: []store.InventoryRow{
			{ComponentID: mitComp.ID, Labels: []byte(`{"module:cmd/agent":true,"path:cmd/agent/go.mod":true}`)},
			{ComponentID: gplComp.ID, Labels: []byte(`{"module:cmd/agent":true,"path:cmd/agent/go.mod":true,"module:cmd/server":true,"path:cmd/server/go.mod":true}`)},
		},
		LicenseAssertions: []store.InventoryLicenseAssertion{
			{ComponentID: mitComp.ID, Binding: binding, SourceKind: "inventory:go", Occurrence: "a", Relationship: "expression", Raw: []string{"MIT"}, Licenses: []string{"MIT"}},
			{ComponentID: gplComp.ID, Binding: binding, SourceKind: "inventory:go", Occurrence: "b", Relationship: "expression", Raw: []string{"GPL-3.0-only"}, Licenses: []string{"GPL-3.0-only"}},
		},
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "depinventory:go", nil, nil, doc); err != nil {
		t.Fatal(err)
	}

	// Compliant MIT-only inventory produces zero license findings.
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Version:      repoconfig.CurrentVersion,
		Distribution: "proprietary-network",
	})
	if err := srv.syncLicenseFindingsForSnapshot(ctx, snap.ID); err != nil {
		t.Fatalf("sync compliant: %v", err)
	}
	var count int
	if err := srv.db.QueryRowContext(ctx, `SELECT count(*) FROM vulnerabilities WHERE snapshot_id=$1 AND type='license'`, snap.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("compliant license findings = %d err=%v, want 0", count, err)
	}

	// Multi-product config: shared gpllib is denied in agent (proprietary-distributed)
	// and allowed in cloud (proprietary-network).
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Version:     repoconfig.CurrentVersion,
		ProductsSet: true,
		Products: []repoconfig.ProductConfig{
			{ID: "agent", Tags: repoconfig.TagPatterns{"agent/v*"}, Distribution: "proprietary-distributed", Paths: []string{"cmd/agent/**"}},
			{ID: "cloud", Tags: repoconfig.TagPatterns{"cloud/v*"}, Distribution: "proprietary-network", Paths: []string{"cmd/server/**"}},
		},
	})
	if err := srv.syncLicenseFindingsForSnapshot(ctx, snap.ID); err != nil {
		t.Fatalf("sync multi-product: %v", err)
	}

	var gotFP, gotType string
	if err := srv.db.QueryRowContext(ctx, `SELECT type::text, fingerprint FROM vulnerabilities WHERE snapshot_id=$1 AND type='license'`, snap.ID).Scan(&gotType, &gotFP); err != nil {
		t.Fatalf("query license finding: %v", err)
	}
	wantFP := license.ProductFingerprint("agent", "pkg:golang/example.com/gpllib@v1.2.0", "GPL-3.0-only")
	if gotType != "license" || gotFP != wantFP {
		t.Fatalf("finding = (%q, %q), want (license, %q)", gotType, gotFP, wantFP)
	}
	if got := incident.DeriveKind(incident.Rule{Match: "type:license"}, incident.FindingFacts{Type: gotType}); got != incident.KindPolicyBreach {
		t.Fatalf("incident kind = %q, want %q", got, incident.KindPolicyBreach)
	}

	// Repo and org posture endpoints return persisted postures without forge calls.
	srv.forges = nil
	repoReq := newRepoRequest(t, member, http.MethodGet, "/products/posture", "github", org.Slug, repo.Slug)
	repoRec := httptest.NewRecorder()
	srv.handleGetRepoProductPosture(repoRec, repoReq)
	if repoRec.Code != http.StatusOK {
		t.Fatalf("repo posture = %d %s", repoRec.Code, repoRec.Body.String())
	}
	var postureResp struct {
		Data []store.RepoProductPosture `json:"data"`
	}
	if err := json.Unmarshal(repoRec.Body.Bytes(), &postureResp); err != nil || len(postureResp.Data) != 2 {
		t.Fatalf("repo posture body = %s err=%v", repoRec.Body.String(), err)
	}
	if postureResp.Data[0].ProductID != "agent" || postureResp.Data[0].ContaminatedCount != 1 || postureResp.Data[1].ProductID != "cloud" || postureResp.Data[1].ContaminatedCount != 0 {
		t.Fatalf("unexpected repo postures = %+v", postureResp.Data)
	}

	orgReq := newOrgRequest(t, member, http.MethodGet, "/products/posture?contaminated=true&distribution=proprietary-distributed", "github", org.Slug)
	orgRec := httptest.NewRecorder()
	srv.handleGetOrgProductPosture(orgRec, orgReq)
	if orgRec.Code != http.StatusOK {
		t.Fatalf("org posture = %d %s", orgRec.Code, orgRec.Body.String())
	}
	postureResp.Data = nil
	if err := json.Unmarshal(orgRec.Body.Bytes(), &postureResp); err != nil || len(postureResp.Data) != 1 || postureResp.Data[0].ProductID != "agent" {
		t.Fatalf("org posture body = %s err=%v", orgRec.Body.String(), err)
	}

	// Resolving via LicenseRef-Commercial clears the sparse finding and posture count.
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Version:     repoconfig.CurrentVersion,
		ProductsSet: true,
		Products: []repoconfig.ProductConfig{
			{ID: "agent", Tags: repoconfig.TagPatterns{"agent/v*"}, Distribution: "proprietary-distributed", Paths: []string{"cmd/agent/**"}},
			{ID: "cloud", Tags: repoconfig.TagPatterns{"cloud/v*"}, Distribution: "proprietary-network", Paths: []string{"cmd/server/**"}},
		},
		Licenses: &repoconfig.LicensesConfig{
			Overrides: []repoconfig.LicenseOverride{{
				Purl:    "pkg:golang/example.com/gpllib@v1.2.0",
				License: "LicenseRef-Commercial",
				Reason:  "Commercial license #7",
			}},
		},
	})
	if err := srv.syncLicenseFindingsForSnapshot(ctx, snap.ID); err != nil {
		t.Fatalf("sync cleared: %v", err)
	}
	if err := srv.db.QueryRowContext(ctx, `SELECT count(*) FROM vulnerabilities WHERE snapshot_id=$1 AND type='license'`, snap.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("cleared license findings = %d err=%v, want 0", count, err)
	}
	postures, err := srv.queries.ListOrgProductPostures(ctx, org.ID, true, "")
	if err != nil || len(postures) != 0 {
		t.Fatalf("cleared org contaminated postures = %+v err=%v", postures, err)
	}
}

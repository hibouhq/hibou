package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/incident"
	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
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

func TestLicenseContaminationIncidentOptInToggle(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	ctx := t.Context()

	ingestGPL := func(repo *store.Repository, refName string, refType store.RefType) *store.Snapshot {
		commit := strings.Repeat("a", 40)
		ref, err := srv.queries.UpsertRef(ctx, repo.ID, refName, refType, store.UpsertRefOptions{LatestCommitSHA: &commit})
		if err != nil {
			t.Fatal(err)
		}
		snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
		if err != nil {
			t.Fatal(err)
		}
		comp, err := srv.queries.UpsertComponent(ctx, "pkg:golang/example.com/gpl-inc@v1.0.0", "gpl-inc", "v1.0.0", "golang")
		if err != nil {
			t.Fatal(err)
		}
		binding := &license.Binding{Origin: "proxy.golang.org", Integrity: "h1:optintoggle"}
		doc := store.InventoryDocument{
			Rows: []store.InventoryRow{{ComponentID: comp.ID}},
			LicenseAssertions: []store.InventoryLicenseAssertion{{
				ComponentID:  comp.ID,
				Binding:      binding,
				SourceKind:   "inventory:go",
				Occurrence:   "go.mod",
				Relationship: "expression",
				Raw:          []string{"GPL-3.0-only"},
				Licenses:     []string{"GPL-3.0-only"},
			}},
		}
		if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "depinventory:go", nil, nil, doc); err != nil {
			t.Fatal(err)
		}
		srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
			Version:      repoconfig.CurrentVersion,
			Distribution: "proprietary-distributed",
		})
		if err := srv.syncLicenseFindingsForSnapshot(ctx, snap.ID); err != nil {
			t.Fatalf("sync license findings: %v", err)
		}
		return snap
	}

	// Repo 1: contamination only on default branch (no release yet).
	defaultOnlyRepo := createUploadTestRepository(t, srv, org)
	ingestGPL(defaultOnlyRepo, defaultOnlyRepo.DefaultBranch, store.RefTypeBranch)

	// Repo 2: contamination on a shipped release tag.
	releasedRepo := createUploadTestRepository(t, srv, org)
	releaseSnap := ingestGPL(releasedRepo, "v1.0.0", store.RefTypeTag)
	if _, err := srv.queries.UpsertRelease(ctx, store.UpsertReleaseParams{
		RepoID:     releasedRepo.ID,
		RefID:      releaseSnap.RefID,
		SnapshotID: &releaseSnap.ID,
		Version:    "v1.0.0",
		ProductID:  "default",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Off by default: neither repo opens incidents.
	if n, err := srv.sweepIncidentRules(ctx, defaultOnlyRepo.ID); err != nil || n != 0 {
		t.Fatalf("default-off default branch sweep = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := srv.sweepIncidentRules(ctx, releasedRepo.ID); err != nil || n != 0 {
		t.Fatalf("default-off released sweep = (%d, %v), want (0, nil)", n, err)
	}

	// 2. "released" opens a KindPolicyBreach incident on shipped releases only.
	if _, err := srv.queries.UpdateOrganizationSettings(ctx, org.ID, json.RawMessage(`{"license_contamination_incidents":"released"}`)); err != nil {
		t.Fatal(err)
	}
	if n, err := srv.sweepIncidentRules(ctx, defaultOnlyRepo.ID); err != nil || n != 0 {
		t.Fatalf("released-only default branch sweep = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := srv.sweepIncidentRules(ctx, releasedRepo.ID); err != nil || n != 1 {
		t.Fatalf("released-only released sweep = (%d, %v), want (1, nil)", n, err)
	}

	wantFP := license.ProductFingerprint("default", "pkg:golang/example.com/gpl-inc@v1.0.0", "GPL-3.0-only")
	inc, err := srv.queries.Incidents().FindIncidentForSubject(ctx, dbgen.FindIncidentForSubjectParams{
		OrgID:       org.ID,
		RepoID:      uuid.NullUUID{UUID: releasedRepo.ID, Valid: true},
		Kind:        incident.KindPolicyBreach,
		SubjectType: incident.SubjectFinding,
		SubjectID:   wantFP,
	})
	if err != nil {
		t.Fatalf("FindIncidentForSubject(released): %v", err)
	}
	if inc.Kind != incident.KindPolicyBreach {
		t.Fatalf("incident kind = %q, want %q", inc.Kind, incident.KindPolicyBreach)
	}

	// 3. "default_and_released" also opens on the default-branch-only repo.
	if _, err := srv.queries.UpdateOrganizationSettings(ctx, org.ID, json.RawMessage(`{"license_contamination_incidents":"default_and_released"}`)); err != nil {
		t.Fatal(err)
	}
	if n, err := srv.sweepIncidentRules(ctx, defaultOnlyRepo.ID); err != nil || n != 1 {
		t.Fatalf("default_and_released default branch sweep = (%d, %v), want (1, nil)", n, err)
	}

	// 4. Risk-accepted waiver prevents incident creation and posture counting.
	waivedFP := license.ProductFingerprint("default", "pkg:golang/example.com/gpl-inc@v1.0.0", "GPL-3.0-only")
	if _, err := srv.queries.UpsertFindingAcceptance(ctx, store.AcceptFindingInput{
		RepoID: repoIDOf(t, defaultOnlyRepo), Fingerprint: waivedFP, ReasonKind: "risk_accepted", Reason: "waived for test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncLicenseFindingsForSnapshot(ctx, defaultOnlyRepoSnapID(t, srv, defaultOnlyRepo.ID)); err != nil {
		t.Fatal(err)
	}
	if n, err := srv.sweepIncidentRules(ctx, defaultOnlyRepo.ID); err != nil || n != 0 {
		t.Fatalf("waived finding reopened/created incident: (%d, %v)", n, err)
	}
	postures, err := srv.queries.ListRepoProductPostures(ctx, defaultOnlyRepo.ID)
	if err != nil || len(postures) != 1 || postures[0].ContaminatedCount != 0 {
		t.Fatalf("waived posture = %+v (err=%v), want contaminated_count=0", postures, err)
	}
}

func repoIDOf(t *testing.T, r *store.Repository) uuid.UUID {
	t.Helper()
	return r.ID
}

func defaultOnlyRepoSnapID(t *testing.T, srv *Server, repoID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := srv.db.QueryRowContext(t.Context(), `SELECT s.id FROM snapshots s JOIN refs r ON r.id=s.ref_id WHERE r.repo_id=$1 ORDER BY s.created_at DESC LIMIT 1`, repoID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSyncLicenseFindingsChooseValidationUpgradeAndTagScoping(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()

	commit1 := strings.Repeat("1", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit1})
	if err != nil {
		t.Fatal(err)
	}
	snap1, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit1, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	comp1, err := srv.queries.UpsertComponent(ctx, "pkg:npm/choose-check@1.0.0", "choose-check", "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	binding := &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("G", 86) + "=="}
	if _, err := srv.queries.IngestInventorySource(ctx, snap1.ID, "depinventory:npm", nil, nil, store.InventoryDocument{
		Rows: []store.InventoryRow{{ComponentID: comp1.ID, Labels: []byte(`{"module:cmd/agent":true,"path:cmd/agent/package-lock.json":true}`)}},
		LicenseAssertions: []store.InventoryLicenseAssertion{{
			ComponentID: comp1.ID, Binding: binding, SourceKind: "inventory:npm", Occurrence: "choose-check", Relationship: "expression",
			Raw: []string{"GPL-3.0-only"}, Licenses: []string{"GPL-3.0-only"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	// Fake choose: MIT for a GPL-3.0-only package must NOT suppress the finding.
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Version:     repoconfig.CurrentVersion,
		ProductsSet: true,
		Products: []repoconfig.ProductConfig{
			{ID: "agent", Tags: repoconfig.TagPatterns{"agent/v*"}, Distribution: "proprietary-distributed", Paths: []string{"cmd/agent/**"}},
			{ID: "cloud", Tags: repoconfig.TagPatterns{"cloud/v*"}, Distribution: "proprietary-distributed", Paths: []string{"cmd/cloud/**"}},
		},
		Licenses: &repoconfig.LicensesConfig{
			Overrides: []repoconfig.LicenseOverride{{Purl: "pkg:npm/choose-check", Choose: "MIT", Reason: "claimed dual"}},
		},
	})
	if err := srv.syncLicenseFindingsForSnapshot(ctx, snap1.ID); err != nil {
		t.Fatal(err)
	}
	postures, err := srv.queries.ListRepoProductPostures(ctx, repo.ID)
	if err != nil || len(postures) != 2 || postures[0].ContaminatedCount != 1 {
		t.Fatalf("bogus choose bypassed finding: postures=%+v err=%v", postures, err)
	}

	// Upgrade to v2.0.0 on default branch must refresh findings.component_version.
	commit2 := strings.Repeat("2", 40)
	snap2, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit2, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	comp2, err := srv.queries.UpsertComponent(ctx, "pkg:npm/choose-check@2.0.0", "choose-check", "2.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap2.ID, "depinventory:npm", nil, nil, store.InventoryDocument{
		Rows: []store.InventoryRow{{ComponentID: comp2.ID, Labels: []byte(`{"module:cmd/agent":true,"path:cmd/agent/package-lock.json":true}`)}},
		LicenseAssertions: []store.InventoryLicenseAssertion{{
			ComponentID: comp2.ID, Binding: binding, SourceKind: "inventory:npm", Occurrence: "choose-check", Relationship: "expression",
			Raw: []string{"GPL-3.0-only"}, Licenses: []string{"GPL-3.0-only"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncLicenseFindingsForSnapshot(ctx, snap2.ID); err != nil {
		t.Fatal(err)
	}
	var gotVer string
	if err := srv.db.QueryRowContext(ctx, `SELECT component_version FROM findings WHERE repo_id=$1 AND type='license' LIMIT 1`, repo.ID).Scan(&gotVer); err != nil || gotVer != "2.0.0" {
		t.Fatalf("upgraded license finding component_version = %q (err=%v), want 2.0.0", gotVer, err)
	}

	// Tag snapshot cloud/v1.0.0 evaluates ONLY cloud (not agent's contamination).
	tagRef, err := srv.queries.UpsertRef(ctx, repo.ID, "cloud/v1.0.0", store.RefTypeTag, store.UpsertRefOptions{LatestCommitSHA: &commit2})
	if err != nil {
		t.Fatal(err)
	}
	tagSnap, err := srv.queries.CreateSnapshot(ctx, tagRef.ID, commit2, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.queries.IngestInventorySource(ctx, tagSnap.ID, "depinventory:npm", nil, nil, store.InventoryDocument{
		Rows: []store.InventoryRow{{ComponentID: comp2.ID, Labels: []byte(`{"module:cmd/agent":true,"path:cmd/agent/package-lock.json":true}`)}},
		LicenseAssertions: []store.InventoryLicenseAssertion{{
			ComponentID: comp2.ID, Binding: binding, SourceKind: "inventory:npm", Occurrence: "choose-check", Relationship: "expression",
			Raw: []string{"GPL-3.0-only"}, Licenses: []string{"GPL-3.0-only"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.syncLicenseFindingsForSnapshot(ctx, tagSnap.ID); err != nil {
		t.Fatal(err)
	}
	var tagFindings int
	if err := srv.db.QueryRowContext(ctx, `SELECT count(*) FROM vulnerabilities WHERE snapshot_id=$1 AND type='license'`, tagSnap.ID).Scan(&tagFindings); err != nil || tagFindings != 0 {
		t.Fatalf("cloud tag snapshot inherited agent license findings: count=%d err=%v", tagFindings, err)
	}
}

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/license"

	"github.com/hibouhq/hibou/internal/store/dbgen"
)

func TestScopedLicenseIsolationAndGlobalSuppression(t *testing.T) {
	db, q := openInventoryTestDB(t)
	ctx := t.Context()

	snapA := createSnapshotForStatusTest(t, ctx, q, SnapshotStatusComplete)
	snapB := createSnapshotForStatusTest(t, ctx, q, SnapshotStatusComplete)
	sA, err := q.db.GetSnapshotByID(ctx, snapA)
	if err != nil {
		t.Fatal(err)
	}
	sB, err := q.db.GetSnapshotByID(ctx, snapB)
	if err != nil {
		t.Fatal(err)
	}

	suffix := uuid.NewString()[:8]
	purl := "pkg:npm/shared-" + suffix + "@1.0.0"
	comp, err := q.UpsertComponent(ctx, purl, "shared-"+suffix, "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}

	// Seed the legacy global column directly; it must never surface anywhere.
	if _, err := db.ExecContext(ctx, `UPDATE components SET licenses = '{GPL-2.0-only}' WHERE id = $1`, comp.ID); err != nil {
		t.Fatal(err)
	}

	artifactA, err := q.CreateSnapshotArtifact(ctx, CreateSnapshotArtifactParams{
		SnapshotID: snapA, Kind: "sbom", ObjectKey: uuid.NewString(), Filename: "a.cdx.json",
	})
	if err != nil {
		t.Fatal(err)
	}

	ingest := func(snap uuid.UUID, artID *uuid.UUID, lic string) {
		t.Helper()
		doc := InventoryDocument{
			Rows: []InventoryRow{{ComponentID: comp.ID}},
			LicenseAssertions: []InventoryLicenseAssertion{{
				ComponentID: comp.ID, SourceKind: "cyclonedx", Occurrence: "occ-" + lic,
				Relationship: "expression", Raw: []string{lic}, Licenses: []string{lic},
			}},
		}
		if _, err := q.IngestInventorySource(ctx, snap, "sbom:test", artID, nil, doc); err != nil {
			t.Fatal(err)
		}
	}
	ingest(snapA, &artifactA.ID, "MIT")
	ingest(snapB, nil, "GPL-3.0-only")

	compsA, err := q.ListComponentsBySnapshot(ctx, snapA)
	if err != nil || len(compsA) != 1 || !slices.Equal(compsA[0].Licenses, []string{"MIT"}) {
		t.Fatalf("org A ListComponentsBySnapshot = %+v err=%v", compsA, err)
	}
	compsB, err := q.ListComponentsBySnapshot(ctx, snapB)
	if err != nil || len(compsB) != 1 || !slices.Equal(compsB[0].Licenses, []string{"GPL-3.0-only"}) {
		t.Fatalf("org B ListComponentsBySnapshot = %+v err=%v", compsB, err)
	}

	bySnaps, err := q.ListComponentLicensesBySnapshots(ctx, []uuid.UUID{snapA, snapB})
	if err != nil || len(bySnaps) != 2 {
		t.Fatalf("ListComponentLicensesBySnapshots = %+v err=%v", bySnaps, err)
	}
	for _, row := range bySnaps {
		switch row.RepoID {
		case sA.RepoID:
			if !slices.Equal(row.Licenses, []string{"MIT"}) {
				t.Fatalf("repo A licenses = %v, want [MIT]", row.Licenses)
			}
		case sB.RepoID:
			if !slices.Equal(row.Licenses, []string{"GPL-3.0-only"}) {
				t.Fatalf("repo B licenses = %v, want [GPL-3.0-only]", row.Licenses)
			}
		default:
			t.Fatalf("unexpected repo %s", row.RepoID)
		}
	}

	gotComp, err := q.GetComponentByID(ctx, comp.ID)
	if err != nil || len(gotComp.Licenses) != 0 {
		t.Fatalf("GetComponentByID surfaced global licenses: %+v err=%v", gotComp.Licenses, err)
	}
	searched, _, err := q.SearchComponents(ctx, sA.OrgID, "shared-"+suffix, 10, 0)
	if err != nil || len(searched) != 1 || len(searched[0].Licenses) != 0 {
		t.Fatalf("SearchComponents surfaced global licenses: %+v err=%v", searched, err)
	}

	if _, err := q.RevokeSnapshotArtifact(ctx, artifactA.ID, nil, "revoked"); err != nil {
		t.Fatal(err)
	}
	compsA, err = q.ListComponentsBySnapshot(ctx, snapA)
	if err != nil || len(compsA) != 1 || len(compsA[0].Licenses) != 0 {
		t.Fatalf("after revocation org A licenses = %+v err=%v", compsA, err)
	}
}

func approveLicenseTestPackage(t *testing.T, q *Queries, repo uuid.UUID, purl, origin, integrity string) {
	t.Helper()
	_, err := q.sqlDB.ExecContext(t.Context(), `INSERT INTO license_hash_checks
 SELECT r.org_id,r.id,c.id,$3,$4,'matched','{}',now()+interval '1 day'
 FROM repositories r CROSS JOIN components c WHERE r.id=$1 AND c.purl=$2`, repo, purl, origin, integrity)
	if err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotLicenseDecisionsPrecedence(t *testing.T) {
	_, q := openInventoryTestDB(t)
	ctx := t.Context()
	snapID := createSnapshotForStatusTest(t, ctx, q, SnapshotStatusComplete)
	snap, err := q.db.GetSnapshotByID(ctx, snapID)
	if err != nil {
		t.Fatal(err)
	}

	suffix := uuid.NewString()[:8]
	mk := func(name string) dbgen.Component {
		c, err := q.UpsertComponent(ctx, "pkg:cargo/"+name+"-"+suffix+"@1.0.0", name+"-"+suffix, "1.0.0", "cargo")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cLocal := mk("local")
	cRes := mk("resolved")
	cMeta := mk("meta")
	cPriv := mk("priv")

	bPublicCargo := &license.Binding{Origin: "crates.io", Integrity: strings.Repeat("a", 64)}
	bPublicNPM := bPublicCargo
	bPrivate := &license.Binding{Origin: "private"}

	doc := InventoryDocument{
		Rows: []InventoryRow{
			{ComponentID: cLocal.ID},
			{ComponentID: cRes.ID},
			{ComponentID: cMeta.ID},
			{ComponentID: cPriv.ID},
		},
		LicenseAssertions: []InventoryLicenseAssertion{
			{ComponentID: cLocal.ID, Binding: bPublicCargo, SourceKind: "cyclonedx", Occurrence: "1", Relationship: "expression", Raw: []string{"MIT"}, Licenses: []string{"MIT"}},
			{ComponentID: cRes.ID, Binding: bPublicCargo, SourceKind: "inventory:cargo", Occurrence: "2", Relationship: "unspecified"},
			{ComponentID: cMeta.ID, Binding: bPublicNPM, SourceKind: "inventory:npm", Occurrence: "3", Relationship: "unspecified"},
			{ComponentID: cPriv.ID, Binding: bPrivate, SourceKind: "inventory:npm", Occurrence: "4", Relationship: "unspecified"},
		},
	}
	if _, err := q.IngestInventorySource(ctx, snapID, "sbom:prec", nil, nil, doc); err != nil {
		t.Fatal(err)
	}

	assertions, err := q.ListSourceLicenseAssertions(ctx, snap.OrgID, snapID)
	if err != nil {
		t.Fatal(err)
	}
	digestFor := func(compID uuid.UUID) []byte {
		for _, a := range assertions {
			if a.ComponentID == compID {
				raw, err := json.Marshal(a.InventoryLicenseAssertion)
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(raw)
				return sum[:]
			}
		}
		t.Fatalf("missing assertion for %s", compID)
		return nil
	}

	future := time.Now().Add(time.Hour)
	if err := q.UpsertLicenseResolution(ctx, snap.RepoID, cLocal.ID, digestFor(cLocal.ID), "crates.io", []string{"GPL-3.0-only"}, nil, future); err != nil {
		t.Fatal(err)
	}
	if err := q.UpsertLicenseResolution(ctx, snap.RepoID, cRes.ID, digestFor(cRes.ID), "crates.io", []string{"Apache-2.0"}, nil, future); err != nil {
		t.Fatal(err)
	}
	if err := q.UpsertLicenseProviderMetadata(ctx, []LicenseProviderMetadataRow{
		{Purl: cLocal.Purl, Provider: "depsdev", Licenses: []string{"BSD-3-Clause"}},
		{Purl: cRes.Purl, Provider: "depsdev", Licenses: []string{"BSD-3-Clause"}},
		{Purl: cMeta.Purl, Provider: "depsdev", Licenses: []string{"ISC"}},
		{Purl: cPriv.Purl, Provider: "depsdev", Licenses: []string{"BSD-2-Clause"}},
	}); err != nil {
		t.Fatal(err)
	}

	before, err := q.ListComponentsBySnapshot(ctx, snapID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range before {
		if c.ID == cMeta.ID && len(c.Licenses) > 0 {
			t.Fatal("unapproved origin read shared metadata")
		}
	}
	approveLicenseTestPackage(t, q, snap.RepoID, cMeta.Purl, bPublicCargo.Origin, bPublicCargo.Integrity)
	comps, err := q.ListComponentsBySnapshot(ctx, snapID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uuid.UUID][]string{}
	for _, c := range comps {
		got[c.ID] = c.Licenses
	}
	if !slices.Equal(got[cLocal.ID], []string{"MIT"}) {
		t.Fatalf("local tier lost precedence: %v", got[cLocal.ID])
	}
	if !slices.Equal(got[cRes.ID], []string{"Apache-2.0"}) {
		t.Fatalf("resolution tier lost precedence: %v", got[cRes.ID])
	}
	if !slices.Equal(got[cMeta.ID], []string{"ISC"}) {
		t.Fatalf("provider metadata not applied for public binding: %v", got[cMeta.ID])
	}
	if len(got[cPriv.ID]) != 0 {
		t.Fatalf("provider metadata leaked onto private binding: %v", got[cPriv.ID])
	}
}

func TestPackageSignalsExcludesNonPublicBindings(t *testing.T) {
	_, q := openInventoryTestDB(t)
	ctx := t.Context()
	snapID := createSnapshotForStatusTest(t, ctx, q, SnapshotStatusComplete)
	suffix := uuid.NewString()[:8]

	mk := func(name string) dbgen.Component {
		c, err := q.UpsertComponent(ctx, "pkg:npm/"+name+"-"+suffix+"@1.0.0", name+"-"+suffix, "1.0.0", "npm")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cPriv := mk("priv")
	cGit := mk("git")
	cUnknown := mk("unk")
	cLocal := mk("loc")
	cPub := mk("pub")

	doc := InventoryDocument{
		Rows: []InventoryRow{
			{ComponentID: cPriv.ID}, {ComponentID: cGit.ID}, {ComponentID: cUnknown.ID},
			{ComponentID: cLocal.ID}, {ComponentID: cPub.ID},
		},
		LicenseAssertions: []InventoryLicenseAssertion{
			{ComponentID: cPriv.ID, Binding: &license.Binding{Origin: "private"}, SourceKind: "inventory:npm", Occurrence: "1", Relationship: "unspecified"},
			{ComponentID: cGit.ID, Binding: &license.Binding{Origin: "github.com", Repository: "a/b", Commit: strings.Repeat("a", 40)}, SourceKind: "inventory:cargo", Occurrence: "2", Relationship: "unspecified"},
			{ComponentID: cUnknown.ID, Binding: &license.Binding{Origin: "unknown"}, SourceKind: "inventory:cargo", Occurrence: "3", Relationship: "unspecified"},
			{ComponentID: cLocal.ID, Binding: &license.Binding{Origin: "local"}, SourceKind: "inventory:scalibr", Occurrence: "4", Relationship: "expression", Raw: []string{"MIT"}, Licenses: []string{"MIT"}},
			{ComponentID: cPub.ID, Binding: &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-x=="}, SourceKind: "inventory:npm", Occurrence: "5", Relationship: "unspecified"},
		},
	}
	if _, err := q.IngestInventorySource(ctx, snapID, "sbom:sig", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	purls, err := q.ListDistinctComponentPurlsBySnapshots(ctx, []uuid.UUID{snapID})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(purls)
	want := []string{cLocal.Purl, cPub.Purl}
	slices.Sort(want)
	if !slices.Equal(purls, want) {
		t.Fatalf("candidates = %v, want %v", purls, want)
	}
}

func TestLicenseRecoveryStoreAndIntegrityImmutability(t *testing.T) {
	_, q := openInventoryTestDB(t)
	ctx := t.Context()
	snapID := createSnapshotForStatusTest(t, ctx, q, SnapshotStatusComplete)
	snap, err := q.db.GetSnapshotByID(ctx, snapID)
	if err != nil {
		t.Fatal(err)
	}
	comp, err := q.UpsertComponent(ctx, "pkg:npm/rec-"+uuid.NewString()[:8]+"@1.0.0", "rec", "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	doc := InventoryDocument{
		Rows: []InventoryRow{{ComponentID: comp.ID}},
		LicenseAssertions: []InventoryLicenseAssertion{{
			ComponentID:  comp.ID,
			Binding:      &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-abc=="},
			SourceKind:   "inventory:npm",
			Occurrence:   "occ-1",
			Relationship: "unspecified",
		}},
	}
	if _, err := q.IngestInventorySource(ctx, snapID, "sbom:rec", nil, nil, doc); err != nil {
		t.Fatal(err)
	}

	approveLicenseTestPackage(t, q, snap.RepoID, comp.Purl, "registry.npmjs.org", "sha512-abc==")
	cands, err := q.PendingLicenseRecoveries(ctx, []uuid.UUID{snapID}, []string{"registry.npmjs.org"}, 10)
	if err != nil || len(cands) != 1 || cands[0].ComponentID != comp.ID {
		t.Fatalf("PendingLicenseRecoveries = %+v err=%v", cands, err)
	}

	future := time.Now().Add(24 * time.Hour)
	// A failed text-only fetch must leave metadata recovery eligible.
	if err := q.DelayNoticeText(ctx, cands[0], future); err != nil {
		t.Fatal(err)
	}
	if pending, err := q.PendingLicenseRecoveries(ctx, []uuid.UUID{snapID}, []string{"registry.npmjs.org"}, 10); err != nil || len(pending) != 1 {
		t.Fatalf("metadata suppressed: %v %v", pending, err)
	}
	if pending, err := q.PendingNoticeTexts(ctx, snapID, []uuid.UUID{comp.ID}, []string{"registry.npmjs.org"}, 10); err != nil || len(pending) != 0 {
		t.Fatalf("text cooldown ignored: %v %v", pending, err)
	}
	for attempt, want := range []int{60, 300, 900, 3600} {
		if err := q.UpsertLicenseResolution(ctx, snap.RepoID, comp.ID, cands[0].BindingDigest, "registry.npmjs.org", nil, map[string]any{"reason": "provider_unavailable"}, time.Now()); err != nil {
			t.Fatal(err)
		}
		var seconds int
		if err := q.sqlDB.QueryRowContext(ctx, "SELECT extract(epoch from (expires_at-first_attempt_at))::integer FROM license_resolutions WHERE repo_id=$1 AND component_id=$2", snap.RepoID, comp.ID).Scan(&seconds); err != nil || seconds < want || seconds > want+10 {
			t.Fatalf("retry %d: %d seconds %v", attempt, seconds, err)
		}
		waiting, err := q.WaitingLicenseRecoveries(ctx, snapID, []string{"registry.npmjs.org"}, 250)
		if err != nil || (len(waiting) > 0) != (attempt < 3) {
			t.Fatalf("retry %d pending %v %v", attempt, waiting, err)
		}
	}
	// A text miss and an unclassified file both leave valid metadata in
	// force, without giving it the much longer archive lifetime.
	if err := q.UpsertLicenseResolution(ctx, snap.RepoID, comp.ID, cands[0].BindingDigest, "registry.npmjs.org", []string{"MIT"}, nil, future); err != nil {
		t.Fatal(err)
	}
	if err := q.DelayNoticeText(ctx, cands[0], future.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := q.UpsertLicenseResolution(ctx, snap.RepoID, comp.ID, cands[0].BindingDigest, "registry.npmjs.org", nil, fileEvidence(nil, [2]string{"LICENSE", "unknown text"}), future.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var retained bool
	if err := q.sqlDB.QueryRowContext(ctx, `SELECT licenses=ARRAY['MIT'] AND expires_at=$3 AND evidence ? 'files'
	FROM license_resolutions WHERE repo_id=$1 AND component_id=$2`, snap.RepoID, comp.ID, future).Scan(&retained); err != nil || !retained {
		t.Fatalf("metadata lifetime changed: %v %v", retained, err)
	}
	if err := q.UpsertLicenseResolution(ctx, snap.RepoID, comp.ID, cands[0].BindingDigest, "registry.npmjs.org", nil, map[string]any{"reason": "integrity_mismatch"}, future); err != nil {
		t.Fatal(err)
	}
	candsAfter, err := q.PendingLicenseRecoveries(ctx, []uuid.UUID{snapID}, []string{"registry.npmjs.org"}, 10)
	if err != nil || len(candsAfter) != 0 {
		t.Fatalf("expected 0 pending after integrity_mismatch, got %+v err=%v", candsAfter, err)
	}

	// A weaker/newer success must not overwrite an unexpired integrity_mismatch.
	if err := q.UpsertLicenseResolution(ctx, snap.RepoID, comp.ID, cands[0].BindingDigest, "registry.npmjs.org", []string{"MIT"}, map[string]any{"origin": "registry.npmjs.org"}, future); err != nil {
		t.Fatal(err)
	}
	comps, err := q.ListComponentsBySnapshot(ctx, snapID)
	if err != nil || len(comps) != 1 || len(comps[0].Licenses) != 0 {
		t.Fatalf("integrity_mismatch was overwritten: %+v err=%v", comps, err)
	}
}

func TestMigration100UpDownUp(t *testing.T) {
	databaseURL := os.Getenv("HIBOU_DATABASE_URL")
	if databaseURL == "" {
		databaseURL = testDatabaseURL
	}
	adminDB, err := New(databaseURL)
	if err != nil {
		t.Skipf("database not available: %v", err)
	}
	defer adminDB.Close()

	scratchName := "hibou_p4_mig_" + hex.EncodeToString([]byte(uuid.NewString()[:4]))
	if _, err := adminDB.Exec("CREATE DATABASE " + scratchName); err != nil {
		t.Fatalf("create scratch db: %v", err)
	}
	t.Cleanup(func() {
		_, _ = adminDB.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", scratchName))
	})

	scratchURL := replaceDBName(databaseURL, scratchName)
	scratchDB, err := New(scratchURL)
	if err != nil {
		t.Fatalf("connect scratch db: %v", err)
	}
	defer scratchDB.Close()

	if err := Migrate(scratchDB); err != nil {
		t.Fatalf("initial Migrate: %v", err)
	}
	assertView := func(want bool) {
		t.Helper()
		var exists bool
		if err := scratchDB.QueryRow(`SELECT to_regclass('public.snapshot_license_decisions') IS NOT NULL`).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists != want {
			t.Fatalf("snapshot_license_decisions exists=%v, want %v", exists, want)
		}
	}
	assertView(true)

	source, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := scratchDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	driver, err := postgres.WithConnection(context.Background(), conn, &postgres.Config{})
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	m, err := migrate.NewWithInstance("iofs", source, "postgres", driver)
	if err != nil {
		_ = driver.Close()
		t.Fatal(err)
	}
	if err := m.Migrate(99); err != nil {
		_ = driver.Close()
		t.Fatalf("migrate back to 99: %v", err)
	}
	_ = driver.Close()
	assertView(false)

	if err := Migrate(scratchDB); err != nil {
		t.Fatalf("re-apply Migrate after down: %v", err)
	}
	assertView(true)
}

func replaceDBName(dsn, newDB string) string {
	idx := strings.LastIndex(dsn, "/")
	if idx < 0 {
		return dsn
	}
	rest := dsn[idx+1:]
	if q := strings.Index(rest, "?"); q >= 0 {
		return dsn[:idx+1] + newDB + rest[q:]
	}
	return dsn[:idx+1] + newDB
}

var _ = sql.ErrNoRows

package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// licenseEvidenceFixture ingests one inventory source with the given
// declarations and returns the snapshot and each component's binding digest.
type licenseEvidenceFixture struct {
	snap    dbgen.Snapshot
	digests map[uuid.UUID][]byte
}

func newLicenseEvidenceFixture(t *testing.T, q *Queries, components []dbgen.Component, declared map[uuid.UUID][]string) licenseEvidenceFixture {
	t.Helper()
	ctx := t.Context()
	snapID := createSnapshotForStatusTest(t, ctx, q, SnapshotStatusComplete)
	snap, err := q.db.GetSnapshotByID(ctx, snapID)
	if err != nil {
		t.Fatal(err)
	}
	binding := &license.Binding{Origin: "crates.io", Integrity: strings.Repeat("b", 64)}
	doc := InventoryDocument{}
	for i, c := range components {
		doc.Rows = append(doc.Rows, InventoryRow{ComponentID: c.ID})
		assertion := InventoryLicenseAssertion{ComponentID: c.ID, Binding: binding, SourceKind: "inventory:cargo", Occurrence: string(rune('a' + i)), Relationship: "unspecified"}
		if expressions := declared[c.ID]; len(expressions) > 0 {
			assertion.Relationship, assertion.Raw, assertion.Licenses = "expression", expressions, expressions
		}
		doc.LicenseAssertions = append(doc.LicenseAssertions, assertion)
	}
	if _, err := q.IngestInventorySource(ctx, snapID, "sbom:notice-evidence", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	assertions, err := q.ListSourceLicenseAssertions(ctx, snap.OrgID, snapID)
	if err != nil {
		t.Fatal(err)
	}
	fx := licenseEvidenceFixture{snap: snap, digests: map[uuid.UUID][]byte{}}
	for _, a := range assertions {
		raw, err := json.Marshal(a.InventoryLicenseAssertion)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		fx.digests[a.ComponentID] = sum[:]
	}
	return fx
}

func fileEvidence(ids []string, files ...[2]string) map[string]any {
	evidence := map[string]any{"origin": "crates.io"}
	if ids != nil {
		evidence["file_licenses"] = ids
	}
	var texts []map[string]any
	for _, f := range files {
		texts = append(texts, map[string]any{"Path": f[0], "Text": f[1], "License": "", "Confidence": 1})
	}
	if texts != nil {
		evidence["files"] = texts
	}
	return evidence
}

// ADR-064 §3 in the gate view (migration 103).
func TestSnapshotLicenseDecisionsFilePrecedence(t *testing.T) {
	_, q := openInventoryTestDB(t)
	ctx := t.Context()
	suffix := uuid.NewString()[:8]
	mk := func(name string) dbgen.Component {
		c, err := q.UpsertComponent(ctx, "pkg:cargo/"+name+"-"+suffix+"@1.0.0", name+"-"+suffix, "1.0.0", "cargo")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	corroborated, conflict, mismatch, filesOnly, legacy := mk("corroborated"), mk("conflict"), mk("mismatch"), mk("files-only"), mk("legacy")
	fx := newLicenseEvidenceFixture(t, q, []dbgen.Component{corroborated, conflict, mismatch, filesOnly, legacy}, map[uuid.UUID][]string{
		corroborated.ID: {"MIT OR Apache-2.0"},
		conflict.ID:     {"MIT"},
		mismatch.ID:     {"MIT"},
		legacy.ID:       {"MIT"},
	})
	future := time.Now().Add(time.Hour)
	put := func(c dbgen.Component, licenses []string, evidence map[string]any) {
		t.Helper()
		if err := q.UpsertLicenseResolution(ctx, fx.snap.RepoID, c.ID, fx.digests[c.ID], "crates.io", licenses, evidence, future); err != nil {
			t.Fatal(err)
		}
	}
	put(corroborated, []string{"Apache-2.0 AND MIT"}, fileEvidence([]string{"Apache-2.0 AND MIT"}))
	put(conflict, []string{"GPL-3.0-only OR MIT"}, fileEvidence([]string{"GPL-3.0-only"}))
	mismatched := fileEvidence([]string{"GPL-3.0-only"})
	mismatched["reason"] = "integrity_mismatch"
	put(mismatch, []string{"GPL-3.0-only"}, mismatched)
	put(filesOnly, []string{"ISC"}, fileEvidence([]string{"ISC"}))
	// A result recorded before file_licenses existed only fills gaps.
	put(legacy, []string{"GPL-3.0-only"}, nil)

	comps, err := q.ListComponentsBySnapshot(ctx, fx.snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uuid.UUID][]string{}
	for _, c := range comps {
		got[c.ID] = c.Licenses
	}
	cases := []struct {
		name string
		id   uuid.UUID
		want []string
	}{
		{"files corroborate the declared OR", corroborated.ID, []string{"MIT OR Apache-2.0"}},
		{"a file the declaration does not name is applied with it", conflict.ID, []string{"GPL-3.0-only", "MIT"}},
		{"an integrity mismatch supplies nothing", mismatch.ID, []string{"MIT"}},
		{"files fill a missing declaration", filesOnly.ID, []string{"ISC"}},
		{"a result without file identifiers does not override", legacy.ID, []string{"MIT"}},
	}
	for _, tc := range cases {
		if !slices.Equal(got[tc.id], tc.want) {
			t.Errorf("%s: licenses %v, want %v", tc.name, got[tc.id], tc.want)
		}
	}
}

func TestListNoticeEvidenceIsScopedAndSkipsUnverifiedText(t *testing.T) {
	_, q := openInventoryTestDB(t)
	ctx := t.Context()
	suffix := uuid.NewString()[:8]
	mk := func(name string) dbgen.Component {
		c, err := q.UpsertComponent(ctx, "pkg:cargo/"+name+"-"+suffix+"@1.0.0", name+"-"+suffix, "1.0.0", "cargo")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	withText, mismatch, expired, declaredOnly, bare := mk("a-text"), mk("b-mismatch"), mk("c-expired"), mk("d-declared"), mk("e-bare")
	all := []dbgen.Component{withText, mismatch, expired, declaredOnly, bare}
	declared := map[uuid.UUID][]string{withText.ID: {"MIT"}, mismatch.ID: {"MIT"}, expired.ID: {"MIT"}, declaredOnly.ID: {"Apache-2.0"}}
	mine := newLicenseEvidenceFixture(t, q, all, declared)
	// Another organization holds the same components with other text.
	theirs := newLicenseEvidenceFixture(t, q, all, declared)

	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	put := func(fx licenseEvidenceFixture, c dbgen.Component, evidence map[string]any, expires time.Time) {
		t.Helper()
		if err := q.UpsertLicenseResolution(ctx, fx.snap.RepoID, c.ID, fx.digests[c.ID], "crates.io", []string{"MIT"}, evidence, expires); err != nil {
			t.Fatal(err)
		}
	}
	archive := fileEvidence([]string{"MIT"}, [2]string{"NOTICE", "mine notice"}, [2]string{"LICENSE", "mine licence"})
	archive["archive_declarations"] = []string{"MIT OR ISC"}
	put(mine, withText, archive, future)
	put(mine, bare, archive, future)
	fallback, err := q.ListNoticeEvidence(ctx, mine.snap.OrgID, mine.snap.ID, []uuid.UUID{bare.ID})
	if err != nil || len(fallback) != 1 || !slices.Equal(fallback[0].Declared, []string{"MIT OR ISC"}) {
		t.Fatalf("archive fallback: %+v %v", fallback, err)
	}
	put(mine, bare, nil, future)
	put(theirs, withText, fileEvidence([]string{"MIT"}, [2]string{"LICENSE", "their licence"}), future)
	bad := fileEvidence([]string{"MIT"}, [2]string{"LICENSE", "tampered"})
	bad["reason"] = "integrity_mismatch"
	put(mine, mismatch, bad, future)
	put(mine, expired, fileEvidence([]string{"MIT"}, [2]string{"LICENSE", "stale"}), past)

	var ids []uuid.UUID
	for _, c := range all {
		ids = append(ids, c.ID)
	}
	filtered, err := q.ListNoticeEvidence(ctx, mine.snap.OrgID, mine.snap.ID, []uuid.UUID{declaredOnly.ID})
	if err != nil || len(filtered) != 1 || filtered[0].ComponentID != declaredOnly.ID {
		t.Fatalf("shipped filter: %+v %v", filtered, err)
	}
	foreignComponents, _, err := q.ListNoticeComponents(ctx, mine.snap.OrgID, theirs.snap.RepoID, mine.snap.ID)
	if !errors.Is(err, sql.ErrNoRows) || len(foreignComponents) != 0 {
		t.Fatalf("wrong repo: %+v %v", foreignComponents, err)
	}
	rows, err := q.ListNoticeEvidence(ctx, mine.snap.OrgID, mine.snap.ID, ids)
	if err != nil {
		t.Fatal(err)
	}
	byPurl := map[string]NoticeEvidence{}
	var order []string
	for _, row := range rows {
		byPurl[row.Purl] = row
		order = append(order, row.Purl)
	}
	if !slices.IsSorted(order) {
		t.Errorf("rows are not ordered by purl: %v", order)
	}
	text := byPurl[withText.Purl]
	if len(text.Files) != 2 || text.Files[0].Path != "LICENSE" || text.Files[0].Text != "mine licence" || text.Files[1].Path != "NOTICE" || text.Files[1].Text != "mine notice" {
		t.Errorf("recovered text: %+v", text.Files)
	}
	if !slices.Equal(text.Declared, []string{"MIT"}) {
		t.Errorf("declared: %v", text.Declared)
	}
	for name, c := range map[string]dbgen.Component{"integrity mismatch": mismatch, "expired": expired, "declaration only": declaredOnly} {
		row, ok := byPurl[c.Purl]
		if !ok || len(row.Files) != 0 || len(row.Declared) != 1 {
			t.Errorf("%s: row %+v present=%v, want the declaration and no text", name, row, ok)
		}
	}
	if _, ok := byPurl[bare.Purl]; ok {
		t.Error("a component with no declaration and no text is listed")
	}
	for _, row := range rows {
		for _, f := range row.Files {
			if strings.Contains(f.Text, "their") {
				t.Fatalf("another organization's text leaked: %+v", f)
			}
		}
	}
	// The snapshot is only visible to its own organization.
	foreign, err := q.ListNoticeEvidence(ctx, theirs.snap.OrgID, mine.snap.ID, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(foreign) != 0 {
		t.Fatalf("another organization read %d rows of this snapshot", len(foreign))
	}
}

func TestNoticeEvidenceMigrationReusesStoredClassifications(t *testing.T) {
	db, q := openInventoryTestDB(t)
	ctx := t.Context()
	name := "legacy-" + uuid.NewString()
	c, err := q.UpsertComponent(ctx, "pkg:cargo/"+name+"@1.0.0", name, "1.0.0", "cargo")
	if err != nil {
		t.Fatal(err)
	}
	fx := newLicenseEvidenceFixture(t, q, []dbgen.Component{c}, map[uuid.UUID][]string{c.ID: {"MIT"}})
	evidence := map[string]any{"files": []map[string]string{
		{"Path": "LICENSE", "Text": "sample", "License": "ISC"},
		{"Path": "NOTICE", "Text": "example", "License": ""},
	}}
	if err := q.UpsertLicenseResolution(ctx, fx.snap.RepoID, c.ID, fx.digests[c.ID], "crates.io", []string{"ISC"}, evidence, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, direction := range []string{"down", "up"} {
		sql, err := migrationsFS.ReadFile("migrations/00103_license_file_precedence." + direction + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, string(sql)); err != nil {
			t.Fatal(err)
		}
		var matches bool
		err = tx.QueryRowContext(ctx, `SELECT licenses=ARRAY['ISC','MIT'] FROM snapshot_license_decisions WHERE snapshot_id=$1 AND component_id=$2`, fx.snap.ID, c.ID).Scan(&matches)
		if err != nil || matches != (direction == "up") {
			t.Fatalf("%s: conflict retained=%t, err=%v", direction, matches, err)
		}
	}
}

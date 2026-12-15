package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/licenseclassifier/v2/assets"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/publicsnapshot"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

func TestPublicSnapshotReplay(t *testing.T) {
	db, q := openInventoryTestDB(t)
	ctx := t.Context()
	var components []dbgen.Component
	for _, prefix := range []string{"public", "gap", "private"} {
		name := prefix + uuid.NewString()[:8]
		c, err := q.UpsertComponent(ctx, "pkg:cargo/"+name+"@1.2.3", name, "1.2.3", "cargo")
		if err != nil {
			t.Fatal(err)
		}
		components = append(components, c)
	}
	src := newLicenseEvidenceFixture(t, q, components, nil)
	dst := newLicenseEvidenceFixture(t, q, components, nil)
	other := newLicenseEvidenceFixture(t, q, components, nil)
	digest := strings.Repeat("b", 64)
	until := time.Now().Add(time.Hour)
	var checks []LicenseHashCheck
	for _, c := range components[:2] {
		checks = append(checks, LicenseHashCheck{OrgID: src.snap.OrgID, RepoID: src.snap.RepoID, ComponentID: c.ID, Origin: "crates.io", Integrity: digest, Outcome: "matched", Expires: until})
	}
	if err := q.SaveLicenseHashChecks(ctx, checks); err != nil {
		t.Fatal(err)
	}
	mit, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	evidence := fileEvidence([]string{"MIT"}, [2]string{"LICENSE", string(mit)})
	evidence["integrity"] = digest
	evidence["local_path"] = "private/project"
	for _, c := range []dbgen.Component{components[0], components[2]} {
		if err := q.UpsertLicenseResolution(ctx, src.snap.RepoID, c.ID, src.digests[c.ID], "crates.io", []string{"MIT"}, evidence, until); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := publicsnapshot.Export(ctx, db, src.snap.ID, time.Hour, "*"); err == nil {
		t.Fatal("private namespace exported")
	}
	m, err := publicsnapshot.Export(ctx, db, src.snap.ID, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Datasets.Licenses) != 1 || m.Datasets.Licenses[0].PURL != components[0].Purl || len(m.Unresolved) != 1 || m.Unresolved[0].PURL != components[1].Purl || m.Expires.After(until.Add(time.Microsecond)) {
		t.Fatal("unexpected coverage or expiry")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	trust, file := filepath.Join(dir, "public.pem"), filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0600); err != nil {
		t.Fatal(err)
	}
	sign := func() {
		t.Helper()
		data, err := m.Sign(key, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	sign()
	if n, err := publicsnapshot.Import(ctx, db, dst.snap.ID, file, trust); err != nil || n != 1 {
		t.Fatalf("import %d %v", n, err)
	}
	check := func(fx licenseEvidenceFixture, want bool) {
		t.Helper()
		rows, err := q.ListNoticeEvidence(ctx, fx.snap.OrgID, fx.snap.ID, []uuid.UUID{components[0].ID})
		if err != nil || want != (len(rows) == 1) || want && (len(rows[0].Files) != 1 || rows[0].Files[0].Text != string(mit)) {
			t.Fatalf("wrong notice coverage: %d %v", len(rows), err)
		}
		var matched bool
		if err := db.QueryRowContext(ctx, "SELECT 'MIT'=ANY(licenses) FROM snapshot_license_decisions WHERE snapshot_id=$1 AND component_id=$2", fx.snap.ID, components[0].ID).Scan(&matched); err != nil || matched != want {
			t.Fatalf("gate coverage %t %v", matched, err)
		}
	}
	check(dst, true)
	check(other, false)
	if _, err := publicsnapshot.Import(ctx, db, other.snap.ID, file, trust, "*"); err == nil {
		t.Fatal("private namespace imported")
	}
	if _, err := db.ExecContext(ctx, "UPDATE public_snapshot_imports SET generated_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' WHERE snapshot_id=$1", dst.snap.ID); err != nil {
		t.Fatal(err)
	}
	check(dst, false)
	if _, err := publicsnapshot.Import(ctx, db, dst.snap.ID, file, trust); err != nil {
		t.Fatal(err)
	}
	check(dst, true)
	if p, err := q.ApprovedPackages(ctx, []uuid.UUID{dst.snap.ID}); err != nil || len(p) != 0 {
		t.Fatal("offline import granted lookup permission")
	}
	m.ID = uuid.New()
	m.Generated = time.Now().UTC()
	m.Datasets.Licenses[0].Integrity = strings.Repeat("a", 64)
	sign()
	if _, err := publicsnapshot.Import(ctx, db, dst.snap.ID, file, trust); err == nil {
		t.Fatal("unrelated import accepted")
	}
	check(dst, true)
	if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := publicsnapshot.Import(ctx, db, dst.snap.ID, file, trust); err == nil {
		t.Fatal("unsigned import accepted")
	}
	check(dst, true)
	if err := publicsnapshot.Revoke(ctx, db, dst.snap.ID); err != nil {
		t.Fatal(err)
	}
	check(dst, false)
	if !slices.Equal(m.Datasets.Licenses[0].Files, []publicsnapshot.Text{{Path: "LICENSE", Text: string(mit)}}) {
		t.Fatal("non-archive fields exported")
	}
}

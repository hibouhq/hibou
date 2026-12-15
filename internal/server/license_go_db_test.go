package server

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/licenseclassifier/v2/assets"
	"github.com/google/uuid"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/store"
)

func TestLicenseGoProxyApprovals(t *testing.T) {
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
	const file = "example.org/lib@v1.0.0/LICENSE"
	text, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	entry, err := writer.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(text); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	sum, err := dirhash.Hash1([]string{file}, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(text)), nil })
	if err != nil {
		t.Fatal(err)
	}
	doc := store.InventoryDocument{}
	for _, version := range []string{"v1.0.0", "v1.1.0"} {
		c, err := srv.queries.UpsertComponent(ctx, "pkg:golang/example.org/lib@"+version, "example.org/lib", version, "go")
		if err != nil {
			t.Fatal(err)
		}
		doc.Rows = append(doc.Rows, store.InventoryRow{ComponentID: c.ID})
		for _, token := range []string{"A", "B"} {
			digest := "h1:" + token + strings.Repeat("A", 42) + "="
			if token == "A" {
				digest = sum
			}
			doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{ComponentID: c.ID, Binding: &license.Binding{Origin: "go", Integrity: digest}, SourceKind: "inventory:go.sum", Occurrence: version + token, Relationship: "unspecified"})
		}
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:go", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/example.org/lib/@v/v1.0.0.zip" {
			t.Errorf("unexpected lookup %s", r.URL)
		}
		_, _ = w.Write(archive.Bytes())
	}))
	defer proxy.Close()
	srv.cfg.LicenseRecovery.GoProxyURL = proxy.URL
	recoverPage := func(n int32) {
		t.Helper()
		if err := srv.recoverLicensePage(ctx); err != nil || calls.Load() != n {
			t.Fatalf("calls=%d, error %v", calls.Load(), err)
		}
	}
	recoverPage(0)
	srv.cfg.LicenseRecovery.GoArchiveDir = t.TempDir()
	recoverPage(0)
	items, _, err := srv.queries.LicenseApprovals(ctx, org.ID, false, "", 0)
	if err != nil || len(items) != 4 {
		t.Fatalf("items=%v err=%v", items, err)
	}
	for _, item := range items {
		if item.Binding.Integrity == sum && strings.HasSuffix(item.PURL, "@v1.0.0") {
			items = []store.LicenseApproval{item}
			break
		}
	}
	if ok, err := srv.queries.SetLicenseApprovals(ctx, org.ID, items[:1], true); err != nil || !ok {
		t.Fatalf("approve %v %v", ok, err)
	}
	ids := []uuid.UUID{snap.ID}
	if shared, err := srv.queries.ApprovedPackages(ctx, ids); err != nil || len(shared) != 0 {
		t.Fatalf("unexpected deps.dev permission %v %v", shared, err)
	}
	if pending, err := srv.queries.PendingLicenseRecoveries(ctx, ids, []string{"go"}, 16); err != nil || len(pending) != 1 || !pending[0].GoProxyApproved || pending[0].Binding.Integrity != items[0].Binding.Integrity {
		t.Fatalf("candidates=%v err=%v", pending, err)
	}
	recoverPage(1)
	recoverPage(1)
	comps, err := srv.queries.ListComponentsBySnapshot(ctx, snap.ID)
	if err != nil || len(comps) != 2 {
		t.Fatalf("components %v error %v", comps, err)
	}
	for _, c := range comps {
		want := ""
		if strings.HasSuffix(c.Purl, "@v1.0.0") {
			want = "MIT"
		}
		if strings.Join(c.Licenses, ",") != want {
			t.Errorf("%s licenses=%v", c.Purl, c.Licenses)
		}
	}
}

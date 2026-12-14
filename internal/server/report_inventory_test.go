package server

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/store"
)

func TestReportInventoryMatchesSourcesBeforeMerging(t *testing.T) {
	s, repo, base, original := scaEvidenceFixture(t)
	ctx := context.Background()
	ref, err := s.queries.CreateRef(ctx, repo.ID, "refs/pull/42", store.RefTypePullRequest, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	head, err := s.queries.CreateSnapshot(ctx, ref.ID, strings.Repeat("b", 40), store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	component, err := s.queries.UpsertComponent(ctx, "pkg:npm/lodash@4.17.21", "lodash", "4.17.21", "npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	updated := store.InventoryDocument{Rows: []store.InventoryRow{{ComponentID: component.ID, Labels: original.Rows[0].Labels}}}
	attach := func(snapshot uuid.UUID, label, tool string, doc store.InventoryDocument) uuid.UUID {
		t.Helper()
		artifact, err := s.queries.CreateSnapshotArtifact(ctx, store.CreateSnapshotArtifactParams{
			SnapshotID: snapshot, Kind: "sbom", ToolName: &tool, Filename: label, ObjectKey: "fixture/" + uuid.NewString(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.queries.IngestInventorySource(ctx, snapshot, "sbom:"+label, &artifact.ID, nil, doc); err != nil {
			t.Fatal(err)
		}
		return artifact.ID
	}
	compare := func(mode store.ReportInventoryMode, complete bool, matched, baseCount, headCount int) store.ReportInventory {
		t.Helper()
		got, err := s.queries.CompareReportInventory(ctx, base.ID, head.ID, mode)
		if err != nil {
			t.Fatal(err)
		}
		if got.Complete != complete || got.Matched != matched || len(got.Base) != baseCount || len(got.Head) != headCount {
			t.Fatalf("unexpected coverage %+v", got)
		}
		return got
	}
	attach(base.ID, "repo", "syft", original)
	compare(store.ReportPartialInventory, false, 0, 0, 0)
	attach(head.ID, "repo", "syft", updated)
	compare(store.ReportPartialInventory, true, 1, 0, 0) // complete coverage reuses the gate's delta
	compare(store.ReportFullInventory, true, 1, 1, 1)
	// The image already ships the version the PR introduces in the repo.
	attach(base.ID, "image", "trivy", updated)
	compare(store.ReportCoverageOnly, false, 1, 0, 0)
	common := compare(store.ReportPartialInventory, false, 1, 1, 1)
	changes := delta.DiffComponents(common.Base, common.Head)
	if common.MissingOnHead != 1 || changes.Updated != 1 || changes.Removed != 0 || changes.Changes[0].PreviousVersion != "4.17.20" {
		t.Fatalf("changes %+v", changes)
	}
	image := attach(head.ID, "image", "trivy", original)
	compare(store.ReportPartialInventory, true, 2, 0, 0)
	if _, err := s.queries.RevokeSnapshotArtifact(ctx, image, nil, "fixture"); err != nil {
		t.Fatal(err)
	}
	compare(store.ReportPartialInventory, false, 1, 1, 1)
	// Identical labels from different tools cannot establish a match.
	attach(base.ID, "other", "syft", updated)
	attach(head.ID, "other", "trivy", original)
	compare(store.ReportPartialInventory, false, 1, 1, 1)
	// Multiple matched sources may contribute the same PURL.
	attach(base.ID, "duplicate", "syft", original)
	attach(head.ID, "duplicate", "syft", updated)
	compare(store.ReportPartialInventory, false, 2, 1, 1)
	// Unchanged shared sets need no component transfer even if coverage differs.
	set, err := s.queries.StoreInventorySet(ctx, repo.OrgID, original)
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"sbom:repo", "sbom:duplicate"} {
		if err := s.queries.AttachInventorySource(ctx, head.ID, label, &set, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	compare(store.ReportPartialInventory, false, 2, 0, 0)
}

func TestReportInventoryEmptyAndUnknown(t *testing.T) {
	s, repo, base, doc := scaEvidenceFixture(t)
	ctx := context.Background()
	head, err := s.queries.CreateSnapshot(ctx, base.RefID, strings.Repeat("b", 40), store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	set, err := s.queries.StoreInventorySet(ctx, repo.OrgID, doc)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := s.queries.StoreInventorySet(ctx, repo.OrgID, store.InventoryDocument{})
	if err != nil {
		t.Fatal(err)
	}
	attach := func(id uuid.UUID, set *int64) {
		t.Helper()
		if err := s.queries.AttachInventorySource(ctx, id, "repo", set, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	attach(base.ID, &set)
	attach(head.ID, nil)
	got, err := s.queries.CompareReportInventory(ctx, base.ID, head.ID, store.ReportFullInventory)
	if err != nil || got.Matched != 0 || got.Complete {
		t.Fatalf("unknown source %+v err=%v", got, err)
	}
	attach(head.ID, &empty)
	got, err = s.queries.CompareReportInventory(ctx, base.ID, head.ID, store.ReportFullInventory)
	if err != nil || !got.Complete || got.Matched != 1 || len(got.Head) != 0 || len(got.Base) != 1 {
		t.Fatalf("empty head %+v err=%v", got, err)
	}
	attach(base.ID, &empty)
	got, err = s.queries.CompareReportInventory(ctx, base.ID, head.ID, store.ReportFullInventory)
	if err != nil || !got.Complete || got.Matched != 1 || len(got.Base)+len(got.Head) != 0 {
		t.Fatalf("empty pair %+v err=%v", got, err)
	}
}

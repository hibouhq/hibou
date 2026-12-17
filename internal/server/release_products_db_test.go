package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
)

func TestReleaseProductStreams(t *testing.T) {
	srv, org, admin, _ := newDiscoveryTestServer(t)
	fake := &scannerScopeForge{
		compareCountingForge: &compareCountingForge{discoveryTestForgeProvider: &discoveryTestForgeProvider{id: "github"}},
		config: `version: 1
products:
  - id: cloud
    name: "Acme Cloud"
    tags: "cloud/v*"
    distribution: proprietary-network
  - id: agent
    name: "Acme Agent"
    tags: ["agent/v*", "agent-v*"]
    distribution: proprietary-distributed
  - id: sdk
    name: "Acme SDK"
    tags: "sdk/v*"
    distribution: oss-permissive
`,
	}
	srv.forges = map[string]forge.Provider{"github": fake}
	srv.repoConfigLoader = repoconfig.NewLoader(srv.forges, srv.log)
	repo := createUploadTestRepository(t, srv, org)
	bindTestOrgToForgeAccount(t, srv, org, "acme")
	ctx := t.Context()

	if _, err := srv.db.ExecContext(ctx, `UPDATE repositories SET provider_id=$2 WHERE id=$1`, repo.ID, "acme/"+uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	var err error
	repo, err = srv.queries.GetRepositoryByID(ctx, repo.ID)
	if err != nil || repo == nil {
		t.Fatalf("reload repo: %v", err)
	}

	deriveTag := func(tag string, idx int) error {
		sha := fmt.Sprintf("%040x", idx)
		ref, err := srv.queries.UpsertRef(ctx, repo.ID, tag, store.RefTypeTag, store.UpsertRefOptions{LatestCommitSHA: &sha})
		if err != nil {
			return err
		}
		snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, sha, store.SnapshotStatusComplete)
		if err != nil {
			return err
		}
		return srv.reconcileReleaseSnapshot(ctx, snap.ID)
	}

	for idx, tc := range []struct {
		tag  string
		want string
	}{
		{"cloud/v1.0.0", "cloud"},
		{"agent/v0.5.0", "agent"},
		{"sdk/v2.0.0", "sdk"},
	} {
		if err := deriveTag(tc.tag, idx+1); err != nil {
			t.Fatalf("deriveTag(%s): %v", tc.tag, err)
		}
		rel, err := srv.queries.GetReleaseByRepoVersion(ctx, repo.ID, tc.tag)
		if err != nil || rel == nil {
			t.Fatalf("GetReleaseByRepoVersion(%s): %v %v", tc.tag, rel, err)
		}
		if rel.ProductID != tc.want {
			t.Fatalf("tag %s product_id = %q, want %q", tc.tag, rel.ProductID, tc.want)
		}
	}

	// Filtering via ListReleasesWithRiskByRepo and handleListReleases by product_id.
	rows, total, err := srv.queries.ListReleasesWithRiskByRepo(ctx, repo.ID, store.ReleaseListFilters{ProductID: "agent"}, 20, 0)
	if err != nil || total != 1 || len(rows) != 1 || rows[0].Version != "agent/v0.5.0" || rows[0].ProductID != "agent" {
		t.Fatalf("filtered store list = %+v total=%d err=%v", rows, total, err)
	}
	req := newRepoRequest(t, admin, http.MethodGet, "/releases?product_id=sdk", "github", org.Slug, repo.Slug)
	rec := httptest.NewRecorder()
	srv.handleListReleases(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleListReleases = %d %s", rec.Code, rec.Body.String())
	}
	var listed struct {
		Data []store.ReleaseWithRisk `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Data) != 1 || listed.Data[0].Version != "sdk/v2.0.0" || listed.Data[0].ProductID != "sdk" {
		t.Fatalf("filtered API response = %+v", listed.Data)
	}

	// Rule changes and re-upserts must NOT reassign an existing release's product_id.
	cloudRel, err := srv.queries.GetReleaseByRepoVersion(ctx, repo.ID, "cloud/v1.0.0")
	if err != nil || cloudRel == nil {
		t.Fatal(err)
	}
	fake.config = `version: 1
products:
  - id: renamed-cloud
    tags: "cloud/v*"
`
	if _, err := srv.queries.UpsertRelease(ctx, store.UpsertReleaseParams{
		RepoID:    repo.ID,
		RefID:     cloudRel.RefID,
		Version:   "cloud/v1.0.0",
		ProductID: "renamed-cloud",
	}); err != nil {
		t.Fatal(err)
	}
	reloaded, err := srv.queries.GetReleaseByRepoVersion(ctx, repo.ID, "cloud/v1.0.0")
	if err != nil || reloaded.ProductID != "cloud" {
		t.Fatalf("existing release product_id mutated to %q (want cloud)", reloaded.ProductID)
	}

	// Explicit products: [] disables tag release derivation.
	fake.config = "version: 1\nproducts: []\n"
	if err := deriveTag("v9.9.9", 10); err != nil {
		t.Fatalf("products: [] deriveTag: %v", err)
	}
	if got, err := srv.queries.GetReleaseByRepoVersion(ctx, repo.ID, "v9.9.9"); err != nil || got != nil {
		t.Fatalf("products: [] created release %+v err=%v", got, err)
	}

	// Overlapping equal-prefix globs defer release creation with ErrAmbiguousProductTag.
	fake.config = `version: 1
products:
  - id: a
    tags: "rel-*a"
  - id: b
    tags: "rel-*"
`
	if err := deriveTag("rel-1a", 11); !errors.Is(err, repoconfig.ErrAmbiguousProductTag) {
		t.Fatalf("ambiguous deriveTag err = %v, want ErrAmbiguousProductTag", err)
	}
	if got, err := srv.queries.GetReleaseByRepoVersion(ctx, repo.ID, "rel-1a"); err != nil || got != nil {
		t.Fatalf("ambiguous tag created release %+v err=%v", got, err)
	}
	if !strings.Contains(fake.config, "rel-*a") {
		t.Fatal("sanity")
	}
}

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/licenseclassifier/v2/assets"
	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
)

func TestRolloutAcceptanceLargeInventoryMultiStreamNotices(t *testing.T) {
	srv, org, _, member := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()

	commit := strings.Repeat("c", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}

	const mitCount = 2000
	doc := store.InventoryDocument{
		Rows:              make([]store.InventoryRow, 0, mitCount+1),
		LicenseAssertions: make([]store.InventoryLicenseAssertion, 0, mitCount+1),
	}
	binding := &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("C", 86) + "=="}
	for i := range mitCount {
		name := fmt.Sprintf("mit-%04d", i)
		purl := "pkg:npm/" + name + "@1.0.0"
		comp, err := srv.queries.UpsertComponent(ctx, purl, name, "1.0.0", "npm")
		if err != nil {
			t.Fatal(err)
		}
		doc.Rows = append(doc.Rows, store.InventoryRow{
			ComponentID: comp.ID,
			Labels:      []byte(`{"module:services/cloud":true,"path:services/cloud/package-lock.json":true}`),
		})
		doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{
			ComponentID:  comp.ID,
			Binding:      binding,
			SourceKind:   "inventory:npm",
			Occurrence:   name,
			Relationship: "expression",
			Raw:          []string{"MIT"},
			Licenses:     []string{"MIT"},
		})
	}

	gplComp, err := srv.queries.UpsertComponent(ctx, "pkg:npm/shared-gpl@1.0.0", "shared-gpl", "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	doc.Rows = append(doc.Rows, store.InventoryRow{
		ComponentID: gplComp.ID,
		Labels:      []byte(`{"module:services/agent":true,"path:services/agent/package-lock.json":true,"module:services/cloud":true,"path:services/cloud/package-lock.json":true}`),
	})
	doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{
		ComponentID:  gplComp.ID,
		Binding:      binding,
		SourceKind:   "inventory:npm",
		Occurrence:   "shared-gpl",
		Relationship: "expression",
		Raw:          []string{"GPL-3.0-only"},
		Licenses:     []string{"GPL-3.0-only"},
	})

	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "depinventory:lockfiles", nil, nil, doc); err != nil {
		t.Fatal(err)
	}

	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Version:     repoconfig.CurrentVersion,
		ProductsSet: true,
		Products: []repoconfig.ProductConfig{
			{ID: "agent", Tags: repoconfig.TagPatterns{"agent/v*"}, Distribution: "proprietary-distributed", Paths: []string{"services/agent/**"}},
			{ID: "cloud", Tags: repoconfig.TagPatterns{"cloud/v*"}, Distribution: "proprietary-network", Paths: []string{"services/cloud/**"}},
		},
	})

	if err := srv.syncLicenseFindingsForSnapshot(ctx, snap.ID); err != nil {
		t.Fatalf("syncLicenseFindingsForSnapshot(2001 components): %v", err)
	}

	var findingCount int
	if err := srv.db.QueryRowContext(ctx, `SELECT count(*) FROM vulnerabilities WHERE snapshot_id=$1 AND type='license'`, snap.ID).Scan(&findingCount); err != nil || findingCount != 1 {
		t.Fatalf("sparse license findings = %d (err=%v), want 1", findingCount, err)
	}

	postures, err := srv.queries.ListRepoProductPostures(ctx, repo.ID)
	if err != nil || len(postures) != 2 {
		t.Fatalf("postures = %+v (err=%v), want 2", postures, err)
	}
	if postures[0].ProductID != "agent" || postures[0].ContaminatedCount != 1 || postures[1].ProductID != "cloud" || postures[1].ContaminatedCount != 0 {
		t.Fatalf("unexpected postures: %+v", postures)
	}

	noticesPath := "/api/v1/orgs/github/" + org.Slug + "/repos/" + repo.Slug + "/notices"

	cloudReq := newRepoRequest(t, member, http.MethodGet, noticesPath+"?snapshot="+snap.ID.String()+"&product=cloud&draft=true", "github", org.Slug, repo.Slug)
	cloudRec := httptest.NewRecorder()
	srv.handleGetRepoNotices(cloudRec, cloudReq)
	if cloudRec.Code != http.StatusOK || cloudRec.Header().Get("X-Hibou-Notices-Profile") != "proprietary-network" {
		t.Fatalf("cloud notices = %d profile=%q body=%s", cloudRec.Code, cloudRec.Header().Get("X-Hibou-Notices-Profile"), cloudRec.Body.String())
	}
	if !strings.Contains(cloudRec.Body.String(), "mit-0000") || strings.Contains(cloudRec.Body.String(), "DO NOT DISTRIBUTE") {
		t.Fatalf("unexpected cloud notices content: %s", cloudRec.Body.String()[:min(300, cloudRec.Body.Len())])
	}

	agentReq := newRepoRequest(t, member, http.MethodGet, noticesPath+"?snapshot="+snap.ID.String()+"&product=agent&draft=true", "github", org.Slug, repo.Slug)
	agentRec := httptest.NewRecorder()
	srv.handleGetRepoNotices(agentRec, agentReq)
	if agentRec.Code != http.StatusConflict || agentRec.Header().Get("X-Hibou-Notices-Profile") != "proprietary-distributed" {
		t.Fatalf("agent notices = %d profile=%q body=%s", agentRec.Code, agentRec.Header().Get("X-Hibou-Notices-Profile"), agentRec.Body.String())
	}
	if !strings.Contains(agentRec.Body.String(), "contaminations") {
		t.Fatalf("agent notices missing contamination details: %s", agentRec.Body.String())
	}
}

func TestRolloutAcceptancePrivateNamespaceZeroEgress(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()

	privateNS := []string{"pkg:npm/@acme-internal/*"}
	routes := licenseresolve.Routes{NPM: true, Cargo: true, Go: true, GitHub: true}
	if _, reason := licenseresolve.Eligible(
		license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("A", 86) + "=="},
		"pkg:npm/%40acme-internal/secret-pkg@1.0.0",
		privateNS,
		routes,
	); reason != licenseresolve.ReasonPrivateScope {
		t.Fatalf("Eligible(private namespace) reason = %q, want %q", reason, licenseresolve.ReasonPrivateScope)
	}

	commit := strings.Repeat("d", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	comp, err := srv.queries.UpsertComponent(ctx, "pkg:npm/@acme-internal/secret-pkg@1.0.0", "@acme-internal/secret-pkg", "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	doc := store.InventoryDocument{
		Rows: []store.InventoryRow{{ComponentID: comp.ID}},
		LicenseAssertions: []store.InventoryLicenseAssertion{{
			ComponentID:  comp.ID,
			Binding:      &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("A", 86) + "=="},
			SourceKind:   "inventory:npm",
			Occurrence:   "secret-pkg",
			Relationship: "unspecified",
		}},
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:private", nil, nil, doc); err != nil {
		t.Fatal(err)
	}

	var requests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	srv.cfg.DepsDev.URL = ts.URL
	srv.cfg.DepsDev.Enabled = true
	srv.cfg.DepsDev.HashLookup = true
	srv.cfg.DepsDev.PrivateNamespaces = privateNS

	if err := srv.checkLicenseHashes(ctx, []uuid.UUID{snap.ID}); err != nil {
		t.Fatalf("checkLicenseHashes: %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("private namespace triggered %d external deps.dev requests, want 0", requests.Load())
	}
}

func TestRolloutAcceptanceMultiReplicaZeroRepeat(t *testing.T) {
	s, repo, _ := newReconciliationFixture(t)
	ctx := t.Context()

	var pubCalls atomic.Int32
	var statusWrites atomic.Int32
	var commentWrites atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/compare/"):
			_, _ = w.Write([]byte(`{"files":[]}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/statuses/"):
			pubCalls.Add(1)
			statusWrites.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && r.URL.Path == "/user":
			pubCalls.Add(1)
			_, _ = w.Write([]byte(`{"id":7}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/comments"):
			pubCalls.Add(1)
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
			pubCalls.Add(1)
			commentWrites.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":101}`))
		default:
			t.Errorf("unexpected forge request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	baseSHA := strings.Repeat("1", 40)
	baseRef, err := s.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &baseSHA})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.queries.CreateSnapshot(ctx, baseRef.ID, baseSHA, store.SnapshotStatusComplete); err != nil {
		t.Fatal(err)
	}

	headSHA := strings.Repeat("2", 40)
	prRef, err := s.queries.CreateRef(ctx, repo.ID, forge.PRRefName(repo.Provider, 17), store.RefTypePullRequest, nil, &baseRef.ID, &headSHA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.queries.CreateSnapshot(ctx, prRef.ID, headSHA, store.SnapshotStatusComplete); err != nil {
		t.Fatal(err)
	}

	if _, err := s.db.ExecContext(ctx, `UPDATE repositories SET pr_checks_mode='enabled', pr_checks_enabled_at=now(), pr_checks_generation=1 WHERE id=$1`, repo.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO pr_check_heads(repo_id,ref_name,head_sha,generation,admitted) VALUES($1,$2,$3,1,true)`, repo.ID, prRef.Name, headSHA); err != nil {
		t.Fatal(err)
	}

	newReplica := func() *forge.GatePublisher {
		gh := forge.NewGitHub("id", "sec", "", forge.WithAPIURL(ts.URL), forge.WithHTTPClient(ts.Client()), forge.WithServerToken("replica-token"))
		d := delta.NewStoreAdapter(s.queries)
		return forge.NewGatePublisher(
			map[string]forge.Provider{repo.Provider: gh},
			delta.NewService(d, s.log, d),
			s.bus,
			forge.NewGatePublisherStoreAdapter(s.queries),
			nil,
			nil,
			"",
			s.log,
		)
	}

	replicaA := newReplica()
	replicaA.PublishGateForRef(ctx, prRef.ID)
	afterA := pubCalls.Load()
	if statusWrites.Load() != 1 || commentWrites.Load() != 1 || afterA == 0 {
		t.Fatalf("replica A expected 1 status + 1 comment write, got calls=%d status=%d comment=%d", afterA, statusWrites.Load(), commentWrites.Load())
	}

	replicaB := newReplica()
	replicaB.PublishGateForRef(ctx, prRef.ID)
	if pubCalls.Load() != afterA {
		t.Fatalf("replica B repeated unchanged publication (%d -> %d requests)", afterA, pubCalls.Load())
	}
}

func TestRolloutAcceptanceOfflineRetainedEvidenceAndPolicyFlip(t *testing.T) {
	srv, org, _, member := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()

	commit := strings.Repeat("4", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	gplBytes, err := assets.ReadLicenseFile("License/GPL-2.0/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	comp, err := srv.queries.UpsertComponent(ctx, "pkg:npm/offline-gpl@1.0.0", "offline-gpl", "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	binding := &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("D", 86) + "=="}
	doc := store.InventoryDocument{
		Rows: []store.InventoryRow{{ComponentID: comp.ID}},
		LicenseAssertions: []store.InventoryLicenseAssertion{{
			ComponentID:  comp.ID,
			Binding:      binding,
			SourceKind:   "inventory:npm",
			Occurrence:   "offline-gpl",
			Relationship: "expression",
			Raw:          []string{"GPL-2.0"},
			Licenses:     []string{"GPL-2.0"},
		}},
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "depinventory:npm", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	assertions, err := srv.queries.ListSourceLicenseAssertions(ctx, org.ID, snap.ID)
	if err != nil || len(assertions) != 1 {
		t.Fatalf("assertions = %v err=%v", assertions, err)
	}
	rawAssertion, err := json.Marshal(assertions[0].InventoryLicenseAssertion)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(rawAssertion)
	evidence := map[string]any{
		"origin":        "registry.npmjs.org",
		"files":         []notices.File{{Path: "LICENSE", Text: "Copyright (c) 2025 Authors\n\n" + string(gplBytes)}},
		"file_licenses": []string{"GPL-2.0"},
	}
	if err := srv.queries.UpsertLicenseResolution(ctx, repo.ID, comp.ID, digest[:], "registry.npmjs.org", []string{"GPL-2.0"}, evidence, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	var egressCalls atomic.Int32
	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		egressCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	closed.Close()
	srv.cfg.DepsDev.URL = closed.URL

	noticesPath := "/api/v1/orgs/github/" + org.Slug + "/repos/" + repo.Slug + "/notices?snapshot=" + snap.ID.String()

	// Permissive-for-SaaS profile renders 200 OK with zero network egress.
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{Version: repoconfig.CurrentVersion, Distribution: "proprietary-network"})
	rec := httptest.NewRecorder()
	srv.handleGetRepoNotices(rec, newRepoRequest(t, member, http.MethodGet, noticesPath, "github", org.Slug, repo.Slug))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Hibou-Notices-Profile") != "proprietary-network" {
		t.Fatalf("proprietary-network = %d profile=%q body=%s", rec.Code, rec.Header().Get("X-Hibou-Notices-Profile"), rec.Body.String())
	}

	// Policy flip to proprietary-distributed fails closed using retained offline evidence only.
	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{Version: repoconfig.CurrentVersion, Distribution: "proprietary-distributed"})
	recFlip := httptest.NewRecorder()
	srv.handleGetRepoNotices(recFlip, newRepoRequest(t, member, http.MethodGet, noticesPath, "github", org.Slug, repo.Slug))
	if recFlip.Code != http.StatusConflict || recFlip.Header().Get("X-Hibou-Notices-Profile") != "proprietary-distributed" {
		t.Fatalf("proprietary-distributed = %d profile=%q body=%s", recFlip.Code, recFlip.Header().Get("X-Hibou-Notices-Profile"), recFlip.Body.String())
	}
	if egressCalls.Load() != 0 {
		t.Fatalf("expected 0 external calls from offline retained evidence, got %d", egressCalls.Load())
	}
}

func TestRolloutAcceptance251OverflowBudgetAndWarmCache(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()

	t.Cleanup(func() {
		_, _ = srv.db.Exec(`DELETE FROM license_hash_checks WHERE repo_id=$1`, repo.ID)
	})

	commit := strings.Repeat("5", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}

	const total = 251
	doc := store.InventoryDocument{
		Rows:              make([]store.InventoryRow, 0, total),
		LicenseAssertions: make([]store.InventoryLicenseAssertion, 0, total),
	}
	for i := range total {
		name := fmt.Sprintf("rollout-crate-%03d-%s", i, uuid.NewString()[:8])
		comp, err := srv.queries.UpsertComponent(ctx, "pkg:cargo/"+name+"@1.0.0", name, "1.0.0", "cargo")
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(name))
		b := license.Binding{Origin: "crates.io", Integrity: hex.EncodeToString(sum[:])}
		doc.Rows = append(doc.Rows, store.InventoryRow{ComponentID: comp.ID})
		doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{
			ComponentID:  comp.ID,
			Binding:      &b,
			SourceKind:   "inventory:cargo",
			Occurrence:   name,
			Relationship: "unspecified",
		})
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:overflow", nil, nil, doc); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"results":[{"version":{"versionKey":{"system":"CARGO","name":"ok","version":"1.0.0"},"licenses":["MIT"]}}]}`))
	}))
	defer ts.Close()

	srv.cfg.DepsDev.URL = ts.URL
	srv.cfg.DepsDev.Enabled = true
	srv.cfg.DepsDev.HashLookup = true

	start := time.Now()
	if err := srv.checkLicenseHashes(ctx, []uuid.UUID{snap.ID}); err != nil {
		t.Fatalf("pass 1: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("first 100-item pass took %v (> 5s budget)", elapsed)
	}
	pass1Calls := calls.Load()
	if pass1Calls == 0 || pass1Calls > 100 {
		t.Fatalf("pass 1 HTTP calls = %d, want in [1..100]", pass1Calls)
	}

	// Drain overflow batches (100 + 51 = 251 total).
	for range 2 {
		if err := srv.checkLicenseHashes(ctx, []uuid.UUID{snap.ID}); err != nil {
			t.Fatalf("overflow pass: %v", err)
		}
	}
	if calls.Load() != total {
		t.Fatalf("total calls after draining 251 = %d, want %d", calls.Load(), total)
	}

	// Warm pass must issue zero new external requests.
	if err := srv.checkLicenseHashes(ctx, []uuid.UUID{snap.ID}); err != nil {
		t.Fatalf("warm pass: %v", err)
	}
	if calls.Load() != total {
		t.Fatalf("warm cache issued extra calls (%d -> %d)", total, calls.Load())
	}
}

func TestRolloutAcceptanceCLIAndServerNoticesByteParity(t *testing.T) {
	srv, org, _, member := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()

	commit := strings.Repeat("6", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	mitBytes, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	comp, err := srv.queries.UpsertComponent(ctx, "pkg:npm/parity-pkg@1.0.0", "parity-pkg", "1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	binding := &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("E", 86) + "=="}
	doc := store.InventoryDocument{
		Rows: []store.InventoryRow{{ComponentID: comp.ID}},
		LicenseAssertions: []store.InventoryLicenseAssertion{{
			ComponentID:  comp.ID,
			Binding:      binding,
			SourceKind:   "inventory:npm",
			Occurrence:   "parity-pkg",
			Relationship: "expression",
			Raw:          []string{"MIT"},
			Licenses:     []string{"MIT"},
		}},
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "depinventory:npm", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	assertions, err := srv.queries.ListSourceLicenseAssertions(ctx, org.ID, snap.ID)
	if err != nil || len(assertions) != 1 {
		t.Fatalf("assertions = %v err=%v", assertions, err)
	}
	rawAssertion, err := json.Marshal(assertions[0].InventoryLicenseAssertion)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(rawAssertion)
	evidence := map[string]any{
		"origin":        "registry.npmjs.org",
		"files":         []notices.File{{Path: "LICENSE", Text: "Copyright (c) 2025 Parity Authors\n\n" + string(mitBytes)}},
		"file_licenses": []string{"MIT"},
	}
	if err := srv.queries.UpsertLicenseResolution(ctx, repo.ID, comp.ID, digest[:], "registry.npmjs.org", []string{"MIT"}, evidence, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	req := newRepoRequest(t, member, http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/repos/"+repo.Slug+"/notices?snapshot="+snap.ID.String(), "github", org.Slug, repo.Slug)
	rec := httptest.NewRecorder()
	srv.handleGetRepoNotices(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /notices = %d %s", rec.Code, rec.Body.String())
	}

	in, err := srv.noticesInput(ctx, org, repo, snap.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	classifier, err := noticesClassifier()
	if err != nil {
		t.Fatal(err)
	}
	cliOut, err := notices.BuildContext(ctx, in, classifier, notices.FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Body.String() != cliOut.Rendered {
		t.Fatalf("server vs CLI notices mismatch:\nserver:\n%s\ncli:\n%s", rec.Body.String(), cliOut.Rendered)
	}
}

func TestRolloutAcceptanceProductBuildSBOMIsolation(t *testing.T) {
	srv, org, admin, member := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()

	commit := strings.Repeat("d", 40)
	branchRef, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, branchRef.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	tagRef, err := srv.queries.UpsertRef(ctx, repo.ID, "cloud/v1.0.0", store.RefTypeTag, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	rel, err := srv.queries.UpsertRelease(ctx, store.UpsertReleaseParams{
		RepoID:     repo.ID,
		RefID:      tagRef.ID,
		SnapshotID: &snap.ID,
		Version:    "cloud/v1.0.0",
		ProductID:  "cloud",
	})
	if err != nil {
		t.Fatal(err)
	}

	mitBytes, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	mitText := "Copyright (c) 2026 SBOM Isolation Authors\n\n" + string(mitBytes)

	gplBytes, err := assets.ReadLicenseFile("License/GPL-3.0/license.txt")
	if err != nil {
		t.Fatal(err)
	}
	gplText := "Copyright (c) 2026 GPL Authors\n\n" + string(gplBytes)

	type compSpec struct {
		purl   string
		name   string
		eco    string
		lic    string
		text   string
		labels []byte
	}
	specs := []compSpec{
		{
			purl:   "pkg:npm/ui-shipped@1.0.0",
			name:   "ui-shipped",
			eco:    "npm",
			lic:    "MIT",
			text:   mitText,
			labels: []byte(`{"module:site":true,"path:site/package-lock.json":true,"sbom:hibou-depinventory.cdx.json":true,"sbom:ui-sbom.cdx.json":true}`),
		},
		{
			purl:   "pkg:npm/ui-only-gpl@1.0.0",
			name:   "ui-only-gpl",
			eco:    "npm",
			lic:    "GPL-3.0-only",
			text:   gplText,
			labels: []byte(`{"module:site":true,"path:site/package-lock.json":true,"sbom:hibou-depinventory.cdx.json":true}`),
		},
		{
			purl:   "pkg:npm/shared-server-mit@1.0.0",
			name:   "shared-server-mit",
			eco:    "npm",
			lic:    "MIT",
			text:   mitText,
			labels: []byte(`{"module:site":true,"path:site/package-lock.json":true,"module:cmd/cloud":true,"path:cmd/cloud/package-lock.json":true,"sbom:hibou-depinventory.cdx.json":true}`),
		},
		{
			purl:   "pkg:npm/build-only-tool@1.0.0",
			name:   "build-only-tool",
			eco:    "npm",
			lic:    "GPL-3.0-only",
			text:   gplText,
			labels: []byte(`{"module:site":true,"path:site/package-lock.json":true,"sbom:ui-sbom.cdx.json":true}`),
		},
		{
			purl:   "pkg:golang/example.com/agent-lib@v1.0.0",
			name:   "agent-lib",
			eco:    "go",
			lic:    "MIT",
			text:   mitText,
			labels: []byte(`{"module:cmd/agent":true,"path:cmd/agent/go.mod":true,"sbom:hibou-depinventory.cdx.json":true}`),
		},
	}

	binding := &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("F", 86) + "=="}
	doc := store.InventoryDocument{
		Rows:              make([]store.InventoryRow, 0, len(specs)),
		LicenseAssertions: make([]store.InventoryLicenseAssertion, 0, len(specs)),
	}
	specByCompID := make(map[uuid.UUID]compSpec, len(specs))
	for _, spec := range specs {
		comp, err := srv.queries.UpsertComponent(ctx, spec.purl, spec.name, "1.0.0", spec.eco)
		if err != nil {
			t.Fatal(err)
		}
		specByCompID[comp.ID] = spec
		doc.Rows = append(doc.Rows, store.InventoryRow{
			ComponentID: comp.ID,
			Labels:      spec.labels,
		})
		doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{
			ComponentID:  comp.ID,
			Binding:      binding,
			SourceKind:   "inventory:" + spec.eco,
			Occurrence:   spec.name,
			Relationship: "expression",
			Raw:          []string{spec.lic},
			Licenses:     []string{spec.lic},
		})
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:hibou-depinventory.cdx.json", nil, nil, doc); err != nil {
		t.Fatal(err)
	}

	assertions, err := srv.queries.ListSourceLicenseAssertions(ctx, org.ID, snap.ID)
	if err != nil || len(assertions) != len(specs) {
		t.Fatalf("assertions = %d (err=%v), want %d", len(assertions), err, len(specs))
	}
	for _, a := range assertions {
		spec := specByCompID[a.ComponentID]
		raw, err := json.Marshal(a.InventoryLicenseAssertion)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		evidence := map[string]any{
			"origin":        "registry.npmjs.org",
			"files":         []notices.File{{Path: "LICENSE", Text: spec.text}},
			"file_licenses": []string{spec.lic},
		}
		if err := srv.queries.UpsertLicenseResolution(ctx, repo.ID, a.ComponentID, digest[:], "registry.npmjs.org", []string{spec.lic}, evidence, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	srv.persistRepoIncidentConfig(ctx, repo.ID, &repoconfig.RepoConfig{
		Version: repoconfig.CurrentVersion,
		Dependencies: &repoconfig.DependenciesConfig{
			NotShipped: []string{"pkg:npm/build-only-tool"},
		},
		ProductsSet: true,
		Products: []repoconfig.ProductConfig{
			{
				ID:           "cloud",
				Tags:         repoconfig.TagPatterns{"cloud/v*"},
				Distribution: "proprietary-distributed",
				Paths:        []string{"cmd/cloud/**", "site/**"},
				SBOMCovers:   []string{"site/**"},
			},
			{
				ID:           "agent",
				Tags:         repoconfig.TagPatterns{"agent/v*"},
				Distribution: "proprietary-distributed",
				Paths:        []string{"cmd/agent/**"},
			},
		},
	})

	if err := srv.syncLicenseFindingsForSnapshot(ctx, snap.ID); err != nil {
		t.Fatalf("syncLicenseFindingsForSnapshot: %v", err)
	}
	postures, err := srv.queries.ListRepoProductPostures(ctx, repo.ID)
	if err != nil || len(postures) != 2 {
		t.Fatalf("postures = %+v (err=%v), want 2", postures, err)
	}
	for _, p := range postures {
		if p.ContaminatedCount != 0 {
			t.Fatalf("expected 0 contaminations for product %s, got %+v", p.ProductID, p)
		}
	}

	noticesPath := "/api/v1/orgs/github/" + org.Slug + "/repos/" + repo.Slug + "/notices"

	cloudReq := newRepoRequest(t, member, http.MethodGet, noticesPath+"?snapshot="+snap.ID.String()+"&product=cloud", "github", org.Slug, repo.Slug)
	cloudRec := httptest.NewRecorder()
	srv.handleGetRepoNotices(cloudRec, cloudReq)
	if cloudRec.Code != http.StatusOK {
		t.Fatalf("cloud GET /notices = %d %s", cloudRec.Code, cloudRec.Body.String())
	}
	cloudBody := cloudRec.Body.String()
	for _, want := range []string{"ui-shipped", "shared-server-mit"} {
		if !strings.Contains(cloudBody, want) {
			t.Fatalf("cloud notices missing %q:\n%s", want, cloudBody)
		}
	}
	for _, unwanted := range []string{"ui-only-gpl", "build-only-tool", "agent-lib"} {
		if strings.Contains(cloudBody, unwanted) {
			t.Fatalf("cloud notices unexpectedly included %q:\n%s", unwanted, cloudBody)
		}
	}

	agentReq := newRepoRequest(t, member, http.MethodGet, noticesPath+"?snapshot="+snap.ID.String()+"&product=agent", "github", org.Slug, repo.Slug)
	agentRec := httptest.NewRecorder()
	srv.handleGetRepoNotices(agentRec, agentReq)
	if agentRec.Code != http.StatusOK {
		t.Fatalf("agent GET /notices = %d %s", agentRec.Code, agentRec.Body.String())
	}
	agentBody := agentRec.Body.String()
	if !strings.Contains(agentBody, "agent-lib") || strings.Contains(agentBody, "ui-shipped") || strings.Contains(agentBody, "shared-server-mit") {
		t.Fatalf("unexpected agent notices:\n%s", agentBody)
	}

	evalReq := newRepoRequest(t, admin, http.MethodPost, "/notice-evaluations", "github", org.Slug, repo.Slug)
	chi.RouteContext(evalReq.Context()).URLParams.Add("releaseID", rel.ID.String())
	evalReq.Body = io.NopCloser(strings.NewReader(fmt.Sprintf(`{"snapshot_id":"%s","previous_revision":0,"reason":"verify cloud build SBOM"}`, snap.ID)))
	evalRec := httptest.NewRecorder()
	srv.handleReleaseNotices(evalRec, evalReq)
	if evalRec.Code != http.StatusCreated || !strings.Contains(evalRec.Body.String(), `"blocked":false`) {
		t.Fatalf("release evaluation = %d %s", evalRec.Code, evalRec.Body.String())
	}

	getRevReq := newRepoRequest(t, admin, http.MethodGet, "/notice-evaluations?revision=1", "github", org.Slug, repo.Slug)
	chi.RouteContext(getRevReq.Context()).URLParams.Add("releaseID", rel.ID.String())
	getRevRec := httptest.NewRecorder()
	srv.handleReleaseNotices(getRevRec, getRevReq)
	if getRevRec.Code != http.StatusOK || !strings.Contains(getRevRec.Body.String(), `"site/**"`) {
		t.Fatalf("release revision 1 missing sbom_covers pin: %d %s", getRevRec.Code, getRevRec.Body.String())
	}
}

func TestRolloutAcceptance5000TagBacklogWithBranchUpdate(t *testing.T) {
	srv, repo, _ := newReconciliationFixture(t)
	ctx := t.Context()

	tx, err := srv.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	domain := &Server{cfg: srv.cfg, queries: srv.queries.WithTx(tx), log: srv.log}

	oldMainSHA := strings.Repeat("a", 40)
	newMainSHA := strings.Repeat("b", 40)
	if _, err := tx.ExecContext(ctx, `INSERT INTO refs(repo_id, name, ref_type, latest_commit_sha) VALUES($1, $2, 'branch', $3)`,
		repo.ID, repo.DefaultBranch, oldMainSHA); err != nil {
		t.Fatal(err)
	}

	const tags = 5000
	const missing = forgeRefApplyBatch + 1
	_, err = tx.ExecContext(ctx, `
		WITH heads AS (
			INSERT INTO refs(repo_id, name, ref_type, latest_commit_sha)
			SELECT $1, 'v2.0.' || i, 'tag', lpad(to_hex(i), 40, '0')
			FROM generate_series(1, $2::int) i
			RETURNING id, name, latest_commit_sha
		), finished AS (
			INSERT INTO snapshots(ref_id, commit_sha, status)
			SELECT id, latest_commit_sha, 'complete' FROM heads
			RETURNING id, ref_id
		)
		INSERT INTO releases(repo_id, ref_id, snapshot_id, version, source)
		SELECT $1, h.id, f.id, h.name, 'tag'
		FROM heads h JOIN finished f ON f.ref_id = h.id
		WHERE split_part(h.name, '.', 3)::int > $3`, repo.ID, tags, missing)
	if err != nil {
		t.Fatal(err)
	}

	observed := make([]forge.RefObservation, 0, tags+1)
	previous := make([]forge.RefObservation, 0, tags+1)
	observed = append(observed, forge.RefObservation{Name: repo.DefaultBranch, SHA: newMainSHA, Tag: false})
	previous = append(previous, forge.RefObservation{Name: repo.DefaultBranch, SHA: oldMainSHA, Tag: false})
	for i := range tags {
		tagObs := forge.RefObservation{Name: fmt.Sprintf("v2.0.%d", i+1), SHA: fmt.Sprintf("%040x", i+1), Tag: true}
		observed = append(observed, tagObs)
		previous = append(previous, tagObs)
	}

	wantChanged := []bool{true, false, false}
	wantDeferred := []int{1, 0, 0}
	for poll := range wantDeferred {
		prevInput := observed
		sameRevision := true
		if poll == 0 {
			prevInput = previous
			sameRevision = false
		}
		start := time.Now()
		changed, deferred, checkpoint, err := domain.applyObservedRefs(ctx, repo, observed, prevInput, sameRevision)
		elapsed := time.Since(start)
		if err != nil || changed != wantChanged[poll] || deferred != wantDeferred[poll] || len(checkpoint) != tags+1 {
			t.Fatalf("poll %d: changed=%v (want %v) deferred=%d (want %d) checkpoint=%d err=%v",
				poll, changed, wantChanged[poll], deferred, wantDeferred[poll], len(checkpoint), err)
		}
		t.Logf("poll %d: changed=%v deferred=%d elapsed=%s", poll, changed, deferred, elapsed)
	}

	var storedSHA string
	if err := tx.QueryRowContext(ctx, `SELECT latest_commit_sha FROM refs WHERE repo_id=$1 AND ref_type='branch' AND name=$2`, repo.ID, repo.DefaultBranch).Scan(&storedSHA); err != nil {
		t.Fatal(err)
	}
	if storedSHA != newMainSHA {
		t.Fatalf("branch %s latest_commit_sha = %q, want %q", repo.DefaultBranch, storedSHA, newMainSHA)
	}
	candidates, err := domain.queries.ListTagReleaseCandidates(ctx, repo.ID)
	if err != nil || len(candidates) != 0 {
		t.Fatalf("remaining tag release candidates = %d (err=%v), want 0", len(candidates), err)
	}
}

func TestRolloutAcceptanceConcurrentNoticesLatencyAndMemory(t *testing.T) {
	srv, org, _, member := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()

	commit := strings.Repeat("9", 40)
	ref, err := srv.queries.UpsertRef(ctx, repo.ID, repo.DefaultBranch, store.RefTypeBranch, store.UpsertRefOptions{LatestCommitSHA: &commit})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, commit, store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}

	mitBytes, err := assets.ReadLicenseFile("License/MIT/pristine.txt")
	if err != nil {
		t.Fatal(err)
	}
	const count = 2001
	doc := store.InventoryDocument{
		Rows:              make([]store.InventoryRow, 0, count),
		LicenseAssertions: make([]store.InventoryLicenseAssertion, 0, count),
	}
	compTexts := make(map[uuid.UUID]string, count)
	binding := &license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-" + strings.Repeat("D", 86) + "=="}
	for i := range count {
		name := fmt.Sprintf("conc-mit-%04d", i)
		comp, err := srv.queries.UpsertComponent(ctx, "pkg:npm/"+name+"@1.0.0", name, "1.0.0", "npm")
		if err != nil {
			t.Fatal(err)
		}
		compTexts[comp.ID] = fmt.Sprintf("Copyright (c) 2026 Vendor %02d\n\n%s", i%20, string(mitBytes))
		doc.Rows = append(doc.Rows, store.InventoryRow{ComponentID: comp.ID})
		doc.LicenseAssertions = append(doc.LicenseAssertions, store.InventoryLicenseAssertion{
			ComponentID:  comp.ID,
			Binding:      binding,
			SourceKind:   "inventory:npm",
			Occurrence:   name,
			Relationship: "expression",
			Raw:          []string{"MIT"},
			Licenses:     []string{"MIT"},
		})
	}
	if _, err := srv.queries.IngestInventorySource(ctx, snap.ID, "sbom:hibou-depinventory.cdx.json", nil, nil, doc); err != nil {
		t.Fatal(err)
	}
	assertions, err := srv.queries.ListSourceLicenseAssertions(ctx, org.ID, snap.ID)
	if err != nil || len(assertions) != count {
		t.Fatalf("assertions = %d (err=%v), want %d", len(assertions), err, count)
	}
	for _, a := range assertions {
		raw, err := json.Marshal(a.InventoryLicenseAssertion)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		evidence := map[string]any{
			"origin":        "registry.npmjs.org",
			"files":         []notices.File{{Path: "LICENSE", Text: compTexts[a.ComponentID]}},
			"file_licenses": []string{"MIT"},
		}
		if err := srv.queries.UpsertLicenseResolution(ctx, repo.ID, a.ComponentID, digest[:], "registry.npmjs.org", []string{"MIT"}, evidence, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	const concurrency = 8
	noticesURL := "/api/v1/orgs/github/" + org.Slug + "/repos/" + repo.Slug + "/notices?snapshot=" + snap.ID.String()

	runtime.GC()
	var beforeMem, afterMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)

	var (
		wg        sync.WaitGroup
		durations = make([]time.Duration, concurrency)
		bodies    = make([]string, concurrency)
		codes     = make([]int, concurrency)
	)
	for i := range concurrency {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := newRepoRequest(t, member, http.MethodGet, noticesURL, "github", org.Slug, repo.Slug)
			rec := httptest.NewRecorder()
			start := time.Now()
			srv.handleGetRepoNotices(rec, req)
			durations[idx] = time.Since(start)
			codes[idx] = rec.Code
			bodies[idx] = rec.Body.String()
		}(i)
	}
	wg.Wait()
	runtime.ReadMemStats(&afterMem)

	for i := range concurrency {
		if codes[i] != http.StatusOK {
			t.Fatalf("worker %d status = %d body=%s", i, codes[i], bodies[i])
		}
		if bodies[i] == "" || bodies[i] != bodies[0] {
			t.Fatalf("worker %d notices body differs from worker 0 (len=%d vs %d)", i, len(bodies[i]), len(bodies[0]))
		}
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p95 := durations[int(float64(len(durations)-1)*0.95)]
	t.Logf("concurrent GET /notices (n=%d, components=%d): p95=%s max=%s totalAllocDelta=%dB",
		concurrency, count, p95, durations[len(durations)-1], afterMem.TotalAlloc-beforeMem.TotalAlloc)
}

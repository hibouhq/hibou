package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

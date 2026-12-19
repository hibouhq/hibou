package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/presence"
	"github.com/hibouhq/hibou/internal/sarif"
	"github.com/hibouhq/hibou/internal/store"
)

func TestFouineCoveragePreservesOpenFindings(t *testing.T) {
	engine, pack := strings.Repeat("a", 64), strings.Repeat("b", 64)
	run := func(scope, manifest, driver, notification string) store.ProducerRun {
		t.Helper()
		raw := fmt.Sprintf(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fouine","properties":{"engineBlake3":%q,"rulepackBlake3":%q}}},"properties":{"hibouCoverage":{"mode":"incremental-equivalent","effectiveScope":%q,"rulepackDigest":%q}},"invocations":[{"executionSuccessful":true,"toolExecutionNotifications":[%s]}],"results":[]}]}`, engine, driver, scope, manifest, notification)
		doc, err := sarif.Parse(strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		r := sarifProducerRuns(doc, store.SnapshotArtifact{}, nil)[0]
		return store.ProducerRun{Producer: r.Producer, Outcome: r.Outcome, Scope: r.Scope, ScopePaths: r.ScopePaths, Detail: r.Detail, SkippedFiles: r.SkippedFiles, CoverageMetadata: r.CoverageMetadata, ConfigDigest: r.ConfigDigest}
	}
	complete := run("full", pack, pack, "")
	file := "pod.yaml"
	row := store.Vulnerability{ID: uuid.New(), ScannerName: "fouine", Fingerprint: "network", Type: "iac", FilePath: &file, Presence: store.PresenceReported, Status: "detected"}
	original := presence.Snapshot{ID: uuid.New(), Rows: []store.Vulnerability{row}, Runs: []store.ProducerRun{complete}}
	other := strings.Repeat("c", 64)
	for name, runs := range map[string][]store.ProducerRun{
		"missing manifest digest": {run("full", "", pack, "")},
		"rule config note":        {run("full", pack, pack, `{"descriptor":{"id":"fouine.config.error"},"level":"note","message":{"text":""}}`)},
		"missing producer":        nil,
		"restricted target":       {run("partial", pack, pack, "")},
		"conflicting digest":      {run("full", other, pack, "")},
		"missing rule":            {run("full", pack, pack, `{"level":"warning","message":{"text":"rule failed to load"}}`)},
		"missing companion":       {run("full", pack, pack, `{"descriptor":{"id":"fouine.boundary.invalid_kubernetes_yaml"},"level":"note","message":{"text":"invalid YAML"}}`)},
		"skipped other file":      {run("full", pack, pack, `{"descriptor":{"id":"fouine.skip.too_large"},"level":"warning","locations":[{"physicalLocation":{"artifactLocation":{"uri":"policy.yaml"}}}],"message":{"text":"over limit"}}`)},
		"changed pack":            {run("full", other, other, "")},
	} {
		t.Run(name, func(t *testing.T) {
			next := presence.Snapshot{ID: uuid.New(), Runs: runs}
			carries, resolutions := presence.Plan(original, next, presence.Options{})
			if len(carries) != 1 || carries[0].Presence != store.PresenceNotRechecked || len(resolutions) != 0 {
				t.Fatalf("carries=%+v resolutions=%+v", carries, resolutions)
			}
			carried := row
			carried.Presence = store.PresenceNotRechecked
			carried.LastSeenSnapshotID = &original.ID
			next.Rows = []store.Vulnerability{carried}
			opts := presence.Options{FouineOrigins: map[uuid.UUID][]store.ProducerRun{original.ID: original.Runs}}
			if _, resolved := presence.Plan(next, presence.Snapshot{Runs: runs}, opts); len(resolved) != 0 {
				t.Fatal("repeat incomplete scan resolved finding")
			}
			if _, resolved := presence.Plan(next, presence.Snapshot{Runs: original.Runs}, opts); len(resolved) != 1 || resolved[0].Reason != presence.ResolvedFixed {
				t.Fatalf("full rescan: %+v", resolved)
			}
		})
	}
}

func TestFouineCoverageUsesLastReportedSnapshot(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()
	ref, err := srv.queries.CreateRef(ctx, repo.ID, "main", store.RefTypeBranch, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := "fouine-det:" + strings.Repeat("a", 64) + ":" + strings.Repeat("b", 64)
	b := "fouine-det:" + strings.Repeat("a", 64) + ":" + strings.Repeat("c", 64)
	for i, digest := range []string{a, b, b, a} {
		snap, err := srv.queries.CreateSnapshot(ctx, ref.ID, fmt.Sprintf("sha-coverage-%d", i), store.SnapshotStatusComplete)
		if err != nil {
			t.Fatal(err)
		}
		run := store.ProducerRunInput{Producer: "fouine", ConfigDigest: &digest, Scope: "full", Outcome: "completed"}
		if i == 0 {
			seedPresenceFinding(t, srv, snap.ID, "sast", "fouine", "fouine-fp", "main.go")
			run.FindingCount = 1
		}
		recordRun(t, srv, snap.ID, run)
		if i == 0 {
			continue
		}
		input, err := srv.loadPresenceInputs(ctx, srv.queries, snap)
		if err != nil {
			t.Fatal(err)
		}
		carries, resolved := presence.Plan(input.before, input.after, input.opts)
		if i == 3 {
			if len(carries) != 0 || len(resolved) != 1 {
				t.Fatalf("restored original pack: carries=%+v resolved=%+v", carries, resolved)
			}
		} else if len(carries) != 1 || carries[0].Reason != presence.ReasonPackUnverified || len(resolved) != 0 {
			t.Fatalf("changed pack on scan %d: carries=%+v resolved=%+v", i, carries, resolved)
		}
		srv.reconcileFindingPresence(ctx, snap.ID)
	}
}

func TestFouinePerFindingDependenciesAndMixedRunsDB(t *testing.T) {
	srv, org, _, _ := newDiscoveryTestServer(t)
	repo := createUploadTestRepository(t, srv, org)
	ctx := t.Context()
	ref, err := srv.queries.CreateRef(ctx, repo.ID, "main", store.RefTypeBranch, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	eng := strings.Repeat("a", 64)
	rpk := strings.Repeat("b", 64)

	// Snapshot 0: full Fouine scan reporting file-, directory-, and workspace-scoped findings.
	s0, err := srv.queries.CreateSnapshot(ctx, ref.ID, "sha-dep-0", store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	sarif0 := fmt.Sprintf(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fouine","semanticVersion":"0.1.0","properties":{"engineBlake3":"blake3:%s","rulepackBlake3":"blake3:%s"},"rules":[{"id":"H-GO-008","name":"tls"},{"id":"H-K8S-014","name":"np"},{"id":"H-TF-006","name":"ebs"}]}},"properties":{"hibouCoverage":{"mode":"full","effectiveScope":"full","rulepackDigest":"blake3:%s"}},"invocations":[{"executionSuccessful":true}],"results":[
	  {"ruleId":"H-GO-008","level":"error","message":{"text":"tls"},"fingerprints":{"matchBasedId/v1":"fp-file-ok"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.go"},"region":{"startLine":1}}}],"properties":{"fouineDependencies":{"scope":"file","files":["app.go"]}}},
	  {"ruleId":"H-K8S-014","level":"warning","message":{"text":"np"},"fingerprints":{"matchBasedId/v1":"fp-dir-ok"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"k8s-a/pod.yaml"},"region":{"startLine":1}}}],"properties":{"fouineDependencies":{"scope":"directory","scopePath":"k8s-a","files":["k8s-a/pod.yaml"]}}},
	  {"ruleId":"H-K8S-014","level":"warning","message":{"text":"np2"},"fingerprints":{"matchBasedId/v1":"fp-dir-blocked"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"k8s-b/pod.yaml"},"region":{"startLine":1}}}],"properties":{"fouineDependencies":{"scope":"directory","scopePath":"k8s-b","files":["k8s-b/pod.yaml"]}}},
	  {"ruleId":"H-TF-006","level":"error","message":{"text":"ebs"},"fingerprints":{"matchBasedId/v1":"fp-ws"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"infra/main.tf"},"region":{"startLine":1}}}],"properties":{"fouineDependencies":{"scope":"workspace","files":["infra/main.tf"]}}}
	]}]}`, eng, rpk, rpk)
	if _, _, err := srv.ingestFouineSARIF(ctx, repo, s0, "sha-dep-0", []byte(sarif0)); err != nil {
		t.Fatalf("ingest s0: %v", err)
	}

	// Snapshot 1: partial scan with excluded vendor/**, skipped other.go (timeout), and located boundary in k8s-b/.
	s1, err := srv.queries.CreateSnapshot(ctx, ref.ID, "sha-dep-1", store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	sarif1 := fmt.Sprintf(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fouine","semanticVersion":"0.1.0","properties":{"engineBlake3":"blake3:%s","rulepackBlake3":"blake3:%s"}}},"properties":{"hibouCoverage":{"mode":"full","effectiveScope":"partial","rulepackDigest":"blake3:%s","excludedPaths":["vendor/**"],"targetPaths":["app.go","k8s-a","k8s-b","infra/main.tf"]}},"invocations":[{"executionSuccessful":true,"toolExecutionNotifications":[
	  {"descriptor":{"id":"fouine.skip.timeout"},"level":"warning","message":{"text":"timeout"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"other.go"}}}]},
	  {"descriptor":{"id":"fouine.boundary.invalid_kubernetes_yaml"},"level":"note","message":{"text":"bad yaml"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"k8s-b/broken.yaml"}}}]}
	]}],"results":[]}]}`, eng, rpk, rpk)
	if _, _, err := srv.ingestFouineSARIF(ctx, repo, s1, "sha-dep-1", []byte(sarif1)); err != nil {
		t.Fatalf("ingest s1: %v", err)
	}
	rows1 := presenceByFingerprint(t, srv, s1.ID)
	if _, ok := rows1["fp-file-ok"]; ok {
		t.Fatalf("unrelated file-scoped finding should have resolved: %+v", rows1["fp-file-ok"])
	}
	if _, ok := rows1["fp-dir-ok"]; ok {
		t.Fatalf("unrelated directory-scoped finding should have resolved: %+v", rows1["fp-dir-ok"])
	}
	for _, kept := range []string{"fp-dir-blocked", "fp-ws"} {
		if r, ok := rows1[kept]; !ok || r.Presence != store.PresenceNotRechecked {
			t.Fatalf("%s should stay not_rechecked: %+v (ok=%v)", kept, r, ok)
		}
	}

	// Snapshot 2: restored complete scan resolves the remaining carried findings.
	s2, err := srv.queries.CreateSnapshot(ctx, ref.ID, "sha-dep-2", store.SnapshotStatusComplete)
	if err != nil {
		t.Fatal(err)
	}
	sarif2 := fmt.Sprintf(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fouine","semanticVersion":"0.1.0","properties":{"engineBlake3":"blake3:%s","rulepackBlake3":"blake3:%s"}}},"properties":{"hibouCoverage":{"mode":"full","effectiveScope":"full","rulepackDigest":"blake3:%s"}},"invocations":[{"executionSuccessful":true}],"results":[]}]}`, eng, rpk, rpk)
	if _, _, err := srv.ingestFouineSARIF(ctx, repo, s2, "sha-dep-2", []byte(sarif2)); err != nil {
		t.Fatalf("ingest s2: %v", err)
	}
	if rows2 := presenceByFingerprint(t, srv, s2.ID); len(rows2) != 0 {
		t.Fatalf("complete rescan should resolve all remaining findings, got %+v", rows2)
	}
}

func TestFouineNarrowerScopeWinsAcrossUploaderConfigAndSARIF(t *testing.T) {
	eng := strings.Repeat("a", 64)
	rpk := strings.Repeat("b", 64)
	digest := "fouine-det:" + eng + ":" + rpk

	fileFinding := func(fp, p string) store.Vulnerability {
		path := p
		return store.Vulnerability{
			ID:           uuid.New(),
			ScannerName:  "fouine",
			Fingerprint:  fp,
			Type:         "sast",
			FilePath:     &path,
			Presence:     store.PresenceReported,
			Status:       "detected",
			Metadata:     []byte(fmt.Sprintf(`{"fouine_dependencies":{"scope":"file","files":[%q]}}`, p)),
		}
	}
	prev := presence.Snapshot{
		ID: uuid.New(),
		Rows: []store.Vulnerability{
			fileFinding("fp-a", "services/a/app.go"),
			fileFinding("fp-b", "services/b/other.go"),
		},
		Runs: []store.ProducerRun{{
			Producer:     "fouine",
			Scope:        store.ProducerScopeFull,
			Outcome:      store.ProducerOutcomeCompleted,
			ConfigDigest: &digest,
			FindingCount: 2,
		}},
	}
	buildRun := func(sarifScope string, targetPaths []string, artifact store.SnapshotArtifact) store.ProducerRun {
		t.Helper()
		tpJSON := "[]"
		if targetPaths != nil {
			quoted := make([]string, len(targetPaths))
			for i, p := range targetPaths {
				quoted[i] = fmt.Sprintf("%q", p)
			}
			tpJSON = "[" + strings.Join(quoted, ",") + "]"
		}
		raw := fmt.Sprintf(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fouine","properties":{"engineBlake3":"blake3:%s","rulepackBlake3":"blake3:%s"}}},"properties":{"hibouCoverage":{"mode":"full","effectiveScope":%q,"rulepackDigest":"blake3:%s","targetPaths":%s}},"invocations":[{"executionSuccessful":true}],"results":[]}]}`, eng, rpk, sarifScope, rpk, tpJSON)
		doc, err := sarif.Parse(strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		r := sarifProducerRuns(doc, artifact, nil)[0]
		return store.ProducerRun{
			Producer:         r.Producer,
			Scope:            r.Scope,
			ScopeDeclared:    r.ScopeDeclared,
			ScopePaths:       r.ScopePaths,
			Outcome:          r.Outcome,
			Detail:           r.Detail,
			SkippedFiles:     r.SkippedFiles,
			CoverageMetadata: r.CoverageMetadata,
			ConfigDigest:     r.ConfigDigest,
		}
	}
	full := store.ProducerScopeFull
	partial := store.ProducerScopePartial

	cases := []struct {
		name        string
		sarifScope  string
		targetPaths []string
		artifact    store.SnapshotArtifact
		wantFixed   []string
		wantCarried map[string]string
	}{
		{
			name:        "uploader full cannot override partial SARIF",
			sarifScope:  "partial",
			targetPaths: []string{"services/a/app.go"},
			artifact:    store.SnapshotArtifact{Scope: &full},
			wantFixed:   []string{"fp-a"},
			wantCarried: map[string]string{"fp-b": presence.ReasonOutsideScope},
		},
		{
			name:        "uploader wider partial intersects with narrower SARIF",
			sarifScope:  "partial",
			targetPaths: []string{"services/a"},
			artifact:    store.SnapshotArtifact{Scope: &partial, ScopePaths: []string{"services"}},
			wantFixed:   []string{"fp-a"},
			wantCarried: map[string]string{"fp-b": presence.ReasonOutsideScope},
		},
		{
			name:        "narrower uploader partial intersects with wider SARIF",
			sarifScope:  "partial",
			targetPaths: []string{"services"},
			artifact:    store.SnapshotArtifact{Scope: &partial, ScopePaths: []string{"services/a"}},
			wantFixed:   []string{"fp-a"},
			wantCarried: map[string]string{"fp-b": presence.ReasonOutsideScope},
		},
		{
			name:        "disjoint partial scopes resolve nothing",
			sarifScope:  "partial",
			targetPaths: []string{"services/b"},
			artifact:    store.SnapshotArtifact{Scope: &partial, ScopePaths: []string{"services/a"}},
			wantCarried: map[string]string{"fp-a": presence.ReasonPartialScope, "fp-b": presence.ReasonPartialScope},
		},
		{
			name:        "partial SARIF without targetPaths cannot borrow uploader paths",
			sarifScope:  "partial",
			targetPaths: nil,
			artifact:    store.SnapshotArtifact{Scope: &partial, ScopePaths: []string{"services/a"}},
			wantCarried: map[string]string{"fp-a": presence.ReasonPartialScope, "fp-b": presence.ReasonPartialScope},
		},
		{
			name:       "partial uploader narrows full SARIF",
			sarifScope: "full",
			artifact:   store.SnapshotArtifact{Scope: &partial, ScopePaths: []string{"services/a"}},
			wantFixed:  []string{"fp-a"},
			wantCarried: map[string]string{
				"fp-b": presence.ReasonOutsideScope,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := buildRun(tc.sarifScope, tc.targetPaths, tc.artifact)
			carries, resolutions := presence.Plan(prev, presence.Snapshot{ID: uuid.New(), Runs: []store.ProducerRun{run}}, presence.Options{})
			gotFixed := make(map[string]string, len(resolutions))
			for _, res := range resolutions {
				gotFixed[res.Source.Fingerprint] = res.Reason
			}
			gotCarried := make(map[string]string, len(carries))
			for _, c := range carries {
				gotCarried[c.Source.Fingerprint] = c.Reason
			}
			if len(gotFixed) != len(tc.wantFixed) {
				t.Fatalf("fixed=%v want=%v (carried=%v)", gotFixed, tc.wantFixed, gotCarried)
			}
			for _, fp := range tc.wantFixed {
				if _, ok := gotFixed[fp]; !ok {
					t.Fatalf("expected %s fixed, got fixed=%v carried=%v", fp, gotFixed, gotCarried)
				}
			}
			if len(gotCarried) != len(tc.wantCarried) {
				t.Fatalf("carried=%v want=%v", gotCarried, tc.wantCarried)
			}
			for fp, wantReason := range tc.wantCarried {
				if gotCarried[fp] != wantReason {
					t.Fatalf("%s: reason=%q want=%q", fp, gotCarried[fp], wantReason)
				}
			}
		})
	}
}

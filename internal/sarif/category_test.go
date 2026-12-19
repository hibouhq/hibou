package sarif

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestCategoryResolver_ADR072(t *testing.T) {
	resolver := NewCategoryResolver(map[TrustedRuleKey]CategoryMapping{
		{
			TenantID:   "org-1",
			Producer:   "fouine",
			PackDigest: "sha256:abc",
			RuleID:     "acme/RETRY-001",
		}: {Category: CategoryReliability, Revision: 3, Reason: "reviewed"},
	})

	// 1. Trusted Fouine descriptor with secondary tag keeps one primary category and strips reserved tags.
	props := json.RawMessage(`{"fouineConcern":"reliability","fouineTags":["performance","security","retries"]}`)
	res := resolver.Resolve(ResolveInput{
		TenantID:               "org-1",
		Producer:               "fouine",
		PackDigest:             "sha256:abc",
		RuleID:                 "acme/RETRY-001",
		ProducerVerified:       true,
		ClaimedSARIFProperties: props,
	})
	if res.Category != CategoryReliability || res.MappingRevision != 3 {
		t.Fatalf("unexpected resolution: %+v", res)
	}
	if len(res.SecondaryTags) != 2 || res.SecondaryTags[0] != "performance" || res.SecondaryTags[1] != "retries" {
		t.Fatalf("expected reserved tags stripped, got %v", res.SecondaryTags)
	}

	// 2. Forged unverified import claiming `performance` or `licensing` falls back to Unclassified.
	for _, forged := range []string{
		`{"fouineConcern":"performance"}`,
		`{"fouineConcern":"licensing"}`,
		`{"fouineConcern":"security"}`,
	} {
		got := resolver.Resolve(ResolveInput{
			TenantID:               "org-1",
			Producer:               "fouine",
			PackDigest:             "sha256:abc",
			RuleID:                 "acme/FORGED",
			ProducerVerified:       false,
			ClaimedSARIFProperties: json.RawMessage(forged),
		})
		if got.Category != CategoryUnclassified {
			t.Fatalf("forged %s resolved to %s, want other", forged, got.Category)
		}
	}

	// 3. Even verified Fouine descriptor cannot emit server-only `licensing`.
	gotLic := resolver.Resolve(ResolveInput{
		TenantID:               "org-1",
		Producer:               "fouine",
		PackDigest:             "sha256:abc",
		RuleID:                 "acme/LIC",
		ProducerVerified:       true,
		ClaimedSARIFProperties: json.RawMessage(`{"fouineConcern":"licensing"}`),
	})
	if gotLic.Category != CategoryUnclassified {
		t.Fatalf("claimed licensing must fall back to other, got %s", gotLic.Category)
	}

	// 4. Native security and evaluated ADR-067 license breaches stay independent.
	if got := resolver.Resolve(ResolveInput{IsNativeSecurity: true}); got.Category != CategorySecurity {
		t.Fatalf("native security resolved to %s", got.Category)
	}
	if got := resolver.Resolve(ResolveInput{IsADR067LicenseBreach: true}); got.Category != CategoryLicensing {
		t.Fatalf("adr067 breach resolved to %s", got.Category)
	}

	// 5. Rich vs plain labels match ADR-072 exactly.
	if CategoryLabel(CategorySecurity, true) != "🛡️ Security" ||
		CategoryLabel(CategoryReliability, true) != "🔧 Reliability" ||
		CategoryLabel(CategoryPerformance, true) != "⚡ Performance" ||
		CategoryLabel(CategoryMaintainability, true) != "🧹 Maintainability" ||
		CategoryLabel(CategoryLicensing, true) != "License policy" ||
		CategoryLabel(CategoryUnclassified, true) != "Unclassified" ||
		CategoryLabel(CategoryPerformance, false) != "Performance" {
		t.Fatalf("unexpected category labels")
	}
}

func TestParse_PopulatesRuleDescriptorFouineMetadata(t *testing.T) {
	raw := []byte(`{
		"version": "2.1.0",
		"runs": [{
			"tool": {
				"driver": {
					"name": "fouine",
					"rules": [{
						"id": "H-DOCKER-001",
						"shortDescription": {"text": "test"},
						"properties": {
							"fouineConcern": "reliability",
							"fouineTags": ["containers", "security", "performance"]
						}
					}]
				}
			},
			"results": [{
				"ruleId": "H-DOCKER-001",
				"message": {"text": "msg"},
				"locations": [{"physicalLocation": {"artifactLocation": {"uri": "Dockerfile"}, "region": {"startLine": 1}}}]
			}]
		}]
	}`)
	doc, err := Parse(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	findings, err := ExtractFindings(doc, "repo-1")
	if err != nil {
		t.Fatalf("ExtractFindings failed: %v", err)
	}
	if len(findings) != 1 || findings[0].Rule == nil {
		t.Fatalf("unexpected extracted findings: %+v", findings)
	}
	desc := findings[0].Rule
	if desc.FouineConcern != "reliability" {
		t.Fatalf("FouineConcern = %q, want reliability", desc.FouineConcern)
	}
	if len(desc.FouineTags) != 2 || desc.FouineTags[0] != "containers" || desc.FouineTags[1] != "performance" {
		t.Fatalf("FouineTags = %v, want [containers performance]", desc.FouineTags)
	}
}

func TestCategoryHistoryStore_BackfillFacetsAndShadow(t *testing.T) {
	store := NewCategoryHistoryStore()
	// Historical snapshot pinned at mapping revision 1.
	store.RecordOccurrence(CategoryOccurrence{
		RepoID: "repo-1", FindingType: "sast", Fingerprint: "fp-1",
		SnapshotID: "snap-1", Category: CategoryReliability, Tags: []string{"perf", "retries"},
		MappingRevision: 1, RuleID: "acme/R1", Producer: "fouine", PackDigest: "sha256:p1",
	})
	// Duplicate occurrence of fp-1 in same snapshot must not double count facets.
	store.RecordOccurrence(CategoryOccurrence{
		RepoID: "repo-1", FindingType: "sast", Fingerprint: "fp-1",
		SnapshotID: "snap-1", Category: CategoryReliability, Tags: []string{"ops"},
		MappingRevision: 1, RuleID: "acme/R1", Producer: "fouine", PackDigest: "sha256:p1",
	})
	// Two unclassified verified occurrences + one unmapped + one unverified spoof in snap-2.
	store.RecordOccurrence(CategoryOccurrence{
		RepoID: "repo-1", FindingType: "sast", Fingerprint: "fp-unmapped",
		SnapshotID: "snap-2", Category: CategoryUnclassified,
		MappingRevision: 1, RuleID: "acme/UNMAPPED", Producer: "fouine", PackDigest: "sha256:p2",
		ProducerVerified: true,
	})
	store.RecordOccurrence(CategoryOccurrence{
		RepoID: "repo-1", FindingType: "sast", Fingerprint: "fp-spoof",
		SnapshotID: "snap-2", Category: CategoryUnclassified,
		MappingRevision: 1, RuleID: "acme/R2", Producer: "fouine", PackDigest: "sha256:p2",
		ProducerVerified: false,
	})
	store.RecordOccurrence(CategoryOccurrence{
		RepoID: "repo-1", FindingType: "sast", Fingerprint: "fp-2",
		SnapshotID: "snap-2", Category: CategoryUnclassified,
		MappingRevision: 1, RuleID: "acme/R2", Producer: "fouine", PackDigest: "sha256:p2",
		ProducerVerified: true,
	})
	store.RecordOccurrence(CategoryOccurrence{
		RepoID: "repo-1", FindingType: "sast", Fingerprint: "fp-3",
		SnapshotID: "snap-2", Category: CategoryUnclassified,
		MappingRevision: 1, RuleID: "acme/R3", Producer: "fouine", PackDigest: "sha256:p2",
		ProducerVerified: true,
	})

	resolver := NewCategoryResolver(map[TrustedRuleKey]CategoryMapping{
		{TenantID: "org-1", Producer: "fouine", PackDigest: "sha256:p2", RuleID: "acme/R2"}: {Category: CategoryPerformance, Revision: 4},
		{TenantID: "org-1", Producer: "fouine", PackDigest: "sha256:p2", RuleID: "acme/R3"}: {Category: CategoryMaintainability, Revision: 4},
	})

	// Unmapped first record must NOT starve later records across bounded batches of 1.
	proc, rem := store.BackfillBatch(resolver, "org-1", 1)
	if proc != 1 || rem != 3 {
		t.Fatalf("batch 1 = (%d,%d), want (1,3)", proc, rem)
	}
	proc, rem = store.BackfillBatch(resolver, "org-1", 5)
	if proc != 3 || rem != 0 {
		t.Fatalf("batch 2 = (%d,%d), want (3,0)", proc, rem)
	}
	// Repeating backfill at the same revision processes 0 records.
	proc, rem = store.BackfillBatch(resolver, "org-1", 5)
	if proc != 0 || rem != 0 {
		t.Fatalf("batch 3 = (%d,%d), want (0,0)", proc, rem)
	}

	// Historical snap-1 remains pinned to revision 1 and unchanged fingerprint.
	snap1 := store.SnapshotOccurrences("repo-1", "snap-1")
	if len(snap1) != 2 || snap1[0].Category != CategoryReliability || snap1[0].MappingRevision != 1 || snap1[0].Fingerprint != "fp-1" {
		t.Fatalf("unexpected snap-1 history: %+v", snap1)
	}

	// Spoofed unverified occurrence must stay Unclassified despite matching PackDigest.
	snap2 := store.SnapshotOccurrences("repo-1", "snap-2")
	for _, occ := range snap2 {
		if occ.Fingerprint == "fp-spoof" && occ.Category != CategoryUnclassified {
			t.Fatalf("unverified occurrence was promoted to %s", occ.Category)
		}
	}

	// Facets deduplicate fp-1 and sum to exact unique findings (5).
	all := append(snap1, snap2...)
	facets := ComputeFacets(all)
	total := 0
	for _, n := range facets {
		total += n
	}
	if total != 5 || facets[CategoryReliability] != 1 || facets[CategoryPerformance] != 1 || facets[CategoryMaintainability] != 1 || facets[CategoryUnclassified] != 2 {
		t.Fatalf("unexpected facets: %+v (total=%d)", facets, total)
	}

	// Shadow comparison passes on parity and flags divergences.
	okReport := CompareShadowRollout([]string{"b1", "b2"}, []string{"b2", "b1"}, 3, 3)
	if !okReport.Consistent || okReport.DeltaCount != 0 {
		t.Fatalf("expected consistent shadow report, got %+v", okReport)
	}
	badReport := CompareShadowRollout([]string{"b1"}, []string{"b2"}, 3, 4)
	if badReport.Consistent || badReport.DeltaCount != 1 || len(badReport.AddedBlockers) != 1 || len(badReport.RemovedBlockers) != 1 {
		t.Fatalf("expected divergent shadow report, got %+v", badReport)
	}
}

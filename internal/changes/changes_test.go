package changes

import (
	"strings"
	"testing"
)

func TestEnrichWithServerFindings_InPlaceMergeTriageAndADR034(t *testing.T) {
	res := &ChangesResult{
		Root:         "/repo",
		Scope:        "uncommitted",
		ChangedFiles: 2,
		Domains: []DomainSummary{
			{Domain: "code", State: "added", Added: 2, Fixed: 0},
			{Domain: "iac", State: "clean"},
			{Domain: "secrets", State: "clean"},
			{Domain: "dependencies", State: "not_evaluated"},
			{Domain: "licenses", State: "not_evaluated"},
		},
		Added: []ChangeFinding{
			{
				Fingerprint:  "mb-1",
				MatchBasedID: "mb-1",
				Title:        "Accepted SQLi",
				Severity:     "high",
				Category:     "sast",
				RuleID:       "H-GO-002",
				Path:         "store/users.go",
				Range:        LspRange{Start: LspPosition{Line: 10}},
				Delta:        "added",
				Confidence:   "verified_local",
				Blocking:     true,
			},
			{
				Fingerprint:  "mb-2",
				MatchBasedID: "mb-2",
				Title:        "Open XSS",
				Severity:     "medium",
				Category:     "sast",
				RuleID:       "H-TS-001",
				Path:         "web/app.ts",
				Range:        LspRange{Start: LspPosition{Line: 5}},
				Delta:        "added",
				Confidence:   "verified_local",
			},
		},
	}

	EnrichWithServerFindings(res, ServerEnrichOptions{
		Root:         "/repo",
		ChangedPaths: map[string]bool{"store/users.go": true, "web/app.ts": true},
		ServerFindings: []ServerFinding{
			{
				Fingerprint: "srv-fp-1",
				RuleID:      "H-GO-002",
				Path:        "store/users.go",
				Range:       LspRange{Start: LspPosition{Line: 11}},
				Accepted:    true,
			},
			{
				Fingerprint: "srv-fp-2",
				RuleID:      "H-TS-001",
				Path:        "web/app.ts",
				Range:       LspRange{Start: LspPosition{Line: 5}},
				WebURL:      "https://hibou.example/f/srv-fp-2",
			},
			{
				Fingerprint:   "semgrep-1",
				Title:         "Third-party Semgrep rule",
				Severity:      "high",
				Status:        "detected",
				Type:          "sast",
				RuleID:        "semgrep.rule.x",
				Scanner:       "semgrep",
				Path:          "store/users.go",
				Range:         LspRange{Start: LspPosition{Line: 40}},
				EditedInScope: true,
			},
			{
				Fingerprint: "hist-secret",
				Title:       "AWS Key in history",
				Severity:    "critical",
				Status:      "detected",
				Type:        "secret",
				RuleID:      "aws.key",
				Scanner:     "kingfisher",
				Path:        "store/users.go",
				HistoryOnly: true,
			},
		},
	})

	if len(res.Added) != 1 || res.Added[0].Fingerprint != "srv-fp-2" || res.Added[0].Origin != "merged" {
		t.Fatalf("unexpected added after triage masking & merge: %+v", res.Added)
	}
	if len(res.Fixed) != 0 {
		t.Fatalf("non-Fouine edited finding must never be marked fixed: %+v", res.Fixed)
	}
	if len(res.Unverified) != 2 {
		t.Fatalf("expected 2 unverified (edited semgrep + git history secret), got %+v", res.Unverified)
	}
	if res.Unverified[0].Reason != "git_history_secret" {
		t.Fatalf("expected critical git_history_secret sorted first, got %+v", res.Unverified)
	}
	if res.Domains[3].State != "not_evaluated" {
		t.Fatalf("expected dependencies to remain not_evaluated, got %+v", res.Domains[3])
	}
	md := FormatMarkdown(*res)
	if !strings.Contains(md, "Open XSS") || !strings.Contains(md, "git_history_secret") {
		t.Fatalf("unexpected markdown:\n%s", md)
	}
}

package rulepackstore

import (
	"sync"
	"testing"
)

func TestResolveEffectivePolicy_ADR066(t *testing.T) {
	target := TargetBranchPolicy{
		RepoID:          "repo-1",
		TargetBranch:    "main",
		PolicyRevision:  4,
		RequiredPacks:   []string{"core-security", "iac-baseline"},
		MinFailSeverity: "medium",
		AllowPRWeaken:   false,
	}

	// PR attempting to drop a required pack must fail.
	if _, err := ResolveEffectivePolicy(target, TargetBranchPolicy{
		RequiredPacks:   []string{"core-security"},
		MinFailSeverity: "medium",
	}); err == nil {
		t.Fatal("expected error when PR drops required pack")
	}

	// PR attempting to relax severity threshold (medium -> high) must fail.
	if _, err := ResolveEffectivePolicy(target, TargetBranchPolicy{
		RequiredPacks:   []string{"core-security", "iac-baseline"},
		MinFailSeverity: "high",
	}); err == nil {
		t.Fatal("expected error when PR relaxes MinFailSeverity")
	}

	// PR tightening severity (medium -> low) and adding a pack succeeds.
	eff, err := ResolveEffectivePolicy(target, TargetBranchPolicy{
		RequiredPacks:   []string{"core-security", "iac-baseline", "team-strict"},
		MinFailSeverity: "low",
	})
	if err != nil {
		t.Fatalf("unexpected error tightening policy: %v", err)
	}
	if eff.MinFailSeverity != "low" || len(eff.RequiredPacks) != 3 {
		t.Fatalf("unexpected effective policy: %+v", eff)
	}
}

func TestScanCoordinator_DeduplicationAndCIPrecedence(t *testing.T) {
	coord := NewScanCoordinator()
	key := ScanDispatchKey{
		RepoID:         "repo-1",
		CommitSHA:      "deadbeef",
		PolicyRevision: 2,
		StackDigest:    "sha256:1111",
	}

	// First server scan runs.
	run, sup, err := coord.RegisterOrCheck(key, "server")
	if err != nil || !run || sup {
		t.Fatalf("first server scan = (%v,%v,%v), want (true,false,nil)", run, sup, err)
	}

	// Duplicate server scan is skipped.
	run, sup, err = coord.RegisterOrCheck(key, "server")
	if err != nil || run || sup {
		t.Fatalf("duplicate server scan = (%v,%v,%v), want (false,false,nil)", run, sup, err)
	}

	// CI scan supersedes server scan for the same key.
	run, sup, err = coord.RegisterOrCheck(key, "ci")
	if err != nil || !run || !sup {
		t.Fatalf("CI superseding server = (%v,%v,%v), want (true,true,nil)", run, sup, err)
	}
	if !coord.MarkCompleted(key, "ci") {
		t.Fatal("expected MarkCompleted for ci to succeed")
	}
	if src, ok := coord.AuthoritativeSource(key); !ok || src != "ci" {
		t.Fatalf("authoritative source = (%q,%v), want (ci,true)", src, ok)
	}

	// Late server scan after CI must be ignored.
	run, sup, err = coord.RegisterOrCheck(key, "server")
	if err != nil || run || sup {
		t.Fatalf("late server after CI = (%v,%v,%v), want (false,false,nil)", run, sup, err)
	}
}

func TestEvaluateFamilyCutover_ADR070(t *testing.T) {
	manifest := TaskSupportManifest{
		Version: "2026.12.1",
		Entries: []TaskSupportEntry{
			{Family: "dockerfile", Construct: "multistage-arg", Status: SupportTested},
			{Family: "helm", Construct: "gitops-values", Status: SupportPartial, FallbackScanner: "trivy"},
			{Family: "terraform", Construct: "remote-provider-plugin", Status: SupportUnsupported, FallbackScanner: "checkov"},
		},
	}

	// Tested family with healthy scan & gate parity switches cleanly.
	d := EvaluateFamilyCutover(manifest, "dockerfile", "hadolint", true, true)
	if d.ActiveScanner != "fouine" || d.RetainedFallback || !d.RollbackReady {
		t.Fatalf("unexpected dockerfile cutover: %+v", d)
	}

	// Partial family switches while retaining fallback.
	d = EvaluateFamilyCutover(manifest, "helm", "trivy", true, true)
	if d.ActiveScanner != "fouine" || !d.RetainedFallback {
		t.Fatalf("unexpected helm cutover: %+v", d)
	}

	// Unsupported construct keeps legacy scanner fail-closed.
	d = EvaluateFamilyCutover(manifest, "terraform", "checkov", true, true)
	if d.ActiveScanner != "checkov" || !d.RetainedFallback {
		t.Fatalf("unexpected terraform cutover: %+v", d)
	}

	// Unhealthy scan blocks cutover even for tested family.
	d = EvaluateFamilyCutover(manifest, "dockerfile", "hadolint", false, true)
	if d.ActiveScanner != "hadolint" || !d.RetainedFallback {
		t.Fatalf("expected unhealthy dockerfile to retain hadolint: %+v", d)
	}

	// Rollback deterministically restores legacy scanner.
	rb := RollbackFamilyCutover("dockerfile", "hadolint")
	if rb.ActiveScanner != "hadolint" || !rb.RollbackReady {
		t.Fatalf("unexpected rollback decision: %+v", rb)
	}

	// Unknown ConstructSupportStatus fails closed.
	unknownManifest := TaskSupportManifest{
		Version: "2026.12.2",
		Entries: []TaskSupportEntry{
			{Family: "bicep", Construct: "modules", Status: ConstructSupportStatus("beta-experimental")},
		},
	}
	d = EvaluateFamilyCutover(unknownManifest, "bicep", "legacy", true, true)
	if d.ActiveScanner != "legacy" || !d.RetainedFallback {
		t.Fatalf("expected unknown status to fail closed, got %+v", d)
	}
}

func TestScanCoordinator_ConcurrentAccess(t *testing.T) {
	coord := NewScanCoordinator()
	key := ScanDispatchKey{RepoID: "repo-r", CommitSHA: "abc123", PolicyRevision: 1, StackDigest: "s1"}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _, _ = coord.RegisterOrCheck(key, "server")
			_, _ = coord.AuthoritativeSource(key)
		}()
		go func() {
			defer wg.Done()
			_, _, _ = coord.RegisterOrCheck(key, "ci")
			_ = coord.MarkCompleted(key, "ci")
		}()
	}
	wg.Wait()
	if src, ok := coord.AuthoritativeSource(key); !ok || src != "ci" {
		t.Fatalf("expected authoritative source ci, got (%q, %v)", src, ok)
	}
}

package forge

import (
	"strings"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/store"
)

func TestSelectEffectiveProducerRuns(t *testing.T) {
	workerFull := ProducerCandidate{
		Run:        store.ProducerRun{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeCompleted, FindingCount: 2},
		SourceKind: store.ProducerSourceWorker,
	}
	ciFullSuccess := ProducerCandidate{
		Run:          store.ProducerRun{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeCompleted, FindingCount: 3},
		SourceKind:   store.ProducerSourceCI,
		BuildRunID:   "run-1",
		BuildAttempt: 2,
	}
	ciPartialSuccess := ProducerCandidate{
		Run:          store.ProducerRun{Producer: "fouine", Scope: store.ProducerScopePartial, ScopePaths: []string{"web/"}, Outcome: store.ProducerOutcomeCompleted},
		SourceKind:   store.ProducerSourceCI,
		BuildRunID:   "run-1",
		BuildAttempt: 2,
	}
	ciFailed := ProducerCandidate{
		Run:          store.ProducerRun{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeFailed},
		SourceKind:   store.ProducerSourceCI,
		BuildRunID:   "run-2",
		BuildAttempt: 3,
	}
	ciOlderAttempt := ProducerCandidate{
		Run:          store.ProducerRun{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeCompleted, FindingCount: 9},
		SourceKind:   store.ProducerSourceCI,
		BuildRunID:   "run-1",
		BuildAttempt: 1,
	}

	// Auto + full completed CI supersedes worker_source and ignores older attempt.
	got := SelectEffectiveProducerRuns([]ProducerCandidate{workerFull, ciOlderAttempt, ciFullSuccess}, store.SASTModeAuto)
	if len(got) != 1 || got[0].FindingCount != 3 {
		t.Fatalf("auto full CI precedence = %+v", got)
	}

	// Auto + partial completed CI retains disjoint worker_source coverage.
	got = SelectEffectiveProducerRuns([]ProducerCandidate{workerFull, ciPartialSuccess}, store.SASTModeAuto)
	if len(got) != 2 {
		t.Fatalf("auto partial CI should keep both disjoint worker + partial CI, got %d", len(got))
	}

	// Failed CI never erases worker findings.
	got = SelectEffectiveProducerRuns([]ProducerCandidate{workerFull, ciFailed}, store.SASTModeAuto)
	if len(got) != 2 {
		t.Fatalf("failed CI should preserve worker_source, got %+v", got)
	}

	// Worker mode keeps worker_source over CI overrides.
	got = SelectEffectiveProducerRuns([]ProducerCandidate{workerFull, ciFullSuccess}, store.SASTModeWorker)
	if len(got) != 1 || got[0].FindingCount != 2 {
		t.Fatalf("worker mode precedence = %+v", got)
	}
}

func TestAdvanceGateStateTransitions(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	// 1. Worker finishes at t=2s on upload-active PR -> Discovering CI.
	d1 := AdvanceGateState(GateTransitionInput{
		Now:             t0.Add(2 * time.Second),
		HeadSHA:         "head1",
		SASTMode:        store.SASTModeAuto,
		HasWorkerResult: true,
		CIExpected:      true,
		PriorState:      &store.PRGateState{HeadSHA: "head1", FirstObservedAt: t0},
	})
	if !d1.Wait || d1.Phase != store.GatePhaseDiscoveringCI {
		t.Fatalf("t=2s decision = %+v, want Discovering CI wait", d1)
	}

	// 2. Matching CI run appears at t=8s -> Waiting for CI.
	d2 := AdvanceGateState(GateTransitionInput{
		Now:             t0.Add(8 * time.Second),
		HeadSHA:         "head1",
		SASTMode:        store.SASTModeAuto,
		HasWorkerResult: true,
		CIExpected:      true,
		PriorState:      &d1.NextState,
		LiveBuild:       &BuildRunStatus{RunID: "101", Attempt: 1, Status: "in_progress"},
	})
	if !d2.Wait || d2.Phase != store.GatePhaseWaitingForCI || *d2.NextState.SelectedBuildRunID != "101" {
		t.Fatalf("t=8s decision = %+v, want Waiting for CI", d2)
	}

	// 3. Skipped optional CI workflow -> immediately publish with worker results.
	dSkipped := AdvanceGateState(GateTransitionInput{
		Now:             t0.Add(10 * time.Second),
		HeadSHA:         "head1",
		SASTMode:        store.SASTModeAuto,
		HasWorkerResult: true,
		CIExpected:      true,
		PriorState:      &d1.NextState,
		LiveBuild:       &BuildRunStatus{RunID: "102", Attempt: 1, Status: "skipped", Conclusion: "skipped"},
	})
	if dSkipped.Wait || dSkipped.IncompleteRequired || dSkipped.Phase != store.GatePhasePublished {
		t.Fatalf("skipped optional workflow = %+v, want Published", dSkipped)
	}

	// 4. Required upload (sast_mode=ci) timing out past build deadline -> IncompleteRequired.
	dTimeout := AdvanceGateState(GateTransitionInput{
		Now:             t0.Add(20 * time.Minute),
		HeadSHA:         "head1",
		SASTMode:        store.SASTModeCI,
		HasWorkerResult: false,
		CIRequired:      true,
		PriorState:      &store.PRGateState{HeadSHA: "head1", FirstObservedAt: t0},
	})
	if dTimeout.Wait || !dTimeout.IncompleteRequired || dTimeout.Phase != store.GatePhaseEvaluating {
		t.Fatalf("required upload timeout = %+v, want IncompleteRequired", dTimeout)
	}

	// 5. Late retry of an older attempt (attempt 1 < selected attempt 2) -> StaleAttempt.
	attempt2 := int32(2)
	dStale := AdvanceGateState(GateTransitionInput{
		Now:                t0.Add(5 * time.Minute),
		HeadSHA:            "head1",
		SASTMode:           store.SASTModeAuto,
		HasCIUpload:        true,
		UploadBuildRunID:   "101",
		UploadBuildAttempt: 1,
		PriorState:         &store.PRGateState{HeadSHA: "head1", FirstObservedAt: t0, State: store.GatePhasePublished, SelectedBuildAttempt: &attempt2},
	})
	if !dStale.StaleAttempt {
		t.Fatalf("expected StaleAttempt=true, got %+v", dStale)
	}
}

func TestBuildGateCommentIncludesFouineConfigCallout(t *testing.T) {
	pub := &GatePublisher{}
	body := pub.buildGateCommentBody(
		&gateContext{fouineConfigChanged: true},
		&delta.GateResult{Passed: true},
		&delta.DeltaResult{},
		gateStatus{state: "success", conclusion: "success"},
	)
	if !strings.Contains(body, "Fouine policy files modified in this PR") {
		t.Fatalf("expected Fouine config reviewer callout, got:\n%s", body)
	}
}

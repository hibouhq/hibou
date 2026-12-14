package forge

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/packagepolicy"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type reportPolicyStore struct {
	*deltaTestStore
	components map[uuid.UUID][]dbgen.Component
}

func (s *reportPolicyStore) ListComponentsBySnapshot(_ context.Context, id uuid.UUID) ([]dbgen.Component, error) {
	return s.components[id], nil
}

func TestGateReportCombinesPackageReasons(t *testing.T) {
	base, head := uuid.New(), uuid.New()
	item := func(name, license string) dbgen.Component {
		return dbgen.Component{Ecosystem: "npm", Name: name, Version: "1", Purl: "pkg:npm/" + name + "@1", Licenses: []string{license}}
	}
	old := item("unchanged", "GPL-3.0-only")
	st := &reportPolicyStore{newGatePublisherStore().deltaTestStore, map[uuid.UUID][]dbgen.Component{
		base: {old}, head: {old, item("combined", "GPL-3.0-only"), item("refused", "MIT")},
	}}
	svc := delta.NewService(st, zerolog.Nop())
	svc.SetPackagePolicy(func(_ context.Context, req packagepolicy.Request) ([]packagepolicy.Decision, error) {
		return []packagepolicy.Decision{
			{Purl: "pkg:npm/combined@1", Evaluated: true, Decision: packagepolicy.DecisionHold, Reason: "private cooldown text"},
			{Purl: "pkg:npm/refused@1", Evaluated: true, Decision: packagepolicy.DecisionDeny, Reason: "private denial text"},
		}, nil
	}, packagepolicy.Policy{})
	cfg := &delta.GateConfig{BaseSnapshotID: base, HeadSnapshotID: head, Licenses: &delta.LicenseGate{Evaluate: "all", DenyCategories: []string{"copyleft"}}}
	d := &delta.DeltaResult{}
	g, err := svc.EvaluateGatesWithConfig(t.Context(), uuid.New(), uuid.New(), d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if g.Passed || len(g.Reasons) != 4 || !g.Dependencies.Evaluated {
		t.Fatalf("unexpected evaluation %+v", g)
	}
	g.Reasons = append(g.Reasons, "Required CI analysis missing or timed out")
	before, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{enforcementBlocking, enforcementAdvisory} {
		status := gateForgeStatus(g, d, mode, reportScope{})
		body := status.summary
		if strings.Count(body, "combined") != 1 || strings.Count(body, "`refused`") != 1 || strings.Contains(body+status.description, "private") {
			t.Fatal(body, status.description)
		}
		for _, want := range []string{"`combined` `1` (added) · in cooldown · review license `GPL-3.0-only`", "unchanged@\u200b1 carries denied license", "Required CI analysis missing", "refused by policy"} {
			if !strings.Contains(body, want) {
				t.Fatalf("missing %q in %s", want, body)
			}
		}
		if (mode == enforcementBlocking && status.conclusion != "failure") || (mode == enforcementAdvisory && status.conclusion != "neutral") {
			t.Fatal(status)
		}
	}
	after, err := json.Marshal(g)
	if err != nil || !slices.Equal(before, after) || !strings.Contains(string(after), "private denial text") {
		t.Fatal("rendering changed the stored evaluation")
	}
}

func TestGateReportSharedActionLimit(t *testing.T) {
	deps := &delta.DependencyDelta{Evaluated: true, Added: 12}
	for i := range 10 {
		deps.Changes = append(deps.Changes, delta.DependencyChange{Change: "added", Name: fmt.Sprintf("warning-%02d", i), Warnings: []string{"warning"}})
	}
	deps.Changes = append(deps.Changes, delta.DependencyChange{Change: "added", Name: "zzz-denied", Decision: "deny"}, delta.DependencyChange{Change: "added", Name: "zzz-held", Decision: "hold", PolicyBreach: true})
	g := &delta.GateResult{Configured: true, Reasons: []string{"threshold B", "threshold A"}, Dependencies: deps}
	live := true
	d := &delta.DeltaResult{New: []store.Vulnerability{{Type: "secret", Verified: &live}}}
	render := func() string { return gateForgeStatus(g, d, enforcementBlocking, reportScope{}).summary }
	body := render()
	inline, collapsed, ok := strings.Cut(body, "<details>")
	if !ok || strings.Count(inline, "\n- ") != maxActions-1 || !strings.Contains(collapsed, "7 more") || !strings.Contains(collapsed, "warning-09") {
		t.Fatal(body)
	}
	prev := -1
	for _, part := range []string{"Live credential detected", "zzz-denied", "threshold A", "threshold B", "zzz-held", "warning-00", "warning-02"} {
		pos := strings.Index(inline, part)
		if pos <= prev {
			t.Fatalf("unexpected order for %q in %s", part, body)
		}
		prev = pos
	}
	slices.Reverse(deps.Changes)
	slices.Reverse(g.Reasons)
	if render() != body {
		t.Fatal("action order depended on inputs")
	}
}

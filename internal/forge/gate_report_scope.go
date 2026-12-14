package forge

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/store"
)

type inventoryEvidenceReader interface {
	ListInventorySourceEvidence(context.Context, uuid.UUID) ([]store.InventorySourceEvidence, error)
}

func (a *GatePublisherStoreAdapter) ListInventorySourceEvidence(ctx context.Context, id uuid.UUID) ([]store.InventorySourceEvidence, error) {
	return a.queries.ListInventorySourceEvidence(ctx, id)
}

// Resolve source evidence before rendering. Merged inventories cannot tell
// which subset disappeared when a producer is absent. Withhold the comparison
// in that case, keeping the evaluated policy decisions unchanged.
func (a *GatePublisher) reportScope(ctx context.Context, annotation *gateContext, g *delta.GateResult, d *delta.DeltaResult) reportScope {
	scope := reportScope{unverifiedBase: !annotation.claimsVerified}
	need := g.Dependencies != nil && g.Dependencies.Evaluated && (g.Dependencies.Added+g.Dependencies.Updated+g.Dependencies.Removed > 0)
	if !need && d != nil {
		need = slices.ContainsFunc(d.Resolved, func(f store.Vulnerability) bool { return findingDomain(&f) == dependencyDomain })
	}
	if !need {
		return scope
	}
	scope.inventoryMismatch = true
	reader, ok := a.store.(inventoryEvidenceReader)
	if !ok {
		return scope
	}
	base, err := reader.ListInventorySourceEvidence(ctx, annotation.targetSnapshot.ID)
	if err != nil || len(base) == 0 {
		return scope
	}
	head, err := reader.ListInventorySourceEvidence(ctx, annotation.snapshot.ID)
	if err != nil {
		return scope
	}
	// Store returns active sources in label order. An extractor upgrade
	// alone does not change the source class.
	scope.inventoryMismatch = !slices.EqualFunc(base, head, func(x, y store.InventorySourceEvidence) bool {
		return x.Label != "" && x.Label == y.Label && x.Extracted == y.Extracted && x.ToolName == y.ToolName
	})
	return scope
}

type reportScope struct {
	unverifiedBase    bool
	inventoryMismatch bool
}

package forge

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/store"
)

type reportInventoryReader interface {
	CompareReportInventory(context.Context, uuid.UUID, uuid.UUID, store.ReportInventoryMode) (store.ReportInventory, error)
}

func (a *GatePublisherStoreAdapter) CompareReportInventory(ctx context.Context, base, head uuid.UUID, mode store.ReportInventoryMode) (store.ReportInventory, error) {
	return a.queries.CompareReportInventory(ctx, base, head, mode)
}

// A merged delta can hide a repository change if an unmatched image also
// contains the package. Check coverage even when the merged delta is empty.
// The projection is presentation-only and carries no policy or fix decisions.
func (a *GatePublisher) reportScope(ctx context.Context, annotation *gateContext, g *delta.GateResult, d *delta.DeltaResult) reportScope {
	scope := reportScope{coverage: annotation.coverage, blobRoot: reportBlobRoot(annotation), unverifiedBase: !annotation.claimsVerified}
	deps := g.Dependencies
	if deps == nil && (d == nil || !slices.ContainsFunc(d.Resolved, func(f store.Vulnerability) bool { return findingDomain(&f) == dependencyDomain })) {
		return scope
	}
	scope.inventoryMismatch = true
	reader, ok := a.store.(reportInventoryReader)
	if !ok {
		return scope
	}
	mode := store.ReportCoverageOnly
	if deps != nil {
		mode = store.ReportPartialInventory
		if !deps.Evaluated {
			mode = store.ReportFullInventory
		}
	}
	inventory, err := reader.CompareReportInventory(ctx, annotation.targetSnapshot.ID, annotation.snapshot.ID, mode)
	if err != nil {
		return scope
	}
	scope.missingOnHead = inventory.MissingOnHead
	if inventory.Matched == 0 {
		return scope
	}
	scope.inventoryMismatch = !inventory.Complete
	if deps != nil && (scope.inventoryMismatch || mode == store.ReportFullInventory) {
		scope.comparison = delta.DiffComponents(inventory.Base, inventory.Head)
	}
	return scope
}

type reportScope struct {
	coverage          RequiredCoverage
	blobRoot          string
	packages          map[string]packageObservations
	unverifiedBase    bool
	inventoryMismatch bool
	missingOnHead     int
	comparison        *delta.DependencyDelta
	hideCategoryFacet bool
}

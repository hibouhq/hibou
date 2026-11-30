// Package scalibrplan isolates OSV-SCALIBR guidedremediation (and its
// transitive TUI dependencies) from the headless remediation contract and
// API server packages.
package scalibrplan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"deps.dev/util/resolve"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/guidedremediation"
	"github.com/google/osv-scalibr/guidedremediation/options"
	"github.com/google/osv-scalibr/guidedremediation/strategy"
	"github.com/google/osv-scalibr/guidedremediation/upgrade"
	"github.com/google/osv-scalibr/inventory"

	"github.com/hibouhq/hibou/internal/remediation"
)

// PlanNPMManifest resolves vulnerability upgrades in package.json using
// OSV-SCALIBR with strict context-bound clients and no built-in relocking.
func PlanNPMManifest(ctx context.Context, root string, unit remediation.Unit, resolver resolve.Client, enricherClient enricher.Enricher) ([]remediation.Update, error) {
	if resolver == nil || enricherClient == nil {
		return nil, errors.New("SCALIBR requires an approved resolver and vulnerability enricher")
	}
	if unit.Manager != "npm" || filepath.Base(unit.Manifest) != "package.json" {
		return nil, errors.New("npm remediation requires package.json")
	}
	level, err := ParseUpgradeLevel(unit.UpgradeLevel)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(unit.Manifest)))
	if err != nil {
		return nil, err
	}
	var manifest struct {
		PackageManager string `json:"packageManager"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	if manifest.PackageManager != "" && !strings.HasPrefix(manifest.PackageManager, "npm@") {
		return nil, errors.New("manifest declares another package manager; npm substitution is forbidden")
	}
	guard := &resolutionGuard{ctx: ctx}
	opts := options.FixVulnsOptions{
		Manifest:           filepath.Join(root, filepath.FromSlash(unit.Manifest)),
		ProjectRoot:        root,
		Strategy:           strategy.StrategyRelax,
		NoIntroduce:        true,
		ResolveClient:      &guardedResolver{Client: resolver, guard: guard},
		VulnEnricher:       guardedEnricher{Enricher: enricherClient, guard: guard},
		RemediationOptions: options.DefaultRemediationOptions(),
	}
	opts.ExplicitVulns = append([]string(nil), unit.Vulns...)
	opts.UpgradeConfig.SetDefault(level)
	result, err := guidedremediation.FixVulns(opts)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(ctx.Err(), guard.err()); err != nil {
		return nil, fmt.Errorf("incomplete dependency resolution: %w", err)
	}
	if len(result.Errors) != 0 {
		return nil, errors.New("SCALIBR reported unresolved dependency requirements")
	}
	updates := []remediation.Update{}
	for _, patch := range result.Patches {
		if len(patch.Introduced) != 0 {
			return nil, errors.New("SCALIBR patch introduces vulnerabilities")
		}
		for _, update := range patch.PackageUpdates {
			updates = append(updates, remediation.Update{Name: update.Name, From: update.VersionFrom, To: update.VersionTo})
		}
	}
	return updates, nil
}

// ParseUpgradeLevel maps Hibou upgrade level strings onto SCALIBR's upgrade.Level.
func ParseUpgradeLevel(level string) (upgrade.Level, error) {
	switch level {
	case "", "minor":
		return upgrade.Minor, nil
	case "patch":
		return upgrade.Patch, nil
	case "major":
		return upgrade.Major, nil
	default:
		return upgrade.None, fmt.Errorf("invalid upgrade level %q", level)
	}
}

// Upstream v0.5.3 starts work with context.Background and may log metadata
// failures while continuing. Bind every injectable client to the job context
// and retain failures so incomplete resolution cannot yield a ready artifact.
type resolutionGuard struct {
	ctx     context.Context
	mu      sync.Mutex
	failure error
}

func (g *resolutionGuard) record(err error) {
	if err != nil {
		g.mu.Lock()
		if g.failure == nil {
			g.failure = err
		}
		g.mu.Unlock()
	}
}

func (g *resolutionGuard) err() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.failure
}

type guardedResolver struct {
	resolve.Client
	guard *resolutionGuard
}

func (r *guardedResolver) Version(_ context.Context, k resolve.VersionKey) (resolve.Version, error) {
	v, err := r.Client.Version(r.guard.ctx, k)
	r.guard.record(err)
	return v, err
}

func (r *guardedResolver) Versions(_ context.Context, k resolve.PackageKey) ([]resolve.Version, error) {
	v, err := r.Client.Versions(r.guard.ctx, k)
	r.guard.record(err)
	return v, err
}

func (r *guardedResolver) Requirements(_ context.Context, k resolve.VersionKey) ([]resolve.RequirementVersion, error) {
	v, err := r.Client.Requirements(r.guard.ctx, k)
	r.guard.record(err)
	return v, err
}

func (r *guardedResolver) MatchingVersions(_ context.Context, k resolve.VersionKey) ([]resolve.Version, error) {
	v, err := r.Client.MatchingVersions(r.guard.ctx, k)
	r.guard.record(err)
	return v, err
}

type guardedEnricher struct {
	enricher.Enricher
	guard *resolutionGuard
}

func (e guardedEnricher) Enrich(_ context.Context, input *enricher.ScanInput, inv *inventory.Inventory) error {
	err := e.Enricher.Enrich(e.guard.ctx, input, inv)
	e.guard.record(err)
	return err
}

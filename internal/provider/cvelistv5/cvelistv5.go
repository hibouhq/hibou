// Package cvelistv5 exposes explicit CNA package coordinates through the
// ordinary advisory-provider interface. The shared CVE feed owns ingestion.
package cvelistv5

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hibouhq/hibou/internal/advisory"
	"github.com/hibouhq/hibou/internal/cvefeed"
	"github.com/hibouhq/hibou/internal/provider"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type queryStore interface {
	CVEPackageFeedStatus(context.Context) (dbgen.CVEPackageFeedStatusRow, error)
	ListCVEPackageAdvisories(context.Context, []string, []string) ([]dbgen.ListCVEPackageAdvisoriesRow, error)
}

type Provider struct {
	store  queryStore
	maxAge time.Duration
}

func New(store queryStore) *Provider { return &Provider{store: store, maxAge: time.Hour} }

func (p *Provider) WithMaxAge(age time.Duration) *Provider {
	if age > 0 {
		p.maxAge = age
	}
	return p
}

func (p *Provider) Name() string { return "cvelistv5" }

func (p *Provider) BatchSize() int { return 1000 }

func (p *Provider) SupportedEcosystems() []string {
	return []string{"go", "npm", "pypi", "maven", "cargo", "nuget", "rubygems", "packagist"}
}

func (p *Provider) QueryPackages(ctx context.Context, queries []provider.PackageQuery) ([]provider.AdvisoryResult, error) {
	if len(queries) == 0 {
		return nil, nil
	}
	if err := p.CheckAvailability(ctx); err != nil {
		return nil, err
	}
	supported := make(map[string]bool)
	for _, ecosystem := range p.SupportedEcosystems() {
		supported[ecosystem] = true
	}
	seen := make(map[string]bool)
	var ecosystems, names []string
	for _, query := range queries {
		ecosystem := strings.ToLower(strings.TrimSpace(query.Ecosystem))
		key := ecosystem + "\x00" + query.Name
		if !supported[ecosystem] || seen[key] {
			continue
		}
		seen[key] = true
		ecosystems = append(ecosystems, ecosystem)
		names = append(names, query.Name)
	}
	if len(names) == 0 {
		return nil, nil
	}
	rows, err := p.store.ListCVEPackageAdvisories(ctx, ecosystems, names)
	if err != nil {
		return nil, fmt.Errorf("cvelistv5: query package index: %w", err)
	}
	return p.mapRows(rows)
}

func (p *Provider) CheckAvailability(ctx context.Context) error {
	if p.store == nil {
		return errors.New("cvelistv5: package index is unavailable")
	}
	state, err := p.store.CVEPackageFeedStatus(ctx)
	if err != nil {
		return fmt.Errorf("cvelistv5: read package index state: %w", err)
	}
	if !state.Ready {
		return errors.New("cvelistv5: package index has not finished its initial import")
	}
	if state.LastError != "" {
		return fmt.Errorf("cvelistv5: feed synchronization failed: %s", state.LastError)
	}
	if !state.SyncedAt.Valid || time.Since(state.SyncedAt.Time) > p.maxAge {
		return errors.New("cvelistv5: feed synchronization is stale")
	}
	if state.Pending > 0 {
		return fmt.Errorf("cvelistv5: feed is catching up (%d records pending)", state.Pending)
	}
	return nil
}

func (p *Provider) mapRows(rows []dbgen.ListCVEPackageAdvisoriesRow) ([]provider.AdvisoryResult, error) {
	results := make([]provider.AdvisoryResult, 0, len(rows))
	byID := make(map[string]int)
	for _, row := range rows {
		if row.State != cvefeed.StatePublished && row.State != cvefeed.StateRejected {
			return nil, fmt.Errorf("cvelistv5: %s has unsupported state %q", row.CveID, row.State)
		}
		if row.Error != "" && row.State != cvefeed.StateRejected {
			return nil, fmt.Errorf("cvelistv5: %s applicability for %s/%s is unsupported: %s", row.CveID, row.Ecosystem, row.PackageName, row.Error)
		}
		var ranges []cvefeed.VersionRange
		if err := json.Unmarshal(row.Ranges, &ranges); err != nil {
			return nil, fmt.Errorf("cvelistv5: decode %s package ranges: %w", row.CveID, err)
		}
		at, exists := byID[row.CveID]
		if !exists {
			raw, err := json.Marshal(row)
			if err != nil {
				return nil, fmt.Errorf("cvelistv5: encode %s source: %w", row.CveID, err)
			}
			result := provider.AdvisoryResult{
				ProviderName: p.Name(), ProviderID: row.CveID, Aliases: []string{row.CveID},
				Title: row.CveID, Description: row.Summary, RawData: raw, CWEIDs: row.CweIds,
			}
			if row.PublishedAt.Valid {
				published := row.PublishedAt.Time
				result.PublishedAt = &published
			}
			if row.State == cvefeed.StateRejected {
				withdrawn := row.RecordUpdatedAt.Time
				if !row.RecordUpdatedAt.Valid {
					withdrawn = row.FirstSeenAt
				}
				result.WithdrawnAt = &withdrawn
			}
			result.Ratings = ratings(row)
			at = len(results)
			byID[row.CveID] = at
			results = append(results, result)
		}
		for _, r := range ranges {
			results[at].AffectedRanges = append(results[at].AffectedRanges, advisory.AffectedRange{
				Ecosystem: row.Ecosystem, PackageName: row.PackageName,
				Introduced: r.Introduced, Fixed: r.Fixed, LastAffected: r.LastAffected, Source: p.Name(),
			})
		}
	}
	return results, nil
}

func ratings(row dbgen.ListCVEPackageAdvisoriesRow) []advisory.Rating {
	label := advisory.ParseLabel(row.Severity)
	rater := row.CvssSource
	if rater == "" {
		rater = row.Assigner
	}
	if rater == "" {
		rater = "cvelistv5"
	}
	if rating, ok := advisory.NewRating(rater, row.CvssVector, nil, label); ok {
		return []advisory.Rating{rating}
	}
	return nil
}

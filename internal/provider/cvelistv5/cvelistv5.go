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

// refreshFailurePrefix marks an operational refresh error written by
// FailPendingCVEFeedRecord. Unlike upstream CVE applicability limitations
// (platforms, custom versionType, etc.), a failed refresh must fail closed.
const refreshFailurePrefix = "feed record could not be refreshed:"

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
	return []string{"go", "npm", "pypi", "maven", "cargo", "nuget", "rubygems"}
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
	requestedNames := make(map[string][]string)
	seenOriginal := make(map[string]bool)
	var ecosystems, names []string
	for _, query := range queries {
		ecosystem := strings.ToLower(strings.TrimSpace(query.Ecosystem))
		if !supported[ecosystem] {
			continue
		}
		canonicalName := cvefeed.CanonicalPackageName(ecosystem, query.Name)
		key := ecosystem + "\x00" + canonicalName
		origKey := key + "\x00" + query.Name
		if !seenOriginal[origKey] {
			seenOriginal[origKey] = true
			requestedNames[key] = append(requestedNames[key], query.Name)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		ecosystems = append(ecosystems, ecosystem)
		names = append(names, canonicalName)
	}
	if len(names) == 0 {
		return nil, nil
	}
	rows, err := p.store.ListCVEPackageAdvisories(ctx, ecosystems, names)
	if err != nil {
		return nil, fmt.Errorf("cvelistv5: query package index: %w", err)
	}
	return p.mapRows(rows, requestedNames)
}

func (p *Provider) CheckAvailability(ctx context.Context) error {
	if p.store == nil {
		return errors.New("cvelistv5: package index is unavailable")
	}
	state, err := p.store.CVEPackageFeedStatus(ctx)
	if err != nil {
		return fmt.Errorf("cvelistv5: read package index state: %w", err)
	}
	if state.LastError != "" {
		return fmt.Errorf("cvelistv5: feed synchronization failed: %s", state.LastError)
	}
	if !state.Ready {
		return fmt.Errorf("%w: package index has not finished its initial import", provider.ErrInitializing)
	}
	if !state.SyncedAt.Valid {
		return fmt.Errorf("%w: waiting for initial feed synchronization", provider.ErrInitializing)
	}
	if time.Since(state.SyncedAt.Time) > p.maxAge {
		return errors.New("cvelistv5: feed synchronization is stale")
	}
	if state.Pending > 0 {
		return fmt.Errorf("cvelistv5: feed is catching up (%d records pending)", state.Pending)
	}
	return nil
}

type rawReference struct {
	URL string `json:"url"`
}

type rawSource struct {
	CVEID       string         `json:"cve_id"`
	State       string         `json:"state"`
	Assigner    string         `json:"assigner,omitempty"`
	PublishedAt *time.Time     `json:"published_at,omitempty"`
	UpdatedAt   *time.Time     `json:"updated_at,omitempty"`
	Summary     string         `json:"summary,omitempty"`
	References  []rawReference `json:"references,omitempty"`
}

func (p *Provider) mapRows(rows []dbgen.ListCVEPackageAdvisoriesRow, requestedNames map[string][]string) ([]provider.AdvisoryResult, error) {
	results := make([]provider.AdvisoryResult, 0, len(rows))
	byID := make(map[string]int)
	for _, row := range rows {
		if row.State != cvefeed.StatePublished && row.State != cvefeed.StateRejected {
			return nil, fmt.Errorf("cvelistv5: %s has unsupported state %q", row.CveID, row.State)
		}
		if row.Error != "" && row.State != cvefeed.StateRejected {
			if strings.HasPrefix(row.Error, refreshFailurePrefix) {
				return nil, fmt.Errorf("cvelistv5: %s refresh failed for %s/%s: %s", row.CveID, row.Ecosystem, row.PackageName, row.Error)
			}
			// Upstream CVE applicability limitations (platforms, custom versionType,
			// qualifiers, etc.) cannot be evaluated safely; skip rather than failing
			// the entire package batch and blocking unrelated advisories.
			continue
		}
		var ranges []cvefeed.VersionRange
		if err := json.Unmarshal(row.Ranges, &ranges); err != nil {
			return nil, fmt.Errorf("cvelistv5: decode %s package ranges: %w", row.CveID, err)
		}
		at, exists := byID[row.CveID]
		if !exists {
			raw, err := encodeRawSource(row)
			if err != nil {
				return nil, fmt.Errorf("cvelistv5: encode %s source: %w", row.CveID, err)
			}
			// Ratings are intentionally omitted: advisory.Rerate syncs the
			// authoritative CVE-feed rating under provider "cve" (ADR-038 §2),
			// matching cvetriage and avoiding duplicate or drifting ratings.
			result := provider.AdvisoryResult{
				ProviderName: p.Name(), ProviderID: row.CveID, Aliases: []string{row.CveID},
				Title: summarizeTitle(row.Summary), Description: row.Summary, RawData: raw, CWEIDs: row.CweIds,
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
			at = len(results)
			byID[row.CveID] = at
			results = append(results, result)
		}
		key := row.Ecosystem + "\x00" + row.PackageName
		targetNames := requestedNames[key]
		if len(targetNames) == 0 {
			targetNames = []string{row.PackageName}
		}
		for _, pkgName := range targetNames {
			for _, r := range ranges {
				results[at].AffectedRanges = append(results[at].AffectedRanges, advisory.AffectedRange{
					Ecosystem: row.Ecosystem, PackageName: pkgName,
					Introduced: r.Introduced, Fixed: r.Fixed, LastAffected: r.LastAffected, Source: p.Name(),
				})
			}
		}
	}
	return results, nil
}

func encodeRawSource(row dbgen.ListCVEPackageAdvisoriesRow) (json.RawMessage, error) {
	src := rawSource{
		CVEID:    row.CveID,
		State:    row.State,
		Assigner: row.Assigner,
		Summary:  row.Summary,
	}
	if row.PublishedAt.Valid {
		t := row.PublishedAt.Time.UTC()
		src.PublishedAt = &t
	}
	if row.RecordUpdatedAt.Valid {
		t := row.RecordUpdatedAt.Time.UTC()
		src.UpdatedAt = &t
	}
	for _, ref := range row.ReferenceUrls {
		if trimmed := strings.TrimSpace(ref); trimmed != "" {
			src.References = append(src.References, rawReference{URL: trimmed})
		}
	}
	return json.Marshal(src)
}

func summarizeTitle(summary string) string {
	description := strings.TrimSpace(summary)
	if description == "" {
		return ""
	}
	if line, _, found := strings.Cut(description, "\n"); found {
		description = strings.TrimSpace(line)
	}
	const maxTitle = 160
	if len(description) > maxTitle {
		return strings.TrimSpace(description[:maxTitle]) + "…"
	}
	return description
}

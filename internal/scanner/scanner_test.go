package scanner

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/advisory"
	"github.com/hibouhq/hibou/internal/audit"
	cachepkg "github.com/hibouhq/hibou/internal/cache"
	"github.com/hibouhq/hibou/internal/events"
	"github.com/hibouhq/hibou/internal/provider"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type mockScannerStore struct {
	components       []dbgen.Component
	sourceRepos      map[string]string
	sourceReposErr   error
	affectedRanges   map[string][]dbgen.AffectedRange
	scanStatuses     []dbgen.UpdateScanStatusParams
	providerStatuses map[string]dbgen.UpdateScanProviderParams
	vulnerabilities  []dbgen.CreateVulnerabilityParams
	markStaleCalls   []struct {
		SnapshotID uuid.UUID
		VulnType   string
		FreshIDs   []uuid.UUID
	}
	createdVulnIDs []uuid.UUID
	auditLogs      []dbgen.CreateAuditLogParams
	createdScanID  uuid.UUID
	providerIDs    map[string]uuid.UUID
	advisories     map[uuid.UUID]dbgen.Advisory
	// Scan reuse: what FindReusableScan answers and what a copy yields.
	reusable     *store.ReusableScan
	copied       []store.CopiedVulnerability
	copyCalls    int
	reusedFrom   []uuid.UUID
	reuseLookups int
	// createVulnerabilityErr, when set, decides whether a write fails.
	createVulnerabilityErr func(arg dbgen.CreateVulnerabilityParams) error
	rangeLoads             int
}

func newMockScannerStore() *mockScannerStore {
	return &mockScannerStore{
		affectedRanges:   map[string][]dbgen.AffectedRange{},
		providerStatuses: map[string]dbgen.UpdateScanProviderParams{},
		providerIDs:      map[string]uuid.UUID{},
		advisories:       map[uuid.UUID]dbgen.Advisory{},
	}
}

func freshCountForType(calls []struct {
	SnapshotID uuid.UUID
	VulnType   string
	FreshIDs   []uuid.UUID
}, vulnType string) int {
	for _, call := range calls {
		if call.VulnType == vulnType {
			return len(call.FreshIDs)
		}
	}
	return -1
}

func (m *mockScannerStore) ListComponentsBySnapshot(context.Context, uuid.UUID) ([]dbgen.Component, error) {
	return append([]dbgen.Component(nil), m.components...), nil
}

func (m *mockScannerStore) CreateScan(_ context.Context, arg dbgen.CreateScanParams) (dbgen.Scan, error) {
	m.createdScanID = uuid.New()
	return dbgen.Scan{ID: m.createdScanID, SnapshotID: arg.SnapshotID, Status: arg.Status, ProvidersRequested: arg.ProvidersRequested, TriggeredBy: arg.TriggeredBy}, nil
}

func (m *mockScannerStore) UpdateScanStatus(_ context.Context, arg dbgen.UpdateScanStatusParams) (dbgen.Scan, error) {
	m.scanStatuses = append(m.scanStatuses, arg)
	return dbgen.Scan{ID: arg.ID, Status: arg.Status, ErrorMessage: arg.ErrorMessage, StartedAt: arg.StartedAt, CompletedAt: arg.CompletedAt}, nil
}

func (m *mockScannerStore) CreateScanProvider(_ context.Context, arg dbgen.CreateScanProviderParams) (dbgen.ScanProvider, error) {
	id := uuid.New()
	m.providerIDs[arg.Provider] = id
	return dbgen.ScanProvider{ID: id, ScanID: arg.ScanID, Provider: arg.Provider, Status: arg.Status}, nil
}

func (m *mockScannerStore) UpdateScanProvider(_ context.Context, arg dbgen.UpdateScanProviderParams) (dbgen.ScanProvider, error) {
	providerName := ""
	for name, id := range m.providerIDs {
		if id == arg.ID {
			providerName = name
			break
		}
	}
	m.providerStatuses[providerName] = arg
	return dbgen.ScanProvider{ID: arg.ID, Provider: providerName, Status: arg.Status}, nil
}

func (m *mockScannerStore) ListAffectedRangesByPackage(_ context.Context, arg dbgen.ListAffectedRangesByPackageParams) ([]dbgen.AffectedRange, error) {
	m.rangeLoads++
	return append([]dbgen.AffectedRange(nil), m.affectedRanges[packageKey(arg.Ecosystem, arg.PackageName)]...), nil
}

// ListAdvisoryRatings serves each mock advisory's headline as one rating, so
// matched findings take the advisory's severity as before ADR-038.
func (m *mockScannerStore) ListAdvisoryRatings(_ context.Context, ids []uuid.UUID) ([]dbgen.ListAdvisoryRatingsRow, error) {
	rows := []dbgen.ListAdvisoryRatingsRow{}
	for _, id := range ids {
		if advisory, ok := m.advisories[id]; ok && advisory.Severity != "" {
			rows = append(rows, dbgen.ListAdvisoryRatingsRow{
				AdvisoryID: id, Provider: "osv", Rater: "nvd",
				Label: dbgen.NullSeverityLevel{SeverityLevel: advisory.Severity, Valid: true},
			})
		}
	}
	return rows, nil
}

func (m *mockScannerStore) GetAdvisoryByID(_ context.Context, id uuid.UUID) (dbgen.Advisory, error) {
	if advisory, ok := m.advisories[id]; ok {
		return advisory, nil
	}
	return dbgen.Advisory{}, nil
}

func (m *mockScannerStore) CreateVulnerability(_ context.Context, arg dbgen.CreateVulnerabilityParams) (*store.Vulnerability, error) {
	if m.createVulnerabilityErr != nil {
		if err := m.createVulnerabilityErr(arg); err != nil {
			return nil, err
		}
	}
	m.vulnerabilities = append(m.vulnerabilities, arg)
	vulnID := uuid.New()
	m.createdVulnIDs = append(m.createdVulnIDs, vulnID)
	vulnerability := &store.Vulnerability{
		ID:                     vulnID,
		Type:                   arg.Type,
		SnapshotID:             arg.SnapshotID,
		Severity:               arg.Severity,
		ScannerName:            arg.ScannerName,
		Fingerprint:            arg.Fingerprint,
		PrimaryIdentifierValue: arg.PrimaryIdentifierValue,
	}
	if arg.ComponentID.Valid {
		vulnerability.ComponentID = &arg.ComponentID.UUID
	}
	if arg.AdvisoryID.Valid {
		vulnerability.AdvisoryID = &arg.AdvisoryID.UUID
	}
	if arg.AffectedRangeID.Valid {
		vulnerability.AffectedRangeID = &arg.AffectedRangeID.UUID
	}
	return vulnerability, nil
}

func (m *mockScannerStore) ListPackageSourceRepos(_ context.Context, _ []string) (map[string]string, error) {
	return m.sourceRepos, m.sourceReposErr
}

func (m *mockScannerStore) FindReusableScan(_ context.Context, _ uuid.UUID, _ []string, _ time.Time) (*store.ReusableScan, error) {
	m.reuseLookups++
	return m.reusable, nil
}

func (m *mockScannerStore) CopyMatchedVulnerabilities(_ context.Context, _, _ uuid.UUID) ([]store.CopiedVulnerability, error) {
	m.copyCalls++
	return m.copied, nil
}

func (m *mockScannerStore) MarkScanReused(_ context.Context, _, fromScanID uuid.UUID) error {
	m.reusedFrom = append(m.reusedFrom, fromScanID)
	return nil
}

func (m *mockScannerStore) GetSnapshotByID(_ context.Context, _ uuid.UUID) (*store.Snapshot, error) {
	return nil, nil
}

func (m *mockScannerStore) GetRefByID(_ context.Context, _ uuid.UUID) (*store.Ref, error) {
	return nil, nil
}

func (m *mockScannerStore) GetRepositoryByID(_ context.Context, _ uuid.UUID) (*store.Repository, error) {
	return nil, nil
}

func (m *mockScannerStore) ClearFindingsNotified(_ context.Context, _ string, _ uuid.UUID, _ []string) error {
	return nil
}

func (m *mockScannerStore) GetSnapshotCodeRefs(_ context.Context, _ uuid.UUID) (*store.SnapshotCodeRefs, error) {
	return nil, nil
}

func (m *mockScannerStore) ApplyReachabilityFromCodeRefs(_ context.Context, _ uuid.UUID, _ store.SnapshotCodeRefs) (int64, int64, error) {
	return 0, 0, nil
}

func (m *mockScannerStore) MarkStaleVulnerabilities(_ context.Context, snapshotID uuid.UUID, vulnType string, freshIDs []uuid.UUID) ([]string, error) {
	m.markStaleCalls = append(m.markStaleCalls, struct {
		SnapshotID uuid.UUID
		VulnType   string
		FreshIDs   []uuid.UUID
	}{
		SnapshotID: snapshotID,
		VulnType:   vulnType,
		FreshIDs:   append([]uuid.UUID(nil), freshIDs...),
	})
	return nil, nil
}

func (m *mockScannerStore) CreateAuditLog(_ context.Context, arg dbgen.CreateAuditLogParams) (dbgen.AuditLog, error) {
	m.auditLogs = append(m.auditLogs, arg)
	return dbgen.AuditLog{ID: uuid.New(), Action: arg.Action, ResourceID: arg.ResourceID}, nil
}

type mockCache struct {
	results      map[string][]provider.AdvisoryResult
	errs         map[string]error
	invalidated  []string
	queryHistory map[string][]provider.PackageQuery
}

func newMockCache() *mockCache {
	return &mockCache{results: map[string][]provider.AdvisoryResult{}, errs: map[string]error{}, queryHistory: map[string][]provider.PackageQuery{}}
}

func (m *mockCache) QueryWithCache(_ context.Context, prov provider.AdvisoryProvider, queries []provider.PackageQuery) ([]provider.AdvisoryResult, error) {
	name := prov.Name()
	m.queryHistory[name] = append([]provider.PackageQuery(nil), queries...)
	if err := m.errs[name]; err != nil {
		return nil, err
	}
	return append([]provider.AdvisoryResult(nil), m.results[name]...), nil
}

func (m *mockCache) InvalidateByPackage(_ context.Context, ecosystem, packageName string) error {
	m.invalidated = append(m.invalidated, packageKey(ecosystem, packageName))
	return nil
}

type mockIngester struct {
	results map[string]map[string]uuid.UUID
	errs    map[string]error
	calls   []string
}

func newMockIngester() *mockIngester {
	return &mockIngester{results: map[string]map[string]uuid.UUID{}, errs: map[string]error{}}
}

func (m *mockIngester) Ingest(_ context.Context, providerName string, results []advisory.IngestResult) (map[string]uuid.UUID, error) {
	m.calls = append(m.calls, providerName)
	if err := m.errs[providerName]; err != nil {
		return nil, err
	}
	_ = results
	return m.results[providerName], nil
}

type mockBus struct {
	events []events.Event
}

func (m *mockBus) Publish(_ context.Context, evt events.Event) {
	m.events = append(m.events, evt)
}

type mockProvider struct {
	name        string
	sourceRepos bool
}

func (m mockProvider) Name() string                  { return m.name }
func (m mockProvider) SupportedEcosystems() []string { return []string{"npm"} }
func (m mockProvider) QueryPackages(context.Context, []provider.PackageQuery) ([]provider.AdvisoryResult, error) {
	return nil, nil
}
func (m mockProvider) BatchSize() int               { return 100 }
func (m mockProvider) UsesSourceRepositories() bool { return m.sourceRepos }

func TestRunScanBasicFlow(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	bus := &mockBus{}
	componentID := uuid.New()
	advisoryID := uuid.New()
	rangeID := uuid.New()
	snapshotID := uuid.New()

	store.components = []dbgen.Component{{ID: componentID, Name: "leftpad", Version: "1.2.0", Ecosystem: "npm"}}
	store.affectedRanges[packageKey("npm", "leftpad")] = []dbgen.AffectedRange{{
		ID:          rangeID,
		AdvisoryID:  advisoryID,
		Ecosystem:   "npm",
		PackageName: "leftpad",
		Fixed:       "2.0.0",
	}}
	store.advisories[advisoryID] = dbgen.Advisory{ID: advisoryID, CanonicalID: "OSV-1", Severity: dbgen.SeverityLevelHigh}
	cache.results["osv"] = []provider.AdvisoryResult{{ProviderID: "OSV-1"}}
	ingester.results["osv"] = map[string]uuid.UUID{"OSV-1": advisoryID}

	service := New(store, cache, ingester, bus, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
	scanID, err := service.RunScan(context.Background(), snapshotID, []string{"osv"}, "user")
	if err != nil {
		t.Fatalf("RunScan returned error: %v", err)
	}
	if scanID == uuid.Nil {
		t.Fatalf("expected scan ID")
	}
	if len(store.vulnerabilities) != 1 {
		t.Fatalf("expected one vulnerability, got %d", len(store.vulnerabilities))
	}
	if !store.vulnerabilities[0].AffectedRangeID.Valid || store.vulnerabilities[0].AffectedRangeID.UUID != rangeID {
		t.Fatalf("expected affected range %s, got %#v", rangeID, store.vulnerabilities[0].AffectedRangeID)
	}
	if got := store.providerStatuses["osv"].Status; got != "complete" {
		t.Fatalf("expected provider status complete, got %q", got)
	}
	if len(store.markStaleCalls) != 2 {
		t.Fatalf("expected two stale cleanup calls, got %d", len(store.markStaleCalls))
	}
	if got := freshCountForType(store.markStaleCalls, "dependency"); got != 1 {
		t.Fatalf("expected one fresh dependency vulnerability ID, got %d", got)
	}
	if got := freshCountForType(store.markStaleCalls, "malware"); got != 0 {
		t.Fatalf("expected zero fresh malware vulnerability IDs, got %d", got)
	}
	if last := store.scanStatuses[len(store.scanStatuses)-1].Status; last != "complete" {
		t.Fatalf("expected final scan status complete, got %q", last)
	}
	if len(bus.events) == 0 || bus.events[0].Type != events.ScanCompleted {
		t.Fatalf("expected scan completed event first, got %#v", bus.events)
	}
	if bus.events[len(bus.events)-1].Type != events.VulnerabilitiesFound {
		t.Fatalf("expected vulnerabilities.found batch event, got %#v", bus.events)
	}
}

// staleRangeErr is what PostgreSQL answers to a finding that names a deleted
// range.
func staleRangeErr() error {
	return fmt.Errorf("create: %w", &pq.Error{Code: "23503", Constraint: "findings_affected_range_id_fkey"})
}

// An ingest elsewhere replaced a package's ranges after this scan loaded
// them. The component is matched again from the ranges as they are now, and
// what the failed attempt had found is not counted twice.
func TestRunScanMatchesAgainWhenARangeWasReplaced(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	bus := &mockBus{}
	first, second := uuid.New(), uuid.New()
	staleID, replacedID := uuid.New(), uuid.New()
	keptID := uuid.New()
	key := packageKey("npm", "leftpad")

	store.components = []dbgen.Component{{ID: uuid.New(), Name: "leftpad", Version: "1.2.0", Ecosystem: "npm"}}
	store.affectedRanges[key] = []dbgen.AffectedRange{
		{ID: keptID, AdvisoryID: first, Ecosystem: "npm", PackageName: "leftpad", Fixed: "2.0.0"},
		{ID: staleID, AdvisoryID: second, Ecosystem: "npm", PackageName: "leftpad", Fixed: "2.0.0"},
	}
	store.advisories[first] = dbgen.Advisory{ID: first, CanonicalID: "OSV-1", Severity: dbgen.SeverityLevelHigh}
	store.advisories[second] = dbgen.Advisory{ID: second, CanonicalID: "OSV-2", Severity: dbgen.SeverityLevelHigh}
	cache.results["osv"] = []provider.AdvisoryResult{{ProviderID: "OSV-1"}, {ProviderID: "OSV-2"}}
	ingester.results["osv"] = map[string]uuid.UUID{"OSV-1": first, "OSV-2": second}
	store.createVulnerabilityErr = func(arg dbgen.CreateVulnerabilityParams) error {
		if arg.AffectedRangeID.UUID != staleID {
			return nil
		}
		// The other ingest committed: the second advisory's range is a new row.
		store.affectedRanges[key][1].ID = replacedID
		return staleRangeErr()
	}

	service := New(store, cache, ingester, bus, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
	if _, err := service.RunScan(context.Background(), uuid.New(), []string{"osv"}, "user"); err != nil {
		t.Fatalf("RunScan returned error: %v", err)
	}
	if got := store.providerStatuses["osv"].Status; got != "complete" {
		t.Fatalf("provider status = %q, want complete", got)
	}
	if store.rangeLoads != 2 {
		t.Errorf("ranges loaded %d times, want 2 (once, and once more after the stale range)", store.rangeLoads)
	}
	// First attempt: the kept range. Second attempt: both.
	written := []uuid.UUID{}
	for _, vuln := range store.vulnerabilities {
		written = append(written, vuln.AffectedRangeID.UUID)
	}
	if want := []uuid.UUID{keptID, keptID, replacedID}; !reflect.DeepEqual(written, want) {
		t.Errorf("findings written with ranges %v, want %v", written, want)
	}
	// The scan reports the second attempt only: two findings, not three.
	if got := freshCountForType(store.markStaleCalls, "dependency"); got != 2 {
		t.Errorf("fresh dependency findings = %d, want 2", got)
	}
	found := bus.events[len(bus.events)-1]
	if found.Type != events.VulnerabilitiesFound {
		t.Fatalf("last event = %s, want vulnerabilities.found", found.Type)
	}
	payload, _ := found.Payload.(map[string]any)
	if identifiers, _ := payload["identifiers"].([]string); !reflect.DeepEqual(identifiers, []string{"OSV-1", "OSV-2"}) {
		t.Errorf("vulnerabilities.found identifiers = %v, want [OSV-1 OSV-2]", payload["identifiers"])
	}
}

// Ranges that keep changing fail the provider after a bounded number of
// attempts, and another foreign key is not a reason to try again.
func TestRunScanStaleRangeAttemptsAreBounded(t *testing.T) {
	for name, tc := range map[string]struct {
		err      error
		attempts int
	}{
		"stale range":       {err: staleRangeErr(), attempts: staleRangeAttempts},
		"other foreign key": {err: &pq.Error{Code: "23503", Constraint: "findings_advisory_id_fkey"}, attempts: 1},
	} {
		t.Run(name, func(t *testing.T) {
			store := newMockScannerStore()
			cache := newMockCache()
			ingester := newMockIngester()
			advisoryID := uuid.New()
			store.components = []dbgen.Component{{ID: uuid.New(), Name: "leftpad", Version: "1.2.0", Ecosystem: "npm"}}
			store.affectedRanges[packageKey("npm", "leftpad")] = []dbgen.AffectedRange{
				{ID: uuid.New(), AdvisoryID: advisoryID, Ecosystem: "npm", PackageName: "leftpad", Fixed: "2.0.0"},
			}
			store.advisories[advisoryID] = dbgen.Advisory{ID: advisoryID, CanonicalID: "OSV-1", Severity: dbgen.SeverityLevelHigh}
			cache.results["osv"] = []provider.AdvisoryResult{{ProviderID: "OSV-1"}}
			ingester.results["osv"] = map[string]uuid.UUID{"OSV-1": advisoryID}
			attempts := 0
			store.createVulnerabilityErr = func(dbgen.CreateVulnerabilityParams) error {
				attempts++
				return tc.err
			}

			service := New(store, cache, ingester, &mockBus{}, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
			_, _ = service.RunScan(context.Background(), uuid.New(), []string{"osv"}, "user")
			if attempts != tc.attempts {
				t.Errorf("finding written %d times, want %d", attempts, tc.attempts)
			}
			if got := store.providerStatuses["osv"].Status; got != "failed" {
				t.Errorf("provider status = %q, want failed", got)
			}
		})
	}
}

func TestRunScanMixedSourceRangesExcludeUnaffectedVersions(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	advisoryID := uuid.New()
	snapshotID := uuid.New()
	affectedComponentID := uuid.New()

	for _, version := range []string{"1.9.0", "2.10.0", "2.10.1", "3.5.0", "3.4.0"} {
		id := uuid.New()
		if version == "3.4.0" {
			id = affectedComponentID
		}
		store.components = append(store.components, dbgen.Component{
			ID: id, Name: "example", Version: version, Ecosystem: "npm",
		})
	}
	store.affectedRanges[packageKey("npm", "example")] = []dbgen.AffectedRange{
		{ID: uuid.New(), AdvisoryID: advisoryID, Ecosystem: "npm", PackageName: "example", Source: "trivy", Introduced: "3.4.0", Fixed: "3.4.2"},
		{ID: uuid.New(), AdvisoryID: advisoryID, Ecosystem: "npm", PackageName: "example", Source: "osv", Introduced: "2.5.0", Fixed: "2.9.1"},
		{ID: uuid.New(), AdvisoryID: advisoryID, Ecosystem: "npm", PackageName: "example", Source: "osv", Introduced: "3.0.0", Fixed: "3.4.2"},
	}
	store.advisories[advisoryID] = dbgen.Advisory{ID: advisoryID, CanonicalID: "TEST-1", Severity: dbgen.SeverityLevelHigh}
	cache.results["osv"] = []provider.AdvisoryResult{{ProviderID: "TEST-1"}}
	ingester.results["osv"] = map[string]uuid.UUID{"TEST-1": advisoryID}

	service := New(store, cache, ingester, &mockBus{}, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
	if _, err := service.RunScan(context.Background(), snapshotID, []string{"osv"}, "user"); err != nil {
		t.Fatalf("RunScan returned error: %v", err)
	}
	// Both sources match the affected component; the database deduplicates
	// their shared fingerprint, while this mock records both create attempts.
	if len(store.vulnerabilities) != 2 {
		t.Fatalf("expected two matching ranges, got %d", len(store.vulnerabilities))
	}
	for _, vuln := range store.vulnerabilities {
		if !vuln.ComponentID.Valid || vuln.ComponentID.UUID != affectedComponentID {
			t.Fatalf("matched unaffected component: %+v", vuln)
		}
	}
	if got := freshCountForType(store.markStaleCalls, "dependency"); got != len(store.createdVulnIDs) {
		t.Fatalf("stale cleanup received %d fresh IDs, want %d", got, len(store.createdVulnIDs))
	}
}

func TestComponentMatchesTrivyExactVersionWithoutComparator(t *testing.T) {
	service := New(newMockScannerStore(), newMockCache(), newMockIngester(), &mockBus{}, nil, zerolog.Nop())
	for _, tt := range []struct {
		name       string
		ecosystem  string
		installed  string
		unaffected []string
	}{
		{"unsupported ecosystem", "packagist", "1.0.0", []string{"0.9.0", "1.1.0"}},
		{"invalid version", "npm", "development", []string{"other", "0.0.0", "1.0.0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rng := dbgen.AffectedRange{
				Source: "trivy", Ecosystem: tt.ecosystem, PackageName: "example",
				Introduced: tt.installed, LastAffected: tt.installed,
			}
			for _, version := range append([]string{tt.installed}, tt.unaffected...) {
				component := dbgen.Component{Name: "example", Ecosystem: tt.ecosystem, Version: version}
				if got, want := service.componentMatchesAffectedRange(component, rng), version == tt.installed; got != want {
					t.Errorf("match(%q) = %v, want %v", version, got, want)
				}
			}
		})
	}
}

// A scan whose batch mixes malware and ordinary findings must emit TWO events:
// the generic vulnerabilities.found without the malware identifiers, and one
// malware.detected carrying only them — malware never drowns in the batch.
func TestRunScanSplitsMalwareIntoOwnEvent(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	bus := &mockBus{}
	componentID := uuid.New()
	depAdvisoryID := uuid.New()
	malAdvisoryID := uuid.New()
	snapshotID := uuid.New()

	store.components = []dbgen.Component{{ID: componentID, Name: "leftpad", Version: "1.2.0", Ecosystem: "npm"}}
	store.affectedRanges[packageKey("npm", "leftpad")] = []dbgen.AffectedRange{
		{ID: uuid.New(), AdvisoryID: depAdvisoryID, Ecosystem: "npm", PackageName: "leftpad", Fixed: "2.0.0"},
		{ID: uuid.New(), AdvisoryID: malAdvisoryID, Ecosystem: "npm", PackageName: "leftpad", Fixed: "9.9.9"},
	}
	store.advisories[depAdvisoryID] = dbgen.Advisory{ID: depAdvisoryID, CanonicalID: "CVE-2024-0001", Severity: dbgen.SeverityLevelHigh}
	store.advisories[malAdvisoryID] = dbgen.Advisory{ID: malAdvisoryID, CanonicalID: "MAL-2025-0001", Severity: dbgen.SeverityLevelCritical, IsMalware: true}
	cache.results["osv"] = []provider.AdvisoryResult{{ProviderID: "CVE-2024-0001"}, {ProviderID: "MAL-2025-0001"}}
	ingester.results["osv"] = map[string]uuid.UUID{"CVE-2024-0001": depAdvisoryID, "MAL-2025-0001": malAdvisoryID}

	service := New(store, cache, ingester, bus, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
	if _, err := service.RunScan(context.Background(), snapshotID, []string{"osv"}, "user"); err != nil {
		t.Fatalf("RunScan returned error: %v", err)
	}

	identifiersByEvent := map[events.Type][]string{}
	for _, event := range bus.events {
		payload, ok := event.Payload.(map[string]any)
		if !ok {
			continue
		}
		if identifiers, ok := payload["identifiers"].([]string); ok {
			identifiersByEvent[event.Type] = identifiers
		}
	}
	if got := identifiersByEvent[events.VulnerabilitiesFound]; len(got) != 1 || got[0] != "CVE-2024-0001" {
		t.Fatalf("vulnerabilities.found identifiers = %v, want [CVE-2024-0001]", got)
	}
	if got := identifiersByEvent[events.MalwareDetected]; len(got) != 1 || got[0] != "MAL-2025-0001" {
		t.Fatalf("malware.detected identifiers = %v, want [MAL-2025-0001]", got)
	}
}

func TestRunScanPartialProviderFailure(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	bus := &mockBus{}
	componentID := uuid.New()
	advisoryID := uuid.New()
	rangeID := uuid.New()
	snapshotID := uuid.New()

	store.components = []dbgen.Component{{ID: componentID, Name: "leftpad", Version: "1.2.0", Ecosystem: "npm"}}
	store.affectedRanges[packageKey("npm", "leftpad")] = []dbgen.AffectedRange{{ID: rangeID, AdvisoryID: advisoryID, Ecosystem: "npm", PackageName: "leftpad", Fixed: "2.0.0"}}
	store.advisories[advisoryID] = dbgen.Advisory{ID: advisoryID, CanonicalID: "OSV-1", Severity: dbgen.SeverityLevelHigh}
	cache.results["osv"] = []provider.AdvisoryResult{{ProviderID: "OSV-1"}}
	cache.errs["nvd"] = errors.New("provider failed")
	ingester.results["osv"] = map[string]uuid.UUID{"OSV-1": advisoryID}

	service := New(store, cache, ingester, bus, map[string]provider.AdvisoryProvider{
		"osv": mockProvider{name: "osv"},
		"nvd": mockProvider{name: "nvd"},
	}, zerolog.Nop())

	if _, err := service.RunScan(context.Background(), snapshotID, []string{"osv", "nvd"}, "user"); err == nil {
		t.Fatal("incomplete provider coverage reported a successful scan")
	}
	if got := store.providerStatuses["osv"].Status; got != "complete" {
		t.Fatalf("expected osv to complete, got %q", got)
	}
	if got := store.providerStatuses["nvd"].Status; got != "failed" {
		t.Fatalf("expected nvd to fail, got %q", got)
	}
	if len(store.markStaleCalls) != 0 {
		t.Fatalf("failed provider's existing findings must not be retired, got %d cleanup calls", len(store.markStaleCalls))
	}
	if len(store.vulnerabilities) != 1 {
		t.Fatal("successful provider's new findings were not retained")
	}
	if last := store.scanStatuses[len(store.scanStatuses)-1].Status; last != "failed" {
		t.Fatalf("expected failed status for incomplete provider coverage, got %q", last)
	}
	if errMsg := store.scanStatuses[len(store.scanStatuses)-1].ErrorMessage; !strings.Contains(errMsg, "1 of 2 providers failed") || !strings.Contains(errMsg, "nvd:") {
		t.Fatalf("expected provider cause in scan error message, got %q", errMsg)
	}
	foundVulnEvent := false
	for _, evt := range bus.events {
		if evt.Type == events.VulnerabilitiesFound {
			foundVulnEvent = true
		}
	}
	if !foundVulnEvent {
		t.Fatalf("expected VulnerabilitiesFound event for healthy provider findings despite partial failure, got %#v", bus.events)
	}
}

func TestRunScanAllowsHealthyProvidersToCompleteWhileMirrorInitializes(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	bus := &mockBus{}
	componentID := uuid.New()
	advisoryID := uuid.New()
	rangeID := uuid.New()
	snapshotID := uuid.New()

	store.components = []dbgen.Component{{ID: componentID, Name: "leftpad", Version: "1.2.0", Ecosystem: "npm"}}
	store.affectedRanges[packageKey("npm", "leftpad")] = []dbgen.AffectedRange{{ID: rangeID, AdvisoryID: advisoryID, Ecosystem: "npm", PackageName: "leftpad", Fixed: "2.0.0"}}
	store.advisories[advisoryID] = dbgen.Advisory{ID: advisoryID, CanonicalID: "OSV-1", Severity: dbgen.SeverityLevelHigh}
	cache.results["osv"] = []provider.AdvisoryResult{{ProviderID: "OSV-1"}}
	cache.errs["cvelistv5"] = fmt.Errorf("%w: initial import running", provider.ErrInitializing)
	ingester.results["osv"] = map[string]uuid.UUID{"OSV-1": advisoryID}

	service := New(store, cache, ingester, bus, map[string]provider.AdvisoryProvider{
		"osv":       mockProvider{name: "osv"},
		"cvelistv5": mockProvider{name: "cvelistv5"},
	}, zerolog.Nop())

	if _, err := service.RunScan(context.Background(), snapshotID, []string{"osv", "cvelistv5"}, "system"); err != nil {
		t.Fatalf("initializing mirror blocked healthy providers: %v", err)
	}
	if last := store.scanStatuses[len(store.scanStatuses)-1].Status; last != "complete" {
		t.Fatalf("expected complete status while cvelistv5 initializes alongside healthy osv, got %q", last)
	}
	if p := store.providerStatuses["cvelistv5"]; p.CacheHits != 0 || p.CacheMisses != 0 {
		t.Fatalf("initializing provider should not record cache misses: hits=%d misses=%d", p.CacheHits, p.CacheMisses)
	}
	if _, err := service.RunScan(context.Background(), snapshotID, []string{"cvelistv5"}, "system"); err == nil {
		t.Fatal("sole initializing provider must still fail scan")
	} else if !strings.Contains(err.Error(), "cvelistv5:") || !strings.Contains(err.Error(), "initial import running") {
		t.Fatalf("expected initializing provider reason in scan error, got %q", err.Error())
	}
}

type statsMockCache struct {
	*mockCache
	stats map[string]cachepkg.QueryStats
}

func (m *statsMockCache) QueryWithCacheStats(ctx context.Context, prov provider.AdvisoryProvider, queries []provider.PackageQuery) ([]provider.AdvisoryResult, cachepkg.QueryStats, error) {
	results, err := m.QueryWithCache(ctx, prov, queries)
	return results, m.stats[prov.Name()], err
}

func TestRunScanPersistsProviderCacheHitAndMissStats(t *testing.T) {
	store := newMockScannerStore()
	c := &statsMockCache{
		mockCache: newMockCache(),
		stats:     map[string]cachepkg.QueryStats{"osv": {Hits: 5, Misses: 2}},
	}
	ingester := newMockIngester()
	snapshotID := uuid.New()
	store.components = []dbgen.Component{{ID: uuid.New(), Name: "leftpad", Version: "1.2.0", Ecosystem: "npm"}}

	service := New(store, c, ingester, &mockBus{}, map[string]provider.AdvisoryProvider{
		"osv": mockProvider{name: "osv"},
	}, zerolog.Nop())

	if _, err := service.RunScan(context.Background(), snapshotID, []string{"osv"}, "system"); err != nil {
		t.Fatalf("RunScan() error = %v", err)
	}
	got := store.providerStatuses["osv"]
	if got.CacheHits != 5 || got.CacheMisses != 2 {
		t.Fatalf("provider cache stats = (%d hit, %d miss), want (5, 2)", got.CacheHits, got.CacheMisses)
	}
}

func TestFormatProviderFailureSummaryAvoidsDuplicatePrefix(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  string
		want string
	}{
		{
			name: "direct provider prefix",
			err:  "cvelistv5: feed is catching up (50441 records pending)",
			want: "1 of 3 providers failed: cvelistv5: feed is catching up (50441 records pending)",
		},
		{
			name: "legacy cache unavailable wrapper",
			err:  "cache: provider cvelistv5 unavailable: cvelistv5: feed is catching up (43020 records pending)",
			want: "1 of 3 providers failed: cvelistv5: feed is catching up (43020 records pending)",
		},
		{
			name: "legacy cache query wrapper",
			err:  "cache: query provider trivy: trivy: Scan request: timeout", //nolint:dupword // intentionally tests duplicated provider prefix
			want: "1 of 3 providers failed: trivy: Scan request: timeout",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			providerName := "cvelistv5"
			if strings.Contains(tc.err, "trivy") {
				providerName = "trivy"
			}
			got := formatProviderFailureSummary("1 of 3 providers failed", []providerFailure{
				{provider: providerName, err: tc.err},
			})
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRunScanDoesNotMarkStaleMatchesWhenNoProvidersResolve(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	bus := &mockBus{}
	snapshotID := uuid.New()

	service := New(store, cache, ingester, bus, nil, zerolog.Nop())
	_, err := service.RunScan(context.Background(), snapshotID, nil, "system")
	if err == nil || err.Error() != "all providers failed" {
		t.Fatalf("expected all providers failed error, got %v", err)
	}
	if len(store.markStaleCalls) != 0 {
		t.Fatalf("expected no stale cleanup calls when no providers resolve, got %d", len(store.markStaleCalls))
	}
	if last := store.scanStatuses[len(store.scanStatuses)-1].Status; last != "failed" {
		t.Fatalf("expected final scan status failed, got %q", last)
	}
	if len(bus.events) == 0 || bus.events[len(bus.events)-1].Type != events.ScanFailed {
		t.Fatalf("expected scan failed event, got %#v", bus.events)
	}
}

func TestRunScanEmptySnapshot(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	bus := &mockBus{}
	service := New(store, cache, ingester, bus, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())

	if _, err := service.RunScan(context.Background(), uuid.New(), []string{"osv"}, "system"); err != nil {
		t.Fatalf("RunScan returned error: %v", err)
	}
	if len(store.vulnerabilities) != 0 {
		t.Fatalf("expected no vulnerabilities, got %d", len(store.vulnerabilities))
	}
	if last := store.scanStatuses[len(store.scanStatuses)-1].Status; last != "complete" {
		t.Fatalf("expected final scan status complete, got %q", last)
	}
	if got := len(cache.queryHistory["osv"]); got != 0 {
		t.Fatalf("expected empty package query list, got %d", got)
	}
}

func TestRunScanSkipsNonMatchingVersion(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	componentID := uuid.New()
	advisoryID := uuid.New()
	snapshotID := uuid.New()

	store.components = []dbgen.Component{{ID: componentID, Name: "leftpad", Version: "2.1.0", Ecosystem: "npm"}}
	store.affectedRanges[packageKey("npm", "leftpad")] = []dbgen.AffectedRange{{
		ID:          uuid.New(),
		AdvisoryID:  advisoryID,
		Ecosystem:   "npm",
		PackageName: "leftpad",
		Fixed:       "2.0.0",
	}}
	store.advisories[advisoryID] = dbgen.Advisory{ID: advisoryID, CanonicalID: "OSV-1", Severity: dbgen.SeverityLevelHigh}
	cache.results["osv"] = []provider.AdvisoryResult{{ProviderID: "OSV-1"}}
	ingester.results["osv"] = map[string]uuid.UUID{"OSV-1": advisoryID}

	service := New(store, cache, ingester, &mockBus{}, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
	if _, err := service.RunScan(context.Background(), snapshotID, []string{"osv"}, "user"); err != nil {
		t.Fatalf("RunScan returned error: %v", err)
	}
	if len(store.vulnerabilities) != 0 {
		t.Fatalf("expected no vulnerabilities, got %d", len(store.vulnerabilities))
	}
	if len(store.markStaleCalls) != 2 {
		t.Fatalf("expected two stale cleanup calls, got %d", len(store.markStaleCalls))
	}
	if got := freshCountForType(store.markStaleCalls, "dependency"); got != 0 {
		t.Fatalf("expected zero fresh dependency vulnerability IDs, got %d", got)
	}
	if got := freshCountForType(store.markStaleCalls, "malware"); got != 0 {
		t.Fatalf("expected zero fresh malware vulnerability IDs, got %d", got)
	}
}

func TestTriggerRescanInvalidatesCacheAndWritesAuditLog(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	componentID := uuid.New()
	advisoryID := uuid.New()
	actorID := uuid.New()
	orgID := uuid.New()
	snapshotID := uuid.New()

	store.components = []dbgen.Component{{ID: componentID, Name: "leftpad", Version: "1.2.0", Ecosystem: "npm"}}
	store.affectedRanges[packageKey("npm", "leftpad")] = []dbgen.AffectedRange{{ID: uuid.New(), AdvisoryID: advisoryID, Ecosystem: "npm", PackageName: "leftpad", Fixed: "2.0.0"}}
	cache.results["osv"] = []provider.AdvisoryResult{{ProviderID: "OSV-1"}}
	ingester.results["osv"] = map[string]uuid.UUID{"OSV-1": advisoryID}

	service := New(store, cache, ingester, &mockBus{}, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
	_, err := service.TriggerRescan(context.Background(), snapshotID, []string{"osv"}, audit.Entry{
		ActorID:      &actorID,
		ActorType:    audit.ActorUser,
		ActorDisplay: "alice",
		OrgID:        &orgID,
		IPAddress:    "127.0.0.1",
		UserAgent:    "test",
		CreatedAt:    time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("TriggerRescan returned error: %v", err)
	}
	if len(cache.invalidated) != 1 || cache.invalidated[0] != packageKey("npm", "leftpad") {
		t.Fatalf("expected cache invalidation for leftpad, got %#v", cache.invalidated)
	}
	if len(store.auditLogs) != 1 {
		t.Fatalf("expected one audit log entry, got %d", len(store.auditLogs))
	}
	if store.auditLogs[0].Action != audit.ActionScanTrigger {
		t.Fatalf("expected audit action %q, got %q", audit.ActionScanTrigger, store.auditLogs[0].Action)
	}
	if !store.auditLogs[0].ActorID.Valid || store.auditLogs[0].ActorID.UUID != actorID {
		t.Fatalf("expected actor ID %s, got %#v", actorID, store.auditLogs[0].ActorID)
	}
	if !store.auditLogs[0].OrgID.Valid || store.auditLogs[0].OrgID.UUID != orgID {
		t.Fatalf("expected org ID %s, got %#v", orgID, store.auditLogs[0].OrgID)
	}
	_ = sql.ErrNoRows
}

// A finding must be attributed to whatever produced the range that matched it,
// not to the pass that happened to notice it. Ranges a person authored are
// matched by the same query as OSV's, so without this a human decision is
// reported as having come from an advisory database — provenance that is wrong
// rather than merely vague.
func TestAttributionFollowsTheRangeSource(t *testing.T) {
	cases := []struct {
		name        string
		provider    string
		rangeSource string
		want        string
	}{
		{"authored here", "osv", "triage", "triage"},
		{"authored, scoped source", "trivy", "triage:instance", "triage:instance"},
		{"ordinary provider range", "osv", "osv", "osv"},
		{"range from another provider", "osv", "trivy", "osv"},
		{"range with no source recorded", "osv", "", "osv"},
		{"a provider merely named like triage", "osv", "triagebot", "osv"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := attributionFor(testCase.provider, testCase.rangeSource); got != testCase.want {
				t.Errorf("attributionFor(%q, %q) = %q, want %q",
					testCase.provider, testCase.rangeSource, got, testCase.want)
			}
		})
	}
}

// A range authored by triage (ADR-028) has no provider echo — no upstream
// database carries its coordinates, which is why it was authored at all. The
// scan must match it from the stored ranges even when every provider returns
// nothing for the snapshot.
func TestRunScanMatchesTriageAuthoredRangesWithoutProviderEcho(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	componentID := uuid.New()
	advisoryID := uuid.New()
	rangeID := uuid.New()
	snapshotID := uuid.New()

	store.components = []dbgen.Component{{
		ID: componentID, Name: "org.apache.tomcat:tomcat-catalina", Version: "11.0.22", Ecosystem: "maven",
	}}
	store.affectedRanges[packageKey("maven", "org.apache.tomcat:tomcat-catalina")] = []dbgen.AffectedRange{{
		ID:           rangeID,
		AdvisoryID:   advisoryID,
		Ecosystem:    "maven",
		PackageName:  "org.apache.tomcat:tomcat-catalina",
		Introduced:   "11.0.0-M1",
		LastAffected: "11.0.22",
		Source:       "triage",
	}}
	store.advisories[advisoryID] = dbgen.Advisory{ID: advisoryID, CanonicalID: "CVE-2026-53434", Severity: dbgen.SeverityLevelCritical}
	// The provider returns nothing: the CVE has no package coordinates upstream.
	cache.results["osv"] = nil
	ingester.results["osv"] = map[string]uuid.UUID{}

	service := New(store, cache, ingester, &mockBus{}, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
	if _, err := service.RunScan(context.Background(), snapshotID, []string{"osv"}, "user"); err != nil {
		t.Fatalf("RunScan returned error: %v", err)
	}
	if len(store.vulnerabilities) != 1 {
		t.Fatalf("expected one vulnerability from the authored range, got %d", len(store.vulnerabilities))
	}
	finding := store.vulnerabilities[0]
	if finding.ScannerName != "triage" {
		t.Errorf("scanner_name = %q, want %q", finding.ScannerName, "triage")
	}
	if finding.PrimaryIdentifierValue != "CVE-2026-53434" {
		t.Errorf("identifier = %q, want the CVE", finding.PrimaryIdentifierValue)
	}
	if !finding.AffectedRangeID.Valid || finding.AffectedRangeID.UUID != rangeID {
		t.Errorf("affected range = %#v, want %s", finding.AffectedRangeID, rangeID)
	}
	// The finding must count as fresh, or the same pass's stale sweep would
	// resolve it moments after creating it.
	if got := freshCountForType(store.markStaleCalls, "dependency"); got != 1 {
		t.Errorf("fresh dependency IDs = %d, want 1", got)
	}
}

// A withdrawn advisory's authored ranges stay in the store until the review
// pass retires them; matching must not resurrect the finding meanwhile.
func TestRunScanSkipsWithdrawnTriageAuthoredAdvisories(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	ingester := newMockIngester()
	advisoryID := uuid.New()
	snapshotID := uuid.New()

	store.components = []dbgen.Component{{
		ID: uuid.New(), Name: "org.apache.tomcat:tomcat-catalina", Version: "11.0.22", Ecosystem: "maven",
	}}
	store.affectedRanges[packageKey("maven", "org.apache.tomcat:tomcat-catalina")] = []dbgen.AffectedRange{{
		ID:           uuid.New(),
		AdvisoryID:   advisoryID,
		Ecosystem:    "maven",
		PackageName:  "org.apache.tomcat:tomcat-catalina",
		Introduced:   "11.0.0-M1",
		LastAffected: "11.0.22",
		Source:       "triage",
	}}
	store.advisories[advisoryID] = dbgen.Advisory{
		ID: advisoryID, CanonicalID: "CVE-2026-53434", Severity: dbgen.SeverityLevelCritical,
		WithdrawnAt: sql.NullTime{Time: time.Now().UTC(), Valid: true},
	}
	cache.results["osv"] = nil
	ingester.results["osv"] = map[string]uuid.UUID{}

	service := New(store, cache, ingester, &mockBus{}, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
	if _, err := service.RunScan(context.Background(), snapshotID, []string{"osv"}, "user"); err != nil {
		t.Fatalf("RunScan returned error: %v", err)
	}
	if len(store.vulnerabilities) != 0 {
		t.Fatalf("expected no findings from a withdrawn advisory, got %d", len(store.vulnerabilities))
	}
}

// A snapshot with an inventory set another snapshot already scanned gets
// that scan's matches copied: no provider query, no range matching, the
// scan complete and marked as reused.
func TestRunScanReusesMatchesOfSameInventorySet(t *testing.T) {
	mock := newMockScannerStore()
	componentID := uuid.New()
	mock.components = []dbgen.Component{{ID: componentID, Purl: "pkg:npm/lodash@4.17.20", Name: "lodash", Version: "4.17.20", Ecosystem: "npm"}}
	priorScan := uuid.New()
	mock.reusable = &store.ReusableScan{ScanID: priorScan, SnapshotID: uuid.New()}
	mock.copied = []store.CopiedVulnerability{{ID: uuid.New(), Type: "dependency", Identifier: "GHSA-1", Severity: "high", ComponentName: "lodash", ComponentVersion: "4.17.20"}}
	cache := newMockCache()
	ingester := newMockIngester()
	bus := &mockBus{}
	service := New(mock, cache, ingester, bus, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())

	if _, err := service.RunScan(context.Background(), uuid.New(), []string{"osv"}, "system"); err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	if mock.copyCalls != 1 || len(mock.reusedFrom) != 1 || mock.reusedFrom[0] != priorScan {
		t.Fatalf("copy calls %d, reused from %v", mock.copyCalls, mock.reusedFrom)
	}
	if len(cache.queryHistory) != 0 {
		t.Errorf("a reused scan must not query providers: %d queries", len(cache.queryHistory))
	}
	if len(mock.vulnerabilities) != 0 {
		t.Errorf("a reused scan must not match ranges: %d vulnerabilities created", len(mock.vulnerabilities))
	}
	if got := freshCountForType(mock.markStaleCalls, "dependency"); got != 1 {
		t.Errorf("copied matches must count as fresh: %d", got)
	}
	if provider, ok := mock.providerStatuses["osv"]; !ok || provider.Status != "complete" {
		t.Errorf("provider record %+v", provider)
	}
	last := mock.scanStatuses[len(mock.scanStatuses)-1]
	if last.Status != "complete" {
		t.Errorf("scan status %s", last.Status)
	}

	// A rescan a person asked for, and a snapshot with nothing to scan,
	// never reuse.
	mock = newMockScannerStore()
	mock.components = []dbgen.Component{{ID: componentID, Purl: "pkg:npm/lodash@4.17.20", Name: "lodash", Version: "4.17.20", Ecosystem: "npm"}}
	mock.reusable = &store.ReusableScan{ScanID: priorScan, SnapshotID: uuid.New()}
	service = New(mock, newMockCache(), newMockIngester(), &mockBus{}, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv"}}, zerolog.Nop())
	if _, err := service.RunScan(context.Background(), uuid.New(), []string{"osv"}, "manual"); err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	if mock.reuseLookups != 0 || mock.copyCalls != 0 {
		t.Errorf("manual rescan looked for reuse: lookups %d copies %d", mock.reuseLookups, mock.copyCalls)
	}
}

func TestRunScanPassesSourceReposToProviders(t *testing.T) {
	store := newMockScannerStore()
	cache := newMockCache()
	// Only the 8.x purl has a signals row; the repository still reaches the
	// package's first query, which is the one the advisory cache keeps.
	store.components = []dbgen.Component{
		{ID: uuid.New(), Name: "undici", Version: "7.30.1", Ecosystem: "npm", Purl: "pkg:npm/undici@7.30.1"},
		{ID: uuid.New(), Name: "undici", Version: "8.12.3", Ecosystem: "npm", Purl: "pkg:npm/undici@8.12.3"},
		{ID: uuid.New(), Name: "leftpad", Version: "1.0.0", Ecosystem: "npm", Purl: "pkg:npm/leftpad@1.0.0"},
	}
	store.sourceRepos = map[string]string{"pkg:npm/undici@8.12.3": "https://github.com/nodejs/undici"}

	service := New(store, cache, newMockIngester(), &mockBus{}, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv", sourceRepos: true}}, zerolog.Nop())
	if _, err := service.RunScan(context.Background(), uuid.New(), []string{"osv"}, "user"); err != nil {
		t.Fatalf("RunScan returned error: %v", err)
	}
	got := map[string]string{}
	for _, q := range cache.queryHistory["osv"] {
		got[q.Name+"@"+q.Version] = q.SourceRepo
	}
	want := map[string]string{
		"undici@7.30.1": "https://github.com/nodejs/undici",
		"undici@8.12.3": "https://github.com/nodejs/undici",
		"leftpad@1.0.0": "",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("source repos by query = %v, want %v", got, want)
	}
}

func TestRunScanSourceRepoFailurePreservesFindings(t *testing.T) {
	store := newMockScannerStore()
	store.components = []dbgen.Component{{ID: uuid.New(), Name: "undici", Ecosystem: "npm", Purl: "pkg:npm/undici@7.30.1"}}
	store.sourceReposErr = errors.New("database lookup failed")
	cache := newMockCache()
	service := New(store, cache, newMockIngester(), &mockBus{}, map[string]provider.AdvisoryProvider{"osv": mockProvider{name: "osv", sourceRepos: true}}, zerolog.Nop())
	_, err := service.RunScan(context.Background(), uuid.New(), []string{"osv"}, "user")
	if !errors.Is(err, store.sourceReposErr) {
		t.Fatalf("RunScan error = %v, want source repository failure", err)
	}
	if len(cache.queryHistory) != 0 || len(store.markStaleCalls) != 0 {
		t.Fatal("failed repository lookup must not query or mark existing findings stale")
	}
	if status := store.scanStatuses[len(store.scanStatuses)-1].Status; status != "failed" {
		t.Fatalf("scan status = %s, want failed", status)
	}
}

func TestMergeResultRangesUnionsRangesOfTheSameRecord(t *testing.T) {
	exact := func(name, v string) advisory.AffectedRange {
		return advisory.AffectedRange{Ecosystem: "npm", PackageName: name, Introduced: v, LastAffected: v}
	}
	merged := mergeResultRanges([]provider.AdvisoryResult{
		{ProviderName: "osv", ProviderID: "CVE-1", AffectedRanges: []advisory.AffectedRange{exact("a", "1.0.0")}},
		{ProviderName: "osv", ProviderID: "GHSA-2", AffectedRanges: []advisory.AffectedRange{exact("c", "3.0.0")}},
		{ProviderName: "osv", ProviderID: "CVE-1", AffectedRanges: []advisory.AffectedRange{exact("a", "1.0.0"), exact("b", "2.0.0")}},
	})
	if len(merged) != 2 || merged[0].ProviderID != "CVE-1" || merged[1].ProviderID != "GHSA-2" {
		t.Fatalf("merged = %+v, want CVE-1 then GHSA-2", merged)
	}
	if want := []advisory.AffectedRange{exact("a", "1.0.0"), exact("b", "2.0.0")}; !reflect.DeepEqual(merged[0].AffectedRanges, want) {
		t.Fatalf("CVE-1 ranges = %+v, want %+v", merged[0].AffectedRanges, want)
	}
}

func TestMatchPurlsOnlySuggestsApplicableFixes(t *testing.T) {
	store := newMockScannerStore()
	id := uuid.New()
	store.advisories[id] = dbgen.Advisory{ID: id, CanonicalID: "DSA-test"}
	store.affectedRanges[packageKey("deb", "openssl")] = []dbgen.AffectedRange{
		{AdvisoryID: id, Release: "12", Fixed: "2.0"},
		{AdvisoryID: id, Release: "13", Fixed: "4.0"},
		{AdvisoryID: id, Release: "12", Fixed: "3.1"},
	}
	s := New(store, newMockCache(), newMockIngester(), &mockBus{}, nil, zerolog.Nop())
	rows, err := s.MatchPurls(t.Context(), []string{"pkg:deb/debian/openssl@3.0?distro=debian-12", "pkg:generic/tool@1.0"})
	if err != nil || len(rows) != 2 || rows[1].Supported || len(rows[0].Advisories) != 1 || strings.Join(rows[0].Advisories[0].FixedVersions, ",") != "3.1" {
		t.Fatalf("matches %+v, error %v", rows, err)
	}
}

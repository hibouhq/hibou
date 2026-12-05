package scanner

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/advisory"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/cache"
	"github.com/hibouhq/hibou/internal/distro"
	"github.com/hibouhq/hibou/internal/events"
	"github.com/hibouhq/hibou/internal/provider"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
	"github.com/hibouhq/hibou/internal/versioncmp"
)

type queryStore interface {
	ListComponentsBySnapshot(ctx context.Context, snapshotID uuid.UUID) ([]dbgen.Component, error)
	CreateScan(ctx context.Context, arg dbgen.CreateScanParams) (dbgen.Scan, error)
	UpdateScanStatus(ctx context.Context, arg dbgen.UpdateScanStatusParams) (dbgen.Scan, error)
	CreateScanProvider(ctx context.Context, arg dbgen.CreateScanProviderParams) (dbgen.ScanProvider, error)
	UpdateScanProvider(ctx context.Context, arg dbgen.UpdateScanProviderParams) (dbgen.ScanProvider, error)
	ListAffectedRangesByPackage(ctx context.Context, arg dbgen.ListAffectedRangesByPackageParams) ([]dbgen.AffectedRange, error)
	GetAdvisoryByID(ctx context.Context, id uuid.UUID) (dbgen.Advisory, error)
	ListAdvisoryRatings(ctx context.Context, advisoryIDs []uuid.UUID) ([]dbgen.ListAdvisoryRatingsRow, error)
	CreateVulnerability(ctx context.Context, params dbgen.CreateVulnerabilityParams) (*store.Vulnerability, error)
	MarkStaleVulnerabilities(ctx context.Context, snapshotID uuid.UUID, vulnType string, freshIDs []uuid.UUID) ([]string, error)
	GetSnapshotByID(ctx context.Context, id uuid.UUID) (*store.Snapshot, error)
	GetRefByID(ctx context.Context, id uuid.UUID) (*store.Ref, error)
	GetRepositoryByID(ctx context.Context, id uuid.UUID) (*store.Repository, error)
	ClearFindingsNotified(ctx context.Context, eventType string, repoID uuid.UUID, identifiers []string) error
	GetSnapshotCodeRefs(ctx context.Context, snapshotID uuid.UUID) (*store.SnapshotCodeRefs, error)
	ApplyReachabilityFromCodeRefs(ctx context.Context, snapshotID uuid.UUID, refs store.SnapshotCodeRefs) (int64, int64, error)
	CreateAuditLog(ctx context.Context, arg dbgen.CreateAuditLogParams) (dbgen.AuditLog, error)
	// Scan reuse (ADR-045, Database section): matching once per inventory set.
	// Source repositories known from deps.dev, keyed by purl; lets providers
	// match advisories filed against a repository.
	ListPackageSourceRepos(ctx context.Context, purls []string) (map[string]string, error)
	FindReusableScan(ctx context.Context, snapshotID uuid.UUID, providers []string, notBefore time.Time) (*store.ReusableScan, error)
	CopyMatchedVulnerabilities(ctx context.Context, fromSnapshotID, toSnapshotID uuid.UUID) ([]store.CopiedVulnerability, error)
	MarkScanReused(ctx context.Context, scanID, fromScanID uuid.UUID) error
}

// scanReuseMaxAge bounds how old a reused scan may be. Advisory data
// changes are checked exactly (the reused scan must postdate the last
// advisory or range change); the bound covers what that check cannot see,
// such as a provider's online answer at scan time.
const scanReuseMaxAge = 24 * time.Hour

type cacheClient interface {
	QueryWithCache(ctx context.Context, prov provider.AdvisoryProvider, queries []provider.PackageQuery) ([]provider.AdvisoryResult, error)
	InvalidateByPackage(ctx context.Context, ecosystem, packageName string) error
}

type cacheStatsClient interface {
	QueryWithCacheStats(ctx context.Context, prov provider.AdvisoryProvider, queries []provider.PackageQuery) ([]provider.AdvisoryResult, cache.QueryStats, error)
}

type advisoryIngester interface {
	Ingest(ctx context.Context, providerName string, results []advisory.IngestResult) (map[string]uuid.UUID, error)
}

type eventPublisher interface {
	Publish(ctx context.Context, evt events.Event)
}

type Service struct {
	queries   queryStore
	cache     cacheClient
	ingester  advisoryIngester
	bus       eventPublisher
	providers map[string]provider.AdvisoryProvider
	log       zerolog.Logger
}

const providerNotConfiguredMessage = "provider not configured"

var ErrScanInProgress = errors.New("a scan of this snapshot is already queued or running")

func New(queries queryStore, cache cacheClient, ingester advisoryIngester, bus eventPublisher, providers map[string]provider.AdvisoryProvider, log zerolog.Logger) *Service {
	if providers == nil {
		providers = map[string]provider.AdvisoryProvider{}
	}
	return &Service{
		queries:   queries,
		cache:     cache,
		ingester:  ingester,
		bus:       bus,
		providers: providers,
		log:       log.With().Str("component", "scanner.service").Logger(),
	}
}

var (
	_ queryStore       = (*store.Queries)(nil)
	_ cacheClient      = (*cache.Service)(nil)
	_ advisoryIngester = (*advisory.Ingester)(nil)
	_ eventPublisher   = (*events.Bus)(nil)
)

func (s *Service) RunScan(ctx context.Context, snapshotID uuid.UUID, providerNames []string, triggeredBy string) (uuid.UUID, error) {
	return s.runScan(ctx, snapshotID, providerNames, triggeredBy, nil, nil)
}

// RunQueuedScan uses the pending scan persisted before a worker slot is free.
func (s *Service) RunQueuedScan(ctx context.Context, queued dbgen.Scan) (uuid.UUID, error) {
	return s.runScan(ctx, queued.SnapshotID, queued.ProvidersRequested, queued.TriggeredBy, nil, &queued)
}

func (s *Service) runScan(ctx context.Context, snapshotID uuid.UUID, providerNames []string, triggeredBy string, triggeredByUserID *uuid.UUID, queued *dbgen.Scan) (uuid.UUID, error) {
	resolvedProviders := s.resolveProviders(providerNames)
	var scanRecord dbgen.Scan
	var startedAt time.Time
	var err error
	if queued == nil {
		scanRecord, startedAt, err = s.startScan(ctx, snapshotID, resolvedProviders, triggeredBy)
	} else {
		scanRecord, startedAt = *queued, time.Now().UTC()
		_, err = s.queries.UpdateScanStatus(ctx, dbgen.UpdateScanStatusParams{
			ID: scanRecord.ID, Status: "running", StartedAt: sql.NullTime{Time: startedAt, Valid: true},
		})
	}
	if err != nil {
		if scanRecord.ID != uuid.Nil {
			return scanRecord.ID, s.failScan(ctx, scanRecord.ID, snapshotID, err)
		}
		return uuid.Nil, fmt.Errorf("create scan: %w", err)
	}

	components, err := s.queries.ListComponentsBySnapshot(ctx, snapshotID)
	if err != nil {
		return scanRecord.ID, s.failScan(ctx, scanRecord.ID, snapshotID, fmt.Errorf("list components: %w", err))
	}

	// The same inventory, already matched since the last advisory change:
	// copy the matches instead of asking the providers and the ranges again
	// (ADR-045, Database section). Rescans a person asked for run in full.
	if prior := s.reusableScan(ctx, snapshotID, resolvedProviders, triggeredBy, triggeredByUserID, len(components)); prior != nil {
		fresh, created, err := s.reuseScan(ctx, scanRecord.ID, snapshotID, prior, resolvedProviders)
		if err == nil {
			return s.finalizeScan(ctx, scanCompletion{
				scanID:              scanRecord.ID,
				snapshotID:          snapshotID,
				resolvedProviders:   resolvedProviders,
				startedAt:           startedAt,
				providerSucceeded:   len(resolvedProviders),
				freshMatchIDsByType: fresh,
				created:             created,
				triggeredByUserID:   triggeredByUserID,
			})
		}
		s.log.Warn().Err(err).Str("snapshot_id", snapshotID.String()).Str("reused_scan_id", prior.ScanID.String()).Msg("scan reuse failed; matching afresh")
	}

	var sourceRepos map[string]string
	for _, name := range resolvedProviders {
		if p, ok := s.providers[name].(interface{ UsesSourceRepositories() bool }); ok && p.UsesSourceRepositories() {
			sourceRepos, err = s.sourceRepos(ctx, components)
			if err != nil {
				return scanRecord.ID, s.failScan(ctx, scanRecord.ID, snapshotID, err)
			}
			break
		}
	}
	packageQueries := buildPackageQueries(components, sourceRepos)
	freshMatchIDsByType := map[string]map[uuid.UUID]struct{}{
		"dependency": {},
		"malware":    {},
	}

	providerSucceeded := 0
	providerFailed := 0
	var providerFailures []providerFailure
	var initializingFailures []providerFailure
	created := []createdFinding{}
	for _, providerName := range resolvedProviders {
		if ctx.Err() != nil {
			break
		}
		providerResult, err := s.runScanProvider(ctx, scanRecord.ID, snapshotID, providerName, components, packageQueries)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if errors.Is(err, provider.ErrInitializing) {
				initializingFailures = append(initializingFailures, providerFailure{provider: providerName, err: err.Error()})
			} else {
				providerFailed++
				providerFailures = append(providerFailures, providerFailure{provider: providerName, err: err.Error()})
			}
			continue
		}
		mergeFreshMatchIDs(freshMatchIDsByType, providerResult.matchIDsByType)
		created = append(created, providerResult.created...)
		providerSucceeded++
	}
	return s.finalizeScan(ctx, scanCompletion{
		scanID:               scanRecord.ID,
		snapshotID:           snapshotID,
		resolvedProviders:    resolvedProviders,
		startedAt:            startedAt,
		providerSucceeded:    providerSucceeded,
		providerFailed:       providerFailed,
		providerFailures:     providerFailures,
		initializingFailures: initializingFailures,
		freshMatchIDsByType:  freshMatchIDsByType,
		created:              created,
		triggeredByUserID:    triggeredByUserID,
	})
}

func (s *Service) TriggerRescan(ctx context.Context, snapshotID uuid.UUID, providerNames []string, actor audit.Entry) (uuid.UUID, error) {
	queued, err := s.QueueRescan(ctx, snapshotID, providerNames, actor)
	if err != nil {
		return uuid.Nil, err
	}
	return s.RunRescan(ctx, queued, actor)
}

// QueueRescan records the request and its audit entry before background work.
func (s *Service) QueueRescan(ctx context.Context, snapshotID uuid.UUID, providerNames []string, actor audit.Entry) (dbgen.Scan, error) {
	queued, err := createScanRow(ctx, s.queries, dbgen.CreateScanParams{
		SnapshotID: snapshotID, Status: "pending",
		ProvidersRequested: s.resolveProviders(providerNames), TriggeredBy: normalizeTriggeredBy(actor.ActorDisplay),
	})
	if err != nil {
		return dbgen.Scan{}, err
	}
	contextPayload, marshalErr := json.Marshal(map[string]any{
		"snapshot_id": snapshotID.String(),
		"providers":   queued.ProvidersRequested,
	})
	if marshalErr != nil {
		return queued, s.failScan(ctx, queued.ID, snapshotID, fmt.Errorf("marshal audit context: %w", marshalErr))
	}

	if _, err := s.queries.CreateAuditLog(ctx, dbgen.CreateAuditLogParams{
		ActorID:      toNullUUID(actor.ActorID),
		ActorType:    actor.ActorType,
		ActorDisplay: actor.ActorDisplay,
		Action:       audit.ActionScanTrigger,
		ResourceType: "scan",
		ResourceID:   queued.ID.String(),
		OrgID:        toNullUUID(actor.OrgID),
		Context:      contextPayload,
		IpAddress:    actor.IPAddress,
		UserAgent:    actor.UserAgent,
	}); err != nil {
		return queued, s.failScan(ctx, queued.ID, snapshotID, fmt.Errorf("create audit log: %w", err))
	}
	return queued, nil
}

func (s *Service) RunRescan(ctx context.Context, queued dbgen.Scan, actor audit.Entry) (uuid.UUID, error) {
	components, err := s.queries.ListComponentsBySnapshot(ctx, queued.SnapshotID)
	if err != nil {
		return queued.ID, s.failScan(ctx, queued.ID, queued.SnapshotID, fmt.Errorf("list components for rescan: %w", err))
	}
	for _, pkg := range buildPackageQueries(components, nil) {
		if err := s.cache.InvalidateByPackage(ctx, pkg.Ecosystem, pkg.Name); err != nil {
			return queued.ID, s.failScan(ctx, queued.ID, queued.SnapshotID, fmt.Errorf("invalidate cache for %s/%s: %w", pkg.Ecosystem, pkg.Name, err))
		}
	}
	var triggeredByUserID *uuid.UUID
	if actor.ActorType == audit.ActorUser {
		triggeredByUserID = actor.ActorID
	}
	return s.runScan(ctx, queued.SnapshotID, queued.ProvidersRequested, queued.TriggeredBy, triggeredByUserID, &queued)
}

func (s *Service) matchComponents(ctx context.Context, snapshotID uuid.UUID, providerName string, components []dbgen.Component, advisoryMap map[string]uuid.UUID) (map[string][]uuid.UUID, []createdFinding, error) {
	// An empty advisoryMap must not short-circuit: locally authored ranges
	// (ADR-028) exist precisely because no provider returns their advisory, so
	// they are matched from the stored ranges even on a pass that fetched
	// nothing.
	if len(components) == 0 {
		return nil, nil, nil
	}

	state := newComponentMatchState(advisoryMap)
	freshMatchIDs := map[string][]uuid.UUID{"dependency": {}, "malware": {}}
	created := []createdFinding{}
	for _, component := range components {
		if err := s.matchComponentRanges(ctx, snapshotID, providerName, component, state, freshMatchIDs, &created); err != nil {
			return nil, nil, err
		}
	}

	return freshMatchIDs, created, nil
}

type scanProviderResult struct {
	matchIDsByType map[string][]uuid.UUID
	created        []createdFinding
}

// createdFinding is the summary of one vulnerability row this scan inserted,
// batched into a single VulnerabilitiesFound event at scan completion — one
// notification per scan, never one per CVE.
type createdFinding struct {
	Identifier string
	Severity   string
	Component  string
	IsMalware  bool
}

type providerFailure struct {
	provider string
	err      string
}

type scanCompletion struct {
	scanID               uuid.UUID
	snapshotID           uuid.UUID
	resolvedProviders    []string
	startedAt            time.Time
	providerSucceeded    int
	providerFailed       int
	providerFailures     []providerFailure
	initializingFailures []providerFailure
	freshMatchIDsByType  map[string]map[uuid.UUID]struct{}
	created              []createdFinding
	triggeredByUserID    *uuid.UUID
}

type componentMatchState struct {
	advisorySet   map[uuid.UUID]struct{}
	rangeCache    map[string][]dbgen.AffectedRange
	advisoryCache map[uuid.UUID]dbgen.Advisory
	ratingsCache  map[uuid.UUID][]advisory.Rating
}

func (s *Service) startScan(ctx context.Context, snapshotID uuid.UUID, resolvedProviders []string, triggeredBy string) (dbgen.Scan, time.Time, error) {
	scanRecord, err := createScanRow(ctx, s.queries, dbgen.CreateScanParams{
		SnapshotID:         snapshotID,
		Status:             "pending",
		ProvidersRequested: resolvedProviders,
		TriggeredBy:        normalizeTriggeredBy(triggeredBy),
	})
	if err != nil {
		return dbgen.Scan{}, time.Time{}, err
	}
	startedAt := time.Now().UTC()
	if _, err := s.queries.UpdateScanStatus(ctx, dbgen.UpdateScanStatusParams{
		ID:        scanRecord.ID,
		Status:    "running",
		StartedAt: sql.NullTime{Time: startedAt, Valid: true},
	}); err != nil {
		return scanRecord, time.Time{}, fmt.Errorf("mark scan running: %w", err)
	}
	return scanRecord, startedAt, nil
}

func (s *Service) runScanProvider(ctx context.Context, scanID, snapshotID uuid.UUID, providerName string, components []dbgen.Component, packageQueries []provider.PackageQuery) (*scanProviderResult, error) {
	providerRecord, providerErr := s.queries.CreateScanProvider(ctx, dbgen.CreateScanProviderParams{
		ScanID:   scanID,
		Provider: providerName,
		Status:   "running",
	})
	if providerErr != nil {
		s.log.Error().Err(providerErr).Str("provider", providerName).Msg("create scan provider record")
		return nil, providerErr
	}

	providerStart := time.Now().UTC()
	prov, ok := s.providers[providerName]
	if !ok {
		s.log.Error().Str("provider", providerName).Msg(providerNotConfiguredMessage)
		s.completeProvider(ctx, providerRecord, providerStart, 0, 0, 0, "failed", providerNotConfiguredMessage)
		return nil, errors.New(providerNotConfiguredMessage)
	}

	results, cacheStats, err := s.queryCacheWithStats(ctx, prov, packageQueries)
	if err != nil {
		switch {
		case errors.Is(err, provider.ErrInitializing):
			s.log.Debug().Err(err).Str("provider", providerName).Msg("query advisories skipped: provider initializing")
		case errors.Is(err, context.Canceled):
			s.log.Debug().Err(err).Str("provider", providerName).Msg("query advisories cancelled")
		default:
			s.log.Error().Err(err).Str("provider", providerName).Msg("query advisories")
		}
		s.completeProvider(ctx, providerRecord, providerStart, int32(cacheStats.Hits), int32(cacheStats.Misses), 0, "failed", err.Error()) // #nosec G115 -- query counts are bounded by component batch size.
		return nil, err
	}

	advisoryMap, err := s.ingester.Ingest(ctx, providerName, toIngestResults(mergeResultRanges(results)))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			s.log.Debug().Err(err).Str("provider", providerName).Msg("ingest advisories cancelled")
		} else {
			s.log.Error().Err(err).Str("provider", providerName).Msg("ingest advisories")
		}
		s.completeProvider(ctx, providerRecord, providerStart, int32(cacheStats.Hits), int32(cacheStats.Misses), int32(len(results)), "failed", err.Error()) // #nosec G115 -- provider result counts are bounded by requested packages.
		return nil, err
	}

	providerMatchIDsByType, providerCreated, err := s.matchComponents(ctx, snapshotID, providerName, components, advisoryMap)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			s.log.Debug().Err(err).Str("provider", providerName).Msg("match affected ranges cancelled")
		} else {
			s.log.Error().Err(err).Str("provider", providerName).Msg("match affected ranges")
		}
		s.completeProvider(ctx, providerRecord, providerStart, int32(cacheStats.Hits), int32(cacheStats.Misses), int32(len(advisoryMap)), "failed", err.Error()) // #nosec G115 -- advisory counts are bounded by provider responses.
		return nil, err
	}

	s.completeProvider(ctx, providerRecord, providerStart, int32(cacheStats.Hits), int32(cacheStats.Misses), int32(len(advisoryMap)), "complete", "") // #nosec G115 -- advisory counts are bounded by provider responses.
	return &scanProviderResult{matchIDsByType: providerMatchIDsByType, created: providerCreated}, nil
}

func (s *Service) queryCacheWithStats(ctx context.Context, prov provider.AdvisoryProvider, queries []provider.PackageQuery) ([]provider.AdvisoryResult, cache.QueryStats, error) {
	if statsClient, ok := s.cache.(cacheStatsClient); ok {
		return statsClient.QueryWithCacheStats(ctx, prov, queries)
	}
	results, err := s.cache.QueryWithCache(ctx, prov, queries)
	if err != nil {
		return nil, cache.QueryStats{}, err
	}
	return results, cache.QueryStats{Misses: len(queries)}, nil
}

// reusableScan finds a scan whose matches apply to the snapshot. Only
// automatic scans of a non-empty inventory reuse: a rescan a person
// triggered is a request for a fresh pass.
func (s *Service) reusableScan(ctx context.Context, snapshotID uuid.UUID, providers []string, triggeredBy string, triggeredByUserID *uuid.UUID, components int) *store.ReusableScan {
	if components == 0 || triggeredByUserID != nil || normalizeTriggeredBy(triggeredBy) != audit.ActorSystem {
		return nil
	}
	for _, name := range providers {
		if checked, ok := s.providers[name].(provider.AvailabilityChecker); ok {
			if err := checked.CheckAvailability(ctx); err != nil {
				if errors.Is(err, provider.ErrInitializing) {
					s.log.Debug().Err(err).Str("provider", name).Msg("provider initializing; scan reuse disabled")
				} else {
					s.log.Warn().Err(err).Str("provider", name).Msg("provider unavailable; scan reuse disabled")
				}
				return nil
			}
		}
	}
	prior, err := s.queries.FindReusableScan(ctx, snapshotID, providers, time.Now().Add(-scanReuseMaxAge))
	if err != nil {
		s.log.Warn().Err(err).Str("snapshot_id", snapshotID.String()).Msg("look up reusable scan")
		return nil
	}
	return prior
}

// reuseScan copies the prior scan's matches and records every provider
// as complete without having asked it.
func (s *Service) reuseScan(ctx context.Context, scanID, snapshotID uuid.UUID, prior *store.ReusableScan, providers []string) (map[string]map[uuid.UUID]struct{}, []createdFinding, error) {
	startedAt := time.Now().UTC()
	copied, err := s.queries.CopyMatchedVulnerabilities(ctx, prior.SnapshotID, snapshotID)
	if err != nil {
		return nil, nil, fmt.Errorf("copy matches of scan %s: %w", prior.ScanID, err)
	}
	fresh := map[string]map[uuid.UUID]struct{}{"dependency": {}, "malware": {}}
	created := make([]createdFinding, 0, len(copied))
	for _, match := range copied {
		if _, ok := fresh[match.Type]; !ok {
			fresh[match.Type] = map[uuid.UUID]struct{}{}
		}
		fresh[match.Type][match.ID] = struct{}{}
		finding := createdFinding{Identifier: match.Identifier, Severity: match.Severity, IsMalware: match.Type == "malware", Component: match.ComponentName}
		if finding.Component != "" && match.ComponentVersion != "" {
			finding.Component += "@" + match.ComponentVersion
		}
		created = append(created, finding)
	}
	for _, providerName := range providers {
		providerRecord, err := s.queries.CreateScanProvider(ctx, dbgen.CreateScanProviderParams{ScanID: scanID, Provider: providerName, Status: "running"})
		if err != nil {
			return nil, nil, fmt.Errorf("create scan provider record: %w", err)
		}
		s.completeProvider(ctx, providerRecord, startedAt, 0, 0, int32(len(copied)), "complete", "") // #nosec G115 -- copied match counts are bounded by the prior scan.
	}
	if err := s.queries.MarkScanReused(ctx, scanID, prior.ScanID); err != nil {
		return nil, nil, fmt.Errorf("mark scan reused: %w", err)
	}
	s.log.Info().Str("snapshot_id", snapshotID.String()).Str("reused_scan_id", prior.ScanID.String()).Int("matches", len(copied)).Msg("advisory scan reused: same inventory set")
	return fresh, created, nil
}

func (s *Service) finalizeScan(ctx context.Context, completion scanCompletion) (uuid.UUID, error) {
	if err := ctx.Err(); err != nil {
		return completion.scanID, s.failScan(ctx, completion.scanID, completion.snapshotID, err)
	}
	completedAt := time.Now().UTC()
	finalStatus := "complete"
	errorMessage := ""
	eventType := events.ScanCompleted
	if len(completion.resolvedProviders) == 0 || completion.providerSucceeded == 0 {
		finalStatus = "failed"
		eventType = events.ScanFailed
		failures := make([]providerFailure, 0, len(completion.providerFailures)+len(completion.initializingFailures))
		failures = append(failures, completion.providerFailures...)
		failures = append(failures, completion.initializingFailures...)
		errorMessage = formatProviderFailureSummary("all providers failed", failures)
	} else if completion.providerFailed > 0 {
		finalStatus = "failed"
		eventType = events.ScanFailed
		prefix := fmt.Sprintf("%d of %d providers failed", completion.providerFailed, len(completion.resolvedProviders))
		errorMessage = formatProviderFailureSummary(prefix, completion.providerFailures)
	}

	if completion.providerSucceeded > 0 {
		if completion.providerFailed == 0 {
			if err := s.markStaleMatchedVulnerabilities(ctx, completion.snapshotID, completion.freshMatchIDsByType); err != nil {
				return completion.scanID, s.failScan(ctx, completion.scanID, completion.snapshotID, err)
			}
		}
		// Classify from the stored reference inventory on EVERY pass, not just
		// when findings were created: a newly PUBLISHED advisory matches
		// unchanged code without a push, and an EXISTING advisory can gain
		// vulnerable-symbol data days later (OSV enrichment), which can flip a
		// frozen-ref verdict to reachable — both must resolve without a
		// rebuild. Cheap by design: the classifier reads a narrow
		// dependency-only projection and is safe-monotonic (Go promotes toward
		// reachable but never auto-downgrades; a real downgrade rides a fresh
		// snapshot's CI analysis).
		if refs, err := s.queries.GetSnapshotCodeRefs(ctx, completion.snapshotID); err == nil && refs != nil && !refs.Empty() {
			if _, _, err := s.queries.ApplyReachabilityFromCodeRefs(ctx, completion.snapshotID, *refs); err != nil {
				s.log.Warn().Err(err).Str("snapshot_id", completion.snapshotID.String()).Msg("classify reachability from stored code refs")
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return completion.scanID, s.failScan(ctx, completion.scanID, completion.snapshotID, err)
	}
	ctx, cancel := terminalWriteContext(ctx)
	defer cancel()
	if _, err := s.queries.UpdateScanStatus(ctx, dbgen.UpdateScanStatusParams{
		ID:           completion.scanID,
		Status:       finalStatus,
		ErrorMessage: errorMessage,
		StartedAt:    sql.NullTime{Time: completion.startedAt, Valid: true},
		CompletedAt:  sql.NullTime{Time: completedAt, Valid: true},
	}); err != nil {
		return completion.scanID, fmt.Errorf("update scan status: %w", err)
	}

	// org_id/repo_id/repo_name make the payloads dispatchable to external
	// integrations — the dispatcher drops events it cannot scope to an org.
	enrichment := s.eventEnrichment(ctx, completion.snapshotID)

	scanPayload := map[string]any{
		"scan_id":          completion.scanID.String(),
		"snapshot_id":      completion.snapshotID.String(),
		"providers":        completion.resolvedProviders,
		"providers_failed": completion.providerFailed,
	}
	for key, value := range enrichment {
		scanPayload[key] = value
	}
	if completion.triggeredByUserID != nil {
		scanPayload["triggered_by_user_id"] = completion.triggeredByUserID.String()
	}
	s.publish(ctx, eventType, scanPayload)

	// One batch event per scan for the vulnerabilities it inserted; the
	// notify layer dedups against what the repo was already told about.
	// Malware findings are split onto their own event so they carry critical
	// urgency end to end instead of drowning in the generic batch.
	if completion.providerSucceeded > 0 && len(completion.created) > 0 {
		identifiers := make([]string, 0, len(completion.created))
		findings := make([]map[string]any, 0, len(completion.created))
		malwareIdentifiers := make([]string, 0, 2)
		malwareFindings := make([]map[string]any, 0, 2)
		for _, finding := range completion.created {
			if finding.Identifier == "" {
				continue
			}
			payload := map[string]any{
				"identifier": finding.Identifier,
				"severity":   finding.Severity,
				"component":  finding.Component,
			}
			if finding.IsMalware {
				malwareIdentifiers = append(malwareIdentifiers, finding.Identifier)
				malwareFindings = append(malwareFindings, payload)
				continue
			}
			identifiers = append(identifiers, finding.Identifier)
			findings = append(findings, payload)
		}
		if len(identifiers) > 0 {
			batchPayload := map[string]any{
				"scan_id":     completion.scanID.String(),
				"snapshot_id": completion.snapshotID.String(),
				"identifiers": identifiers,
				"findings":    findings,
			}
			for key, value := range enrichment {
				batchPayload[key] = value
			}
			s.publish(ctx, events.VulnerabilitiesFound, batchPayload)
		}
		if len(malwareIdentifiers) > 0 {
			malwarePayload := map[string]any{
				"scan_id":     completion.scanID.String(),
				"snapshot_id": completion.snapshotID.String(),
				"identifiers": malwareIdentifiers,
				"findings":    malwareFindings,
			}
			for key, value := range enrichment {
				malwarePayload[key] = value
			}
			s.publish(ctx, events.MalwareDetected, malwarePayload)
		}
	}

	if finalStatus == "failed" {
		return completion.scanID, errors.New(errorMessage)
	}
	return completion.scanID, nil
}

func (s *Service) markStaleMatchedVulnerabilities(ctx context.Context, snapshotID uuid.UUID, freshMatchIDsByType map[string]map[uuid.UUID]struct{}) error {
	resolved := []string{}
	for vulnType, ids := range freshMatchIDsByType {
		identifiers, err := s.queries.MarkStaleVulnerabilities(ctx, snapshotID, vulnType, uniqueMatchIDs(ids))
		if err != nil {
			return fmt.Errorf("mark stale %s vulnerabilities: %w", vulnType, err)
		}
		resolved = append(resolved, identifiers...)
	}
	if len(resolved) == 0 {
		return nil
	}
	// Forget resolved findings on the notification ledger so a regression
	// re-notifies. Best-effort: a ledger miss must not fail the scan.
	snapshot, err := s.queries.GetSnapshotByID(ctx, snapshotID)
	if err != nil || snapshot == nil {
		return nil
	}
	ref, err := s.queries.GetRefByID(ctx, snapshot.RefID)
	if err != nil || ref == nil {
		return nil
	}
	for _, eventType := range []events.Type{events.VulnerabilitiesFound, events.MalwareDetected} {
		if err := s.queries.ClearFindingsNotified(ctx, string(eventType), ref.RepoID, resolved); err != nil {
			s.log.Warn().Err(err).Str("snapshot_id", snapshotID.String()).Str("event_type", string(eventType)).Msg("clear notification dedup for resolved findings")
		}
	}
	return nil
}

func mergeFreshMatchIDs(dst map[string]map[uuid.UUID]struct{}, src map[string][]uuid.UUID) {
	for vulnType, ids := range src {
		bucket := dst[vulnType]
		if bucket == nil {
			bucket = make(map[uuid.UUID]struct{})
			dst[vulnType] = bucket
		}
		for _, matchID := range ids {
			bucket[matchID] = struct{}{}
		}
	}
}

func newComponentMatchState(advisoryMap map[string]uuid.UUID) *componentMatchState {
	advisorySet := make(map[uuid.UUID]struct{}, len(advisoryMap))
	for _, advisoryID := range advisoryMap {
		advisorySet[advisoryID] = struct{}{}
	}
	return &componentMatchState{
		advisorySet:   advisorySet,
		rangeCache:    make(map[string][]dbgen.AffectedRange),
		advisoryCache: make(map[uuid.UUID]dbgen.Advisory, len(advisorySet)),
		ratingsCache:  make(map[uuid.UUID][]advisory.Rating, len(advisorySet)),
	}
}

// staleRangeAttempts bounds how often one component is matched again after
// its ranges changed under the scan.
const staleRangeAttempts = 3

// matchComponentRanges matches one component and adds what it found to
// freshMatchIDs and created. The ranges of a package are loaded once per pass
// and referenced by id when a finding is written, while an ingest elsewhere
// (another scan, a feed sync) may replace them in between. The finding then
// names a range that no longer exists; the component is matched again from
// the ranges as they are now. The failed attempt's results are dropped, and
// the findings it already wrote are upserted again.
func (s *Service) matchComponentRanges(ctx context.Context, snapshotID uuid.UUID, providerName string, component dbgen.Component, state *componentMatchState, freshMatchIDs map[string][]uuid.UUID, created *[]createdFinding) error {
	for attempt := 1; ; attempt++ {
		matchIDs, found, err := s.matchComponentRangesOnce(ctx, snapshotID, providerName, component, state)
		if err == nil {
			for vulnType, ids := range matchIDs {
				freshMatchIDs[vulnType] = append(freshMatchIDs[vulnType], ids...)
			}
			*created = append(*created, found...)
			return nil
		}
		if !isStaleRangeViolation(err) || attempt == staleRangeAttempts {
			return err
		}
		s.log.Info().
			Str("ecosystem", component.Ecosystem).
			Str("component", component.Name).
			Int("attempt", attempt).
			Msg("affected ranges changed during the scan, matching the component again")
		delete(state.rangeCache, packageKey(component.Ecosystem, component.Name))
	}
}

func (s *Service) matchComponentRangesOnce(ctx context.Context, snapshotID uuid.UUID, providerName string, component dbgen.Component, state *componentMatchState) (map[string][]uuid.UUID, []createdFinding, error) {
	ranges, err := s.loadAffectedRangesForComponent(ctx, component, state)
	if err != nil {
		return nil, nil, err
	}
	matchIDs := map[string][]uuid.UUID{}
	found := []createdFinding{}
	for _, affectedRange := range ranges {
		if _, fromThisPass := state.advisorySet[affectedRange.AdvisoryID]; !fromThisPass {
			// Ranges authored here (ADR-028 §7) have no provider echo — no
			// upstream database carries their coordinates, which is why they
			// were authored at all — so they are eligible on every pass.
			if !triageAuthored(affectedRange.Source) {
				continue
			}
		}
		if !s.componentMatchesAffectedRange(component, affectedRange) {
			continue
		}
		record, err := s.loadMatchedAdvisory(ctx, affectedRange.AdvisoryID, state)
		if err != nil {
			return nil, nil, err
		}
		if record.WithdrawnAt.Valid {
			continue
		}
		vulnerability, vulnType, err := s.createMatchedVulnerability(ctx, snapshotID, providerName, component, affectedRange, state)
		if err != nil {
			if isUniqueViolation(err) {
				continue
			}
			return nil, nil, fmt.Errorf("create vulnerability for component %s advisory %s: %w", component.ID, affectedRange.AdvisoryID, err)
		}
		matchIDs[vulnType] = append(matchIDs[vulnType], vulnerability.ID)
		found = append(found, summarizeCreatedFinding(vulnerability))
	}
	return matchIDs, found, nil
}

func (s *Service) loadAffectedRangesForComponent(ctx context.Context, component dbgen.Component, state *componentMatchState) ([]dbgen.AffectedRange, error) {
	cacheKey := packageKey(component.Ecosystem, component.Name)
	if ranges, ok := state.rangeCache[cacheKey]; ok {
		return ranges, nil
	}
	loaded, err := s.queries.ListAffectedRangesByPackage(ctx, dbgen.ListAffectedRangesByPackageParams{
		Ecosystem:   component.Ecosystem,
		PackageName: component.Name,
	})
	if err != nil {
		return nil, fmt.Errorf("list affected ranges for %s/%s: %w", component.Ecosystem, component.Name, err)
	}
	state.rangeCache[cacheKey] = loaded
	return loaded, nil
}

func (s *Service) componentMatchesAffectedRange(component dbgen.Component, affectedRange dbgen.AffectedRange) bool {
	// An unresolved range (ADR-045 §2.2) has no version to compare: it is
	// listed, never matched.
	if strings.TrimSpace(component.Version) == "" {
		return false
	}
	if !distroRangeApplies(component, affectedRange) {
		return false
	}
	if affectedRange.Source == "trivy" && affectedRange.Fixed == "" && affectedRange.Introduced == affectedRange.LastAffected {
		cmp, ok := versioncmp.Get(component.Ecosystem)
		if !ok || !cmp.Valid(affectedRange.Introduced) {
			// Unknown ordering must not turn an exact Trivy observation into
			// matches for other unparseable versions.
			return strings.TrimSpace(component.Version) == affectedRange.Introduced
		}
	}
	affected, err := versioncmp.InRange(component.Ecosystem, component.Version, affectedRange.Introduced, affectedRange.Fixed, affectedRange.LastAffected)
	if err != nil {
		s.log.Warn().
			Err(err).
			Str("ecosystem", component.Ecosystem).
			Str("component", component.Name).
			Msg("skip version match")
		return false
	}
	return affected
}

func (s *Service) createMatchedVulnerability(ctx context.Context, snapshotID uuid.UUID, providerName string, component dbgen.Component, affectedRange dbgen.AffectedRange, state *componentMatchState) (*store.Vulnerability, string, error) {
	advisoryRecord, err := s.loadMatchedAdvisory(ctx, affectedRange.AdvisoryID, state)
	if err != nil {
		return nil, "", err
	}
	ratings, err := s.loadMatchedRatings(ctx, affectedRange.AdvisoryID, state)
	if err != nil {
		return nil, "", err
	}
	// The finding's own choice (ADR-038 §2): for an OS package, its distro's
	// rating; otherwise the advisory's headline.
	choice := advisory.FindingRating(ratings, advisoryRecord.IsMalware, component.Ecosystem, component.Purl)
	rating := choice.Rating
	if rating == nil {
		rating = &advisory.Rating{}
	}
	vulnType := matchedVulnerabilityType(advisoryRecord)
	vulnerability, err := s.queries.CreateVulnerability(ctx, dbgen.CreateVulnerabilityParams{
		Type:                   vulnType,
		SnapshotID:             snapshotID,
		Title:                  firstNonEmpty(strings.TrimSpace(advisoryRecord.Title), strings.TrimSpace(advisoryRecord.CanonicalID)),
		Description:            strings.TrimSpace(advisoryRecord.Description),
		PrimaryIdentifierKind:  "advisory",
		PrimaryIdentifierValue: strings.TrimSpace(advisoryRecord.CanonicalID),
		OriginalSeverity:       dbgen.SeverityLevel(choice.Severity),
		Severity:               dbgen.SeverityLevel(choice.Severity),
		CvssScore:              advisory.NullScore(rating.Score),
		CvssVersion:            advisory.NullCVSSVersion(rating.Version),
		CvssVector:             rating.Vector,
		RatedBy:                rating.Rater,
		Status:                 "detected",
		// Attribute the finding to whatever produced the RANGE that matched,
		// not to whichever provider's pass happened to notice it. A range a
		// person authored is matched by the same query as an OSV one, so
		// without this a human decision is reported as "osv" — provenance that
		// is not merely vague but wrong.
		ScannerName:      attributionFor(providerName, affectedRange.Source),
		Fingerprint:      dependencyFingerprint(affectedRange.AdvisoryID, component.ID),
		ComponentID:      uuid.NullUUID{UUID: component.ID, Valid: true},
		ComponentName:    sql.NullString{String: component.Name, Valid: strings.TrimSpace(component.Name) != ""},
		ComponentVersion: sql.NullString{String: component.Version, Valid: strings.TrimSpace(component.Version) != ""},
		ComponentPurl:    sql.NullString{String: component.Purl, Valid: strings.TrimSpace(component.Purl) != ""},
		Ecosystem:        sql.NullString{String: component.Ecosystem, Valid: strings.TrimSpace(component.Ecosystem) != ""},
		AdvisoryID:       uuid.NullUUID{UUID: affectedRange.AdvisoryID, Valid: true},
		AffectedRangeID:  uuid.NullUUID{UUID: affectedRange.ID, Valid: true},
	})
	if err != nil {
		return nil, vulnType, err
	}
	return vulnerability, vulnType, nil
}

func (s *Service) loadMatchedAdvisory(ctx context.Context, advisoryID uuid.UUID, state *componentMatchState) (dbgen.Advisory, error) {
	if advisoryRecord, ok := state.advisoryCache[advisoryID]; ok {
		return advisoryRecord, nil
	}
	loaded, err := s.queries.GetAdvisoryByID(ctx, advisoryID)
	if err != nil {
		return dbgen.Advisory{}, fmt.Errorf("load advisory %s: %w", advisoryID, err)
	}
	state.advisoryCache[advisoryID] = loaded
	return loaded, nil
}

func (s *Service) loadMatchedRatings(ctx context.Context, advisoryID uuid.UUID, state *componentMatchState) ([]advisory.Rating, error) {
	if ratings, ok := state.ratingsCache[advisoryID]; ok {
		return ratings, nil
	}
	rows, err := s.queries.ListAdvisoryRatings(ctx, []uuid.UUID{advisoryID})
	if err != nil {
		return nil, fmt.Errorf("load ratings for advisory %s: %w", advisoryID, err)
	}
	ratings := advisory.RatingsFromRows(rows)
	state.ratingsCache[advisoryID] = ratings
	return ratings, nil
}

func matchedVulnerabilityType(advisoryRecord dbgen.Advisory) string {
	if advisoryRecord.IsMalware {
		return "malware"
	}
	return "dependency"
}

// summarizeCreatedFinding keeps the human-facing id (CVE/GHSA/rule) — the
// advisory UUID must never reach a notification body or a search link.
func summarizeCreatedFinding(vulnerability *store.Vulnerability) createdFinding {
	summary := createdFinding{
		Identifier: strings.TrimSpace(vulnerability.PrimaryIdentifierValue),
		Severity:   strings.ToLower(string(vulnerability.Severity)),
		IsMalware:  vulnerability.Type == "malware",
	}
	if vulnerability.ComponentName != nil && strings.TrimSpace(*vulnerability.ComponentName) != "" {
		summary.Component = strings.TrimSpace(*vulnerability.ComponentName)
		if vulnerability.ComponentVersion != nil && strings.TrimSpace(*vulnerability.ComponentVersion) != "" {
			summary.Component += "@" + strings.TrimSpace(*vulnerability.ComponentVersion)
		}
	}
	return summary
}

func scanTerminalStatus(err error) (status, reason string) {
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled", "cancelled: caller went away: " + err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "cancelled", "cancelled: deadline exceeded: " + err.Error()
	default:
		return "failed", err.Error()
	}
}

// Final writes must survive the cancellation they record.
func terminalWriteContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
}

func createScanRow(ctx context.Context, queries queryStore, params dbgen.CreateScanParams) (dbgen.Scan, error) {
	scan, err := queries.CreateScan(ctx, params)
	if errors.Is(err, sql.ErrNoRows) {
		return dbgen.Scan{}, ErrScanInProgress
	}
	return scan, err
}

func (s *Service) failScan(ctx context.Context, scanID, snapshotID uuid.UUID, err error) error {
	completedAt := time.Now().UTC()
	status, reason := scanTerminalStatus(err)
	ctx, cancel := terminalWriteContext(ctx)
	defer cancel()
	if _, updateErr := s.queries.UpdateScanStatus(ctx, dbgen.UpdateScanStatusParams{
		ID:           scanID,
		Status:       status,
		ErrorMessage: reason,
		CompletedAt:  sql.NullTime{Time: completedAt, Valid: true},
	}); updateErr != nil {
		return fmt.Errorf("%w; update scan failure: %w", err, updateErr)
	}
	failPayload := map[string]any{
		"scan_id":     scanID.String(),
		"snapshot_id": snapshotID.String(),
		"error":       err.Error(),
	}
	for key, value := range s.eventEnrichment(ctx, snapshotID) {
		failPayload[key] = value
	}
	s.publish(ctx, events.ScanFailed, failPayload)
	return err
}

func (s *Service) completeProvider(ctx context.Context, providerRecord dbgen.ScanProvider, startedAt time.Time, cacheHits, cacheMisses, advisoriesFound int32, status, errorMessage string) {
	completedAt := time.Now().UTC()
	responseTime := int32(completedAt.Sub(startedAt) / time.Millisecond) // #nosec G115 -- scan provider response times are operationally bounded.
	if err := ctx.Err(); err != nil {
		status, errorMessage = scanTerminalStatus(err)
	}
	ctx, cancel := terminalWriteContext(ctx)
	defer cancel()
	if _, err := s.queries.UpdateScanProvider(ctx, dbgen.UpdateScanProviderParams{
		ID:              providerRecord.ID,
		Status:          status,
		CacheHits:       cacheHits,
		CacheMisses:     cacheMisses,
		AdvisoriesFound: advisoriesFound,
		ResponseTimeMs:  sql.NullInt32{Int32: responseTime, Valid: true},
		DbVersion:       "",
		ErrorMessage:    errorMessage,
		StartedAt:       sql.NullTime{Time: startedAt, Valid: true},
		CompletedAt:     sql.NullTime{Time: completedAt, Valid: true},
	}); err != nil {
		s.log.Error().Err(err).Str("provider", providerRecord.Provider).Msg("update scan provider")
	}
}

func (s *Service) resolveProviders(providerNames []string) []string {
	if len(providerNames) == 0 {
		resolved := make([]string, 0, len(s.providers))
		for name := range s.providers {
			resolved = append(resolved, name)
		}
		sort.Strings(resolved)
		return resolved
	}

	seen := make(map[string]struct{}, len(providerNames))
	resolved := make([]string, 0, len(providerNames))
	for _, name := range providerNames {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		resolved = append(resolved, trimmed)
	}
	return resolved
}

// eventEnrichment resolves the org/repo scope of a snapshot for event
// payloads. Best-effort: an unresolvable snapshot yields an empty map and the
// event still rings the bell (which resolves recipients itself); only external
// dispatch needs org_id.
func (s *Service) eventEnrichment(ctx context.Context, snapshotID uuid.UUID) map[string]any {
	snapshot, err := s.queries.GetSnapshotByID(ctx, snapshotID)
	if err != nil || snapshot == nil {
		return map[string]any{}
	}
	ref, err := s.queries.GetRefByID(ctx, snapshot.RefID)
	if err != nil || ref == nil {
		return map[string]any{}
	}
	repo, err := s.queries.GetRepositoryByID(ctx, ref.RepoID)
	if err != nil || repo == nil {
		return map[string]any{}
	}
	return map[string]any{
		"org_id":    repo.OrgID.String(),
		"repo_id":   repo.ID.String(),
		"repo_name": repo.Name,
	}
}

func (s *Service) publish(ctx context.Context, eventType events.Type, payload any) {
	if s.bus == nil {
		return
	}
	s.bus.Publish(ctx, events.Event{Type: eventType, Payload: payload, Timestamp: time.Now().UTC()})
}

// sourceRepos loads the source repository of each component's package.
func (s *Service) sourceRepos(ctx context.Context, components []dbgen.Component) (map[string]string, error) {
	purls := make([]string, 0, len(components))
	for _, component := range components {
		if component.Purl != "" {
			purls = append(purls, component.Purl)
		}
	}
	if len(purls) == 0 {
		return nil, nil
	}
	byPurl, err := s.queries.ListPackageSourceRepos(ctx, purls)
	if err != nil {
		return nil, fmt.Errorf("load package source repositories: %w", err)
	}
	// The advisory cache keeps one query per package, whichever version comes
	// first, so the repository is resolved per package, not per version.
	byPackage := make(map[string]string, len(byPurl))
	for _, component := range components {
		repo := byPurl[component.Purl]
		if repo == "" {
			continue
		}
		key := packageKey(component.Ecosystem, component.Name)
		if _, ok := byPackage[key]; !ok {
			byPackage[key] = repo
		}
	}
	return byPackage, nil
}

// mergeResultRanges folds results that describe the same provider record
// into one, with the union of their affected ranges. A record's ranges can
// differ between a cached answer and a fresh one (a repository-level record
// lists ranges only for the packages queried with it), and the ingester
// replaces an advisory's ranges on every record it is given: without the
// union, the last one in would erase the others.
func mergeResultRanges(results []provider.AdvisoryResult) []provider.AdvisoryResult {
	if len(results) < 2 {
		return results
	}
	type rangeKey struct{ ecosystem, name, introduced, fixed, lastAffected, release string }
	index := make(map[string]int, len(results))
	seen := make(map[string]map[rangeKey]struct{})
	merged := make([]provider.AdvisoryResult, 0, len(results))
	for _, result := range results {
		if result.ProviderID == "" {
			merged = append(merged, result)
			continue
		}
		id := result.ProviderName + "\x00" + result.ProviderID
		at, dup := index[id]
		if !dup {
			index[id] = len(merged)
			keys := make(map[rangeKey]struct{}, len(result.AffectedRanges))
			for _, r := range result.AffectedRanges {
				keys[rangeKey{r.Ecosystem, r.PackageName, r.Introduced, r.Fixed, r.LastAffected, r.Release}] = struct{}{}
			}
			seen[id] = keys
			result.AffectedRanges = append([]advisory.AffectedRange(nil), result.AffectedRanges...)
			merged = append(merged, result)
			continue
		}
		for _, r := range result.AffectedRanges {
			key := rangeKey{r.Ecosystem, r.PackageName, r.Introduced, r.Fixed, r.LastAffected, r.Release}
			if _, ok := seen[id][key]; ok {
				continue
			}
			seen[id][key] = struct{}{}
			merged[at].AffectedRanges = append(merged[at].AffectedRanges, r)
		}
	}
	return merged
}

func buildPackageQueries(components []dbgen.Component, sourceRepos map[string]string) []provider.PackageQuery {
	seen := make(map[string]struct{}, len(components))
	queries := make([]provider.PackageQuery, 0, len(components))
	for _, component := range components {
		key := component.Ecosystem + "\x00" + component.Name + "\x00" + component.Version
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		// Normalize to "family-version" (family always present, from the purl
		// namespace) so every provider parses the distro identically regardless
		// of whether Trivy emitted the family in the qualifier.
		distroQualifier := ""
		if family, release := distro.FromPurl(component.Purl); family != "" && release != "" {
			distroQualifier = family + "-" + release
		}
		queries = append(queries, provider.PackageQuery{
			Ecosystem:  component.Ecosystem,
			Name:       component.Name,
			Version:    component.Version,
			Distro:     distroQualifier,
			SourceRepo: sourceRepos[packageKey(component.Ecosystem, component.Name)],
		})
	}
	return queries
}

// distroRangeApplies enforces release scoping for OS packages: a distro range
// is only comparable to a component from the same distribution release (Alpine
// 3.18's fix version says nothing about 3.19). Fails closed when either side's
// release is unknown; language ecosystems are unaffected.
func distroRangeApplies(component dbgen.Component, affectedRange dbgen.AffectedRange) bool {
	if !distro.IsDistroEcosystem(component.Ecosystem) {
		return true
	}
	if affectedRange.Release == "" {
		// Trivy-sourced ranges are synthesized against the component's own
		// installed version and carry the release the component was scanned
		// with, so an empty release only appears on data that cannot be scoped —
		// which must not match.
		return false
	}
	_, release := distro.FromPurl(component.Purl)
	return distro.ReleaseKey(component.Ecosystem, release) == affectedRange.Release
}

func packageKey(ecosystem, name string) string {
	return ecosystem + "\x00" + name
}

func normalizeTriggeredBy(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return audit.ActorSystem
	}
	return trimmed
}

func toNullUUID(value *uuid.UUID) uuid.NullUUID {
	if value == nil {
		return uuid.NullUUID{}
	}
	return uuid.NullUUID{UUID: *value, Valid: true}
}

func toIngestResults(results []provider.AdvisoryResult) []advisory.IngestResult {
	converted := make([]advisory.IngestResult, 0, len(results))
	for _, result := range results {
		converted = append(converted, advisory.IngestResult{
			ProviderID:     result.ProviderID,
			Aliases:        append([]string(nil), result.Aliases...),
			Title:          result.Title,
			Description:    result.Description,
			Ratings:        append([]advisory.Rating(nil), result.Ratings...),
			CWEIDs:         append([]string(nil), result.CWEIDs...),
			IsMalware:      result.IsMalware,
			MalwareType:    result.MalwareType,
			AffectedRanges: append([]advisory.AffectedRange(nil), result.AffectedRanges...),
			PublishedAt:    result.PublishedAt,
			WithdrawnAt:    result.WithdrawnAt,
			RawData:        result.RawData,
		})
	}
	return converted
}

func uniqueMatchIDs(values map[uuid.UUID]struct{}) []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(values))
	for id := range values {
		ids = append(ids, id)
	}
	return ids
}

func dependencyFingerprint(advisoryID, componentID uuid.UUID) string {
	sum := sha256.Sum256([]byte(advisoryID.String() + ":" + componentID.String()))
	return hex.EncodeToString(sum[:])
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func isUniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}

// isStaleRangeViolation reports a finding written with the id of a range that
// was deleted after the scan loaded it.
func isStaleRangeViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23503" && pqErr.Constraint == "findings_affected_range_id_fkey"
}

// attributionFor decides which name a finding is reported under.
//
// Ranges authored here carry a "triage" source; everything else carries the
// provider that supplied it. A scan pass matches all of them with one query, so
// the pass's own name is only correct for ranges that pass fetched.
func attributionFor(providerName, rangeSource string) string {
	source := strings.TrimSpace(rangeSource)
	if source == "" {
		return providerName
	}
	// Authored ranges are the case that matters: they must never be reported as
	// having come from an advisory database.
	if triageAuthored(source) {
		return source
	}
	return providerName
}

// triageAuthored reports whether a range's source names a decision a person
// made here rather than an advisory database.
func triageAuthored(source string) bool {
	return source == "triage" || strings.HasPrefix(source, "triage:")
}

const maxScanErrorMessageRunes = 1024

func formatProviderFailureSummary(prefix string, failures []providerFailure) string {
	if len(failures) == 0 {
		return prefix
	}
	parts := make([]string, 0, len(failures))
	for _, f := range failures {
		name := strings.TrimSpace(f.provider)
		msg := stripRedundantProviderWrapper(name, strings.TrimSpace(f.err))
		switch {
		case name == "" && msg == "":
			continue
		case name == "":
			parts = append(parts, msg)
		case msg == "":
			parts = append(parts, name+": failed")
		case strings.HasPrefix(strings.ToLower(msg), strings.ToLower(name)+":"):
			parts = append(parts, msg)
		default:
			parts = append(parts, name+": "+msg)
		}
	}
	if len(parts) == 0 {
		return prefix
	}
	full := prefix + ": " + strings.Join(parts, "; ")
	runes := []rune(full)
	if len(runes) > maxScanErrorMessageRunes {
		return string(runes[:maxScanErrorMessageRunes-1]) + "…"
	}
	return full
}

func stripRedundantProviderWrapper(providerName, msg string) string {
	if providerName == "" || msg == "" {
		return msg
	}
	lowerName := strings.ToLower(providerName)
	for _, wrapper := range []string{
		"cache: provider " + lowerName + " unavailable:",
		"cache: query provider " + lowerName + ":",
	} {
		if strings.HasPrefix(strings.ToLower(msg), wrapper) {
			msg = strings.TrimSpace(msg[len(wrapper):])
		}
	}
	return msg
}

package advisory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/cwe"
	"github.com/hibouhq/hibou/internal/sanitize"
	storepkg "github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

var cveAliasPattern = regexp.MustCompile(`(?i)^CVE-\d{4}-\d+$`)

type IngesterStore interface {
	BeginTx(ctx context.Context) (*sql.Tx, error)
	GetAdvisoryByAlias(ctx context.Context, alias string) (dbgen.Advisory, error)
	UpsertAdvisory(ctx context.Context, arg dbgen.UpsertAdvisoryParams) (dbgen.Advisory, error)
	UpdateAdvisoryCanonicalID(ctx context.Context, arg dbgen.UpdateAdvisoryCanonicalIDParams) error
	UpsertAdvisoryAlias(ctx context.Context, arg dbgen.UpsertAdvisoryAliasParams) error
	UpsertAdvisorySource(ctx context.Context, arg dbgen.UpsertAdvisorySourceParams) (uuid.UUID, error)
	RatingStore
	CreateAffectedRange(ctx context.Context, arg dbgen.CreateAffectedRangeParams) (dbgen.AffectedRange, error)
	ListAffectedRangesByAdvisoryAndSource(ctx context.Context, arg dbgen.ListAffectedRangesByAdvisoryAndSourceParams) ([]dbgen.AffectedRange, error)
	DeleteAffectedRangesByIDs(ctx context.Context, ids []uuid.UUID) error
	AddAdvisoryCWEs(ctx context.Context, advisoryID uuid.UUID, ids []int) error
}

type Ingester struct {
	queries IngesterStore
	withTx  func(tx *sql.Tx) IngesterStore
	log     zerolog.Logger
}

func nonNilSymbols(symbols []string) []string {
	if symbols == nil {
		return []string{}
	}
	return symbols
}

type IngestResult struct {
	ProviderID  string
	Aliases     []string
	Title       string
	Description string
	// Ratings are every rating the provider's record carries (ADR-038 §2).
	Ratings        []Rating
	CWEIDs         []string
	IsMalware      bool
	MalwareType    *string
	AffectedRanges []AffectedRange
	PublishedAt    *time.Time
	WithdrawnAt    *time.Time
	RawData        json.RawMessage
}

func NewIngester(store IngesterStore, log zerolog.Logger) *Ingester {
	ingester := &Ingester{
		queries: store,
		log:     log.With().Str("component", "advisory.ingester").Logger(),
	}
	if txStore, ok := store.(interface {
		WithTx(tx *sql.Tx) *storepkg.Queries
	}); ok {
		ingester.withTx = func(tx *sql.Tx) IngesterStore {
			return txStore.WithTx(tx)
		}
	}
	return ingester
}

func (ing *Ingester) Ingest(ctx context.Context, providerName string, results []IngestResult) (map[string]uuid.UUID, error) {
	advisoryIDs := make(map[string]uuid.UUID, len(results))
	var ingestErrs []error
	for _, result := range results {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		advisoryRecord, err := ing.ingestOne(ctx, providerName, result)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			ing.log.Error().Err(err).Str("provider", providerName).Str("provider_id", result.ProviderID).Msg("ingest advisory failed")
			ingestErrs = append(ingestErrs, err)
			continue
		}
		advisoryIDs[result.ProviderID] = advisoryRecord.ID
	}
	if len(ingestErrs) > 0 && len(advisoryIDs) == 0 {
		return nil, errors.Join(ingestErrs...)
	}
	return advisoryIDs, nil
}

func (ing *Ingester) ingestOne(ctx context.Context, providerName string, result IngestResult) (dbgen.Advisory, error) {
	tx, queries, committed, err := ing.beginIngestTx(ctx, providerName, result)
	if err != nil {
		return dbgen.Advisory{}, err
	}
	defer rollbackAdvisoryTx(tx, &committed)

	canonicalID := preferredCanonicalID(result)
	existing, found, err := ing.findExistingAdvisory(ctx, queries, result)
	if err != nil {
		return dbgen.Advisory{}, err
	}
	canonicalID, existing, err = ing.reconcileCanonicalID(ctx, queries, existing, found, canonicalID)
	if err != nil {
		return dbgen.Advisory{}, err
	}

	base := mergedAdvisoryUpsert(existing, found, canonicalID, result)
	advisoryRecord, err := queries.UpsertAdvisory(ctx, base)
	if err != nil {
		return dbgen.Advisory{}, fmt.Errorf("upsert advisory %s: %w", canonicalID, err)
	}

	if err := ing.syncAdvisorySources(ctx, queries, advisoryRecord.ID, providerName, result); err != nil {
		return dbgen.Advisory{}, err
	}
	finalRecord, err := ing.finalizeAdvisoryRecord(ctx, queries, advisoryRecord, canonicalID, result)
	if err != nil {
		return dbgen.Advisory{}, err
	}
	// Union across providers (ADR-037 §4): one provider omitting a CWE never
	// erases another's; NVD's "no mapping" placeholders are dropped here.
	if err := queries.AddAdvisoryCWEs(ctx, finalRecord.ID, cwe.ParseAll(result.CWEIDs)); err != nil {
		return dbgen.Advisory{}, fmt.Errorf("store cwes for advisory %s: %w", canonicalID, err)
	}

	if tx != nil {
		if err := tx.Commit(); err != nil {
			return dbgen.Advisory{}, fmt.Errorf("commit advisory %s: %w", canonicalID, err)
		}
		committed = true
	}

	ing.log.Debug().
		Str("provider", providerName).
		Str("provider_id", result.ProviderID).
		Str("advisory_id", finalRecord.ID.String()).
		Msg("ingested advisory")

	return finalRecord, nil
}

func (ing *Ingester) beginIngestTx(ctx context.Context, providerName string, result IngestResult) (*sql.Tx, IngesterStore, bool, error) {
	tx, err := ing.queries.BeginTx(ctx)
	if err != nil {
		return nil, nil, false, fmt.Errorf("begin advisory transaction for %s/%s: %w", providerName, result.ProviderID, err)
	}
	queries := ing.queries
	if tx != nil && ing.withTx != nil {
		queries = ing.withTx(tx)
	}
	return tx, queries, false, nil
}

func rollbackAdvisoryTx(tx *sql.Tx, committed *bool) {
	if tx != nil && !*committed {
		_ = tx.Rollback()
	}
}

func (ing *Ingester) reconcileCanonicalID(ctx context.Context, queries IngesterStore, existing dbgen.Advisory, found bool, canonicalID string) (string, dbgen.Advisory, error) {
	if found && shouldPromoteCanonicalID(existing.CanonicalID, canonicalID) {
		if err := queries.UpdateAdvisoryCanonicalID(ctx, dbgen.UpdateAdvisoryCanonicalIDParams{
			AdvisoryID:  existing.ID,
			CanonicalID: canonicalID,
		}); err != nil {
			return "", dbgen.Advisory{}, fmt.Errorf("promote advisory canonical ID %s -> %s: %w", existing.CanonicalID, canonicalID, err)
		}
		existing.CanonicalID = canonicalID
	}
	if found && !shouldPromoteCanonicalID(existing.CanonicalID, canonicalID) {
		canonicalID = existing.CanonicalID
	}
	return canonicalID, existing, nil
}

func (ing *Ingester) syncAdvisorySources(ctx context.Context, queries IngesterStore, advisoryID uuid.UUID, providerName string, result IngestResult) error {
	if err := ing.upsertAdvisoryAliases(ctx, queries, advisoryID, result); err != nil {
		return err
	}
	sourceID, err := queries.UpsertAdvisorySource(ctx, dbgen.UpsertAdvisorySourceParams{
		AdvisoryID:     advisoryID,
		Provider:       providerName,
		ProviderID:     result.ProviderID,
		RawData:        result.RawData,
		FetchedAt:      time.Now().UTC(),
		RatingsVersion: RatingsVersion,
	})
	if err != nil {
		return fmt.Errorf("upsert advisory source %s/%s: %w", providerName, result.ProviderID, err)
	}
	if err := queries.SyncAdvisorySourceRatings(ctx, ratingsParams(sourceID, result.Ratings)); err != nil {
		return fmt.Errorf("store ratings for %s/%s: %w", providerName, result.ProviderID, err)
	}
	if err := ing.replaceAffectedRanges(ctx, queries, advisoryID, providerName, result.AffectedRanges); err != nil {
		return err
	}
	return nil
}

func (ing *Ingester) upsertAdvisoryAliases(ctx context.Context, queries IngesterStore, advisoryID uuid.UUID, result IngestResult) error {
	// hibou's own identifier namespace is closed to providers — see
	// advisory.ReservedPrefix. Letting an external record claim one would join
	// an arbitrary advisory to a name we intend to make authoritative, and the
	// collision would only surface once we started issuing them.
	aliases := rejectReservedAliases(uniqueAliases(result.ProviderID, result.Aliases))
	for _, alias := range aliases {
		if err := queries.UpsertAdvisoryAlias(ctx, dbgen.UpsertAdvisoryAliasParams{AdvisoryID: advisoryID, Alias: alias}); err != nil {
			return fmt.Errorf("upsert advisory alias %s: %w", alias, err)
		}
	}
	return nil
}

// affectedRangeKey is everything stored of a range besides its identity. Two
// rows with the same key are interchangeable.
type affectedRangeKey struct {
	ecosystem, packageName, introduced, fixed, lastAffected, release, symbols string
}

func keyOfAffectedRange(ecosystem, packageName, introduced, fixed, lastAffected, release string, symbols []string) affectedRangeKey {
	return affectedRangeKey{
		ecosystem:    ecosystem,
		packageName:  packageName,
		introduced:   introduced,
		fixed:        fixed,
		lastAffected: lastAffected,
		release:      release,
		symbols:      strings.Join(symbols, "\x00"),
	}
}

// An installed version identifies a group of rows, not their upper bounds.
// Two distributions or packages can report the same version independently.
type rangeStart struct {
	ecosystem, packageName, release, introduced string
}

// replaceAffectedRanges reconciles the part of the source covered by this
// write. A range the provider still returns keeps its row: findings
// reference ranges by id (findings.affected_range_id, ON DELETE SET NULL), and
// a scan running next to this one holds the ids it loaded until it has written
// its findings. Deleting and re-creating unchanged rows unlinked every finding
// on each ingest and failed the concurrent scan on the foreign key.
func (ing *Ingester) replaceAffectedRanges(ctx context.Context, queries IngesterStore, advisoryID uuid.UUID, providerName string, ranges []AffectedRange) error {
	params := dbgen.ListAffectedRangesByAdvisoryAndSourceParams{AdvisoryID: advisoryID, Source: providerName}
	// Trivy stores observations for the installed versions in one snapshot.
	// An omitted version says nothing about rows referenced by other snapshots.
	// Scope this by the persisted source so cached and direct writes agree.
	var covered map[rangeStart]struct{}
	if providerName == "trivy" {
		if len(ranges) == 0 {
			return nil
		}
		covered = make(map[rangeStart]struct{}, len(ranges))
		params.IntroducedVersions = make([]string, 0, len(ranges))
		for _, r := range ranges {
			start := rangeStart{r.Ecosystem, r.PackageName, r.Release, r.Introduced}
			if _, ok := covered[start]; !ok {
				covered[start] = struct{}{}
				params.IntroducedVersions = append(params.IntroducedVersions, r.Introduced)
			}
		}
	}
	stored, err := queries.ListAffectedRangesByAdvisoryAndSource(ctx, params)
	if err != nil {
		return fmt.Errorf("list affected ranges for %s/%s: %w", providerName, advisoryID, err)
	}
	// A provider may return the same range twice, so each key holds a list
	// and every returned range claims one stored row.
	unclaimed := make(map[affectedRangeKey][]uuid.UUID, len(stored))
	for _, row := range stored {
		if covered != nil {
			if _, ok := covered[rangeStart{row.Ecosystem, row.PackageName, row.Release, row.Introduced}]; !ok {
				continue
			}
		}
		key := keyOfAffectedRange(row.Ecosystem, row.PackageName, row.Introduced, row.Fixed, row.LastAffected, row.Release, row.VulnerableSymbols)
		unclaimed[key] = append(unclaimed[key], row.ID)
	}
	missing := make([]AffectedRange, 0, len(ranges))
	for _, affectedRange := range ranges {
		key := keyOfAffectedRange(affectedRange.Ecosystem, affectedRange.PackageName, affectedRange.Introduced, affectedRange.Fixed, affectedRange.LastAffected, affectedRange.Release, affectedRange.VulnerableSymbols)
		if ids := unclaimed[key]; len(ids) > 0 {
			unclaimed[key] = ids[1:]
			continue
		}
		missing = append(missing, affectedRange)
	}

	stale := make([]uuid.UUID, 0)
	for _, ids := range unclaimed {
		stale = append(stale, ids...)
	}
	if len(stale) > 0 {
		if err := queries.DeleteAffectedRangesByIDs(ctx, stale); err != nil {
			return fmt.Errorf("delete affected ranges for %s/%s: %w", providerName, advisoryID, err)
		}
	}
	for _, affectedRange := range missing {
		if _, err := queries.CreateAffectedRange(ctx, dbgen.CreateAffectedRangeParams{
			AdvisoryID:        advisoryID,
			Ecosystem:         affectedRange.Ecosystem,
			PackageName:       affectedRange.PackageName,
			Introduced:        affectedRange.Introduced,
			Fixed:             affectedRange.Fixed,
			LastAffected:      affectedRange.LastAffected,
			Source:            providerName,
			Release:           affectedRange.Release,
			VulnerableSymbols: nonNilSymbols(affectedRange.VulnerableSymbols),
		}); err != nil {
			return fmt.Errorf("create affected range for %s/%s: %w", providerName, advisoryID, err)
		}
	}
	return nil
}

func (ing *Ingester) finalizeAdvisoryRecord(ctx context.Context, queries IngesterStore, advisoryRecord dbgen.Advisory, canonicalID string, result IngestResult) (dbgen.Advisory, error) {
	isMalware := advisoryRecord.IsMalware || result.IsMalware
	malwareType := coalesceMalwareType(advisoryRecord.MalwareType, normalizeMalwareType(result.MalwareType))
	if isMalware != advisoryRecord.IsMalware || malwareType != advisoryRecord.MalwareType {
		if _, err := queries.UpsertAdvisory(ctx, dbgen.UpsertAdvisoryParams{
			CanonicalID: canonicalID,
			Title:       advisoryRecord.Title,
			Description: advisoryRecord.Description,
			IsMalware:   isMalware,
			MalwareType: malwareType,
			PublishedAt: advisoryRecord.PublishedAt,
			WithdrawnAt: advisoryRecord.WithdrawnAt,
		}); err != nil {
			return dbgen.Advisory{}, fmt.Errorf("update canonical advisory %s: %w", canonicalID, err)
		}
	}
	finalRecord, err := Rerate(ctx, queries, advisoryRecord.ID)
	if err != nil {
		return dbgen.Advisory{}, fmt.Errorf("rate advisory %s: %w", canonicalID, err)
	}
	return finalRecord, nil
}

func (ing *Ingester) findExistingAdvisory(ctx context.Context, queries IngesterStore, result IngestResult) (dbgen.Advisory, bool, error) {
	for _, alias := range uniqueAliases(result.ProviderID, result.Aliases) {
		advisoryRecord, err := queries.GetAdvisoryByAlias(ctx, alias)
		if err == nil {
			return advisoryRecord, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return dbgen.Advisory{}, false, fmt.Errorf("lookup advisory by alias %s: %w", alias, err)
		}
	}
	return dbgen.Advisory{}, false, nil
}

func preferredCanonicalID(result IngestResult) string {
	for _, alias := range result.Aliases {
		if cveAliasPattern.MatchString(strings.TrimSpace(alias)) {
			return strings.ToUpper(strings.TrimSpace(alias))
		}
	}
	return strings.TrimSpace(result.ProviderID)
}

func shouldPromoteCanonicalID(existingCanonicalID, nextCanonicalID string) bool {
	return cveAliasPattern.MatchString(strings.TrimSpace(nextCanonicalID)) && !cveAliasPattern.MatchString(strings.TrimSpace(existingCanonicalID))
}

func mergedAdvisoryUpsert(existing dbgen.Advisory, found bool, canonicalID string, result IngestResult) dbgen.UpsertAdvisoryParams {
	// Sanitized at the choke point every provider flows through: upstream
	// databases ship entity-encoded text, sometimes truncated mid-entity
	// (PLAN §6) — stored dirty, it leaks into every UI and export.
	title := sanitize.Text(result.Title)
	if found && existing.Title != "" && (title == "" || strings.EqualFold(title, canonicalID)) {
		title = existing.Title
	}

	description := sanitize.Text(result.Description)
	if description == "" && found {
		description = existing.Description
	}

	malwareType := normalizeMalwareType(result.MalwareType)
	if found {
		malwareType = coalesceMalwareType(existing.MalwareType, malwareType)
	}

	publishedAt := toNullTime(result.PublishedAt)
	if found && !publishedAt.Valid {
		publishedAt = existing.PublishedAt
	}

	withdrawnAt := toNullTime(result.WithdrawnAt)
	if found && !withdrawnAt.Valid {
		withdrawnAt = existing.WithdrawnAt
	}

	isMalware := (found && existing.IsMalware) || result.IsMalware

	return dbgen.UpsertAdvisoryParams{
		CanonicalID: canonicalID,
		Title:       title,
		Description: description,
		IsMalware:   isMalware,
		MalwareType: malwareType,
		PublishedAt: publishedAt,
		WithdrawnAt: withdrawnAt,
	}
}

func fromNullSeverityLevel(severity dbgen.NullSeverityLevel) *Severity {
	if !severity.Valid {
		return nil
	}
	converted := Severity(severity.SeverityLevel)
	return &converted
}

func toNullScore(score *float64) sql.NullString {
	if score == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: strconv.FormatFloat(*score, 'f', -1, 64), Valid: true}
}

func fromNullScore(score sql.NullString) *float64 {
	if !score.Valid {
		return nil
	}
	parsed, err := strconv.ParseFloat(score.String, 64)
	if err != nil {
		return nil
	}
	return &parsed
}

func toNullCVSSVersion(version *CVSSVersion) dbgen.NullCvssVersion {
	if version == nil {
		return dbgen.NullCvssVersion{}
	}
	return dbgen.NullCvssVersion{CvssVersion: dbgen.CvssVersion(*version), Valid: true}
}

func fromNullCVSSVersion(version dbgen.NullCvssVersion) *CVSSVersion {
	if !version.Valid {
		return nil
	}
	converted := CVSSVersion(version.CvssVersion)
	return &converted
}

func toNullTime(ts *time.Time) sql.NullTime {
	if ts == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: ts.UTC(), Valid: true}
}

func normalizeMalwareType(value *string) dbgen.NullMalwareType {
	if value == nil {
		return dbgen.NullMalwareType{}
	}
	normalized := strings.ToLower(strings.TrimSpace(*value))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	normalized = strings.ReplaceAll(normalized, " ", "_")
	malwareType := dbgen.MalwareTypeOther
	switch normalized {
	case string(dbgen.MalwareTypeTyposquat):
		malwareType = dbgen.MalwareTypeTyposquat
	case string(dbgen.MalwareTypeDependencyConfusion):
		malwareType = dbgen.MalwareTypeDependencyConfusion
	case string(dbgen.MalwareTypeBackdoor):
		malwareType = dbgen.MalwareTypeBackdoor
	case string(dbgen.MalwareTypeCryptominer):
		malwareType = dbgen.MalwareTypeCryptominer
	case string(dbgen.MalwareTypeDataExfiltration):
		malwareType = dbgen.MalwareTypeDataExfiltration
	}
	return dbgen.NullMalwareType{MalwareType: malwareType, Valid: true}
}

func coalesceMalwareType(values ...dbgen.NullMalwareType) dbgen.NullMalwareType {
	for _, value := range values {
		if value.Valid {
			return value
		}
	}
	return dbgen.NullMalwareType{}
}

func uniqueAliases(providerID string, aliases []string) []string {
	seen := make(map[string]struct{}, len(aliases)+1)
	ordered := make([]string, 0, len(aliases)+1)
	for _, alias := range append([]string{providerID}, aliases...) {
		trimmed := strings.TrimSpace(alias)
		if trimmed == "" {
			continue
		}
		key := strings.ToUpper(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		ordered = append(ordered, trimmed)
	}
	return ordered
}

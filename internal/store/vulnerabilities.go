package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/filterquery"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type VulnerabilityListOptions struct {
	Types      []string
	Severities []string
	Statuses   []string
	Scanners   []string
	Languages  []string
	FileQuery  string
	Search     string
	// Acceptance filters on the triage decision (ADR-023): "open" (no active
	// acceptance), "accepted" (any), or a reason kind ("risk_accepted",
	// "false_positive"). Empty means no acceptance filter.
	Acceptance string
	// Exploited selects known-exploited catalog membership: "true" keeps
	// matching findings, "false" excludes them, and empty leaves it unfiltered.
	Exploited string
	// RiskOnly keeps findings which count as actual risk: active or
	// disputed-suppressed, and not accepted as false positive.
	RiskOnly bool
	// Shipped selects findings by their component's shipped attribute
	// (ADR-045 §6): "yes", "no", or empty. The caller computes
	// NotShippedComponentIDs for the snapshot; the attribute is a policy
	// over labels, not a column.
	Shipped                string
	NotShippedComponentIDs []uuid.UUID
	// Filter is a parsed filterquery expression (the bar's `q`). Where a path
	// honors it, it is exclusive: the discrete fields above are ignored, the
	// same contract the list endpoints have.
	Filter filterquery.Node
	// Categories restricts rows to the given ADR-072 primary inbox categories.
	Categories []string
	// HideCategoryFacet suppresses computing the category facet (ADR-072 live rollback).
	HideCategoryFacet bool
	Sort              string
	Limit             int
	Offset            int
}

// normalizeShippedFilter keeps yes or no; anything else means unfiltered.
func normalizeShippedFilter(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "yes", "true":
		return "yes"
	case "no", "false":
		return "no"
	}
	return ""
}

// normalizeAcceptanceFilter whitelists the acceptance filter value; anything
// unrecognized is dropped rather than silently matching nothing.
func normalizeAcceptanceFilter(value string) string {
	switch value {
	case "open", "accepted", "risk_accepted", "false_positive", "disputed":
		return value
	}
	return ""
}

// Vulnerability is the unified security issue type.
type Vulnerability struct {
	ID                      uuid.UUID       `json:"id"`
	Type                    string          `json:"type"`
	SnapshotID              uuid.UUID       `json:"snapshot_id"`
	Title                   string          `json:"title"`
	Description             string          `json:"description"`
	PrimaryIdentifierKind   string          `json:"primary_identifier_kind,omitempty"`
	PrimaryIdentifierValue  string          `json:"primary_identifier_value,omitempty"`
	OriginalSeverity        SeverityLevel   `json:"original_severity"`
	Severity                SeverityLevel   `json:"severity"`
	SeverityOverrideReason  *string         `json:"severity_override_reason,omitempty"`
	SeverityOverrideBy      *uuid.UUID      `json:"severity_override_by,omitempty"`
	Status                  string          `json:"status"`
	StateComment            *string         `json:"state_comment,omitempty"`
	DetectedAt              time.Time       `json:"detected_at"`
	ResolvedAt              *time.Time      `json:"resolved_at,omitempty"`
	ResolvedBy              *uuid.UUID      `json:"resolved_by,omitempty"`
	ScannerName             string          `json:"scanner_name,omitempty"`
	ScannerVendor           string          `json:"scanner_vendor,omitempty"`
	ScannerVersion          string          `json:"scanner_version,omitempty"`
	ScannerExternalID       string          `json:"scanner_external_id,omitempty"`
	FilePath                *string         `json:"file_path,omitempty"`
	StartLine               *int32          `json:"start_line,omitempty"`
	EndLine                 *int32          `json:"end_line,omitempty"`
	LocationHash            *string         `json:"location_hash,omitempty"`
	Fingerprint             string          `json:"fingerprint"`
	ComponentID             *uuid.UUID      `json:"component_id,omitempty"`
	ComponentName           *string         `json:"component_name,omitempty"`
	ComponentVersion        *string         `json:"component_version,omitempty"`
	ComponentPurl           *string         `json:"component_purl,omitempty"`
	Ecosystem               *string         `json:"ecosystem,omitempty"`
	AdvisoryID              *uuid.UUID      `json:"advisory_id,omitempty"`
	AffectedRangeID         *uuid.UUID      `json:"affected_range_id,omitempty"`
	Language                *string         `json:"language,omitempty"`
	Confidence              *string         `json:"confidence,omitempty"`
	Solution                *string         `json:"solution,omitempty"`
	HasRemediation          bool            `json:"has_remediation"`
	RemediationLink         *string         `json:"remediation_link,omitempty"`
	Reachability            *string         `json:"reachability,omitempty"`
	DueDate                 *time.Time      `json:"due_date,omitempty"`
	PresentOnDefaultBranch  bool            `json:"present_on_default_branch"`
	ResolvedOnDefaultBranch bool            `json:"resolved_on_default_branch"`
	SecretType              *string         `json:"secret_type,omitempty"`
	SecretHash              *string         `json:"-"` // keyed dedup digest: never serialized
	CommitSHA               *string         `json:"commit_sha,omitempty"`
	AuthorEmail             *string         `json:"author_email,omitempty"`
	Verified                *bool           `json:"verified,omitempty"`
	CreatedBy               *uuid.UUID      `json:"created_by,omitempty"`
	Origin                  string          `json:"origin"`
	OriginAPIKeyID          *uuid.UUID      `json:"origin_api_key_id,omitempty"`
	OriginTokenName         string          `json:"origin_token_name,omitempty"`
	OriginOwnerType         string          `json:"origin_owner_type,omitempty"`
	OriginOwnerID           *uuid.UUID      `json:"origin_owner_id,omitempty"`
	Metadata                json.RawMessage `json:"metadata,omitempty"`
	CreatedAt               time.Time       `json:"created_at"`
	UpdatedAt               time.Time       `json:"updated_at"`
	FirstSeenAt             time.Time       `json:"first_seen_at"`
	LastSeenAt              time.Time       `json:"last_seen_at"`
	// Acceptance is the ADR-023 decision projection, joined server-side in the
	// list queries. Nil = open.
	Acceptance *VulnerabilityAcceptance `json:"acceptance,omitempty"`
	// Dispute is the ADR-026 override projection: someone contested this
	// finding's in-source suppression, so it counts as open despite the
	// scanner's suppressed status. Nil = suppression uncontested.
	Dispute *VulnerabilityDispute `json:"dispute,omitempty"`
	// FixedInPRs lists open pull requests whose latest gate run resolves this
	// fingerprint — it changes the triage decision ("merge #12 instead of
	// accepting"). Attached by the list/detail handlers, never stored.
	FixedInPRs []FixingPullRequest `json:"fixed_in_prs,omitempty"`
	// KEV marks the finding's advisory as listed on a known-exploited catalog
	// (PLAN §3). Enriched per page after the query, like FixedInPRs — never a
	// column.
	KEV bool `json:"kev,omitempty"`
	// Signals are the deps.dev package signals of the affected version
	// (ADR-048 §8), in the shape the components view uses; attached per page
	// by the server for component-backed findings, never a column.
	Signals any `json:"signals,omitempty"`
	// Shipped says whether the affected component reaches clients (ADR-045
	// §6); nil when the finding has no component or the attribute was not
	// computed. Attached per page, never a column.
	Shipped       *bool  `json:"shipped,omitempty"`
	ShippedReason string `json:"shipped_reason,omitempty"`
	// CWEs every source attributes to the finding (ADR-037): rule, advisory,
	// SARIF result taxa, a manual declaration, or the finding type. Attached
	// per page through the finding_cwes view — never a column.
	CWEs []FindingCWE `json:"cwes"`
	// CVSS is the rating the finding uses and RatedBy who gave it (ADR-038
	// §2): for an OS package, its distro's own rating. Copied like severity.
	CVSS    *CVSSScore `json:"cvss,omitempty"`
	RatedBy string     `json:"rated_by,omitempty"`
	// EPSS, RatingsDisagree and Ratings are attached per page (ADR-038 §6).
	// Ratings lists every rater; list rows carry it only when they disagree,
	// the hover behind the list's marker.
	EPSS            *EPSSScore      `json:"epss,omitempty"`
	RatingsDisagree bool            `json:"ratings_disagree,omitempty"`
	Ratings         []FindingRating `json:"ratings,omitempty"`
	// Presence (ADR-034 §3): "reported" when the producer reported the
	// finding in this snapshot; "not_rechecked" / "unconfirmed" when the row
	// was carried forward because nothing re-checked it. Still open either way.
	Presence            string     `json:"presence"`
	PresenceReason      *string    `json:"presence_reason,omitempty"`
	LastSeenSnapshotID  *uuid.UUID `json:"last_seen_snapshot_id,omitempty"`
	LastSeenCommit      *string    `json:"last_seen_commit,omitempty"`
	ConsecutiveAbsences int        `json:"consecutive_absences,omitempty"`
	// ResolutionReason is set on a delta's resolved findings only (not
	// stored): fixed, file_removed, no_longer_reported, producer_changed.
	// Category and CategoryTags are ADR-072 primary inbox classification and
	// secondary author tags attached per page (never columns on vulnerabilities).
	Category     string   `json:"category,omitempty"`
	CategoryTags []string `json:"category_tags,omitempty"`
	// Only the first two are fixes a PR can claim (ADR-034 §6).
	ResolutionReason *string `json:"resolution_reason,omitempty"`
}

// Finding presence values (ADR-034 §3).
const (
	PresenceReported     = "reported"
	PresenceNotRechecked = "not_rechecked"
	PresenceUnconfirmed  = "unconfirmed"
)

// CVSSScore is one CVSS rating as the API shows it.
type CVSSScore struct {
	Score   *float64 `json:"score,omitempty"`
	Version string   `json:"version,omitempty"`
	Vector  string   `json:"vector,omitempty"`
}

// EPSSScore is a finding's exploitation probability: the highest among its
// advisory's CVEs, from the daily mirror.
type EPSSScore struct {
	CVEID      string  `json:"cve_id"`
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date,omitempty"`
}

// FindingRating is one rater's statement about a finding's advisory.
type FindingRating struct {
	Rater    string   `json:"rater"`
	Provider string   `json:"provider"`
	Version  string   `json:"version,omitempty"`
	Vector   string   `json:"vector,omitempty"`
	Score    *float64 `json:"score,omitempty"`
	Label    string   `json:"label,omitempty"`
	Severity string   `json:"severity"`
	// Used marks the rating the finding's severity comes from.
	Used bool `json:"used,omitempty"`
}

// VulnerabilityAcceptance is the accepted decision as projected onto a
// finding row (ADR-023).
type VulnerabilityAcceptance struct {
	ReasonKind       string     `json:"reason_kind"`
	Reason           string     `json:"reason,omitempty"`
	Labels           []string   `json:"labels,omitempty"`
	VEXJustification *string    `json:"vex_justification,omitempty"`
	AcceptedBy       *uuid.UUID `json:"accepted_by,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// VulnerabilityDispute is the dispute as projected onto a finding row
// (ADR-026): just enough for the list badge and its tooltip.
type VulnerabilityDispute struct {
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

// disputeFromNullable assembles the projection from the LEFT JOIN's nullable
// columns; a NULL reason means no dispute row matched (reason is NOT NULL on
// the table, so a present row always carries one).
func disputeFromNullable(reason sql.NullString, createdAt sql.NullTime) *VulnerabilityDispute {
	if !reason.Valid {
		return nil
	}
	dispute := &VulnerabilityDispute{Reason: reason.String}
	if createdAt.Valid {
		dispute.CreatedAt = createdAt.Time
	}
	return dispute
}

// acceptanceFromNullable assembles the projection from the LEFT JOIN's
// nullable columns; reason_kind NULL means no acceptance row matched.
func acceptanceFromNullable(reasonKind dbgen.NullAcceptanceReasonKind, reason sql.NullString, labels []string, justification dbgen.NullVexJustification, acceptedBy uuid.NullUUID, expiresAt, createdAt sql.NullTime) *VulnerabilityAcceptance {
	if !reasonKind.Valid {
		return nil
	}
	acceptance := &VulnerabilityAcceptance{
		ReasonKind: string(reasonKind.AcceptanceReasonKind),
		Reason:     reason.String,
		Labels:     labels,
	}
	if acceptance.Labels == nil {
		acceptance.Labels = []string{}
	}
	if justification.Valid {
		value := string(justification.VexJustification)
		acceptance.VEXJustification = &value
	}
	if acceptedBy.Valid {
		id := acceptedBy.UUID
		acceptance.AcceptedBy = &id
	}
	if expiresAt.Valid {
		expires := expiresAt.Time
		acceptance.ExpiresAt = &expires
	}
	if createdAt.Valid {
		acceptance.CreatedAt = createdAt.Time
	}
	return acceptance
}

func (q *Queries) CreateVulnerability(ctx context.Context, params dbgen.CreateVulnerabilityParams) (*Vulnerability, error) {
	if len(params.Metadata) == 0 {
		params.Metadata = json.RawMessage(`{}`)
	}
	// Ingested tool reports are the overwhelming majority of writes and never
	// carry a principal; anything that does must set it deliberately.
	if params.Origin == "" {
		params.Origin = dbgen.FindingOriginScanner
	}

	// One statement upserts the finding and its row for the snapshot
	// (ADR-049); the row the readers see is the view's.
	findingID, err := q.db.CreateVulnerability(ctx, params)
	if err != nil {
		return nil, err
	}
	row, err := q.db.GetVulnerabilityBySnapshotAndID(ctx, dbgen.GetVulnerabilityBySnapshotAndIDParams{SnapshotID: params.SnapshotID, ID: findingID})
	if err != nil {
		return nil, err
	}
	return vulnerabilityFromRow(row), nil
}

func (q *Queries) GetVulnerabilityByID(ctx context.Context, id uuid.UUID) (*Vulnerability, error) {
	row, err := q.db.GetVulnerabilityByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return vulnerabilityFromRow(row), nil
}

func (q *Queries) ListVulnerabilitiesBySnapshot(ctx context.Context, snapshotID uuid.UUID, opts VulnerabilityListOptions) ([]Vulnerability, int, error) {
	statuses := normalizeStringFilters(opts.Statuses)
	if len(statuses) == 0 {
		statuses = []string{"detected", "resolved", "suppressed"}
	}
	params := dbgen.ListVulnerabilitiesBySnapshotParams{
		SnapshotID: snapshotID,
		Limit:      int32(opts.Limit),  // #nosec G115 -- pagination values are bounded by API parsing.
		Offset:     int32(opts.Offset), // #nosec G115 -- pagination values are bounded by API parsing.
		Statuses:   statuses,
		Types:      normalizeStringFilters(opts.Types),
		Severities: normalizeStringFilters(opts.Severities),
		Scanners:   normalizeStringFilters(opts.Scanners),
		Languages:  normalizeStringFilters(opts.Languages),
		FileQuery:  escapeLikeFragment(opts.FileQuery),
		Search:     escapeLikeFragment(opts.Search),
		Acceptance: normalizeAcceptanceFilter(opts.Acceptance),
		// Known-exploited membership (ADR-032); implies the dependency-shaped
		// finding types, so sast/secret rows drop out while it is on.
		Exploited: normalizeExploitedFilter(opts.Exploited),
		RiskOnly:  opts.RiskOnly,
		Sort:      normalizeVulnerabilitySort(opts.Sort),
		Shipped:   normalizeShippedFilter(opts.Shipped),
		NotShippedComponentIds: func() []uuid.UUID {
			if opts.NotShippedComponentIDs == nil {
				return []uuid.UUID{}
			}
			return opts.NotShippedComponentIDs
		}(),
	}

	rows, err := q.db.ListVulnerabilitiesBySnapshot(ctx, params)
	if err != nil {
		return nil, 0, err
	}

	vulnerabilities := make([]Vulnerability, len(rows))
	for i, row := range rows {
		vulnerability := vulnerabilityFromRow(row.Vulnerability)
		vulnerability.Acceptance = acceptanceFromNullable(row.AcceptanceReasonKind, row.AcceptanceReason, row.AcceptanceLabels, row.AcceptanceVexJustification, row.AcceptanceAcceptedBy, row.AcceptanceExpiresAt, row.AcceptanceCreatedAt)
		vulnerability.Dispute = disputeFromNullable(row.DisputeReason, row.DisputeCreatedAt)
		vulnerabilities[i] = *vulnerability
	}

	total, err := q.db.CountVulnerabilitiesBySnapshot(ctx, dbgen.CountVulnerabilitiesBySnapshotParams{
		SnapshotID:             params.SnapshotID,
		Statuses:               params.Statuses,
		Types:                  params.Types,
		Severities:             params.Severities,
		Scanners:               params.Scanners,
		Languages:              params.Languages,
		FileQuery:              params.FileQuery,
		Search:                 params.Search,
		Acceptance:             params.Acceptance,
		Exploited:              params.Exploited,
		Shipped:                params.Shipped,
		NotShippedComponentIds: params.NotShippedComponentIds,
		RiskOnly:               params.RiskOnly,
	})
	if err != nil {
		return nil, 0, err
	}

	return vulnerabilities, int(total), nil
}

// ListVulnerabilitiesBySnapshots returns a paginated, filtered vulnerability list
// across multiple snapshots (used for org-wide aggregation). It mirrors the
// single-snapshot filter semantics over `snapshot_id = ANY($1)`.
func (q *Queries) ListVulnerabilitiesBySnapshots(ctx context.Context, snapshotIDs []uuid.UUID, opts VulnerabilityListOptions) ([]Vulnerability, int, error) {
	if len(snapshotIDs) == 0 {
		return []Vulnerability{}, 0, nil
	}

	conds := make([]string, 0, 6)
	args := make([]interface{}, 0, 8)
	addArg := func(value interface{}) int {
		args = append(args, value)
		return len(args)
	}

	conds = append(conds, fmt.Sprintf("v.snapshot_id = ANY($%d)", addArg(pq.Array(snapshotIDs))))

	statuses := normalizeStringFilters(opts.Statuses)
	if len(statuses) == 0 {
		statuses = []string{"detected", "resolved", "suppressed"}
	}
	conds = append(conds, fmt.Sprintf("v.status = ANY($%d)", addArg(pq.Array(statuses))))

	if types := normalizeStringFilters(opts.Types); len(types) > 0 {
		conds = append(conds, fmt.Sprintf("v.type = ANY($%d)", addArg(pq.Array(types))))
	}
	if severities := normalizeStringFilters(opts.Severities); len(severities) > 0 {
		conds = append(conds, fmt.Sprintf("v.severity = ANY($%d)", addArg(pq.Array(severities))))
	}
	if scanners := normalizeStringFilters(opts.Scanners); len(scanners) > 0 {
		conds = append(conds, fmt.Sprintf("lower(v.scanner_name) = ANY($%d)", addArg(pq.Array(scanners))))
	}
	if search := escapeLikeFragment(opts.Search); search != "" {
		idx := addArg("%" + search + "%")
		// primary_identifier_value is included so searching a CVE/GHSA/rule id
		// finds the finding — it is the identifier users actually paste.
		conds = append(conds, fmt.Sprintf(`(v.title ILIKE $%d ESCAPE '\' OR v.component_name ILIKE $%d ESCAPE '\' OR v.component_purl ILIKE $%d ESCAPE '\' OR v.primary_identifier_value ILIKE $%d ESCAPE '\')`, idx, idx, idx, idx))
	}

	switch normalizeExploitedFilter(opts.Exploited) {
	case "true":
		conds = append(conds, exploitedVulnerabilityPredicate("v"))
	case "false":
		conds = append(conds, "NOT ("+exploitedVulnerabilityPredicate("v")+")")
	}
	if opts.RiskOnly {
		conds = append(conds, `v.status != 'resolved' AND (v.status != 'suppressed' OR fd.fingerprint IS NOT NULL) AND COALESCE(fa.reason_kind::text, '') != 'false_positive'`)
	}

	where := strings.Join(conds, " AND ")

	sort := normalizeVulnerabilitySort(opts.Sort)
	sortParam := addArg(sort)
	limitParam := addArg(int32(opts.Limit))   // #nosec G115 -- pagination values bounded by API parsing.
	offsetParam := addArg(int32(opts.Offset)) // #nosec G115 -- pagination values bounded by API parsing.

	// #nosec G201 -- validated sort + positional parameters only.
	listSQL := fmt.Sprintf("SELECT %s FROM vulnerabilities v\n%s\nWHERE %s\n%s\nLIMIT $%d OFFSET $%d",
		dynamicVulnerabilitySelectColumns(), acceptanceJoinClause, where, vulnerabilityOrderByClause(sortParam), limitParam, offsetParam)

	rows, err := q.sqlDB.QueryContext(ctx, listSQL, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	vulnerabilities := []Vulnerability{}
	for rows.Next() {
		row, scanErr := scanVulnerabilityRow(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		vulnerabilities = append(vulnerabilities, *vulnerabilityFromRow(row))
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	// total ignores limit/offset/sort args (the last three).
	countArgs := args[:len(args)-3]
	countSQL := "SELECT COUNT(*)::bigint FROM vulnerabilities v\n" + acceptanceJoinClause + "\nWHERE " + where
	var total int64
	if err := q.sqlDB.QueryRowContext(ctx, countSQL, countArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	return vulnerabilities, int(total), nil
}

// ListRepositoryVulnerabilitiesForSweep evaluates a validated incident-rule
// predicate over a single repository's snapshots without a COUNT(*) pass.
// The predicate's first placeholder must be $3 ($1 is repoID, $2 is
// snapshotIDs). When findingLevelOnly is true, finding-level conditions are
// evaluated once per repository finding in a materialized CTE before joining
// snapshot_findings via (finding_id, snapshot_id), cutting work from O(rows
// across all refs) to O(distinct findings in the repository).
func (q *Queries) ListRepositoryVulnerabilitiesForSweep(ctx context.Context, repoID uuid.UUID, snapshotIDs []uuid.UUID, where string, params []interface{}, findingLevelOnly bool, limit int) ([]Vulnerability, error) {
	if len(snapshotIDs) == 0 || limit <= 0 {
		return []Vulnerability{}, nil
	}

	baseArgs := make([]interface{}, 0, len(params)+2)
	baseArgs = append(baseArgs, repoID, pq.Array(snapshotIDs))
	baseArgs = append(baseArgs, params...)
	sortParam := len(baseArgs) + 1
	limitParam := sortParam + 1

	var listSQL string
	if findingLevelOnly {
		findingWhere := "v.repo_id = $1 AND " + riskOnlyVulnerabilityPredicate("v")
		if strings.TrimSpace(where) != "" {
			findingWhere += " AND (" + where + ")"
		}
		// #nosec G201 -- predicate originates in filterquery; all values are positional parameters.
		listSQL = fmt.Sprintf(`WITH matched_findings AS MATERIALIZED (
SELECT v.id AS finding_id
FROM findings v
%s
WHERE %s
)
SELECT %s, %s
FROM matched_findings mf
JOIN vulnerabilities v ON v.id = mf.finding_id
%s
WHERE v.snapshot_id = ANY($2)
  AND %s
%s
LIMIT $%d`,
			acceptanceJoinClause, findingWhere,
			dynamicVulnerabilitySelectColumns(), acceptanceProjectionColumns,
			acceptanceJoinClause, riskOnlyVulnerabilityPredicate("v"),
			vulnerabilityOrderByClause(sortParam), limitParam)
	} else {
		fullWhere := "v.repo_id = $1 AND v.snapshot_id = ANY($2) AND " + riskOnlyVulnerabilityPredicate("v")
		if strings.TrimSpace(where) != "" {
			fullWhere += " AND (" + where + ")"
		}
		// #nosec G201 -- predicate originates in filterquery; all values are positional parameters.
		listSQL = fmt.Sprintf(`SELECT %s, %s FROM vulnerabilities v
%s
WHERE %s
%s
LIMIT $%d`,
			dynamicVulnerabilitySelectColumns(), acceptanceProjectionColumns,
			acceptanceJoinClause, fullWhere,
			vulnerabilityOrderByClause(sortParam), limitParam)
	}

	listArgs := append(append([]interface{}{}, baseArgs...), "", limit)
	rows, err := q.sqlDB.QueryContext(ctx, listSQL, listArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	vulnerabilities := []Vulnerability{}
	for rows.Next() {
		vulnerability, scanErr := scanVulnerabilityWithAcceptance(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		vulnerabilities = append(vulnerabilities, *vulnerability)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return vulnerabilities, nil
}

// ListVulnerabilitiesBySnapshotsDynamicWithFilters applies a validated dynamic
// predicate across an explicitly scoped set of snapshots. The predicate's first
// placeholder must be $2 because $1 is reserved for the snapshot scope.
func (q *Queries) ListVulnerabilitiesBySnapshotsDynamicWithFilters(ctx context.Context, snapshotIDs []uuid.UUID, where string, params []interface{}, exploited string, riskOnly bool, sort string, limit, offset int) ([]Vulnerability, int, error) {
	if len(snapshotIDs) == 0 {
		return []Vulnerability{}, 0, nil
	}

	baseWhere := "v.snapshot_id = ANY($1)"
	baseArgs := make([]interface{}, 0, len(params)+1)
	baseArgs = append(baseArgs, pq.Array(snapshotIDs))
	baseArgs = append(baseArgs, params...)
	if strings.TrimSpace(where) != "" {
		baseWhere += " AND " + where
	}
	switch normalizeExploitedFilter(exploited) {
	case "true":
		baseWhere += " AND " + exploitedVulnerabilityPredicate("v")
	case "false":
		baseWhere += " AND NOT (" + exploitedVulnerabilityPredicate("v") + ")"
	}
	if riskOnly {
		baseWhere += " AND " + riskOnlyVulnerabilityPredicate("v")
	}

	sort = normalizeVulnerabilitySort(sort)
	sortParam := len(baseArgs) + 1
	// #nosec G201 -- predicate originates in filterquery; all values are positional parameters.
	listSQL := fmt.Sprintf(`SELECT %s, %s FROM vulnerabilities v
%s
WHERE %s
%s
LIMIT $%d OFFSET $%d`, dynamicVulnerabilitySelectColumns(), acceptanceProjectionColumns, acceptanceJoinClause, baseWhere, vulnerabilityOrderByClause(sortParam), sortParam+1, sortParam+2)
	listArgs := append(append([]interface{}{}, baseArgs...), sort, limit, offset)
	rows, err := q.sqlDB.QueryContext(ctx, listSQL, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	vulnerabilities := []Vulnerability{}
	for rows.Next() {
		vulnerability, scanErr := scanVulnerabilityWithAcceptance(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		vulnerabilities = append(vulnerabilities, *vulnerability)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	countSQL := "SELECT COUNT(*)::bigint FROM vulnerabilities v\n" + acceptanceJoinClause + "\nWHERE " + baseWhere
	var total int64
	if err := q.sqlDB.QueryRowContext(ctx, countSQL, baseArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}
	return vulnerabilities, int(total), nil
}

func (q *Queries) ListVulnerabilitiesBySnapshotDynamic(ctx context.Context, snapshotID uuid.UUID, where string, params []interface{}, exploitedOnly, riskOnly bool, sort string, limit, offset int) ([]Vulnerability, int, error) {
	exploited := ""
	if exploitedOnly {
		exploited = "true"
	}
	return q.ListVulnerabilitiesBySnapshotDynamicWithFilters(ctx, snapshotID, where, params, exploited, riskOnly, sort, limit, offset)
}

func (q *Queries) ListVulnerabilitiesBySnapshotDynamicWithFilters(ctx context.Context, snapshotID uuid.UUID, where string, params []interface{}, exploited string, riskOnly bool, sort string, limit, offset int) ([]Vulnerability, int, error) {
	baseWhere := "v.snapshot_id = $1"
	baseArgs := make([]interface{}, 0, len(params)+1)
	baseArgs = append(baseArgs, snapshotID)
	baseArgs = append(baseArgs, params...)

	if strings.TrimSpace(where) != "" {
		baseWhere += " AND " + where
	}
	switch normalizeExploitedFilter(exploited) {
	case "true":
		baseWhere += " AND " + exploitedVulnerabilityPredicate("v")
	case "false":
		baseWhere += " AND NOT (" + exploitedVulnerabilityPredicate("v") + ")"
	}
	if riskOnly {
		baseWhere += " AND " + riskOnlyVulnerabilityPredicate("v")
	}

	sort = normalizeVulnerabilitySort(sort)
	sortParam := len(baseArgs) + 1
	// The acceptance LEFT JOIN (ADR-023) rides the (repo_id, fingerprint)
	// unique index; filterquery conditions may reference the fa alias
	// (acceptance:/label: qualifiers), so the count shares the join.
	// #nosec G201 -- query uses validated sort input and positional parameters.
	listSQL := fmt.Sprintf(`SELECT %s, %s FROM vulnerabilities v
%s
WHERE %s
%s
LIMIT $%d OFFSET $%d`, dynamicVulnerabilitySelectColumns(), acceptanceProjectionColumns, acceptanceJoinClause, baseWhere, vulnerabilityOrderByClause(sortParam), sortParam+1, sortParam+2)

	listArgs := append(append([]interface{}{}, baseArgs...), sort, limit, offset)
	rows, err := q.sqlDB.QueryContext(ctx, listSQL, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	vulnerabilities := []Vulnerability{}
	for rows.Next() {
		vulnerability, err := scanVulnerabilityWithAcceptance(rows)
		if err != nil {
			return nil, 0, err
		}
		vulnerabilities = append(vulnerabilities, *vulnerability)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	countSQL := "SELECT COUNT(*)::bigint FROM vulnerabilities v\n" + acceptanceJoinClause + "\nWHERE " + baseWhere
	var total int64
	if err := q.sqlDB.QueryRowContext(ctx, countSQL, baseArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	return vulnerabilities, int(total), nil
}

func riskOnlyVulnerabilityPredicate(alias string) string {
	return fmt.Sprintf(`%s.status != 'resolved' AND (%s.status != 'suppressed' OR fd.fingerprint IS NOT NULL)
	AND COALESCE(fa.reason_kind::text, '') != 'false_positive'`, alias, alias)
}

func exploitedVulnerabilityPredicate(alias string) string {
	return fmt.Sprintf(`%s.type IN ('dependency','container','malware') AND (
		upper(%s.primary_identifier_value) IN (SELECT k.cve_id FROM kev_entries k)
		OR (%s.advisory_id IS NOT NULL AND %s.advisory_id IN (
			SELECT a.id FROM advisories a JOIN kev_entries k ON k.cve_id = upper(a.canonical_id)
			UNION
			SELECT al.advisory_id FROM advisory_aliases al JOIN kev_entries k ON k.cve_id = upper(al.alias)
		))
	)`, alias, alias, alias, alias)
}

func normalizeExploitedFilter(value string) string {
	if value == "true" || value == "false" {
		return value
	}
	return ""
}

// VulnerabilityFacets holds per-option result counts for each filterable
// dimension. Each map is keyed by the option value (e.g. severity "high") and
// holds the number of vulnerabilities that would match if that option were
// selected, given the OTHER active filters. A dimension's own selections are
// excluded from its own facet so every option's potential count stays visible
// (standard faceted-search semantics).
type VulnerabilityFacets struct {
	Type     map[string]int `json:"type"`
	Severity map[string]int `json:"severity"`
	Status   map[string]int `json:"status"`
	Tool     map[string]int `json:"tool"`
	File     map[string]int `json:"file"`
	// CWE is keyed by the numeric id ("79"); the busiest 20 under the current
	// filter (ADR-037). Titles come from the catalog endpoint.
	CWE map[string]int `json:"cwe"`
	// Category holds deduplicated ADR-072 primary category counts excluding
	// only the category filter itself. Omitted during live rollback.
	Category map[string]int `json:"category,omitempty"`
}

// FacetVulnerabilitiesBySnapshot computes per-option counts for each filter
// dimension. For every dimension it applies the base scope (snapshot, search)
// plus all other dimensions' active filters, but NOT the dimension's own
// filter, then groups by that dimension's column.
func (q *Queries) FacetVulnerabilitiesBySnapshot(ctx context.Context, snapshotID uuid.UUID, opts VulnerabilityListOptions) (*VulnerabilityFacets, error) {
	types := normalizeStringFilters(opts.Types)
	severities := normalizeStringFilters(opts.Severities)
	statuses := normalizeStringFilters(opts.Statuses)
	if len(statuses) == 0 {
		statuses = []string{"detected", "resolved", "suppressed"}
	}
	scanners := normalizeStringFilters(opts.Scanners)
	languages := normalizeStringFilters(opts.Languages)
	fileQuery := escapeLikeFragment(opts.FileQuery)
	search := escapeLikeFragment(opts.Search)
	acceptance := normalizeAcceptanceFilter(opts.Acceptance)
	categories, err := filterquery.NormalizeCategories(opts.Categories)
	if err != nil {
		return nil, err
	}

	// The acceptance/dispute joins are only paid for when something reads
	// them: the acceptance filter, or a filterquery expression (its
	// acceptance:/label: qualifiers reference fa and fd). Every vulnerability
	// column is qualified with v so the joins can never make one ambiguous.
	fromClause := "vulnerabilities v"
	if acceptance != "" || opts.Filter != nil {
		fromClause = "vulnerabilities v\n" + acceptanceJoinClause
	}

	// buildConds assembles WHERE conditions, omitting the filter for `exclude`
	// so that dimension's own selection does not constrain its own facet.
	// A filterquery expression replaces the discrete filters entirely, like
	// the list it facets; its own dimensions then cannot be excluded.
	buildConds := func(exclude string) (string, []interface{}, error) {
		conds := make([]string, 0, 7)
		args := make([]interface{}, 0, 8)
		add := func(v interface{}) int { args = append(args, v); return len(args) }

		conds = append(conds, fmt.Sprintf("v.snapshot_id = $%d", add(snapshotID)))
		if opts.Filter != nil {
			compiled, err := filterquery.ToSQL(opts.Filter, len(args)+1)
			if err != nil {
				return "", nil, err
			}
			conds = append(conds, compiled.Where)
			args = append(args, compiled.Params...)
			return strings.Join(conds, " AND "), args, nil
		}
		if exclude != "status" {
			conds = append(conds, fmt.Sprintf("v.status = ANY($%d)", add(pq.Array(statuses))))
		}
		if exclude != "type" && len(types) > 0 {
			conds = append(conds, fmt.Sprintf("v.type = ANY($%d)", add(pq.Array(types))))
		}
		if exclude != "severity" && len(severities) > 0 {
			conds = append(conds, fmt.Sprintf("v.severity = ANY($%d)", add(pq.Array(severities))))
		}
		if exclude != "tool" && len(scanners) > 0 {
			conds = append(conds, fmt.Sprintf("lower(v.scanner_name) = ANY($%d)", add(pq.Array(scanners))))
		}
		if len(languages) > 0 {
			conds = append(conds, fmt.Sprintf("v.language = ANY($%d)", add(pq.Array(languages))))
		}
		if exclude != "file" && fileQuery != "" {
			conds = append(conds, fmt.Sprintf(`v.file_path ILIKE $%d ESCAPE '\'`, add("%"+fileQuery+"%")))
		}
		if exclude != "category" && len(categories) > 0 {
			conds = append(conds, fmt.Sprintf("%s = ANY($%d::text[])", filterquery.EffectiveCategorySQL("v"), add(pq.Array(categories))))
		}
		if search != "" {
			idx := add("%" + search + "%")
			// primary_identifier_value is included so searching a CVE/GHSA/rule id
			// finds the finding — it is the identifier users actually paste.
			conds = append(conds, fmt.Sprintf(`(v.title ILIKE $%d ESCAPE '\' OR v.component_name ILIKE $%d ESCAPE '\' OR v.component_purl ILIKE $%d ESCAPE '\' OR v.primary_identifier_value ILIKE $%d ESCAPE '\')`, idx, idx, idx, idx))
		}
		if acceptance != "" {
			switch acceptance {
			case "open":
				conds = append(conds, "fa.fingerprint IS NULL")
			case "accepted":
				conds = append(conds, "fa.fingerprint IS NOT NULL")
			case "disputed":
				conds = append(conds, "fd.fingerprint IS NOT NULL")
			default:
				conds = append(conds, fmt.Sprintf("fa.reason_kind::text = $%d", add(acceptance)))
			}
		}
		return strings.Join(conds, " AND "), args, nil
	}

	// countRows reads (key, count) pairs into a map.
	countRows := func(query string, args []interface{}) (map[string]int, error) {
		rows, err := q.sqlDB.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		out := map[string]int{}
		for rows.Next() {
			var key sql.NullString
			var count int64
			if scanErr := rows.Scan(&key, &count); scanErr != nil {
				return nil, scanErr
			}
			if !key.Valid || key.String == "" {
				continue
			}
			out[key.String] = int(count)
		}
		return out, rows.Err()
	}
	facetMap := func(exclude, column, extraWhere, extra string) (map[string]int, error) {
		where, args, err := buildConds(exclude)
		if err != nil {
			return nil, err
		}
		// #nosec G201 -- `column`/`extraWhere`/`fromClause` are constant fragments; all filter values use positional params.
		return countRows(fmt.Sprintf("SELECT %s::text AS k, COUNT(*)::bigint FROM %s WHERE %s%s GROUP BY %s%s", column, fromClause, where, extraWhere, column, extra), args)
	}
	// The CWE dimension aggregates the filtered rows' CWEs set-wise (hash
	// joins against the claim tables), never per row through the view.
	cweFacet := func() (map[string]int, error) {
		where, args, err := buildConds("cwe")
		if err != nil {
			return nil, err
		}
		// #nosec G201 -- `fromClause` and the row builder are constant fragments; all filter values use positional params.
		return countRows(fmt.Sprintf(`WITH f AS (SELECT %s FROM %s WHERE %s)
SELECT x.cwe_id::text, COUNT(DISTINCT x.id)::bigint FROM (%s) x
GROUP BY x.cwe_id ORDER BY COUNT(DISTINCT x.id) DESC, x.cwe_id LIMIT 20`, findingCWEKeyColumns, fromClause, where, findingCWERowsSQL("f")), args)
	}

	facets := &VulnerabilityFacets{}
	if facets.Type, err = facetMap("type", "v.type", "", ""); err != nil {
		return nil, err
	}
	if facets.Severity, err = facetMap("severity", "v.severity", "", ""); err != nil {
		return nil, err
	}
	if facets.Status, err = facetMap("status", "v.status", "", ""); err != nil {
		return nil, err
	}
	if facets.Tool, err = facetMap("tool", "v.scanner_name", "", ""); err != nil {
		return nil, err
	}
	// File paths are unbounded; cap to the busiest 100 so the payload stays
	// small. Dependency findings are excluded: their location is a package
	// coordinate (gopkg.in/yaml.v2@v2.2.2), not a repository file, and offering
	// those as file filters is nonsense.
	if facets.File, err = facetMap("file", "v.file_path", " AND v.type <> 'dependency'", " ORDER BY COUNT(*) DESC LIMIT 100"); err != nil {
		return nil, err
	}
	if facets.CWE, err = cweFacet(); err != nil {
		return nil, err
	}
	if !opts.HideCategoryFacet {
		if facets.Category, err = facetMap("category", filterquery.EffectiveCategorySQL("v"), "", ""); err != nil {
			return nil, err
		}
	}
	return facets, nil
}

// FindingCategoryEntry holds a finding's ADR-072 primary category and secondary tags.
type FindingCategoryEntry struct {
	Category string
	Tags     []string
}

// ListFindingCategoriesForSnapshot loads ADR-072 primary category and secondary
// tags for a snapshot's findings in one batched query.
func (q *Queries) ListFindingCategoriesForSnapshot(ctx context.Context, orgID, repoID, snapshotID uuid.UUID, fingerprints []string) (map[string]FindingCategoryEntry, error) {
	out := make(map[string]FindingCategoryEntry)
	if len(fingerprints) == 0 {
		return out, nil
	}
	rows, err := q.sqlDB.QueryContext(ctx, `
		SELECT DISTINCT ON (finding_type, fingerprint) finding_type, fingerprint, category, tags
		FROM finding_category_occurrences
		WHERE org_id = $1 AND repo_id = $2 AND snapshot_id = $3 AND fingerprint = ANY($4::text[])
		ORDER BY finding_type, fingerprint, id ASC
	`, orgID.String(), repoID.String(), snapshotID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var fType, fp, cat string
		var tagsRaw []byte
		if err := rows.Scan(&fType, &fp, &cat, &tagsRaw); err != nil {
			return nil, err
		}
		var tags []string
		if len(tagsRaw) > 0 {
			_ = json.Unmarshal(tagsRaw, &tags)
		}
		switch cat {
		case "security", "reliability", "performance", "maintainability", "licensing", "other":
		default:
			cat = "other"
		}
		out[fType+"::"+fp] = FindingCategoryEntry{Category: cat, Tags: tags}
	}
	return out, rows.Err()
}

func normalizeStringFilters(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}

	normalized := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		trimmed := strings.ToLower(strings.TrimSpace(value))
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		normalized = append(normalized, trimmed)
	}

	if normalized == nil {
		return []string{}
	}

	return normalized
}

func escapeLikeFragment(value string) string {
	trimmed := strings.TrimSpace(value)
	trimmed = strings.ReplaceAll(trimmed, `\`, `\\`)
	trimmed = strings.ReplaceAll(trimmed, `%`, `\%`)
	trimmed = strings.ReplaceAll(trimmed, `_`, `\_`)
	return trimmed
}

func normalizeVulnerabilitySort(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "severity_asc", "severity_desc", "status_asc", "status_desc", "detected_asc", "detected_desc",
		"risk_desc", "risk_asc", "epss_desc", "epss_asc", "cvss_desc", "cvss_asc":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "detected_desc"
	}
}

func (q *Queries) ListAllVulnerabilitiesBySnapshot(ctx context.Context, snapshotID uuid.UUID) ([]Vulnerability, error) {
	rows, err := q.db.ListAllVulnerabilitiesBySnapshot(ctx, snapshotID)
	if err != nil {
		return nil, err
	}

	vulnerabilities := make([]Vulnerability, len(rows))
	for i, row := range rows {
		vulnerabilities[i] = *vulnerabilityFromRow(row)
	}

	return vulnerabilities, nil
}

func (q *Queries) UpdateVulnerabilityStatus(ctx context.Context, id uuid.UUID, status string, comment *string, userID *uuid.UUID) (*Vulnerability, error) {
	params := dbgen.UpdateVulnerabilityStatusParams{
		ID:           id,
		Status:       status,
		StateComment: nullStringFromPtr(comment),
		ResolvedBy:   nullUUIDFromPtr(userID),
	}

	// The state is the finding's (ADR-049); the caller gets the finding's
	// newest occurrence back.
	if _, err := q.db.UpdateVulnerabilityStatus(ctx, params); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	row, err := q.db.GetVulnerabilityByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return vulnerabilityFromRow(row), nil
}

// MarkStaleVulnerabilities resolves findings the fresh scan no longer
// reports and returns their identifiers (CVE/GHSA/rule) so the notification
// dedup ledger can forget them.
func (q *Queries) MarkStaleVulnerabilities(ctx context.Context, snapshotID uuid.UUID, vulnType string, freshIDs []uuid.UUID) ([]string, error) {
	return q.db.MarkStaleVulnerabilities(ctx, dbgen.MarkStaleVulnerabilitiesParams{
		SnapshotID: snapshotID,
		VulnType:   vulnType,
		FreshIds:   freshIDs,
	})
}

// MarkFindingsNotified records identifiers on the per-repo notification
// ledger and returns only the ones that were not already there.
func (q *Queries) MarkFindingsNotified(ctx context.Context, eventType string, repoID uuid.UUID, identifiers []string) ([]string, error) {
	return q.db.MarkFindingsNotified(ctx, dbgen.MarkFindingsNotifiedParams{
		EventType:   eventType,
		RepoID:      repoID,
		Identifiers: identifiers,
	})
}

// ClearFindingsNotified forgets resolved identifiers so regressions
// re-notify.
func (q *Queries) ClearFindingsNotified(ctx context.Context, eventType string, repoID uuid.UUID, identifiers []string) error {
	return q.db.ClearFindingsNotified(ctx, dbgen.ClearFindingsNotifiedParams{
		EventType:   eventType,
		RepoID:      repoID,
		Identifiers: identifiers,
	})
}

func vulnerabilityFromRow(row dbgen.Vulnerability) *Vulnerability {
	return &Vulnerability{
		ID:                      row.ID,
		Type:                    row.Type,
		SnapshotID:              row.SnapshotID,
		Title:                   row.Title,
		Description:             row.Description,
		PrimaryIdentifierKind:   row.PrimaryIdentifierKind,
		PrimaryIdentifierValue:  row.PrimaryIdentifierValue,
		OriginalSeverity:        row.OriginalSeverity,
		Severity:                row.Severity,
		SeverityOverrideReason:  stringPtrFromNull(row.SeverityOverrideReason),
		SeverityOverrideBy:      uuidPtrFromNull(row.SeverityOverrideBy),
		Status:                  row.Status,
		StateComment:            stringPtrFromNull(row.StateComment),
		DetectedAt:              row.DetectedAt,
		ResolvedAt:              timePtrFromNull(row.ResolvedAt),
		ResolvedBy:              uuidPtrFromNull(row.ResolvedBy),
		ScannerName:             row.ScannerName,
		ScannerVendor:           row.ScannerVendor,
		ScannerVersion:          row.ScannerVersion,
		ScannerExternalID:       row.ScannerExternalID,
		FilePath:                stringPtrFromNull(row.FilePath),
		StartLine:               int32PtrFromNull(row.StartLine),
		EndLine:                 int32PtrFromNull(row.EndLine),
		LocationHash:            stringPtrFromNull(row.LocationHash),
		Fingerprint:             row.Fingerprint,
		ComponentID:             uuidPtrFromNull(row.ComponentID),
		ComponentName:           stringPtrFromNull(row.ComponentName),
		ComponentVersion:        stringPtrFromNull(row.ComponentVersion),
		ComponentPurl:           stringPtrFromNull(row.ComponentPurl),
		Ecosystem:               stringPtrFromNull(row.Ecosystem),
		AdvisoryID:              uuidPtrFromNull(row.AdvisoryID),
		AffectedRangeID:         uuidPtrFromNull(row.AffectedRangeID),
		Language:                stringPtrFromNull(row.Language),
		Confidence:              stringPtrFromNull(row.Confidence),
		Solution:                stringPtrFromNull(row.Solution),
		HasRemediation:          row.HasRemediation,
		RemediationLink:         stringPtrFromNull(row.RemediationLink),
		Reachability:            reachabilityPtrFromNull(row.Reachability),
		DueDate:                 timePtrFromNull(row.DueDate),
		PresentOnDefaultBranch:  row.PresentOnDefaultBranch,
		ResolvedOnDefaultBranch: row.ResolvedOnDefaultBranch,
		SecretType:              stringPtrFromNull(row.SecretType),
		SecretHash:              stringPtrFromNull(row.SecretHash),
		CommitSHA:               stringPtrFromNull(row.CommitSha),
		AuthorEmail:             stringPtrFromNull(row.AuthorEmail),
		Verified:                boolPtrFromNull(row.Verified),
		CreatedBy:               uuidPtrFromNull(row.CreatedBy),
		Origin:                  string(row.Origin),
		OriginAPIKeyID:          uuidPtrFromNull(row.OriginApiKeyID),
		OriginTokenName:         row.OriginTokenName,
		OriginOwnerType:         row.OriginOwnerType,
		OriginOwnerID:           uuidPtrFromNull(row.OriginOwnerID),
		Metadata:                row.Metadata,
		CreatedAt:               row.CreatedAt,
		UpdatedAt:               row.UpdatedAt,
		FirstSeenAt:             row.FirstSeenAt,
		LastSeenAt:              row.LastSeenAt,
		CVSS:                    cvssFromRow(row.CvssScore, row.CvssVersion, row.CvssVector),
		RatedBy:                 row.RatedBy,
		Presence:                string(row.Presence),
		PresenceReason:          stringPtrFromNull(row.PresenceReason),
		LastSeenSnapshotID:      uuidPtrFromNull(row.LastSeenSnapshotID),
		LastSeenCommit:          nonEmptyPtr(row.LastSeenCommit),
		ConsecutiveAbsences:     int(row.ConsecutiveAbsences),
	}
}

// CVSSFromColumns renders stored CVSS columns, nil when there is no rating.
func CVSSFromColumns(score sql.NullString, version dbgen.NullCvssVersion, vector string) *CVSSScore {
	return cvssFromRow(score, version, vector)
}

// cvssFromRow is the rating a finding copied, nil when it has none.
func cvssFromRow(score sql.NullString, version dbgen.NullCvssVersion, vector string) *CVSSScore {
	if !score.Valid && vector == "" {
		return nil
	}
	out := &CVSSScore{Vector: vector}
	if parsed, err := strconv.ParseFloat(score.String, 64); err == nil && score.Valid {
		out.Score = &parsed
	}
	if version.Valid {
		out.Version = string(version.CvssVersion)
	}
	return out
}

const acceptanceProjectionColumns = "fa.reason_kind, fa.reason, fa.labels, fa.vex_justification, fa.accepted_by, fa.expires_at, fa.created_at, fd.reason, fd.created_at"

const acceptanceJoinClause = `LEFT JOIN finding_acceptances fa
  ON fa.repo_id = v.repo_id AND fa.fingerprint = v.fingerprint
  AND (fa.expires_at IS NULL OR fa.expires_at > now())
LEFT JOIN finding_disputes fd
  ON fd.repo_id = v.repo_id AND fd.fingerprint = v.fingerprint`

// scanVulnerabilityWithAcceptance scans v.* (physical column order) plus the
// acceptance and dispute projections appended by the dynamic list query.
func scanVulnerabilityWithAcceptance(scanner interface {
	Scan(dest ...interface{}) error
}) (*Vulnerability, error) {
	var row dbgen.Vulnerability
	var reasonKind dbgen.NullAcceptanceReasonKind
	var reason sql.NullString
	var labels []string
	var justification dbgen.NullVexJustification
	var acceptedBy uuid.NullUUID
	var expiresAt, createdAt sql.NullTime
	var disputeReason sql.NullString
	var disputeCreatedAt sql.NullTime

	dest := vulnerabilityScanDest(&row)
	dest = append(dest, &reasonKind, &reason, pq.Array(&labels), &justification, &acceptedBy, &expiresAt, &createdAt, &disputeReason, &disputeCreatedAt)
	if err := scanner.Scan(dest...); err != nil {
		return nil, err
	}

	vulnerability := vulnerabilityFromRow(row)
	vulnerability.Acceptance = acceptanceFromNullable(reasonKind, reason, labels, justification, acceptedBy, expiresAt, createdAt)
	vulnerability.Dispute = disputeFromNullable(disputeReason, disputeCreatedAt)
	return vulnerability, nil
}

const vulnerabilitySelectColumns = "id, type, snapshot_id, title, description, primary_identifier_kind, primary_identifier_value, original_severity, severity, severity_override_reason, severity_override_by, status, state_comment, detected_at, resolved_at, resolved_by, scanner_name, scanner_vendor, scanner_version, scanner_external_id, file_path, start_line, end_line, location_hash, fingerprint, component_id, component_name, component_version, component_purl, ecosystem, advisory_id, affected_range_id, language, confidence, solution, has_remediation, remediation_link, reachability, due_date, present_on_default_branch, resolved_on_default_branch, secret_type, secret_hash, commit_sha, author_email, verified, created_by, metadata, created_at, updated_at, first_seen_at, last_seen_at, origin, origin_api_key_id, origin_token_name, origin_owner_type, origin_owner_id, cvss_score, cvss_version, cvss_vector, rated_by, presence, presence_reason, last_seen_snapshot_id, last_seen_commit, consecutive_absences"

func dynamicVulnerabilitySelectColumns() string {
	return "v." + strings.ReplaceAll(vulnerabilitySelectColumns, ", ", ", v.")
}

//nolint:dupword // SQL CASE ... END END closes nested CASE expressions.
func vulnerabilityOrderByClause(sortParam int) string {
	// Open malware pins to the top of every sort: a malicious package must be
	// the first row anyone sees. "Open" matches openMalwareCount (detected, or
	// suppressed with a dispute; a false-positive acceptance clears it), so
	// the banner count and the pinned rows agree. KEV pins next, for the
	// default and risk sorts.
	return fmt.Sprintf(`ORDER BY
	CASE WHEN v.type = 'malware'
		AND (v.status = 'detected' OR (v.status = 'suppressed' AND fd.fingerprint IS NOT NULL))
		AND COALESCE(fa.reason_kind::text, '') <> 'false_positive'
	THEN 0 ELSE 1 END ASC,
	CASE WHEN ($%d::text IN ('', 'detected_desc', 'severity_desc', 'risk_desc'))
		AND %s THEN 0 ELSE 1 END ASC,
  CASE WHEN $%d::text IN ('risk_desc', 'epss_desc') THEN GREATEST((SELECT e.score FROM epss_scores e WHERE e.cve_id = upper(v.primary_identifier_value)), (SELECT max(e.score) FROM advisory_aliases al JOIN epss_scores e ON e.cve_id = upper(al.alias) WHERE al.advisory_id = v.advisory_id)) END DESC NULLS LAST,
  CASE WHEN $%d::text IN ('risk_desc', 'cvss_desc') THEN v.cvss_score END DESC NULLS LAST,
  CASE WHEN $%d::text = 'risk_desc' THEN v.severity_rank END DESC,
  CASE WHEN $%d::text IN ('risk_asc', 'epss_asc') THEN GREATEST((SELECT e.score FROM epss_scores e WHERE e.cve_id = upper(v.primary_identifier_value)), (SELECT max(e.score) FROM advisory_aliases al JOIN epss_scores e ON e.cve_id = upper(al.alias) WHERE al.advisory_id = v.advisory_id)) END ASC NULLS FIRST,
  CASE WHEN $%d::text IN ('risk_asc', 'cvss_asc') THEN v.cvss_score END ASC NULLS FIRST,
  CASE WHEN $%d::text = 'risk_asc' THEN v.severity_rank END ASC,
  CASE WHEN $%d::text = 'severity_asc' THEN v.severity_rank END ASC,
  CASE WHEN $%d::text = 'severity_desc' THEN v.severity_rank END DESC,
  CASE WHEN $%d::text = 'status_asc' THEN v.status END ASC,
  CASE WHEN $%d::text = 'status_desc' THEN v.status END DESC,
  CASE WHEN $%d::text = 'detected_asc' THEN v.detected_at END ASC,
  CASE WHEN $%d::text = 'detected_desc' OR $%d::text = '' THEN v.detected_at END DESC,
	v.id DESC`, sortParam, exploitedVulnerabilityPredicate("v"), sortParam, sortParam, sortParam, sortParam, sortParam, sortParam, sortParam, sortParam, sortParam, sortParam, sortParam, sortParam, sortParam)
}

func vulnerabilityScanDest(row *dbgen.Vulnerability) []interface{} {
	return []interface{}{
		&row.ID,
		&row.Type,
		&row.SnapshotID,
		&row.Title,
		&row.Description,
		&row.PrimaryIdentifierKind,
		&row.PrimaryIdentifierValue,
		&row.OriginalSeverity,
		&row.Severity,
		&row.SeverityOverrideReason,
		&row.SeverityOverrideBy,
		&row.Status,
		&row.StateComment,
		&row.DetectedAt,
		&row.ResolvedAt,
		&row.ResolvedBy,
		&row.ScannerName,
		&row.ScannerVendor,
		&row.ScannerVersion,
		&row.ScannerExternalID,
		&row.FilePath,
		&row.StartLine,
		&row.EndLine,
		&row.LocationHash,
		&row.Fingerprint,
		&row.ComponentID,
		&row.ComponentName,
		&row.ComponentVersion,
		&row.ComponentPurl,
		&row.Ecosystem,
		&row.AdvisoryID,
		&row.AffectedRangeID,
		&row.Language,
		&row.Confidence,
		&row.Solution,
		&row.HasRemediation,
		&row.RemediationLink,
		&row.Reachability,
		&row.DueDate,
		&row.PresentOnDefaultBranch,
		&row.ResolvedOnDefaultBranch,
		&row.SecretType,
		&row.SecretHash,
		&row.CommitSha,
		&row.AuthorEmail,
		&row.Verified,
		&row.CreatedBy,
		&row.Metadata,
		&row.CreatedAt,
		&row.UpdatedAt,
		&row.FirstSeenAt,
		&row.LastSeenAt,
		&row.Origin,
		&row.OriginApiKeyID,
		&row.OriginTokenName,
		&row.OriginOwnerType,
		&row.OriginOwnerID,
		&row.CvssScore,
		&row.CvssVersion,
		&row.CvssVector,
		&row.RatedBy,
		&row.Presence,
		&row.PresenceReason,
		&row.LastSeenSnapshotID,
		&row.LastSeenCommit,
		&row.ConsecutiveAbsences,
	}
}

func scanVulnerabilityRow(scanner interface {
	Scan(dest ...interface{}) error
}) (dbgen.Vulnerability, error) {
	var row dbgen.Vulnerability
	err := scanner.Scan(vulnerabilityScanDest(&row)...)
	return row, err
}

func boolPtrFromNull(value sql.NullBool) *bool {
	if !value.Valid {
		return nil
	}
	v := value.Bool
	return &v
}

func reachabilityPtrFromNull(value dbgen.NullReachability) *string {
	if !value.Valid {
		return nil
	}
	v := string(value.Reachability)
	return &v
}

// FindingAcceptance is the accepted decision on a finding (ADR-023): the row's
// existence means "accepted", reason_kind says why (risk vs false positive),
// labels organize, and vex_justification carries the standard vocabulary for
// dependency false-positives. Fingerprint-keyed so it survives snapshots.
type FindingAcceptance struct {
	ID               uuid.UUID  `json:"id"`
	RepoID           uuid.UUID  `json:"repo_id"`
	Fingerprint      string     `json:"fingerprint"`
	ReasonKind       string     `json:"reason_kind"`
	Reason           string     `json:"reason"`
	Labels           []string   `json:"labels"`
	VEXJustification *string    `json:"vex_justification,omitempty"`
	AcceptedBy       *uuid.UUID `json:"accepted_by,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	VEXStatementID   *uuid.UUID `json:"vex_statement_id,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

func findingAcceptanceFromRow(row dbgen.FindingAcceptance) FindingAcceptance {
	out := FindingAcceptance{
		ID:          row.ID,
		RepoID:      row.RepoID,
		Fingerprint: row.Fingerprint,
		ReasonKind:  string(row.ReasonKind),
		Reason:      row.Reason,
		Labels:      row.Labels,
		CreatedAt:   row.CreatedAt,
	}
	if out.Labels == nil {
		out.Labels = []string{}
	}
	if row.VexJustification.Valid {
		justification := string(row.VexJustification.VexJustification)
		out.VEXJustification = &justification
	}
	if row.AcceptedBy.Valid {
		id := row.AcceptedBy.UUID
		out.AcceptedBy = &id
	}
	if row.ExpiresAt.Valid {
		expires := row.ExpiresAt.Time
		out.ExpiresAt = &expires
	}
	if row.VexStatementID.Valid {
		id := row.VexStatementID.UUID
		out.VEXStatementID = &id
	}
	return out
}

// AcceptFindingInput is the accepted-decision write shape (ADR-023).
type AcceptFindingInput struct {
	RepoID           uuid.UUID
	Fingerprint      string
	ReasonKind       string
	Reason           string
	Labels           []string
	VEXJustification *string
	AcceptedBy       *uuid.UUID
	ExpiresAt        *time.Time
	// VEXStatementID links the statement the decision wrote, for findings
	// that carry a vulnerability identifier (ADR-053 §4a).
	VEXStatementID *uuid.UUID
}

func (q *Queries) UpsertFindingAcceptance(ctx context.Context, input AcceptFindingInput) (FindingAcceptance, error) {
	labels := input.Labels
	if labels == nil {
		labels = []string{}
	}
	justification := dbgen.NullVexJustification{}
	if input.VEXJustification != nil {
		justification = dbgen.NullVexJustification{VexJustification: dbgen.VexJustification(*input.VEXJustification), Valid: true}
	}
	row, err := q.db.UpsertFindingAcceptance(ctx, dbgen.UpsertFindingAcceptanceParams{
		RepoID:           input.RepoID,
		Fingerprint:      input.Fingerprint,
		ReasonKind:       dbgen.AcceptanceReasonKind(input.ReasonKind),
		Reason:           input.Reason,
		Labels:           labels,
		VexJustification: justification,
		AcceptedBy:       nullUUIDFromPtr(input.AcceptedBy),
		ExpiresAt:        nullTimeFromPtr(input.ExpiresAt),
		VexStatementID:   nullUUIDFromPtr(input.VEXStatementID),
	})
	if err != nil {
		return FindingAcceptance{}, err
	}
	return findingAcceptanceFromRow(row), nil
}

func (q *Queries) DeleteFindingAcceptance(ctx context.Context, repoID uuid.UUID, fingerprint string) (bool, error) {
	affected, err := q.db.DeleteFindingAcceptance(ctx, dbgen.DeleteFindingAcceptanceParams{RepoID: repoID, Fingerprint: fingerprint})
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (q *Queries) ListActiveFindingAcceptancesByRepo(ctx context.Context, repoID uuid.UUID) ([]FindingAcceptance, error) {
	rows, err := q.db.ListActiveFindingAcceptancesByRepo(ctx, repoID)
	if err != nil {
		return nil, err
	}
	out := make([]FindingAcceptance, len(rows))
	for i, row := range rows {
		out[i] = findingAcceptanceFromRow(row)
	}
	return out, nil
}

// GetActiveFindingAcceptance returns the repo's live decision for one
// fingerprint, or nil when the finding is open.
func (q *Queries) GetActiveFindingAcceptance(ctx context.Context, repoID uuid.UUID, fingerprint string) (*FindingAcceptance, error) {
	row, err := q.db.GetActiveFindingAcceptance(ctx, dbgen.GetActiveFindingAcceptanceParams{RepoID: repoID, Fingerprint: fingerprint})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	acceptance := findingAcceptanceFromRow(row)
	return &acceptance, nil
}

// GetLatestVulnerabilityByFingerprint returns the newest occurrence of a
// fingerprint on a repo — the finding-detail anchor.
func (q *Queries) GetLatestVulnerabilityByFingerprint(ctx context.Context, repoID uuid.UUID, fingerprint string) (*Vulnerability, error) {
	row, err := q.db.GetLatestVulnerabilityByFingerprint(ctx, dbgen.GetLatestVulnerabilityByFingerprintParams{RepoID: repoID, Fingerprint: fingerprint})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return vulnerabilityFromRow(row), nil
}

// FindingOccurrence is one ref whose latest snapshot currently detects the
// fingerprint.
type FindingOccurrence struct {
	RefName    string    `json:"ref_name"`
	RefType    string    `json:"ref_type"`
	CommitSHA  string    `json:"commit_sha"`
	SnapshotAt time.Time `json:"snapshot_at"`
	Status     string    `json:"status"`
}

func (q *Queries) ListFindingOccurrences(ctx context.Context, repoID uuid.UUID, fingerprint string) ([]FindingOccurrence, error) {
	rows, err := q.db.ListFindingOccurrences(ctx, dbgen.ListFindingOccurrencesParams{RepoID: repoID, Fingerprint: fingerprint})
	if err != nil {
		return nil, err
	}
	out := make([]FindingOccurrence, len(rows))
	for i, row := range rows {
		out[i] = FindingOccurrence{
			RefName:    row.RefName,
			RefType:    row.RefType,
			CommitSHA:  row.CommitSha,
			SnapshotAt: row.SnapshotAt,
			Status:     row.Status,
		}
	}
	return out, nil
}

// FindingTransition is one scan-observed state change of a fingerprint on one
// ref: the snapshot that first reported it (PreviousStatus empty) or a later
// snapshot that reported it differently.
type FindingTransition struct {
	RefName        string    `json:"ref_name"`
	RefType        string    `json:"ref_type"`
	CommitSHA      string    `json:"commit_sha"`
	ObservedAt     time.Time `json:"observed_at"`
	Status         string    `json:"status"`
	PreviousStatus string    `json:"previous_status,omitempty"`
	Severity       string    `json:"severity,omitempty"`
	// SuppressionJustification is the in-source justification the scanner
	// extracted (SARIF suppressions[].justification — e.g. the text after
	// `#nosec G115 --`). Non-empty only on observations whose status is
	// suppressed.
	SuppressionJustification string `json:"suppression_justification,omitempty"`
	// Reachability/PreviousReachability carry the call-graph verdict when the
	// transition was selected for a reachability flip (a definite verdict
	// appearing or changing). Empty means unknown/not analyzed.
	Reachability         string `json:"reachability,omitempty"`
	PreviousReachability string `json:"previous_reachability,omitempty"`
	// Presence/PreviousPresence (ADR-034 §3): the observation was carried
	// forward (not re-checked) or reported again after being carried.
	Presence         string `json:"presence,omitempty"`
	PreviousPresence string `json:"previous_presence,omitempty"`
	PresenceReason   string `json:"presence_reason,omitempty"`
}

// GetFindingFirstObservation returns the oldest observation of a fingerprint on
// a repository — the finding's creation point. Nil when the repository has no
// usable snapshot carrying it.
func (q *Queries) GetFindingFirstObservation(ctx context.Context, repoID uuid.UUID, fingerprint string) (*FindingTransition, error) {
	row, err := q.db.GetFindingFirstObservation(ctx, dbgen.GetFindingFirstObservationParams{RepoID: repoID, Fingerprint: fingerprint})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &FindingTransition{
		RefName:    row.RefName,
		RefType:    row.RefType,
		CommitSHA:  row.CommitSha,
		ObservedAt: row.ObservedAt,
		Status:     "detected",
		Severity:   row.Severity,
	}, nil
}

// ListFindingTransitions returns the fingerprint's scan history, newest first,
// capped at limit rows so a long-lived finding on a busy repo cannot pull an
// unbounded timeline into one response.
func (q *Queries) ListFindingTransitions(ctx context.Context, repoID uuid.UUID, fingerprint string, limit int) ([]FindingTransition, error) {
	rows, err := q.db.ListFindingTransitions(ctx, dbgen.ListFindingTransitionsParams{
		RepoID:      repoID,
		Fingerprint: fingerprint,
		RowLimit:    int32(limit), // #nosec G115 -- limit is a small server-side constant.
	})
	if err != nil {
		return nil, err
	}
	out := make([]FindingTransition, len(rows))
	for i, row := range rows {
		out[i] = FindingTransition{
			RefName:                  row.RefName,
			RefType:                  row.RefType,
			CommitSHA:                row.CommitSha,
			ObservedAt:               row.ObservedAt,
			Status:                   row.Status,
			PreviousStatus:           row.PreviousStatus,
			Severity:                 row.Severity,
			SuppressionJustification: row.SuppressionJustification,
			Reachability:             row.Reachability,
			PreviousReachability:     row.PreviousReachability,
			Presence:                 row.Presence,
			PreviousPresence:         row.PreviousPresence,
			PresenceReason:           row.PresenceReason,
		}
	}
	return out, nil
}

// SetVulnerabilityReachability applies a CI analyzer's verdict to every
// matching dependency finding in the snapshot; returns rows updated.
func (q *Queries) SetVulnerabilityReachability(ctx context.Context, snapshotID uuid.UUID, reachability string, identifiers []string) (int64, error) {
	if len(identifiers) == 0 {
		return 0, nil
	}
	return q.db.SetVulnerabilityReachability(ctx, dbgen.SetVulnerabilityReachabilityParams{
		SnapshotID:   snapshotID,
		Reachability: dbgen.NullReachability{Reachability: dbgen.Reachability(reachability), Valid: true},
		Identifiers:  identifiers,
	})
}

// GetLatestSnapshotByRepoAndSHA resolves the snapshot a CI analyzer's results
// belong to.
func (q *Queries) GetLatestSnapshotByRepoAndSHA(ctx context.Context, repoID uuid.UUID, commitSHA string) (*Snapshot, error) {
	row, err := q.db.GetLatestSnapshotByRepoAndSHA(ctx, dbgen.GetLatestSnapshotByRepoAndSHAParams{RepoID: repoID, CommitSha: commitSHA})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return snapshotFromRow(row), nil
}

// SnapshotCodeRefs is the CI-posted reference inventory for one snapshot —
// what the built code actually names, per language, at that language's
// precision (Java: class-level packages, Rust: crate-level).
type SnapshotCodeRefs struct {
	// GoSymbols is the reachable third-party symbol set from the CI VTA call
	// graph ("import/path.Func", "import/path.Type.Method") — matched against
	// OSV-declared vulnerable symbols for SYMBOL-level verdicts on frozen refs.
	GoSymbols      []string
	JavaPackages   []string
	RustReferenced []string
	RustPresent    []string
}

func (r SnapshotCodeRefs) Empty() bool {
	return len(r.GoSymbols) == 0 && len(r.JavaPackages) == 0 && len(r.RustReferenced) == 0 && len(r.RustPresent) == 0
}

func (q *Queries) UpsertSnapshotCodeRefs(ctx context.Context, snapshotID uuid.UUID, refs SnapshotCodeRefs) error {
	return q.db.UpsertSnapshotCodeRefs(ctx, dbgen.UpsertSnapshotCodeRefsParams{
		SnapshotID:     snapshotID,
		GoSymbols:      nonNilStrings(refs.GoSymbols),
		JavaPackages:   nonNilStrings(refs.JavaPackages),
		RustReferenced: nonNilStrings(refs.RustReferenced),
		RustPresent:    nonNilStrings(refs.RustPresent),
	})
}

func (q *Queries) GetSnapshotCodeRefs(ctx context.Context, snapshotID uuid.UUID) (*SnapshotCodeRefs, error) {
	row, err := q.db.GetSnapshotCodeRefs(ctx, snapshotID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &SnapshotCodeRefs{
		GoSymbols:      row.GoSymbols,
		JavaPackages:   row.JavaPackages,
		RustReferenced: row.RustReferenced,
		RustPresent:    row.RustPresent,
	}, nil
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

// ApplyReachabilityFromCodeRefs classifies the snapshot's dependency findings
// against a stored reference inventory. Shared by the reachability endpoint
// (fresh CI results) and the advisory scanner (a NEWLY PUBLISHED CVE on
// unchanged code gets classified from the stored refs immediately, instead of
// waiting for the next CI run). Precision is the inventory's — class-level
// for Java, crate-level for Rust — and anything unmatched stays untouched.
func (q *Queries) ApplyReachabilityFromCodeRefs(ctx context.Context, snapshotID uuid.UUID, refs SnapshotCodeRefs) (reachableCount, unreachableCount int64, err error) {
	// Narrow projection on purpose: this runs on every build's reachability
	// post AND on every daily advisory pass that matched something — never
	// load the full snapshot finding set for it.
	rows, err := q.db.ListDependencyFindingHeadsBySnapshot(ctx, snapshotID)
	if err != nil {
		return 0, 0, err
	}
	vulnerabilities := make([]Vulnerability, 0, len(rows))
	for _, row := range rows {
		vulnerability := Vulnerability{ID: row.ID, Type: "dependency"}
		if row.Ecosystem.Valid {
			ecosystem := row.Ecosystem.String
			vulnerability.Ecosystem = &ecosystem
		}
		if row.ComponentName.Valid {
			name := row.ComponentName.String
			vulnerability.ComponentName = &name
		}
		if row.AdvisoryID.Valid {
			advisoryID := row.AdvisoryID.UUID
			vulnerability.AdvisoryID = &advisoryID
		}
		vulnerability.Reachability = reachabilityPtrFromNull(row.Reachability)
		vulnerabilities = append(vulnerabilities, vulnerability)
	}

	rustReferenced := stringSet(refs.RustReferenced)
	rustPresent := stringSet(refs.RustPresent)
	goSymbols := stringSet(refs.GoSymbols)

	// Advisory-declared vulnerable symbols, loaded once for the Go findings.
	symbolsByAdvisory := map[uuid.UUID][]string{}
	if len(goSymbols) > 0 {
		advisoryIDs := []uuid.UUID{}
		seenAdvisories := map[uuid.UUID]struct{}{}
		for _, vulnerability := range vulnerabilities {
			if vulnerability.AdvisoryID == nil || vulnerability.Ecosystem == nil {
				continue
			}
			if eco := strings.ToLower(strings.TrimSpace(*vulnerability.Ecosystem)); eco != "go" && eco != "golang" {
				continue
			}
			if _, ok := seenAdvisories[*vulnerability.AdvisoryID]; ok {
				continue
			}
			seenAdvisories[*vulnerability.AdvisoryID] = struct{}{}
			advisoryIDs = append(advisoryIDs, *vulnerability.AdvisoryID)
		}
		if len(advisoryIDs) > 0 {
			ranges, err := q.db.ListAffectedRangesByAdvisoryIDs(ctx, advisoryIDs)
			if err != nil {
				return 0, 0, err
			}
			for _, affectedRange := range ranges {
				if len(affectedRange.VulnerableSymbols) > 0 {
					symbolsByAdvisory[affectedRange.AdvisoryID] = append(symbolsByAdvisory[affectedRange.AdvisoryID], affectedRange.VulnerableSymbols...)
				}
			}
		}
	}

	reachableIDs := []uuid.UUID{}
	unreachableIDs := []uuid.UUID{}
	for _, vulnerability := range vulnerabilities {
		if vulnerability.Type != "dependency" && vulnerability.Type != "container" {
			continue
		}
		if vulnerability.ComponentName == nil {
			continue
		}
		name := strings.TrimSpace(*vulnerability.ComponentName)
		ecosystem := ""
		if vulnerability.Ecosystem != nil {
			ecosystem = strings.ToLower(strings.TrimSpace(*vulnerability.Ecosystem))
		}
		switch {
		case (ecosystem == "maven" || strings.Contains(name, ":")) && len(refs.JavaPackages) > 0:
			// Maven components are group:artifact; the group id approximates
			// the package root. Class-level: the app's bytecode references a
			// package of this artifact, or provably never does.
			group := name
			if colon := strings.Index(name, ":"); colon > 0 {
				group = name[:colon]
			}
			if javaPackageReferenced(refs.JavaPackages, group) {
				reachableIDs = append(reachableIDs, vulnerability.ID)
			} else {
				unreachableIDs = append(unreachableIDs, vulnerability.ID)
			}
		case ecosystem == "cargo" || ecosystem == "crates.io":
			if _, ok := rustReferenced[name]; ok {
				reachableIDs = append(reachableIDs, vulnerability.ID)
			} else if _, ok := rustPresent[name]; ok {
				unreachableIDs = append(unreachableIDs, vulnerability.ID)
			}
		case (ecosystem == "go" || ecosystem == "golang") && vulnerability.AdvisoryID != nil:
			// Symbol-level re-derivation. Safe-monotonic on purpose, because
			// this runs repeatedly against a FROZEN snapshot as advisory data
			// evolves (OSV enrichment adds vulnerable symbols after publish):
			//   - reachable is asserted whenever the symbols now match — it
			//     PROMOTES unknown or a stale not_reachable to reachable
			//     (revealing risk is always the safe, correct direction);
			//   - not_reachable is only used to FILL an unknown — it never
			//     auto-downgrades an existing reachable verdict, so
			//     incomplete symbol data can't hide real risk. A genuine
			//     downgrade (a call removed) arrives as a fresh snapshot whose
			//     rows start unknown, classified precisely on POST.
			declared := symbolsByAdvisory[*vulnerability.AdvisoryID]
			if len(declared) == 0 {
				continue // advisory names no symbols — never guess
			}
			matched := false
			for _, symbol := range declared {
				if _, ok := goSymbols[symbol]; ok {
					matched = true
					break
				}
			}
			current := ""
			if vulnerability.Reachability != nil {
				current = *vulnerability.Reachability
			}
			switch {
			case matched && current != "reachable":
				reachableIDs = append(reachableIDs, vulnerability.ID)
			case !matched && current == "":
				unreachableIDs = append(unreachableIDs, vulnerability.ID)
			}
		}
	}

	if len(reachableIDs) > 0 {
		if reachableCount, err = q.db.SetVulnerabilityReachabilityByIDs(ctx, dbgen.SetVulnerabilityReachabilityByIDsParams{
			Reachability: dbgen.NullReachability{Reachability: dbgen.ReachabilityReachable, Valid: true},
			SnapshotID:   snapshotID,
			Ids:          reachableIDs,
		}); err != nil {
			return reachableCount, 0, err
		}
	}
	if len(unreachableIDs) > 0 {
		if unreachableCount, err = q.db.SetVulnerabilityReachabilityByIDs(ctx, dbgen.SetVulnerabilityReachabilityByIDsParams{
			Reachability: dbgen.NullReachability{Reachability: dbgen.ReachabilityNotReachable, Valid: true},
			SnapshotID:   snapshotID,
			Ids:          unreachableIDs,
		}); err != nil {
			return reachableCount, unreachableCount, err
		}
	}
	return reachableCount, unreachableCount, nil
}

// knownJavaPackageRoots maps artifacts whose packages do NOT follow the
// group-id convention. Without an entry, a used library would be wrongly
// marked not_reachable — the one direction this heuristic must never err in.
// TODO: make this external config ?
var knownJavaPackageRoots = map[string][]string{
	"com.google.guava":           {"com.google.common"},
	"jakarta.platform":           {"jakarta"},
	"org.projectlombok":          {"lombok"},
	"mysql":                      {"com.mysql"},
	"org.postgresql":             {"org.postgresql"},
	"com.fasterxml.jackson.core": {"com.fasterxml.jackson"},
}

func javaPackageReferenced(referenced []string, group string) bool {
	group = strings.ToLower(group)
	roots := append([]string{group}, knownJavaPackageRoots[group]...)
	for _, pkg := range referenced {
		pkg = strings.ToLower(pkg)
		for _, root := range roots {
			// Either direction: group "org.apache.logging.log4j" vs referenced
			// package "org.apache.logging.log4j.util", or a short group id vs
			// a deeper reference.
			if strings.HasPrefix(pkg, root) || strings.HasPrefix(root, pkg) {
				return true
			}
		}
	}
	return false
}

func stringSet(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		out[value] = struct{}{}
	}
	return out
}

// ListRepoFingerprints returns the subset of fingerprints that belongs to the
// repository. Batch triage validates against it so a caller cannot write
// acceptances for another repo's findings.
func (q *Queries) ListRepoFingerprints(ctx context.Context, repoID uuid.UUID, fingerprints []string) ([]string, error) {
	if len(fingerprints) == 0 {
		return nil, nil
	}
	return q.db.ListRepoFingerprints(ctx, dbgen.ListRepoFingerprintsParams{
		RepoID:  repoID,
		Column2: fingerprints,
	})
}

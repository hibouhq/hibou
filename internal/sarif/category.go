package sarif

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
)

// FindingCategory is the single primary inbox category defined by Hibou ADR-072
// and Fouine ADR-020. License policy and Unclassified are server-only states.
type FindingCategory string

const (
	CategorySecurity        FindingCategory = "security"
	CategoryReliability     FindingCategory = "reliability"
	CategoryPerformance     FindingCategory = "performance"
	CategoryMaintainability FindingCategory = "maintainability"
	CategoryLicensing       FindingCategory = "licensing"
	CategoryUnclassified    FindingCategory = "other"
)

// CategoryLabel formats a category for rich UI/PR or plain-text output (ADR-072).
// Machine fields, APIs, filters, and fingerprints must use FindingCategory values without emoji.
func CategoryLabel(cat FindingCategory, rich bool) string {
	switch cat {
	case CategorySecurity:
		if rich {
			return "🛡️ Security"
		}
		return "Security"
	case CategoryReliability:
		if rich {
			return "🔧 Reliability"
		}
		return "Reliability"
	case CategoryPerformance:
		if rich {
			return "⚡ Performance"
		}
		return "Performance"
	case CategoryMaintainability:
		if rich {
			return "🧹 Maintainability"
		}
		return "Maintainability"
	case CategoryLicensing:
		return "License policy"
	default:
		return "Unclassified"
	}
}

// ParseFouineConcern parses only the four author-selectable Fouine ADR-020 concerns.
// Server-only categories (`licensing`, `other`) and unknown values return false.
func ParseFouineConcern(raw string) (FindingCategory, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "security":
		return CategorySecurity, true
	case "reliability":
		return CategoryReliability, true
	case "performance":
		return CategoryPerformance, true
	case "maintainability":
		return CategoryMaintainability, true
	default:
		return CategoryUnclassified, false
	}
}

// ExtractFouineMetadata extracts `properties.fouineConcern` and `properties.fouineTags`
// from a SARIF rule descriptor's raw properties JSON without treating author tags as
// primary categories or security tags.
func ExtractFouineMetadata(props json.RawMessage) (concern string, tags []string) {
	if len(props) == 0 {
		return "", nil
	}
	var parsed struct {
		FouineConcern string   `json:"fouineConcern"`
		FouineTags    []string `json:"fouineTags"`
	}
	if err := json.Unmarshal(props, &parsed); err != nil {
		return "", nil
	}
	concern = strings.ToLower(strings.TrimSpace(parsed.FouineConcern))
	if len(parsed.FouineTags) > 0 {
		seen := make(map[string]struct{}, len(parsed.FouineTags))
		for _, t := range parsed.FouineTags {
			slug := strings.ToLower(strings.TrimSpace(t))
			if slug == "" {
				continue
			}
			// Reserved engine classification markers are never honored from author tags.
			switch slug {
			case "security", "secret", "secrets", "vulnerability", "cve", "cwe", "licensing":
				continue
			}
			if _, ok := seen[slug]; !ok {
				seen[slug] = struct{}{}
				tags = append(tags, slug)
			}
		}
	}
	return concern, tags
}

// TrustedRuleKey uniquely identifies a reviewed rule classification under ADR-072.
type TrustedRuleKey struct {
	TenantID   string
	Producer   string
	PackDigest string
	RuleID     string
}

// CategoryMapping records a verified category assignment and its audit revision.
type CategoryMapping struct {
	Category FindingCategory
	Revision int64
	Reason   string
}

// CategoryResolution holds the resolved single primary category plus audit metadata.
type CategoryResolution struct {
	Category        FindingCategory
	MappingRevision int64
	SecondaryTags   []string
	Source          string
}

// CategoryResolver resolves finding categories strictly through trusted server-side
// mappings, never trusting unverified external SARIF claims, keywords, or severity.
type CategoryResolver struct {
	trustedRules map[TrustedRuleKey]CategoryMapping
}

// NewCategoryResolver constructs a CategoryResolver with optional initial mappings.
func NewCategoryResolver(mappings map[TrustedRuleKey]CategoryMapping) *CategoryResolver {
	cp := make(map[TrustedRuleKey]CategoryMapping, len(mappings))
	for k, v := range mappings {
		cp[normalizeKey(k)] = v
	}
	return &CategoryResolver{trustedRules: cp}
}

func normalizeKey(k TrustedRuleKey) TrustedRuleKey {
	return TrustedRuleKey{
		TenantID:   strings.TrimSpace(k.TenantID),
		Producer:   strings.ToLower(strings.TrimSpace(k.Producer)),
		PackDigest: strings.ToLower(strings.TrimSpace(k.PackDigest)),
		RuleID:     strings.TrimSpace(k.RuleID),
	}
}

// ResolveInput provides all evidence needed to classify a single finding occurrence.
type ResolveInput struct {
	TenantID               string
	Producer               string
	PackDigest             string
	RuleID                 string
	ProducerVerified       bool
	IsNativeSecurity       bool // server-owned vuln, malware, or secret detector
	IsADR067LicenseBreach  bool // evaluated server-side ADR-067 distribution policy breach
	ClaimedSARIFProperties json.RawMessage
}

// Resolve determines the single authoritative primary category for a finding under ADR-072.
func (r *CategoryResolver) Resolve(in ResolveInput) CategoryResolution {
	claimedConcern, authorTags := ExtractFouineMetadata(in.ClaimedSARIFProperties)

	// 1. Server-owned dependency vulnerabilities, malware, and secrets are always security.
	if in.IsNativeSecurity {
		return CategoryResolution{
			Category:      CategorySecurity,
			SecondaryTags: authorTags,
			Source:        "native_security",
		}
	}

	// 2. Only an evaluated server-side ADR-067 policy breach produces License policy.
	if in.IsADR067LicenseBreach {
		return CategoryResolution{
			Category: CategoryLicensing,
			Source:   "adr067_policy",
		}
	}

	// 3. Unverified external uploads can never self-assert a category.
	if !in.ProducerVerified || strings.TrimSpace(in.PackDigest) == "" {
		return CategoryResolution{
			Category:      CategoryUnclassified,
			SecondaryTags: nil,
			Source:        "unverified_producer",
		}
	}

	// 4. Trusted tenant + producer + immutable pack digest + rule ID override table.
	key := normalizeKey(TrustedRuleKey{
		TenantID:   in.TenantID,
		Producer:   in.Producer,
		PackDigest: in.PackDigest,
		RuleID:     in.RuleID,
	})
	if r != nil {
		if m, ok := r.trustedRules[key]; ok {
			return CategoryResolution{
				Category:        m.Category,
				MappingRevision: m.Revision,
				SecondaryTags:   authorTags,
				Source:          "trusted_mapping",
			}
		}
	}

	// 5. Verified Fouine descriptor with one valid ADR-020 concern (never `licensing` or `other`).
	if strings.EqualFold(strings.TrimSpace(in.Producer), "fouine") {
		if cat, ok := ParseFouineConcern(claimedConcern); ok {
			return CategoryResolution{
				Category:      cat,
				SecondaryTags: authorTags,
				Source:        "verified_fouine_descriptor",
			}
		}
	}

	// 6. Unknown external rules default to Unclassified.
	return CategoryResolution{
		Category:      CategoryUnclassified,
		SecondaryTags: authorTags,
		Source:        "default_unclassified",
	}
}

// MaxRevision returns the highest mapping revision known to this resolver (at least 1).
func (r *CategoryResolver) MaxRevision() int64 {
	var maxRev int64 = 1
	if r == nil {
		return maxRev
	}
	for _, m := range r.trustedRules {
		if m.Revision > maxRev {
			maxRev = m.Revision
		}
	}
	return maxRev
}

// FindingIdentity is the immutable deduplication key defined by Hibou ADR-049.
type FindingIdentity struct {
	RepoID      string
	FindingType string
	Fingerprint string
}

// CategoryOccurrence records a finding's resolved category and mapping revision
// for a single snapshot without mutating its immutable FindingIdentity (ADR-072).
type CategoryOccurrence struct {
	RepoID                 string
	FindingType            string
	Fingerprint            string
	SnapshotID             string
	Category               FindingCategory
	Tags                   []string
	MappingRevision        int64
	EvaluatedAtRevision    int64
	RuleID                 string
	Producer               string
	PackDigest             string
	ProducerVerified       bool
	ClaimedSARIFProperties json.RawMessage
}

func (o CategoryOccurrence) identity() FindingIdentity {
	return FindingIdentity{
		RepoID:      o.RepoID,
		FindingType: o.FindingType,
		Fingerprint: o.Fingerprint,
	}
}

// CategoryHistoryStore retains per-snapshot category assignments and supports
// bounded batch backfill of Unclassified occurrences (ADR-072).
type CategoryHistoryStore struct {
	mu      sync.Mutex
	records []CategoryOccurrence
}

// NewCategoryHistoryStore constructs an empty CategoryHistoryStore.
func NewCategoryHistoryStore() *CategoryHistoryStore {
	return &CategoryHistoryStore{}
}

// RecordOccurrence appends a snapshot occurrence record without modifying prior snapshots.
func (s *CategoryHistoryStore) RecordOccurrence(occ CategoryOccurrence) {
	cp := occ
	if len(occ.Tags) > 0 {
		cp.Tags = append([]string(nil), occ.Tags...)
	}
	if len(occ.ClaimedSARIFProperties) > 0 {
		cp.ClaimedSARIFProperties = append(json.RawMessage(nil), occ.ClaimedSARIFProperties...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, cp)
}

// SnapshotOccurrences returns all occurrences recorded for (repoID, snapshotID)
// pinned to the category and mapping revision recorded at that snapshot.
func (s *CategoryHistoryStore) SnapshotOccurrences(repoID, snapshotID string) []CategoryOccurrence {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []CategoryOccurrence
	for _, rec := range s.records {
		if rec.RepoID == repoID && rec.SnapshotID == snapshotID {
			cp := rec
			if len(rec.Tags) > 0 {
				cp.Tags = append([]string(nil), rec.Tags...)
			}
			if len(rec.ClaimedSARIFProperties) > 0 {
				cp.ClaimedSARIFProperties = append(json.RawMessage(nil), rec.ClaimedSARIFProperties...)
			}
			out = append(out, cp)
		}
	}
	return out
}

// BackfillBatch reclassifies up to limit Unclassified occurrences that have not yet
// been evaluated at resolver.MaxRevision(), preserving immutable fingerprints and
// ProducerVerified provenance so unmapped entries cannot starve later batches.
func (s *CategoryHistoryStore) BackfillBatch(resolver *CategoryResolver, tenantID string, limit int) (processed int, remaining int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	targetRev := resolver.MaxRevision()
	if limit <= 0 || resolver == nil {
		for _, rec := range s.records {
			if rec.Category == CategoryUnclassified && rec.EvaluatedAtRevision < targetRev {
				remaining++
			}
		}
		return 0, remaining
	}

	for i := range s.records {
		rec := &s.records[i]
		if rec.Category != CategoryUnclassified || rec.EvaluatedAtRevision >= targetRev {
			continue
		}
		if processed >= limit {
			remaining++
			continue
		}
		res := resolver.Resolve(ResolveInput{
			TenantID:               tenantID,
			Producer:               rec.Producer,
			PackDigest:             rec.PackDigest,
			RuleID:                 rec.RuleID,
			ProducerVerified:       rec.ProducerVerified,
			ClaimedSARIFProperties: rec.ClaimedSARIFProperties,
		})
		rec.EvaluatedAtRevision = targetRev
		processed++
		if res.Category != CategoryUnclassified {
			rec.Category = res.Category
			if res.MappingRevision > rec.MappingRevision {
				rec.MappingRevision = res.MappingRevision
			} else {
				rec.MappingRevision++
			}
		}
	}
	return processed, remaining
}

// ComputeFacets computes deduplicated primary-category counts keyed by FindingIdentity.
// Each unique finding contributes to exactly one primary category regardless of secondary tags.
func ComputeFacets(occs []CategoryOccurrence) map[FindingCategory]int {
	seen := make(map[FindingIdentity]FindingCategory, len(occs))
	for _, occ := range occs {
		id := occ.identity()
		if _, exists := seen[id]; !exists {
			cat := occ.Category
			if cat == "" {
				cat = CategoryUnclassified
			}
			seen[id] = cat
		}
	}
	facets := make(map[FindingCategory]int)
	for _, cat := range seen {
		facets[cat]++
	}
	return facets
}

// ShadowComparisonReport compares legacy vs categorized gate decisions before rollout (ADR-072).
type ShadowComparisonReport struct {
	Consistent      bool
	DeltaCount      int
	AddedBlockers   []string
	RemovedBlockers []string
}

// CompareShadowRollout checks parity between legacy and categorized gate blockers and totals.
func CompareShadowRollout(legacyGateBlockers, categorizedGateBlockers []string, legacyTotal, categorizedTotal int) ShadowComparisonReport {
	legacySet := make(map[string]struct{}, len(legacyGateBlockers))
	for _, b := range legacyGateBlockers {
		legacySet[b] = struct{}{}
	}
	catSet := make(map[string]struct{}, len(categorizedGateBlockers))
	for _, b := range categorizedGateBlockers {
		catSet[b] = struct{}{}
	}

	var added, removed []string
	for b := range catSet {
		if _, ok := legacySet[b]; !ok {
			added = append(added, b)
		}
	}
	for b := range legacySet {
		if _, ok := catSet[b]; !ok {
			removed = append(removed, b)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)

	delta := categorizedTotal - legacyTotal
	return ShadowComparisonReport{
		Consistent:      delta == 0 && len(added) == 0 && len(removed) == 0,
		DeltaCount:      delta,
		AddedBlockers:   added,
		RemovedBlockers: removed,
	}
}

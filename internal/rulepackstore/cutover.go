package rulepackstore

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// TargetBranchPolicy models the managed target-branch policy that PR branches
// cannot weaken (Hibou ADR-066).
type TargetBranchPolicy struct {
	RepoID          string
	TargetBranch    string
	PolicyRevision  int64
	RequiredPacks   []string
	MinFailSeverity string
	AllowPRWeaken   bool
}

var severityRank = map[string]int{
	"note":     1,
	"low":      1,
	"warning":  2,
	"medium":   2,
	"high":     3,
	"error":    3,
	"critical": 4,
}

// ResolveEffectivePolicy enforces ADR-066 target-branch policy precedence:
// a PR branch may tighten requirements (add packs or raise fail severity)
// but cannot weaken target-branch policy unless explicitly allowed.
func ResolveEffectivePolicy(target, prRequested TargetBranchPolicy) (TargetBranchPolicy, error) {
	if strings.TrimSpace(target.RepoID) == "" || strings.TrimSpace(target.TargetBranch) == "" {
		return TargetBranchPolicy{}, errors.New("target branch policy requires repoID and targetBranch")
	}
	tSev := strings.ToLower(strings.TrimSpace(target.MinFailSeverity))
	tRank, ok := severityRank[tSev]
	if !ok {
		return TargetBranchPolicy{}, fmt.Errorf("unknown target MinFailSeverity %q", target.MinFailSeverity)
	}

	if target.AllowPRWeaken {
		eff := target
		if len(prRequested.RequiredPacks) > 0 {
			eff.RequiredPacks = append([]string(nil), prRequested.RequiredPacks...)
			sort.Strings(eff.RequiredPacks)
		}
		if s := strings.ToLower(strings.TrimSpace(prRequested.MinFailSeverity)); s != "" {
			if _, valid := severityRank[s]; !valid {
				return TargetBranchPolicy{}, fmt.Errorf("unknown PR MinFailSeverity %q", prRequested.MinFailSeverity)
			}
			eff.MinFailSeverity = s
		}
		return eff, nil
	}

	// Reject PR attempts to drop required packs.
	prSet := make(map[string]struct{}, len(prRequested.RequiredPacks))
	for _, p := range prRequested.RequiredPacks {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			prSet[trimmed] = struct{}{}
		}
	}
	if len(prRequested.RequiredPacks) > 0 {
		for _, req := range target.RequiredPacks {
			if _, present := prSet[strings.TrimSpace(req)]; !present {
				return TargetBranchPolicy{}, fmt.Errorf("PR policy cannot drop required pack %q from target branch %q", req, target.TargetBranch)
			}
		}
	}

	// Reject PR attempts to relax the fail severity threshold (lower rank = stricter).
	effSev := tSev
	if s := strings.ToLower(strings.TrimSpace(prRequested.MinFailSeverity)); s != "" {
		pRank, valid := severityRank[s]
		if !valid {
			return TargetBranchPolicy{}, fmt.Errorf("unknown PR MinFailSeverity %q", prRequested.MinFailSeverity)
		}
		if pRank > tRank {
			return TargetBranchPolicy{}, fmt.Errorf("PR policy cannot relax MinFailSeverity from %q to %q on target branch %q", tSev, s, target.TargetBranch)
		}
		effSev = s
	}

	mergedPacks := make(map[string]struct{}, len(target.RequiredPacks)+len(prRequested.RequiredPacks))
	for _, p := range target.RequiredPacks {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			mergedPacks[trimmed] = struct{}{}
		}
	}
	for _, p := range prRequested.RequiredPacks {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			mergedPacks[trimmed] = struct{}{}
		}
	}
	packs := make([]string, 0, len(mergedPacks))
	for p := range mergedPacks {
		packs = append(packs, p)
	}
	sort.Strings(packs)

	return TargetBranchPolicy{
		RepoID:          target.RepoID,
		TargetBranch:    target.TargetBranch,
		PolicyRevision:  target.PolicyRevision,
		RequiredPacks:   packs,
		MinFailSeverity: effSev,
		AllowPRWeaken:   false,
	}, nil
}

// ScanDispatchKey uniquely identifies a scan execution for deduplication under ADR-066.
type ScanDispatchKey struct {
	RepoID         string
	CommitSHA      string
	PolicyRevision int64
	StackDigest    string
}

// ScanDispatchRecord tracks the authoritative scan source for a ScanDispatchKey.
type ScanDispatchRecord struct {
	Key    ScanDispatchKey
	Source string // "ci" or "server"
	Status string // "dispatched" or "completed"
}

// ScanCoordinator prevents duplicate scans on the same (repo, commit, policy_rev, stack_digest)
// and enforces CI precedence over server-side scans (ADR-066).
type ScanCoordinator struct {
	mu      sync.Mutex
	records map[ScanDispatchKey]ScanDispatchRecord
}

// NewScanCoordinator creates an empty ScanCoordinator.
func NewScanCoordinator() *ScanCoordinator {
	return &ScanCoordinator{
		records: make(map[ScanDispatchKey]ScanDispatchRecord),
	}
}

// RegisterOrCheck registers a scan dispatch for key and source ("ci" or "server").
// Returns (shouldRun, supersededServer, err).
func (c *ScanCoordinator) RegisterOrCheck(key ScanDispatchKey, source string) (shouldRun bool, supersededServer bool, err error) {
	src := strings.ToLower(strings.TrimSpace(source))
	if src != "ci" && src != "server" {
		return false, false, fmt.Errorf("invalid scan source %q: must be ci or server", source)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	existing, exists := c.records[key]
	if !exists {
		c.records[key] = ScanDispatchRecord{Key: key, Source: src, Status: "dispatched"}
		return true, false, nil
	}
	// Allow server-side retry after a transient failure, otherwise skip duplicates or CI-owned keys.
	if existing.Source == "server" && src == "server" && existing.Status == "failed" {
		c.records[key] = ScanDispatchRecord{Key: key, Source: "server", Status: "dispatched"}
		return true, false, nil
	}
	if existing.Source == src || (existing.Source == "ci" && src == "server") {
		return false, false, nil
	}
	// CI takes precedence over an existing server scan for the same revision.
	if existing.Source == "server" && src == "ci" {
		c.records[key] = ScanDispatchRecord{Key: key, Source: "ci", Status: "dispatched"}
		return true, true, nil
	}
	return false, false, nil
}

// MarkCompleted marks an existing scan dispatch as completed for the matching source.
func (c *ScanCoordinator) MarkCompleted(key ScanDispatchKey, source string) bool {
	src := strings.ToLower(strings.TrimSpace(source))
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.records[key]
	if !ok || rec.Source != src {
		return false
	}
	rec.Status = "completed"
	c.records[key] = rec
	return true
}

// MarkFailed marks an existing scan dispatch as failed so a later retry attempt can run.
func (c *ScanCoordinator) MarkFailed(key ScanDispatchKey, source string) bool {
	src := strings.ToLower(strings.TrimSpace(source))
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.records[key]
	if !ok || rec.Source != src {
		return false
	}
	rec.Status = "failed"
	c.records[key] = rec
	return true
}

// AuthoritativeSource returns the current winning source for a ScanDispatchKey.
func (c *ScanCoordinator) AuthoritativeSource(key ScanDispatchKey) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.records[key]
	if !ok {
		return "", false
	}
	return rec.Source, true
}

// ConstructSupportStatus classifies coverage for an IaC/config construct (ADR-021 §4.5, ADR-070).
type ConstructSupportStatus string

const (
	SupportTested      ConstructSupportStatus = "tested"
	SupportPartial     ConstructSupportStatus = "partial"
	SupportUnsupported ConstructSupportStatus = "unsupported"
)

// TaskSupportEntry describes verified coverage for one construct within a task family.
type TaskSupportEntry struct {
	Family          string
	Construct       string
	Status          ConstructSupportStatus
	FallbackScanner string
}

// TaskSupportManifest is a versioned support matrix governing per-family cutover (ADR-070).
type TaskSupportManifest struct {
	Version string
	Entries []TaskSupportEntry
}

// CutoverDecision records the fail-closed scanner selection for a task family.
type CutoverDecision struct {
	Family           string
	ActiveScanner    string
	RetainedFallback bool
	RollbackReady    bool
	Reason           string
}

// EvaluateFamilyCutover switches a family to "fouine" only when scan health and
// gate parity pass and no unsupported construct lacks a documented fallback.
// Otherwise it retains legacyScanner fail-closed.
func EvaluateFamilyCutover(
	manifest TaskSupportManifest,
	family string,
	legacyScanner string,
	healthOK bool,
	gateParityOK bool,
) CutoverDecision {
	fam := strings.ToLower(strings.TrimSpace(family))
	legacy := strings.TrimSpace(legacyScanner)
	if !healthOK {
		return CutoverDecision{
			Family:           fam,
			ActiveScanner:    legacy,
			RetainedFallback: true,
			RollbackReady:    true,
			Reason:           "scan health check failed; retaining legacy scanner",
		}
	}
	if !gateParityOK {
		return CutoverDecision{
			Family:           fam,
			ActiveScanner:    legacy,
			RetainedFallback: true,
			RollbackReady:    true,
			Reason:           "gate parity check failed; retaining legacy scanner",
		}
	}

	var matched int
	var unsupported []string
	var partial []string
	for _, e := range manifest.Entries {
		if !strings.EqualFold(strings.TrimSpace(e.Family), fam) {
			continue
		}
		matched++
		switch e.Status {
		case SupportTested:
		case SupportUnsupported:
			unsupported = append(unsupported, e.Construct)
		case SupportPartial:
			if strings.TrimSpace(e.FallbackScanner) == "" && legacy == "" {
				unsupported = append(unsupported, e.Construct)
			} else {
				partial = append(partial, e.Construct)
			}
		default:
			// Unknown support status fails closed as unsupported.
			unsupported = append(unsupported, e.Construct)
		}
	}
	if matched == 0 {
		return CutoverDecision{
			Family:           fam,
			ActiveScanner:    legacy,
			RetainedFallback: true,
			RollbackReady:    true,
			Reason:           "no verified support entries in manifest; retaining legacy scanner",
		}
	}
	if len(unsupported) > 0 {
		sort.Strings(unsupported)
		return CutoverDecision{
			Family:           fam,
			ActiveScanner:    legacy,
			RetainedFallback: true,
			RollbackReady:    true,
			Reason:           fmt.Sprintf("unsupported constructs remain (%s); retaining legacy scanner", strings.Join(unsupported, ", ")),
		}
	}
	if len(partial) > 0 {
		sort.Strings(partial)
		return CutoverDecision{
			Family:           fam,
			ActiveScanner:    "fouine",
			RetainedFallback: true,
			RollbackReady:    true,
			Reason:           fmt.Sprintf("cutover active with retained fallback for partial constructs (%s)", strings.Join(partial, ", ")),
		}
	}
	return CutoverDecision{
		Family:           fam,
		ActiveScanner:    "fouine",
		RetainedFallback: false,
		RollbackReady:    true,
		Reason:           fmt.Sprintf("manifest %s verified; family switched to fouine", manifest.Version),
	}
}

// RollbackFamilyCutover deterministically restores the legacy scanner for a family.
func RollbackFamilyCutover(family, legacyScanner string) CutoverDecision {
	return CutoverDecision{
		Family:           strings.ToLower(strings.TrimSpace(family)),
		ActiveScanner:    strings.TrimSpace(legacyScanner),
		RetainedFallback: true,
		RollbackReady:    true,
		Reason:           "manual or automated rollback to legacy scanner",
	}
}

// Package presence decides, when a snapshot is processed, which findings of
// the previous snapshot of the ref were not re-checked by their producer and
// must be carried forward as still open (ADR-034 §3). It is pure: callers load
// the rows and producer runs and apply the returned plan.
package presence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/store"
)

// Producer keys of the server-side producers; SARIF producers are
// lower(tool.driver.name), the vulnerabilities.scanner_name of their rows.
const (
	ProducerSecretScanning = "secret-scanning"
	ProducerSBOMMatching   = store.ProducerSBOMMatching
)

// Reasons a finding was not re-checked, stored in presence_reason.
const (
	ReasonProducerMissing = "producer_missing"
	ReasonProducerFailed  = "producer_failed"
	ReasonProducerPending = "producer_pending"
	ReasonOutsideScope    = "outside_scope"
	ReasonPartialScope    = "partial_scope"
	ReasonPackUnverified  = "pack_unverified"
	ReasonPartialRun      = "partial_run"
	// ReasonFileSkippedPrefix is followed by the skip reason
	// ("file_skipped:timeout").
	ReasonFileSkippedPrefix = "file_skipped:"
	// ReasonAssertion: a manual or agent-filed finding, carried until a
	// decision ends it (ADR-034 §4).
	ReasonAssertion = "assertion"
	// ReasonLocationGone: an assertion whose file was deleted or renamed
	// away; still open, needs review.
	ReasonLocationGone = "location_gone"
)

// Reasons an absent, covered finding stays open as unconfirmed (ADR-034 §3).
const (
	// ReasonUnchanged: the producer covered the file, which did not change
	// since the finding was last seen.
	ReasonUnchanged = "unchanged"
	// ReasonUnchangedTrace: a taint finding whose trace files did not change
	// (ADR-036 §6); a change elsewhere does not repair the flow.
	ReasonUnchangedTrace = "unchanged_trace"
	// ReasonAbsentCount: consecutive-absence policy, not yet at its threshold.
	ReasonAbsentCount = "absent"
	// ReasonExplicitPolicy: the producer's policy is explicit; only a
	// decision resolves its findings.
	ReasonExplicitPolicy = "explicit_policy"
	// ReasonChangeUnchecked: whether the code changed could not be asked of
	// the forge this time; checked again on the next snapshot.
	ReasonChangeUnchecked = "change_unchecked"
)

// Resolution reasons (ADR-034 §3), stored in finding_resolutions.
const (
	ResolvedFixed            = "fixed"
	ResolvedFileRemoved      = "file_removed"
	ResolvedNoLongerReported = "no_longer_reported"
	ResolvedProducerChanged  = "producer_changed"
	// ResolvedProducerRetired: an org admin retired the producer (removed
	// from CI on purpose) and it did not run. A decision, not a fix.
	ResolvedProducerRetired = "producer_retired"
)

// Resolution policies (ADR-034 §5).
const (
	PolicyCoverage           = "coverage"
	PolicyConsecutiveAbsence = "consecutive-absence"
	PolicyExplicit           = "explicit"
	// PolicyRetired: the producer was removed from CI on purpose; while it
	// does not run, its findings resolve as producer_retired instead of
	// staying "not re-checked" forever. If it runs again, the usual rules
	// apply.
	PolicyRetired = "retired"
)

// DefaultAbsenceThreshold is N for consecutive-absence, and the number of
// unchanged covered scans after which an unconfirmed finding is no longer
// reported (D9).
const DefaultAbsenceThreshold = 3

// Policy is how a producer's absent findings are resolved.
type Policy struct {
	Kind      string
	Threshold int
}

// DefaultPolicy is the policy when the org set none (ADR-034 §5): agents are
// explicit — sampling makes one missing result weak evidence — everything
// else follows coverage.
func DefaultPolicy(producer string) Policy {
	if strings.HasPrefix(producer, "agent:") {
		return Policy{Kind: PolicyExplicit, Threshold: DefaultAbsenceThreshold}
	}
	return Policy{Kind: PolicyCoverage, Threshold: DefaultAbsenceThreshold}
}

// Change is what the forge says about one path between two commits.
type Change struct {
	// Known is false when the forge cannot compare at all (no compare
	// support): coverage alone then decides, as ADR-034 §3 says.
	Known   bool
	Changed bool
	// Removed: deleted, or renamed away.
	Removed bool
	// Deferred: the question was not answered this time — compare budget
	// spent, forge error or rate limit, path beyond a truncated list. Never
	// read as "coverage alone": the finding stays unconfirmed.
	Deferred bool
}

// ChangeChecker answers whether path changed between base and the current
// snapshot's commit.
type ChangeChecker func(baseCommit, path string) Change

// Options carry what the plan needs beyond the two snapshots. Zero values
// fall back to DefaultPolicy and "change unknown".
type Options struct {
	// Reporting packs for findings carried across one or more snapshots.
	FouineOrigins map[uuid.UUID][]store.ProducerRun
	Policy        func(producer string) Policy
	Changed       ChangeChecker
	// ClosedAssertions are fingerprints of manual and agent findings a
	// decision resolved or retracted (ADR-034 §4): not carried.
	ClosedAssertions map[string]bool
	// LocationScopes are the ids location fingerprints were scoped by: the
	// repository (current fallback) and the ref (an earlier one). They let
	// Plan recognise a row keyed by location (see locationKeyed).
	LocationScopes []string
	// Components are the components of the current snapshot's inventory, by
	// id. Nil when that inventory is unknown or still being assembled: the
	// rule that reads it (componentGone) is then off.
	Components map[uuid.UUID]struct{}
}

// componentGone reports that a dependency or malware finding names a
// component the current snapshot's inventory no longer holds. Matching
// advisories against an inventory cannot report a finding on a component
// that is not in it, so the finding is gone whatever the advisory scan did:
// its absence is read from the inventory, not from the scan. Without this,
// a failed or pending advisory scan carried every finding of an upgraded
// dependency forward as "not re-checked", on a version the snapshot no
// longer contains.
func (o Options) componentGone(producer string, row store.Vulnerability) bool {
	if producer != ProducerSBOMMatching || o.Components == nil || row.ComponentID == nil {
		return false
	}
	_, present := o.Components[*row.ComponentID]
	return !present
}

func (o Options) policy(producer string) Policy {
	if o.Policy == nil {
		return DefaultPolicy(producer)
	}
	policy := o.Policy(producer)
	if policy.Kind == "" {
		return DefaultPolicy(producer)
	}
	if policy.Threshold <= 0 {
		policy.Threshold = DefaultAbsenceThreshold
	}
	return policy
}

func (o Options) changed(base, path string) Change {
	if o.Changed == nil || base == "" || path == "" {
		return Change{}
	}
	return o.Changed(base, path)
}

// Carry is one previous finding to keep open in the new snapshot.
type Carry struct {
	// Source is the row in the previous snapshot (itself possibly carried).
	Source   store.Vulnerability
	Presence string
	Reason   string
	// LastSeenSnapshotID / LastSeenCommit name where the producer last
	// actually reported the finding.
	LastSeenSnapshotID uuid.UUID
	LastSeenCommit     string
	// ConsecutiveAbsences counts covered scans in a row without the finding.
	ConsecutiveAbsences int
}

// Resolution is one previous finding that is resolved in the new snapshot,
// with the evidence (ADR-034 §3).
type Resolution struct {
	Source   store.Vulnerability
	Producer string
	Reason   string
}

// Snapshot is what Plan needs about one snapshot.
type Snapshot struct {
	ID        uuid.UUID
	CommitSHA string
	Rows      []store.Vulnerability
	Runs      []store.ProducerRun
}

// ProducerOf returns the producer key that must re-check a row, or "" for
// rows no producer re-checks (manual and agent assertions, ADR-034 §4).
func ProducerOf(vuln store.Vulnerability) string {
	if vuln.Origin == string(store.FindingOriginHuman) || vuln.Origin == string(store.FindingOriginAgent) || vuln.Type == "manual" {
		return ""
	}
	switch vuln.Type {
	case "secret":
		return ProducerSecretScanning
	case "dependency", "malware":
		return ProducerSBOMMatching
	}
	return strings.ToLower(strings.TrimSpace(vuln.ScannerName))
}

// Plan decides the fate of every open produced finding of the previous
// snapshot that the current snapshot does not report (ADR-034 §3):
//   - not covered by its producer: carried, not re-checked, unless it is a
//     dependency finding whose component left the inventory (resolved);
//   - covered: resolved on evidence (file changed, file removed, producer
//     changed, N unchanged absences), otherwise carried as unconfirmed.
func Plan(previous, current Snapshot, opts Options) ([]Carry, []Resolution) {
	reported := make(map[string]struct{}, len(current.Rows))
	for _, row := range current.Rows {
		if row.Presence != "" && row.Presence != store.PresenceReported {
			continue // an existing carried row is what this plan replaces
		}
		if key := FindingKey(row); key != "" {
			reported[key] = struct{}{}
		}
	}
	// Identities reported now, to recognise a finding whose fingerprint
	// changed while it stayed put (ADR-034 §7: the switch to content
	// fingerprints re-keyed every finding of fingerprint-less scanners).
	reportedIdentities := make(map[string]string, len(current.Rows))
	for _, row := range current.Rows {
		if row.Presence != "" && row.Presence != store.PresenceReported {
			continue
		}
		if id := IdentityKey(row); id != "" {
			reportedIdentities[id] = row.Fingerprint
		}
	}
	// (producer, rule, file) groups the producer now reports under content
	// fingerprints (ADR-034 §7). A location-keyed row absent from such a group
	// will never be reported under its old key again.
	contentKeyed := make(map[string]bool)
	for _, row := range current.Rows {
		if row.Presence != "" && row.Presence != store.PresenceReported {
			continue
		}
		if group := driftGroup(row); group != "" && !locationKeyed(row, opts.LocationScopes) {
			contentKeyed[group] = true
		}
	}
	runsByProducer := groupRuns(current.Runs)
	previousRuns := groupRuns(previous.Runs)

	carries := make([]Carry, 0)
	resolutions := make([]Resolution, 0)
	seen := make(map[string]struct{})
	for _, row := range previous.Rows {
		if row.Status == "resolved" {
			continue
		}
		producer := ProducerOf(row)
		key := FindingKey(row)
		if key == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if _, ok := reported[key]; ok {
			continue
		}

		carry := Carry{
			Source:              row,
			LastSeenSnapshotID:  previous.ID,
			LastSeenCommit:      previous.CommitSHA,
			ConsecutiveAbsences: row.ConsecutiveAbsences,
		}
		if row.Presence != "" && row.Presence != store.PresenceReported {
			if row.LastSeenSnapshotID != nil {
				carry.LastSeenSnapshotID = *row.LastSeenSnapshotID
			}
			if row.LastSeenCommit != nil {
				carry.LastSeenCommit = *row.LastSeenCommit
			}
		}

		// Same finding, same line, reported under another fingerprint: it was
		// re-keyed, not fixed. Carrying the old row would show it twice; it
		// is closed as a producer-side change (its triage already moved to
		// the new fingerprint, carryTriageAcrossRekeys). This also closes the
		// duplicates carried before this rule existed.
		if producer != "" {
			if fp, ok := reportedIdentities[IdentityKey(row)]; ok && fp != row.Fingerprint {
				resolutions = append(resolutions, Resolution{Source: row, Producer: producer, Reason: ResolvedProducerChanged})
				continue
			}
			// Same for a location-keyed row whose lines moved: its key
			// cannot recur once the producer's results carry content
			// fingerprints, so carrying it only shows the finding twice, on
			// stale lines.
			if contentKeyed[driftGroup(row)] && locationKeyed(row, opts.LocationScopes) {
				resolutions = append(resolutions, Resolution{Source: row, Producer: producer, Reason: ResolvedProducerChanged})
				continue
			}
		}

		file := ptrString(row.FilePath)
		if producer == "" {
			// An assertion: nothing re-checks it, only a decision ends it.
			if opts.ClosedAssertions[row.Fingerprint] {
				continue
			}
			carry.Presence = store.PresenceNotRechecked
			carry.Reason = ReasonAssertion
			if file != "" && opts.changed(carry.LastSeenCommit, file).Removed {
				carry.Reason = ReasonLocationGone
			}
			carries = append(carries, carry)
			continue
		}
		traceFiles := TraceFiles(row)
		policy := opts.policy(producer)
		var run *store.ProducerRun
		var reason string
		var fouineOrigins []store.ProducerRun
		if IsFouine(producer) {
			fouineOrigins = previousRuns[producer]
			if row.Presence != "" && row.Presence != store.PresenceReported && row.LastSeenSnapshotID == nil {
				// Pruned history cannot prove what originally ran.
				fouineOrigins = nil
			} else if carry.LastSeenSnapshotID != previous.ID {
				fouineOrigins = opts.FouineOrigins[carry.LastSeenSnapshotID]
			}
			run, reason = fouineCoveringRun(runsByProducer[producer], producer, fouineOrigins, file, traceFiles, FindingDeps(row))
		} else {
			// A taint finding is only re-checked by a full-scope run: a partial
			// scan that saw the sink may have missed the source (ADR-036 §6).
			run, reason = coveringRun(runsByProducer[producer], file, len(traceFiles) > 0)
		}
		if run == nil {
			if policy.Kind == PolicyRetired && len(runsByProducer[producer]) == 0 {
				resolutions = append(resolutions, Resolution{Source: row, Producer: producer, Reason: ResolvedProducerRetired})
				continue
			}
			// Not re-checked by the scan, but the inventory answers: the
			// component is gone. Recorded as "fixed", the reason a completed
			// scan gives for the same finding.
			if opts.componentGone(producer, row) {
				resolutions = append(resolutions, Resolution{Source: row, Producer: producer, Reason: ResolvedFixed})
				continue
			}
			carry.Presence = store.PresenceNotRechecked
			carry.Reason = reason
			carries = append(carries, carry)
			continue
		}

		if policy.Kind == PolicyRetired {
			policy.Kind = PolicyCoverage // it ran again: the usual rules
		}
		if policy.Kind == PolicyCoverage && deterministicFouineMatch(producer, fouineOrigins, *run) {
			policy.Threshold = 1
		}
		resolve := func(reason string) {
			resolutions = append(resolutions, Resolution{Source: row, Producer: producer, Reason: reason})
		}
		unconfirmed := func(reason string) {
			carry.Presence = store.PresenceUnconfirmed
			carry.Reason = reason
			carry.ConsecutiveAbsences = row.ConsecutiveAbsences + 1
			carries = append(carries, carry)
		}

		if policy.Kind == PolicyExplicit {
			unconfirmed(ReasonExplicitPolicy)
			continue
		}
		if !IsFouine(producer) && producerChanged(previousRuns[producer], *run) {
			resolve(ResolvedProducerChanged)
			continue
		}
		if file != "" && opts.changed(carry.LastSeenCommit, file).Removed {
			resolve(ResolvedFileRemoved)
			continue
		}
		absences := row.ConsecutiveAbsences + 1
		if policy.Kind == PolicyConsecutiveAbsence {
			if absences >= policy.Threshold {
				resolve(ResolvedNoLongerReported)
			} else {
				unconfirmed(ReasonAbsentCount)
			}
			continue
		}

		// Coverage policy: the code must have changed where the finding is.
		relevant := traceFiles
		if file != "" {
			relevant = appendUnique(relevant, file)
		}
		known, changed, deferred := false, false, false
		for _, path := range relevant {
			change := opts.changed(carry.LastSeenCommit, path)
			if change.Deferred {
				deferred = true
				continue
			}
			if !change.Known {
				continue
			}
			known = true
			if change.Changed || change.Removed {
				changed = true
				break
			}
		}
		switch {
		case changed:
			resolve(ResolvedFixed)
		case deferred:
			unconfirmed(ReasonChangeUnchecked)
		case !known:
			// The forge cannot answer: coverage alone decides (ADR-034 §3).
			resolve(ResolvedFixed)
		case absences >= policy.Threshold:
			resolve(ResolvedNoLongerReported)
		case len(traceFiles) > 0:
			unconfirmed(ReasonUnchangedTrace)
		default:
			unconfirmed(ReasonUnchanged)
		}
	}
	return carries, resolutions
}

func groupRuns(runs []store.ProducerRun) map[string][]store.ProducerRun {
	out := make(map[string][]store.ProducerRun)
	for _, run := range runs {
		out[run.Producer] = append(out[run.Producer], run)
	}
	return out
}

// producerChanged: the run that covered the finding differs in version or
// ruleset from the producer's run in the previous snapshot. Both sides must
// say: an unknown version is not a change.
func producerChanged(previous []store.ProducerRun, current store.ProducerRun) bool {
	differs := func(before, after *string) bool {
		return before != nil && after != nil && *before != "" && *after != "" && *before != *after
	}
	for _, run := range previous {
		if run.Outcome == store.ProducerOutcomeFailed || run.Outcome == "" {
			continue
		}
		if differs(run.Version, current.Version) || differs(run.ConfigDigest, current.ConfigDigest) {
			return true
		}
	}
	return false
}

// IsFouine identifies producers covered by the Fouine SARIF contract.
func IsFouine(producer string) bool {
	return producer == "fouine" || producer == "sast:fouine" || producer == "iac:fouine"
}

// Only matching coverage can prove absence. A new pack could have dropped
// the rule. Ambiguous reporting stacks stay open until explicitly reviewed.
func sameReportingPack(producer string, origins []store.ProducerRun, current store.ProducerRun) bool {
	if current.ConfigDigest == nil || *current.ConfigDigest == "" {
		return false
	}
	hasPositiveCount := false
	for _, origin := range origins {
		if origin.Producer != producer || origin.Outcome == store.ProducerOutcomeFailed {
			continue
		}
		if origin.FindingCount > 0 {
			hasPositiveCount = true
			break
		}
	}
	found := false
	for _, origin := range origins {
		if origin.Producer != producer || origin.Outcome == store.ProducerOutcomeFailed {
			continue
		}
		if hasPositiveCount && origin.FindingCount <= 0 {
			continue
		}
		if origin.ConfigDigest == nil || *origin.ConfigDigest != *current.ConfigDigest {
			return false
		}
		found = true
	}
	return found
}

// deterministicFouineMatch returns true when a deterministic Fouine run
// (ADR-066 §2) has the same engineBlake3 + rulepackBlake3 digest as the
// original reporting snapshot, allowing absent findings to resolve on scan #1.
func deterministicFouineMatch(producer string, origins []store.ProducerRun, current store.ProducerRun) bool {
	if !IsFouine(producer) {
		return false
	}
	if current.Outcome == store.ProducerOutcomeFailed || current.Outcome == "" {
		return false
	}
	if current.ConfigDigest == nil || !strings.HasPrefix(*current.ConfigDigest, "fouine-det:") {
		return false
	}
	return sameReportingPack(producer, origins, current)
}

// FindingDependencies describes the scope required to re-check a Fouine finding.
type FindingDependencies struct {
	Scope     string   `json:"scope"`
	ScopePath string   `json:"scopePath,omitempty"`
	Files     []string `json:"files,omitempty"`
}

// FindingDeps reads metadata.fouine_dependencies when present.
func FindingDeps(vuln store.Vulnerability) *FindingDependencies {
	if len(vuln.Metadata) == 0 {
		return nil
	}
	var metadata struct {
		Deps *FindingDependencies `json:"fouine_dependencies"`
	}
	if err := json.Unmarshal(vuln.Metadata, &metadata); err != nil {
		return nil
	}
	return metadata.Deps
}

// fouineCoveringRun checks all candidate runs for a Fouine producer against the
// finding's exact dependency scope, allowing unrelated partial scans/skips/
// exclusions/boundaries to resolve proven-covered findings while staying
// conservative for workspace-scoped and legacy findings.
func fouineCoveringRun(
	runs []store.ProducerRun,
	producer string,
	origins []store.ProducerRun,
	file string,
	traceFiles []string,
	deps *FindingDependencies,
) (*store.ProducerRun, string) {
	if len(runs) == 0 {
		return nil, ReasonProducerMissing
	}
	file = normalizePath(file)
	effectiveScope := "workspace"
	if deps != nil {
		switch deps.Scope {
		case "file":
			effectiveScope = "file"
		case "directory":
			if len(traceFiles) == 0 {
				effectiveScope = "directory"
			}
		}
	}

	reason := ReasonProducerFailed
	for i := range runs {
		run := &runs[i]
		switch run.Outcome {
		case "":
			reason = strongerReason(reason, ReasonProducerPending)
			continue
		case store.ProducerOutcomeFailed:
			continue
		}
		if !sameReportingPack(producer, origins, *run) {
			reason = strongerReason(reason, ReasonPackUnverified)
			continue
		}
		if effectiveScope == "workspace" {
			if skip, ok := skippedReason(*run, file); ok {
				reason = strongerReason(reason, ReasonFileSkippedPrefix+skip)
				continue
			}
			if run.Scope == store.ProducerScopePartial {
				reason = strongerReason(reason, ReasonPartialScope)
				continue
			}
			if run.Outcome != store.ProducerOutcomeCompleted {
				reason = strongerReason(reason, ReasonPartialRun)
				continue
			}
			return run, ""
		}

		if hasGlobalGap(*run) {
			reason = strongerReason(reason, ReasonPartialRun)
			continue
		}

		// Collect all explicitly referenced files for this finding.
		checkFiles := make([]string, 0, 1+len(deps.Files))
		if file != "" {
			checkFiles = appendUnique(checkFiles, file)
		}
		for _, f := range deps.Files {
			nf := normalizePath(f)
			if nf != "" {
				checkFiles = appendUnique(checkFiles, nf)
			}
		}

		if effectiveScope == "file" {
			blocked := false
			for _, p := range checkFiles {
				if skip, ok := skippedReason(*run, p); ok {
					reason = strongerReason(reason, ReasonFileSkippedPrefix+skip)
					blocked = true
					break
				}
				if excludedByAny(p, run.CoverageMetadata.ExcludedPaths) {
					reason = strongerReason(reason, ReasonOutsideScope)
					blocked = true
					break
				}
				if hasBoundaryForPath(run.CoverageMetadata.Boundaries, p) {
					reason = strongerReason(reason, ReasonPartialRun)
					blocked = true
					break
				}
				if run.Scope == store.ProducerScopePartial {
					if len(run.ScopePaths) == 0 {
						reason = strongerReason(reason, ReasonPartialScope)
						blocked = true
						break
					}
					if !underAny(p, run.ScopePaths) {
						reason = strongerReason(reason, ReasonOutsideScope)
						blocked = true
						break
					}
				}
			}
			if !blocked && len(checkFiles) > 0 {
				return run, ""
			}
			if !blocked && run.Outcome == store.ProducerOutcomeCompleted && run.Scope == store.ProducerScopeFull {
				return run, ""
			}
			if !blocked {
				reason = strongerReason(reason, ReasonPartialScope)
			}
			continue
		}

		// effectiveScope == "directory"
		dir := normalizePath(deps.ScopePath)
		if dir == "" || dir == "." {
			if skip, ok := skippedReason(*run, file); ok {
				reason = strongerReason(reason, ReasonFileSkippedPrefix+skip)
				continue
			}
			if run.Scope == store.ProducerScopePartial {
				reason = strongerReason(reason, ReasonPartialScope)
				continue
			}
			if run.Outcome != store.ProducerOutcomeCompleted {
				reason = strongerReason(reason, ReasonPartialRun)
				continue
			}
			return run, ""
		}
		blocked := false
		if run.Scope == store.ProducerScopePartial {
			if len(run.ScopePaths) == 0 {
				reason = strongerReason(reason, ReasonPartialScope)
				blocked = true
			} else if !dirCoveredByScope(dir, run.ScopePaths) {
				reason = strongerReason(reason, ReasonOutsideScope)
				blocked = true
			}
		}
		if !blocked {
			for _, skipped := range run.SkippedFiles {
				sp := normalizePath(skipped.Path)
				if sp == file {
					reasonText := skipped.Reason
					if reasonText == "" {
						reasonText = "other"
					}
					reason = strongerReason(reason, ReasonFileSkippedPrefix+reasonText)
					blocked = true
					break
				}
				if pathUnderDir(sp, dir) {
					reason = strongerReason(reason, ReasonPartialRun)
					blocked = true
					break
				}
			}
		}
		if !blocked {
			for _, b := range run.CoverageMetadata.Boundaries {
				bp := normalizePath(b.Path)
				if bp == "" || pathUnderDir(bp, dir) {
					reason = strongerReason(reason, ReasonPartialRun)
					blocked = true
					break
				}
			}
		}
		if !blocked {
			for _, g := range run.CoverageMetadata.ExcludedPaths {
				if globMayAffectDir(g, dir) {
					reason = strongerReason(reason, ReasonOutsideScope)
					blocked = true
					break
				}
			}
		}
		if !blocked {
			for _, p := range checkFiles {
				if skip, ok := skippedReason(*run, p); ok {
					reason = strongerReason(reason, ReasonFileSkippedPrefix+skip)
					blocked = true
					break
				}
				if excludedByAny(p, run.CoverageMetadata.ExcludedPaths) {
					reason = strongerReason(reason, ReasonOutsideScope)
					blocked = true
					break
				}
				if hasBoundaryForPath(run.CoverageMetadata.Boundaries, p) {
					reason = strongerReason(reason, ReasonPartialRun)
					blocked = true
					break
				}
			}
		}
		if !blocked {
			return run, ""
		}
	}
	return nil, reason
}

func hasGlobalGap(run store.ProducerRun) bool {
	if run.CoverageMetadata.GlobalGap {
		return true
	}
	// Legacy fallback for rows recorded before coverage_metadata existed.
	if run.Outcome == store.ProducerOutcomePartial &&
		len(run.CoverageMetadata.ExcludedPaths) == 0 &&
		len(run.CoverageMetadata.Boundaries) == 0 &&
		len(run.SkippedFiles) == 0 &&
		run.Scope != store.ProducerScopePartial &&
		run.Detail != nil &&
		strings.TrimSpace(*run.Detail) != "" {
		return true
	}
	return false
}

func hasBoundaryForPath(boundaries []store.CoverageBoundary, file string) bool {
	for _, b := range boundaries {
		bp := normalizePath(b.Path)
		if bp == "" || bp == file {
			return true
		}
	}
	return false
}

func pathUnderDir(file, dir string) bool {
	dir = strings.TrimSuffix(normalizePath(dir), "/")
	if dir == "" || dir == "." {
		return true
	}
	file = normalizePath(file)
	return file == dir || strings.HasPrefix(file, dir+"/")
}

func dirCoveredByScope(dir string, scopePaths []string) bool {
	dir = strings.TrimSuffix(normalizePath(dir), "/")
	for _, sp := range scopePaths {
		sp = strings.TrimSuffix(normalizePath(sp), "/")
		if sp == "" || sp == "." || dir == sp || strings.HasPrefix(dir, sp+"/") {
			return true
		}
	}
	return false
}

func excludedByAny(file string, globs []string) bool {
	for _, g := range globs {
		if globMatchesPath(g, file) {
			return true
		}
	}
	return false
}

type globTokenKind uint8

const (
	globStarStarSlash globTokenKind = iota
	globStarStar
	globStar
	globQuestion
	globChar
)

type globToken struct {
	kind globTokenKind
	ch   rune
}

func normalizeGlobSlashes(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	for strings.HasPrefix(s, "./") {
		s = s[2:]
	}
	return s
}

func tokenizeGlob(pattern string) []globToken {
	runes := []rune(pattern)
	tokens := make([]globToken, 0, len(runes))
	for i := 0; i < len(runes); {
		switch {
		case runes[i] == '*' && i+1 < len(runes) && runes[i+1] == '*':
			if i+2 < len(runes) && runes[i+2] == '/' {
				tokens = append(tokens, globToken{kind: globStarStarSlash})
				i += 3
			} else {
				tokens = append(tokens, globToken{kind: globStarStar})
				i += 2
			}
		case runes[i] == '*':
			tokens = append(tokens, globToken{kind: globStar})
			i++
		case runes[i] == '?':
			tokens = append(tokens, globToken{kind: globQuestion})
			i++
		default:
			tokens = append(tokens, globToken{kind: globChar, ch: runes[i]})
			i++
		}
	}
	return tokens
}

func globEpsilonClose(state []bool, tokens []globToken, atSlashOrStart bool) {
	for t, tok := range tokens {
		if !state[t] {
			continue
		}
		switch tok.kind {
		case globStar, globStarStar:
			state[t+1] = true
		case globStarStarSlash:
			if atSlashOrStart {
				state[t+1] = true
			}
		}
	}
}

func runGlobNFA(tokens []globToken, text string) []bool {
	state := make([]bool, len(tokens)+1)
	state[0] = true
	globEpsilonClose(state, tokens, true)
	for _, ch := range text {
		next := make([]bool, len(tokens)+1)
		for t, tok := range tokens {
			if !state[t] {
				continue
			}
			switch tok.kind {
			case globStarStar:
				next[t] = true
			case globStarStarSlash:
				next[t] = true
				if ch == '/' {
					next[t+1] = true
				}
			case globStar:
				if ch != '/' {
					next[t] = true
				}
			case globQuestion:
				if ch != '/' {
					next[t+1] = true
				}
			case globChar:
				if ch == tok.ch {
					next[t+1] = true
				}
			}
		}
		globEpsilonClose(next, tokens, ch == '/')
		state = next
	}
	return state
}

// globMatchesPath matches repository-relative paths against glob patterns
// using the same linear-time token NFA as Fouine (`**/`, `**`, `*`, `?`).
func globMatchesPath(pattern, target string) bool {
	pattern = normalizeGlobSlashes(pattern)
	if pattern == "" {
		return false
	}
	target = normalizeGlobSlashes(normalizePath(target))
	tokens := tokenizeGlob(pattern)
	return runGlobNFA(tokens, target)[len(tokens)]
}

// globMayAffectDir conservatively reports whether an exclusion glob could hide
// a file inside `dir`.
func globMayAffectDir(pattern, dir string) bool {
	pattern = strings.TrimSuffix(normalizeGlobSlashes(pattern), "/")
	dir = strings.TrimSuffix(normalizeGlobSlashes(normalizePath(dir)), "/")
	if pattern == "" {
		return false
	}
	if dir == "" || dir == "." {
		return true
	}
	tokens := tokenizeGlob(pattern)
	if runGlobNFA(tokens, dir)[len(tokens)] {
		return true
	}
	for i := 0; i < len(dir); i++ {
		if dir[i] == '/' && runGlobNFA(tokens, dir[:i])[len(tokens)] {
			return true
		}
	}
	state := runGlobNFA(tokens, dir+"/")
	for t := 0; t < len(tokens); t++ {
		if state[t] {
			return true
		}
	}
	return false
}

// TraceFiles reads metadata.trace_files: the files a taint finding's code
// flows pass through.
func TraceFiles(vuln store.Vulnerability) []string {
	if len(vuln.Metadata) == 0 {
		return nil
	}
	var metadata struct {
		TraceFiles []string `json:"trace_files"`
	}
	if err := json.Unmarshal(vuln.Metadata, &metadata); err != nil {
		return nil
	}
	return metadata.TraceFiles
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(append([]string(nil), values...), value)
}

// Covered reports whether one of a producer's runs on the snapshot looked at
// a file, and when none did, why.
func Covered(runs []store.ProducerRun, file string) (bool, string) {
	run, reason := coveringRun(runs, file, false)
	return run != nil, reason
}

// coveringRun returns the first run that covered a file, or nil and why none
// did. A run covers a file when it finished (completed or partial), did not
// skip the file, had it in scope, and left no diagnostic that names no file
// (a rule that failed to load leaves the whole run in doubt). requireFull
// also rejects partial-scope runs.
func coveringRun(runs []store.ProducerRun, file string, requireFull bool) (*store.ProducerRun, string) {
	if len(runs) == 0 {
		return nil, ReasonProducerMissing
	}
	file = normalizePath(file)
	reason := ReasonProducerFailed
	for i := range runs {
		run := &runs[i]
		switch run.Outcome {
		case "":
			reason = strongerReason(reason, ReasonProducerPending)
			continue
		case store.ProducerOutcomeFailed:
			continue
		}
		if skip, ok := skippedReason(*run, file); ok {
			reason = strongerReason(reason, ReasonFileSkippedPrefix+skip)
			continue
		}
		if run.Scope == store.ProducerScopePartial {
			if requireFull || len(run.ScopePaths) == 0 {
				reason = strongerReason(reason, ReasonPartialScope)
				continue
			}
			if file == "" || !underAny(file, run.ScopePaths) {
				reason = strongerReason(reason, ReasonOutsideScope)
				continue
			}
		}
		if run.Outcome == store.ProducerOutcomePartial && run.Detail != nil && strings.TrimSpace(*run.Detail) != "" {
			reason = strongerReason(reason, ReasonPartialRun)
			continue
		}
		return run, ""
	}
	return nil, reason
}

// reasonRank orders reasons by how much they say: a named skipped file beats
// "the producer failed".
var reasonRank = map[string]int{
	ReasonProducerFailed:  1,
	ReasonProducerPending: 2,
	ReasonPackUnverified:  3,
	ReasonPartialScope:    4,
	ReasonPartialRun:      5,
	ReasonOutsideScope:    6,
}

func strongerReason(current, candidate string) string {
	rank := func(reason string) int {
		if strings.HasPrefix(reason, ReasonFileSkippedPrefix) {
			return 7
		}
		return reasonRank[reason]
	}
	if rank(candidate) > rank(current) {
		return candidate
	}
	return current
}

func skippedReason(run store.ProducerRun, file string) (string, bool) {
	if file == "" {
		return "", false
	}
	for _, skipped := range run.SkippedFiles {
		if normalizePath(skipped.Path) == file {
			reason := skipped.Reason
			if reason == "" {
				reason = "other"
			}
			return reason, true
		}
	}
	return "", false
}

func underAny(file string, paths []string) bool {
	for _, path := range paths {
		path = strings.TrimSuffix(normalizePath(path), "/")
		if path == "" || path == "." || file == path || strings.HasPrefix(file, path+"/") {
			return true
		}
	}
	return false
}

func normalizePath(path string) string {
	path = strings.TrimSpace(path)
	path = strings.TrimPrefix(path, "file://")
	for strings.HasPrefix(path, "./") {
		path = path[2:]
	}
	return path
}

// FindingKey is the identity a finding keeps across snapshots: the delta's
// key (fingerprint) scoped by type, since the unique key of a snapshot's rows
// is (type, fingerprint).
func FindingKey(vuln store.Vulnerability) string {
	fingerprint := strings.TrimSpace(vuln.Fingerprint)
	if fingerprint == "" {
		return ""
	}
	return vuln.Type + "|" + fingerprint
}

func ptrString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// ReasonText is the human wording of a presence reason, shared by the PR
// comment and the API consumers that render it server-side.
func ReasonText(reason string) string {
	switch {
	case reason == ReasonProducerMissing:
		return "did not run on this build"
	case reason == ReasonProducerFailed:
		return "failed on this build"
	case reason == ReasonProducerPending:
		return "had not finished"
	case reason == ReasonOutsideScope:
		return "scanned only part of the code, not these files"
	case reason == ReasonPartialScope:
		return "ran a partial scan without saying what it covered"
	case reason == ReasonPackUnverified:
		return "could not confirm coverage by the original Fouine rulepack"
	case reason == ReasonPartialRun:
		return "reported errors that may have skipped these findings"
	case strings.HasPrefix(reason, ReasonFileSkippedPrefix):
		return "skipped the file (" + strings.ReplaceAll(strings.TrimPrefix(reason, ReasonFileSkippedPrefix), "_", " ") + ")"
	case reason == ReasonUnchanged:
		return "disappeared, but the file did not change"
	case reason == ReasonUnchangedTrace:
		return "disappeared, but no file of its data flow changed"
	case reason == ReasonAbsentCount:
		return "absent, not yet for enough scans to resolve it"
	case reason == ReasonChangeUnchecked:
		return "disappeared; whether its code changed is checked on the next scan"
	case reason == ReasonExplicitPolicy:
		return "absent; this producer's findings are only resolved by a decision"
	case reason == ReasonAssertion:
		return "filed by a person or an agent; only an explicit decision resolves them"
	case reason == ReasonLocationGone:
		return "filed by a person or an agent; its file is gone, needs review"
	case reason == "":
		return "not re-checked since an earlier build"
	}
	return reason
}

// IdentityKey is a fingerprint-independent content identity: what the finding
// is and where it lives. Scanner name is case-normalized (SARIF driver names
// changed casing once already).
func IdentityKey(vuln store.Vulnerability) string {
	identifier := strings.TrimSpace(vuln.PrimaryIdentifierValue)
	purl := strings.TrimSpace(ptrString(vuln.ComponentPurl))
	filePath := strings.TrimSpace(ptrString(vuln.FilePath))
	// Without something that names WHAT the finding is or WHERE it lives, two
	// rows cannot be asserted identical — return no key rather than cancel
	// unrelated findings that merely share a type.
	if identifier == "" && purl == "" && filePath == "" {
		return ""
	}
	parts := []string{
		strings.ToLower(strings.TrimSpace(vuln.Type)),
		strings.ToLower(strings.TrimSpace(vuln.ScannerName)),
		identifier,
		purl,
		filePath,
	}
	if vuln.StartLine != nil {
		parts = append(parts, strconv.FormatInt(int64(*vuln.StartLine), 10))
	}
	return strings.Join(parts, "|")
}

// driftGroup is IdentityKey without the line: the (type, producer, rule,
// package, file) a finding belongs to wherever it sits in the file.
func driftGroup(vuln store.Vulnerability) string {
	identifier := strings.TrimSpace(vuln.PrimaryIdentifierValue)
	filePath := strings.TrimSpace(ptrString(vuln.FilePath))
	if identifier == "" || filePath == "" {
		return ""
	}
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(vuln.Type)),
		strings.ToLower(strings.TrimSpace(vuln.ScannerName)),
		identifier,
		strings.TrimSpace(ptrString(vuln.ComponentPurl)),
		filePath,
	}, "|")
}

// locationKeyed reports whether a row's fingerprint is the server's location
// fallback, sha256(scope/tool/rule/file/line) (sarif.ExtractFindings), for one
// of scopes: the key used for results without a producer fingerprint before
// hibou upload added content fingerprints.
func locationKeyed(vuln store.Vulnerability, scopes []string) bool {
	if vuln.StartLine == nil || len(scopes) == 0 {
		return false
	}
	tail := strings.ToLower(strings.TrimSpace(vuln.ScannerName)) + "/" + strings.TrimSpace(vuln.PrimaryIdentifierValue) + "/" +
		strings.TrimSpace(ptrString(vuln.FilePath)) + "/" + strconv.FormatInt(int64(*vuln.StartLine), 10)
	for _, scope := range scopes {
		if scope == "" {
			continue
		}
		sum := sha256.Sum256([]byte(scope + "/" + tail))
		if hex.EncodeToString(sum[:]) == vuln.Fingerprint {
			return true
		}
	}
	return false
}

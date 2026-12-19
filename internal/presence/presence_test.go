package presence

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"testing"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/store"
)

func sp(s string) *string { return &s }

func row(typ, scanner, fingerprint, file string) store.Vulnerability {
	return store.Vulnerability{Type: typ, ScannerName: scanner, Fingerprint: fingerprint, FilePath: sp(file), Status: "detected", Origin: "scanner", Presence: store.PresenceReported}
}

func completed(producer string) store.ProducerRun {
	return store.ProducerRun{Producer: producer, Outcome: store.ProducerOutcomeCompleted, Scope: store.ProducerScopeFull}
}

func carriedReasons(carries []Carry) map[string]string {
	out := map[string]string{}
	for _, carry := range carries {
		out[carry.Source.Fingerprint] = carry.Reason
	}
	return out
}

func TestPlanCarriesWhatWasNotRechecked(t *testing.T) {
	prevID := uuid.New()
	previous := Snapshot{ID: prevID, CommitSHA: "a1b2c3d", Rows: []store.Vulnerability{
		row("sast", "gosec", "still-there", "a.go"),
		row("sast", "gosec", "fixed", "b.go"),
		row("sast", "gosec", "timed-out", "big.go"),
		row("sast", "Opengrep OSS", "tool-missing", "c.go"),
		row("secret", "gitleaks", "secret", "config.yml"),
		row("dependency", "trivy", "dep", ""),
		row("sast", "gosec", "already-resolved", "d.go"),
		{Type: "manual", Fingerprint: "assertion", Status: "detected", Origin: "human"},
	}}
	previous.Rows[6].Status = "resolved"
	current := Snapshot{ID: uuid.New(), CommitSHA: "e4f5a6b",
		Rows: []store.Vulnerability{row("sast", "gosec", "still-there", "a.go")},
		Runs: []store.ProducerRun{
			{Producer: "gosec", Outcome: store.ProducerOutcomePartial, Scope: store.ProducerScopeFull,
				SkippedFiles: []store.SkippedFile{{Path: "./big.go", Reason: "timeout"}}},
			// Incremental secret scan: partial, no paths.
			{Producer: ProducerSecretScanning, Outcome: store.ProducerOutcomePartial, Scope: store.ProducerScopePartial, Detail: sp("incremental scan")},
			// Advisory scan still running.
			{Producer: ProducerSBOMMatching, Outcome: ""},
		},
	}

	carries, _ := Plan(previous, current, Options{})
	got := carriedReasons(carries)
	want := map[string]string{
		"timed-out":    "file_skipped:timeout",
		"tool-missing": ReasonProducerMissing,
		"secret":       ReasonPartialScope,
		"dep":          ReasonProducerPending,
		"assertion":    ReasonAssertion, // ADR-034 §4: carried until decided
	}
	if len(got) != len(want) {
		t.Fatalf("carried = %v, want %v", got, want)
	}
	for fingerprint, reason := range want {
		if got[fingerprint] != reason {
			t.Errorf("%s: reason %q, want %q", fingerprint, got[fingerprint], reason)
		}
	}
	for _, carry := range carries {
		if carry.LastSeenSnapshotID != prevID || carry.LastSeenCommit != "a1b2c3d" || carry.Presence != store.PresenceNotRechecked {
			t.Fatalf("carry = %+v", carry)
		}
	}
}

// A row carried again keeps pointing at where it was last really reported.
func TestPlanKeepsLastSeenAcrossCarries(t *testing.T) {
	origin := uuid.New()
	carried := row("sast", "gosec", "fp", "a.go")
	carried.Presence = store.PresenceNotRechecked
	carried.LastSeenSnapshotID = &origin
	carried.LastSeenCommit = sp("0ldc0mm")
	carries, _ := Plan(Snapshot{ID: uuid.New(), CommitSHA: "middle", Rows: []store.Vulnerability{carried}}, Snapshot{ID: uuid.New()}, Options{})
	if len(carries) != 1 || carries[0].LastSeenSnapshotID != origin || carries[0].LastSeenCommit != "0ldc0mm" {
		t.Fatalf("carries = %+v", carries)
	}
}

func TestCovered(t *testing.T) {
	partial := store.ProducerRun{Producer: "p", Outcome: store.ProducerOutcomePartial, Scope: store.ProducerScopePartial, ScopePaths: []string{"src/", "./pkg/x.go"}}
	cases := []struct {
		name   string
		runs   []store.ProducerRun
		file   string
		ok     bool
		reason string
	}{
		{"no run", nil, "a.go", false, ReasonProducerMissing},
		{"failed", []store.ProducerRun{{Outcome: store.ProducerOutcomeFailed}}, "a.go", false, ReasonProducerFailed},
		{"full completed", []store.ProducerRun{completed("p")}, "a.go", true, ""},
		{"partial in dir scope", []store.ProducerRun{partial}, "src/main.go", true, ""},
		{"partial in file scope", []store.ProducerRun{partial}, "pkg/x.go", true, ""},
		{"partial outside scope", []store.ProducerRun{partial}, "srcx/main.go", false, ReasonOutsideScope},
		{"pathless diagnostic", []store.ProducerRun{{Outcome: store.ProducerOutcomePartial, Scope: store.ProducerScopeFull, Detail: sp("rule failed to load")}}, "a.go", false, ReasonPartialRun},
		{"one of two artifacts covers", []store.ProducerRun{{Outcome: store.ProducerOutcomeFailed}, completed("p")}, "a.go", true, ""},
	}
	for _, tc := range cases {
		ok, reason := Covered(tc.runs, tc.file)
		if ok != tc.ok || reason != tc.reason {
			t.Errorf("%s: got (%v, %q), want (%v, %q)", tc.name, ok, reason, tc.ok, tc.reason)
		}
	}
}

func changes(byPath map[string]Change) ChangeChecker {
	return func(_, path string) Change {
		if change, ok := byPath[path]; ok {
			return change
		}
		return Change{Known: true}
	}
}

func resolutionReasons(resolutions []Resolution) map[string]string {
	out := map[string]string{}
	for _, resolution := range resolutions {
		out[resolution.Source.Fingerprint] = resolution.Reason
	}
	return out
}

// Covered and absent: resolved on evidence, otherwise unconfirmed (ADR-034 §3).
func TestPlanResolutionRules(t *testing.T) {
	taint := row("sast", "opengrep oss", "taint-other-change", "Executor.java")
	taint.Metadata = []byte(`{"trace_files":["Controller.java","Executor.java"]}`)
	taintFixed := row("sast", "opengrep oss", "taint-source-change", "Executor2.java")
	taintFixed.Metadata = []byte(`{"trace_files":["Controller2.java","Executor2.java"]}`)
	aged := row("sast", "gosec", "aged", "same.go")
	aged.Presence = store.PresenceUnconfirmed
	aged.ConsecutiveAbsences = 2
	agedCommit := "c0ffee"
	aged.LastSeenCommit = &agedCommit
	previous := Snapshot{ID: uuid.New(), CommitSHA: "base", Rows: []store.Vulnerability{
		row("sast", "gosec", "edited", "edited.go"),
		row("sast", "gosec", "untouched", "same.go"),
		row("sast", "gosec", "deleted-file", "gone.go"),
		aged,
		taint,
		taintFixed,
		row("sast", "agent:7", "agent-finding", "x.go"),
		row("sast", "noisy", "noisy", "n.go"),
	}, Runs: []store.ProducerRun{
		{Producer: "gosec", Outcome: store.ProducerOutcomeCompleted, Scope: store.ProducerScopeFull, Version: sp("2.21.0")},
	}}
	current := Snapshot{ID: uuid.New(), CommitSHA: "head", Runs: []store.ProducerRun{
		{Producer: "gosec", Outcome: store.ProducerOutcomeCompleted, Scope: store.ProducerScopeFull, Version: sp("2.21.0")},
		{Producer: "opengrep oss", Outcome: store.ProducerOutcomeCompleted, Scope: store.ProducerScopeFull},
		{Producer: "agent:7", Outcome: store.ProducerOutcomeCompleted, Scope: store.ProducerScopeFull},
		{Producer: "noisy", Outcome: store.ProducerOutcomeCompleted, Scope: store.ProducerScopeFull},
	}}
	opts := Options{
		Changed: changes(map[string]Change{
			"edited.go":        {Known: true, Changed: true},
			"gone.go":          {Known: true, Removed: true},
			"Controller2.java": {Known: true, Changed: true},
			"Main.java":        {Known: true, Changed: true},
		}),
		Policy: func(producer string) Policy {
			if producer == "noisy" {
				return Policy{Kind: PolicyConsecutiveAbsence, Threshold: 2}
			}
			return Policy{}
		},
	}
	carries, resolutions := Plan(previous, current, opts)

	wantResolved := map[string]string{
		"edited":              ResolvedFixed,
		"deleted-file":        ResolvedFileRemoved,
		"aged":                ResolvedNoLongerReported, // third unchanged covered scan
		"taint-source-change": ResolvedFixed,            // a trace file changed, not the sink
	}
	gotResolved := resolutionReasons(resolutions)
	if len(gotResolved) != len(wantResolved) {
		t.Fatalf("resolved = %v, want %v", gotResolved, wantResolved)
	}
	for fingerprint, reason := range wantResolved {
		if gotResolved[fingerprint] != reason {
			t.Errorf("%s resolved as %q, want %q", fingerprint, gotResolved[fingerprint], reason)
		}
	}
	wantCarried := map[string]string{
		"untouched":          ReasonUnchanged,
		"taint-other-change": ReasonUnchangedTrace,
		"agent-finding":      ReasonExplicitPolicy,
		"noisy":              ReasonAbsentCount,
	}
	got := carriedReasons(carries)
	if len(got) != len(wantCarried) {
		t.Fatalf("carried = %v, want %v", got, wantCarried)
	}
	for _, carry := range carries {
		if got[carry.Source.Fingerprint] != wantCarried[carry.Source.Fingerprint] || carry.Presence != store.PresenceUnconfirmed || carry.ConsecutiveAbsences != 1 {
			t.Errorf("carry %s = %+v", carry.Source.Fingerprint, carry)
		}
	}
}

func TestPlanProducerChangedAndPartialTaint(t *testing.T) {
	taint := row("sast", "opengrep oss", "taint", "Sink.java")
	taint.Metadata = []byte(`{"trace_files":["Source.java","Sink.java"]}`)
	previous := Snapshot{ID: uuid.New(), CommitSHA: "base",
		Rows: []store.Vulnerability{row("sast", "gosec", "renamed-rule", "a.go"), taint},
		Runs: []store.ProducerRun{{Producer: "gosec", Outcome: store.ProducerOutcomeCompleted, Scope: store.ProducerScopeFull, Version: sp("2.21.0")}},
	}
	current := Snapshot{ID: uuid.New(), CommitSHA: "head", Runs: []store.ProducerRun{
		{Producer: "gosec", Outcome: store.ProducerOutcomeCompleted, Scope: store.ProducerScopeFull, Version: sp("2.22.0")},
		// Partial run that saw the sink: not enough for a taint finding.
		{Producer: "opengrep oss", Outcome: store.ProducerOutcomePartial, Scope: store.ProducerScopePartial, ScopePaths: []string{"Sink.java"}},
	}}
	carries, resolutions := Plan(previous, current, Options{Changed: changes(map[string]Change{"a.go": {Known: true, Changed: true}})})
	if got := resolutionReasons(resolutions); got["renamed-rule"] != ResolvedProducerChanged || len(got) != 1 {
		t.Fatalf("resolutions = %v", got)
	}
	if got := carriedReasons(carries); got["taint"] != ReasonPartialScope || len(got) != 1 {
		t.Fatalf("carried = %v", got)
	}
}

func TestPlanAssertions(t *testing.T) {
	gone := store.Vulnerability{Type: "manual", Fingerprint: "file-deleted", FilePath: sp("old.go"), Status: "detected", Origin: "agent"}
	previous := Snapshot{ID: uuid.New(), CommitSHA: "base", Rows: []store.Vulnerability{
		{Type: "manual", Fingerprint: "open", Status: "detected", Origin: "human"},
		{Type: "manual", Fingerprint: "retracted", Status: "detected", Origin: "agent"},
		gone,
	}}
	carries, resolutions := Plan(previous, Snapshot{ID: uuid.New(), CommitSHA: "head"}, Options{
		ClosedAssertions: map[string]bool{"retracted": true},
		Changed:          changes(map[string]Change{"old.go": {Known: true, Removed: true}}),
	})
	if len(resolutions) != 0 {
		t.Fatalf("assertions are never resolved by absence: %+v", resolutions)
	}
	got := carriedReasons(carries)
	if len(got) != 2 || got["open"] != ReasonAssertion || got["file-deleted"] != ReasonLocationGone {
		t.Fatalf("carried = %v", got)
	}
}

// An unanswered change question (budget, forge error, truncated list) never
// resolves a finding; a forge that cannot compare at all lets coverage decide.
func TestPlanDeferredChangeStaysUnconfirmed(t *testing.T) {
	previous := Snapshot{ID: uuid.New(), CommitSHA: "base", Rows: []store.Vulnerability{
		row("sast", "gosec", "deferred", "a.go"),
	}}
	current := Snapshot{ID: uuid.New(), CommitSHA: "head", Runs: []store.ProducerRun{completed("gosec")}}
	carries, resolutions := Plan(previous, current, Options{Changed: func(string, string) Change { return Change{Deferred: true} }})
	if len(resolutions) != 0 || len(carries) != 1 || carries[0].Reason != ReasonChangeUnchecked {
		t.Fatalf("deferred = carries %+v resolutions %+v", carries, resolutions)
	}
	_, resolutions = Plan(previous, current, Options{Changed: func(string, string) Change { return Change{} }})
	if len(resolutions) != 1 || resolutions[0].Reason != ResolvedFixed {
		t.Fatalf("no compare support: coverage alone decides: %+v", resolutions)
	}
}

// A retired producer that does not run resolves its findings as retired; if
// it runs again, the usual rules apply.
func TestPlanRetiredProducer(t *testing.T) {
	previous := Snapshot{ID: uuid.New(), CommitSHA: "base", Rows: []store.Vulnerability{row("sast", "oldtool", "f", "a.go")}}
	retired := Options{Policy: func(string) Policy { return Policy{Kind: PolicyRetired} }}
	carries, resolutions := Plan(previous, Snapshot{ID: uuid.New(), CommitSHA: "head"}, retired)
	if len(carries) != 0 || len(resolutions) != 1 || resolutions[0].Reason != ResolvedProducerRetired {
		t.Fatalf("retired and absent: carries %+v resolutions %+v", carries, resolutions)
	}
	running := Snapshot{ID: uuid.New(), CommitSHA: "head", Runs: []store.ProducerRun{completed("oldtool")}}
	retired.Changed = func(string, string) Change { return Change{Known: true} }
	carries, resolutions = Plan(previous, running, retired)
	if len(resolutions) != 0 || len(carries) != 1 || carries[0].Reason != ReasonUnchanged {
		t.Fatalf("retired but running again: carries %+v resolutions %+v", carries, resolutions)
	}
}

// A finding re-keyed in place (same rule, file and line, new fingerprint — the
// switch to content fingerprints, ADR-034 §7) is closed, not carried: carrying
// it showed every such finding twice. Duplicates carried before the rule
// existed close the same way.
func TestPlanClosesRekeyedFindings(t *testing.T) {
	at := func(fingerprint string, line int32) store.Vulnerability {
		r := row("sast", "gosec", fingerprint, "internal/objstore/filesystem.go")
		r.PrimaryIdentifierValue = "G304"
		r.StartLine = &line
		return r
	}
	alreadyCarried := at("old-carried", 84)
	alreadyCarried.Presence = store.PresenceUnconfirmed

	previous := Snapshot{ID: uuid.New(), CommitSHA: "a1", Rows: []store.Vulnerability{
		at("old-location-hash", 84), // re-keyed by this upload
		alreadyCarried,              // duplicate carried by an earlier upload
		at("new-content-hash", 84),
		at("moved-away", 12), // different line: not the same finding
	}}
	current := Snapshot{ID: uuid.New(), CommitSHA: "b2",
		Rows: []store.Vulnerability{at("new-content-hash", 84)},
		Runs: []store.ProducerRun{completed("gosec")},
	}
	carries, resolutions := Plan(previous, current, Options{Changed: changes(map[string]Change{
		"internal/objstore/filesystem.go": {Known: true, Changed: false},
	})})

	got := resolutionReasons(resolutions)
	for _, fp := range []string{"old-location-hash", "old-carried"} {
		if got[fp] != ResolvedProducerChanged {
			t.Errorf("%s: resolution %q, want %q", fp, got[fp], ResolvedProducerChanged)
		}
	}
	carried := carriedReasons(carries)
	if _, ok := carried["old-location-hash"]; ok {
		t.Error("re-keyed finding must not be carried")
	}
	if _, ok := carried["moved-away"]; !ok {
		if _, resolved := got["moved-away"]; !resolved {
			t.Error("a finding on another line must follow the usual rules (carried or resolved), not vanish")
		}
	}
	if got["moved-away"] == ResolvedProducerChanged {
		t.Error("a finding on another line is not a re-key")
	}
}

// Existing duplicates (a dbgen file that grew between scans): rows keyed by
// location (ref-scoped, as an earlier server did) carried on their old lines
// next to the same findings reported under content fingerprints. They are
// closed; a location-keyed row in a group the producer still keys by location
// is not.
func TestPlanClosesLocationKeyedRowsOfContentKeyedGroups(t *testing.T) {
	locationFP := func(scope, rule, file string, line int32) string {
		sum := sha256.Sum256([]byte(scope + "/gosec/" + rule + "/" + file + "/" + strconv.Itoa(int(line))))
		return hex.EncodeToString(sum[:])
	}
	at := func(fingerprint, rule, file string, line int32, presence string) store.Vulnerability {
		r := row("sast", "gosec", fingerprint, file)
		r.PrimaryIdentifierValue = rule
		r.StartLine = &line
		r.Presence = presence
		return r
	}
	const api, other = "internal/store/dbgen/api_keys.sql.go", "other.go"
	oldDup := at(locationFP("ref-1", "G101", api, 166), "G101", api, 166, store.PresenceUnconfirmed)
	stillLocation := at(locationFP("repo-1", "G104", other, 3), "G104", other, 3, store.PresenceReported)

	previous := Snapshot{ID: uuid.New(), CommitSHA: "a1", Rows: []store.Vulnerability{
		oldDup,
		at("content-181", "G101", api, 181, store.PresenceReported),
		stillLocation,
		at(locationFP("repo-1", "G104", other, 9), "G104", other, 9, store.PresenceReported),
	}}
	current := Snapshot{ID: uuid.New(), CommitSHA: "b2",
		Rows: []store.Vulnerability{
			at("content-181", "G101", api, 181, store.PresenceReported),
			// G104 in other.go is still keyed by location (e.g. no source at upload).
			at(locationFP("repo-1", "G104", other, 9), "G104", other, 9, store.PresenceReported),
		},
		Runs: []store.ProducerRun{completed("gosec")},
	}
	opts := Options{LocationScopes: []string{"repo-1", "ref-1"}, Changed: changes(map[string]Change{
		api:   {Known: false},
		other: {Known: false},
	})}
	carries, resolutions := Plan(previous, current, opts)

	if got := resolutionReasons(resolutions)[oldDup.Fingerprint]; got != ResolvedProducerChanged {
		t.Errorf("location-keyed duplicate: resolution %q, want %q", got, ResolvedProducerChanged)
	}
	if got := resolutionReasons(resolutions)[stillLocation.Fingerprint]; got == ResolvedProducerChanged {
		t.Error("a group still keyed by location must not be closed as a re-key")
	}
	if _, carried := carriedReasons(carries)[oldDup.Fingerprint]; carried {
		t.Error("the duplicate must not be carried again")
	}
	// Without scopes the rule cannot tell location keys apart: no closing.
	if got := resolutionReasons(func() []Resolution { _, r := Plan(previous, current, Options{}); return r }())[oldDup.Fingerprint]; got == ResolvedProducerChanged {
		t.Error("without LocationScopes nothing may be closed as a re-key")
	}
}

// A dependency finding whose component left the inventory is resolved even
// when the advisory scan failed or never ran: the inventory is the evidence.
// A finding on a component still present stays "not re-checked".
func TestPlanResolvesFindingsOfComponentsGoneFromInventory(t *testing.T) {
	upgraded, kept, other := uuid.New(), uuid.New(), uuid.New()
	dep := func(typ, fingerprint string, component *uuid.UUID) store.Vulnerability {
		v := row(typ, "osv", fingerprint, "")
		v.FilePath = nil
		v.ComponentID = component
		return v
	}
	previous := Snapshot{ID: uuid.New(), CommitSHA: "a1b2c3d", Rows: []store.Vulnerability{
		dep("dependency", "on-upgraded", &upgraded),
		dep("malware", "malware-on-upgraded", &upgraded),
		dep("dependency", "on-kept", &kept),
		dep("dependency", "no-component", nil),
		// Same component id, but not the advisory matcher's finding.
		{Type: "sast", ScannerName: "gosec", Fingerprint: "sast", FilePath: sp("a.go"), Status: "detected", Origin: "scanner", Presence: store.PresenceReported, ComponentID: &upgraded},
	}}
	inventory := map[uuid.UUID]struct{}{kept: {}, other: {}}

	for name, runs := range map[string][]store.ProducerRun{
		"scan failed":  {{Producer: ProducerSBOMMatching, Outcome: store.ProducerOutcomeFailed, Scope: store.ProducerScopeFull}},
		"scan pending": {{Producer: ProducerSBOMMatching, Outcome: ""}},
		"scan missing": nil,
	} {
		t.Run(name, func(t *testing.T) {
			current := Snapshot{ID: uuid.New(), CommitSHA: "e4f5a6b", Runs: runs}
			carries, resolutions := Plan(previous, current, Options{Components: inventory})

			resolved := resolutionReasons(resolutions)
			if len(resolved) != 2 || resolved["on-upgraded"] != ResolvedFixed || resolved["malware-on-upgraded"] != ResolvedFixed {
				t.Errorf("resolutions = %v, want both findings of the removed component as fixed", resolved)
			}
			carried := carriedReasons(carries)
			for _, fingerprint := range []string{"on-kept", "no-component", "sast"} {
				if _, ok := carried[fingerprint]; !ok {
					t.Errorf("%s must stay carried, got carries %v", fingerprint, carried)
				}
			}
			if len(carried) != 3 {
				t.Errorf("carries = %v, want exactly the three findings the inventory says nothing about", carried)
			}
			for _, carry := range carries {
				if carry.Presence != store.PresenceNotRechecked {
					t.Errorf("%s carried as %s, want not re-checked", carry.Source.Fingerprint, carry.Presence)
				}
			}
		})
	}

	// Inventory unknown: nothing is inferred, everything stays carried.
	carries, resolutions := Plan(previous, Snapshot{ID: uuid.New(), CommitSHA: "e4f5a6b"}, Options{})
	if len(resolutions) != 0 || len(carries) != 5 {
		t.Errorf("without an inventory: %d resolutions, %d carries; want 0 and 5", len(resolutions), len(carries))
	}
}

func TestFouineDeterministicResolvesOnFirstScan(t *testing.T) {
	file := "src/app.go"
	digest := "fouine-det:" + "aaaa" + ":" + "bbbb"
	vuln := store.Vulnerability{
		ID:          uuid.New(),
		Status:      "detected",
		Presence:    store.PresenceReported,
		ScannerName: "fouine",
		Fingerprint: "fp-1",
		FilePath:    &file,
	}
	prevRun := store.ProducerRun{
		Producer:     "fouine",
		Scope:        store.ProducerScopeFull,
		Outcome:      store.ProducerOutcomeCompleted,
		ConfigDigest: &digest,
	}
	currRun := store.ProducerRun{
		Producer:     "fouine",
		Scope:        store.ProducerScopeFull,
		Outcome:      store.ProducerOutcomeCompleted,
		ConfigDigest: &digest,
	}

	previous := Snapshot{ID: uuid.New(), CommitSHA: "c1", Rows: []store.Vulnerability{vuln}, Runs: []store.ProducerRun{prevRun}}
	current := Snapshot{ID: uuid.New(), CommitSHA: "c2", Runs: []store.ProducerRun{currRun}}
	unchanged := func(string, string) Change { return Change{Known: true, Changed: false} }

	carries, resolutions := Plan(previous, current, Options{Changed: unchanged})
	if len(carries) != 0 || len(resolutions) != 1 || resolutions[0].Reason != ResolvedNoLongerReported {
		t.Fatalf("deterministic fouine: carries=%+v resolutions=%+v, want 1 ResolvedNoLongerReported on scan #1", carries, resolutions)
	}

	// Non-deterministic run stays unconfirmed until threshold (3).
	nonDet := "custom-config"
	previous.Runs[0].ConfigDigest = &nonDet
	current.Runs[0].ConfigDigest = &nonDet
	carries, resolutions = Plan(previous, current, Options{Changed: unchanged})
	if len(resolutions) != 0 || len(carries) != 1 || carries[0].Presence != store.PresenceUnconfirmed {
		t.Fatalf("non-deterministic run: carries=%+v resolutions=%+v", carries, resolutions)
	}
}

func TestFouinePerFindingDependenciesAndMixedRuns(t *testing.T) {
	packA := "fouine-det:" + "aaaa" + ":" + "bbbb"
	packB := "fouine-det:" + "aaaa" + ":" + "cccc"
	mkFinding := func(fp, file, depsJSON string) store.Vulnerability {
		v := row("sast", "fouine", fp, file)
		if depsJSON != "" {
			v.Metadata = []byte(depsJSON)
		}
		return v
	}

	origSnapID := uuid.New()
	fileOK := mkFinding("file-ok", "app.go", `{"fouine_dependencies":{"scope":"file","files":["app.go"]}}`)
	fileSkipped := mkFinding("file-skipped", "slow.go", `{"fouine_dependencies":{"scope":"file","files":["slow.go"]}}`)
	fileExcluded := mkFinding("file-excluded", "vendor/lib.go", `{"fouine_dependencies":{"scope":"file","files":["vendor/lib.go"]}}`)
	dirOK := mkFinding("dir-ok", "k8s-a/pod.yaml", `{"fouine_dependencies":{"scope":"directory","scopePath":"k8s-a","files":["k8s-a/pod.yaml"]}}`)
	dirBlocked := mkFinding("dir-blocked", "k8s-b/pod.yaml", `{"fouine_dependencies":{"scope":"directory","scopePath":"k8s-b","files":["k8s-b/pod.yaml"]}}`)
	wsFinding := mkFinding("ws", "infra/main.tf", `{"fouine_dependencies":{"scope":"workspace","files":["infra/main.tf"]}}`)
	legacyFinding := mkFinding("legacy", "old.go", "")

	prev := Snapshot{
		ID:        origSnapID,
		CommitSHA: "c1",
		Rows:      []store.Vulnerability{fileOK, fileSkipped, fileExcluded, dirOK, dirBlocked, wsFinding, legacyFinding},
		Runs: []store.ProducerRun{
			{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeCompleted, ConfigDigest: &packA, FindingCount: 7},
			// A 0-finding sibling run with another pack must not poison the reporting pack check.
			{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeCompleted, ConfigDigest: &packB, FindingCount: 0},
		},
	}
	currRun := store.ProducerRun{
		Producer:     "fouine",
		Scope:        store.ProducerScopePartial,
		ScopePaths:   []string{"app.go", "slow.go", "vendor/lib.go", "k8s-a", "k8s-b", "infra/main.tf", "old.go"},
		Outcome:      store.ProducerOutcomePartial,
		ConfigDigest: &packA,
		SkippedFiles: []store.SkippedFile{{Path: "slow.go", Reason: "timeout"}},
		CoverageMetadata: store.ProducerCoverageMetadata{
			ExcludedPaths: []string{"vendor/**"},
			Boundaries:    []store.CoverageBoundary{{ID: "fouine.boundary.invalid_kubernetes_yaml", Path: "k8s-b/broken.yaml"}},
		},
	}
	// Mixed runs: failed/other-pack runs before matching run + unrelated gosec run.
	curr := Snapshot{
		ID:        uuid.New(),
		CommitSHA: "c2",
		Runs: []store.ProducerRun{
			{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeFailed, ConfigDigest: &packA},
			{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeCompleted, ConfigDigest: &packB},
			currRun,
			{Producer: "gosec", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeCompleted},
		},
	}
	changed := func(string, string) Change { return Change{Known: true, Changed: false} }
	carries, resolutions := Plan(prev, curr, Options{Changed: changed})

	resolved := resolutionReasons(resolutions)
	if len(resolved) != 2 || resolved["file-ok"] != ResolvedNoLongerReported || resolved["dir-ok"] != ResolvedNoLongerReported {
		t.Fatalf("resolved = %v, want file-ok and dir-ok", resolved)
	}
	carried := carriedReasons(carries)
	for _, fp := range []string{"file-skipped", "file-excluded", "dir-blocked", "ws", "legacy"} {
		if _, ok := carried[fp]; !ok {
			t.Fatalf("%s must stay carried, got %v", fp, carried)
		}
	}
	if carried["file-skipped"] != "file_skipped:timeout" {
		t.Fatalf("file-skipped reason = %q, want file_skipped:timeout", carried["file-skipped"])
	}
	if carried["file-excluded"] != ReasonOutsideScope {
		t.Fatalf("file-excluded reason = %q, want outside_scope", carried["file-excluded"])
	}

	// GlobalGap blocks even file-scoped findings.
	globalRun := currRun
	globalRun.CoverageMetadata.GlobalGap = true
	_, resGlobal := Plan(prev, Snapshot{ID: uuid.New(), CommitSHA: "c3", Runs: []store.ProducerRun{globalRun}}, Options{Changed: changed})
	if len(resGlobal) != 0 {
		t.Fatalf("GlobalGap must block resolution, got %+v", resGlobal)
	}

	// Carried deterministic finding resolves on scan #1 when original pack returns.
	carriedRow := fileOK
	carriedRow.Presence = store.PresenceNotRechecked
	carriedRow.LastSeenSnapshotID = &origSnapID
	middleSnap := Snapshot{
		ID:        uuid.New(),
		CommitSHA: "mid",
		Rows:      []store.Vulnerability{carriedRow},
		Runs:      []store.ProducerRun{{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeCompleted, ConfigDigest: &packB}},
	}
	restoredSnap := Snapshot{
		ID:        uuid.New(),
		CommitSHA: "restored",
		Runs:      []store.ProducerRun{{Producer: "fouine", Scope: store.ProducerScopeFull, Outcome: store.ProducerOutcomeCompleted, ConfigDigest: &packA}},
	}
	opts := Options{
		Changed:       changed,
		FouineOrigins: map[uuid.UUID][]store.ProducerRun{origSnapID: prev.Runs},
	}
	cRestored, rRestored := Plan(middleSnap, restoredSnap, opts)
	if len(cRestored) != 0 || len(rRestored) != 1 || rRestored[0].Reason != ResolvedNoLongerReported {
		t.Fatalf("restored deterministic pack: carries=%+v resolved=%+v", cRestored, rRestored)
	}
}

func TestGlobParityWithFouine(t *testing.T) {
	matchCases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"test/**.go", "test/a/b.go", true},
		{"test/**.go", "test/a.go", true},
		{"**k8s/pod.yaml", "a/myk8s/pod.yaml", true},
		{"**/testdata/**", "testdata/x.go", true},
		{"**/testdata/**", "a/b/testdata/x.go", true},
		{"**/testdata/**", "mytestdata/x.go", false},
		{"a/**/b.go", "a/b.go", true},
		{"a/**/b.go", "a/cb.go", false},
		{"*.yaml", "k8s/pod.yaml", false},
		{"*.yaml", "pod.yaml", true},
		{"app[1].yaml", "app[1].yaml", true},
		{"app[1].yaml", "app1.yaml", false},
	}
	for _, tc := range matchCases {
		if got := globMatchesPath(tc.pattern, tc.target); got != tc.want {
			t.Errorf("globMatchesPath(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}

	dirCases := []struct {
		pattern string
		dir     string
		want    bool
	}{
		{"services", "services/k8s", true},
		{"services/**", "services/k8s", true},
		{"services/other/**", "services/k8s", false},
		{"**/testdata/**", "services/testdata", true},
		{"*.yaml", "k8s", false},
		{"**/policy.yaml", "k8s", true},
		{"k8s_other/**", "k8s", false},
	}
	for _, tc := range dirCases {
		if got := globMayAffectDir(tc.pattern, tc.dir); got != tc.want {
			t.Errorf("globMayAffectDir(%q, %q) = %v, want %v", tc.pattern, tc.dir, got, tc.want)
		}
	}
}

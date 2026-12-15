package notices

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

const lgplText = "GNU Lesser General Public License\nVersion 2.1\nCopyright (c) 2001 Example\n"

func parityInput() Input {
	return Input{
		Components: []Component{
			{Purl: "pkg:npm/both@1.0.0", Name: "both", Version: "1.0.0", Ecosystem: "npm"},
			{Purl: "pkg:npm/plain@2.0.0", Name: "plain", Version: "2.0.0", Ecosystem: "npm"},
			{Purl: "pkg:cargo/conflict@0.3.0", Name: "conflict", Version: "0.3.0", Ecosystem: "cargo"},
			{Purl: "pkg:npm/no-text@4.0.0", Name: "no-text", Version: "4.0.0", Ecosystem: "npm"},
			{Purl: "pkg:npm/absent@5.0.0", Name: "absent", Version: "5.0.0", Ecosystem: "npm"},
		},
		Evidence: map[string]Evidence{
			"pkg:npm/both@1.0.0": {Found: true, Declared: "MIT OR Apache-2.0", Files: []File{
				{Path: "LICENSE-MIT", Text: mitText}, {Path: "LICENSE-APACHE", Text: apacheText + "Copyright 2020 Both Authors\n"}}},
			"pkg:npm/plain@2.0.0":      {Found: true, Declared: "MIT", Files: []File{{Path: "LICENSE", Text: mitText}}},
			"pkg:cargo/conflict@0.3.0": {Found: true, Declared: "MIT", Files: []File{{Path: "COPYING", Text: lgplText}}},
			"pkg:npm/no-text@4.0.0":    {Found: true, Declared: "MIT"},
		},
	}
}

// The CLI collects evidence and calls Build; the server reads stored evidence
// and calls Build. Both paths must give the same bytes and the same blocking
// reasons for the same evidence, in both formats and whatever the input order.
func TestBuildParityBetweenCollectedAndSuppliedEvidence(t *testing.T) {
	in := parityInput()
	in.Draft = true
	for _, format := range []string{FormatMarkdown, FormatText} {
		supplied, err := Build(in, fakeClassifier{}, format)
		if err != nil {
			t.Fatal(err)
		}

		// CLI path: the same evidence reached through collectors.
		collected := in
		collected.Evidence = Collect(in.Components, []Collector{fakeCollector(in.Evidence)})
		viaCollect, err := Build(collected, fakeClassifier{}, format)
		if err != nil {
			t.Fatal(err)
		}

		// Server path: the evidence went through JSON storage and the
		// components arrive in another order.
		raw, err := json.Marshal(in.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		stored := Input{Draft: true, Evidence: map[string]Evidence{}}
		if err := json.Unmarshal(raw, &stored.Evidence); err != nil {
			t.Fatal(err)
		}
		for i := len(in.Components) - 1; i >= 0; i-- {
			stored.Components = append(stored.Components, in.Components[i])
		}
		viaStore, err := Build(stored, fakeClassifier{}, format)
		if err != nil {
			t.Fatal(err)
		}

		for name, other := range map[string]Output{"collected": viaCollect, "stored": viaStore} {
			if other.Rendered != supplied.Rendered {
				t.Errorf("%s %s: rendered notices differ from the supplied path", format, name)
			}
			if strings.Join(other.Blocking, "\n") != strings.Join(supplied.Blocking, "\n") {
				t.Errorf("%s %s: blocking reasons differ:\n%v\n%v", format, name, other.Blocking, supplied.Blocking)
			}
		}
		// Generate with the collectors directly is the pre-existing path.
		legacy := Generate(in.Components, Options{Collectors: []Collector{fakeCollector(in.Evidence)}, Classifier: fakeClassifier{}})
		legacyRendered, err := Render(legacy, format)
		if err != nil {
			t.Fatal(err)
		}
		if legacyRendered != supplied.Rendered {
			t.Errorf("%s: Generate and Build disagree", format)
		}
	}
}

// ADR-064 §3: override, then licence files, then declaration.
func TestBuildPrecedenceConflictsAndMissingText(t *testing.T) {
	in := parityInput()
	out, err := Build(in, fakeClassifier{}, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	byPurl := map[string]Entry{}
	for _, e := range out.Document.Entries {
		byPurl[e.Purl] = e
	}

	// Two files matching both alternatives corroborate the declared OR.
	if got := byPurl["pkg:npm/both@1.0.0"]; got.License != "MIT OR Apache-2.0" || len(got.Gaps) != 0 {
		t.Errorf("corroborated OR: license %q gaps %v", got.License, got.Gaps)
	}
	// A file matching the declaration keeps it, with no gap.
	if got := byPurl["pkg:npm/plain@2.0.0"]; got.License != "MIT" || got.Source != SourcePackage || len(got.Gaps) != 0 {
		t.Errorf("corroborated: license %q source %q gaps %v", got.License, got.Source, got.Gaps)
	}
	// A file the declaration does not name outranks it; nothing is dropped.
	conflict := byPurl["pkg:cargo/conflict@0.3.0"]
	if conflict.License != "LGPL-2.1-only AND MIT" {
		t.Errorf("conflict: license %q, want file licence before the declaration", conflict.License)
	}
	if kinds := gapKinds(out.Document, "pkg:cargo/conflict@0.3.0"); !strings.Contains(kinds, GapDisagreement) {
		t.Errorf("conflict: gaps %q, want a disagreement", kinds)
	}
	// A declaration with no licence text is a gap, not a pass.
	if kinds := gapKinds(out.Document, "pkg:npm/no-text@4.0.0"); !strings.Contains(kinds, GapNoLicenseFile) {
		t.Errorf("missing text: gaps %q", kinds)
	}
	// No evidence at all.
	if kinds := gapKinds(out.Document, "pkg:npm/absent@5.0.0"); !strings.Contains(kinds, GapNotFound) {
		t.Errorf("absent: gaps %q", kinds)
	}

	want := []string{
		"absent 5.0.0 (pkg:npm/absent@5.0.0): " + GapNotFound,
		"conflict 0.3.0 (pkg:cargo/conflict@0.3.0): " + GapDisagreement,
		"no-text 4.0.0 (pkg:npm/no-text@4.0.0): " + GapNoLicenseFile,
	}
	for _, prefix := range want {
		found := false
		for _, reason := range out.Blocking {
			found = found || strings.HasPrefix(reason, prefix)
		}
		if !found {
			t.Errorf("blocking reasons %v lack %q", out.Blocking, prefix)
		}
	}
	for i := 1; i < len(out.Blocking); i++ {
		if out.Blocking[i-1] > out.Blocking[i] {
			t.Fatalf("blocking reasons are not sorted: %v", out.Blocking)
		}
	}

	// An override outranks the files and closes the disagreement.
	in.Overrides = []Override{{Purl: "pkg:cargo/conflict@0.3.0", License: "LGPL-2.1-only", Reason: "checked upstream"}}
	out, err = Build(in, fakeClassifier{}, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range out.Document.Entries {
		if e.Purl == "pkg:cargo/conflict@0.3.0" && (e.License != "LGPL-2.1-only" || e.Source != SourceOverride) {
			t.Errorf("override: license %q source %q", e.License, e.Source)
		}
	}
	if kinds := gapKinds(out.Document, "pkg:cargo/conflict@0.3.0"); strings.Contains(kinds, GapDisagreement) {
		t.Errorf("override: disagreement still reported: %q", kinds)
	}

	// A declared conjunction is not erased by one matching file.
	partial, err := Build(Input{
		Components: []Component{{Purl: "pkg:npm/pair@1.0.0", Name: "pair", Version: "1.0.0", Ecosystem: "npm"}},
		Evidence: map[string]Evidence{"pkg:npm/pair@1.0.0": {Found: true, Declared: "MIT AND Apache-2.0",
			Files: []File{{Path: "LICENSE", Text: mitText}}}},
	}, fakeClassifier{}, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if got := partial.Document.Entries[0]; got.License != "MIT AND Apache-2.0" {
		t.Errorf("partial corroboration: license %q, want the declared conjunction kept", got.License)
	}
	if kinds := gapKinds(partial.Document, "pkg:npm/pair@1.0.0"); !strings.Contains(kinds, GapUnknown) {
		t.Errorf("partial corroboration: gaps %q, want the missing Apache-2.0 text reported", kinds)
	}
}

type recordingCollector struct{ modules []string }

func (*recordingCollector) Handles(Component) bool { return true }
func (r *recordingCollector) Collect(c Component) Evidence {
	r.modules = append(r.modules, c.Module)
	return Evidence{Found: true}
}

func TestCollectValidatesBeforeAccessAndUsesCanonicalModule(t *testing.T) {
	r := new(recordingCollector)
	Collect([]Component{
		{Purl: "a", Module: "z"}, {Purl: "a", Module: "a"},
		{Purl: "b", Module: "../other"}, {Purl: "c", Module: `\outside`},
		{Purl: "d", Module: "/outside"}, {Purl: "e", Module: `C:\external`},
	}, []Collector{r})
	if len(r.modules) != 1 || r.modules[0] != "a" {
		t.Fatalf("collector read modules %v", r.modules)
	}
}

type countingClassifier struct {
	fakeClassifier
	calls int
}

func (c *countingClassifier) Classify(text []byte) (string, float64) {
	c.calls++
	return c.fakeClassifier.Classify(text)
}

func TestBuildSharesImmutableEvidence(t *testing.T) {
	in := parityInput()
	before, _ := json.Marshal(in)
	for range 4 {
		t.Run("reader", func(t *testing.T) {
			t.Parallel()
			c := new(countingClassifier)
			if _, err := Build(in, c, FormatText); err != nil {
				t.Fatal(err)
			}
			if c.calls != 3 {
				t.Fatalf("classified %d texts, want 3 distinct texts", c.calls)
			}
			after, _ := json.Marshal(in)
			if string(before) != string(after) {
				t.Fatal("Build mutated its input")
			}
		})
	}
}

func TestBuildReusesOnlyMatchingClassifierResults(t *testing.T) {
	const p = "pkg:npm/example@1"
	for _, version := range []string{"fake", "old", ""} {
		c := new(countingClassifier)
		file := File{Text: mitText, Path: "LICENSE", License: "MIT", ClassifiedBy: version}
		if version != "fake" {
			file.License = "ISC"
		}
		in := Input{Components: []Component{{Purl: p}}, Evidence: map[string]Evidence{p: StoredEvidence("verified", nil, []File{file})}}
		out, err := Build(in, c, FormatText)
		if err != nil || out.Document.Entries[0].License != "MIT" || (c.calls == 0) != (version == "fake") {
			t.Fatalf("version %q: %d calls, err=%v", version, c.calls, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := BuildContext(ctx, in, c, FormatText); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled: %v", err)
		}
	}
}

func TestDefaultBuildRetainsReasonsWithoutRendering(t *testing.T) {
	in := parityInput()
	in.Draft = true
	full, err := Build(in, fakeClassifier{}, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(full.Rendered, "DRAFT") {
		t.Fatal("missing draft warning")
	}
	in.Draft = false
	blocked, err := Build(in, fakeClassifier{}, FormatMarkdown)
	if err != nil || blocked.Rendered != "" || blocked.Document == nil || len(blocked.Blocking) == 0 || !slices.Equal(full.Blocking, blocked.Blocking) {
		t.Fatalf("default result: %v %v", blocked.Blocking, err)
	}
	if got := JoinDeclared([]string{"MIT OR ISC", " MIT OR ISC ", ""}); got != "MIT OR ISC" {
		t.Fatalf("duplicate declaration changed expression: %q", got)
	}
}

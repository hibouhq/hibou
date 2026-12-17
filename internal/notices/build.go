package notices

import (
	"context"
	"path"
	"sort"
	"strings"
)

// Input is everything a notices document depends on (ADR-064 §1). Collecting
// evidence is a separate step: the CLI reads local package caches with
// Collect, the server reads stored recovery evidence. Build is the only path
// from an Input to a document, so identical inputs give identical bytes
// whoever supplied them.
type Input struct {
	// Draft allows rendering an incomplete document with a visible warning.
	Draft      bool
	Components []Component
	// Evidence is keyed by purl. A component with no entry was not found.
	Evidence  map[string]Evidence
	Overrides []Override
	Included  []Included
	Policy    *PolicyInput
}

// Output is the result of Build.
type Output struct {
	Document       *Document
	Rendered       string
	Contaminations []Contamination
	// Blocking lists every gap and contamination line, sorted. It is
	// empty when the document is complete and compliant.
	Blocking []string
}

// Build concludes and renders the document for an Input. It performs no I/O.
func Build(in Input, classifier Classifier, format string) (Output, error) {
	return BuildContext(context.Background(), in, classifier, format)
}

// BuildContext stops between packages if the request is cancelled.
func BuildContext(ctx context.Context, in Input, classifier Classifier, format string) (Output, error) {
	if err := ctx.Err(); err != nil {
		return Output{}, err
	}
	doc, err := generate(ctx, in.Components, Options{
		Collectors: []Collector{supplied(in.Evidence)},
		Classifier: classifier,
		Overrides:  in.Overrides,
		Included:   in.Included,
	})
	if err != nil {
		return Output{}, err
	}
	gapBlocking := doc.BlockingReasons()
	out := Output{
		Document:       doc,
		Contaminations: evaluateContaminations(doc, in.Policy),
		Blocking:       append([]string{}, gapBlocking...),
	}
	for _, c := range out.Contaminations {
		out.Blocking = append(out.Blocking, ContaminationBlockingLine(c))
	}
	sort.Strings(out.Blocking)
	allowPreview := in.Policy != nil && in.Policy.AllowContaminatedPreview
	if len(out.Contaminations) > 0 && !allowPreview {
		return out, nil
	}
	if !in.Draft && !allowPreview && len(gapBlocking) > 0 {
		return out, nil
	}
	out.Rendered, err = Render(doc, format)
	if err != nil {
		return Output{}, err
	}
	if len(out.Contaminations) > 0 {
		if strings.EqualFold(format, FormatText) || strings.EqualFold(format, "txt") {
			out.Rendered = "DO NOT DISTRIBUTE: UNRESOLVED LICENSE CONTAMINATION\n\n" + out.Rendered
		} else {
			out.Rendered = "<!-- DO NOT DISTRIBUTE: UNRESOLVED LICENSE CONTAMINATION -->\n\n" + out.Rendered
		}
	}
	return out, ctx.Err()
}

// Collect runs the collectors once per distinct purl and returns what they
// found, in the form Build takes. The first collector that handles a
// component and finds it wins, as in Generate.
func Collect(components []Component, collectors []Collector) map[string]Evidence {
	out := map[string]Evidence{}
	for _, c := range canonicalComponents(components) {
		if !validModule(c.Module) {
			continue
		}
		var evidence Evidence
		for _, collector := range collectors {
			if !collector.Handles(c) {
				continue
			}
			evidence = collector.Collect(c)
			if evidence.Found {
				break
			}
		}
		out[c.Purl] = evidence
	}
	return out
}

// supplied serves evidence gathered beforehand.
type supplied map[string]Evidence

func (s supplied) Handles(Component) bool { return true }

func (s supplied) Collect(c Component) Evidence { return s[c.Purl] }

// BlockingReason formats one diagnostic for both CLI and API clients.
func (entry Entry) BlockingReason(gap Gap) string {
	label := strings.TrimSpace(entry.Name + " " + entry.Version)
	return label + " (" + entry.Purl + "): " + gap.Kind + ": " + gap.Message
}

// BlockingReasons lists every gap of the document as "name version (purl):
// kind: message", sorted, so two documents built from the same evidence
// report the same lines.
func (d *Document) BlockingReasons() []string {
	var out []string
	for i := range d.Entries {
		entry := &d.Entries[i]
		for _, gap := range entry.Gaps {
			out = append(out, entry.BlockingReason(gap))
		}
	}
	sort.Strings(out)
	return out
}

// StoredEvidence builds the evidence of a package from texts kept outside a
// package cache, such as licence files recovered from a verified archive. It
// applies the rules of the local collectors: files sorted by path, NOTICE
// files kept apart, an empty file reported and not used.
func StoredEvidence(location string, declared []string, files []File) Evidence {
	evidence := Evidence{Location: location, Declared: JoinDeclared(declared)}
	sorted := append([]File{}, files...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Path != sorted[j].Path {
			return sorted[i].Path < sorted[j].Path
		}
		return sorted[i].Text < sorted[j].Text
	})
	var issues []string
	for _, f := range sorted {
		name := path.Base(f.Path)
		if strings.TrimSpace(f.Text) == "" {
			issues = append(issues, "empty evidence file "+name)
			continue
		}
		if isNoticeFile(name) {
			evidence.Notice = joinNotices(evidence.Notice, f.Text)
			continue
		}
		evidence.Files = append(evidence.Files, f)
	}
	evidence.Issues = uniqueSorted(issues)
	evidence.Found = evidence.Declared != "" || len(evidence.Files) > 0 || evidence.Notice != ""
	return evidence
}

// JoinDeclared turns independent declared expressions into one: every
// declaration applies, so they are joined with AND, each compound expression
// in parentheses. The result does not depend on the input order.
func JoinDeclared(expressions []string) string {
	parts := make([]string, 0, len(expressions))
	expressions = uniqueSorted(expressions)
	for _, expression := range expressions {
		expression = strings.TrimSpace(expression)
		if expression == "" {
			continue
		}
		upper := " " + strings.ToUpper(expression) + " "
		if len(expressions) > 1 && (strings.Contains(upper, " OR ") || strings.Contains(upper, " AND ")) {
			expression = "(" + expression + ")"
		}
		parts = append(parts, expression)
	}
	return strings.Join(parts, " AND ")
}

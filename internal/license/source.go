package license

import (
	_ "embed"
	"strings"
)

// SPDX identifiers from spdx-license-ids 3.0.23 (CC0-1.0).
// Refresh by sorting the unique union of index.json and deprecated.json
// from https://github.com/jslicense/spdx-license-ids, one ID per line.
// This is an offline vocabulary, independent of which IDs we categorize.
//
//go:embed spdx-ids.txt
var spdxIDs string

var listedIDs = func() map[string]string {
	ids := make(map[string]string, strings.Count(spdxIDs, "\n"))
	for id := range strings.Lines(spdxIDs) {
		id = strings.TrimSpace(id)
		ids[strings.ToLower(id)] = id
	}
	return ids
}()

// Only rewrite deprecated IDs whose base and successors are all in the
// pinned list. Keep the distinction between version-only and later versions.
var legacyIDs = func() map[string]string {
	aliases := map[string]string{}
	for key, id := range listedIDs {
		base, ok := strings.CutSuffix(key, "-only")
		if !ok || listedIDs[base] == "" {
			continue
		}
		if later := listedIDs[base+"-or-later"]; later != "" {
			aliases[base] = id
			aliases[base+"+"] = later
		}
	}
	return aliases
}()

var oldSpelling = func() map[string]string {
	old := make(map[string]string, len(legacyIDs))
	for legacy, current := range legacyIDs {
		old[strings.ToLower(current)] = legacy
	}
	return old
}()

func legacySpelling(id string) string {
	base, tail, with := strings.Cut(strings.ToLower(id), " with ")
	old := oldSpelling[base]
	if old != "" && with {
		return old + " with " + tail
	}
	return old
}

func canonicalAtom(id string) string {
	if current := legacyIDs[strings.ToLower(id)]; current != "" {
		return current
	}
	return id
}

func missingID(id string) bool {
	switch strings.ToLower(id) {
	case "", "unknown", "noassertion", "none":
		return true
	}
	return false
}

// NormalizeSourceLicenses preserves independent entries and unrecognized
// terms. The ecosystem determines legacy syntax. A source label alone can
// never authorize a rewrite, even when the producer usually emits Cargo data.
func NormalizeSourceLicenses(_ string, ecosystem string, raw []string) []string {
	cargo := strings.EqualFold(strings.TrimSpace(ecosystem), "cargo")
	normalized := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		id := NormalizeID(entry)
		if missingID(id) {
			continue
		}
		if cargo && strings.Contains(id, "/") && len(id) <= maxExpressionBytes {
			id = normalizeCargoChoice(id)
		}
		key := strings.ToLower(id)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		normalized = append(normalized, id)
	}
	return normalized
}

func normalizeCargoChoice(id string) string {
	parts := strings.Split(id, "/")
	for i, part := range parts {
		atom := canonicalAtom(strings.TrimSpace(part))
		listed := listedIDs[strings.ToLower(atom)]
		if listed == "" {
			return id
		}
		parts[i] = listed
	}
	return strings.Join(parts, " OR ")
}

// ListedExpression checks that every operand in a registry declaration is
// a listed SPDX license. Unknown exceptions require separate evidence.
func ListedExpression(id string) bool {
	return listedNode(parseExpression(id))
}

func listedNode(node exprNode) bool {
	switch n := node.(type) {
	case exprID:
		return listedIDs[strings.ToLower(canonicalAtom(n.raw))] != ""
	case exprOp:
		for _, child := range n.children {
			if !listedNode(child) {
				return false
			}
		}
		return len(n.children) > 0
	}
	return false
}

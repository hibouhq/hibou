package repoconfig

import (
	"fmt"
	"testing"
)

func TestProductMatcherScale5000Tags100Streams(t *testing.T) {
	const numStreams = 100
	const tagsPerStream = 50

	products := make([]ProductConfig, 0, numStreams+1)
	for i := range numStreams {
		id := fmt.Sprintf("stream-%03d", i)
		products = append(products, ProductConfig{
			ID:           id,
			Name:         fmt.Sprintf("Service Stream %03d", i),
			Tags:         TagPatterns{id + "/v*"},
			Distribution: "proprietary-distributed",
			Paths:        []string{"services/" + id + "/**"},
		})
	}
	// Shorter catch-all pattern must lose on specificity to every stream-NNN/v*.
	products = append(products, ProductConfig{
		ID:           "root-cli",
		Name:         "Root CLI",
		Tags:         TagPatterns{"v*"},
		Distribution: "oss-permissive",
	})

	cfg := &RepoConfig{
		Version:     CurrentVersion,
		ProductsSet: true,
		Products:    products,
	}
	matcher, err := cfg.CompileProductMatcher()
	if err != nil {
		t.Fatalf("CompileProductMatcher(101 products): %v", err)
	}

	assign := make(map[string]string, numStreams*tagsPerStream+tagsPerStream)
	for pass := range 2 {
		for i := range numStreams {
			wantID := fmt.Sprintf("stream-%03d", i)
			for j := range tagsPerStream {
				tag := fmt.Sprintf("%s/v1.0.%d", wantID, j)
				gotID, matched, matchErr := matcher.Match(tag)
				if matchErr != nil {
					t.Fatalf("Match(%q): %v", tag, matchErr)
				}
				if !matched || gotID != wantID {
					t.Fatalf("Match(%q) = (%q, %v), want (%q, true)", tag, gotID, matched, wantID)
				}
				if pass == 0 {
					assign[tag] = gotID
				} else if assign[tag] != gotID {
					t.Fatalf("non-deterministic Match(%q): %q vs %q", tag, assign[tag], gotID)
				}
			}
		}
		for j := range tagsPerStream {
			tag := fmt.Sprintf("v2.0.%d", j)
			gotID, matched, matchErr := matcher.Match(tag)
			if matchErr != nil || !matched || gotID != "root-cli" {
				t.Fatalf("catch-all Match(%q) = (%q, %v, %v), want (root-cli, true, nil)", tag, gotID, matched, matchErr)
			}
		}
	}

	if len(assign) != 5000 {
		t.Fatalf("assigned tag count = %d, want 5000", len(assign))
	}
	if !MatchProductPath(products[42].Paths, "services/stream-042/cmd/main.go") {
		t.Fatal("expected stream-042 path to match")
	}
	if MatchProductPath(products[42].Paths, "services/stream-043/cmd/main.go") {
		t.Fatal("unrelated stream path should not match stream-042")
	}
}

package repoconfig

import (
	"errors"
	"strings"
	"testing"
)

func TestProductsMatchingOrderSpecificityAndTies(t *testing.T) {
	forward := `version: 1
products:
  - id: platform
    tags: "platform/*"
    distribution: proprietary-network
  - id: agent
    tags: ["platform/agent-v*", "platform/agent-v1.0.0"]
    distribution: proprietary-distributed
    paths: ["cmd/agent/**"]
    notices:
      path: cmd/agent/THIRD_PARTY_NOTICES.md
`
	reversed := `version: 1
products:
  - id: agent
    tags: ["platform/agent-v*", "platform/agent-v1.0.0"]
    distribution: proprietary-distributed
    paths: ["cmd/agent/**"]
    notices:
      path: cmd/agent/THIRD_PARTY_NOTICES.md
  - id: platform
    tags: "platform/*"
    distribution: proprietary-network
`
	for name, raw := range map[string]string{"forward": forward, "reversed": reversed} {
		cfg, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("%s parse: %v", name, err)
		}
		m, err := cfg.CompileProductMatcher()
		if err != nil {
			t.Fatalf("%s compile: %v", name, err)
		}
		for tag, want := range map[string]string{
			"platform/agent-v1.0.0": "agent",
			"platform/agent-v2.1.0": "agent",
			"platform/api-v1.0.0":   "platform",
		} {
			got, ok, err := m.Match(tag)
			if err != nil || !ok || got != want {
				t.Fatalf("%s match(%q) = (%q, %v, %v), want (%q, true, nil)", name, tag, got, ok, err, want)
			}
		}
		if _, ok, err := m.Match("v1.0.0"); err != nil || ok {
			t.Fatalf("%s unmatched tag = (%v, %v), want false", name, ok, err)
		}
	}

	// Equal-prefix tie across distinct products must return ErrAmbiguousProductTag.
	tied, err := Parse([]byte(`version: 1
products:
  - id: alpha
    tags: "rel-*a"
  - id: beta
    tags: "rel-*"
`))
	if err != nil {
		t.Fatal(err)
	}
	tm, err := tied.CompileProductMatcher()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tm.Match("rel-1a"); !errors.Is(err, ErrAmbiguousProductTag) {
		t.Fatalf("tied match error = %v, want ErrAmbiguousProductTag", err)
	}
}

func TestOmittedProductsVsEmptyProducts(t *testing.T) {
	omitted, err := Parse([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if omitted.ProductsSet {
		t.Fatal("omitted products must leave ProductsSet false")
	}
	om, err := omitted.CompileProductMatcher()
	if err != nil {
		t.Fatal(err)
	}
	if id, ok, err := om.Match("v1.2.3"); err != nil || !ok || id != DefaultProductID {
		t.Fatalf("omitted match = (%q, %v, %v)", id, ok, err)
	}

	disabled, err := Parse([]byte("version: 1\nproducts: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !disabled.ProductsSet {
		t.Fatal("products: [] must set ProductsSet true")
	}
	dm, err := disabled.CompileProductMatcher()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := dm.Match("v1.2.3"); err != nil || ok {
		t.Fatalf("products: [] matched v1.2.3: %v %v", ok, err)
	}
}

func TestProductsValidationRejectsRegexDuplicateAndUnsafePaths(t *testing.T) {
	cases := map[string]string{
		"regex": `version: 1
products:
  - id: app
    tags: "re:^v\\d+$"
`,
		"refs prefix": `version: 1
products:
  - id: app
    tags: "refs/tags/v*"
`,
		"duplicate across products": `version: 1
products:
  - id: a
    tags: "v*"
  - id: b
    tags: "v*"
`,
		"unsafe path": `version: 1
products:
  - id: a
    tags: "v*"
    paths: ["../outside/**"]
`,
		"git notices path": `version: 1
products:
  - id: a
    tags: "v*"
    notices:
      path: ".git/hooks/x"
`,
		"nested git notices path": `version: 1
products:
  - id: a
    tags: "v*"
    notices:
      path: "sub/.git/hooks/x"
`,
		"uppercase git notices path": `version: 1
products:
  - id: a
    tags: "v*"
    notices:
      path: ".GIT/hooks/x"
`,
		"unsafe sbom_covers": `version: 1
products:
  - id: a
    tags: "v*"
    sbom_covers: ["/abs/**"]
`,
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}

	validSBOM, err := Parse([]byte(`version: 1
products:
  - id: cloud
    tags: "cloud-v*"
    paths: ["cmd/cloud/**", "site/**"]
    sbom_covers: ["site/**"]
`))
	if err != nil {
		t.Fatalf("valid sbom_covers rejected: %v", err)
	}
	if len(validSBOM.Products) != 1 || len(validSBOM.Products[0].SBOMCovers) != 1 || validSBOM.Products[0].SBOMCovers[0] != "site/**" {
		t.Fatalf("unexpected parsed sbom_covers: %+v", validSBOM.Products)
	}
}

func TestMatchProductPath(t *testing.T) {
	if !MatchProductPath(nil, "cmd/agent/go.mod") {
		t.Fatal("empty patterns should match whole repo")
	}
	patterns := []string{"cmd/agent/**", "pkg/shared/**"}
	if !MatchProductPath(patterns, "./cmd/agent/go.mod") {
		t.Fatal("expected cmd/agent/go.mod to match")
	}
	if MatchProductPath(patterns, "cmd/server/go.mod") {
		t.Fatal("unexpected match for cmd/server/go.mod")
	}
}

func TestPreviewLegacyConfig(t *testing.T) {
	legacy := []byte(`version: 1
product:
  name: "Acme Agent"
  purl: "pkg:generic/acme/agent"
  cpe: "cpe:2.3:a:acme:agent:*"
releases:
  tag_pattern: "^agent-v\\d+\\.\\d+\\.\\d+$"
notices:
  overrides:
    - purl: "pkg:npm/foo@1.0.0"
      license: MIT
      reason: "verified"
`)
	preview, err := PreviewLegacyConfig(legacy, []string{"agent-v1.0.0", "agent-v1.0.0-rc1", "v1.0.0"})
	if err != nil {
		t.Fatalf("PreviewLegacyConfig: %v", err)
	}
	if !preview.HasLegacyKeys || preview.OverridesMigrated != 1 {
		t.Fatalf("unexpected preview flags: %+v", preview)
	}
	if len(preview.ProposedConfig.Products) != 1 || preview.ProposedConfig.Products[0].PURL != "pkg:generic/acme/agent" {
		t.Fatalf("product identity not preserved: %+v", preview.ProposedConfig.Products)
	}
	if len(preview.ProposedTagGlobs) != 1 || preview.ProposedTagGlobs[0] != "agent-v*" {
		t.Fatalf("proposed globs = %v, want [agent-v*]", preview.ProposedTagGlobs)
	}
	if !preview.NeedsReview || len(preview.TagComparisons) != 3 {
		t.Fatalf("expected review flag when rc tag differs between regex and glob: %+v", preview)
	}

	mixed := []byte(`version: 1
product:
  name: Legacy
products:
  - id: new
    tags: "v*"
`)
	if _, err := PreviewLegacyConfig(mixed, nil); err == nil || !strings.Contains(err.Error(), "mixed schema") {
		t.Fatalf("expected mixed schema error, got %v", err)
	}
}

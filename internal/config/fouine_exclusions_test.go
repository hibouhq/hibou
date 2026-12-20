package config

import (
	"slices"
	"testing"
)

func TestFouineRepositoryExclusionsFromEnvironment(t *testing.T) {
	const repo = "acfdf63e-97bd-418c-a8fe-6f19592ffd1d"
	t.Setenv("HIBOU_FOUINE_SCAN_REPOSITORY_EXCLUSIONS", `{"ACFDF63E-97BD-418C-A8FE-6F19592FFD1D":{"paths":["crates/*/tests/**","rules/**"],"excludeRustTests":true}}`)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	scope := cfg.FouineScan.RepositoryExclusions[repo]
	if !scope.ExcludeRustTests || !slices.Equal(scope.Paths, []string{"crates/*/tests/**", "rules/**"}) {
		t.Fatalf("repository exclusions = %+v", scope)
	}
	if len(cfg.FouineScan.RepositoryExclusions) != 1 {
		t.Fatal("exclusions must be scoped to the configured repository")
	}
}

func TestFouineRepositoryExclusionsRejectsInvalidConfig(t *testing.T) {
	for name, input := range map[string]string{
		"bad repository ID": `{"fouine":{"paths":["rules/**"]}}`,
		"unknown option":    `{"acfdf63e-97bd-418c-a8fe-6f19592ffd1d":{"path":["rules/**"]}}`,
		"invalid glob":      `{"acfdf63e-97bd-418c-a8fe-6f19592ffd1d":{"paths":["["]}}`,
		"parent path":       `{"acfdf63e-97bd-418c-a8fe-6f19592ffd1d":{"paths":["crates/../**"]}}`,
		"trailing JSON":     `{} {}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseFouineRepositoryExclusions(input); err == nil {
				t.Fatal("expected invalid configuration to be rejected")
			}
		})
	}
}

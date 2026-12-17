package server

import (
	"testing"

	"github.com/hibouhq/hibou/internal/repoconfig"
)

func TestMatchedGateConfigLicenseProfile(t *testing.T) {
	cfg := &repoconfig.RepoConfig{
		Distribution: "proprietary-distributed",
		QualityGates: []repoconfig.QualityGate{
			{
				Branches: []string{"main"},
				Licenses: &repoconfig.LicensePolicy{
					DenyCategories: []string{"copyleft"},
				},
			},
		},
	}
	gate := matchedGateConfig(cfg, "main")
	if gate == nil || gate.LicenseProfile != "proprietary-distributed" {
		t.Fatalf("matchedGateConfig LicenseProfile = %+v, want proprietary-distributed", gate)
	}

	// Distribution alone does not invent a quality gate where none is configured.
	onlyDist := &repoconfig.RepoConfig{
		Distribution: "proprietary-distributed",
	}
	if got := matchedGateConfig(onlyDist, "main"); got != nil {
		t.Fatalf("expected nil GateConfig when no thresholds are configured, got %+v", got)
	}
}

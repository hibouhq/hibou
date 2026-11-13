package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hibouhq/hibou/internal/toolchain"
)

func managedExecutionEnvironment(t *testing.T) {
	t.Helper()
	for name, value := range map[string]string{
		"HIBOU_REMEDIATION_ENABLED":      "true",
		"HIBOU_REMEDIATION_NPM_REGISTRY": "https://artifactory.internal/artifactory/api/npm/packages",
		"HIBOU_REMEDIATION_PROFILES":     `[{"id":"node22","image":"registry.internal/hibou-npm@sha256:` + strings.Repeat("a", 64) + `","npmPath":"/usr/local/bin/npm","npmVersion":"10.9.4","nodePath":"/usr/local/bin/node","nodeVersion":"v22.16.0","toolPath":"/usr/local/bin:/usr/bin:/bin"}]`,
	} {
		t.Setenv(name, value)
	}
}

func TestManagedExecutionConfigurationAndProfileAreExplicit(t *testing.T) {
	managedExecutionEnvironment(t)
	cfg, err := ManagedExecutionFromEnv()
	if err != nil || !cfg.Enabled || !strings.HasPrefix(cfg.Profile(), "kubernetes-v2:") {
		t.Fatalf("approved profile rejected: %+v %v", cfg, err)
	}
	profile := cfg.Profile()
	cfg.Profiles[0].NPMVersion = "11.0.0"
	data, err := json.Marshal(cfg.Profiles)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HIBOU_REMEDIATION_PROFILES", string(data))
	changed, err := ManagedExecutionFromEnv()
	if err != nil || changed.Profile() == profile {
		t.Fatal("toolchain change reused an old controller readiness profile")
	}
}

func TestManagedExecutionRejectsUnsafeOrIncompleteProfiles(t *testing.T) {
	for _, entry := range []struct{ name, value string }{
		{"HIBOU_REMEDIATION_ENABLED", "maybe"},
		{"HIBOU_WORKLOAD_IMAGE", "registry.internal/hibou:latest"},
		{"HIBOU_REMEDIATION_PROFILES", `[]`},
		{"HIBOU_REMEDIATION_PROFILES", `[{"id":"incomplete"}]`},
		{"HIBOU_REMEDIATION_NPM_REGISTRY", "https://registry.npmjs.org"},
		{"HIBOU_REMEDIATION_NPM_REGISTRY", "https://user:token@mirror.internal"},
		{"HIBOU_REMEDIATION_NPM_REGISTRY", "http://mirror.internal"},
		{"HIBOU_REMEDIATION_NPM_PATH", "npm"},
		{"HIBOU_REMEDIATION_TOOL_PATH", "/usr/bin:."},
		{"HIBOU_REMEDIATION_NODE_VERSION", "v22.0.0"},
	} {
		t.Run(entry.name+"="+entry.value, func(t *testing.T) {
			managedExecutionEnvironment(t)
			t.Setenv(entry.name, entry.value)
			if _, err := ManagedExecutionFromEnv(); err == nil {
				t.Fatal("unsafe managed profile accepted")
			}

		})
	}
}

func TestManagedCatalogFingerprintDoesNotDependOnDeclarationOrder(t *testing.T) {
	managedExecutionEnvironment(t)
	cfg, err := ManagedExecutionFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	other := cfg.Profiles[0]
	other.ID, other.NodeVersion = "node20", "v20.19.0"
	cfg.Profiles = append(cfg.Profiles, other)
	a := cfg.Profile()
	cfg.Profiles = []toolchain.Profile{other, cfg.Profiles[0]}
	if cfg.Profile() != a {
		t.Fatal("catalog order changed immutable identity")
	}
}

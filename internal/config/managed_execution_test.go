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
		"HIBOU_REMEDIATION_ENABLED":    "true",
		"HIBOU_REMEDIATION_REGISTRIES": `[{"id":"corp-npm","type":"npm","url":"https://artifactory.internal/artifactory/api/npm/packages"}]`,
		"HIBOU_REMEDIATION_PROFILES":   `[{"id":"node22","image":"registry.internal/hibou-npm@sha256:` + strings.Repeat("a", 64) + `","npmPath":"/usr/local/bin/npm","npmVersion":"10.9.4","nodePath":"/usr/local/bin/node","nodeVersion":"v22.16.0","toolPath":"/usr/local/bin:/usr/bin:/bin"}]`,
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
		{"HIBOU_REMEDIATION_PROFILES", `[]`},
		{"HIBOU_REMEDIATION_PROFILES", `[{"id":"incomplete"}]`},
		{"HIBOU_REMEDIATION_REGISTRIES", `[{"id":"pub","type":"npm","url":"https://registry.npmjs.org"}]`},
		{"HIBOU_REMEDIATION_REGISTRIES", `[{"id":"bad","type":"npm","url":"https://user:token@mirror.internal"}]`},
		{"HIBOU_REMEDIATION_REGISTRIES", `[{"id":"bad","type":"npm","url":"http://mirror.internal"}]`},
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

func TestManagedExecutionPublicRegistriesParityAndBaseProfiles(t *testing.T) {
	managedExecutionEnvironment(t)
	t.Setenv("HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES", "true")
	t.Setenv("HIBOU_REMEDIATION_REGISTRIES", `[{"id":"public-npm","type":"npm","url":"https://REGISTRY.NPMJS.ORG/"}]`)
	cfg, err := ManagedExecutionFromEnv()
	if err != nil || !cfg.AllowPublicRegistries {
		t.Fatalf("public npm registry with allowPublicRegistries=true failed: %+v %v", cfg, err)
	}
	if origins := cfg.AllowedOrigins(RegistryTypeNPM); len(origins) != 1 || origins[0] != PublicNPMRegistryURL {
		t.Fatalf("expected canonical public npm origin, got %v", origins)
	}

	// Empty registries auto-registers registry.npmjs.org when allowPublicRegistries=true and an npm profile exists.
	t.Setenv("HIBOU_REMEDIATION_REGISTRIES", "")
	cfg, err = ManagedExecutionFromEnv()
	if err != nil {
		t.Fatalf("empty registries with allowPublicRegistries=true failed: %+v %v", cfg, err)
	}
	if origins := cfg.AllowedOrigins(RegistryTypeNPM); len(origins) != 1 || origins[0] != PublicNPMRegistryURL {
		t.Fatalf("empty registries failed to include public npm: %v", origins)
	}

	// Non-npm base profiles (Maven/Python) do not register public npm when no npm profile exists.
	t.Setenv("HIBOU_REMEDIATION_PROFILES", `[{"id":"base","image":"registry.internal/hibou-base@sha256:`+strings.Repeat("b", 64)+`"}]`)
	cfg, err = ManagedExecutionFromEnv()
	if err != nil || len(cfg.AllowedOrigins(RegistryTypeNPM)) != 0 {
		t.Fatalf("base profile with empty registries failed: %+v %v", cfg, err)
	}

	// Air-gapped mode (allowPublicRegistries=false) rejects base-only catalogs that cannot run npm, Maven, or Python.
	t.Setenv("HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES", "false")
	t.Setenv("HIBOU_REMEDIATION_REGISTRIES", `[{"id":"corp-npm","type":"npm","url":"https://mirror.internal/npm"}]`)
	if _, err := ManagedExecutionFromEnv(); err == nil {
		t.Fatal("air-gapped base-only catalog without Node/npm profiles should be rejected")
	}

	// Air-gapped base-only catalog succeeds when an approved Maven or PyPI mirror is configured.
	t.Setenv("HIBOU_REMEDIATION_REGISTRIES", `[{"id":"corp-maven","type":"maven","url":"https://maven.corp.internal/maven2"}]`)
	if cfg, err := ManagedExecutionFromEnv(); err != nil || len(cfg.AllowedOrigins(RegistryTypeMaven)) != 1 {
		t.Fatalf("air-gapped base profile with Maven mirror failed: %+v %v", cfg, err)
	}

	// Security boundaries (HTTPS-only, clean path, no embedded creds/subpath on npmjs) still hold when allowPublicRegistries=true.
	managedExecutionEnvironment(t)
	t.Setenv("HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES", "true")
	for _, bad := range []string{
		"http://registry.npmjs.org",
		"https://user:token@registry.npmjs.org",
		"https://registry.npmjs.org/subpath",
		"https://registry.npmjs.org:8443",
		"https://mirror.internal/npm/../other",
	} {
		t.Setenv("HIBOU_REMEDIATION_REGISTRIES", `[{"id":"bad","type":"npm","url":"`+bad+`"}]`)
		if _, err := ManagedExecutionFromEnv(); err == nil {
			t.Fatalf("unsafe registry %q accepted when allowPublicRegistries=true", bad)
		}
	}
}

func TestManagedExecutionMultiRegistryAllowlistAndProfileParity(t *testing.T) {
	managedExecutionEnvironment(t)
	t.Setenv("HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES", "false")
	t.Setenv("HIBOU_REMEDIATION_REGISTRIES", `[
		{"id":"corp-npm-a","type":"npm","url":"HTTPS://Artifactory-A.internal/artifactory/api/npm/team-a/","caFile":"/etc/hibou/registries/corp-npm-a/ca.crt","tokenFile":"/etc/hibou/registries/corp-npm-a/token"},
		{"id":"corp-npm-b","type":"npm","url":"https://npm-b.internal/npm"},
		{"id":"corp-maven","type":"maven","url":"https://maven.internal/releases/"},
		{"id":"corp-pypi","type":"pypi","url":"https://pypi.internal/simple/"}
	]`)
	cfg, err := ManagedExecutionFromEnv()
	if err != nil {
		t.Fatalf("valid multi-registry allowlist rejected: %v", err)
	}
	if len(cfg.Registries) != 4 {
		t.Fatalf("expected 4 registries, got %+v", cfg.Registries)
	}
	if got := cfg.AllowedOrigins("npm"); len(got) != 2 || got[0] != "https://artifactory-a.internal/artifactory/api/npm/team-a" {
		t.Fatalf("unexpected canonical npm origins: %v", got)
	}
	if reg, ok := cfg.FindRegistry("npm", "https://artifactory-a.internal/artifactory/api/npm/team-a/"); !ok || reg.ID != "corp-npm-a" {
		t.Fatalf("FindRegistry by URL failed: %+v %v", reg, ok)
	}
	if reg, ok := cfg.FindRegistry("python", "corp-pypi"); !ok || reg.URL != "https://pypi.internal/simple" {
		t.Fatalf("FindRegistry by python manager alias failed: %+v %v", reg, ok)
	}

	// API pod config omits CAFile/TokenFile, while controller pod includes them: Profile() must stay identical.
	t.Setenv("HIBOU_REMEDIATION_REGISTRIES", `[
		{"id":"corp-pypi","type":"pypi","url":"https://pypi.internal/simple"},
		{"id":"corp-maven","type":"maven","url":"https://maven.internal/releases"},
		{"id":"corp-npm-b","type":"npm","url":"https://npm-b.internal/npm"},
		{"id":"corp-npm-a","type":"npm","url":"https://artifactory-a.internal/artifactory/api/npm/team-a"}
	]`)
	apiCfg, err := ManagedExecutionFromEnv()
	if err != nil {
		t.Fatalf("API view of multi-registry allowlist rejected: %v", err)
	}
	if apiCfg.Profile() != cfg.Profile() {
		t.Fatalf("Profile() diverged between API pod and controller pod: %s vs %s", apiCfg.Profile(), cfg.Profile())
	}

	// allowPublicRegistries=true merges canonical public registries cleanly without duplicating entries.
	t.Setenv("HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES", "true")
	pubCfg, err := ManagedExecutionFromEnv()
	if err != nil {
		t.Fatalf("multi-registry with allowPublicRegistries=true rejected: %v", err)
	}
	if _, ok := pubCfg.FindRegistry("npm", PublicNPMRegistryURL); !ok {
		t.Fatal("missing auto-populated public npm registry")
	}
	if reg, ok := pubCfg.FindRegistry("maven", "https://repo1.maven.apache.org/maven2"); !ok || reg.URL != PublicMavenRegistryURL {
		t.Fatalf("repo1 Maven alias did not canonicalize to Maven Central: %+v %v", reg, ok)
	}
	if _, ok := pubCfg.FindRegistry("pypi", PublicPyPIRegistryURL); !ok {
		t.Fatal("missing auto-populated public PyPI registry")
	}

	// Reject duplicate IDs, duplicate URLs, unsupported types, reserved public IDs, and public hosts without flag.
	for name, val := range map[string]string{
		"duplicate-id":    `[{"id":"a","type":"npm","url":"https://a.internal"},{"id":"a","type":"maven","url":"https://b.internal"}]`,
		"duplicate-url":   `[{"id":"a","type":"npm","url":"https://a.internal/"},{"id":"b","type":"npm","url":"https://A.internal"}]`,
		"invalid-type":    `[{"id":"a","type":"cargo","url":"https://a.internal"}]`,
		"reserved-id":     `[{"id":"public-npm","type":"npm","url":"https://a.internal"}]`,
		"files-host":      `[{"id":"py","type":"pypi","url":"https://files.pythonhosted.org"}]`,
		"relative-ca":     `[{"id":"a","type":"npm","url":"https://a.internal","caFile":"relative/ca.crt"}]`,
		"public-maven":    `[{"id":"mvn","type":"maven","url":"https://repo.maven.apache.org/maven2"}]`,
		"public-pypi":     `[{"id":"py","type":"pypi","url":"https://pypi.org/simple"}]`,
		"public-maven-no": `[{"id":"mvn","type":"maven","url":"https://repo1.maven.apache.org/maven2"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HIBOU_REMEDIATION_ALLOW_PUBLIC_REGISTRIES", "false")
			t.Setenv("HIBOU_REMEDIATION_REGISTRIES", val)
			if _, err := ManagedExecutionFromEnv(); err == nil {
				t.Fatalf("invalid HIBOU_REMEDIATION_REGISTRIES (%s) accepted", name)
			}
		})
	}
}

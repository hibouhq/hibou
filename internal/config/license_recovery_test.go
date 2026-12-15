package config

import (
	"testing"
)

func TestLicenseRecoveryURLConfig(t *testing.T) {
	t.Setenv("HIBOU_LICENSES_RECOVERY_CARGO_INDEX_URL", "https://index.crates.io/")
	t.Setenv("HIBOU_LICENSES_RECOVERY_NPM_REGISTRY_URL", "http://127.0.0.1:8080/npm/")
	t.Setenv("HIBOU_LICENSES_RECOVERY_NUGET_REGISTRY_URL", "https://example.com/NuGet/")
	t.Setenv("HIBOU_LICENSES_RECOVERY_MAVEN_REGISTRY_URL", "https://example.com/Maven/")
	t.Setenv("HIBOU_LICENSES_RECOVERY_RUBYGEMS_REGISTRY_URL", "https://example.com/RubyGems/")
	t.Setenv("HIBOU_LICENSES_RECOVERY_PYPI_REGISTRY_URL", "https://example.com/PyPI/")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.LicenseRecovery.NuGetRegistryURL != "https://example.com/NuGet" {
		t.Fatal("NuGet registry URL")
	}
	if cfg.LicenseRecovery.MavenRegistryURL != "https://example.com/Maven" {
		t.Fatal("Maven registry URL")
	}
	if cfg.LicenseRecovery.RubyGemsRegistryURL != "https://example.com/RubyGems" {
		t.Fatal("RubyGems registry URL")
	}
	if cfg.LicenseRecovery.PyPIRegistryURL != "https://example.com/PyPI" {
		t.Fatal("PyPI registry URL")
	}
	if cfg.LicenseRecovery.CargoIndexURL != "https://index.crates.io" {
		t.Fatalf("CargoIndexURL = %q", cfg.LicenseRecovery.CargoIndexURL)
	}
	if cfg.LicenseRecovery.NpmRegistryURL != "http://127.0.0.1:8080/npm" {
		t.Fatalf("NpmRegistryURL = %q", cfg.LicenseRecovery.NpmRegistryURL)
	}

	t.Setenv("HIBOU_LICENSES_RECOVERY_NPM_REGISTRY_URL", "http://registry.npmjs.org")
	if _, err := Load(); err == nil {
		t.Fatal("expected non-loopback http URL to fail validation")
	}
}

func TestGoLicenseRecoveryConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HIBOU_LICENSES_RECOVERY_GO_ARCHIVE_DIR", dir)
	t.Setenv("HIBOU_LICENSES_RECOVERY_GO_PROXY_URL", "https://proxy.golang.org/")
	cfg, err := Load()
	if err != nil || cfg.LicenseRecovery.GoArchiveDir != dir || cfg.LicenseRecovery.GoProxyURL != "https://proxy.golang.org" {
		t.Fatalf("config %+v error %v", cfg.LicenseRecovery, err)
	}
	t.Setenv("HIBOU_LICENSES_RECOVERY_GO_ARCHIVE_DIR", "relative")
	if _, err := Load(); err == nil {
		t.Fatal("relative archive directory")
	}
	t.Setenv("HIBOU_LICENSES_RECOVERY_GO_ARCHIVE_DIR", "")
	t.Setenv("HIBOU_LICENSES_RECOVERY_GO_PROXY_URL", "http://proxy.golang.org")
	if _, err := Load(); err == nil {
		t.Fatal("insecure Go proxy")
	}
}

package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/config"
)

func TestBuildSecretScanProvidersKingfisherOnly(t *testing.T) {
	dir := t.TempDir()
	kfPath := filepath.Join(dir, "kingfisher")
	if err := os.WriteFile(kfPath, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfg := config.Config{
		SecretScan: config.SecretScanConfig{
			Providers: []string{"gitleaks", "betterleaks", "trufflehog", "kingfisher"},
		},
	}
	providers := buildSecretScanProviders(cfg, zerolog.Nop())
	if len(providers) != 2 {
		t.Fatalf("providers count = %d, want 2 (kingfisher + hibou-token)", len(providers))
	}
	if providers[0].Name() != "kingfisher" || providers[1].Name() != "hibou-token" {
		t.Fatalf("unexpected providers: [%s, %s]", providers[0].Name(), providers[1].Name())
	}

	legacyOnly := config.Config{
		SecretScan: config.SecretScanConfig{
			Providers: []string{"gitleaks", "betterleaks", "trufflehog"},
		},
	}
	if got := buildSecretScanProviders(legacyOnly, zerolog.Nop()); len(got) != 0 {
		t.Fatalf("legacy-only config produced %d providers, want 0", len(got))
	}
}

func TestSecretLifecycleRouteScopesDeclared(t *testing.T) {
	t.Parallel()

	readScope := apitoken.Scope{
		Org:         "org",
		Repos:       apitoken.RepoSelector{Mode: apitoken.RepoAll},
		Permissions: map[apitoken.Capability]apitoken.AccessLevel{apitoken.CapSecrets: apitoken.AccessRead},
	}
	writeScope := apitoken.Scope{
		Org:         "org",
		Repos:       apitoken.RepoSelector{Mode: apitoken.RepoAll},
		Permissions: map[apitoken.Capability]apitoken.AccessLevel{apitoken.CapSecrets: apitoken.AccessWrite},
	}

	br := "POST " + repoRoute + "/secrets/{vulnID}/blast-radius"
	if rs, ok := routeScopes[br]; !ok || !rs.allows(readScope, "org", "repo") {
		t.Errorf("%s must allow secrets:read", br)
	}

	for _, writeRoute := range []string{
		"POST " + repoRoute + "/secrets/{vulnID}/validate",
		"POST " + repoRoute + "/secrets/{vulnID}/revoke",
	} {
		rs, ok := routeScopes[writeRoute]
		if !ok {
			t.Errorf("%s missing from routeScopes", writeRoute)
			continue
		}
		if rs.allows(readScope, "org", "repo") {
			t.Errorf("%s must refuse read-only secrets token", writeRoute)
		}
		if !rs.allows(writeScope, "org", "repo") {
			t.Errorf("%s must allow secrets:write token", writeRoute)
		}
	}
}

package licenseresolve

import (
	"testing"

	"github.com/hibouhq/hibou/internal/license"
)

func TestEligible(t *testing.T) {
	t.Parallel()
	allRoutes := Routes{Cargo: true, NPM: true, GitHub: true}
	validSHA256 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validCommit := "0123456789abcdef0123456789abcdef01234567"

	tests := []struct {
		name      string
		binding   license.Binding
		purl      string
		priv      []string
		routes    Routes
		wantRoute string
		wantErr   string
	}{
		{
			name:    "private namespace overrides public origin",
			binding: license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-abc"},
			purl:    "pkg:npm/%40acme/lib@1.0.0",
			priv:    []string{"pkg:npm/@acme/*"},
			routes:  allRoutes,
			wantErr: ReasonPrivateScope,
		},
		{
			name:    "private origin",
			binding: license.Binding{Origin: "private", Integrity: "sha512-abc"},
			purl:    "pkg:npm/internal@1.0.0",
			routes:  allRoutes,
			wantErr: ReasonPrivateScope,
		},
		{
			name:    "unknown origin",
			binding: license.Binding{Origin: "unknown"},
			purl:    "pkg:cargo/foo@1.0.0",
			routes:  allRoutes,
			wantErr: ReasonUnverifiedIdentity,
		},
		{
			name:    "local origin",
			binding: license.Binding{Origin: "local"},
			purl:    "pkg:cargo/foo@1.0.0",
			routes:  allRoutes,
			wantErr: ReasonUnverifiedIdentity,
		},
		{
			name:    "empty origin",
			binding: license.Binding{},
			purl:    "pkg:cargo/foo@1.0.0",
			routes:  allRoutes,
			wantErr: ReasonUnverifiedIdentity,
		},
		{
			name:    "cargo without checksum",
			binding: license.Binding{Origin: "crates.io"},
			purl:    "pkg:cargo/serde@1.0.0",
			routes:  allRoutes,
			wantErr: ReasonUnverifiedIdentity,
		},
		{
			name:    "cargo short checksum",
			binding: license.Binding{Origin: "crates.io", Integrity: "deadbeef"},
			purl:    "pkg:cargo/serde@1.0.0",
			routes:  allRoutes,
			wantErr: ReasonUnverifiedIdentity,
		},
		{
			name:    "cargo disabled",
			binding: license.Binding{Origin: "crates.io", Integrity: validSHA256},
			purl:    "pkg:cargo/serde@1.0.0",
			routes:  Routes{NPM: true, GitHub: true},
			wantErr: ReasonProviderDisabled,
		},
		{
			name:      "cargo valid",
			binding:   license.Binding{Origin: "crates.io", Integrity: validSHA256},
			purl:      "pkg:cargo/serde@1.0.0",
			routes:    allRoutes,
			wantRoute: RouteCargo,
		},
		{
			name:    "npm sha1 only",
			binding: license.Binding{Origin: "registry.npmjs.org", Integrity: "sha1-abcdef=="},
			purl:    "pkg:npm/lodash@4.17.21",
			routes:  allRoutes,
			wantErr: ReasonUnverifiedIdentity,
		},
		{
			name:    "npm empty sha512",
			binding: license.Binding{Origin: "registry.npmjs.org", Integrity: "sha512-"},
			purl:    "pkg:npm/lodash@4.17.21",
			routes:  allRoutes,
			wantErr: ReasonUnverifiedIdentity,
		},
		{
			name:    "npm disabled",
			binding: license.Binding{Origin: "registry.npmjs.org", Integrity: "sha1-old sha512-4jS4tKklvgkRbvSCXtEs3XCBWMgaOS8Px0IPo+SFV2+rC2PS8aX/PNVqgM8Ibk8SlW09GlMp1IgKcYHjrpNifA=="},
			purl:    "pkg:npm/lodash@4.17.21",
			routes:  Routes{Cargo: true},
			wantErr: ReasonProviderDisabled,
		},
		{
			name:      "npm valid multi-token",
			binding:   license.Binding{Origin: "registry.npmjs.org", Integrity: "sha1-old sha512-4jS4tKklvgkRbvSCXtEs3XCBWMgaOS8Px0IPo+SFV2+rC2PS8aX/PNVqgM8Ibk8SlW09GlMp1IgKcYHjrpNifA=="},
			purl:      "pkg:npm/lodash@4.17.21",
			routes:    allRoutes,
			wantRoute: RouteNPM,
		},
		{
			name:    "github short commit",
			binding: license.Binding{Origin: "github.com", Repository: "org/repo", Commit: "abcdef"},
			purl:    "pkg:cargo/foo@0.1.0",
			routes:  allRoutes,
			wantErr: ReasonUnverifiedIdentity,
		},
		{
			name:    "github invalid repo",
			binding: license.Binding{Origin: "github.com", Repository: "onlyowner", Commit: validCommit},
			purl:    "pkg:cargo/foo@0.1.0",
			routes:  allRoutes,
			wantErr: ReasonUnverifiedIdentity,
		},
		{
			name:    "github disabled",
			binding: license.Binding{Origin: "github.com", Repository: "org/repo", Commit: validCommit},
			purl:    "pkg:cargo/foo@0.1.0",
			routes:  Routes{Cargo: true, NPM: true},
			wantErr: ReasonProviderDisabled,
		},
		{
			name:      "github valid",
			binding:   license.Binding{Origin: "github.com", Repository: "org/repo", Commit: validCommit},
			purl:      "pkg:cargo/foo@0.1.0",
			routes:    allRoutes,
			wantRoute: RouteGitHub,
		},
		{
			name:    "unsupported origin",
			binding: license.Binding{Origin: "pypi.org", Integrity: "sha256-abc"},
			purl:    "pkg:pypi/requests@2.32.3",
			routes:  allRoutes,
			wantErr: ReasonUnsupportedSystem,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotRoute, gotErr := Eligible(tc.binding, tc.purl, tc.priv, tc.routes)
			if gotRoute != tc.wantRoute || gotErr != tc.wantErr {
				t.Fatalf("Eligible() = (%q, %q), want (%q, %q)", gotRoute, gotErr, tc.wantRoute, tc.wantErr)
			}
		})
	}
}

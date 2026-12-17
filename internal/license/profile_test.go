package license

import (
	"errors"
	"testing"
)

func TestResolveProfilePrecedenceAndLocks(t *testing.T) {
	// Locked org profile wins and rejects conflicting overrides.
	res, err := ResolveProfile(ProfileResolutionInput{
		OrgLocked:           ProfileProprietaryDistributed,
		ProductDistribution: ProfileProprietaryDistributed,
	})
	if err != nil || res.Profile != ProfileProprietaryDistributed || res.Source != "org_locked" {
		t.Fatalf("matching lock = %+v, %v", res, err)
	}
	if _, err := ResolveProfile(ProfileResolutionInput{
		OrgLocked:           ProfileProprietaryDistributed,
		ProductDistribution: ProfileInternal,
	}); !errors.Is(err, ErrLockedProfileConflict) {
		t.Fatalf("conflicting lock error = %v, want ErrLockedProfileConflict", err)
	}

	// Explicit product > repo config > repo setting > license > infra > org default > fallback.
	res, err = ResolveProfile(ProfileResolutionInput{
		ProductDistribution:     ProfileOSSPermissive,
		RepoConfigDistribution:  ProfileProprietaryNetwork,
		RepoSettingDistribution: ProfileInternal,
		ProductLicense:          "GPL-3.0-only",
		OrgDefault:              ProfileInternal,
	})
	if err != nil || res.Profile != ProfileOSSPermissive || res.Source != "product.distribution" {
		t.Fatalf("product precedence = %+v, %v", res, err)
	}

	// License mapping for OSS profiles.
	res, err = ResolveProfile(ProfileResolutionInput{RepoLicense: "Apache-2.0"})
	if err != nil || res.Profile != ProfileOSSPermissive || res.Source != "repo.license" {
		t.Fatalf("permissive license mapping = %+v, %v", res, err)
	}
	res, err = ResolveProfile(ProfileResolutionInput{ProductLicense: "GPL-3.0-only"})
	if err != nil || res.Profile != ProfileOSSCopyleft || res.Source != "product.license" {
		t.Fatalf("copyleft license mapping = %+v, %v", res, err)
	}

	// Infrastructure inference requires complete, nonempty, infra-only inventory.
	res, err = ResolveProfile(ProfileResolutionInput{
		Inventory: InfraInventoryEvidence{Complete: true, TotalComponents: 4, AllInfraOnly: true},
	})
	if err != nil || res.Profile != ProfileInternal || res.Source != "infra_inference" {
		t.Fatalf("infra inference = %+v, %v", res, err)
	}

	for name, inv := range map[string]InfraInventoryEvidence{
		"empty":      {Complete: true, TotalComponents: 0, AllInfraOnly: true},
		"incomplete": {Complete: false, TotalComponents: 3, AllInfraOnly: true},
		"mixed":      {Complete: true, TotalComponents: 3, AllInfraOnly: false},
		"shipped":    {Complete: true, TotalComponents: 3, AllInfraOnly: true, HasShippedAppDeps: true},
	} {
		res, err = ResolveProfile(ProfileResolutionInput{Inventory: inv})
		if err != nil || res.Profile != ProfileProprietaryDistributed {
			t.Fatalf("%s inventory inferred %+v (%v), want proprietary-distributed", name, res, err)
		}
	}
}

func TestEvaluateProfileBehaviors(t *testing.T) {
	// BSL-1.0 stays permissive while BUSL-1.1 is source-available.
	if d := EvaluateProfile(ProfileProprietaryDistributed, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{"BSL-1.0"}}); d.Outcome != OutcomeAllow {
		t.Fatalf("BSL-1.0 under proprietary-distributed = %+v", d)
	}
	if d := EvaluateProfile(ProfileProprietaryDistributed, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{"BUSL-1.1"}}); d.Outcome != OutcomeDeny {
		t.Fatalf("BUSL-1.1 under proprietary-distributed = %+v", d)
	}

	// LGPL linkage review vs dynamic allow.
	if d := EvaluateProfile(ProfileProprietaryDistributed, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{"LGPL-2.1-only"}, Linkage: LinkageStatic}); d.Outcome != OutcomeReview {
		t.Fatalf("static LGPL = %+v, want review", d)
	}
	if d := EvaluateProfile(ProfileProprietaryDistributed, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{"LGPL-2.1-only"}, Linkage: LinkageDynamic}); d.Outcome != OutcomeAllow {
		t.Fatalf("dynamic LGPL = %+v, want allow", d)
	}

	// proprietary-network allows backend GPL, denies AGPL, and denies browser-bundled GPL.
	if d := EvaluateProfile(ProfileProprietaryNetwork, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{"GPL-2.0-only"}}); d.Outcome != OutcomeAllow {
		t.Fatalf("backend GPL under proprietary-network = %+v", d)
	}
	if d := EvaluateProfile(ProfileProprietaryNetwork, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{"AGPL-3.0-only"}}); d.Outcome != OutcomeDeny {
		t.Fatalf("AGPL under proprietary-network = %+v", d)
	}
	if d := EvaluateProfile(ProfileProprietaryNetwork, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{"GPL-3.0-only"}, BrowserBundle: true}); d.Outcome != OutcomeDeny {
		t.Fatalf("browser-bundled GPL under proprietary-network = %+v", d)
	}

	// internal permits unknowns and copyleft, sets NoticesNotRequired, and denies non-commercial.
	if d := EvaluateProfile(ProfileInternal, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{"GPL-3.0-only"}}); d.Outcome != OutcomeAllow || !d.NoticesNotRequired {
		t.Fatalf("internal GPL = %+v", d)
	}
	if d := EvaluateProfile(ProfileInternal, ProfileEvalOptions{}, ComponentLicenseInput{}); d.Outcome != OutcomeAllow || !d.NoticesNotRequired {
		t.Fatalf("internal unknown = %+v", d)
	}
	for _, nc := range []string{"CC-BY-NC-4.0", "PolyForm-Noncommercial-1.0.0"} {
		if d := EvaluateProfile(ProfileInternal, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{nc}}); d.Outcome != OutcomeDeny {
			t.Fatalf("internal %s = %+v, want deny", nc, d)
		}
	}

	// oss-permissive rejects weak copyleft and copyleft.
	if d := EvaluateProfile(ProfileOSSPermissive, ProfileEvalOptions{}, ComponentLicenseInput{Licenses: []string{"MPL-2.0"}}); d.Outcome != OutcomeDeny {
		t.Fatalf("MPL-2.0 under oss-permissive = %+v", d)
	}

	// oss-copyleft flags incompatible combinations and denies network-copyleft for non-AGPL projects.
	if d := EvaluateProfile(ProfileOSSCopyleft, ProfileEvalOptions{ProjectLicense: "GPL-2.0-only"}, ComponentLicenseInput{Licenses: []string{"Apache-2.0"}}); d.Outcome != OutcomeReview {
		t.Fatalf("Apache-2.0 in GPL-2.0-only = %+v, want review", d)
	}
	if d := EvaluateProfile(ProfileOSSCopyleft, ProfileEvalOptions{ProjectLicense: "GPL-3.0-only"}, ComponentLicenseInput{Licenses: []string{"Apache-2.0"}}); d.Outcome != OutcomeAllow {
		t.Fatalf("Apache-2.0 in GPL-3.0-only = %+v, want allow", d)
	}
	if d := EvaluateProfile(ProfileOSSCopyleft, ProfileEvalOptions{ProjectLicense: "GPL-3.0-only"}, ComponentLicenseInput{Licenses: []string{"AGPL-3.0-only"}}); d.Outcome != OutcomeDeny {
		t.Fatalf("AGPL in GPL-3.0-only = %+v, want deny", d)
	}
	if d := EvaluateProfile(ProfileOSSCopyleft, ProfileEvalOptions{ProjectLicense: "AGPL-3.0-only"}, ComponentLicenseInput{Licenses: []string{"SSPL-1.0"}}); d.Outcome != OutcomeDeny {
		t.Fatalf("SSPL-1.0 in AGPL-3.0-only = %+v, want deny", d)
	}
	if d := EvaluateProfile(ProfileOSSCopyleft, ProfileEvalOptions{ProjectLicense: "AGPL-3.0-or-later"}, ComponentLicenseInput{Licenses: []string{"AGPL-3.0-only"}}); d.Outcome != OutcomeAllow {
		t.Fatalf("AGPL-3.0-only in AGPL-3.0-or-later = %+v, want allow", d)
	}

	if IsCommercialLicenseID("LicenseRef-Commercial AND AGPL-3.0-only") {
		t.Fatal("compound expression must not be treated as single commercial token")
	}
	if !IsCommercialLicenseID("LicenseRef-Commercial") || !IsCommercialLicenseID("LicenseRef-Commercial-Acme") {
		t.Fatal("valid commercial tokens rejected")
	}
	if !CommercialAllowedByOrgPolicy(&Policy{DenyCategories: []string{"unknown"}, DenyUnknown: true}, "LicenseRef-Commercial") {
		t.Fatal("default DenyUnknown org policy must allow LicenseRef-Commercial")
	}
	if CommercialAllowedByOrgPolicy(&Policy{Deny: []string{"LicenseRef-Commercial*"}}, "LicenseRef-Commercial") {
		t.Fatal("explicit org deny rule must block LicenseRef-Commercial")
	}

	// Shared component evaluated independently under two profiles, plus org policy override.
	shared := ComponentLicenseInput{Purl: "pkg:golang/example.com/lib@v1.0.0", Licenses: []string{"GPL-3.0-only"}}
	if EvaluateProfile(ProfileOSSPermissive, ProfileEvalOptions{}, shared).Outcome != OutcomeDeny ||
		EvaluateProfile(ProfileProprietaryNetwork, ProfileEvalOptions{}, shared).Outcome != OutcomeAllow {
		t.Fatal("shared component should evaluate independently per profile")
	}
	orgDeny := &Policy{Deny: []string{"MIT"}}
	if d := EvaluateProfile(ProfileInternal, ProfileEvalOptions{OrgPolicy: orgDeny}, ComponentLicenseInput{Licenses: []string{"MIT"}}); d.Outcome != OutcomeDeny {
		t.Fatalf("org policy denial = %+v, want deny", d)
	}
}

func TestProductFingerprint(t *testing.T) {
	// Version bumps keep the same fingerprint; scoped npm @org/name stays intact.
	fp1 := ProductFingerprint("default", "pkg:npm/@acme/lib@1.2.3", "GPL-3.0-only")
	fp2 := ProductFingerprint("", "pkg:npm/@acme/lib@1.2.4?vcs_url=git", "GPL-3.0-only")
	if fp1 != fp2 {
		t.Fatalf("version bump changed fingerprint: %s != %s", fp1, fp2)
	}
	if fp1 != Fingerprint("pkg:npm/@acme/lib", "GPL-3.0-only") {
		t.Fatalf("default product fingerprint did not match base Fingerprint")
	}

	// Relicensing produces a new fingerprint.
	fpRelicensed := ProductFingerprint("default", "pkg:npm/@acme/lib@2.0.0", "BUSL-1.1")
	if fpRelicensed == fp1 {
		t.Fatal("relicensing must change fingerprint")
	}

	// Named products are isolated from default and from each other.
	fpAgent := ProductFingerprint("agent", "pkg:npm/@acme/lib@1.2.3", "GPL-3.0-only")
	fpCloud := ProductFingerprint("cloud", "pkg:npm/@acme/lib@1.2.3", "GPL-3.0-only")
	if fpAgent == fp1 || fpCloud == fp1 || fpAgent == fpCloud {
		t.Fatalf("product fingerprints collided: default=%s agent=%s cloud=%s", fp1, fpAgent, fpCloud)
	}
}

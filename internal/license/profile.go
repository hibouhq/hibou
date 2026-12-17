package license

import (
	"errors"
	"fmt"
	"strings"
)

// DistributionProfile names one of the five ADR-067 plain-English license
// distribution presets.
type DistributionProfile string

const (
	ProfileProprietaryDistributed DistributionProfile = "proprietary-distributed"
	ProfileProprietaryNetwork     DistributionProfile = "proprietary-network"
	ProfileInternal               DistributionProfile = "internal"
	ProfileOSSPermissive          DistributionProfile = "oss-permissive"
	ProfileOSSCopyleft            DistributionProfile = "oss-copyleft"
)

// DistributionProfiles returns the canonical list of distribution profiles.
func DistributionProfiles() []DistributionProfile {
	return []DistributionProfile{
		ProfileProprietaryDistributed,
		ProfileProprietaryNetwork,
		ProfileInternal,
		ProfileOSSPermissive,
		ProfileOSSCopyleft,
	}
}

// ValidDistributionProfile reports whether value is a recognized profile name.
func ValidDistributionProfile(value string) bool {
	switch DistributionProfile(strings.ToLower(strings.TrimSpace(value))) {
	case ProfileProprietaryDistributed,
		ProfileProprietaryNetwork,
		ProfileInternal,
		ProfileOSSPermissive,
		ProfileOSSCopyleft:
		return true
	default:
		return false
	}
}

// ParseDistributionProfile normalizes and validates a profile string.
func ParseDistributionProfile(value string) (DistributionProfile, error) {
	normalized := DistributionProfile(strings.ToLower(strings.TrimSpace(value)))
	if !ValidDistributionProfile(string(normalized)) {
		return "", fmt.Errorf("unknown distribution profile %q", value)
	}
	return normalized, nil
}

// ErrLockedProfileConflict is returned when a product or repository overrides
// a locked organization distribution profile with a different value.
var ErrLockedProfileConflict = errors.New("distribution profile conflicts with locked organization policy")

// InfraInventoryEvidence summarizes whether an inventory establishes
// pure infrastructure/CI tooling with no shipped application dependencies.
type InfraInventoryEvidence struct {
	Complete          bool
	TotalComponents   int
	AllInfraOnly      bool
	HasShippedAppDeps bool
}

// ProfileResolutionInput collects all candidate sources for resolving a
// product's effective distribution profile under ADR-067 §1.
type ProfileResolutionInput struct {
	OrgLocked               DistributionProfile
	OrgDefault              DistributionProfile
	ProductDistribution     DistributionProfile
	RepoConfigDistribution  DistributionProfile
	RepoSettingDistribution DistributionProfile
	ProductLicense          string
	RepoLicense             string
	Inventory               InfraInventoryEvidence
}

// ProfileResolution records the resolved profile and the winning rule.
type ProfileResolution struct {
	Profile  DistributionProfile
	Source   string
	Evidence string
}

// ResolveProfile selects the effective distribution profile per ADR-067 §1.
func ResolveProfile(in ProfileResolutionInput) (ProfileResolution, error) {
	if in.OrgLocked != "" {
		locked, err := ParseDistributionProfile(string(in.OrgLocked))
		if err != nil {
			return ProfileResolution{}, fmt.Errorf("org locked distribution: %w", err)
		}
		for _, candidate := range []struct {
			name string
			val  DistributionProfile
		}{
			{"product.distribution", in.ProductDistribution},
			{"repo.distribution", in.RepoConfigDistribution},
			{"repo setting", in.RepoSettingDistribution},
		} {
			if candidate.val == "" {
				continue
			}
			parsed, err := ParseDistributionProfile(string(candidate.val))
			if err != nil {
				return ProfileResolution{}, err
			}
			if parsed != locked {
				return ProfileResolution{}, fmt.Errorf("%w: %s=%q conflicts with locked %q", ErrLockedProfileConflict, candidate.name, parsed, locked)
			}
		}
		return ProfileResolution{Profile: locked, Source: "org_locked"}, nil
	}

	explicit := []struct {
		source string
		val    DistributionProfile
	}{
		{"product.distribution", in.ProductDistribution},
		{"repo.distribution", in.RepoConfigDistribution},
		{"repo_setting", in.RepoSettingDistribution},
	}
	for _, item := range explicit {
		if item.val == "" {
			continue
		}
		parsed, err := ParseDistributionProfile(string(item.val))
		if err != nil {
			return ProfileResolution{}, err
		}
		return ProfileResolution{Profile: parsed, Source: item.source}, nil
	}

	for _, lic := range []struct {
		source string
		expr   string
	}{
		{"product.license", in.ProductLicense},
		{"repo.license", in.RepoLicense},
	} {
		if profile, ok := profileFromLicense(lic.expr); ok {
			return ProfileResolution{Profile: profile, Source: lic.source, Evidence: strings.TrimSpace(lic.expr)}, nil
		}
	}

	if in.Inventory.Complete && in.Inventory.TotalComponents > 0 && in.Inventory.AllInfraOnly && !in.Inventory.HasShippedAppDeps {
		return ProfileResolution{Profile: ProfileInternal, Source: "infra_inference"}, nil
	}

	if in.OrgDefault != "" {
		parsed, err := ParseDistributionProfile(string(in.OrgDefault))
		if err != nil {
			return ProfileResolution{}, fmt.Errorf("org default distribution: %w", err)
		}
		return ProfileResolution{Profile: parsed, Source: "org_default"}, nil
	}

	return ProfileResolution{Profile: ProfileProprietaryDistributed, Source: "default"}, nil
}

func profileFromLicense(expr string) (DistributionProfile, bool) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" || missingID(NormalizeID(trimmed)) {
		return "", false
	}
	cat := CategorizeExpression(NormalizeID(trimmed))
	switch cat {
	case CategoryPublicDomain, CategoryPermissive:
		return ProfileOSSPermissive, true
	case CategoryWeakCopyleft, CategoryCopyleft, CategoryNetworkCopyleft:
		return ProfileOSSCopyleft, true
	default:
		return "", false
	}
}

// LinkageKind hints how a dependency is linked into a distributed artifact.
type LinkageKind string

const (
	LinkageUnknown LinkageKind = ""
	LinkageStatic  LinkageKind = "static"
	LinkageDynamic LinkageKind = "dynamic"
)

// ComponentLicenseInput describes a shipped component evaluated against a profile.
type ComponentLicenseInput struct {
	Purl          string
	Licenses      []string
	BrowserBundle bool
	Linkage       LinkageKind
}

// ProfileEvalOptions configures profile evaluation.
type ProfileEvalOptions struct {
	ProjectLicense string
	OrgPolicy      *Policy
}

// ProfileOutcome represents the result of evaluating a component under a profile.
type ProfileOutcome string

const (
	OutcomeAllow  ProfileOutcome = "allow"
	OutcomeReview ProfileOutcome = "review"
	OutcomeDeny   ProfileOutcome = "deny"
)

// ProfileDecision is the outcome for one component under a distribution profile.
type ProfileDecision struct {
	Outcome            ProfileOutcome
	Profile            DistributionProfile
	License            string
	Category           Category
	Reason             string
	NoticesNotRequired bool
}

// IsCommercialLicenseID reports whether raw is a single LicenseRef-Commercial
// identifier rather than a compound SPDX expression.
func IsCommercialLicenseID(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "licenseref-commercial" {
		return true
	}
	return strings.HasPrefix(lower, "licenseref-commercial-") && !strings.ContainsAny(lower, " \t\r\n()")
}

// CommercialAllowedByOrgPolicy reports whether an explicit LicenseRef-Commercial
// grant is allowed by orgPolicy. Because LicenseRef-Commercial is unknown to
// the public SPDX catalog, default DenyUnknown org rules do not reject it;
// only explicit Deny entries targeting the commercial identifier block it.
func CommercialAllowedByOrgPolicy(orgPolicy *Policy, id string) bool {
	if orgPolicy == nil || orgPolicy.Empty() {
		return true
	}
	filtered := Policy{
		Deny:        orgPolicy.Deny,
		Allow:       orgPolicy.Allow,
		DenyUnknown: false,
	}
	for _, cat := range orgPolicy.DenyCategories {
		if !strings.EqualFold(strings.TrimSpace(cat), string(CategoryUnknown)) {
			filtered.DenyCategories = append(filtered.DenyCategories, cat)
		}
	}
	return filtered.Evaluate([]string{id}) == nil
}

// EvaluateProfile checks a component's licenses against one ADR-067 profile.
func EvaluateProfile(profile DistributionProfile, opts ProfileEvalOptions, comp ComponentLicenseInput) ProfileDecision {
	if opts.OrgPolicy != nil && !opts.OrgPolicy.Empty() {
		if v := opts.OrgPolicy.Evaluate(comp.Licenses); v != nil {
			return ProfileDecision{
				Outcome:            OutcomeDeny,
				Profile:            profile,
				License:            v.License,
				Category:           v.Category,
				Reason:             "denied by organization license policy",
				NoticesNotRequired: profile == ProfileInternal,
			}
		}
	}

	effective := profile
	if profile == ProfileProprietaryNetwork && comp.BrowserBundle {
		effective = ProfileProprietaryDistributed
	}

	if effective == ProfileInternal {
		decision := evaluateInternal(comp.Licenses)
		decision.Profile = profile
		decision.NoticesNotRequired = true
		return decision
	}

	var worst *ProfileDecision
	declared := false
	for _, entry := range comp.Licenses {
		entry = NormalizeID(entry)
		if missingID(entry) {
			continue
		}
		declared = true
		d := evalProfileNode(effective, opts, comp, parseExpression(entry))
		worst = worseDecision(worst, &d)
	}
	if !declared {
		return ProfileDecision{
			Outcome:  OutcomeDeny,
			Profile:  profile,
			Category: CategoryUnknown,
			Reason:   fmt.Sprintf("unknown license is denied by %s profile", effective),
		}
	}
	worst.Profile = profile
	return *worst
}

func evaluateInternal(licenses []string) ProfileDecision {
	for _, entry := range licenses {
		entry = NormalizeID(entry)
		if missingID(entry) {
			continue
		}
		d := evalInternalNode(parseExpression(entry))
		if d.Outcome != OutcomeAllow {
			return d
		}
	}
	return ProfileDecision{Outcome: OutcomeAllow}
}

func evalInternalNode(node exprNode) ProfileDecision {
	switch typed := node.(type) {
	case exprID:
		if IsNonCommercial(typed.raw) {
			return ProfileDecision{
				Outcome:  OutcomeDeny,
				License:  typed.raw,
				Category: CategorySourceAvailable,
				Reason:   "non-commercial license is denied even for internal tools",
			}
		}
		return ProfileDecision{Outcome: OutcomeAllow, License: typed.raw, Category: Categorize(typed.raw)}
	case exprOp:
		if typed.op == opOr {
			for _, child := range typed.children {
				if d := evalInternalNode(child); d.Outcome == OutcomeAllow {
					return d
				}
			}
			if len(typed.children) > 0 {
				return evalInternalNode(typed.children[0])
			}
		}
		for _, child := range typed.children {
			if d := evalInternalNode(child); d.Outcome != OutcomeAllow {
				return d
			}
		}
		return ProfileDecision{Outcome: OutcomeAllow}
	default:
		return ProfileDecision{Outcome: OutcomeAllow}
	}
}

func evalProfileNode(effective DistributionProfile, opts ProfileEvalOptions, comp ComponentLicenseInput, node exprNode) ProfileDecision {
	switch typed := node.(type) {
	case exprID:
		return evalProfileAtom(effective, opts, comp, typed.raw)
	case exprUnparsed:
		return ProfileDecision{
			Outcome:  OutcomeDeny,
			License:  typed.raw,
			Category: CategoryUnknown,
			Reason:   fmt.Sprintf("unparsed license %q is denied by %s profile", typed.raw, effective),
		}
	case exprOp:
		if len(typed.children) == 0 {
			return ProfileDecision{Outcome: OutcomeDeny, Category: CategoryUnknown, Reason: "empty license expression"}
		}
		if typed.op == opOr {
			var best *ProfileDecision
			for _, child := range typed.children {
				d := evalProfileNode(effective, opts, comp, child)
				if d.Outcome == OutcomeAllow {
					return d
				}
				best = betterDecision(best, &d)
			}
			return *best
		}
		var worst *ProfileDecision
		for _, child := range typed.children {
			d := evalProfileNode(effective, opts, comp, child)
			worst = worseDecision(worst, &d)
		}
		return *worst
	}
	return ProfileDecision{Outcome: OutcomeDeny, Category: CategoryUnknown, Reason: "unknown license"}
}

func evalProfileAtom(effective DistributionProfile, opts ProfileEvalOptions, comp ComponentLicenseInput, raw string) ProfileDecision {
	atom := NormalizeID(raw)
	if atom == "" {
		return ProfileDecision{
			Outcome:  OutcomeDeny,
			Category: CategoryUnknown,
			Reason:   fmt.Sprintf("missing license is denied by %s profile", effective),
		}
	}
	cat := Categorize(atom)
	base, _, _ := strings.Cut(atom, " WITH ")
	if proprietaryMarker(strings.TrimSuffix(strings.ToLower(base), " license")) {
		return ProfileDecision{
			Outcome:  OutcomeDeny,
			License:  atom,
			Category: CategorySourceAvailable,
			Reason:   fmt.Sprintf("proprietary or unlicensed component %q is denied by %s profile", atom, effective),
		}
	}

	switch effective {
	case ProfileProprietaryDistributed:
		switch cat {
		case CategoryPublicDomain, CategoryPermissive:
			return ProfileDecision{Outcome: OutcomeAllow, License: atom, Category: cat}
		case CategoryWeakCopyleft:
			if strings.HasPrefix(strings.ToLower(atom), "lgpl-") && comp.Linkage != LinkageDynamic {
				return ProfileDecision{
					Outcome:  OutcomeReview,
					License:  atom,
					Category: cat,
					Reason:   "LGPL requires dynamic linking or relinkable object review in proprietary-distributed",
				}
			}
			return ProfileDecision{Outcome: OutcomeAllow, License: atom, Category: cat}
		default:
			return ProfileDecision{
				Outcome:  OutcomeDeny,
				License:  atom,
				Category: cat,
				Reason:   fmt.Sprintf("the %s profile denies %s (%s)", effective, atom, cat),
			}
		}

	case ProfileProprietaryNetwork:
		switch cat {
		case CategoryPublicDomain, CategoryPermissive, CategoryWeakCopyleft, CategoryCopyleft:
			return ProfileDecision{Outcome: OutcomeAllow, License: atom, Category: cat}
		default:
			return ProfileDecision{
				Outcome:  OutcomeDeny,
				License:  atom,
				Category: cat,
				Reason:   fmt.Sprintf("the %s profile denies %s (%s)", effective, atom, cat),
			}
		}

	case ProfileOSSPermissive:
		switch cat {
		case CategoryPublicDomain, CategoryPermissive:
			return ProfileDecision{Outcome: OutcomeAllow, License: atom, Category: cat}
		default:
			return ProfileDecision{
				Outcome:  OutcomeDeny,
				License:  atom,
				Category: cat,
				Reason:   fmt.Sprintf("the %s profile denies %s (%s)", effective, atom, cat),
			}
		}

	case ProfileOSSCopyleft:
		return evalOSSCopyleftAtom(opts.ProjectLicense, atom, cat)

	default:
		return ProfileDecision{
			Outcome:  OutcomeDeny,
			License:  atom,
			Category: cat,
			Reason:   fmt.Sprintf("unsupported profile %q", effective),
		}
	}
}

func evalOSSCopyleftAtom(projectLicense, atom string, cat Category) ProfileDecision {
	switch cat {
	case CategorySourceAvailable, CategoryUnknown:
		return ProfileDecision{
			Outcome:  OutcomeDeny,
			License:  atom,
			Category: cat,
			Reason:   fmt.Sprintf("the oss-copyleft profile denies %s (%s)", atom, cat),
		}
	}
	proj := strings.TrimSpace(NormalizeID(projectLicense))
	projCat := CategoryUnknown
	if proj != "" {
		projCat = CategorizeExpression(proj)
	}
	if cat == CategoryNetworkCopyleft {
		if projCat != CategoryNetworkCopyleft {
			return ProfileDecision{
				Outcome:  OutcomeDeny,
				License:  atom,
				Category: cat,
				Reason:   fmt.Sprintf("network-copyleft %s is incompatible with project license %q", atom, projectLicense),
			}
		}
		if strings.HasPrefix(strings.ToLower(atom), "sspl-") && !strings.EqualFold(proj, atom) {
			return ProfileDecision{
				Outcome:  OutcomeDeny,
				License:  atom,
				Category: cat,
				Reason:   fmt.Sprintf("%s is not OSI-compliant and is incompatible with %s", atom, proj),
			}
		}
		if !strings.EqualFold(proj, atom) && (!strings.EqualFold(proj, "AGPL-3.0-or-later") || !strings.EqualFold(atom, "AGPL-3.0-only")) {
			return ProfileDecision{
				Outcome:  OutcomeReview,
				License:  atom,
				Category: cat,
				Reason:   fmt.Sprintf("review network-copyleft %s compatibility with %s", atom, proj),
			}
		}
		return ProfileDecision{Outcome: OutcomeAllow, License: atom, Category: cat}
	}

	if proj == "" {
		if cat == CategoryPermissive || cat == CategoryPublicDomain {
			return ProfileDecision{Outcome: OutcomeAllow, License: atom, Category: cat}
		}
		return ProfileDecision{
			Outcome:  OutcomeReview,
			License:  atom,
			Category: cat,
			Reason:   "project license unspecified; review copyleft compatibility for " + atom,
		}
	}

	projLower := strings.ToLower(proj)
	atomLower := strings.ToLower(atom)
	if strings.HasPrefix(projLower, "gpl-2.0-only") {
		if strings.HasPrefix(atomLower, "apache-") || strings.HasPrefix(atomLower, "gpl-3.") || strings.HasPrefix(atomLower, "lgpl-3.") || strings.HasPrefix(atomLower, "mpl-2.0") {
			return ProfileDecision{
				Outcome:  OutcomeReview,
				License:  atom,
				Category: cat,
				Reason:   fmt.Sprintf("%s may be incompatible with %s", atom, proj),
			}
		}
	}
	if strings.HasPrefix(projLower, "gpl-3.0") && strings.HasPrefix(atomLower, "gpl-2.0-only") {
		return ProfileDecision{
			Outcome:  OutcomeReview,
			License:  atom,
			Category: cat,
			Reason:   fmt.Sprintf("%s is incompatible with %s", atom, proj),
		}
	}
	return ProfileDecision{Outcome: OutcomeAllow, License: atom, Category: cat}
}

func outcomeRank(o ProfileOutcome) int {
	switch o {
	case OutcomeAllow:
		return 0
	case OutcomeReview:
		return 1
	default:
		return 2
	}
}

func worseDecision(current, candidate *ProfileDecision) *ProfileDecision {
	if current == nil || outcomeRank(candidate.Outcome) > outcomeRank(current.Outcome) {
		return candidate
	}
	return current
}

func betterDecision(current, candidate *ProfileDecision) *ProfileDecision {
	if current == nil || outcomeRank(candidate.Outcome) < outcomeRank(current.Outcome) {
		return candidate
	}
	return current
}

package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/auth"
)

// routeScope declares what a scoped API token must hold to reach one route.
// Exactly one of the modes applies; the zero value is a capability requirement.
type routeScope struct {
	// sessionOnly rejects every scoped token: the route is reachable from a
	// browser session (or a legacy unscoped token) only.
	sessionOnly bool
	// self is the token's own identity — reachable with any scope.
	self bool
	// anyGrant requires at least one granted capability rather than a specific
	// one: org/repo metadata a token needs to address the resources it can use.
	anyGrant bool
	// orgWide requires `repos.mode=all`: the route reads or writes across every
	// repository in the org, so a repo-restricted token can never satisfy it.
	orgWide    bool
	capability apitoken.Capability
	level      apitoken.AccessLevel
}

func sessionOnlyRoute() routeScope { return routeScope{sessionOnly: true} }
func selfRoute() routeScope        { return routeScope{self: true} }
func anyGrantRoute() routeScope    { return routeScope{anyGrant: true} }
func orgWideAnyRoute() routeScope  { return routeScope{anyGrant: true, orgWide: true} }

func needs(capability apitoken.Capability, level apitoken.AccessLevel) routeScope {
	return routeScope{capability: capability, level: level}
}

func needsOrgWide(capability apitoken.Capability, level apitoken.AccessLevel) routeScope {
	return routeScope{capability: capability, level: level, orgWide: true}
}

func (rs routeScope) allows(scope apitoken.Scope, org, repoSlug string) bool {
	switch {
	case rs.sessionOnly:
		return false
	case rs.self:
		return true
	case rs.anyGrant:
		return scope.HasPermissions() && rs.matchesResources(scope, org, repoSlug)
	case rs.orgWide:
		return scope.AllowsOrgWide(rs.capability, rs.level, org)
	default:
		return scope.Allows(rs.capability, rs.level, org, repoSlug)
	}
}

func (rs routeScope) matchesResources(scope apitoken.Scope, org, repoSlug string) bool {
	if !scope.CoversOrg(org) {
		return false
	}
	if rs.orgWide {
		return scope.Repos.Mode == apitoken.RepoAll
	}
	return repoSlug == "" || scope.Repos.Includes(repoSlug)
}

const (
	orgRoute  = "/api/v1/orgs/{provider}/{slug}"
	repoRoute = orgRoute + "/repos/{repoSlug}"
)

// routeScopes is the deny-by-default capability declaration for every route
// behind auth.SessionAuth. A scoped token is rejected on any route absent from
// this table; TestEveryAuthenticatedRouteDeclaresScope keeps it exhaustive.
//
// Org and repo slugs are matched from the URL because both lookups are exact
// (`WHERE provider = $1 AND slug = $2`, `WHERE org_id = $1 AND slug = $2`), so
// the path segment is the canonical slug for any request that resolves.
var routeScopes = map[string]routeScope{
	"GET /api/v1/users/me": selfRoute(),
	// UUID route. The handler checks both capability and resolved resource scope.
	"POST /api/v1/repos/{repoID}/push-hints":                    anyGrantRoute(),
	"GET /api/v1/repos/{repoID}/commits/{commitSHA}/completion": anyGrantRoute(),
	// ADR-037 catalog lookup: reference data any authenticated caller needs
	// to render CWE titles, so no capability gates it.
	"GET /api/v1/cwe":      selfRoute(),
	"GET /api/v1/cwe/sets": selfRoute(),
	// ADR-035 scanner catalog: reference data CI and the UI need, no
	// credentials in it.
	"GET /api/v1/scanner-catalog": selfRoute(),
	// Tools page: inline documents only, nothing stored is read.
	"POST /api/v1/tools/sbom/compare": sessionOnlyRoute(),

	"GET /api/v1/instance/settings/banners": sessionOnlyRoute(),
	"PUT /api/v1/instance/settings/banners": sessionOnlyRoute(),
	"GET /api/v1/instance/settings/admins":  sessionOnlyRoute(),
	"GET /api/v1/instance/audit-logs":       sessionOnlyRoute(),
	// Watches change what every org on the instance is told about, so like the
	// other instance surfaces they are session-only: no API token carries
	// instance authority.
	// ADR-028 advisory curation. All session-only: these are operator surfaces,
	// not anything a CI token should reach.
	"GET /api/v1/instance/advisories/":                     sessionOnlyRoute(),
	"GET /api/v1/instance/advisories/events":               sessionOnlyRoute(),
	"GET /api/v1/instance/advisories/{advisoryID}/events":  sessionOnlyRoute(),
	"GET /api/v1/instance/advisories/watches/":             sessionOnlyRoute(),
	"POST /api/v1/instance/advisories/watches/":            sessionOnlyRoute(),
	"GET /api/v1/instance/advisories/watches/candidates":   sessionOnlyRoute(),
	"DELETE /api/v1/instance/advisories/watches/{watchID}": sessionOnlyRoute(),
	"GET /api/v1/instance/members":                         sessionOnlyRoute(),
	"POST /api/v1/instance/members/grants":                 sessionOnlyRoute(),
	"POST /api/v1/instance/members/revocations":            sessionOnlyRoute(),
	"POST /api/v1/instance/users/{userID}/anonymize":       sessionOnlyRoute(),
	"GET /api/v1/instance/jobs/overview":                   sessionOnlyRoute(),
	"GET /api/v1/instance/jobs/timeline":                   sessionOnlyRoute(),
	"GET /api/v1/instance/jobs/stats":                      sessionOnlyRoute(),
	"GET /api/v1/instance/storage":                         sessionOnlyRoute(),
	"GET /api/v1/instance/forges/confinement":              sessionOnlyRoute(),
	"GET /api/v1/instance/forges/events":                   sessionOnlyRoute(),

	"GET /api/v1/notifications":              sessionOnlyRoute(),
	"GET /api/v1/notifications/unread-count": sessionOnlyRoute(),
	"POST /api/v1/notifications/{id}/read":   sessionOnlyRoute(),
	"POST /api/v1/notifications/read-all":    sessionOnlyRoute(),

	// ADR-043: a token must never approve a token; the approval page is a
	// browser session action. Revoking the calling token is the token's own.
	"GET /api/v1/auth/device":                       sessionOnlyRoute(),
	"POST /api/v1/auth/device/approve":              sessionOnlyRoute(),
	"POST /api/v1/auth/device/deny":                 sessionOnlyRoute(),
	"DELETE /api/v1/users/me/api-keys/current":      selfRoute(),
	"POST /api/v1/users/me/api-keys/":               sessionOnlyRoute(),
	"GET /api/v1/users/me/api-keys/":                sessionOnlyRoute(),
	"PATCH /api/v1/users/me/api-keys/{keyID}":       sessionOnlyRoute(),
	"DELETE /api/v1/users/me/api-keys/{keyID}":      sessionOnlyRoute(),
	"POST /api/v1/users/me/api-keys/{keyID}/rotate": sessionOnlyRoute(),

	// Personal search presets. Reading and managing personal UI presets via
	// the user-owned IDE token is allowed since ADR-062 (amending ADR-033 /
	// ADR-042). Handlers refuse tokens without a user (service principals).
	"GET /api/v1/users/me/search-presets/":              selfRoute(),
	"POST /api/v1/users/me/search-presets/":             selfRoute(),
	"PUT /api/v1/users/me/search-presets/{presetID}":    selfRoute(),
	"DELETE /api/v1/users/me/search-presets/{presetID}": selfRoute(),

	"GET /api/v1/orgs/onboardable": sessionOnlyRoute(),
	"POST /api/v1/orgs/":           sessionOnlyRoute(),
	"GET /api/v1/orgs/":            sessionOnlyRoute(),

	"POST /api/v1/secret-scan/check":  needs(apitoken.CapSecrets, apitoken.AccessRead),
	"POST /api/v1/upload":             needs(apitoken.CapUploads, apitoken.AccessWrite),
	"GET /api/v1/uploads/{id}/status": needs(apitoken.CapUploads, apitoken.AccessRead),

	"GET " + orgRoute + "/":            anyGrantRoute(),
	"PUT " + orgRoute + "/":            needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/":         sessionOnlyRoute(),
	"POST " + orgRoute + "/sca/enable": needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),

	"GET " + orgRoute + "/dashboard":                                   needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/vulnerabilities":                             needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/cwes":                                        needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/search":                                      needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/compliance/export":                           needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/compliance/iso27001":                         needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/compliance/soa":                              needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/components":                                  needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + orgRoute + "/scorecards":                                  needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + orgRoute + "/policy/packages":                             needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + orgRoute + "/policy/packages":                            needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + orgRoute + "/policy/packages/acceptances":                 needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + orgRoute + "/policy/packages/acceptances":                needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/policy/packages/acceptances":              needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/advisories/match":                           needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/advisories/export":                           needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/dependencies/not-shipped":                    needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + orgRoute + "/dependencies/not-shipped":                   needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/dependencies/not-shipped/{entryID}":       needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/licenses":                                    needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + orgRoute + "/licenses/components":                         needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + orgRoute + "/licenses/lookups":                            needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + orgRoute + "/licenses/lookups":                            needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/licenses/policy":                             needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"PUT " + orgRoute + "/licenses/policy":                             needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + orgRoute + "/licenses/simulate":                          needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + orgRoute + "/products/posture":                            needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + orgRoute + "/components/scan":                            needsOrgWide(apitoken.CapComponents, apitoken.AccessWrite),
	"GET " + orgRoute + "/tool-catalog":                                orgWideAnyRoute(),
	"GET " + orgRoute + "/producer-policies":                           needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"PUT " + orgRoute + "/producer-policies":                           needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/producer-policies":                        needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/scanner-requirements":                        needsOrgWide(apitoken.CapUploads, apitoken.AccessRead),
	"GET " + orgRoute + "/scan-coverage":                               needsOrgWide(apitoken.CapUploads, apitoken.AccessRead),
	"POST " + orgRoute + "/scanner-settings/bulk":                      needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + orgRoute + "/scan-coverage/refresh":                      needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"PUT " + orgRoute + "/scanner-requirements":                        needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/scanner-requirements":                     needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + orgRoute + "/coverage-exceptions/{exceptionID}/decision": needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/settings":                                    needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + orgRoute + "/settings":                                    needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/sast-policy":                                 needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + orgRoute + "/sast-policy":                                 needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/categories/facets":                           needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"POST " + orgRoute + "/categories/backfill":                        needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/categories/rollout":                          needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + orgRoute + "/categories/rollout":                          needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/rulepacks/blobs/{digest}":                    needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"GET " + orgRoute + "/rulepacks/releases":                          needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"POST " + orgRoute + "/rulepacks/releases":                         needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/rulepacks/stacks":                            needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"POST " + orgRoute + "/rulepacks/stacks/{stackID}/activate":        needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + orgRoute + "/rulepacks/stacks/{stackID}/rollback":        needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/rulepacks/trust-policy":                      needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + orgRoute + "/rulepacks/trust-policy":                      needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + orgRoute + "/rulepacks/verifications/run":                needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + orgRoute + "/rulepacks/cutover/evaluate":                 needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"GET " + orgRoute + "/audit-logs":                                  needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),

	"GET " + orgRoute + "/api-keys/":                 sessionOnlyRoute(),
	"GET " + orgRoute + "/api-keys/exposure":         sessionOnlyRoute(),
	"POST " + orgRoute + "/api-keys/":                sessionOnlyRoute(),
	"PATCH " + orgRoute + "/api-keys/{keyID}":        sessionOnlyRoute(),
	"DELETE " + orgRoute + "/api-keys/{keyID}":       sessionOnlyRoute(),
	"POST " + orgRoute + "/api-keys/{keyID}/rotate":  sessionOnlyRoute(),
	"POST " + orgRoute + "/api-keys/{keyID}/approve": sessionOnlyRoute(),
	"POST " + orgRoute + "/api-keys/{keyID}/reject":  sessionOnlyRoute(),

	"GET " + orgRoute + "/members/":              needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"POST " + orgRoute + "/members/":             needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"PUT " + orgRoute + "/members/{userID}/role": needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/members/{userID}":   needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),

	// CVE triage acts with instance-wide authority (it authors advisory data
	// every org reads), which no API token may carry: browser sessions only,
	// whatever an org-scoped token's grants say.
	"GET " + orgRoute + "/triage/":                   sessionOnlyRoute(),
	"GET " + orgRoute + "/triage/{itemID}":           sessionOnlyRoute(),
	"POST " + orgRoute + "/triage/{itemID}/decision": sessionOnlyRoute(),

	"GET " + orgRoute + "/integrations/":                        needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"POST " + orgRoute + "/integrations/":                       needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/integrations/{integrationID}/":        needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"GET " + orgRoute + "/integrations/{integrationID}/health":  needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"POST " + orgRoute + "/integrations/{integrationID}/replay": needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"PUT " + orgRoute + "/integrations/{integrationID}/":        needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/integrations/{integrationID}/":     needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),

	"GET " + orgRoute + "/notification-rules/":             needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"POST " + orgRoute + "/notification-rules/":            needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + orgRoute + "/notification-rules/dry-run":     needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/notification-rules/{ruleID}/":    needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + orgRoute + "/notification-rules/{ruleID}/":    needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/notification-rules/{ruleID}/": needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),

	"GET " + orgRoute + "/quality-gates/":             needsOrgWide(apitoken.CapQualityGates, apitoken.AccessRead),
	"POST " + orgRoute + "/quality-gates/":            needsOrgWide(apitoken.CapQualityGates, apitoken.AccessWrite),
	"GET " + orgRoute + "/quality-gates/{gateID}/":    needsOrgWide(apitoken.CapQualityGates, apitoken.AccessRead),
	"PUT " + orgRoute + "/quality-gates/{gateID}/":    needsOrgWide(apitoken.CapQualityGates, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/quality-gates/{gateID}/": needsOrgWide(apitoken.CapQualityGates, apitoken.AccessWrite),

	"GET " + orgRoute + "/clients/":                          needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + orgRoute + "/clients/":                         needsOrgWide(apitoken.CapComponents, apitoken.AccessWrite),
	"GET " + orgRoute + "/clients/label-keys":                needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + orgRoute + "/clients/{clientSlug}/":             needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"PUT " + orgRoute + "/clients/{clientSlug}/":             needsOrgWide(apitoken.CapComponents, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/clients/{clientSlug}/":          needsOrgWide(apitoken.CapComponents, apitoken.AccessWrite),
	"GET " + orgRoute + "/clients/{clientSlug}/deployments":  needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + orgRoute + "/clients/{clientSlug}/deployments": needsOrgWide(apitoken.CapComponents, apitoken.AccessWrite),
	"GET " + orgRoute + "/clients/{clientSlug}/impact":       needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),

	"GET " + orgRoute + "/teams/":                                 needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"POST " + orgRoute + "/teams/":                                needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/teams/{teamSlug}/":                      needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + orgRoute + "/teams/{teamSlug}/":                      needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/teams/{teamSlug}/":                   needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/teams/{teamSlug}/members/":              needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"POST " + orgRoute + "/teams/{teamSlug}/members/":             needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"PUT " + orgRoute + "/teams/{teamSlug}/members/{userID}/role": needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/teams/{teamSlug}/members/{userID}":   needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),

	"GET " + orgRoute + "/repos/":      orgWideAnyRoute(),
	"POST " + orgRoute + "/repos/":     needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + orgRoute + "/repos/sync": needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),

	"GET " + repoRoute:                      anyGrantRoute(),
	"PUT " + repoRoute:                      needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + repoRoute:                   needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + repoRoute + "/removal-preview": needs(apitoken.CapAdmin, apitoken.AccessRead),
	"GET " + repoRoute + "/onboard":         needs(apitoken.CapAdmin, apitoken.AccessRead),
	"POST " + repoRoute + "/onboard":        needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + repoRoute + "/config":          anyGrantRoute(),
	// Effective config exposes org-inherited thresholds, so it needs the admin
	// read grant rather than the any-grant treatment the raw file gets.
	"GET " + repoRoute + "/pr-checks":           needs(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + repoRoute + "/pr-checks":           needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + repoRoute + "/pr-checks/backfill": needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + repoRoute + "/sast-policy":         needs(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + repoRoute + "/sast-policy":         needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + repoRoute + "/sast-policy/resume": needs(apitoken.CapAdmin, apitoken.AccessWrite),

	"GET " + repoRoute + "/config/effective": needs(apitoken.CapAdmin, apitoken.AccessRead),

	"GET " + repoRoute + "/refs":          anyGrantRoute(),
	"GET " + repoRoute + "/refs/enhanced": anyGrantRoute(),
	"GET " + repoRoute + "/snapshots":     anyGrantRoute(),
	"GET " + repoRoute + "/releases":      anyGrantRoute(),

	"POST " + repoRoute + "/releases/{releaseID}/divergence":               needs(apitoken.CapUploads, apitoken.AccessWrite),
	"POST " + repoRoute + "/releases/{releaseID}/clients":                  needs(apitoken.CapUploads, apitoken.AccessWrite),
	"DELETE " + repoRoute + "/releases/{releaseID}/clients/{deploymentID}": needs(apitoken.CapUploads, apitoken.AccessWrite),

	"GET " + repoRoute + "/snapshots/{snapshotID}/files":              needs(apitoken.CapUploads, apitoken.AccessRead),
	"GET " + repoRoute + "/snapshots/{snapshotID}/files.zip":          needs(apitoken.CapUploads, apitoken.AccessRead),
	"GET " + repoRoute + "/snapshots/{snapshotID}/files/{artifactID}": needs(apitoken.CapUploads, apitoken.AccessRead),
	"GET " + repoRoute + "/snapshots/{snapshotID}/coverage-source":    needs(apitoken.CapCoverage, apitoken.AccessRead),
	"GET " + repoRoute + "/snapshots/{snapshotID}/producer-runs":      needs(apitoken.CapUploads, apitoken.AccessRead),
	"GET " + repoRoute + "/applicability":                             needs(apitoken.CapUploads, apitoken.AccessRead),
	"POST " + repoRoute + "/applicability/refresh":                    needs(apitoken.CapUploads, apitoken.AccessWrite),
	"POST " + repoRoute + "/scan-plans":                               needs(apitoken.CapUploads, apitoken.AccessWrite),
	"GET " + repoRoute + "/scan-coverage":                             needs(apitoken.CapUploads, apitoken.AccessRead),
	"GET " + repoRoute + "/scanner-settings":                          needs(apitoken.CapUploads, apitoken.AccessRead),
	"PUT " + repoRoute + "/scanner-settings":                          needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"POST " + repoRoute + "/coverage-exceptions":                      needs(apitoken.CapTriage, apitoken.AccessWrite),
	"GET " + repoRoute + "/scope-overrides":                           needs(apitoken.CapUploads, apitoken.AccessRead),
	"POST " + repoRoute + "/scope-overrides":                          needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + repoRoute + "/scope-overrides":                        needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + repoRoute + "/scan-plans/{planID}":                       needs(apitoken.CapUploads, apitoken.AccessRead),

	"GET " + repoRoute + "/coverage": needs(apitoken.CapCoverage, apitoken.AccessRead),
	"GET " + repoRoute + "/tests":    needs(apitoken.CapCoverage, apitoken.AccessRead),

	"GET " + repoRoute + "/compare": needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/trends":  needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/summary": needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/delta/":  needs(apitoken.CapVulnerabilities, apitoken.AccessRead),

	"GET " + repoRoute + "/findings":               needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"POST " + repoRoute + "/findings":              needs(apitoken.CapVulnerabilities, apitoken.AccessWrite),
	"GET " + repoRoute + "/findings/facets":        needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/vulnerabilities":        needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/vulnerabilities/facets": needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/vulnerabilities/rules":  needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/cwes":                   needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/findings/{fingerprint}": needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	// Same capability as the detail it belongs to: the history says what
	// happened to this one finding, which is what reading the finding means.
	"GET " + repoRoute + "/findings/{fingerprint}/history":   needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"PUT " + repoRoute + "/findings/{fingerprint}/cwes":      needs(apitoken.CapVulnerabilities, apitoken.AccessWrite),
	"POST " + repoRoute + "/findings/{fingerprint}/reassert": needs(apitoken.CapVulnerabilities, apitoken.AccessWrite),
	"POST " + repoRoute + "/findings/{fingerprint}/retract":  needs(apitoken.CapVulnerabilities, apitoken.AccessWrite),
	"POST " + repoRoute + "/findings/{fingerprint}/resolve":  needs(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + repoRoute + "/reachability":                    needs(apitoken.CapUploads, apitoken.AccessWrite),
	"GET " + repoRoute + "/vulnerabilities/fingerprints":     needs(apitoken.CapVulnerabilities, apitoken.AccessRead),

	"PUT " + repoRoute + "/vulnerabilities/acceptance":           needs(apitoken.CapTriage, apitoken.AccessWrite),
	"PUT " + repoRoute + "/vulnerabilities/{vulnID}/acceptance":  needs(apitoken.CapTriage, apitoken.AccessWrite),
	"PUT " + repoRoute + "/vulnerabilities/{vulnID}/dispute":     needs(apitoken.CapTriage, apitoken.AccessWrite),
	"DELETE " + repoRoute + "/vulnerabilities/{vulnID}/dispute":  needs(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + repoRoute + "/vulnerabilities/{vulnID}/revocation": needs(apitoken.CapTriage, apitoken.AccessWrite),
	"GET " + repoRoute + "/finding-acceptances":                  needs(apitoken.CapTriage, apitoken.AccessRead),

	"GET " + repoRoute + "/vex/":                       needs(apitoken.CapTriage, apitoken.AccessRead),
	"GET " + repoRoute + "/vex/export":                 needs(apitoken.CapTriage, apitoken.AccessRead),
	"GET " + repoRoute + "/vex/{statementID}":          needs(apitoken.CapTriage, apitoken.AccessRead),
	"POST " + repoRoute + "/vex/":                      needs(apitoken.CapTriage, apitoken.AccessWrite),
	"PUT " + repoRoute + "/vex/{statementID}":          needs(apitoken.CapTriage, apitoken.AccessWrite),
	"DELETE " + repoRoute + "/vex/{statementID}":       needs(apitoken.CapTriage, apitoken.AccessWrite),
	"GET " + repoRoute + "/vex/{statementID}/history":  needs(apitoken.CapTriage, apitoken.AccessRead),
	"POST " + repoRoute + "/vex/{statementID}/approve": needs(apitoken.CapTriage, apitoken.AccessWrite),

	// Incidents (ADR-053): reading needs vulnerabilities read across the
	// organisation, acting needs triage write; settings and client delivery
	// are administration. Home spans every organisation of the user, so no
	// org-scoped token can reach it.
	"GET /api/v1/me/home":                                                      sessionOnlyRoute(),
	"GET " + orgRoute + "/incident-settings":                                   needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"PUT " + orgRoute + "/incident-settings":                                   needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/autolinks":                                           needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"POST " + orgRoute + "/autolinks":                                          needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"DELETE " + orgRoute + "/autolinks/{autolinkID}":                           needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/incidents/":                                          needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"POST " + orgRoute + "/incidents/":                                         needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"GET " + orgRoute + "/incidents/{number}/":                                 needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"PATCH " + orgRoute + "/incidents/{number}/":                               needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/decide":                          needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/decision/approve":                needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/withdraw":                        needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/merge":                           needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"GET " + orgRoute + "/incidents/{number}/merge-candidates":                 needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/merge/approve":                   needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/merge/cancel":                    needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/fix-available":                   needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/reconcile":                       needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/notes":                           needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/scope":                           needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/statements":                      needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/actions/{actionID}/{op}":         needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"GET " + orgRoute + "/incidents/{number}/filing-draft":                     needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"POST " + orgRoute + "/incidents/{number}/deliveries":                      needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/deliveries/{deliveryID}/approve": needsOrgWide(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + orgRoute + "/incidents/{number}/deliveries/{deliveryID}/verify":  needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/incidents/{number}/documents/{sha256}":               needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/incidents/{number}/dossier":                          needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/clients/{clientSlug}/delivery":                       needsOrgWide(apitoken.CapComponents, apitoken.AccessRead),
	"PUT " + orgRoute + "/clients/{clientSlug}/delivery":                       needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + orgRoute + "/clients/{clientSlug}/incident-deliveries":            needsOrgWide(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + orgRoute + "/clients/{clientSlug}/portal-tokens":                  sessionOnlyRoute(),
	"POST " + orgRoute + "/clients/{clientSlug}/portal-tokens":                 sessionOnlyRoute(),
	"DELETE " + orgRoute + "/clients/{clientSlug}/portal-tokens/{tokenID}":     sessionOnlyRoute(),
	"GET " + repoRoute + "/incidents":                                          needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/incident-rules":                                     needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/first-party-advisories":                             needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"POST " + repoRoute + "/first-party-advisories":                            needs(apitoken.CapTriage, apitoken.AccessWrite),
	"GET " + repoRoute + "/vulnerabilities/{vulnID}/incidents":                 needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/vulnerabilities/{vulnID}/revocation":                needs(apitoken.CapTriage, apitoken.AccessRead),
	"POST " + repoRoute + "/vulnerabilities/{vulnID}/recheck":                  needs(apitoken.CapTriage, apitoken.AccessWrite),

	"GET " + repoRoute + "/components":       needs(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + repoRoute + "/components/graph": needs(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + repoRoute + "/components/scan": needs(apitoken.CapComponents, apitoken.AccessWrite),
	"POST " + repoRoute + "/sbom/compare":    needs(apitoken.CapComponents, apitoken.AccessRead),

	"GET " + repoRoute + "/secrets/jobs":                   needs(apitoken.CapSecrets, apitoken.AccessRead),
	"POST " + repoRoute + "/secrets/scan":                  needs(apitoken.CapSecrets, apitoken.AccessWrite),
	"POST " + repoRoute + "/secrets/{vulnID}/validate":     needs(apitoken.CapSecrets, apitoken.AccessWrite),
	"POST " + repoRoute + "/secrets/{vulnID}/blast-radius": needs(apitoken.CapSecrets, apitoken.AccessRead),
	"POST " + repoRoute + "/secrets/{vulnID}/revoke":       needs(apitoken.CapSecrets, apitoken.AccessWrite),
	// Dependency extraction (ADR-045) writes components, like a component scan.
	"POST " + repoRoute + "/dependencies/extract":                            needs(apitoken.CapComponents, apitoken.AccessWrite),
	"POST " + repoRoute + "/fouine-scan":                                     needs(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + repoRoute + "/fouine-cache/packs/{digest}":                      needs(apitoken.CapUploads, apitoken.AccessRead),
	"PUT " + repoRoute + "/fouine-cache/packs/{digest}":                      needs(apitoken.CapUploads, apitoken.AccessWrite),
	"GET " + repoRoute + "/dependencies/extraction":                          needs(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + repoRoute + "/dependencies/shipping":                            needs(apitoken.CapComponents, apitoken.AccessRead),
	"GET " + repoRoute + "/notices":                                          needs(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + repoRoute + "/notices/prefetch":                                needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + repoRoute + "/products/posture":                                 needs(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + repoRoute + "/dependencies/not-shipped":                        needs(apitoken.CapTriage, apitoken.AccessWrite),
	"DELETE " + repoRoute + "/dependencies/not-shipped/{entryID}":            needs(apitoken.CapTriage, apitoken.AccessWrite),
	"POST " + repoRoute + "/releases/extract-all":                            needs(apitoken.CapComponents, apitoken.AccessWrite),
	"POST " + repoRoute + "/releases/{releaseID}/extract":                    needs(apitoken.CapComponents, apitoken.AccessWrite),
	"GET " + repoRoute + "/releases/{releaseID}/notice-evaluations":          sessionOnlyRoute(),
	"GET " + repoRoute + "/releases/{releaseID}/sources":                     needs(apitoken.CapComponents, apitoken.AccessRead),
	"POST " + repoRoute + "/releases/{releaseID}/notice-evaluations":         sessionOnlyRoute(),
	"POST " + repoRoute + "/releases/{releaseID}/sources":                    needs(apitoken.CapComponents, apitoken.AccessWrite),
	"POST " + repoRoute + "/releases/{releaseID}/sources/{sourceID}/revoke":  sessionOnlyRoute(),
	"POST " + repoRoute + "/releases/{releaseID}/sources/{sourceID}/restore": sessionOnlyRoute(),

	"GET " + repoRoute + "/pulls/{pr}/gate": needs(apitoken.CapQualityGates, apitoken.AccessRead),

	"GET " + orgRoute + "/remediation/maintenance-settings":  needsOrgWide(apitoken.CapAdmin, apitoken.AccessRead),
	"PUT " + orgRoute + "/remediation/maintenance-settings":  needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"PUT " + orgRoute + "/remediation/consent":               needsOrgWide(apitoken.CapAdmin, apitoken.AccessWrite),
	"GET " + repoRoute + "/remediation/capabilities":         needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/remediation/maintenance-targets":  needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"POST " + repoRoute + "/remediation/maintenance-targets": needs(apitoken.CapVulnerabilities, apitoken.AccessWrite),
	"POST " + repoRoute + "/remediation/prepare":             needs(apitoken.CapVulnerabilities, apitoken.AccessWrite),
	"GET " + repoRoute + "/remediation/{jobID}":              needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"GET " + repoRoute + "/remediation/{jobID}/versions":     needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"POST " + repoRoute + "/remediation/{jobID}/generate":    needs(apitoken.CapVulnerabilities, apitoken.AccessWrite),
	"POST " + repoRoute + "/remediation/{jobID}/cancel":      needs(apitoken.CapVulnerabilities, apitoken.AccessWrite),
	"GET " + repoRoute + "/remediation/{jobID}/patch":        needs(apitoken.CapVulnerabilities, apitoken.AccessRead),
	"POST " + repoRoute + "/remediation/{jobID}/publish":     needs(apitoken.CapAdmin, apitoken.AccessWrite),
}

// tokenScopeGuard is the deny-by-default gate for scoped API tokens (ADR-020).
// Sessions and legacy unscoped tokens pass straight through, keeping the check
// additive to RBAC. Every other request must match a declared route whose
// capability, org, and repository the token's scope satisfies; an undeclared or
// unmatched route is a denial, never a fallthrough.
func (s *Server) tokenScopeGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenAuth := auth.TokenAuthFromContext(r.Context())
		if tokenAuth == nil || !tokenAuth.Scoped {
			next.ServeHTTP(w, r)
			return
		}

		matchCtx := chi.NewRouteContext()
		pattern := s.router.Find(matchCtx, r.Method, routeMatchPath(r))
		if pattern == "" {
			api.JSONError(w, http.StatusForbidden, "token scope does not permit this action")
			return
		}

		rule, declared := lookupRouteScope(r.Method, pattern)
		if !declared {
			s.log.Warn().Str("method", r.Method).Str("route", pattern).Str("key_id", tokenAuth.KeyID.String()).Msg("scoped token denied on a route with no capability declaration")
			api.JSONError(w, http.StatusForbidden, "token scope does not permit this action")
			return
		}

		org, repoSlug := matchCtx.URLParam("slug"), matchCtx.URLParam("repoSlug")
		if !rule.allows(tokenAuth.Scope, org, repoSlug) {
			api.JSONError(w, http.StatusForbidden, rule.denialMessage(org, repoSlug))
			return
		}

		next.ServeHTTP(w, r)
	})
}

// lookupRouteScope resolves a matched chi pattern to its declaration. A mounted
// subrouter is reachable with and without its trailing slash, and chi reports
// the slashless stub pattern for the former, so both spellings resolve to the
// one declaration chi.Walk reports.
func lookupRouteScope(method, pattern string) (routeScope, bool) {
	if rule, ok := routeScopes[method+" "+pattern]; ok {
		return rule, true
	}
	if strings.HasSuffix(pattern, "/") {
		return routeScope{}, false
	}
	rule, ok := routeScopes[method+" "+pattern+"/"]
	return rule, ok
}

// denialMessage names what the route needed, per ADR-020's "denials return 403
// with which permission was missing". Session-only routes stay generic — the
// answer there is "no token works", not a grant to add.
func (rs routeScope) denialMessage(org, repoSlug string) string {
	switch {
	case rs.sessionOnly:
		return "this action is only available from a browser session, not with an API token"
	case rs.anyGrant && rs.orgWide:
		return fmt.Sprintf("token scope does not permit organization-wide access (requires repos.mode=all in %s)", org)
	case rs.anyGrant:
		return "token scope does not permit this action (requires at least one granted capability on " + requestTarget(org, repoSlug) + ")"
	case rs.orgWide:
		return fmt.Sprintf(
			"token scope does not permit organization-wide access (requires %s:%s across every repository in %s; this token is limited to specific repositories)",
			rs.capability, rs.level, org,
		)
	default:
		return deniedMessage(rs.capability, rs.level, requestTarget(org, repoSlug))
	}
}

// routeMatchPath mirrors how chi derives the path it routes on, so a dry-run
// match against the root router resolves the same pattern the request will hit.
func routeMatchPath(r *http.Request) string {
	if r.URL.RawPath != "" {
		return r.URL.RawPath
	}
	if r.URL.Path == "" {
		return "/"
	}
	return r.URL.Path
}

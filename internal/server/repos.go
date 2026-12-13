package server

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/comparison"
	"github.com/hibouhq/hibou/internal/delta"
	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/store"
)

type enrollRepoRequest struct {
	Name          string     `json:"name"`
	Slug          string     `json:"slug"`
	ProviderID    string     `json:"provider_id"`
	DefaultBranch string     `json:"default_branch,omitempty"`
	TeamID        *uuid.UUID `json:"team_id,omitempty"`
}

type updateRepoRequest struct {
	Name          *string    `json:"name,omitempty"`
	DefaultBranch *string    `json:"default_branch,omitempty"`
	TeamID        *uuid.UUID `json:"team_id,omitempty"`

	teamIDSet bool
}

func (r *updateRepoRequest) UnmarshalJSON(data []byte) error {
	type alias updateRepoRequest
	var payload alias
	if err := json.Unmarshal(data, &payload); err != nil {
		return err
	}

	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}

	*r = updateRepoRequest(payload)
	_, r.teamIDSet = probe["team_id"]
	return nil
}

type comparePRInfo struct {
	Number       int    `json:"number"`
	Title        string `json:"title"`
	SourceBranch string `json:"source_branch"`
	TargetBranch string `json:"target_branch"`
	State        string `json:"state"`
}

type refSnapshotResponse struct {
	RefName    string    `json:"ref_name"`
	SnapshotID uuid.UUID `json:"snapshot_id"`
	CommitSHA  string    `json:"commit_sha"`
	Date       time.Time `json:"date"`
	// ScanStatus is the latest advisory scan's state for this snapshot
	// (running|complete|failed|none) so the UI can say "scanning components…"
	// instead of rendering zero vulnerabilities as a final answer.
	ScanStatus string `json:"scan_status,omitempty"`
}

type componentEntryResponse struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem"`
	Purl      string   `json:"purl"`
	VulnCount int      `json:"vuln_count"`
	Licenses  []string `json:"licenses"`
}

type componentUpdateResponse struct {
	Name          string   `json:"name"`
	Ecosystem     string   `json:"ecosystem"`
	Purl          string   `json:"purl"`
	BaseVersion   string   `json:"base_version"`
	HeadVersion   string   `json:"head_version"`
	BaseVulnCount int      `json:"base_vuln_count"`
	HeadVulnCount int      `json:"head_vuln_count"`
	Licenses      []string `json:"licenses"`
}

type componentDiffResponse struct {
	Added     []componentEntryResponse  `json:"added"`
	Removed   []componentEntryResponse  `json:"removed"`
	Updated   []componentUpdateResponse `json:"updated"`
	Unchanged int                       `json:"unchanged"`
	// BaseLicenses is every license present anywhere in the base snapshot.
	// Without it the only base-side licenses a client could see were those on
	// removed components, so a license carried by an unchanged dependency read
	// as "introduced by this change".
	BaseLicenses []string `json:"base_licenses"`
}

type compareResultResponse struct {
	Base          refSnapshotResponse       `json:"base"`
	Head          refSnapshotResponse       `json:"head"`
	Delta         *delta.DeltaResult        `json:"delta"`
	ComponentDiff componentDiffResponse     `json:"component_diff"`
	CoverageDiff  *comparison.CoverageDiff  `json:"coverage_diff"`
	PatchCoverage *comparison.PatchCoverage `json:"patch_coverage,omitempty"`
	TestDiff      *comparison.TestDiff      `json:"test_diff"`
	Gate          *delta.GateResult         `json:"gate,omitempty"`
	// GateSource: "persisted" = the exact verdict the forge check shows (the
	// two surfaces cannot disagree); "computed" = live evaluation for
	// comparisons no check was published for.
	GateSource string         `json:"gate_source,omitempty"`
	GateCommit string         `json:"gate_commit,omitempty"`
	PR         *comparePRInfo `json:"pr,omitempty"`
}

type trendPointResponse struct {
	SnapshotID       uuid.UUID `json:"snapshot_id"`
	Date             time.Time `json:"date"`
	CommitSHA        string    `json:"commit_sha"`
	FindingsCritical int       `json:"findings_critical"`
	FindingsHigh     int       `json:"findings_high"`
	FindingsMedium   int       `json:"findings_medium"`
	FindingsUnknown  int       `json:"findings_unknown"`
	FindingsLow      int       `json:"findings_low"`
	FindingsInfo     int       `json:"findings_info"`
	VulnsCritical    int       `json:"vulns_critical"`
	VulnsHigh        int       `json:"vulns_high"`
	VulnsMedium      int       `json:"vulns_medium"`
	VulnsUnknown     int       `json:"vulns_unknown"`
	VulnsLow         int       `json:"vulns_low"`
	VulnsInfo        int       `json:"vulns_info"`
	ComponentsTotal  int       `json:"components_total"`
}

// @Summary      Enroll repository
// @Description  Enroll a repository in an organization when the caller is an admin
// @Tags         repositories
// @Accept       json
// @Produce      json
// @Param        provider  path      string             true  "Forge provider"
// @Param        slug      path      string             true  "Organization slug"
// @Param        payload   body      enrollRepoRequest  true  "Repository details"
// @Success      201       {object}  api.Response{data=store.Repository}
// @Failure      400       {object}  api.Response
// @Failure      401       {object}  api.Response
// @Failure      403       {object}  api.Response
// @Failure      404       {object}  api.Response
// @Failure      500       {object}  api.Response
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/repos [post]
func (s *Server) handleEnrollRepo(w http.ResponseWriter, r *http.Request) {
	user, org, ok := s.loadAdminOrgForEnrollment(w, r)
	if !ok {
		return
	}
	input, ok := decodeEnrollRepoRequest(w, r)
	if !ok {
		return
	}
	provider := chi.URLParam(r, "provider")
	providerID, err := s.canonicalEnrollProviderID(r.Context(), provider, org, input.ProviderID)
	if errors.Is(err, errEnrollForeignRepository) {
		api.JSONError(w, http.StatusForbidden, "repository is not owned by the forge account bound to this organization")
		return
	}
	if errors.Is(err, errEnrollOwnerUnresolved) {
		api.JSONError(w, http.StatusUnprocessableEntity, "provider_id must be owner/name or the id of a repository in this organization's synced forge inventory")
		return
	}
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to resolve repository")
		return
	}
	input.ProviderID = providerID

	repo, err := s.queries.CreateRepository(
		r.Context(),
		org.ID,
		input.TeamID,
		input.Name,
		input.Slug,
		provider,
		input.ProviderID,
		input.DefaultBranch,
		"enrolled",
	)
	if !handleEnrollRepoCreateError(w, err) {
		return
	}

	s.writeRepositoryAuditLog(r, user, org.ID, repo.ID, audit.ActionRepoEnrolled, map[string]any{
		"name": repo.Name,
		"slug": repo.Slug,
	})

	// Baseline the whole history once at enrolment; pushes only scan their range.
	s.enqueueEnrollmentSecretScan(r.Context(), repo)
	// And inventory the default branch, so dependencies exist before the first push.
	s.enqueueEnrollmentDepExtraction(r.Context(), repo)
	s.enqueueEnrollmentFouineScan(r.Context(), repo)

	api.JSON(w, http.StatusCreated, repo)
}

// errEnrollForeignRepository rejects enrolling a repository whose owner is not
// the forge account bound to the org. Installation tokens are minted by owner,
// so accepting it would let this org act with another tenant's installation
// (clone, read source, post checks, open PRs). Security audit §3.1.
var errEnrollForeignRepository = errors.New("repository owner is not the organization's forge account")

// errEnrollOwnerUnresolved rejects a provider id whose owner cannot be
// determined: an opaque id (GitHub, GitLab or Forgejo numeric id) absent from
// the forge inventory. Accepting it skipped the owner check entirely, and
// forge events for that id were then routed to whichever org enrolled it
// first.
var errEnrollOwnerUnresolved = errors.New("repository owner could not be resolved")

// canonicalEnrollProviderID resolves the provider id to the inventory's
// canonical key, preferring the org's own forge account inventory, then
// refuses any id whose owner is not that account. A global inventory match is
// only used to canonicalise (numeric ids, spelling); the owner check that
// follows still decides, so another tenant's repository cannot be enrolled by
// its id or its key.
func (s *Server) canonicalEnrollProviderID(ctx context.Context, provider string, org *store.Organization, providerID string) (string, error) {
	providerID = strings.TrimSpace(providerID)
	if providerID == "" {
		return providerID, nil
	}

	canonical, err := s.resolveEnrollInventoryKey(ctx, provider, org.BoundForgeAccount(), providerID)
	if err != nil {
		return "", err
	}
	owner, err := s.queries.RepositoryForgeOwner(ctx, provider, canonical)
	if err != nil {
		return "", err
	}
	if owner == "" {
		return "", errEnrollOwnerUnresolved
	}
	bound, err := s.queries.ForgeOwnerBoundToOrg(ctx, org.ID, owner)
	if err != nil {
		return "", err
	}
	if !bound {
		return "", errEnrollForeignRepository
	}
	return canonical, nil
}

func (s *Server) resolveEnrollInventoryKey(ctx context.Context, provider, account, providerID string) (string, error) {
	inv, err := s.queries.GetForgeRepositoryForAccount(ctx, provider, account, providerID)
	if err != nil {
		return "", err
	}
	if inv != nil && strings.TrimSpace(inv.ProviderKey) != "" {
		return inv.ProviderKey, nil
	}

	// Owner/name spellings (case, full_name vs provider key) within the
	// org's own account inventory.
	inventory, err := s.queries.ListForgeRepositoriesByAccount(ctx, provider, account)
	if err != nil {
		return "", err
	}
	target := normalizeInventoryRepoKey(providerID)
	for i := range inventory {
		inv := inventory[i]
		if strings.TrimSpace(inv.ProviderKey) == "" {
			continue
		}
		if normalizeInventoryRepoKey(inv.ProviderKey) == target || normalizeInventoryRepoKey(inv.FullName) == target {
			return inv.ProviderKey, nil
		}
	}

	// Account-independent match: covers inventory rows mirrored under a login
	// that differs from the org's bound account (GitLab subgroups, legacy
	// orgs). The caller's owner check rejects anything foreign.
	inv, err = s.queries.GetForgeRepositoryByProviderRepoID(ctx, provider, providerID)
	if err != nil {
		return "", err
	}
	if inv == nil {
		if inv, err = s.queries.GetForgeRepositoryByProviderKey(ctx, provider, providerID); err != nil {
			return "", err
		}
	}
	if inv != nil && strings.TrimSpace(inv.ProviderKey) != "" {
		return inv.ProviderKey, nil
	}
	return providerID, nil
}

func (s *Server) loadAdminOrgForEnrollment(w http.ResponseWriter, r *http.Request) (*store.User, *store.Organization, bool) {
	if !s.hasPrincipal(r) {
		api.JSONError(w, http.StatusUnauthorized, "authentication required")
		return nil, nil, false
	}
	user := UserFromContext(r.Context())
	org, err := s.resolveOrg(r)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load organization")
		return nil, nil, false
	}
	if org == nil {
		api.JSONError(w, http.StatusNotFound, "organization not found")
		return nil, nil, false
	}
	role, err := s.principalOrgRole(r, org.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load organization")
		return nil, nil, false
	}
	if role != "admin" {
		api.JSONError(w, http.StatusForbidden, "admin access required")
		return nil, nil, false
	}
	return user, org, true
}

func decodeEnrollRepoRequest(w http.ResponseWriter, r *http.Request) (enrollRepoRequest, bool) {
	var input enrollRepoRequest
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid JSON body")
		return enrollRepoRequest{}, false
	}
	input.Name = strings.TrimSpace(input.Name)
	input.Slug = strings.TrimSpace(input.Slug)
	input.ProviderID = strings.TrimSpace(input.ProviderID)
	input.DefaultBranch = strings.TrimSpace(input.DefaultBranch)
	if input.DefaultBranch == "" {
		input.DefaultBranch = "main"
	}
	if input.Name == "" {
		api.JSONError(w, http.StatusBadRequest, "name is required")
		return enrollRepoRequest{}, false
	}
	if !validRepoName(input.Name) {
		api.JSONError(w, http.StatusBadRequest, invalidRepoNameMessage)
		return enrollRepoRequest{}, false
	}
	if input.Slug == "" {
		api.JSONError(w, http.StatusBadRequest, "slug is required")
		return enrollRepoRequest{}, false
	}
	if !api.IsValidSlug(input.Slug) {
		api.JSONError(w, http.StatusBadRequest, "slug must be 2-63 characters of lowercase letters, numbers, or hyphens")
		return enrollRepoRequest{}, false
	}
	if input.ProviderID == "" {
		api.JSONError(w, http.StatusBadRequest, "provider_id is required")
		return enrollRepoRequest{}, false
	}
	return input, true
}

const invalidRepoNameMessage = "name must be at most 255 characters with no '/', '\\', '..' or control characters"

// validRepoName refuses names that read as forge coordinates. A repository's
// name is a forge-coordinate fallback (repoCoordinates), so "victim/repo"
// once pointed forge calls at another tenant's repository.
func validRepoName(name string) bool {
	if name == "" || len(name) > 255 || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func handleEnrollRepoCreateError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return true
	}
	if isUniqueViolation(err) {
		if constraintName(err) == "repositories_provider_identity_key" {
			api.JSONError(w, http.StatusBadRequest, "repository with this provider_id already exists in this organization")
		} else {
			api.JSONError(w, http.StatusBadRequest, "repository slug already exists in this organization")
		}
		return false
	}
	if isForeignKeyViolation(err) {
		api.JSONError(w, http.StatusBadRequest, "team_id references an unknown team")
		return false
	}
	api.JSONError(w, http.StatusInternalServerError, "failed to create repository")
	return false
}

// @Summary      List repositories
// @Description  List repositories in an organization visible to organization members
// @Tags         repositories
// @Produce      json
// @Param        provider  path      string  true   "Forge provider"
// @Param        slug      path      string  true   "Organization slug"
// @Param        page      query     int     false  "Page number"
// @Param        per_page  query     int     false  "Items per page"
// @Success      200       {object}  api.ListResponse{data=[]repositoryInventoryEntry}
// @Failure      401       {object}  api.Response
// @Failure      404       {object}  api.Response
// @Failure      500       {object}  api.Response
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/repos [get]
func (s *Server) handleListRepos(w http.ResponseWriter, r *http.Request) {
	if !s.hasPrincipal(r) {
		api.JSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	org, err := s.resolveOrg(r)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load organization")
		return
	}
	if org == nil {
		api.JSONError(w, http.StatusNotFound, "organization not found")
		return
	}

	role, err := s.principalOrgRole(r, org.ID)
	if err != nil || role == "" {
		api.JSONError(w, http.StatusNotFound, "organization not found")
		return
	}

	pagination := api.ParsePagination(r)
	repos, _, err := s.listRepositoryInventory(r, org)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to list repositories")
		return
	}
	// A repository collaborator lists only what the forge granted them (§4.3).
	access, err := s.principalRepoAccess(r, org.ID, role)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to list repositories")
		return
	}
	repos = access.visibleInventory(repos)

	api.JSONList(w, paginateSlice(repos, pagination.Offset, pagination.PerPage), pagination.Page, pagination.PerPage, len(repos))
}

// @Summary      Get repository
// @Description  Get a repository by slug when the caller belongs to the organization
// @Tags         repositories
// @Produce      json
// @Param        provider  path      string  true  "Forge provider"
// @Param        slug      path      string  true  "Organization slug"
// @Param        repoSlug  path      string  true  "Repository slug"
// @Success      200       {object}  api.Response{data=store.Repository}
// @Failure      401       {object}  api.Response
// @Failure      404       {object}  api.Response
// @Failure      500       {object}  api.Response
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug} [get]
func (s *Server) handleGetRepo(w http.ResponseWriter, r *http.Request) {
	if !s.hasPrincipal(r) {
		api.JSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	org, err := s.resolveOrg(r)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load organization")
		return
	}
	if org == nil {
		api.JSONError(w, http.StatusNotFound, "organization not found")
		return
	}

	role, err := s.principalOrgRole(r, org.ID)
	if err != nil || role == "" {
		api.JSONError(w, http.StatusNotFound, "organization not found")
		return
	}

	repo, err := s.queries.GetRepositoryBySlug(r.Context(), org.ID, chi.URLParam(r, "repoSlug"))
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load repository")
		return
	}
	if repo == nil {
		api.JSONError(w, http.StatusNotFound, "repository not found")
		return
	}

	if !s.authorizeRepoRequest(w, r, org.ID, role, repo) {
		return
	}

	// Repository visibility lives on the forge_repositories sync record, not the
	// core repositories table, so join it onto the detail response. Without this
	// the frontend never receives `private` and renders every repo as Public.
	resp := s.repoDetailResponse(r.Context(), repo)
	coverage, err := s.dependencyCoverageForRepo(r.Context(), repo, repo.DefaultBranch)
	if err != nil {
		s.log.Error().Err(err).Str("repo_id", repo.ID.String()).Msg("load repository dependency coverage")
		api.JSONError(w, http.StatusInternalServerError, "failed to load repository dependency coverage")
		return
	}
	resp.SCA = &coverage
	// Tell the UI whether the viewer may open the repo-scoped audit log (org
	// admin or admin of the owning team); the endpoint enforces it regardless.
	if canAudit, auditErr := s.canViewRepoAudit(r, role, repo); auditErr == nil {
		resp.ViewerCanAudit = canAudit
	}
	resp.ViewerCanTriage = role == "admin" &&
		auth.RequireCapability(r.Context(), apitoken.CapTriage, apitoken.AccessWrite, org.Slug, repo.Slug) == nil
	s.recordRepoVisit(r, repo.ID)
	api.JSON(w, http.StatusOK, resp)
}

// repoVisibilityResponse augments store.Repository with the forge visibility.
// store.Repository (the core table) carries no visibility; it is sourced from
// the forge_repositories sync record.
type repoVisibilityResponse struct {
	*store.Repository
	Private    bool   `json:"private"`
	Visibility string `json:"visibility"`
	// HTMLURL is the repo's home on the forge, from the sync record (with a
	// provider_id-derived fallback). The UI builds every deep link — blob at a
	// commit, commit page, branch — from it; without it those render as plain
	// text.
	HTMLURL        string `json:"html_url,omitempty"`
	ViewerCanAudit bool   `json:"viewer_can_audit"`
	// ViewerCanTriage tells clients whether the caller may accept, reopen
	// or dispute this repo's findings, with the checks those endpoints run:
	// org admin role (after any login-token cap) and, for a token,
	// triage:write. The IDEs hide triage actions that would be refused.
	ViewerCanTriage bool         `json:"viewer_can_triage"`
	SCA             *scaCoverage `json:"sca,omitempty"`
}

func (s *Server) repoDetailResponse(ctx context.Context, repo *store.Repository) repoVisibilityResponse {
	resp := repoVisibilityResponse{Repository: repo, Visibility: "public"}
	if forgeRepo, err := s.queries.GetForgeRepositoryByProviderKey(ctx, repo.Provider, repo.ProviderID); err == nil && forgeRepo != nil {
		resp.Private = forgeRepo.Private
		if forgeRepo.Private {
			resp.Visibility = "private"
		}
		resp.HTMLURL = forgeRepo.HTMLURL
	}
	// Repos enrolled before the sync record existed (or manually) still have
	// owner/name coordinates; derive the URL the same way the inventory does.
	if resp.HTMLURL == "" {
		resp.HTMLURL = forgeRepoURL(nil, s.forgeWebURL(repo.Provider), repo.Provider, repo.ProviderID)
	}
	return resp
}

// @Summary      Update repository
// @Description  Update a repository when the caller is an organization admin
// @Tags         repositories
// @Accept       json
// @Produce      json
// @Param        provider  path      string             true  "Forge provider"
// @Param        slug      path      string             true  "Organization slug"
// @Param        repoSlug  path      string             true  "Repository slug"
// @Param        payload   body      updateRepoRequest  true  "Repository updates"
// @Success      200       {object}  api.Response{data=store.Repository}
// @Failure      400       {object}  api.Response
// @Failure      401       {object}  api.Response
// @Failure      403       {object}  api.Response
// @Failure      404       {object}  api.Response
// @Failure      500       {object}  api.Response
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug} [put]
func (s *Server) handleUpdateRepo(w http.ResponseWriter, r *http.Request) {
	org, repo, user, ok := s.loadAuthorizedRepoWithUser(w, r, true)
	if !ok {
		return
	}

	var input updateRepoRequest
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	name := repo.Name
	if input.Name != nil {
		name = strings.TrimSpace(*input.Name)
		if name == "" {
			api.JSONError(w, http.StatusBadRequest, "name must not be empty")
			return
		}
		if !validRepoName(name) {
			api.JSONError(w, http.StatusBadRequest, invalidRepoNameMessage)
			return
		}
	}

	defaultBranch := repo.DefaultBranch
	if input.DefaultBranch != nil {
		defaultBranch = strings.TrimSpace(*input.DefaultBranch)
		if defaultBranch == "" {
			api.JSONError(w, http.StatusBadRequest, "default_branch must not be empty")
			return
		}
	}

	teamID := repo.TeamID
	if input.teamIDSet {
		teamID = input.TeamID
	}

	updated, err := s.queries.UpdateRepository(r.Context(), repo.ID, teamID, name, repo.Slug, defaultBranch, repo.SyncState)
	if err != nil {
		if isForeignKeyViolation(err) {
			api.JSONError(w, http.StatusBadRequest, "team_id references an unknown team")
			return
		}
		api.JSONError(w, http.StatusInternalServerError, "failed to update repository")
		return
	}
	if updated == nil {
		api.JSONError(w, http.StatusNotFound, "repository not found")
		return
	}

	s.writeRepositoryAuditLog(r, user, org.ID, updated.ID, audit.ActionRepoUpdated, map[string]any{
		"name": updated.Name,
		"slug": updated.Slug,
	})

	api.JSON(w, http.StatusOK, updated)
}

// @Summary      Remove repository
// @Description  Remove a repository when the caller is an organization admin
// @Tags         repositories
// @Produce      json
// @Param        provider  path  string  true  "Forge provider"
// @Param        slug      path  string  true  "Organization slug"
// @Param        repoSlug  path  string  true  "Repository slug"
// @Param        purge_deployment_history query bool false "Explicitly purge inactive deployment history; active deployments still block removal"
// @Success      204       "No Content"
// @Failure      400       {object}  api.Response
// @Failure      401       {object}  api.Response
// @Failure      403       {object}  api.Response
// @Failure      404       {object}  api.Response
// @Failure      409       {object}  api.Response
// @Failure      500       {object}  api.Response
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug} [delete]
// purgeObjectStoreKeys best-effort deletes artifact bytes from the object store
// using keys captured before a hard delete cascades their metadata away.
// Repository removal calls it only after the database deletion commits.
// A missing object is fine; other failures are logged but not fatal, so a
// transient store error never blocks the delete (the
// worst case is a re-cleanable orphan, which beats an un-deletable repo/org).
func (s *Server) purgeObjectStoreKeys(ctx context.Context, keys []string) {
	if s.objStore == nil {
		return
	}
	for _, key := range keys {
		if key == "" {
			continue
		}
		if err := s.objStore.Delete(ctx, key); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.log.Warn().Err(err).Str("object_key", key).Msg("failed to delete artifact object during hard delete; object may be orphaned")
		}
	}
}

// repositoryRemovalTimeout bounds a repository removal on its own. It replaces
// the request timeout and the client connection as the deadline: either one
// cancelled the delete of a large repository halfway, which rolled it back.
const repositoryRemovalTimeout = store.RepositoryRemovalStatementTimeout

func (s *Server) handleRemoveRepo(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), repositoryRemovalTimeout)
	defer cancel()
	r = r.WithContext(ctx)

	org, repo, user, ok := s.loadAuthorizedRepoWithUser(w, r, true)
	if !ok {
		return
	}
	purgeHistory := false
	if values, present := r.URL.Query()["purge_deployment_history"]; present {
		if len(values) != 1 || (values[0] != "true" && values[0] != "false") {
			api.JSONError(w, http.StatusBadRequest, "purge_deployment_history must be true or false")
			return
		}
		purgeHistory = values[0] == "true"
	}

	// Capture keys before the metadata cascades away, but preserve bytes until
	// deletion commits: a deployment or incident constraint may block it.
	objectKeys, err := s.queries.ListSnapshotArtifactObjectKeysByRepo(r.Context(), repo.ID)
	if err != nil {
		s.log.Error().Err(err).Str("repo_id", repo.ID.String()).Msg("enumerate repository artifacts before removal")
		api.JSONError(w, http.StatusInternalServerError, "failed to enumerate repository artifacts")
		return
	}

	var deleteErr error
	if purgeHistory {
		deleteErr = s.queries.DeleteRepositoryAndInactiveDeploymentHistory(r.Context(), repo.ID)
	} else {
		deleteErr = s.queries.DeleteRepository(r.Context(), repo.ID)
	}
	if deleteErr != nil {
		var pqErr *pq.Error
		switch {
		case errors.Is(deleteErr, store.ErrRepositoryHasActiveDeployments):
			s.log.Warn().Err(deleteErr).Str("repo_id", repo.ID.String()).Msg("repository removal blocked by active deployments")
			api.JSONError(w, http.StatusConflict, "this repository has active client deployments; mark them rolled back before removing it")
		case errors.Is(deleteErr, store.ErrRepositoryHasDeployments):
			s.log.Warn().Err(deleteErr).Str("repo_id", repo.ID.String()).Msg("repository removal blocked by deployment history")
			api.JSONError(w, http.StatusConflict, "this repository has inactive deployment history; explicitly confirm permanent history deletion in the repository removal dialog")
		case errors.As(deleteErr, &pqErr) && (pqErr.Code == "23001" || pqErr.Code == "23503" || pqErr.Code == "23505"):
			s.log.Error().Err(deleteErr).Str("repo_id", repo.ID.String()).Str("constraint", pqErr.Constraint).Msg("repository removal blocked by a constraint")
			api.JSONError(w, http.StatusConflict, "repository removal is blocked by constraint "+pqErr.Constraint)
		default:
			s.log.Error().Err(deleteErr).Str("repo_id", repo.ID.String()).Msg("delete repository")
			api.JSONError(w, http.StatusInternalServerError, "failed to delete repository")
		}
		return
	}
	s.purgeObjectStoreKeys(r.Context(), objectKeys)

	s.writeRepositoryAuditLog(r, user, org.ID, repo.ID, audit.ActionRepoRemoved, map[string]any{
		"name":                              repo.Name,
		"slug":                              repo.Slug,
		"purge_inactive_deployment_history": purgeHistory,
	})

	w.WriteHeader(http.StatusNoContent)
}

// @Summary      Preview repository removal
// @Description  Count data affected by removal. Requires repository admin access. Counts are advisory; deletion rechecks deployment blockers transactionally.
// @Tags         repositories
// @Produce      json
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Success      200 {object} api.Response{data=dbgen.GetRepositoryRemovalPreviewRow}
// @Failure      403 {object} api.Response
// @Failure      404 {object} api.Response
// @Failure      500 {object} api.Response
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/removal-preview [get]
func (s *Server) handleGetRepositoryRemovalPreview(w http.ResponseWriter, r *http.Request) {
	_, repo, _, ok := s.loadAuthorizedRepoWithUser(w, r, true)
	if !ok {
		return
	}
	preview, err := s.queries.GetRepositoryRemovalPreview(r.Context(), repo.ID)
	if err != nil {
		s.log.Error().Err(err).Str("repo_id", repo.ID.String()).Msg("preview repository removal")
		api.JSONError(w, http.StatusInternalServerError, "failed to preview repository removal")
		return
	}
	api.JSON(w, http.StatusOK, preview)
}

// @Summary      List repository refs
// @Description  List refs for a repository when the caller belongs to the organization
// @Tags         repositories
// @Produce      json
// @Param        provider  path      string  true   "Forge provider"
// @Param        slug      path      string  true   "Organization slug"
// @Param        repoSlug  path      string  true   "Repository slug"
// @Param        page      query     int     false  "Page number"
// @Param        per_page  query     int     false  "Items per page"
// @Success      200       {object}  api.ListResponse{data=[]store.Ref}
// @Failure      401       {object}  api.Response
// @Failure      404       {object}  api.Response
// @Failure      500       {object}  api.Response
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/refs [get]
func (s *Server) handleListRefs(w http.ResponseWriter, r *http.Request) {
	if !s.hasPrincipal(r) {
		api.JSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	org, err := s.resolveOrg(r)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load organization")
		return
	}
	if org == nil {
		api.JSONError(w, http.StatusNotFound, "organization not found")
		return
	}

	role, err := s.principalOrgRole(r, org.ID)
	if err != nil || role == "" {
		api.JSONError(w, http.StatusNotFound, "organization not found")
		return
	}

	repo, err := s.queries.GetRepositoryBySlug(r.Context(), org.ID, chi.URLParam(r, "repoSlug"))
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load repository")
		return
	}
	if repo == nil {
		api.JSONError(w, http.StatusNotFound, "repository not found")
		return
	}

	if !s.authorizeRepoRequest(w, r, org.ID, role, repo) {
		return
	}

	pagination := api.ParsePagination(r)
	refs, total, err := s.queries.ListRefsByRepo(r.Context(), repo.ID, pagination.PerPage, pagination.Offset)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to list refs")
		return
	}

	api.JSONList(w, refs, pagination.Page, pagination.PerPage, total)
}

func (s *Server) writeRepositoryAuditLog(r *http.Request, user *store.User, orgID, repoID uuid.UUID, action string, context map[string]any) {
	s.writeAuditLog(r, user, orgAuditID(orgID), auditEntry{
		Action:       action,
		ResourceType: "repository",
		ResourceID:   repoID.String(),
		Context:      context,
	})
}

func (s *Server) handleListRefsEnhanced(w http.ResponseWriter, r *http.Request) {
	_, repo, ok := s.loadAuthorizedRepo(r, w)
	if !ok {
		return
	}

	pagination := api.ParsePagination(r)
	refs, total, err := s.queries.ListRefsEnhanced(r.Context(), repo.ID, pagination.PerPage, pagination.Offset)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to list refs")
		return
	}

	api.JSONList(w, refs, pagination.Page, pagination.PerPage, total)
}

func (s *Server) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	_, repo, ok := s.loadAuthorizedRepo(r, w)
	if !ok {
		return
	}

	refName := r.URL.Query().Get("ref")
	if refName == "" {
		refName = repo.DefaultBranch
	}
	ref, err := s.resolveRefForRepo(r, repo, refName)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load repository reference")
		return
	}
	if ref == nil {
		api.JSONError(w, http.StatusNotFound, "ref not found")
		return
	}

	pagination := api.ParsePagination(r)
	snapshots, total, err := s.queries.ListSnapshotsByRef(r.Context(), ref.ID, pagination.PerPage, pagination.Offset)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to list snapshots")
		return
	}

	api.JSONList(w, snapshots, pagination.Page, pagination.PerPage, total)
}

// resolveCompareSide resolves one side of a comparison. A snapshot ID (when
// given) selects an exact snapshot; otherwise the ref's latest snapshot is used.
func (s *Server) resolveCompareSide(r *http.Request, w http.ResponseWriter, repo *store.Repository, refName, snapshotID, side string) (*store.Ref, *store.Snapshot, bool) {
	if snapshotID != "" {
		snapshot, status, message := s.loadSnapshotForRepoByID(r, repo, snapshotID)
		if status != 0 {
			api.JSONError(w, status, message)
			return nil, nil, false
		}
		ref, err := s.queries.GetRefByID(r.Context(), snapshot.RefID)
		if err != nil || ref == nil {
			api.JSONError(w, http.StatusInternalServerError, "failed to load "+side+" ref")
			return nil, nil, false
		}
		return ref, snapshot, true
	}

	ref, snapshot, err := s.resolveSnapshotForRepo(r, repo, refName)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load "+side+" ref")
		return nil, nil, false
	}
	if ref == nil {
		api.JSONError(w, http.StatusNotFound, side+" ref not found")
		return nil, nil, false
	}
	if snapshot == nil {
		api.JSONError(w, http.StatusNotFound, side+" ref has no snapshots")
		return nil, nil, false
	}
	return ref, snapshot, true
}

func (s *Server) handleCompareRefs(w http.ResponseWriter, r *http.Request) {
	org, repo, ok := s.loadAuthorizedRepo(r, w)
	if !ok {
		return
	}
	if s.deltaSvc == nil {
		api.JSONError(w, http.StatusInternalServerError, "delta service is not configured")
		return
	}

	baseName := r.URL.Query().Get("base")
	headName := r.URL.Query().Get("head")
	baseSnapshotID := r.URL.Query().Get("base_snapshot")
	headSnapshotID := r.URL.Query().Get("head_snapshot")
	if (baseName == "" && baseSnapshotID == "") || (headName == "" && headSnapshotID == "") {
		api.JSONError(w, http.StatusBadRequest, "base and head (ref or snapshot) are required")
		return
	}

	baseRef, baseSnapshot, ok := s.resolveCompareSide(r, w, repo, baseName, baseSnapshotID, "base")
	if !ok {
		return
	}
	headRef, headSnapshot, ok := s.resolveCompareSide(r, w, repo, headName, headSnapshotID, "head")
	if !ok {
		return
	}

	deltaResult, err := s.deltaSvc.ComputeDelta(r.Context(), headSnapshot.ID, baseSnapshot.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to compute ref comparison")
		return
	}

	baseComponents, err := s.queries.ListComponentsBySnapshotWithVulns(r.Context(), baseSnapshot.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load base components")
		return
	}
	headComponents, err := s.queries.ListComponentsBySnapshotWithVulns(r.Context(), headSnapshot.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load head components")
		return
	}

	componentDiff := buildComponentDiff(baseComponents, headComponents)

	coverageDiff, err := s.buildSnapshotCoverageDiff(r.Context(), repo.Slug, baseSnapshot.ID, headSnapshot.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to compare coverage")
		return
	}
	testDiff, err := s.buildSnapshotTestDiff(r.Context(), baseSnapshot.ID, headSnapshot.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to compare test results")
		return
	}

	response := compareResultResponse{
		Base: refSnapshotResponse{
			RefName:    baseRef.Name,
			SnapshotID: baseSnapshot.ID,
			CommitSHA:  baseSnapshot.CommitSHA,
			Date:       baseSnapshot.CreatedAt,
		},
		Head: refSnapshotResponse{
			RefName:    headRef.Name,
			SnapshotID: headSnapshot.ID,
			CommitSHA:  headSnapshot.CommitSHA,
			Date:       headSnapshot.CreatedAt,
			ScanStatus: s.latestScanStatus(r.Context(), headSnapshot.ID),
		},
		Delta:         deltaResult,
		ComponentDiff: componentDiff,
		CoverageDiff:  coverageDiff,
		TestDiff:      testDiff,
	}

	// New-code lens (ADR-019): applies to every comparison, PR or branch↔branch,
	// so "is the code this change introduced tested?" is answerable everywhere.
	s.applyNewCodeLens(r.Context(), repo, coverageDiff, baseSnapshot, headSnapshot, s.loadCompareRepoConfig(r.Context(), repo))

	// Auto-detect PR: if head ref is a pull request, enrich with gate + PR
	// metadata + line-level patch coverage.
	if headRef.RefType == store.RefTypePullRequest {
		if !s.enrichComparePR(r, w, comparePREnrichment{
			org:          org,
			repo:         repo,
			baseRef:      baseRef,
			headRef:      headRef,
			baseSnapshot: baseSnapshot,
			headSnapshot: headSnapshot,
			deltaResult:  deltaResult,
			coverageDiff: coverageDiff,
		}, &response) {
			return
		}
	}

	api.JSON(w, http.StatusOK, response)
}

// comparePREnrichment bundles the inputs enrichComparePR needs so the handler
// stays flat and the helper stays under the parameter limit.
type comparePREnrichment struct {
	org          *store.Organization
	repo         *store.Repository
	baseRef      *store.Ref
	headRef      *store.Ref
	baseSnapshot *store.Snapshot
	headSnapshot *store.Snapshot
	deltaResult  *delta.DeltaResult
	coverageDiff *comparison.CoverageDiff
}

// enrichComparePR fills the PR-specific parts of a compare response: the
// quality gate (vulnerability/weakness + coverage), PR metadata, and
// line-level patch coverage. It writes an HTTP error and returns false only
// when gate evaluation fails; all coverage enrichment degrades gracefully.
func (s *Server) enrichComparePR(r *http.Request, w http.ResponseWriter, in comparePREnrichment, response *compareResultResponse) bool {
	// Single source of truth (dogfood bug: page said FAILED while the forge
	// said PASSED): when this comparison IS the published PR gate, return the
	// persisted pr_checks verdict verbatim. Triage changes re-publish it via
	// GateRecomputeRequested, so it follows acceptance/VEX edits.
	if in.headRef.MergeTargetRefID != nil && in.baseRef.ID == *in.headRef.MergeTargetRefID && in.headSnapshot.CommitSHA != "" {
		if check, err := s.queries.GetPRCheck(r.Context(), in.repo.ID, in.headSnapshot.CommitSHA, gateStatusContext); err == nil && check != nil && check.State != "pending" {
			reasons := []string{}
			if len(check.Reasons) > 0 {
				_ = json.Unmarshal(check.Reasons, &reasons)
			}
			response.Gate = &delta.GateResult{Passed: check.Passed, Configured: true, Reasons: reasons}
			response.GateSource = "persisted"
			response.GateCommit = check.HeadSha
			s.enrichComparePRInfo(in, response)
			cfg := s.loadCompareRepoConfig(r.Context(), in.repo)
			response.PatchCoverage = s.buildPatchCoverage(r.Context(), in.repo, in.baseSnapshot, in.headSnapshot, cfg)
			return true
		}
	}

	response.GateSource = "computed"
	gateConfig := s.resolveRepoGateConfig(r.Context(), in.repo.Provider, in.repo.DefaultBranch, in.repo.ProviderID, in.repo.Name, in.repo.Slug, in.baseSnapshot.ID)
	if gateConfig == nil {
		gateConfig = &delta.GateConfig{}
	}
	gateConfig.HeadSnapshotID = in.headSnapshot.ID
	gateConfig.BaseSnapshotID = in.baseSnapshot.ID
	gate, err := s.deltaSvc.EvaluateGatesWithConfig(r.Context(), in.repo.ID, in.org.ID, in.deltaResult, gateConfig)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to evaluate pull request gate")
		return false
	}
	response.Gate = gate

	s.enrichComparePRInfo(in, response)

	// Line-level patch coverage + coverage quality gate matched from
	// .hibou.yaml against the PR target branch. Both degrade to nil/no-op.
	cfg := s.loadCompareRepoConfig(r.Context(), in.repo)
	response.PatchCoverage = s.buildPatchCoverage(r.Context(), in.repo, in.baseSnapshot, in.headSnapshot, cfg)
	if coverageGateConfigured(cfg, in.baseRef.Name) {
		if response.Gate == nil {
			response.Gate = &delta.GateResult{Passed: true}
		}
		response.Gate.Configured = true
		if reasons := evaluateCoverageGate(cfg, in.baseRef.Name, in.coverageDiff, response.PatchCoverage); len(reasons) > 0 {
			response.Gate.Reasons = append(response.Gate.Reasons, reasons...)
			response.Gate.Passed = len(response.Gate.Reasons) == 0
		}
	}
	return true
}

func (s *Server) enrichComparePRInfo(in comparePREnrichment, response *compareResultResponse) {
	prNum := extractPRNumberFromRefName(in.headRef.Name)
	if in.headRef.PrNumber != nil {
		prNum, _ = strconv.Atoi(*in.headRef.PrNumber)
	}
	response.PR = &comparePRInfo{
		Number:       prNum,
		Title:        in.headRef.PrTitle,
		SourceBranch: in.headRef.PrSourceBranch,
		TargetBranch: in.baseRef.Name,
		State:        optionalStringValue(in.headRef.PrState),
	}
}

// latestScanStatus reports the newest advisory scan's status for a snapshot.
func (s *Server) latestScanStatus(ctx context.Context, snapshotID uuid.UUID) string {
	scans, err := s.queries.ListScansBySnapshot(ctx, snapshotID)
	if err != nil || len(scans) == 0 {
		return "none"
	}
	return scans[0].Status
}

func (s *Server) handleGetTrends(w http.ResponseWriter, r *http.Request) {
	_, repo, ok := s.loadAuthorizedRepo(r, w)
	if !ok {
		return
	}

	query, err := parseTrendQuery(r, repo)
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ref, err := s.resolveRefForRepo(r, repo, query.refName)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load repository reference")
		return
	}
	if ref == nil {
		api.JSONError(w, http.StatusNotFound, "ref not found")
		return
	}

	snapshots, err := s.listTrendSnapshots(r, ref.ID, query.limit, query.since)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load trend snapshots")
		return
	}

	// One acceptance fetch for the whole trend — decisions are repo-scoped.
	acceptances, err := s.queries.ListActiveFindingAcceptancesByRepo(r.Context(), repo.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load finding acceptances")
		return
	}
	acceptanceKinds := acceptanceKindsByFingerprint(acceptances)
	disputed, err := s.queries.DisputedFingerprints(r.Context(), repo.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load finding disputes")
		return
	}

	points := make([]trendPointResponse, 0, len(snapshots))
	for _, snapshot := range snapshots {
		point, err := s.buildTrendPoint(r, snapshot, acceptanceKinds, disputed)
		if err != nil {
			s.log.Error().Err(err).Str("snapshot_id", snapshot.ID.String()).Msg("build trend point")
			api.JSONError(w, http.StatusInternalServerError, "failed to build trend")
			return
		}
		points = append(points, point)
	}

	api.JSON(w, http.StatusOK, points)
}

func (s *Server) listTrendSnapshots(r *http.Request, refID uuid.UUID, limit int, since *time.Time) ([]store.Snapshot, error) {
	collected, err := s.collectTrendSnapshots(r, refID, limit, since)
	if err != nil {
		return nil, err
	}
	reverseSnapshots(collected)
	return collected, nil
}

type trendQuery struct {
	refName string
	limit   int
	since   *time.Time
}

// extractPRNumberFromRefName parses the number from refs/pull/N or refs/merge-requests/N.
func extractPRNumberFromRefName(name string) int {
	for _, prefix := range []string{"refs/pull/", "refs/merge-requests/"} {
		if strings.HasPrefix(name, prefix) {
			rest := strings.TrimPrefix(name, prefix)
			if idx := strings.IndexByte(rest, '/'); idx > 0 {
				rest = rest[:idx]
			}
			if n, err := strconv.Atoi(rest); err == nil {
				return n
			}
		}
	}
	return 0
}

func parseTrendQuery(r *http.Request, repo *store.Repository) (*trendQuery, error) {
	query := &trendQuery{refName: r.URL.Query().Get("ref")}
	if query.refName == "" {
		query.refName = repo.DefaultBranch
	}
	if query.refName == "" {
		return nil, errors.New("ref is required")
	}
	limit, err := parseTrendLimit(r.URL.Query().Get("limit"))
	if err != nil {
		return nil, err
	}
	since, err := parseTrendSince(r.URL.Query().Get("since"))
	if err != nil {
		return nil, err
	}
	query.limit = limit
	query.since = since
	if query.since == nil && query.limit == 0 {
		query.limit = 30
	}
	return query, nil
}

func parseTrendLimit(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return 0, errors.New("invalid limit")
	}
	if parsed > 365 {
		parsed = 365
	}
	return parsed, nil
}

func parseTrendSince(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, errors.New("invalid since")
	}
	parsed = parsed.UTC()
	return &parsed, nil
}

func (s *Server) buildTrendPoint(r *http.Request, snapshot store.Snapshot, acceptanceKinds map[string]string, disputed map[string]struct{}) (trendPointResponse, error) {
	vulnerabilities, err := s.queries.ListAllVulnerabilitiesBySnapshot(r.Context(), snapshot.ID)
	if err != nil {
		return trendPointResponse{}, errors.New("failed to load vulnerability trends")
	}
	componentCount, err := s.queries.CountComponentsBySnapshot(r.Context(), snapshot.ID)
	if err != nil {
		return trendPointResponse{}, errors.New("failed to load component trends")
	}
	findings, vulns := countTrendSnapshotSeverities(vulnerabilities, acceptanceKinds, disputed)
	return trendPointResponse{
		SnapshotID:       snapshot.ID,
		Date:             snapshot.CreatedAt,
		CommitSHA:        snapshot.CommitSHA,
		FindingsCritical: findings.Critical,
		FindingsHigh:     findings.High,
		FindingsMedium:   findings.Medium,
		FindingsUnknown:  findings.Unknown,
		FindingsLow:      findings.Low,
		FindingsInfo:     findings.Info,
		VulnsCritical:    vulns.Critical,
		VulnsHigh:        vulns.High,
		VulnsMedium:      vulns.Medium,
		VulnsUnknown:     vulns.Unknown,
		VulnsLow:         vulns.Low,
		VulnsInfo:        vulns.Info,
		ComponentsTotal:  int(componentCount),
	}, nil
}

func countTrendSnapshotSeverities(vulnerabilities []store.Vulnerability, acceptanceKinds map[string]string, disputed map[string]struct{}) (severityCounts, severityCounts) {
	findings := severityCounts{}
	vulns := severityCounts{}
	for _, vulnerability := range vulnerabilities {
		if isNonRiskStatus(vulnerability, disputed) {
			continue
		}
		// ADR-023 risk semantics: a false positive never was a vulnerability.
		if acceptanceKinds[vulnerability.Fingerprint] == "false_positive" {
			continue
		}
		if vulnerability.Type == "dependency" || vulnerability.Type == "malware" {
			incrementSeverity(&vulns, string(vulnerability.Severity))
			continue
		}
		if vulnerability.Type == "secret" || vulnerability.Type == "manual" {
			continue
		}
		incrementSeverity(&findings, string(vulnerability.Severity))
	}
	return findings, vulns
}

func (s *Server) collectTrendSnapshots(r *http.Request, refID uuid.UUID, limit int, since *time.Time) ([]store.Snapshot, error) {
	offset := 0
	collected := make([]store.Snapshot, 0, trendSnapshotCapacity(limit))
	for limit == 0 || len(collected) < limit {
		snapshots, total, err := s.loadTrendSnapshotPage(r, refID, limit, offset)
		if err != nil {
			return nil, err
		}
		if len(snapshots) == 0 {
			break
		}
		stop := appendTrendSnapshots(&collected, snapshots, limit, since)
		if stop {
			break
		}
		offset += len(snapshots)
		if offset >= total {
			break
		}
	}
	return collected, nil
}

func trendSnapshotCapacity(limit int) int {
	if limit > 0 {
		return limit
	}
	return 16
}

func (s *Server) loadTrendSnapshotPage(r *http.Request, refID uuid.UUID, limit, offset int) ([]store.Snapshot, int, error) {
	pageSize := limit
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 100
	}
	if pageSize < 10 {
		pageSize = 10
	}
	return s.queries.ListSnapshotsByRef(r.Context(), refID, pageSize, offset)
}

func appendTrendSnapshots(collected *[]store.Snapshot, snapshots []store.Snapshot, limit int, since *time.Time) bool {
	for _, snapshot := range snapshots {
		if since != nil && snapshot.CreatedAt.Before(*since) {
			return true
		}
		if !isTrendSnapshotVisible(snapshot) {
			continue
		}
		*collected = append(*collected, snapshot)
		if limit > 0 && len(*collected) == limit {
			return true
		}
	}
	return false
}

func isTrendSnapshotVisible(snapshot store.Snapshot) bool {
	return snapshot.Status == store.SnapshotStatusComplete || snapshot.Status == store.SnapshotStatusActive
}

func reverseSnapshots(snapshots []store.Snapshot) {
	for left, right := 0, len(snapshots)-1; left < right; left, right = left+1, right-1 {
		snapshots[left], snapshots[right] = snapshots[right], snapshots[left]
	}
}

func buildComponentDiff(baseRows, headRows []store.ListComponentsBySnapshotWithVulnsRow) componentDiffResponse {
	toEntry := func(row store.ListComponentsBySnapshotWithVulnsRow) componentEntryResponse {
		return componentEntryResponse{
			Name:      row.Name,
			Version:   row.Version,
			Ecosystem: row.Ecosystem,
			Purl:      row.Purl,
			VulnCount: int(row.VulnCount),
			Licenses:  normalizeLicenses(row.Licenses),
		}
	}
	baseByKey := make(map[string]componentEntryResponse, len(baseRows))
	baseLicenses := make(map[string]struct{})
	for _, row := range baseRows {
		entry := toEntry(row)
		baseByKey[componentDiffKey(entry)] = entry
		for _, id := range entry.Licenses {
			baseLicenses[id] = struct{}{}
		}
	}
	headByKey := make(map[string]componentEntryResponse, len(headRows))
	for _, row := range headRows {
		entry := toEntry(row)
		headByKey[componentDiffKey(entry)] = entry
	}

	// Initialize as empty (not nil) so the JSON arrays are [] rather than null,
	// which the frontend maps over directly.
	result := componentDiffResponse{
		Added:        []componentEntryResponse{},
		Removed:      []componentEntryResponse{},
		Updated:      []componentUpdateResponse{},
		BaseLicenses: sortedLicenseIDs(baseLicenses),
	}
	for key, head := range headByKey {
		base, ok := baseByKey[key]
		if !ok {
			result.Added = append(result.Added, head)
			continue
		}
		if base.Version == head.Version {
			result.Unchanged++
			continue
		}
		// Same package, different version: an update, not an add+remove pair.
		result.Updated = append(result.Updated, componentUpdateResponse{
			Name:          head.Name,
			Ecosystem:     head.Ecosystem,
			Purl:          head.Purl,
			BaseVersion:   base.Version,
			HeadVersion:   head.Version,
			BaseVulnCount: base.VulnCount,
			HeadVulnCount: head.VulnCount,
			Licenses:      head.Licenses,
		})
	}
	for key, entry := range baseByKey {
		if _, ok := headByKey[key]; ok {
			continue
		}
		result.Removed = append(result.Removed, entry)
	}

	sort.Slice(result.Added, func(i, j int) bool {
		return componentDiffKey(result.Added[i]) < componentDiffKey(result.Added[j])
	})
	sort.Slice(result.Removed, func(i, j int) bool {
		return componentDiffKey(result.Removed[i]) < componentDiffKey(result.Removed[j])
	})
	sort.Slice(result.Updated, func(i, j int) bool {
		u, v := result.Updated[i], result.Updated[j]
		return u.Ecosystem+":"+u.Name < v.Ecosystem+":"+v.Name
	})

	return result
}

// normalizeLicenses is the compare view's entry point into the shared
// canonicalization; see license.NormalizeIDs.
func normalizeLicenses(licenses []string) []string {
	return license.NormalizeIDs(licenses)
}

func sortedLicenseIDs(set map[string]struct{}) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// componentDiffKey identifies a package independent of its version, so a
// version bump pairs into one "updated" row instead of an add+remove.
func componentDiffKey(entry componentEntryResponse) string {
	if entry.Purl != "" {
		if at := strings.LastIndex(entry.Purl, "@"); at > 0 {
			return entry.Purl[:at]
		}
		return entry.Purl
	}
	return entry.Ecosystem + ":" + entry.Name
}

// buildSnapshotCoverageDiff loads the primary coverage report for each snapshot
// (the report with the most valid lines, mirroring the Coverage tab) and diffs
// them. It returns nil when neither snapshot has coverage data.
func (s *Server) buildSnapshotCoverageDiff(ctx context.Context, repoSlug string, baseSnapshotID, headSnapshotID uuid.UUID) (*comparison.CoverageDiff, error) {
	baseInput, err := s.loadCoverageInput(ctx, baseSnapshotID, repoSlug)
	if err != nil {
		return nil, err
	}
	headInput, err := s.loadCoverageInput(ctx, headSnapshotID, repoSlug)
	if err != nil {
		return nil, err
	}
	return comparison.BuildCoverageDiff(baseInput, headInput), nil
}

// loadCoverageInput aggregates EVERY coverage report of the snapshot, keyed by
// canonical path. Diffing only a single "primary" report meant a multi-language
// repo could compare one language's report against another's whenever a change
// shifted which report had the most instrumented lines — producing large fake
// regressions and files falsely reported added/removed.
func (s *Server) loadCoverageInput(ctx context.Context, snapshotID uuid.UUID, repoSlug string) (comparison.CoverageInput, error) {
	reports, err := s.queries.ListCoverageReportsBySnapshot(ctx, snapshotID)
	if err != nil {
		return comparison.CoverageInput{}, err
	}
	if len(reports) == 0 {
		return comparison.CoverageInput{}, nil
	}

	files, err := s.queries.ListCoverageFilesBySnapshot(ctx, snapshotID)
	if err != nil {
		return comparison.CoverageInput{}, err
	}
	// Union keyed by canonical path; on a collision (two tools measuring the
	// same file) the better-covered row wins, matching the summary endpoint.
	best := make(map[string]comparison.CoverageFileInput, len(files))
	for _, file := range files {
		key := canonicalCoveragePath(file.FilePath, repoSlug)
		if key == "" {
			key = file.FilePath
		}
		input := comparison.CoverageFileInput{
			FilePath:     key,
			LineRate:     file.LineRate,
			LinesValid:   file.LinesValid,
			LinesCovered: file.LinesCovered,
		}
		if existing, seen := best[key]; !seen || input.LinesCovered > existing.LinesCovered {
			best[key] = input
		}
	}

	totals := comparison.CoverageInput{HasData: true}
	for _, report := range reports {
		totals.BranchesValid += report.BranchesValid
		totals.BranchesCovered += report.BranchesCovered
	}
	totals.Files = make([]comparison.CoverageFileInput, 0, len(best))
	for _, file := range best {
		totals.Files = append(totals.Files, file)
		totals.LinesValid += file.LinesValid
		totals.LinesCovered += file.LinesCovered
	}
	totals.LineRate = ratio(totals.LinesCovered, totals.LinesValid)
	totals.BranchRate = ratio(totals.BranchesCovered, totals.BranchesValid)
	return totals, nil
}

// buildSnapshotTestDiff loads each snapshot's test report and cases and diffs
// them. It returns nil when neither snapshot has test data.
func (s *Server) buildSnapshotTestDiff(ctx context.Context, baseSnapshotID, headSnapshotID uuid.UUID) (*comparison.TestDiff, error) {
	baseInput, err := s.loadTestInput(ctx, baseSnapshotID)
	if err != nil {
		return nil, err
	}
	headInput, err := s.loadTestInput(ctx, headSnapshotID)
	if err != nil {
		return nil, err
	}
	return comparison.BuildTestDiff(baseInput, headInput), nil
}

func (s *Server) loadTestInput(ctx context.Context, snapshotID uuid.UUID) (comparison.TestReportInput, error) {
	report, err := s.queries.GetTestReportBySnapshot(ctx, snapshotID)
	if err != nil {
		return comparison.TestReportInput{}, err
	}
	if report == nil {
		return comparison.TestReportInput{}, nil
	}

	cases, err := s.queries.ListTestCasesBySnapshot(ctx, snapshotID)
	if err != nil {
		return comparison.TestReportInput{}, err
	}
	caseInputs := make([]comparison.TestCaseInput, len(cases))
	for i, c := range cases {
		caseInputs[i] = comparison.TestCaseInput{
			Suite:           c.Suite,
			Name:            c.Name,
			Classname:       c.Classname,
			Status:          c.Status,
			DurationSeconds: c.DurationSeconds,
			Message:         c.Message,
			FilePath:        c.FilePath,
		}
	}

	return comparison.TestReportInput{
		HasData:         true,
		Format:          report.Format,
		Total:           report.Total,
		Passed:          report.Passed,
		Failed:          report.Failed,
		Skipped:         report.Skipped,
		Errors:          report.Errors,
		DurationSeconds: report.DurationSeconds,
		Cases:           caseInputs,
	}, nil
}

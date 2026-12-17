package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/provenance"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/shipped"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

func (s *Server) reconcileLicenseFindingsForSnapshot(ctx context.Context, snapshotID uuid.UUID) {
	if s == nil || s.queries == nil {
		return
	}
	if err := s.syncLicenseFindingsForSnapshot(ctx, snapshotID); err != nil {
		s.log.Warn().Err(err).Str("snapshot_id", snapshotID.String()).Msg("sync sparse license findings")
	}
}

func (s *Server) syncLicenseFindingsForSnapshot(ctx context.Context, snapshotID uuid.UUID) error {
	snapshot, err := s.queries.GetSnapshotByID(ctx, snapshotID)
	if err != nil || snapshot == nil {
		return err
	}
	ref, err := s.queries.GetRefByID(ctx, snapshot.RefID)
	if err != nil || ref == nil {
		return err
	}
	repo, err := s.queries.GetRepositoryByID(ctx, ref.RepoID)
	if err != nil || repo == nil {
		return err
	}
	org, err := s.queries.GetOrganizationByID(ctx, repo.OrgID)
	if err != nil || org == nil {
		return err
	}

	components, labels, err := s.queries.ListNoticeComponents(ctx, org.ID, repo.ID, snapshotID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	licRows, err := s.queries.ListComponentLicensesBySnapshots(ctx, []uuid.UUID{snapshotID})
	if err != nil {
		return err
	}
	licensesByComp := make(map[uuid.UUID][]string, len(licRows))
	for _, row := range licRows {
		licensesByComp[row.ID] = row.Licenses
	}

	saved, err := readPersistedRepoConfig(ctx, s.queries, repo.ID)
	if err != nil {
		return err
	}
	cfg := &repoconfig.RepoConfig{
		Distribution: saved.Distribution,
		Products:     saved.Products,
		ProductsSet:  saved.ProductsSet,
		Notices:      saved.Notices,
		Dependencies: saved.Dependencies,
		Licenses:     saved.Licenses,
	}

	var orgPolicy *license.Policy
	if orgSpec, err := s.queries.GetOrgLicensePolicy(ctx, org.ID); err != nil {
		return err
	} else if orgSpec != nil && !orgSpec.Empty() {
		p := orgSpec.Policy()
		orgPolicy = &p
	}

	shipping := s.buildShippingPolicyWithQueries(ctx, s.queries, org, repo, cfg, labels)
	if shipping.loadErr != nil {
		return shipping.loadErr
	}
	policy := shipping.policy
	policy.TrustedScopes = map[string]bool{}
	if cfg.Notices.DevScopesValue() == "skip" {
		for _, c := range components {
			policy.TrustedScopes[strings.ToLower(strings.TrimSpace(c.Ecosystem))] = true
		}
	}

	products := cfg.Products
	if !cfg.ProductsSet || len(products) == 0 {
		if cfg.ProductsSet {
			products = nil
		} else {
			products = []repoconfig.ProductConfig{{ID: repoconfig.DefaultProductID}}
		}
	}
	if ref.RefType == store.RefTypeTag && cfg.ProductsSet && len(products) > 0 {
		if matcher, matchErr := cfg.CompileProductMatcher(); matchErr == nil {
			if matchedID, matched, matchErr := matcher.Match(ref.Name); matchErr == nil {
				if matched {
					if p, ok := cfg.ProductByID(matchedID); ok {
						products = []repoconfig.ProductConfig{*p}
					}
				} else {
					products = nil
				}
			}
		}
	}

	waived := map[string]struct{}{}
	acceptances, err := s.queries.ListActiveFindingAcceptancesByRepo(ctx, repo.ID)
	if err != nil {
		return err
	}
	for _, a := range acceptances {
		waived[a.Fingerprint] = struct{}{}
	}

	infraEvidence := computeInfraInventoryEvidence(snapshot.Status == store.SnapshotStatusComplete, components, labels, policy)

	var items []dbgen.CreateVulnerabilityParams
	seenFingerprints := make(map[string]struct{})
	postures := make([]store.RepoProductPosture, 0, len(products))

	for _, product := range products {
		productID := strings.TrimSpace(product.ID)
		if productID == "" {
			productID = repoconfig.DefaultProductID
		}
		profileRes, err := license.ResolveProfile(license.ProfileResolutionInput{
			ProductDistribution:    license.DistributionProfile(strings.TrimSpace(product.Distribution)),
			RepoConfigDistribution: license.DistributionProfile(strings.TrimSpace(cfg.Distribution)),
			ProductLicense:         strings.TrimSpace(product.License),
			Inventory:              infraEvidence,
		})
		if err != nil {
			return err
		}

		contaminatedCount := 0
		reviewCount := 0
		var overrides []repoconfig.LicenseOverride
		if cfg.Licenses != nil {
			overrides = cfg.Licenses.Overrides
		}
		productPolicy := policyForProduct(policy, &product, components, labels)

		for _, c := range components {
			prov := provenance.FromLabels(labels[c.ID])
			if len(product.Paths) > 0 && !matchesAnyProductPath(product.Paths, prov.Modules, prov.Paths) {
				continue
			}
			scopedProv := scopeProvenanceToProduct(prov, product.Paths)
			decision := productPolicy.Decide(shippedCandidate(c.Purl, c.Ecosystem, scopedProv))
			if !decision.Shipped {
				continue
			}

			effectiveLicenses := append([]string(nil), licensesByComp[c.ID]...)
			if ov, ok := matchRepoLicenseOverride(overrides, c.Purl); ok {
				if strings.TrimSpace(ov.License) != "" {
					effectiveLicenses = []string{strings.TrimSpace(ov.License)}
				} else if strings.TrimSpace(ov.Choose) != "" {
					if chosen, valid := applyChooseOverride(effectiveLicenses, ov.Choose); valid {
						effectiveLicenses = chosen
					}
				}
			}
			if len(effectiveLicenses) == 1 && license.IsCommercialLicenseID(effectiveLicenses[0]) {
				if license.CommercialAllowedByOrgPolicy(orgPolicy, effectiveLicenses[0]) {
					continue
				}
			}

			eval := license.EvaluateProfile(profileRes.Profile, license.ProfileEvalOptions{
				ProjectLicense: strings.TrimSpace(product.License),
				OrgPolicy:      orgPolicy,
			}, license.ComponentLicenseInput{
				Purl:          c.Purl,
				Licenses:      effectiveLicenses,
				BrowserBundle: isBrowserNPMModule(c.Ecosystem, scopedProv.Modules, scopedProv.Paths),
			})
			if eval.Outcome == license.OutcomeAllow {
				continue
			}

			licID := strings.TrimSpace(eval.License)
			if licID == "" {
				licID = "UNKNOWN"
			}
			fp := license.ProductFingerprint(productID, c.Purl, licID)
			if _, dup := seenFingerprints[fp]; dup {
				continue
			}
			seenFingerprints[fp] = struct{}{}

			_, isWaived := waived[fp]
			if !isWaived {
				isWaived = license.HasWaiver(waived, c.Purl, licID)
			}
			if !isWaived {
				if eval.Outcome == license.OutcomeReview {
					reviewCount++
				} else {
					contaminatedCount++
				}
			}

			sev := store.SeverityLevelHigh
			if eval.Outcome == license.OutcomeReview {
				sev = store.SeverityLevelMedium
			}
			meta, _ := json.Marshal(map[string]any{
				"product_id":     productID,
				"distribution":   string(profileRes.Profile),
				"profile_source": profileRes.Source,
				"outcome":        string(eval.Outcome),
				"category":       string(eval.Category),
				"reason":         eval.Reason,
			})
			compID := c.ID
			items = append(items, dbgen.CreateVulnerabilityParams{
				SnapshotID:             snapshotID,
				Type:                   string(store.VulnerabilityTypeLicense),
				Fingerprint:            fp,
				Title:                  fmt.Sprintf("License %s (%s) in %s", licID, profileRes.Profile, c.Name),
				Description:            eval.Reason,
				PrimaryIdentifierKind:  "license",
				PrimaryIdentifierValue: licID,
				Severity:               sev,
				OriginalSeverity:       sev,
				ScannerName:            "hibou-license-policy",
				ScannerVendor:          "hibou",
				ComponentID:            uuid.NullUUID{UUID: compID, Valid: true},
				ComponentName:          sql.NullString{String: c.Name, Valid: c.Name != ""},
				ComponentVersion:       sql.NullString{String: c.Version, Valid: c.Version != ""},
				ComponentPurl:          sql.NullString{String: c.Purl, Valid: c.Purl != ""},
				Ecosystem:              sql.NullString{String: c.Ecosystem, Valid: c.Ecosystem != ""},
				Metadata:               meta,
				Origin:                 store.FindingOriginScanner,
				Status:                 string(store.VulnerabilityStatusDetected),
			})
		}

		snapID := snapshotID
		postures = append(postures, store.RepoProductPosture{
			RepoID:            repo.ID,
			ProductID:         productID,
			SnapshotID:        &snapID,
			Distribution:      string(profileRes.Profile),
			ProfileSource:     profileRes.Source,
			ProfileEvidence:   profileRes.Evidence,
			ContaminatedCount: contaminatedCount,
			ReviewCount:       reviewCount,
		})
	}

	if err := s.queries.SyncSnapshotLicenseFindings(ctx, snapshotID, items); err != nil {
		return err
	}

	if ref.RefType == store.RefTypeBranch && ref.Name == repo.DefaultBranch {
		if err := s.queries.UpsertRepoProductPosture(ctx, repo.ID, postures); err != nil {
			return err
		}
	}
	return nil
}

func computeInfraInventoryEvidence(complete bool, components []store.NoticeComponent, labels map[uuid.UUID]json.RawMessage, policy *shipped.Policy) license.InfraInventoryEvidence {
	ev := license.InfraInventoryEvidence{
		Complete:        complete,
		TotalComponents: len(components),
		AllInfraOnly:    len(components) > 0,
	}
	for _, c := range components {
		eco := strings.ToLower(strings.TrimSpace(c.Ecosystem))
		switch eco {
		case "terraform", "helm", "github-actions", "docker", "kubernetes":
		default:
			ev.AllInfraOnly = false
			prov := provenance.FromLabels(labels[c.ID])
			if policy != nil && policy.Decide(shippedCandidate(c.Purl, c.Ecosystem, prov)).Shipped {
				ev.HasShippedAppDeps = true
			}
		}
	}
	return ev
}

func applyChooseOverride(declared []string, choose string) ([]string, bool) {
	chooseAlts, err := license.Alternatives(strings.TrimSpace(choose))
	if err != nil || len(chooseAlts) != 1 || len(declared) == 0 {
		return nil, false
	}
	want := license.NormalizeIDs(chooseAlts[0])
	if len(want) == 0 {
		return nil, false
	}
	slices.Sort(want)
	var matched string
	for _, expr := range declared {
		alts, err := license.Alternatives(expr)
		if err != nil || len(alts) <= 1 {
			return nil, false
		}
		foundInExpr := false
		for _, alt := range alts {
			got := license.NormalizeIDs(alt)
			slices.Sort(got)
			if slices.Equal(got, want) {
				if matched == "" {
					matched = strings.Join(alt, " AND ")
				}
				foundInExpr = true
				break
			}
		}
		if !foundInExpr {
			return nil, false
		}
	}
	if matched == "" {
		return nil, false
	}
	return []string{matched}, true
}

func matchRepoLicenseOverride(overrides []repoconfig.LicenseOverride, purl string) (repoconfig.LicenseOverride, bool) {
	clean := purl
	if i := strings.IndexAny(clean, "?#"); i >= 0 {
		clean = clean[:i]
	}
	base := clean
	slash := strings.LastIndex(base, "/")
	if at := strings.LastIndex(base, "@"); at > slash {
		base = base[:at]
	}
	var prefixMatch *repoconfig.LicenseOverride
	var any *repoconfig.LicenseOverride
	for i := range overrides {
		pat := strings.TrimSpace(overrides[i].Purl)
		switch {
		case pat == purl || pat == clean:
			return overrides[i], true
		case strings.HasSuffix(pat, ".*") && strings.Contains(pat, "@") && prefixMatch == nil:
			if strings.HasPrefix(clean, strings.TrimSuffix(pat, "*")) {
				prefixMatch = &overrides[i]
			}
		case pat == base && any == nil:
			any = &overrides[i]
		}
	}
	if prefixMatch != nil {
		return *prefixMatch, true
	}
	if any != nil {
		return *any, true
	}
	return repoconfig.LicenseOverride{}, false
}

// @Summary      Repository product distribution postures
// @Description  Returns persisted default-branch distribution profiles and license contamination counts for each configured product stream.
// @Tags         releases
// @Produce      json
// @Param        provider  path  string  true  "Forge provider"
// @Param        slug      path  string  true  "Organization slug"
// @Param        repoSlug  path  string  true  "Repository slug"
// @Success      200       {object}  api.Response{data=[]store.RepoProductPosture}
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/products/posture [get]
func (s *Server) handleGetRepoProductPosture(w http.ResponseWriter, r *http.Request) {
	_, repo, ok := s.loadAuthorizedRepo(r, w)
	if !ok {
		return
	}
	rows, err := s.queries.ListRepoProductPostures(r.Context(), repo.ID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load product posture")
		return
	}
	api.JSON(w, http.StatusOK, rows)
}

// @Summary      Organization product distribution postures
// @Description  Returns persisted product license postures across all enrolled repositories with zero forge requests.
// @Tags         licenses
// @Produce      json
// @Param        provider      path   string  true   "Forge provider"
// @Param        slug          path   string  true   "Organization slug"
// @Param        contaminated  query  bool    false  "Filter to contaminated product streams only"
// @Param        distribution  query  string  false  "Filter by ADR-067 distribution profile"
// @Success      200           {object}  api.Response{data=[]store.RepoProductPosture}
// @Security     BearerAuth
// @Router       /orgs/{provider}/{slug}/products/posture [get]
func (s *Server) handleGetOrgProductPosture(w http.ResponseWriter, r *http.Request) {
	org, ok := s.loadAuthorizedOrg(r, w)
	if !ok {
		return
	}
	if !s.enforceOrgWideCapability(w, r, apitoken.CapComponents, apitoken.AccessRead, org.Slug) {
		return
	}
	contaminatedOnly := false
	if raw := strings.TrimSpace(r.URL.Query().Get("contaminated")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			api.JSONError(w, http.StatusBadRequest, "invalid contaminated parameter")
			return
		}
		contaminatedOnly = parsed
	}
	dist := strings.TrimSpace(r.URL.Query().Get("distribution"))
	if dist != "" {
		parsed, err := license.ParseDistributionProfile(dist)
		if err != nil {
			api.JSONError(w, http.StatusBadRequest, "unknown distribution profile")
			return
		}
		dist = string(parsed)
	}
	rows, err := s.queries.ListOrgProductPostures(r.Context(), org.ID, contaminatedOnly, dist)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load organization product posture")
		return
	}
	api.JSON(w, http.StatusOK, rows)
}

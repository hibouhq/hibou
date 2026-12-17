package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/incident"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// persistedRepoConfig holds default-branch settings used between forge
// reads by incident sweeps and offline notice rendering.
type persistedRepoConfig struct {
	Distribution string                         `json:"distribution,omitempty"`
	Products     []repoconfig.ProductConfig     `json:"products,omitempty"`
	ProductsSet  bool                           `json:"products_set,omitempty"`
	Licenses     *repoconfig.LicensesConfig     `json:"licenses,omitempty"`
	Notices      *repoconfig.NoticesConfig      `json:"notices,omitempty"`
	Dependencies *repoconfig.DependenciesConfig `json:"dependencies,omitempty"`
	Incidents    *repoconfig.IncidentsConfig    `json:"incidents,omitempty"`
}

// persistRepoIncidentConfig records the settings needed offline each
// time the file is read. Best-effort: a failure leaves the previous copy.
func (s *Server) persistRepoIncidentConfig(ctx context.Context, repoID uuid.UUID, cfg *repoconfig.RepoConfig) {
	if s == nil || s.queries == nil || cfg == nil {
		return
	}
	saved := persistedRepoConfig{
		Distribution: cfg.Distribution,
		Products:     cfg.Products,
		ProductsSet:  cfg.ProductsSet,
		Licenses:     cfg.Licenses,
		Incidents:    cfg.Incidents,
	}
	if n := cfg.Notices; n != nil {
		saved.Notices = &repoconfig.NoticesConfig{DevScopes: n.DevScopes, Exclude: n.Exclude}
	}
	if d := cfg.Dependencies; d != nil {
		saved.Dependencies = &repoconfig.DependenciesConfig{Shipped: d.Shipped, NotShipped: d.NotShipped, SBOMCovers: d.SBOMCovers}
	}
	payload, err := json.Marshal(saved)
	if err != nil {
		return
	}
	if err := s.queries.Incidents().UpsertRepoIncidentConfig(ctx, dbgen.UpsertRepoIncidentConfigParams{RepoID: repoID, Config: payload}); err != nil {
		s.log.Warn().Err(err).Str("repo_id", repoID.String()).Msg("persist repo incident config")
	}
}

func (s *Server) loadPersistedRepoConfig(ctx context.Context, repoID uuid.UUID) persistedRepoConfig {
	out, _ := readPersistedRepoConfig(ctx, s.queries, repoID)
	return out
}

func readPersistedRepoConfig(ctx context.Context, q *store.Queries, repoID uuid.UUID) (persistedRepoConfig, error) {
	var out persistedRepoConfig
	row, err := q.Incidents().GetRepoIncidentConfig(ctx, repoID)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(row.Config, &out)
	return out, err
}

// productIdentity is the product a repository ships, for VEX and advisories:
// the configured purl, else pkg:generic/<org>/<repo>.
type productIdentity struct {
	PURL string
	Name string
	CPE  string
}

func (s *Server) repoProduct(ctx context.Context, org *store.Organization, repo *store.Repository) productIdentity {
	cfg := s.loadPersistedRepoConfig(ctx, repo.ID)
	out := productIdentity{PURL: "pkg:generic/" + org.Slug + "/" + repo.Slug, Name: repo.Name}
	if chosen := primaryProductConfig(cfg.Products); chosen != nil {
		if purl := strings.TrimSpace(chosen.PURL); purl != "" {
			out.PURL = purl
		}
		if name := strings.TrimSpace(chosen.Name); name != "" {
			out.Name = name
		}
		out.CPE = strings.TrimSpace(chosen.CPE)
	}
	if out.Name == "" {
		out.Name = repo.Slug
	}
	return out
}

func primaryProductConfig(products []repoconfig.ProductConfig) *repoconfig.ProductConfig {
	for i := range products {
		if products[i].ID == repoconfig.DefaultProductID {
			return &products[i]
		}
	}
	if len(products) == 1 {
		return &products[0]
	}
	return nil
}

// cpeForVersion fills a product CPE's version field for one release.
func cpeForVersion(cpe, version string) string {
	parts := strings.Split(cpe, ":")
	if len(parts) < 6 || version == "" {
		return cpe
	}
	if parts[5] == "*" || parts[5] == "-" || parts[5] == "" {
		parts[5] = strings.ReplaceAll(version, ":", `\:`)
	}
	return strings.Join(parts, ":")
}

// incidentSettings are an organisation's incident settings with defaults.
type incidentSettings struct {
	Row             dbgen.IncidentSetting
	Locked          []repoconfig.IncidentRule
	Defaults        []repoconfig.IncidentRule
	DefaultsSet     bool
	National        []incident.NationalRegime
	InternalTargets incident.InternalTargets
}

func (s *Server) loadIncidentSettings(ctx context.Context, orgID uuid.UUID) (incidentSettings, error) {
	out := incidentSettings{Row: dbgen.IncidentSetting{OrgID: orgID, DueSoonLeadMinutes: 360}}
	row, err := s.queries.Incidents().GetIncidentSettings(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.Row = row
	_ = json.Unmarshal(row.LockedRules, &out.Locked)
	if len(row.DefaultRules) > 0 && string(row.DefaultRules) != "null" {
		out.DefaultsSet = json.Unmarshal(row.DefaultRules, &out.Defaults) == nil
	}
	_ = json.Unmarshal(row.NationalRegimes, &out.National)
	_ = json.Unmarshal(row.InternalTargets, &out.InternalTargets)
	return out, nil
}

// effectiveIncidentRules resolves the rules a repository runs (ADR-053 §1).
func (s *Server) effectiveIncidentRules(ctx context.Context, orgID, repoID uuid.UUID) ([]incident.Rule, error) {
	settings, err := s.loadIncidentSettings(ctx, orgID)
	if err != nil {
		return nil, err
	}
	cfg := s.loadPersistedRepoConfig(ctx, repoID)
	rules := incident.EffectiveRules(settings.Locked, settings.Defaults, settings.DefaultsSet, cfg.Incidents)
	org, err := s.queries.GetOrganizationByID(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if org != nil {
		if orgSettings, parseErr := parseOrgSettings(org.Settings); parseErr == nil {
			switch orgSettings.LicenseContaminationIncidents {
			case LicenseContaminationIncidentsReleased:
				rules = append(rules, incident.Rule{
					Match:    "type:license severity:high acceptance:open",
					Kind:     incident.KindPolicyBreach,
					Refs:     []string{repoconfig.RefsReleased},
					Regimes:  []string{incident.RegimeInternal},
					Priority: "P2",
					Source:   incident.SourceOrg,
				})
			case LicenseContaminationIncidentsDefaultAndReleased:
				rules = append(rules, incident.Rule{
					Match:    "type:license severity:high acceptance:open",
					Kind:     incident.KindPolicyBreach,
					Refs:     []string{repoconfig.RefsDefault, repoconfig.RefsReleased},
					Regimes:  []string{incident.RegimeInternal},
					Priority: "P2",
					Source:   incident.SourceOrg,
				})
			}
		}
	}
	return rules, nil
}

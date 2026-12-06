package server

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/provider/openssf/scorecard"
	"github.com/hibouhq/hibou/internal/store"
)

const (
	scorecardDetailsCacheTTL     = 600 * time.Second
	scorecardDetailsCacheMaxSize = 512
)

type scorecardDetailsCacheEntry struct {
	details   map[string][]string
	expiresAt time.Time
}

type scorecardDetailsCache struct {
	mu      sync.Mutex
	entries map[string]scorecardDetailsCacheEntry
}

func (c *scorecardDetailsCache) get(key string, now time.Time) (map[string][]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		return nil, false
	}
	entry, ok := c.entries[key]
	if !ok || now.After(entry.expiresAt) {
		if ok {
			delete(c.entries, key)
		}
		return nil, false
	}
	return entry.details, true
}

func (c *scorecardDetailsCache) set(key string, details map[string][]string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]scorecardDetailsCacheEntry)
	}
	if len(c.entries) >= scorecardDetailsCacheMaxSize {
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= scorecardDetailsCacheMaxSize {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[key] = scorecardDetailsCacheEntry{
		details:   details,
		expiresAt: now.Add(scorecardDetailsCacheTTL),
	}
}

type scorecardHistoryPointResponse struct {
	ScoredAt    string         `json:"scored_at"`
	Score       float64        `json:"score"`
	CheckScores map[string]int `json:"check_scores"`
}

type scorecardProjectDetailResponse struct {
	Summary      *scorecardSummaryResponse       `json:"summary"`
	History      []scorecardHistoryPointResponse `json:"history"`
	ReposUsing   []string                        `json:"repos_using"`
	PackageCount int                             `json:"package_count"`
	Details      map[string][]string             `json:"details,omitempty"`
	DetailsError string                          `json:"details_error,omitempty"`
}

func (s *Server) handleGetOrgScorecard(w http.ResponseWriter, r *http.Request) {
	org, ok := s.loadAuthorizedOrg(r, w)
	if !ok {
		return
	}
	if !s.enforceOrgWideCapability(w, r, apitoken.CapComponents, apitoken.AccessRead, org.Slug) {
		return
	}

	rawKey := strings.TrimSpace(r.URL.Query().Get("project_key"))
	projectKey := scorecard.ProjectKey(rawKey)
	if projectKey == "" {
		api.JSONError(w, http.StatusBadRequest, "project_key must be a valid GitHub project key")
		return
	}

	rows, err := s.queries.GetProjectScorecards(r.Context(), []string{projectKey})
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load Scorecard record")
		return
	}
	row, found := rows[projectKey]
	if !found {
		api.JSONError(w, http.StatusNotFound, "Scorecard record not found")
		return
	}

	historyRows, err := s.queries.ListProjectScorecardHistory(r.Context(), projectKey)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "failed to load Scorecard history")
		return
	}
	history := make([]scorecardHistoryPointResponse, 0, len(historyRows))
	for _, point := range historyRows {
		scores := make(map[string]int)
		if len(point.CheckScores) > 0 {
			if err := json.Unmarshal(point.CheckScores, &scores); err != nil {
				s.log.Warn().Err(err).Str("project_key", projectKey).Msg("failed to decode Scorecard history check scores")
			}
		}
		history = append(history, scorecardHistoryPointResponse{
			ScoredAt:    point.ScoredAt.UTC().Format(time.RFC3339),
			Score:       point.Score,
			CheckScores: scores,
		})
	}

	reposUsing, packageCount := s.scorecardOrgFanIn(r, org, projectKey)

	resp := scorecardProjectDetailResponse{
		Summary:      s.scorecardSummaryFromRow(row),
		History:      history,
		ReposUsing:   reposUsing,
		PackageCount: packageCount,
	}

	if r.URL.Query().Get("include_details") == "true" && s.cfg.OpenSSF.Scorecard.Enabled && row.Status == "ok" {
		now := time.Now()
		if cached, hit := s.scorecardDetailsCache.get(projectKey, now); hit {
			resp.Details = cached
		} else {
			details, detailsErr := scorecard.New(s.cfg.OpenSSF.Scorecard.URL, nil).GetDetails(r.Context(), projectKey)
			if detailsErr != nil {
				resp.DetailsError = detailsErr.Error()
			} else {
				s.scorecardDetailsCache.set(projectKey, details, now)
				resp.Details = details
			}
		}
	}

	api.JSON(w, http.StatusOK, resp)
}

func (s *Server) scorecardOrgFanIn(r *http.Request, org *store.Organization, projectKey string) ([]string, int) {
	pairs, err := s.currentRepoSnapshots(r, org)
	if err != nil {
		return []string{}, 0
	}

	repoSlugs := make(map[string]struct{})
	packagePurls := make(map[string]struct{})
	for _, pair := range pairs {
		components, err := s.queries.ListComponentsBySnapshot(r.Context(), pair.snapshot.ID)
		if err != nil || len(components) == 0 {
			continue
		}
		purls := make([]string, 0, len(components))
		for _, comp := range components {
			purls = append(purls, comp.Purl)
		}
		signals := s.packageSignalsFor(r.Context(), purls)
		for _, comp := range components {
			sig, ok := signals[comp.Purl]
			if !ok {
				continue
			}
			if scorecard.ProjectKey(sig.SourceRepo) == projectKey {
				repoSlugs[pair.repo.Slug] = struct{}{}
				packagePurls[comp.Purl] = struct{}{}
			}
		}
	}

	repos := make([]string, 0, len(repoSlugs))
	for slug := range repoSlugs {
		repos = append(repos, slug)
	}
	sort.Strings(repos)
	return repos, len(packagePurls)
}

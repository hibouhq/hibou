// Package scorecard reads public OpenSSF Scorecard results.
package scorecard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultURL       = "https://api.scorecard.dev"
	maxResponseBytes = 1 << 20
	maxRetryAttempts = 4
)

type Client struct {
	baseURL    string
	httpClient *http.Client
	sleep      func(context.Context, time.Duration) error
}

func New(baseURL string, httpClient *http.Client) *Client {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = DefaultURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{baseURL: baseURL, httpClient: httpClient, sleep: sleepContext}
}

type Check struct {
	Name   string `json:"name"`
	Score  int    `json:"score"`
	Reason string `json:"reason,omitempty"`
}

type result struct {
	Date string `json:"date"`
	Repo struct {
		Name   string `json:"name"`
		Commit string `json:"commit"`
	} `json:"repo"`
	Scorecard struct {
		Version string `json:"version"`
		Commit  string `json:"commit"`
	} `json:"scorecard"`
	Score  float64 `json:"score"`
	Checks []struct {
		Name    string   `json:"name"`
		Score   int      `json:"score"`
		Reason  string   `json:"reason"`
		Details []string `json:"details"`
	} `json:"checks"`
}

type Result struct {
	ProjectKey       string
	Score            float64
	Checks           []Check
	ScoredCommit     string
	ScorecardVersion string
	ScoredAt         time.Time
}

var ErrNotFound = errors.New("scorecard result not found")

// ProjectKey normalizes a public GitHub repository URL to the Scorecard API
// key format. Other hosts and non-repository paths are intentionally ignored.
func ProjectKey(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || !strings.EqualFold(parsed.Hostname(), "github.com") {
		return ""
	}
	segments := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(segments) < 2 || segments[0] == "" || segments[1] == "" {
		return ""
	}
	owner := strings.ToLower(segments[0])
	repo := strings.ToLower(strings.TrimSuffix(segments[1], ".git"))
	if owner == "" || repo == "" || owner == "." || owner == ".." || repo == "." || repo == ".." {
		return ""
	}
	return "github.com/" + owner + "/" + repo
}

func (c *Client) Get(ctx context.Context, projectKey string) (Result, error) {
	key, decoded, err := c.fetch(ctx, projectKey)
	if err != nil {
		return Result{}, err
	}
	scoredAt, err := parseDate(decoded.Date)
	if err != nil {
		return Result{}, fmt.Errorf("scorecard: invalid scored date for %s: %w", key, err)
	}
	checks := make([]Check, 0, len(decoded.Checks))
	for _, check := range decoded.Checks {
		checks = append(checks, Check{Name: check.Name, Score: check.Score, Reason: check.Reason})
	}
	return Result{
		ProjectKey:       key,
		Score:            decoded.Score,
		Checks:           checks,
		ScoredCommit:     decoded.Repo.Commit,
		ScorecardVersion: decoded.Scorecard.Version,
		ScoredAt:         scoredAt.UTC(),
	}, nil
}

// GetDetails fetches the live Scorecard payload and returns non-empty per-check
// evidence lines keyed by check name. Callers cache it briefly in memory rather
// than persisting raw upstream payloads for dependency projects.
func (c *Client) GetDetails(ctx context.Context, projectKey string) (map[string][]string, error) {
	_, decoded, err := c.fetch(ctx, projectKey)
	if err != nil {
		return nil, err
	}
	details := make(map[string][]string)
	for _, check := range decoded.Checks {
		if len(check.Details) == 0 {
			continue
		}
		lines := make([]string, 0, len(check.Details))
		for _, line := range check.Details {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				lines = append(lines, trimmed)
			}
		}
		if len(lines) > 0 {
			details[check.Name] = lines
		}
	}
	return details, nil
}

func (c *Client) fetch(ctx context.Context, projectKey string) (string, result, error) {
	key := ProjectKey(projectKey)
	if key == "" {
		return "", result{}, errors.New("scorecard: unsupported project key")
	}
	endpoint := c.baseURL + "/projects/" + key
	var last error
	for attempt := 0; attempt < maxRetryAttempts; attempt++ {
		if attempt > 0 {
			wait := time.Duration(1<<uint(attempt-1)) * time.Second // #nosec G115 -- attempt is bounded
			if err := c.sleep(ctx, wait); err != nil {
				return "", result{}, err
			}
		}
		decoded, retry, err := c.getOnce(ctx, endpoint, key)
		if err == nil || !retry {
			return key, decoded, err
		}
		last = err
	}
	return "", result{}, last
}

func (c *Client) getOnce(ctx context.Context, endpoint, projectKey string) (result, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return result{}, false, fmt.Errorf("scorecard: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return result{}, true, fmt.Errorf("scorecard: request %s: %w", projectKey, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return result{}, false, ErrNotFound
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return result{}, true, fmt.Errorf("scorecard: upstream returned status %d for %s", resp.StatusCode, projectKey)
	}
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return result{}, false, fmt.Errorf("scorecard: upstream returned status %d for %s: %s", resp.StatusCode, projectKey, strings.TrimSpace(string(snippet)))
	}
	var decoded result
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&decoded); err != nil {
		return result{}, false, fmt.Errorf("scorecard: decode %s: %w", projectKey, err)
	}
	return decoded, false, nil
}

func parseDate(value string) (time.Time, error) {
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed.UTC(), nil
	}
	parsed, err := time.Parse("2006-01-02", value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

func sleepContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

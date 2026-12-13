package forge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// Forgejo uses the GitHub pull shape. GitLab exposes the IID and branch
// fields directly on the merge request.
type observedMR struct {
	IID     int        `json:"iid"`
	Title   string     `json:"title"`
	State   string     `json:"state"`
	SHA     string     `json:"sha"`
	Source  string     `json:"source_branch"`
	Target  string     `json:"target_branch"`
	Created time.Time  `json:"created_at"`
	Updated time.Time  `json:"updated_at"`
	Closed  *time.Time `json:"closed_at"`
	Merged  *time.Time `json:"merged_at"`
}

func (p observedMR) observation() PullRequestEvent {
	action := "opened"
	if p.Merged != nil && p.Closed == nil {
		p.Closed = p.Merged
	}
	if p.State != "opened" {
		action = "closed"
	}
	return PullRequestEvent{Number: p.IID, Title: p.Title, HeadSHA: p.SHA, SourceBranch: p.Source, TargetBranch: p.Target, Action: action, CreatedAt: p.Created, UpdatedAt: p.Updated, ClosedAt: p.Closed, Merged: p.Merged != nil, MergedAt: p.Merged}
}

func readOpenPRPages[T interface{ observation() PullRequestEvent }](ctx context.Context, do func(context.Context, string, string, any, any) error, base string) ([]PullRequestEvent, error) {
	var prs []PullRequestEvent
	for page := 1; page <= reconciliationPageLimit; page++ {
		var rows []T
		if err := do(ctx, http.MethodGet, fmt.Sprintf("%s&page=%d", base, page), nil, &rows); err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return prs, nil
		}
		for _, row := range rows {
			prs = append(prs, row.observation())
		}
	}
	return nil, errors.New("PR baseline exceeds pagination limit")
}

func (g *GitLab) ReadOpenPullRequests(ctx context.Context, owner, repo string) ([]PullRequestEvent, error) {
	prs, err := readOpenPRPages[observedMR](ctx, g.doJSON, "/api/v4/projects/"+gitlabProjectID(owner, repo)+"/merge_requests?state=opened&per_page=100")
	if err != nil {
		return nil, err
	}
	// The MR list lacks the target tip. Fetch each target once per listing.
	bases := map[string]string{}
	for i, pr := range prs {
		if _, ok := bases[pr.TargetBranch]; !ok {
			branch, err := g.GetBranch(ctx, owner, repo, pr.TargetBranch)
			if err != nil {
				return nil, err
			}
			bases[pr.TargetBranch] = branch.SHA
		}
		prs[i].BaseSHA = bases[pr.TargetBranch]
	}
	return prs, nil
}

func (g *GitLab) ReadPullRequest(ctx context.Context, owner, repo string, n int) (PullRequestEvent, error) {
	var p observedMR
	err := g.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/v4/projects/%s/merge_requests/%d", gitlabProjectID(owner, repo), n), nil, &p)
	if err != nil {
		return PullRequestEvent{}, err
	}
	pr := p.observation()
	branch, err := g.GetBranch(ctx, owner, repo, pr.TargetBranch)
	if err != nil {
		return PullRequestEvent{}, err
	}
	pr.BaseSHA = branch.SHA
	return pr, nil
}

func forgejoPulls(owner, repo string) string {
	return "/api/v1/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/pulls"
}

func (f *Forgejo) ReadOpenPullRequests(ctx context.Context, owner, repo string) ([]PullRequestEvent, error) {
	return readOpenPRPages[githubObservedPR](ctx, f.doJSON, forgejoPulls(owner, repo)+"?state=open&limit=50")
}

func (f *Forgejo) ReadPullRequest(ctx context.Context, owner, repo string, n int) (PullRequestEvent, error) {
	var p githubObservedPR
	err := f.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/%d", forgejoPulls(owner, repo), n), nil, &p)
	return p.observation(), err
}

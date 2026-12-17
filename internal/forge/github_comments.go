package forge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// SupportsPRComments reports whether this provider can maintain a sticky PR
// comment via an App installation token or explicit server token.
func (g *GitHub) SupportsPRComments() bool {
	return g.isAppMode() || g.serverToken != ""
}

// UpsertPRComment creates or edits Hibou's sticky comment on the PR. GitHub's
// comment listing is paginated and needs an installation token, so it drives
// the shared helpers directly rather than upsertViaJSON.
func (g *GitHub) UpsertPRComment(ctx context.Context, owner, repo string, prNumber int, marker, body string) (string, error) {
	fullBody, err := stickyCommentBody(marker, body)
	if err != nil {
		return "", err
	}

	existing, err := g.findMarkedComment(ctx, owner, repo, prNumber, marker)
	if err != nil {
		return "", err
	}
	if existing != nil {
		// Deterministic body: identical content means nothing new — skip the
		// edit so the PR timeline stops accumulating no-op "edited" entries.
		if strings.TrimSpace(existing.Body) == strings.TrimSpace(fullBody) {
			return strconv.FormatInt(existing.ID, 10), nil
		}
		path := fmt.Sprintf("/repos/%s/%s/issues/comments/%d", url.PathEscape(owner), url.PathEscape(repo), existing.ID)
		return strconv.FormatInt(existing.ID, 10), g.doJSONOwner(ctx, owner, http.MethodPatch, path, map[string]string{"body": fullBody}, nil)
	}
	path := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(repo), prNumber)
	var created commentIdentity
	if err := g.doJSONOwner(ctx, owner, http.MethodPost, path, map[string]string{"body": fullBody}, &created); err != nil {
		return "", err
	}
	if created.ID <= 0 {
		return "", errors.New("missing created comment ID")
	}
	return strconv.FormatInt(created.ID, 10), nil
}

func (g *GitHub) findMarkedComment(ctx context.Context, owner, repo string, prNumber int, marker string) (*markedComment, error) {
	var (
		token    string
		authorID int64
		authorFn func(markedComment) int64
		err      error
	)
	if g.isAppMode() {
		token, err = g.scopedInstallationToken(ctx, owner, TokenScope{Repo: repo, Permissions: map[string]string{"pull_requests": "read"}})
		if err != nil {
			return nil, err
		}
		authorID = g.appID
		authorFn = func(c markedComment) int64 { return c.App.ID }
	} else {
		if g.serverToken == "" {
			return nil, errors.New("PR comments require GitHub App credentials or an explicit server token")
		}
		token = g.serverToken
		selfReq, err := g.newRequest(ctx, http.MethodGet, "/user", nil)
		if err != nil {
			return nil, err
		}
		selfReq.Header.Set("Authorization", githubBearerPrefix+token)
		var self commentIdentity
		if err := g.do(selfReq, &self); err != nil {
			return nil, err
		}
		if self.ID <= 0 {
			return nil, errors.New("missing comment author identity")
		}
		authorID = self.ID
		authorFn = func(c markedComment) int64 { return c.User.ID }
	}
	path := fmt.Sprintf("/repos/%s/%s/issues/%d/comments?per_page=100", url.PathEscape(owner), url.PathEscape(repo), prNumber)
	for page := 0; path != ""; page++ {
		if page >= reconciliationPageLimit {
			return nil, errors.New("comment listing exceeds pagination limit")
		}
		req, err := g.newRequest(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", githubBearerPrefix+token)
		var comments []markedComment
		resp, err := g.doWithResponse(req, &comments)
		if err != nil {
			return nil, err
		}
		found := commentWithMarker(comments, marker, authorID, authorFn)
		path = nextPagePath(resp)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if found != nil {
			return found, nil
		}
	}
	return nil, nil
}

package forge

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// markedComment is the minimal shape Hibou reads from any forge's comment
// listing to locate its own sticky comment by marker.
type commentIdentity struct {
	ID int64 `json:"id"`
}

type markedComment struct {
	App    commentIdentity `json:"performed_via_github_app"`
	User   commentIdentity `json:"user"`
	Author commentIdentity `json:"author"`
	ID     int64           `json:"id"`
	Body   string          `json:"body"`
}

func commentWithMarker(comments []markedComment, marker string, owner int64, author func(markedComment) int64) *markedComment {
	for i := range comments {
		if owner > 0 && comments[i].ID > 0 && author(comments[i]) == owner && strings.Contains(comments[i].Body, marker) {
			return &comments[i]
		}
	}
	return nil
}

// stickyCommentBody prepends the hidden marker so a later run can find and edit
// the same comment instead of posting a new one.
func stickyCommentBody(marker, body string) (string, error) {
	if strings.TrimSpace(marker) == "" {
		return "", errors.New("pr comment marker is required")
	}
	return marker + "\n" + body, nil
}

// commentAPI describes a forge's REST shape for its single sticky comment.
type commentAPI struct {
	self         string
	author       func(markedComment) int64
	list         string
	create       string
	update       func(id int64) string
	updateMethod string
}

// upsertViaJSON runs the shared find-then-create-or-update flow for forges whose
// comment API is a plain JSON list + write (Forgejo, GitLab). GitHub's listing
// needs pagination and an installation token, so it drives the shared helpers
// (markedComment, commentIDWithMarker, stickyCommentBody) directly instead.
func upsertViaJSON(
	ctx context.Context,
	doJSON func(ctx context.Context, method, path string, body, out any) error,
	api commentAPI,
	marker, body string,
) (string, error) {
	fullBody, err := stickyCommentBody(marker, body)
	if err != nil {
		return "", err
	}
	var self commentIdentity
	if err := doJSON(ctx, http.MethodGet, api.self, nil, &self); err != nil {
		return "", err
	}
	if self.ID <= 0 {
		return "", errors.New("missing comment author identity")
	}
	var previous int64
	for page := 1; page <= reconciliationPageLimit; page++ {
		var comments []markedComment
		if err := doJSON(ctx, http.MethodGet, api.list+"&page="+strconv.Itoa(page), nil, &comments); err != nil {
			return "", err
		}
		if len(comments) == 0 {
			var created commentIdentity
			if err := doJSON(ctx, http.MethodPost, api.create, map[string]string{"body": fullBody}, &created); err != nil {
				return "", err
			}
			if created.ID <= 0 {
				return "", errors.New("missing created comment ID")
			}
			return strconv.FormatInt(created.ID, 10), nil
		}
		if comments[0].ID == previous {
			return "", errors.New("comment pagination did not advance")
		}
		previous = comments[0].ID
		if existing := commentWithMarker(comments, marker, self.ID, api.author); existing != nil {
			if strings.TrimSpace(existing.Body) == strings.TrimSpace(fullBody) {
				return strconv.FormatInt(existing.ID, 10), nil
			}
			return strconv.FormatInt(existing.ID, 10), doJSON(ctx, api.updateMethod, api.update(existing.ID), map[string]string{"body": fullBody}, nil)
		}
	}
	return "", errors.New("comment listing exceeds pagination limit")
}

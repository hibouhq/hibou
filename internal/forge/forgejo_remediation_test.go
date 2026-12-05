package forge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestForgejoPublishRemediationAtomicAndIdempotent(t *testing.T) {
	baseSHA := strings.Repeat("a", 40)
	commitSHA := strings.Repeat("b", 40)
	artifactSHA := strings.Repeat("c", 64)
	branch := "hibou/fix-main-" + baseSHA[:8]

	var commitsMade, pullsMade int
	var branchCreated bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/hibou-admin/demo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 7, "name": "demo", "full_name": "hibou-admin/demo", "default_branch": "main",
				"owner":       map[string]any{"id": 1, "login": "hibou-admin"},
				"permissions": map[string]bool{"push": true},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/hibou-admin/demo/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "commit": map[string]string{"id": baseSHA}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/hibou-admin/demo/branches/"+branch:
			if !branchCreated {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": branch, "commit": map[string]string{"id": commitSHA}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/hibou-admin/demo/pulls":
			if pullsMade == 0 {
				_, _ = w.Write([]byte("[]"))
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"number": 4, "state": "open", "title": "fix(deps): verified dependency remediation",
				"html_url": "http://localhost:3030/hibou-admin/demo/pulls/4",
				"head":     map[string]any{"ref": branch, "repo_id": 7},
				"base":     map[string]any{"ref": "main", "repo_id": 7},
			}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/repos/hibou-admin/demo/contents/"):
			if strings.HasSuffix(r.URL.Path, "/package.json") {
				_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob1"})
				return
			}
			http.NotFound(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/hibou-admin/demo/contents":
			commitsMade++
			branchCreated = true
			_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]any{
				"sha":     commitSHA,
				"parents": []map[string]string{{"sha": baseSHA}},
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/hibou-admin/demo/pulls":
			pullsMade++
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 4, "title": "fix(deps): verified dependency remediation", "html_url": "http://localhost:3030/hibou-admin/demo/pulls/4"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	fj := NewForgejo(srv.URL, "", "", "", "tok")
	repoInfo, err := fj.GetRepository(context.Background(), "hibou-admin", "demo")
	if err != nil {
		t.Fatal(err)
	}
	if repoInfo.OwnerID != "1" || repoInfo.ProviderRepoID != "7" || repoInfo.Archived {
		t.Fatalf("unexpected repository identity fields: %+v", repoInfo)
	}

	var recordedSHA string
	req := AtomicRemediationRequest{
		BaseSHA:     baseSHA,
		Target:      "main",
		Branch:      branch,
		ArtifactSHA: artifactSHA,
		Files: map[string][]byte{
			"package.json":            []byte(`{"dependencies":{"axios":"^1.7.9"}}`),
			"worker/requirements.txt": []byte("urllib3==2.0.7\n"),
		},
		Audit: func(string, any) error { return nil },
		RecordCommitSHA: func(_ context.Context, sha string) error {
			recordedSHA = sha
			return nil
		},
	}
	pr, err := fj.PublishRemediation(context.Background(), "hibou-admin", "demo", req)
	if err != nil {
		t.Fatal(err)
	}
	if pr.Number != 4 || commitsMade != 1 || pullsMade != 1 || recordedSHA != commitSHA {
		t.Fatalf("unexpected publish outcome: pr=%+v commits=%d pulls=%d sha=%s", pr, commitsMade, pullsMade, recordedSHA)
	}

	// Retry must reuse open PR without creating another commit or PR.
	req.ExpectedCommitSHA = commitSHA
	pr2, err := fj.PublishRemediation(context.Background(), "hibou-admin", "demo", req)
	if err != nil {
		t.Fatal(err)
	}
	if pr2.Number != 4 || commitsMade != 1 || pullsMade != 1 {
		t.Fatalf("expected idempotent reuse, got pr=%+v commits=%d pulls=%d", pr2, commitsMade, pullsMade)
	}
}

func TestForgejoMaintenanceInspectAndCreate(t *testing.T) {
	tagSHA := strings.Repeat("a", 40)
	var createdBody map[string]string
	var created bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/hibou-admin/demo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 7, "name": "demo", "owner": map[string]any{"id": 1, "login": "hibou-admin"},
				"permissions": map[string]bool{"push": true},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/hibou-admin/demo/tags/v1.0.0":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "v1.0.0", "commit": map[string]string{"sha": tagSHA}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/hibou-admin/demo/branches/support/1.0":
			if !created {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "support/1.0", "commit": map[string]string{"id": tagSHA}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/hibou-admin/demo/branches":
			_ = json.NewDecoder(r.Body).Decode(&createdBody)
			created = true
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	fj := NewForgejo(srv.URL, "", "", "", "tok")
	ev, err := fj.InspectMaintenanceTarget(context.Background(), "hibou-admin", "demo", "v1.0.0", tagSHA, "support/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if !ev.TagConfirmed || ev.Exists {
		t.Fatalf("unexpected evidence: %+v", ev)
	}

	res, err := fj.CreateApprovedMaintenanceTarget(context.Background(), "hibou-admin", "demo", MaintenanceCreation{
		SourceTag:        "v1.0.0",
		SourceSHA:        tagSHA,
		TargetBranch:     "support/1.0",
		ApprovedPatterns: []string{"support/*"},
		Audit:            func(string, any) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || createdBody["old_ref_name"] != tagSHA || createdBody["new_branch_name"] != "support/1.0" {
		t.Fatalf("unexpected maintenance creation: %+v body=%v", res, createdBody)
	}
}

func TestForgejoRemediationSecurityAndPaginationGuards(t *testing.T) {
	baseSHA := strings.Repeat("a", 40)
	expectedCommit := strings.Repeat("b", 40)
	tamperedCommit := strings.Repeat("d", 40)
	artifactSHA := strings.Repeat("c", 64)
	branch := "hibou/fix-main-" + baseSHA[:8]

	// 1. Diverged branch tip on retry (ExpectedCommitSHA != existingBranch.SHA) MUST fail even with openPR.
	srvTamper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/org/repo":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "name": "repo", "permissions": map[string]bool{"push": true}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/org/repo/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "commit": map[string]string{"id": baseSHA}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/org/repo/branches/"+branch:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": branch, "commit": map[string]string{"id": tamperedCommit}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/org/repo/pulls":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"number": 9, "state": "open", "title": "fix",
				"head": map[string]any{"ref": branch, "repo_id": 7},
				"base": map[string]any{"ref": "main", "repo_id": 7},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvTamper.Close()

	fjTamper := NewForgejo(srvTamper.URL, "", "", "", "tok")
	_, err := fjTamper.PublishRemediation(context.Background(), "org", "repo", AtomicRemediationRequest{
		BaseSHA:           baseSHA,
		Target:            "main",
		Branch:            branch,
		ArtifactSHA:       artifactSHA,
		ExpectedCommitSHA: expectedCommit,
		Files:             map[string][]byte{"package.json": []byte(`{}`)},
		Audit:             func(string, any) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "different or user-authored commits") {
		t.Fatalf("expected tampered branch refusal, got %v", err)
	}

	// 2. Read-only token (permissions.push=false) fails CheckRemediationPublication.
	srvReadOnly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "name": "repo", "permissions": map[string]bool{"push": false}})
	}))
	defer srvReadOnly.Close()
	if err := NewForgejo(srvReadOnly.URL, "", "", "", "tok").CheckRemediationPublication(context.Background(), "org", "repo"); err == nil {
		t.Fatal("expected read-only Forgejo token to fail CheckRemediationPublication")
	}

	// 3. findRemediationPR paginates past 50 PRs and ignores fork PRs with matching branch name.
	var pageCalls int
	srvPages := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pageCalls++
		page := r.URL.Query().Get("page")
		if page == "1" {
			items := make([]map[string]any, 0, 50)
			// First item is a fork PR (repo_id 999 != 7) that must be ignored.
			items = append(items, map[string]any{
				"number": 100, "state": "closed", "title": "fork pr",
				"head": map[string]any{"ref": branch, "repo_id": 999},
				"base": map[string]any{"ref": "main", "repo_id": 7},
			})
			for i := 1; i < 50; i++ {
				items = append(items, map[string]any{
					"number": i, "state": "open", "title": "other",
					"head": map[string]any{"ref": "other", "repo_id": 7},
					"base": map[string]any{"ref": "main", "repo_id": 7},
				})
			}
			_ = json.NewEncoder(w).Encode(items)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"number": 51, "state": "open", "title": "real pr", "html_url": "http://localhost/pulls/51",
			"head": map[string]any{"ref": branch, "repo_id": 7},
			"base": map[string]any{"ref": "main", "repo_id": 7},
		}})
	}))
	defer srvPages.Close()
	pr, hasClosed, err := NewForgejo(srvPages.URL, "", "", "", "tok").findRemediationPR(context.Background(), "/api/v1/repos/org/repo", branch, "main")
	if err != nil || pageCalls != 2 || hasClosed || pr == nil || pr.Number != 51 {
		t.Fatalf("pagination/fork check failed: pr=%+v hasClosed=%v calls=%d err=%v", pr, hasClosed, pageCalls, err)
	}

	// 4. InspectMaintenanceTarget fails closed when compare omits total_commits.
	srvCompare := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/tags/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]string{"sha": baseSHA}})
		case strings.Contains(r.URL.Path, "/branches/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "support/1.0", "commit": map[string]string{"id": expectedCommit}})
		case strings.Contains(r.URL.Path, "/compare/"):
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srvCompare.Close()
	if _, err := NewForgejo(srvCompare.URL, "", "", "", "tok").InspectMaintenanceTarget(context.Background(), "org", "repo", "v1.0.0", baseSHA, "support/1.0"); err == nil {
		t.Fatal("expected InspectMaintenanceTarget to fail when total_commits is omitted")
	}
}

func TestForgejoCloneURLAndEscapeRefPath(t *testing.T) {
	fj := NewForgejo("https://forge.example", "", "", "", "tok")
	if got := fj.CloneURL("my org", "my repo"); got != "https://forge.example/my%20org/my%20repo.git" {
		t.Fatalf("CloneURL = %q", got)
	}
	for _, bad := range [][2]string{{"..", "repo"}, {"org", ".."}, {".", "repo"}, {"a/b", "repo"}, {"", "repo"}} {
		if got := fj.CloneURL(bad[0], bad[1]); got != "" {
			t.Errorf("CloneURL(%q, %q) = %q, want empty", bad[0], bad[1], got)
		}
	}

	if got, err := escapeRefPath("release/1.0"); err != nil || got != "release/1.0" {
		t.Fatalf("escapeRefPath(release/1.0) = %q, %v", got, err)
	}
	for _, bad := range []string{"", "..", "release/..", "release/.", "release//1.0", "release/a\\b", "release/a\x00b"} {
		if got, err := escapeRefPath(bad); err == nil {
			t.Errorf("escapeRefPath(%q) = %q, want error", bad, got)
		}
	}
}

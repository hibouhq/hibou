package forge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGitHubManagedPublicationAtomicAndReconciled(t *testing.T) {
	base := strings.Repeat("a", 40)
	commitSHA := strings.Repeat("c", 40)
	for _, scenario := range []string{
		"new",
		"retry_open_pr",
		"retry_expected_commit",
		"user_commit",
		"closed_pr",
		"stale_target",
		"audit_failure",
		"tree_failure",
		"large_blob",
	} {
		t.Run(scenario, func(t *testing.T) {
			var mu sync.Mutex
			var writes []string
			var treeFiles, blobUploads int
			var recordedSHA string

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodGet {
					mu.Lock()
					writes = append(writes, r.URL.Path)
					mu.Unlock()
				}

				switch {
				case r.URL.Path == "/repos/acme/app/branches/main":
					head := base
					if scenario == "stale_target" {
						head = strings.Repeat("b", 40)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "commit": map[string]string{"sha": head}})
				case r.URL.Path == "/repos/acme/app/git/commits/"+base:
					_, _ = w.Write([]byte(`{"tree":{"sha":"base-tree"}}`))
				case r.URL.Path == "/repos/acme/app/git/blobs":
					blobUploads++
					_, _ = w.Write([]byte(`{"sha":"large-blob-sha"}`))
				case r.URL.Path == "/repos/acme/app/git/trees":
					if scenario == "tree_failure" {
						http.Error(w, `{"message":"refused"}`, http.StatusUnprocessableEntity)
						return
					}
					var body struct {
						Tree []struct {
							Path    string `json:"path"`
							SHA     string `json:"sha"`
							Content string `json:"content"`
						} `json:"tree"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if scenario == "large_blob" && (len(body.Tree) != 1 || body.Tree[0].SHA != "large-blob-sha" || body.Tree[0].Content != "") {
						t.Errorf("large blob did not use /git/blobs SHA: %+v", body.Tree)
					}
					treeFiles = len(body.Tree)
					_, _ = w.Write([]byte(`{"sha":"complete-tree"}`))
				case r.URL.Path == "/repos/acme/app/git/commits":
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if _, hasAuthor := body["author"]; hasAuthor {
						t.Errorf("commit unexpectedly set fake author: %v", body["author"])
					}
					if _, hasCommitter := body["committer"]; hasCommitter {
						t.Errorf("commit unexpectedly set fake committer: %v", body["committer"])
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"sha": commitSHA})
				case strings.HasPrefix(r.URL.Path, "/repos/acme/app/git/ref/heads/"):
					if scenario == "new" || scenario == "tree_failure" || scenario == "audit_failure" || scenario == "large_blob" {
						http.NotFound(w, r)
						return
					}
					sha := commitSHA
					if scenario == "user_commit" {
						sha = "user-commit"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": sha}})
				case r.URL.Path == "/repos/acme/app/git/refs":
					var body map[string]string
					_ = json.NewDecoder(r.Body).Decode(&body)
					if body["sha"] != commitSHA {
						t.Errorf("partial base branch created: %v", body)
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{}`))
				case r.URL.Path == "/repos/acme/app/pulls" && r.Method == http.MethodGet:
					switch scenario {
					case "retry_open_pr":
						_, _ = w.Write([]byte(`[{"number":7,"title":"Fix","html_url":"https://github.com/acme/app/pull/7","state":"open"}]`))
					case "closed_pr":
						_, _ = w.Write([]byte(`[{"number":7,"title":"Fix","html_url":"https://github.com/acme/app/pull/7","state":"closed"}]`))
					default:
						_, _ = w.Write([]byte(`[]`))
					}
				case r.URL.Path == "/repos/acme/app/pulls" && r.Method == http.MethodPost:
					_, _ = w.Write([]byte(`{"number":7,"title":"Fix","html_url":"https://github.com/acme/app/pull/7","state":"open"}`))
				default:
					t.Errorf("unexpected forge operation %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			g := NewGitHub("client", "secret", "", WithAPIURL(server.URL), WithHTTPClient(server.Client()), WithTier(TierPropose))
			g.appID = 1
			g.ownerInstallations = map[string]cachedInstallation{"acme": {installation: githubInstallation{}, expiresAt: time.Now().Add(time.Hour)}}
			for _, permission := range []map[string]string{
				{"contents": "read"}, {"contents": "write"},
				{"pull_requests": "read"}, {"pull_requests": "write"},
				{"contents": "write", "pull_requests": "write"},
			} {
				g.ownerTokens[tokenCacheKey("acme", TokenScope{Repo: "app"}, permission)] = ownerToken{value: "scoped", expiresAt: time.Now().Add(time.Hour)}
			}

			files := map[string][]byte{"package.json": []byte("{}\n"), "pnpm-lock.yaml": []byte("lockfileVersion: '9.0'\n")}
			expectedCommit := ""
			if scenario == "large_blob" {
				files = map[string][]byte{"package-lock.json": []byte(strings.Repeat("x", (1<<20)+16))}
			}
			if scenario == "retry_expected_commit" {
				expectedCommit = commitSHA
			}

			pr, err := g.PublishRemediation(context.Background(), "acme", "app", AtomicRemediationRequest{
				BaseSHA: base, Target: "main", Branch: "hibou/fix-main-test",
				ArtifactSHA:       strings.Repeat("d", 64),
				ExpectedCommitSHA: expectedCommit,
				Files:             files,
				Audit: func(_ string, _ any) error {
					if scenario == "audit_failure" {
						return errors.New("audit unavailable")
					}
					return nil
				},
				RecordCommitSHA: func(_ context.Context, sha string) error {
					recordedSHA = sha
					return nil
				},
			})

			switch scenario {
			case "new", "large_blob":
				if err != nil || pr == nil || pr.Number != 7 {
					t.Fatalf("publication: %v %v", pr, err)
				}
				if recordedSHA != commitSHA {
					t.Fatalf("commit SHA was not recorded: %q", recordedSHA)
				}
				if scenario == "new" && treeFiles != 2 {
					t.Fatalf("incomplete atomic tree: %d", treeFiles)
				}
				if scenario == "large_blob" && blobUploads != 1 {
					t.Fatalf("large blob upload count=%d, want 1", blobUploads)
				}
			case "retry_open_pr":
				if err != nil || pr == nil || pr.Number != 7 {
					t.Fatalf("open PR retry: %v %v", pr, err)
				}
				if len(writes) > 0 {
					t.Fatalf("open PR retry mutated forge state: %v", writes)
				}
			case "retry_expected_commit":
				if err != nil || pr == nil || pr.Number != 7 {
					t.Fatalf("expected commit retry: %v %v", pr, err)
				}
				for _, write := range writes {
					if strings.HasSuffix(write, "/trees") || strings.HasSuffix(write, "/commits") || strings.HasSuffix(write, "/refs") {
						t.Fatalf("retry recreated commit/tree/ref despite ExpectedCommitSHA: %v", writes)
					}
				}
			default:
				if err == nil {
					t.Fatalf("unsafe publication succeeded in %s", scenario)
				}
			}

			for _, write := range writes {
				if strings.Contains(write, "/contents/") {
					t.Fatal("file-by-file publication attempted")
				}
				if (scenario == "stale_target" || scenario == "audit_failure" || scenario == "closed_pr" || scenario == "user_commit") && len(writes) > 0 {
					t.Fatalf("side effects after failed precheck in %s: %v", scenario, writes)
				}
				if scenario == "tree_failure" && (strings.HasSuffix(write, "/refs") || strings.HasSuffix(write, "/pulls")) {
					t.Fatalf("unsafe visible publication: %v", writes)
				}
			}
		})
	}
}

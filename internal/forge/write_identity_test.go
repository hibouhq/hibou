package forge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProviderPublicationCapabilities(t *testing.T) {
	if got := ProviderPublicationCapabilities(nil); got.CommitStatuses || got.CheckRuns || got.PRComments || got.WriteIdentity != "none" {
		t.Fatalf("nil provider caps = %+v", got)
	}

	ghNone := NewGitHub("id", "secret", "")
	if got := ProviderPublicationCapabilities(ghNone); got.CommitStatuses || got.CheckRuns || got.PRComments || got.WriteIdentity != "none" {
		t.Fatalf("github oauth-only caps = %+v", got)
	}

	ghToken := NewGitHub("id", "secret", "", WithServerToken("ghp_server"))
	if got := ProviderPublicationCapabilities(ghToken); !got.CommitStatuses || got.CheckRuns || !got.PRComments || got.WriteIdentity != "server_token" {
		t.Fatalf("github server-token caps = %+v", got)
	}

	ghApp := NewGitHub("id", "secret", "", WithAppCredentials(42, []byte("pem")))
	if got := ProviderPublicationCapabilities(ghApp); !got.CommitStatuses || !got.CheckRuns || !got.PRComments || got.WriteIdentity != "github_app" {
		t.Fatalf("github app caps = %+v", got)
	}

	glNone := NewGitLab("https://gitlab.example.org", "id", "secret", "")
	if got := ProviderPublicationCapabilities(glNone); got.CommitStatuses || got.CheckRuns || got.PRComments || got.WriteIdentity != "none" {
		t.Fatalf("gitlab no-token caps = %+v", got)
	}

	glToken := NewGitLab("https://gitlab.example.org", "id", "secret", "", WithGitLabToken("glpat_server"))
	if got := ProviderPublicationCapabilities(glToken); !got.CommitStatuses || got.CheckRuns || !got.PRComments || got.WriteIdentity != "server_token" {
		t.Fatalf("gitlab token caps = %+v", got)
	}

	fjNone := NewForgejo("https://forgejo.example.org", "id", "secret", "", "")
	if got := ProviderPublicationCapabilities(fjNone); got.CommitStatuses || got.CheckRuns || got.PRComments || got.WriteIdentity != "none" {
		t.Fatalf("forgejo no-token caps = %+v", got)
	}

	fjToken := NewForgejo("https://forgejo.example.org", "id", "secret", "", "fj_server")
	if got := ProviderPublicationCapabilities(fjToken); !got.CommitStatuses || got.CheckRuns || !got.PRComments || got.WriteIdentity != "server_token" {
		t.Fatalf("forgejo token caps = %+v", got)
	}
}

func TestProvidersRequireExplicitServerTokenForWrites(t *testing.T) {
	ctx := context.Background()

	// Unconfigured writers fail closed without dialing the forge.
	if err := NewGitHub("id", "secret", "").CreateCommitStatus(ctx, "acme", "app", "abc", CommitStatus{State: "success"}); err == nil {
		t.Fatal("expected GitHub without server token or App creds to refuse status write")
	}
	if err := NewGitLab("https://gitlab.example.org", "id", "secret", "").CreateCommitStatus(ctx, "acme", "app", "abc", CommitStatus{State: "success"}); err == nil {
		t.Fatal("expected GitLab without server token to refuse status write")
	}

	var gotGHAuth, gotGLToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); auth != "" {
			gotGHAuth = auth
		}
		if tok := r.Header.Get("PRIVATE-TOKEN"); tok != "" {
			gotGLToken = tok
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	gh := NewGitHub("id", "secret", "", WithAPIURL(srv.URL), WithServerToken("ghp_explicit"))
	if err := gh.CreateCommitStatus(ctx, "acme", "app", "abc", CommitStatus{State: "success", Context: "hibou/security"}); err != nil {
		t.Fatalf("github status write failed: %v", err)
	}
	if gotGHAuth != "Bearer ghp_explicit" {
		t.Fatalf("github Authorization = %q, want Bearer ghp_explicit", gotGHAuth)
	}

	gl := NewGitLab(srv.URL, "id", "secret", "", WithGitLabToken("glpat_explicit"))
	if err := gl.CreateCommitStatus(ctx, "acme", "app", "abc", CommitStatus{State: "success", Context: "hibou/security"}); err != nil {
		t.Fatalf("gitlab status write failed: %v", err)
	}
	if gotGLToken != "glpat_explicit" {
		t.Fatalf("gitlab PRIVATE-TOKEN = %q, want glpat_explicit", gotGLToken)
	}
}

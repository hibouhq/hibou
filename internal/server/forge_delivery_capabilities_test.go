package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hibouhq/hibou/internal/auth"
	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/forge"
)

func TestForgeDeliveryStatusReportsPublicationCapabilities(t *testing.T) {
	srv, _, admin, _ := newDiscoveryTestServer(t)
	srv.cfg.InstanceAdmins = []string{admin.Email}
	srv.cfg.Forges = []config.ForgeConfig{
		{ID: "gh-app", Type: "github", EventMode: "hybrid"},
		{ID: "gh-token", Type: "github", EventMode: "poll"},
		{ID: "gitlab", Type: "gitlab", EventMode: "webhook"},
		{ID: "forgejo", Type: "forgejo", EventMode: "poll"},
	}
	srv.forges = map[string]forge.Provider{
		"gh-app":   forge.NewGitHub("id", "sec", "", forge.WithAppCredentials(42, []byte("pem"))),
		"gh-token": forge.NewGitHub("id", "sec", "", forge.WithServerToken("ghp_tok")),
		"gitlab":   forge.NewGitLab("https://gitlab.example.org", "id", "sec", ""),
		"forgejo":  forge.NewForgejo("https://forgejo.example.org", "id", "sec", "", "fj_tok"),
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/instance/forges/events", nil)
	req = req.WithContext(auth.WithUser(req.Context(), admin))
	rec := httptest.NewRecorder()
	srv.handleForgeDeliveryStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Data []forgeDeliveryStatus `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Data) != 4 {
		t.Fatalf("got %d forges, want 4: %+v", len(resp.Data), resp.Data)
	}

	byID := make(map[string]forgeDeliveryStatus, len(resp.Data))
	for _, row := range resp.Data {
		byID[row.Provider] = row
	}
	if c := byID["gh-app"].Publication; c.WriteIdentity != "github_app" || !c.CheckRuns || !c.CommitStatuses || !c.PRComments {
		t.Fatalf("gh-app publication = %+v", c)
	}
	if c := byID["gh-token"].Publication; c.WriteIdentity != "server_token" || c.CheckRuns || !c.CommitStatuses || !c.PRComments {
		t.Fatalf("gh-token publication = %+v", c)
	}
	if c := byID["gitlab"].Publication; c.WriteIdentity != "none" || c.CheckRuns || c.CommitStatuses || c.PRComments {
		t.Fatalf("gitlab (no token) publication = %+v", c)
	}
	if c := byID["forgejo"].Publication; c.WriteIdentity != "server_token" || c.CheckRuns || !c.CommitStatuses || !c.PRComments {
		t.Fatalf("forgejo publication = %+v", c)
	}
}

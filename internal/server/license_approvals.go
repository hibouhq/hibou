package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/apitoken"
	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/cooldown"
	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
	"github.com/hibouhq/hibou/internal/store"
)

func (s *Server) handleLicenseLookups(w http.ResponseWriter, r *http.Request) {
	org, user, ok := s.loadOrgAdminUser(r, w)
	if !ok {
		return
	}
	access := apitoken.AccessRead
	if r.Method == http.MethodPut {
		access = apitoken.AccessWrite
	}
	if !s.enforceOrgWideCapability(w, r, apitoken.CapAdmin, access, org.Slug) {
		return
	}
	ctx := r.Context()
	if r.Method == http.MethodGet {
		query := r.URL.Query()
		offset, err := strconv.Atoi(query.Get("offset"))
		if query.Get("offset") != "" && (err != nil || offset < 0) {
			api.JSONError(w, 400, "invalid offset")
			return
		}
		items, more, err := s.queries.LicenseApprovals(ctx, org.ID, query.Get("approved") == "true", query.Get("q"), offset)
		if err != nil {
			api.JSONError(w, 500, "Could not load package approvals")
			return
		}
		type choice struct {
			store.LicenseApproval
			Providers []string `json:"providers"`
			Private   bool     `json:"private"`
			Valid     bool     `json:"valid"`
		}
		choices := make([]choice, 0, len(items))
		cfg := s.cfg.LicenseRecovery
		private := append([]string(nil), s.cfg.DepsDev.PrivateNamespaces...)
		private = append(private, cooldown.ParseOrgDefaults(org.Settings).PrivateNamespaces...)
		for _, item := range items {
			providers := []string{}
			switch item.Binding.Origin {
			case "go":
				if cfg.GoProxyURL != "" {
					providers = append(providers, "Go proxy")
				}
			case "crates.io":
				if cfg.CargoIndexURL != "" && cfg.CargoDownloadURL != "" {
					providers = append(providers, "Cargo registry")
				}
			case "registry.npmjs.org":
				if cfg.NpmRegistryURL != "" {
					providers = append(providers, "npm registry")
				}
			case "github.com":
				if cfg.GitHubAPIURL != "" {
					providers = append(providers, "GitHub")
				}
			}
			if item.Binding.Origin != "github.com" && item.Binding.Origin != "go" && s.cfg.DepsDev.Enabled {
				providers = append(providers, "deps.dev")
			}
			choices = append(choices, choice{LicenseApproval: item, Providers: providers, Private: depsdev.IsPrivate(item.PURL, private), Valid: licenseresolve.ValidPublicBinding(item.PURL, item.Binding)})
		}
		api.JSON(w, 200, map[string]any{"items": choices, "more": more})
		return
	}
	var req struct {
		Items []store.LicenseApproval `json:"items"`
		Allow *bool                   `json:"allow"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req) != nil || req.Allow == nil || len(req.Items) == 0 || len(req.Items) > 50 {
		api.JSONError(w, 400, "Choose a package to review")
		return
	}
	scopes := lookupScopes{}
	for _, item := range req.Items {
		if len(item.Digest) != 32 {
			api.JSONError(w, 400, "Invalid package selection")
			return
		}
		if *req.Allow && !scopes.permits(ctx, s, org.ID, item.RepoID, item.PURL) {
			api.JSONError(w, 403, "A private namespace or repository policy prevents lookup of "+item.PURL)
			return
		}
	}
	changed, err := s.queries.SetLicenseApprovals(ctx, org.ID, req.Items, *req.Allow)
	if err != nil {
		api.JSONError(w, 500, "Could not save lookup permission")
		return
	}
	if !changed {
		api.JSONError(w, 409, "Package unavailable or already reviewed. Refresh the list.")
		return
	}
	for _, item := range req.Items {
		s.writeAuditLog(r, user, orgAuditID(org.ID), auditEntry{
			Action: audit.ActionSettingUpdate, ResourceType: "license_lookup", ResourceID: item.RepoID.String(),
			Context: map[string]any{"component_id": item.ComponentID, "allow": *req.Allow, "binding_digest": item.Digest},
		})
	}
	api.JSON(w, 200, map[string]bool{"allowed": *req.Allow})
}

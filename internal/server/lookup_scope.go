package server

import (
	"context"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/cooldown"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
)

// Cache repository restrictions only for the current dispatch pass.
type lookupScope struct {
	namespaces []string
	allowed    bool
}
type lookupScopes map[uuid.UUID]lookupScope

func (scopes lookupScopes) permits(ctx context.Context, s *Server, orgID, repoID uuid.UUID, purl string) bool {
	if scope, found := scopes[repoID]; found {
		return scope.allowed && !depsdev.IsPrivate(purl, scope.namespaces)
	}
	scopes[repoID] = lookupScope{}
	org, err := s.queries.GetOrganizationByID(ctx, orgID)
	if err != nil || org == nil {
		return false
	}
	repo, err := s.queries.GetRepositoryByID(ctx, repoID)
	if err != nil || repo == nil || repo.OrgID != orgID {
		return false
	}
	namespaces := append([]string(nil), s.cfg.DepsDev.PrivateNamespaces...)
	namespaces = append(namespaces, cooldown.ParseOrgDefaults(org.Settings).PrivateNamespaces...)
	owner, name, hasOwner := repoCoordinates(repo.ProviderID, repo.Name, repo.Slug)
	if hasOwner {
		bound, err := s.queries.ForgeOwnerBoundToOrg(ctx, orgID, owner)
		if err != nil {
			return false
		}
		if bound {
			if s.repoConfigLoader == nil {
				return false
			}
			cfg, err := s.repoConfigLoader.LoadForReporting(forgeOwnerContext(ctx, owner), repo.Provider, owner, name, repo.DefaultBranch)
			if err != nil {
				return false
			}
			if cfg != nil && cfg.Dependencies != nil {
				namespaces = append(namespaces, cfg.Dependencies.PrivateNamespaces...)
			}
		}
	}
	scopes[repoID] = lookupScope{namespaces, true}
	return !depsdev.IsPrivate(purl, namespaces)
}

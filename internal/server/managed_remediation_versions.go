package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/remediation"
)

var listRemediationRegistryVersions = remediation.ListRegistryVersions

const (
	remediationVersionCacheTTL = 5 * time.Minute
	remediationVersionCacheMax = 512
)

type cachedRegistryVersions struct {
	versions  []string
	expiresAt time.Time
}

type remediationVersionCache struct {
	mu           sync.Mutex
	entries      map[string]cachedRegistryVersions
	group        singleflight.Group
	publicClient *http.Client
	clients      map[string]*http.Client
}

func (c *remediationVersionCache) sharedPublicClient() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.publicClient == nil {
		c.publicClient = &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 15 * time.Second,
				IdleConnTimeout:       30 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("registry redirects are forbidden")
			},
		}
	}
	return c.publicClient
}

func (c *remediationVersionCache) sharedRegistryClient(reg config.ApprovedRegistry) (*http.Client, error) {
	key := reg.Type + "\x00" + reg.URL + "\x00" + reg.CAFile + "\x00" + reg.TokenFile + "\x00" + strconv.FormatBool(reg.AllowPublic)
	c.mu.Lock()
	if client := c.clients[key]; client != nil {
		c.mu.Unlock()
		return client, nil
	}
	c.mu.Unlock()

	var client *http.Client
	var err error
	if reg.Type == config.RegistryTypeNPM {
		client, err = remediation.NewNPMMirrorClient(remediation.NPMMirrorConfig{
			URL: reg.URL, CAFile: reg.CAFile, TokenFile: reg.TokenFile, AllowPublic: reg.AllowPublic,
		})
	} else {
		client, err = remediation.NewUpstreamRegistryClient(remediation.UpstreamRegistryConfig{
			URL: reg.URL, CAFile: reg.CAFile, TokenFile: reg.TokenFile, AllowPublic: reg.AllowPublic,
		})
	}
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if existing := c.clients[key]; existing != nil {
		client.CloseIdleConnections()
		c.mu.Unlock()
		return existing, nil
	}
	if c.clients == nil {
		c.clients = make(map[string]*http.Client)
	}
	c.clients[key] = client
	c.mu.Unlock()
	return client, nil
}

func (c *remediationVersionCache) getOrFetch(ctx context.Context, cacheKey string, fetch func(context.Context) ([]string, error)) ([]string, error) {
	now := time.Now()
	c.mu.Lock()
	if entry, ok := c.entries[cacheKey]; ok && now.Before(entry.expiresAt) {
		versions := slices.Clone(entry.versions)
		c.mu.Unlock()
		return versions, nil
	}
	c.mu.Unlock()

	v, err, _ := c.group.Do(cacheKey, func() (any, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		versions, err := fetch(fetchCtx)
		if err != nil {
			return nil, err
		}
		cloned := slices.Clone(versions)
		c.mu.Lock()
		if c.entries == nil {
			c.entries = make(map[string]cachedRegistryVersions)
		}
		if len(c.entries) >= remediationVersionCacheMax {
			now := time.Now()
			for k, item := range c.entries {
				if now.After(item.expiresAt) {
					delete(c.entries, k)
				}
			}
			for k := range c.entries {
				if len(c.entries) < remediationVersionCacheMax {
					break
				}
				delete(c.entries, k)
			}
		}
		c.entries[cacheKey] = cachedRegistryVersions{
			versions:  cloned,
			expiresAt: time.Now().Add(remediationVersionCacheTTL),
		}
		c.mu.Unlock()
		return cloned, nil
	})
	if err != nil {
		return nil, err
	}
	return slices.Clone(v.([]string)), nil
}

// ManagedRemediationVersionsResponse lists annotated candidate target versions
// for one direct dependency in a prepared remediation unit.
type ManagedRemediationVersionsResponse struct {
	Unit     string                                `json:"unit"`
	Package  string                                `json:"package"`
	Current  string                                `json:"current"`
	Versions []remediation.PackageVersionCandidate `json:"versions"`
	Warning  string                                `json:"warning,omitempty"`
}

// handleRemediationVersions lists security- and policy-annotated target versions for a prepared unit package.
// @Summary      List candidate versions for a remediation package
// @Description  Returns available registry versions for a package in a prepared remediation draft, annotated with semver bump distance, remaining advisories, and policy status.
// @Tags         remediation
// @Produce      json
// @Security     BearerAuth
// @Param        provider path string true "Forge provider"
// @Param        slug path string true "Organization slug"
// @Param        repoSlug path string true "Repository slug"
// @Param        jobID path string true "Prepared managed draft UUID"
// @Param        unit query string true "Unit ID"
// @Param        package query string true "Direct package name"
// @Param        prereleases query bool false "Include prerelease versions"
// @Success      200 {object} api.Response{data=ManagedRemediationVersionsResponse}
// @Failure      400,401,403,404,409,410,500,503 {object} api.Response
// @Router       /orgs/{provider}/{slug}/repos/{repoSlug}/remediation/{jobID}/versions [get]
func (s *Server) handleRemediationVersions(w http.ResponseWriter, r *http.Request) {
	_, repo, job, ok := s.managedLoadJob(w, r, false)
	if !ok {
		return
	}
	unitID := strings.TrimSpace(r.URL.Query().Get("unit"))
	pkgName := strings.TrimSpace(r.URL.Query().Get("package"))
	if unitID == "" || pkgName == "" {
		api.JSONError(w, http.StatusBadRequest, "unit and package query parameters are required")
		return
	}
	preRaw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("prereleases")))
	includePrereleases := preRaw == "true" || preRaw == "1"

	var prepared remediation.ManagedResult
	if err := json.Unmarshal(job.Result, &prepared); err != nil || len(prepared.Modules) == 0 {
		api.JSONError(w, http.StatusConflict, "draft has no normalized modules")
		return
	}
	var foundUnit *remediation.Unit
	var foundPkg *remediation.DirectPackage
	for i := range prepared.Modules {
		unit := prepared.Modules[i].Unit
		if unit == nil || unit.ID != unitID {
			continue
		}
		foundUnit = unit
		for j := range unit.DirectPackages {
			if unit.DirectPackages[j].Name == pkgName {
				foundPkg = &unit.DirectPackages[j]
				break
			}
		}
		break
	}
	if foundUnit == nil || foundPkg == nil {
		api.JSONError(w, http.StatusNotFound, "package not found in prepared remediation unit")
		return
	}

	currentPURL, err := remediation.PackagePURL(foundUnit.Manager, foundPkg.Name, foundPkg.Version)
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	match := s.managedMatch(repo)
	if match == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "advisory evidence unavailable")
		return
	}
	baseMatches, err := match(r.Context(), []string{currentPURL})
	if err != nil || len(baseMatches) != 1 || baseMatches[0].PrivateNamespace == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "advisory evidence unavailable")
		return
	}
	if *baseMatches[0].PrivateNamespace {
		api.JSONError(w, http.StatusConflict, "version listing is unavailable for private-namespace packages")
		return
	}

	var rawVersions []string
	var warning string
	execCfg, cfgErr := config.ManagedExecutionFromEnv()
	publicClient := s.remediationVersionCache.sharedPublicClient()
	eco := config.CanonicalRegistryType(foundUnit.Manager)
	var approvedReg config.ApprovedRegistry
	hasApprovedReg := false
	if cfgErr == nil && execCfg.Enabled {
		if foundUnit.RegistryOrigin != "" {
			approvedReg, hasApprovedReg = execCfg.FindRegistry(eco, foundUnit.RegistryOrigin)
		} else if regs := execCfg.RegistriesFor(eco); len(regs) == 1 {
			approvedReg, hasApprovedReg = regs[0], true
		}
	}

	if foundUnit.Manager == "npm" {
		var listErr error
		switch {
		case hasApprovedReg:
			cacheKey := "npm\x00" + approvedReg.URL + "\x00" + foundPkg.Name
			rawVersions, listErr = s.remediationVersionCache.getOrFetch(r.Context(), cacheKey, func(fetchCtx context.Context) ([]string, error) {
				mirrorClient, mirrorErr := s.remediationVersionCache.sharedRegistryClient(approvedReg)
				if mirrorErr != nil {
					return nil, mirrorErr
				}
				// NewNPMMirrorClient expects canonical https://registry.npmjs.org and rewrites onto the mirror internally.
				return listRemediationRegistryVersions(fetchCtx, mirrorClient, foundUnit.Manager, "", foundPkg.Name)
			})
		case s.cfg.IsDevelopment():
			cacheKey := "npm\x00public\x00" + foundPkg.Name
			rawVersions, listErr = s.remediationVersionCache.getOrFetch(r.Context(), cacheKey, func(fetchCtx context.Context) ([]string, error) {
				return listRemediationRegistryVersions(fetchCtx, publicClient, foundUnit.Manager, "", foundPkg.Name)
			})
		default:
			warning = "Live registry version listing is not configured on the API server; showing advisory and recommended candidates."
		}
		if listErr != nil && s.cfg.IsDevelopment() && hasApprovedReg {
			cacheKey := "npm\x00public\x00" + foundPkg.Name
			if publicVersions, pubErr := s.remediationVersionCache.getOrFetch(r.Context(), cacheKey, func(fetchCtx context.Context) ([]string, error) {
				return listRemediationRegistryVersions(fetchCtx, publicClient, foundUnit.Manager, "", foundPkg.Name)
			}); pubErr == nil {
				rawVersions = publicVersions
				listErr = nil
			}
		}
		if listErr != nil {
			s.log.Warn().Err(listErr).Str("package", foundPkg.Name).Msg("list remediation npm registry versions")
			warning = "Unable to load live registry versions; showing advisory and recommended candidates."
		}
	} else {
		var listErr error
		switch {
		case hasApprovedReg:
			cacheKey := eco + "\x00" + approvedReg.URL + "\x00" + foundPkg.Name
			rawVersions, listErr = s.remediationVersionCache.getOrFetch(r.Context(), cacheKey, func(fetchCtx context.Context) ([]string, error) {
				client, clientErr := s.remediationVersionCache.sharedRegistryClient(approvedReg)
				if clientErr != nil {
					return nil, clientErr
				}
				return listRemediationRegistryVersions(fetchCtx, client, foundUnit.Manager, approvedReg.URL, foundPkg.Name)
			})
		case s.cfg.IsDevelopment() || (cfgErr == nil && execCfg.AllowPublicRegistries):
			cacheKey := foundUnit.Manager + "\x00public\x00" + foundPkg.Name
			rawVersions, listErr = s.remediationVersionCache.getOrFetch(r.Context(), cacheKey, func(fetchCtx context.Context) ([]string, error) {
				return listRemediationRegistryVersions(fetchCtx, publicClient, foundUnit.Manager, "", foundPkg.Name)
			})
		default:
			warning = "Live public registry version listing is disabled on the API server; showing advisory and recommended candidates."
		}
		if listErr != nil {
			s.log.Warn().Err(listErr).Str("manager", foundUnit.Manager).Str("package", foundPkg.Name).Msg("list remediation registry versions")
			warning = "Unable to load live registry versions; showing advisory and recommended candidates."
		}
	}

	candidates, err := remediation.BuildPackageVersionCandidates(r.Context(), foundUnit.Manager, *foundPkg, rawVersions, includePrereleases, match)
	if err != nil {
		if errors.Is(err, remediation.ErrAdvisoryEvidence) {
			api.JSONError(w, http.StatusServiceUnavailable, "advisory evidence unavailable")
			return
		}
		api.JSONError(w, http.StatusInternalServerError, "unable to evaluate candidate versions")
		return
	}

	api.JSON(w, http.StatusOK, ManagedRemediationVersionsResponse{
		Unit:     foundUnit.ID,
		Package:  foundPkg.Name,
		Current:  foundPkg.Version,
		Versions: candidates,
		Warning:  warning,
	})
}

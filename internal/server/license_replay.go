package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/licenserecovery"
	"github.com/hibouhq/hibou/internal/licenseresolve"
	"github.com/hibouhq/hibou/internal/sbom"
	"github.com/hibouhq/hibou/internal/store"
)

func (s *Server) runLicenseLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		_, err := store.WithLeaderLock(ctx, s.db, "hibou:license-recovery", func(ctx context.Context) error {
			pass, cancel := context.WithTimeout(ctx, 25*time.Second)
			defer cancel()
			due, dueErr := s.queries.ExpireLicenseWaits(pass)
			for _, repoID := range due {
				s.publishGateRecompute(pass, repoID)
			}
			replay, stop := context.WithTimeout(pass, 10*time.Second)
			err := s.replayLicensePage(replay)
			stop()
			hashErr := s.recoverLicenseHashes(pass)
			metadataErr := s.recoverLicensePage(pass)
			return errors.Join(err, dueErr, hashErr, metadataErr, s.prefetchNoticePage(pass))
		})
		if err != nil && ctx.Err() == nil {
			s.log.Warn().Msg("License evidence pass incomplete")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) replayLicensePage(ctx context.Context) error {
	sources, err := s.queries.PendingLicenseSources(ctx, 32)
	if err != nil {
		return err
	}
	if len(sources) == 0 {
		return nil
	}
	var deferred int
	for _, src := range sources {
		attempt, stop := context.WithTimeout(ctx, 4*time.Second)
		claims, fallbackState, err := s.originalLicenseClaims(attempt, src)
		stop()
		if err != nil {
			if err := s.queries.DelayLicenseReplay(ctx, src.ID); err != nil {
				return err
			}
			deferred++
			continue
		}
		if err := s.queries.ReplaySourceLicenses(ctx, src, claims, fallbackState); err != nil {
			return err
		}
	}
	s.log.Info().Int("processed", len(sources)-deferred).Int("deferred", deferred).Msg("license replay pass completed")
	return nil
}

func (s *Server) originalLicenseClaims(ctx context.Context, src store.ReplaySource) (map[store.LicenseCoordinate][]store.InventoryLicenseAssertion, string, error) {
	if src.Key == "" || src.SHA256 == "" || !src.SetID.Valid {
		return nil, "unavailable", nil
	}
	f, err := s.objStore.Get(ctx, src.Key)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "unavailable", nil
		}
		return nil, "", err
	}
	defer f.Close()
	const maxSize = 64 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(data)
	if len(data) > maxSize || hex.EncodeToString(digest[:]) != src.SHA256 {
		return nil, "unavailable", nil
	}
	var components []sbom.ParsedComponent
	switch src.Format {
	case "cyclonedx-json":
		components, _, _, _, err = sbom.ParseCycloneDXJSONGraph(data)
	case "spdx-json":
		components, err = sbom.ParseSPDXJSON(data)
	default:
		return nil, "unavailable", nil
	}
	if err != nil {
		// The bytes matched the immutable artifact digest. Retrying the
		// same unsupported document cannot produce different declarations.
		return nil, "unavailable", nil
	}
	claims := map[store.LicenseCoordinate][]store.InventoryLicenseAssertion{}
	for _, c := range components {
		if len(c.LicenseClaims) == 0 {
			continue
		}
		var doc store.InventoryDocument
		appendLicenseClaims(&doc, uuid.Nil, c.LicenseClaims)
		key := store.LicenseCoordinate{PURL: c.PURL, Version: c.Version}
		claims[key] = append(claims[key], doc.LicenseAssertions...)
	}
	return claims, "unknown", nil
}

func (s *Server) recoverLicensePage(ctx context.Context) error {
	recoverer := licenserecovery.New(s.licenseRecoveryConfig(), s.cfg.DepsDev.PrivateNamespaces)
	routes := recoverer.Routes()
	if !routes.Any() {
		return nil
	}
	snapshotIDs, err := s.queries.LicenseRecoveryHeads(ctx)
	if err != nil {
		return err
	}
	if routes.GoLocal {
		heads, err := s.queries.LicenseHashHeads(ctx)
		if err != nil {
			return err
		}
		snapshotIDs = append(snapshotIDs, heads...)
	}
	if len(snapshotIDs) == 0 {
		return nil
	}
	origins := recoveryOrigins(routes)
	candidates, err := s.queries.PendingLicenseRecoveries(ctx, snapshotIDs, origins, 16)
	if err != nil {
		return err
	}
	if len(candidates) == 0 {
		return nil
	}

	return s.recoverCandidates(ctx, recoverer, candidates, false)
}

func (s *Server) recoverCandidates(ctx context.Context, recoverer *licenserecovery.Recoverer, candidates []store.LicenseRecoveryCandidate, texts bool) error {
	routes := recoverer.Routes()
	type dedupeKey struct {
		repo            uuid.UUID
		purl, ecosystem string
		route           string
		name            string
		version         string
		token           string
		verify          bool
		goProxy         bool
	}
	cache := map[dedupeKey]licenserecovery.Result{}
	indexes := map[uuid.UUID]*licenserecovery.IndexCache{}
	stoppedRoutes := map[string]bool{}
	reasonCounts := map[string]int{}
	changed := map[uuid.UUID]bool{}
	defer func() {
		for id := range changed {
			s.publishGateRecompute(ctx, id)
		}
	}()

	scopes := lookupScopes{}
	for _, cand := range candidates {
		route, denyReason := licenseresolve.Eligible(cand.Binding, cand.PURL, s.cfg.DepsDev.PrivateNamespaces, routes)
		if denyReason == "" && !scopes.permits(ctx, s, cand.OrgID, cand.RepoID, cand.PURL) {
			denyReason = licenseresolve.ReasonPrivateScope
		}
		if denyReason != "" {
			expires := time.Now().Add(24 * time.Hour)
			evidence := map[string]any{"reason": denyReason, "origin": cand.Binding.Origin}
			if texts {
				if err := s.queries.DelayNoticeText(ctx, cand, expires); err != nil {
					return err
				}
			} else if err := s.queries.UpsertLicenseResolution(ctx, cand.RepoID, cand.ComponentID, cand.BindingDigest, cand.Binding.Origin, nil, evidence, expires); err != nil {
				return err
			}
			changed[cand.RepoID] = true
			reasonCounts[denyReason]++
			continue
		}
		if stoppedRoutes[route] {
			continue
		}
		token := cand.Binding.Integrity
		if route == licenseresolve.RouteGitHub {
			token = cand.Binding.Repository + "@" + cand.Binding.Commit
		}
		key := dedupeKey{repo: cand.RepoID, purl: cand.PURL, ecosystem: cand.Ecosystem, route: route, name: cand.Name, version: cand.Version, token: token, verify: cand.VerifyVersion, goProxy: cand.GoProxyApproved}
		res, cached := cache[key]
		if !cached {
			attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
			if indexes[cand.RepoID] == nil {
				indexes[cand.RepoID] = new(licenserecovery.IndexCache)
			}
			res = recoverer.Recover(attempt, licenserecovery.Candidate{
				RequireTexts:    texts,
				Name:            cand.Name,
				Version:         cand.Version,
				Ecosystem:       cand.Ecosystem,
				PURL:            cand.PURL,
				Binding:         cand.Binding,
				VerifyVersion:   cand.VerifyVersion,
				GoProxyApproved: cand.GoProxyApproved,
				IndexCache:      indexes[cand.RepoID],
			})
			cancel()
			cache[key] = res
		}
		if res.Reason == licenserecovery.ReasonProviderUnavailable {
			stoppedRoutes[route] = true
		}
		expires := time.Now().Add(res.Retry)
		if err := ctx.Err(); err != nil {
			return err
		}
		if texts && res.Evidence["files"] == nil && res.Reason != licenserecovery.ReasonIntegrityMismatch {
			if err := s.queries.DelayNoticeText(ctx, cand, expires); err != nil {
				return err
			}
			reasonCounts["missing_text"]++
			continue
		}
		if err := s.queries.UpsertLicenseResolution(ctx, cand.RepoID, cand.ComponentID, cand.BindingDigest, res.Provider, res.Licenses, res.Evidence, expires); err != nil {
			return err
		}
		changed[cand.RepoID] = true
		if res.Reason != "" {
			reasonCounts[res.Reason]++
		} else {
			reasonCounts["resolved"]++
		}
	}
	s.log.Info().Int("processed", len(candidates)).Interface("reasons", reasonCounts).Msg("license recovery pass completed")
	return nil
}

func (s *Server) licenseRecoveryConfig() licenserecovery.Config {
	cfg := licenserecovery.Config(s.cfg.LicenseRecovery)
	if !s.hashLookupsEnabled() {
		cfg.MavenRegistryURL = ""
		cfg.NuGetRegistryURL = ""
		cfg.PyPIRegistryURL = ""
		cfg.RubyGemsRegistryURL = ""
	}
	return cfg
}

func recoveryOrigins(routes licenseresolve.Routes) []string {
	var origins []string
	if routes.Go {
		origins = append(origins, "go")
	}
	if routes.GoLocal {
		origins = append(origins, "go_archive")
	}
	if routes.Cargo {
		origins = append(origins, "crates.io")
	}
	if routes.NPM {
		origins = append(origins, "registry.npmjs.org")
	}
	if routes.GitHub {
		origins = append(origins, "github.com")
	}

	if routes.Maven {
		origins = append(origins, "maven")
	}
	if routes.NuGet {
		origins = append(origins, "nuget")
	}
	if routes.PyPI {
		origins = append(origins, "pypi")
	}
	if routes.RubyGems {
		origins = append(origins, "rubygems")
	}
	return origins
}

func (s *Server) licensePending(ctx context.Context, snapshotID uuid.UUID, missing []uuid.UUID) bool {
	if len(missing) == 0 {
		return false
	}
	origins := recoveryOrigins(s.licenseRecoveryConfig().Routes())
	candidates, err := s.queries.WaitingLicenseRecoveries(ctx, snapshotID, origins, max(250, len(missing)))
	if err != nil {
		return false
	}
	scopes := lookupScopes{}
	eligible := map[uuid.UUID]bool{}
	if s.hashLookupsEnabled() {
		checks, err := s.queries.LicenseHashCandidates(ctx, []uuid.UUID{snapshotID}, missing, max(250, len(missing)))
		if err != nil {
			return false
		}
		for _, check := range checks {
			if _, ok := s.hashIdentity(ctx, scopes, check); ok {
				eligible[check.ComponentID] = true
			}
		}
	}
	for _, c := range candidates {
		if scopes.permits(ctx, s, c.OrgID, c.RepoID, c.PURL) {
			eligible[c.ComponentID] = true
		}
	}
	for _, id := range missing {
		if !eligible[id] {
			return false
		}
	}
	wait, err := s.queries.LicenseGateWait(ctx, snapshotID)
	return err == nil && wait
}

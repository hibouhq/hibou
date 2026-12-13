package server

import (
	"context"

	"github.com/hibouhq/hibou/internal/fpackcas"
	"github.com/hibouhq/hibou/internal/store"
)

// Shared .fpack summary cache (ADR-066 §5).

func (s *Server) fpackCAS() *fpackcas.Store {
	if s.fpackStore != nil {
		return s.fpackStore
	}
	if s.objStore != nil {
		return fpackcas.NewStore(s.objStore)
	}
	return nil
}

// hydrateFouineCache stages verified .fpack objects for repo and the given
// engine/rulepack digests into cacheDir (a private 0700 scratch directory)
// before fouine runs, so fouine itself never performs network calls. A miss
// is not an error.
func (s *Server) hydrateFouineCache(ctx context.Context, repo *store.Repository, engineBlake3, rulepackBlake3, cacheDir string) error {
	cas := s.fpackCAS()
	if cas == nil || repo == nil {
		return nil
	}
	if engineBlake3 == "" {
		engineBlake3 = fpackcas.ZeroDigest
	}
	if rulepackBlake3 == "" {
		rulepackBlake3 = fpackcas.ZeroDigest
	}
	return cas.HydrateDir(ctx, repo.OrgID, repo.ID, engineBlake3, rulepackBlake3, cacheDir)
}

// persistFouineCache uploads verified .fpack objects produced in cacheDir.
// protected is true only when the scanned commit is the live head of the
// default branch or a forge-protected branch; other scans never write.
func (s *Server) persistFouineCache(ctx context.Context, repo *store.Repository, engineBlake3, rulepackBlake3, cacheDir string, protected bool) error {
	if !protected || repo == nil {
		return nil
	}
	cas := s.fpackCAS()
	if cas == nil {
		return nil
	}
	if engineBlake3 == "" {
		engineBlake3 = fpackcas.ZeroDigest
	}
	if rulepackBlake3 == "" {
		rulepackBlake3 = fpackcas.ZeroDigest
	}
	return cas.PersistDir(ctx, repo.OrgID, repo.ID, engineBlake3, rulepackBlake3, cacheDir)
}

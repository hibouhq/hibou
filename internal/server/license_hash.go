package server

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/provider/depsdev"
	"github.com/hibouhq/hibou/internal/store"
)

func (s *Server) hashLookupsEnabled() bool {
	return s.cfg.DepsDev.Enabled && s.cfg.DepsDev.HashLookup
}

func (s *Server) hashIdentity(ctx context.Context, scopes lookupScopes, h store.LicenseHashCheck) (depsdev.VersionKey, bool) {
	k, canonical, ok := depsdev.ParsePurl(h.PURL)
	if !ok || strings.Replace(canonical, "pkg:npm/@", "pkg:npm/%40", 1) != strings.Replace(h.PURL, "pkg:npm/@", "pkg:npm/%40", 1) {
		return k, false
	}
	if _, _, ok := depsdev.ArtifactHash(k.System, h.Integrity); !ok {
		return k, false
	}
	return k, scopes.permits(ctx, s, h.OrgID, h.RepoID, h.PURL)
}

// The license leader owns the batch. Dispatch four requests at a time,
// stop on provider failure and persist completed work before leaving.
func (s *Server) recoverLicenseHashes(ctx context.Context) error {
	if !s.hashLookupsEnabled() {
		return nil
	}
	ids, err := s.queries.LicenseHashHeads(ctx)
	if err != nil || len(ids) == 0 {
		return err
	}
	return s.checkLicenseHashes(ctx, ids)
}

func (s *Server) checkLicenseHashes(parent context.Context, ids []uuid.UUID) error {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	checks, err := s.queries.LicenseHashCandidates(ctx, ids, nil, 100)
	if err != nil || len(checks) == 0 {
		return err
	}
	scopes := lookupScopes{}
	client := depsdev.New(s.cfg.DepsDev.URL, nil)
	completed := make([]store.LicenseHashCheck, 0, len(checks))
	affected := map[uuid.UUID]bool{}
	for start := 0; start < len(checks); start += 4 {
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < time.Second {
			break
		}
		batch := checks[start:min(start+4, len(checks))]
		var group sync.WaitGroup
		for i := range batch {
			item := &batch[i]
			key, ok := s.hashIdentity(ctx, scopes, *item)
			if !ok {
				item.Outcome = "excluded"
				item.Expires = time.Now().Add(time.Hour)
				continue
			}
			group.Go(func() {
				attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				result, err := client.QueryHash(attempt, key, item.Integrity)
				switch {
				case err != nil:
					item.Outcome = "unavailable"
					if result.Throttled {
						item.Outcome = "throttled"
					}
					item.Expires = time.Now().Add(max(time.Minute, result.RetryAfter))
				case !result.Matched:
					item.Outcome = "missing"
					item.Expires = time.Now().Add(24 * time.Hour)
				default:
					item.Outcome = "matched"
					item.Expires = time.Now().Add(30 * 24 * time.Hour)
					item.Licenses = license.NormalizeSourceLicenses("depsdev", key.System, result.Licenses)
				}
			})
		}
		group.Wait()
		stop := false
		for _, item := range batch {
			completed = append(completed, item)
			if item.Outcome == "unavailable" || item.Outcome == "throttled" {
				stop = true
			} else if item.Outcome != "excluded" {
				affected[item.RepoID] = true
			}
		}
		if stop {
			break
		}
	}
	if len(completed) == 0 {
		return nil
	}
	if err := s.queries.SaveLicenseHashChecks(parent, completed); err != nil {
		return err
	}
	for id := range affected {
		s.publishGateRecompute(parent, id)
	}
	return nil
}

package server

import (
	"context"
	"errors"
	"sync"

	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/store"
)

func (l repoConfigGateLoader) HasGateReportingConfig(ctx context.Context, providerID, owner, repo, defaultBranch string) (bool, error) {
	if l.loader == nil {
		return false, nil
	}
	cfg, err := l.loadReportingConfig(ctx, providerID, owner, repo, defaultBranch)
	if err != nil {
		return false, err
	}
	return cfg != nil && len(cfg.QualityGates) > 0, nil
}

// A poll computes the admitted set once, outside the per-PR handler.
type observedPRKey struct{}

var errStalePREvent = errors.New("PR event superseded by forge head")

func (s *Server) admitWebhookPR(ctx context.Context, repo *store.Repository, event forge.PullRequestEvent, refName string) (bool, error) {
	if heads, ok := ctx.Value(observedPRKey{}).(map[string]bool); ok {
		return heads[refName], nil
	}
	if s.gatePublisher == nil {
		return false, nil
	}
	ctx, state, err := s.gatePublisher.PrepareReporting(ctx, repo.ID)
	if err != nil || state.EnabledAt == nil {
		return false, err
	}
	owner, name, ok := s.boundRepoCoordinates(ctx, repo)
	if !ok {
		return false, errors.New("unbound repository for PR observation")
	}
	reader, ok := s.forges[repo.Provider].(forge.PullRequestReader)
	if !ok {
		return false, errors.New("forge lacks PR head reads")
	}
	current, err := reader.ReadPullRequest(ctx, owner, name, event.Number)
	if err != nil {
		return false, err
	}
	if current.Number != event.Number || current.HeadSHA != event.HeadSHA || current.Action == "closed" || current.Merged {
		return false, errStalePREvent
	}
	admitted, err := s.queries.ObservePRHeads(ctx, repo.ID, state.Generation, map[string]string{refName: event.HeadSHA}, map[string]bool{refName: current.CreatedAt.After(*state.EnabledAt)})
	return admitted[refName], err
}

type gateCacheKey struct{}
type gateConfigCache struct {
	sync.Mutex
	configs map[[4]string]*repoconfig.RepoConfig
}

func (l repoConfigGateLoader) WithGateConfigCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, gateCacheKey{}, &gateConfigCache{configs: make(map[[4]string]*repoconfig.RepoConfig)})
}

func (l repoConfigGateLoader) loadReportingConfig(ctx context.Context, provider, owner, repo, revision string) (*repoconfig.RepoConfig, error) {
	cache, ok := ctx.Value(gateCacheKey{}).(*gateConfigCache)
	if !ok {
		return l.loader.LoadForReporting(ctx, provider, owner, repo, revision)
	}
	key := [4]string{provider, owner, repo, revision}
	cache.Lock()
	defer cache.Unlock()
	if cfg, ok := cache.configs[key]; ok {
		return cfg, nil
	}
	cfg, err := l.loader.LoadForReporting(ctx, provider, owner, repo, revision)
	if err == nil {
		cache.configs[key] = cfg
	}
	return cfg, err
}

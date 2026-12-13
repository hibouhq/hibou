package forge

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type reportingKey struct{}
type reportingRun struct {
	repo  uuid.UUID
	state store.PRCheckState
}

// PrepareReporting resolves effective consent once for a batch. Forge reads
// precede the atomic activation, so partial pages cannot admit older PRs.
func (a *GatePublisher) PrepareReporting(ctx context.Context, id uuid.UUID) (context.Context, store.PRCheckState, error) {
	if run, ok := ctx.Value(reportingKey{}).(reportingRun); ok && run.repo == id {
		return ctx, run.state, nil
	}
	if loader, ok := a.repoConfigLoader.(interface {
		WithGateConfigCache(context.Context) context.Context
	}); ok {
		ctx = loader.WithGateConfigCache(ctx)
	}
	s, err := a.activation.PRCheckState(ctx, id)
	if err != nil {
		return ctx, s, err
	}
	mode := s.Mode
	if s.Lock != "" {
		mode = s.Lock
	}
	enabled := mode == "enabled"
	if mode == "auto" {
		repo, err := a.store.GetRepoByID(ctx, id)
		if err != nil {
			return ctx, s, err
		}
		if repo.ID == uuid.Nil {
			return ctx, s, errors.New("missing gate repository")
		}
		enabled, err = a.repositoryReportingEnabled(ctx, repo)
		if err != nil {
			return ctx, s, err
		}
	}
	if enabled != (s.EnabledAt != nil) || !enabled && s.Generation == 0 {
		var at *time.Time
		baseline := map[string]string{}
		if enabled {
			_, provider, owner, name, ok := a.loadGateRepositoryIdentity(ctx, dbgen.Ref{RepoID: id})
			if !ok {
				return ctx, s, errors.New("cannot establish PR baseline for unbound repository")
			}
			reader, ok := provider.(PullRequestReader)
			if !ok {
				return ctx, s, errors.New("forge lacks PR baseline reads")
			}
			started := time.Now().UTC()
			prs, err := reader.ReadOpenPullRequests(ctx, owner, name)
			if err != nil {
				return ctx, s, err
			}
			for _, pr := range prs {
				if pr.Number <= 0 || pr.HeadSHA == "" {
					return ctx, s, errors.New("incomplete PR baseline")
				}
				key := PRRefName(provider.ID(), pr.Number)
				if _, seen := baseline[key]; seen {
					return ctx, s, errors.New("duplicate PR in baseline")
				}
				baseline[key] = pr.HeadSHA
			}
			at = &started
		}
		if err := a.activation.TransitionPRChecks(ctx, id, s, at, baseline); err != nil {
			return ctx, s, fmt.Errorf("transition PR reporting: %w", err)
		}
		s.Generation++
		s.EnabledAt = at
	}
	return context.WithValue(ctx, reportingKey{}, reportingRun{id, s}), s, nil
}

func PRRefName(provider string, n int) string {
	if provider == "gitlab" {
		return fmt.Sprintf("refs/merge-requests/%d", n)
	}
	return fmt.Sprintf("refs/pull/%d", n)
}

func (a *GatePublisher) authorizedHead(ctx context.Context, ref dbgen.Ref) (context.Context, bool) {
	if a.activation == nil {
		return ctx, true
	}
	ctx, s, err := a.PrepareReporting(ctx, ref.RepoID)
	if err != nil {
		a.log.Error().Err(err).Msg("prepare PR reporting")
		return ctx, false
	}
	if s.EnabledAt == nil {
		return ctx, false
	}
	return ctx, a.currentHead(ctx, ref, ref.LatestCommitSha.String)
}

func (a *GatePublisher) currentHead(ctx context.Context, ref dbgen.Ref, sha string) bool {
	if a.activation == nil {
		return true
	}
	run, ok := ctx.Value(reportingKey{}).(reportingRun)
	if !ok || run.repo != ref.RepoID || sha == "" {
		return false
	}
	eligible, err := a.activation.PRHeadEligible(ctx, ref.ID, sha, run.state.Generation)
	if err != nil {
		a.log.Error().Err(err).Msg("check PR admission")
	}
	return err == nil && eligible
}

// RecomputeEligible pages admitted heads before loading analysis snapshots.
func (a *GatePublisher) RecomputeEligible(ctx context.Context, id, target uuid.UUID) error {
	ctx, s, err := a.PrepareReporting(ctx, id)
	if err != nil || s.EnabledAt == nil {
		return err
	}
	var after uuid.UUID
	for {
		ids, err := a.activation.EligiblePRPage(ctx, id, target, after, s.Generation)
		if err != nil || len(ids) == 0 {
			return err
		}
		for _, refID := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			a.PublishGateForRef(ctx, refID)
			after = refID
		}
	}
}

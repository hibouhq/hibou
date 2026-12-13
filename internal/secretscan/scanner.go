package secretscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/audit"
	"github.com/hibouhq/hibou/internal/events"
	"github.com/hibouhq/hibou/internal/gitmirror"
	"github.com/hibouhq/hibou/internal/store/dbgen"
)

type eventPublisher interface {
	Publish(ctx context.Context, evt events.Event)
}

type ScanStore interface {
	IngestStore
	CreateAuditLog(ctx context.Context, arg dbgen.CreateAuditLogParams) (dbgen.AuditLog, error)
}

type Scanner struct {
	providers []SecretScanProvider
	store     ScanStore
	bus       eventPublisher
	log       zerolog.Logger
	tempDir   string
}

func NewScanner(providers []SecretScanProvider, store ScanStore, bus eventPublisher, log zerolog.Logger, tempDir string) *Scanner {
	return &Scanner{
		providers: append([]SecretScanProvider(nil), providers...),
		store:     store,
		bus:       bus,
		log:       log.With().Str("component", "secretscan.scanner").Logger(),
		tempDir:   strings.TrimSpace(tempDir),
	}
}

// Kingfisher returns the configured KingfisherProvider, if active.
func (s *Scanner) Kingfisher() *KingfisherProvider {
	if s == nil {
		return nil
	}
	for _, p := range s.providers {
		if kf, ok := p.(*KingfisherProvider); ok {
			return kf
		}
	}
	return nil
}

// allBranches distinguishes a whole-repo baseline (enrolment, manual rescan)
// from a branch-scoped scan (a new branch's first push).
func (s *Scanner) RunFullScan(ctx context.Context, repoID, snapshotID uuid.UUID, cloneURL, branch, authToken string, allBranches bool) (int, error) {
	return s.RunFullScanWithDefaultBranch(ctx, repoID, snapshotID, cloneURL, branch, "", authToken, allBranches)
}

func (s *Scanner) RunFullScanWithDefaultBranch(ctx context.Context, repoID, snapshotID uuid.UUID, cloneURL, branch, defaultBranch, authToken string, allBranches bool) (int, error) {
	return s.RunFullScanWithOptions(ctx, repoID, snapshotID, FullScanOptions{
		CloneURL:      cloneURL,
		Branch:        branch,
		DefaultBranch: defaultBranch,
		AuthToken:     authToken,
		AllBranches:   allBranches,
	})
}

// FullScanOptions describes one full scan job.
type FullScanOptions struct {
	CloneURL      string
	Branch        string
	DefaultBranch string
	AuthToken     string
	AllBranches   bool
	MirrorCache   *gitmirror.Cache
	MirrorKey     gitmirror.Key
	// LastKnownCommit is scanned in place of Branch when the branch was
	// deleted before the scan ran (see ScanRepoOptions.LastKnownCommit).
	LastKnownCommit string
}

func (s *Scanner) RunFullScanWithOptions(ctx context.Context, repoID, snapshotID uuid.UUID, opts FullScanOptions) (int, error) {
	findings, err := s.collectRepoFindings(ctx, ScanRepoOptions{
		RepoKey:         repoID.String(),
		CloneURL:        opts.CloneURL,
		Branch:          opts.Branch,
		DefaultBranch:   opts.DefaultBranch,
		AuthToken:       opts.AuthToken,
		TempDir:         s.tempDir,
		MirrorCache:     opts.MirrorCache,
		MirrorKey:       opts.MirrorKey,
		AllBranches:     opts.AllBranches,
		LastKnownCommit: opts.LastKnownCommit,
	})
	if err != nil {
		s.publishFailure(ctx, repoID, snapshotID, err)
		return 0, err
	}

	ingester := NewIngester(s.store, s.log)
	created, err := ingester.Ingest(ctx, snapshotID, findings, "full_scan")
	if err != nil {
		s.publishFailure(ctx, repoID, snapshotID, err)
		return created, err
	}

	s.publishScanEvents(ctx, repoID, snapshotID, findings, created, "full")
	s.logDiscoveryAudit(ctx, snapshotID, created, "full_scan")
	return created, nil
}

// IncrementalScanOptions describes one incremental scan job.
type IncrementalScanOptions struct {
	CloneURL      string
	Branch        string
	DefaultBranch string
	FromCommit    string
	ToCommit      string
	AuthToken     string
	MirrorCache   *gitmirror.Cache
	MirrorKey     gitmirror.Key
}

func (s *Scanner) RunIncrementalScan(ctx context.Context, repoID, snapshotID uuid.UUID, cloneURL, branch, fromCommit, toCommit, authToken string) (int, error) {
	return s.RunIncrementalScanWithOptions(ctx, repoID, snapshotID, IncrementalScanOptions{
		CloneURL:   cloneURL,
		Branch:     branch,
		FromCommit: fromCommit,
		ToCommit:   toCommit,
		AuthToken:  authToken,
	})
}

func (s *Scanner) RunIncrementalScanWithOptions(ctx context.Context, repoID, snapshotID uuid.UUID, opts IncrementalScanOptions) (int, error) {
	mode := "incremental"
	source := "incremental_scan"
	findings, err := s.collectDiffFindings(ctx, ScanDiffOptions{
		RepoKey:       repoID.String(),
		CloneURL:      opts.CloneURL,
		Branch:        opts.Branch,
		DefaultBranch: opts.DefaultBranch,
		FromCommit:    opts.FromCommit,
		ToCommit:      opts.ToCommit,
		AuthToken:     opts.AuthToken,
		TempDir:       s.tempDir,
		MirrorCache:   opts.MirrorCache,
		MirrorKey:     opts.MirrorKey,
	})
	if errors.Is(err, ErrBaseCommitUnreachable) {
		s.log.Warn().
			Str("repo_id", repoID.String()).
			Str("from_commit", opts.FromCommit).
			Str("to_commit", opts.ToCommit).
			Str("branch", opts.Branch).
			Msg("incremental base unreachable (force-push?) — falling back to branch scan")
		mode = "incremental_fallback_full"
		source = "full_scan"
		findings, err = s.collectRepoFindings(ctx, ScanRepoOptions{
			RepoKey:         repoID.String(),
			CloneURL:        opts.CloneURL,
			Branch:          opts.Branch,
			DefaultBranch:   opts.DefaultBranch,
			AuthToken:       opts.AuthToken,
			TempDir:         s.tempDir,
			MirrorCache:     opts.MirrorCache,
			MirrorKey:       opts.MirrorKey,
			LastKnownCommit: opts.ToCommit,
		})
	}
	if err != nil {
		s.publishFailure(ctx, repoID, snapshotID, err)
		return 0, err
	}

	ingester := NewIngester(s.store, s.log)
	created, err := ingester.Ingest(ctx, snapshotID, findings, source)
	if err != nil {
		s.publishFailure(ctx, repoID, snapshotID, err)
		return created, err
	}

	s.publishScanEvents(ctx, repoID, snapshotID, findings, created, mode)
	s.logDiscoveryAudit(ctx, snapshotID, created, source)
	return created, nil
}

func (s *Scanner) CheckPush(ctx context.Context, cloneURL, branch, fromCommit, toCommit, authToken string) ([]SecretFinding, error) {
	if s == nil {
		return nil, errors.New("secret scanner is not configured")
	}
	return s.collectDiffFindings(ctx, ScanDiffOptions{
		CloneURL:   cloneURL,
		Branch:     branch,
		FromCommit: fromCommit,
		ToCommit:   toCommit,
		AuthToken:  authToken,
		TempDir:    s.tempDir,
	})
}

func (s *Scanner) collectRepoFindings(ctx context.Context, opts ScanRepoOptions) ([]SecretFinding, error) {
	if s == nil {
		return nil, errors.New("secret scanner is not configured")
	}
	findings := make([]SecretFinding, 0)
	seen := make(map[string]struct{})
	for _, provider := range s.providers {
		if !provider.Capabilities().FullScan {
			continue
		}
		providerFindings, err := provider.ScanRepo(ctx, opts)
		if err != nil {
			return nil, fmt.Errorf("provider %s full scan: %w", provider.Name(), err)
		}
		appendUniqueSecretFindings(&findings, seen, providerFindings)
	}
	return findings, nil
}

func (s *Scanner) collectDiffFindings(ctx context.Context, opts ScanDiffOptions) ([]SecretFinding, error) {
	if s == nil {
		return nil, errors.New("secret scanner is not configured")
	}
	findings := make([]SecretFinding, 0)
	seen := make(map[string]struct{})
	for _, provider := range s.providers {
		var providerFindings []SecretFinding
		var err error
		capabilities := provider.Capabilities()
		switch {
		case capabilities.IncrementalScan:
			providerFindings, err = provider.ScanDiff(ctx, opts)
		case capabilities.FullScan:
			providerFindings, err = provider.ScanRepo(ctx, ScanRepoOptions{
				RepoKey:       opts.RepoKey,
				CloneURL:      opts.CloneURL,
				Branch:        opts.Branch,
				DefaultBranch: opts.DefaultBranch,
				AuthToken:     opts.AuthToken,
				TempDir:       opts.TempDir,
				MirrorCache:   opts.MirrorCache,
				MirrorKey:     opts.MirrorKey,
			})
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("provider %s incremental scan: %w", provider.Name(), err)
		}
		appendUniqueSecretFindings(&findings, seen, providerFindings)
	}
	return findings, nil
}

func (s *Scanner) publishScanEvents(ctx context.Context, repoID, snapshotID uuid.UUID, findings []SecretFinding, created int, mode string) {
	if s == nil || s.bus == nil {
		return
	}
	for _, finding := range findings {
		s.bus.Publish(ctx, events.Event{
			Type: events.SecretDiscovered,
			Payload: map[string]any{
				"repo_id":     repoID,
				"snapshot_id": snapshotID,
				"tool":        finding.Tool,
				"rule_id":     finding.RuleID,
				"severity":    finding.Severity,
				"file_path":   finding.FilePath,
				"fingerprint": finding.Fingerprint,
				"secret_type": finding.SecretType,
			},
		})
	}
	s.bus.Publish(ctx, events.Event{
		Type: events.SecretScanCompleted,
		Payload: map[string]any{
			"repo_id":     repoID,
			"snapshot_id": snapshotID,
			"mode":        mode,
			"created":     created,
			"total":       len(findings),
		},
	})
}

func (s *Scanner) publishFailure(ctx context.Context, repoID, snapshotID uuid.UUID, err error) {
	if s == nil || s.bus == nil || err == nil {
		return
	}
	s.bus.Publish(ctx, events.Event{
		Type: events.SecretScanFailed,
		Payload: map[string]any{
			"repo_id":     repoID,
			"snapshot_id": snapshotID,
			"error":       err.Error(),
		},
	})
}

func (s *Scanner) logDiscoveryAudit(ctx context.Context, snapshotID uuid.UUID, created int, mode string) {
	if s == nil || s.store == nil {
		return
	}

	auditCtx, err := json.Marshal(map[string]any{
		"count":       created,
		"mode":        mode,
		"snapshot_id": snapshotID.String(),
	})
	if err != nil {
		s.log.Warn().Err(err).Str("snapshot_id", snapshotID.String()).Msg("marshal secret discovery audit context")
		return
	}

	if _, err := s.store.CreateAuditLog(ctx, dbgen.CreateAuditLogParams{
		ActorType:    audit.ActorSystem,
		ActorDisplay: "secret-scanner",
		Action:       audit.ActionSecretDiscovered,
		ResourceType: "snapshot",
		ResourceID:   snapshotID.String(),
		Context:      auditCtx,
	}); err != nil {
		s.log.Warn().Err(err).Str("snapshot_id", snapshotID.String()).Str("mode", mode).Msg("create secret discovery audit log")
	}
}

func appendUniqueSecretFindings(dst *[]SecretFinding, seen map[string]struct{}, findings []SecretFinding) {
	for _, finding := range findings {
		fingerprint := strings.TrimSpace(finding.Fingerprint)
		if fingerprint == "" {
			fingerprint = ComputeFingerprint(finding.FilePath, finding.StartLine, finding.SecretHash)
			finding.Fingerprint = fingerprint
		}
		key := fingerprint + "/" + strings.TrimSpace(finding.Tool)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		*dst = append(*dst, finding)
	}
}

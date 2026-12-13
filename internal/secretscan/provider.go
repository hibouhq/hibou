package secretscan

import (
	"context"

	"github.com/hibouhq/hibou/internal/gitmirror"
)

// SecretScanProvider is the interface secret scanning providers implement.
type SecretScanProvider interface {
	Name() string
	ScanRepo(ctx context.Context, opts ScanRepoOptions) ([]SecretFinding, error)
	ScanDiff(ctx context.Context, opts ScanDiffOptions) ([]SecretFinding, error)
	Capabilities() ProviderCapabilities
}

type ScanRepoOptions struct {
	RepoKey       string
	CloneURL      string
	Branch        string
	DefaultBranch string
	AuthToken     string
	TempDir       string
	// MirrorCache and MirrorKey opt into the shared per-pod bare mirror cache
	// (ADR-066) when the repository has a verified forge binding.
	MirrorCache *gitmirror.Cache
	MirrorKey   gitmirror.Key
	// LastKnownCommit is the branch head recorded when the scan was queued.
	// A branch-scoped scan whose branch has since been deleted scans this
	// commit instead; empty disables the fallback (ErrBranchNotFound).
	LastKnownCommit string
	// AllBranches scans every ref when true (baseline/enrolment scans);
	// single-branch and new-branch pushes stay scoped to opts.Branch (or delta
	// from merge-base with DefaultBranch).
	AllBranches bool
}

type ScanDiffOptions struct {
	RepoKey       string
	CloneURL      string
	Branch        string
	DefaultBranch string
	FromCommit    string
	ToCommit      string
	AuthToken     string
	TempDir       string
	MirrorCache   *gitmirror.Cache
	MirrorKey     gitmirror.Key
}

type ProviderCapabilities struct {
	FullScan        bool
	IncrementalScan bool
	Verification    bool
}

type SecretFinding struct {
	Tool        string         `json:"tool"`
	RuleID      string         `json:"rule_id"`
	Description string         `json:"description"`
	Severity    string         `json:"severity"`
	FilePath    string         `json:"file_path"`
	StartLine   int32          `json:"start_line"`
	EndLine     int32          `json:"end_line"`
	SecretType  string         `json:"secret_type"`
	SecretHash  string         `json:"secret_hash"`
	CommitSHA   string         `json:"commit_sha"`
	AuthorEmail string         `json:"author_email"`
	Verified    bool           `json:"verified"`
	Fingerprint string         `json:"fingerprint"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

package forge

import (
	"context"
	"errors"
	"path"
	"regexp"
	"strings"
)

var (
	commitSHAPattern      = regexp.MustCompile(`^[a-f0-9]{40}([a-f0-9]{24})?$`)
	maintenanceCommitSHA  = commitSHAPattern
	artifactDigestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	maintenanceRefName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)
)

// AtomicRemediationRequest describes a verified dependency remediation to commit
// and open as a pull/merge request against Target.
type AtomicRemediationRequest struct {
	BaseSHA           string
	Target            string
	Branch            string
	ArtifactSHA       string
	ExpectedCommitSHA string
	Files             map[string][]byte
	// Audit must persist the intent before each side effect, and its outcome.
	Audit func(string, any) error
	// RecordCommitSHA persists a newly created commit SHA before creating or
	// updating the remote branch so retries reconcile instead of recommitting.
	RecordCommitSHA func(context.Context, string) error
}

// AtomicRemediationPublisher atomically commits remediation files and opens a PR.
type AtomicRemediationPublisher interface {
	PublishRemediation(context.Context, string, string, AtomicRemediationRequest) (*PullRequest, error)
}

// RemediationPublicationCapability checks forge permissions for remediation PRs.
type RemediationPublicationCapability interface {
	CheckRemediationPublication(context.Context, string, string) error
}

// ErrMaintenanceTargetCollision reports that the maintenance branch already
// exists at a different commit and was left untouched.
var ErrMaintenanceTargetCollision = errors.New("maintenance target already exists; it was not changed")

// MaintenanceEvidence describes the remote state of a release tag and target branch.
type MaintenanceEvidence struct {
	SourceTag      string `json:"source_tag"`
	SourceSHA      string `json:"source_sha"`
	TagSHA         string `json:"tag_sha"`
	TagConfirmed   bool   `json:"tag_confirmed"`
	TargetBranch   string `json:"target_branch"`
	Exists         bool   `json:"exists"`
	HeadSHA        string `json:"head_sha,omitempty"`
	SourceAncestor bool   `json:"source_ancestor"`
}

// MaintenanceCreation parameterizes creating a maintenance branch at a verified tag.
type MaintenanceCreation struct {
	SourceTag         string
	SourceSHA         string
	TargetBranch      string
	ApprovedPatterns  []string
	ReconcileExisting bool
	Audit             func(string, any) error
}

// MaintenanceCreated reports the outcome of creating or reconciling a maintenance branch.
type MaintenanceCreated struct {
	TargetBranch string `json:"target_branch"`
	SourceTag    string `json:"source_tag"`
	SourceSHA    string `json:"source_sha"`
	Created      bool   `json:"created"`
	Reconciled   bool   `json:"reconciled"`
}

// MaintenanceProvider inspects and creates approved maintenance target branches.
type MaintenanceProvider interface {
	InspectMaintenanceTarget(context.Context, string, string, string, string, string) (*MaintenanceEvidence, error)
	CheckMaintenanceCreation(context.Context, string, string) error
	CreateApprovedMaintenanceTarget(context.Context, string, string, MaintenanceCreation) (*MaintenanceCreated, error)
}

// ValidateMaintenanceRef validates a Git branch or tag name for maintenance targets.
func ValidateMaintenanceRef(name string) error {
	if len(name) > 200 || !maintenanceRefName.MatchString(name) || name == "HEAD" || strings.HasPrefix(name, "refs/") ||
		strings.Contains(name, "..") || strings.Contains(name, "//") || strings.HasSuffix(name, "/") || strings.HasSuffix(name, ".") {
		return errors.New("unsupported maintenance branch or source tag name")
	}
	for _, segment := range strings.Split(name, "/") {
		if strings.HasPrefix(segment, ".") || strings.HasSuffix(segment, ".lock") {
			return errors.New("unsafe maintenance ref segment")
		}
	}
	return nil
}

// CheckMaintenanceBranch validates branch against the operator's maintenance
// allowlist (after verifying a non-empty allowlist, Hibou-managed maintenance
// branches under hibou/maintenance- are also permitted via CheckWriteBranch).
func CheckMaintenanceBranch(branch string, patterns []string) error {
	if err := ValidateMaintenanceRef(branch); err != nil {
		return err
	}
	if err := ValidateMaintenancePatterns(patterns); err != nil {
		return err
	}
	if strings.HasPrefix(branch, WriteBranchPrefix) {
		return CheckWriteBranch(branch)
	}
	for _, pattern := range patterns {
		matched, err := path.Match(pattern, branch)
		if err != nil {
			return errors.New("invalid operator maintenance-branch allowlist pattern")
		}
		if matched {
			return nil
		}
	}
	return errors.New("maintenance branch is outside the operator creation allowlist")
}

// ValidateMaintenancePatterns validates operator-configured maintenance branch globs.
func ValidateMaintenancePatterns(patterns []string) error {
	if len(patterns) == 0 {
		return errors.New("operator maintenance-branch creation allowlist is empty")
	}
	if len(patterns) > 50 {
		return errors.New("operator maintenance-branch allowlist exceeds 50 patterns")
	}
	for _, pattern := range patterns {
		if len(pattern) == 0 || len(pattern) > 200 || strings.ContainsAny(pattern, "\x00\r\n") {
			return errors.New("invalid operator maintenance-branch allowlist")
		}
		if _, err := path.Match(pattern, "release/example"); err != nil {
			return errors.New("invalid operator maintenance-branch allowlist pattern")
		}
	}
	return nil
}

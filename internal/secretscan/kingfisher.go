package secretscan

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/gitmirror"
)

const defaultRuleCacheDir = "/var/cache/kingfisher"

type KingfisherOptions struct {
	Jobs             int
	RuleCacheDir     string
	Validate         bool
	Turbo            bool
	AllowInternalIPs bool
	Endpoints        map[string]string
}

type ValidationResult struct {
	Valid    bool   `json:"valid"`
	Status   string `json:"status"`
	Outcome  string `json:"outcome"`
	Response string `json:"response,omitempty"`
}

type RevocationResult struct {
	Revoked bool   `json:"revoked"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

type BlastRadiusResult struct {
	Provider    string         `json:"provider,omitempty"`
	Identity    string         `json:"identity,omitempty"`
	Permissions []string       `json:"permissions,omitempty"`
	Risk        string         `json:"risk,omitempty"`
	Details     map[string]any `json:"details,omitempty"`
}

// KingfisherProvider runs MongoDB's Apache-2.0 static Kingfisher binary (ADR-063).
type KingfisherProvider struct {
	log  zerolog.Logger
	bin  string
	opts KingfisherOptions
}

func NewKingfisherProvider(log zerolog.Logger, opts KingfisherOptions) (*KingfisherProvider, error) {
	bin, err := exec.LookPath("kingfisher")
	if err != nil {
		return nil, fmt.Errorf("kingfisher binary not found: %w", err)
	}
	if opts.Jobs <= 0 {
		opts.Jobs = 4
	}
	if strings.TrimSpace(opts.RuleCacheDir) == "" {
		if env := strings.TrimSpace(os.Getenv("KF_RULE_CACHE_DIR")); env != "" {
			opts.RuleCacheDir = env
		} else if info, err := os.Stat(defaultRuleCacheDir); err == nil && info.IsDir() {
			opts.RuleCacheDir = defaultRuleCacheDir
		}
	}
	return &KingfisherProvider{
		log:  log.With().Str("component", "secretscan.kingfisher").Logger(),
		bin:  bin,
		opts: opts,
	}, nil
}

func (p *KingfisherProvider) Name() string {
	return "kingfisher"
}

func (p *KingfisherProvider) Capabilities() ProviderCapabilities {
	return ProviderCapabilities{FullScan: true, IncrementalScan: true, Verification: true}
}

func (p *KingfisherProvider) ScanRepo(ctx context.Context, opts ScanRepoOptions) ([]SecretFinding, error) {
	var prepare func(context.Context, string, string) error
	if !opts.AllBranches && strings.TrimSpace(opts.Branch) != "" {
		prepare = func(ctx context.Context, mirrorDir, home string) error {
			_, err := resolveBranchScanTarget(ctx, mirrorDir, home, opts)
			return err
		}
	}
	var out []SecretFinding
	err := withRepoMirror(ctx, opts.MirrorCache, opts.MirrorKey, opts.TempDir, opts.RepoKey, opts.CloneURL, opts.AuthToken, prepare,
		func(ctx context.Context, mirrorDir, home string) error {
			args := p.baseScanArgs(p.opts.Jobs)
			args = append(args, "--git-history", "full", "--no-binary")

			if !opts.AllBranches && strings.TrimSpace(opts.Branch) != "" {
				target, err := resolveBranchScanTarget(ctx, mirrorDir, home, opts)
				if err != nil {
					return err
				}
				args = append(args, "--branch", target.Rev)
				if target.Base != "" {
					args = append(args, "--since-commit", target.Base)
				}
			}

			var err error
			out, err = p.runScan(ctx, home, mirrorDir, args)
			return err
		})
	return out, err
}

func (p *KingfisherProvider) ScanDiff(ctx context.Context, opts ScanDiffOptions) ([]SecretFinding, error) {
	if err := validateCommitRange(opts.FromCommit, opts.ToCommit); err != nil {
		return nil, err
	}
	prepare := func(ctx context.Context, mirrorDir, home string) error {
		return prepareMirrorDiffCommits(ctx, mirrorDir, home, opts)
	}
	var out []SecretFinding
	err := withRepoMirror(ctx, opts.MirrorCache, opts.MirrorKey, opts.TempDir, opts.RepoKey, opts.CloneURL, opts.AuthToken, prepare,
		func(ctx context.Context, mirrorDir, home string) error {
			if err := prepareMirrorDiffCommits(ctx, mirrorDir, home, opts); err != nil {
				return err
			}

			args := p.baseScanArgs(p.opts.Jobs)
			args = append(args, "--git-history", "full", "--no-binary")
			if toCommit := strings.TrimSpace(opts.ToCommit); toCommit != "" {
				args = append(args, "--branch", toCommit)
			} else if strings.TrimSpace(opts.Branch) != "" {
				branch := strings.TrimPrefix(strings.TrimSpace(opts.Branch), "refs/heads/")
				if err := ensureMirrorBranchPresent(ctx, mirrorDir, home, branch); err != nil {
					if errors.Is(err, errMirrorBranchAbsent) {
						return fmt.Errorf("%w: %s (no target commit recorded)", ErrBranchNotFound, truncateText(branch, 200))
					}
					return err
				}
				args = append(args, "--branch", "refs/heads/"+branch)
			}
			if strings.TrimSpace(opts.FromCommit) != "" {
				args = append(args, "--since-commit", strings.TrimSpace(opts.FromCommit))
			}

			var err error
			out, err = p.runScan(ctx, home, mirrorDir, args)
			return err
		})
	return out, err
}

func (p *KingfisherProvider) ScanFilesystem(ctx context.Context, dir string) ([]SecretFinding, error) {
	jobs := min(p.opts.Jobs, 2)
	if jobs <= 0 {
		jobs = 2
	}
	args := p.baseScanArgs(jobs)
	args = append(args, "--git-history", "none", "--no-validate")
	cleanDir := filepath.Clean(dir)
	reportHome := filepath.Join(filepath.Dir(cleanDir), "kf-home")
	_ = os.MkdirAll(reportHome, 0o700)
	findings, err := p.runScan(ctx, reportHome, cleanDir, args)
	if err != nil {
		return nil, err
	}
	strip := cleanDir + string(os.PathSeparator)
	for i := range findings {
		findings[i].FilePath = filepath.ToSlash(strings.TrimPrefix(findings[i].FilePath, strip))
	}
	return findings, nil
}

func (p *KingfisherProvider) baseScanArgs(jobs int) []string {
	args := []string{
		"scan",
		"--format", "json",
		"--no-update-check",
		"-j", strconv.Itoa(jobs),
	}
	if !p.opts.Validate {
		args = append(args, "--no-validate")
	}
	if p.opts.Turbo {
		args = append(args, "--turbo")
	}
	if dir := strings.TrimSpace(p.opts.RuleCacheDir); dir != "" {
		args = append(args, "--rule-cache-dir", dir)
	}
	if p.opts.AllowInternalIPs {
		args = append(args, "--allow-internal-ips")
	}
	for prov, u := range p.opts.Endpoints {
		if prov != "" && u != "" {
			args = append(args, "--endpoint", prov+"="+u)
		}
	}
	return args
}

func (p *KingfisherProvider) runScan(ctx context.Context, home, target string, baseArgs []string) ([]SecretFinding, error) {
	reportDir, err := os.MkdirTemp(filepath.Dir(filepath.Clean(target)), "hibou-kf-report-*")
	if err != nil {
		// Fall back to home if target parent is read-only.
		reportDir, err = os.MkdirTemp(home, "hibou-kf-report-*")
		if err != nil {
			return nil, fmt.Errorf("create kingfisher report dir: %w", err)
		}
	}
	defer func() { _ = os.RemoveAll(reportDir) }()

	outPath := filepath.Join(reportDir, "kingfisher-report.json")
	args := append(append([]string(nil), baseArgs...), "--output", outPath, target)

	var extraEnv []string
	if p.opts.RuleCacheDir != "" {
		extraEnv = append(extraEnv, "KF_RULE_CACHE_DIR="+p.opts.RuleCacheDir)
	}

	cmd := exec.CommandContext(ctx, p.bin, args...) // #nosec G204 -- bin resolved via LookPath
	cmd.Env = scannerEnv(home, extraEnv...)
	configureProcessGroup(cmd)

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		// Kingfisher exits 0 (clean), 200 (findings), 205 (validated active findings).
		if !errors.As(err, &exitErr) || (exitErr.ExitCode() != 200 && exitErr.ExitCode() != 205) {
			return nil, fmt.Errorf("run kingfisher %s: %w: %s", baseArgs[0], err, scrubSecrets(stderr.String()))
		}
	}

	content, err := os.ReadFile(outPath) // #nosec G304 -- file we just asked kingfisher to write inside reportDir
	if err != nil {
		return nil, fmt.Errorf("read kingfisher report: %w", err)
	}
	return ParseKingfisherReport(content, "")
}

var ErrSecretNotFoundInBlob = errors.New("matching secret not found in commit blob")

type ExtractSecretOptions struct {
	TempDir     string
	RepoKey     string
	CloneURL    string
	AuthToken   string
	MirrorCache *gitmirror.Cache
	MirrorKey   gitmirror.Key
	CommitSHA   string
	FilePath    string
	RuleID      string
	SecretHash  string
}

// ExtractSecretAtCommit ephemerally reads the file blob at CommitSHA from a
// bare mirror, runs a single-file Kingfisher scan in a 0700 temp dir, and
// returns the raw secret only if its keyed HashSecret matches SecretHash.
func (p *KingfisherProvider) ExtractSecretAtCommit(ctx context.Context, opts ExtractSecretOptions) (string, error) {
	if strings.TrimSpace(opts.CommitSHA) == "" || strings.TrimSpace(opts.FilePath) == "" || strings.TrimSpace(opts.SecretHash) == "" {
		return "", errors.New("commit_sha, file_path, and secret_hash are required for ephemeral secret extraction")
	}
	commitSHA := strings.TrimSpace(opts.CommitSHA)
	var prepare func(context.Context, string, string) error
	if validCommitSHA(commitSHA) && strings.TrimSpace(opts.CloneURL) != "" {
		prepare = func(ctx context.Context, mirrorDir, home string) error {
			return fetchMirrorCommit(ctx, mirrorDir, home, opts.CloneURL, opts.AuthToken, commitSHA)
		}
	}
	var blob []byte
	err := withRepoMirror(ctx, opts.MirrorCache, opts.MirrorKey, opts.TempDir, opts.RepoKey, opts.CloneURL, opts.AuthToken, prepare,
		func(ctx context.Context, mirrorDir, home string) error {
			var err error
			blob, err = ExtractBlobAtCommit(ctx, mirrorDir, home, commitSHA, opts.FilePath)
			return err
		})
	if err != nil {
		return "", err
	}

	tmpDir, err := os.MkdirTemp("", "hibou-kf-extract-*")
	if err != nil {
		return "", fmt.Errorf("create temp extract dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	baseName := filepath.Base(filepath.ToSlash(strings.TrimSpace(opts.FilePath)))
	if baseName == "" || baseName == "." || baseName == "/" {
		baseName = "blob"
	}
	blobPath := filepath.Join(tmpDir, baseName)
	if err := os.WriteFile(blobPath, blob, 0o600); err != nil {
		return "", fmt.Errorf("write temp blob: %w", err)
	}

	ruleID := strings.TrimSpace(opts.RuleID)
	if ruleID != "" && !strings.EqualFold(ruleID, "unknown") {
		if secret, ok := p.findMatchingSnippetInFile(ctx, tmpDir, blobPath, ruleID, opts.SecretHash); ok {
			return secret, nil
		}
	}
	if secret, ok := p.findMatchingSnippetInFile(ctx, tmpDir, blobPath, "", opts.SecretHash); ok {
		return secret, nil
	}
	return "", ErrSecretNotFoundInBlob
}

func (p *KingfisherProvider) findMatchingSnippetInFile(ctx context.Context, workDir, blobPath, ruleID, expectedHash string) (string, bool) {
	outPath := filepath.Join(workDir, "report.json")
	_ = os.Remove(outPath)

	args := []string{
		"scan",
		"--format", "json",
		"--no-update-check",
		"--git-history", "none",
		"--no-validate",
		"-j", "1",
		"--output", outPath,
	}
	if dir := strings.TrimSpace(p.opts.RuleCacheDir); dir != "" {
		args = append(args, "--rule-cache-dir", dir)
	}
	if ruleID != "" {
		args = append(args, "--rule", ruleID)
	}
	args = append(args, blobPath)

	var extraEnv []string
	if p.opts.RuleCacheDir != "" {
		extraEnv = append(extraEnv, "KF_RULE_CACHE_DIR="+p.opts.RuleCacheDir)
	}
	cmd := exec.CommandContext(ctx, p.bin, args...) // #nosec G204 -- bin resolved via LookPath
	cmd.Env = scannerEnv(workDir, extraEnv...)
	configureProcessGroup(cmd)

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || (exitErr.ExitCode() != 200 && exitErr.ExitCode() != 205) {
			return "", false
		}
	}

	content, err := os.ReadFile(outPath) // #nosec G304 -- report file inside 0700 workDir
	if err != nil {
		return "", false
	}
	var report kingfisherReport
	if json.Unmarshal(bytes.TrimSpace(content), &report) != nil {
		return "", false
	}
	expected := []byte(strings.TrimSpace(expectedHash))
	for _, entry := range report.Findings {
		snippet := strings.TrimSpace(entry.Finding.Snippet)
		if snippet == "" {
			continue
		}
		if hmac.Equal([]byte(HashSecret(snippet)), expected) {
			return snippet, true
		}
	}
	return "", false
}

// ValidateSecret executes `kingfisher validate --rule <ruleID> --format json -`
// passing the raw secret on stdin only (never in argv).
func (p *KingfisherProvider) ValidateSecret(ctx context.Context, ruleID, secret string) (*ValidationResult, error) {
	if strings.TrimSpace(ruleID) == "" || strings.TrimSpace(secret) == "" {
		return nil, errors.New("ruleID and secret are required")
	}
	args := p.lifecycleArgs("validate", ruleID)
	out, _, err := p.runLifecycleCommand(ctx, args, secret)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Valid    bool   `json:"valid"`
		Status   string `json:"status"`
		Outcome  string `json:"outcome"`
		Response string `json:"response"`
	}
	if json.Unmarshal(out, &payload) != nil {
		return &ValidationResult{Status: strings.TrimSpace(scrubSecrets(string(out), secret))}, nil
	}
	return &ValidationResult{
		Valid:    payload.Valid || strings.EqualFold(payload.Outcome, "active") || strings.EqualFold(payload.Status, "valid"),
		Status:   scrubSecrets(payload.Status, secret),
		Outcome:  payload.Outcome,
		Response: scrubSecrets(payload.Response, secret),
	}, nil
}

// RevokeSecret executes `kingfisher revoke --rule <ruleID> --format json -`
// passing the raw secret on stdin only (never automatic during scan).
func (p *KingfisherProvider) RevokeSecret(ctx context.Context, ruleID, secret string) (*RevocationResult, error) {
	if strings.TrimSpace(ruleID) == "" || strings.TrimSpace(secret) == "" {
		return nil, errors.New("ruleID and secret are required")
	}
	args := p.lifecycleArgs("revoke", ruleID)
	out, _, err := p.runLifecycleCommand(ctx, args, secret)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Revoked bool   `json:"revoked"`
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if json.Unmarshal(out, &payload) != nil {
		return &RevocationResult{Status: strings.TrimSpace(scrubSecrets(string(out), secret))}, nil
	}
	return &RevocationResult{
		Revoked: payload.Revoked || strings.EqualFold(payload.Status, "revoked"),
		Status:  scrubSecrets(payload.Status, secret),
		Message: scrubSecrets(payload.Message, secret),
	}, nil
}

// BlastRadius executes `kingfisher blast-radius --rule <ruleID> --format json -`
// passing the raw secret on stdin only.
func (p *KingfisherProvider) BlastRadius(ctx context.Context, ruleID, secret string) (*BlastRadiusResult, error) {
	if strings.TrimSpace(ruleID) == "" || strings.TrimSpace(secret) == "" {
		return nil, errors.New("ruleID and secret are required")
	}
	args := p.lifecycleArgs("blast-radius", ruleID)
	out, _, err := p.runLifecycleCommand(ctx, args, secret)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if json.Unmarshal(out, &raw) != nil {
		return &BlastRadiusResult{Details: map[string]any{"raw": scrubSecrets(string(out), secret)}}, nil
	}
	delete(raw, "secret")
	delete(raw, "snippet")
	res := &BlastRadiusResult{Details: raw}
	if v, ok := raw["provider"].(string); ok {
		res.Provider = v
	}
	if v, ok := raw["identity"].(string); ok {
		res.Identity = v
	}
	if v, ok := raw["risk"].(string); ok {
		res.Risk = v
	}
	if arr, ok := raw["permissions"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok {
				res.Permissions = append(res.Permissions, s)
			}
		}
	}
	return res, nil
}

func (p *KingfisherProvider) lifecycleArgs(subcmd, ruleID string) []string {
	args := []string{subcmd, "--rule", ruleID, "--format", "json", "--no-update-check"}
	if p.opts.AllowInternalIPs {
		args = append(args, "--allow-internal-ips")
	}
	for prov, u := range p.opts.Endpoints {
		if prov != "" && u != "" {
			args = append(args, "--endpoint", prov+"="+u)
		}
	}
	args = append(args, "-")
	return args
}

func (p *KingfisherProvider) runLifecycleCommand(ctx context.Context, args []string, secret string) ([]byte, int, error) {
	home, err := os.MkdirTemp("", "hibou-kf-lifecycle-*")
	if err != nil {
		return nil, 0, fmt.Errorf("create temp home: %w", err)
	}
	defer func() { _ = os.RemoveAll(home) }()

	cmd := exec.CommandContext(ctx, p.bin, args...) // #nosec G204 -- bin resolved via LookPath
	cmd.Env = scannerEnv(home)
	cmd.Stdin = strings.NewReader(secret)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			return nil, 0, fmt.Errorf("kingfisher %s: %w: %s", args[0], err, scrubSecrets(stderr.String(), secret))
		}
	}
	if code != 0 && len(bytes.TrimSpace(stdout.Bytes())) == 0 {
		return nil, code, fmt.Errorf("kingfisher %s exited %d: %s", args[0], code, scrubSecrets(stderr.String(), secret))
	}
	return stdout.Bytes(), code, nil
}

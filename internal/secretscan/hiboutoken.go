package secretscan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/apitoken"
)

// HibouTokenProvider detects Hibou's own API tokens. The hibou_pat_ prefix and
// checksum were designed for exactly this (ADR-020): a leaked Hibou token in a
// scanned repo must be Hibou's easiest catch. The checksum makes detection
// exact — a match that validates IS a structurally real token, reported
// Verified with zero false positives; external scanners cannot know the
// checksum algorithm.
type HibouTokenProvider struct {
	log zerolog.Logger
}

var hibouTokenPattern = regexp.MustCompile(regexp.QuoteMeta(apitoken.Prefix) + `[0-9A-Za-z]{36}`)

// Filesystem-scan bounds: the provider runs on materialized patch files and on
// clones; skipping big/binary blobs keeps it O(source code).
const hibouTokenMaxFileSize = 4 << 20

const hibouCommitHeaderPrefix = "HIBOU_COMMIT:"

func NewHibouTokenProvider(log zerolog.Logger) *HibouTokenProvider {
	return &HibouTokenProvider{log: log.With().Str("component", "secretscan.hiboutoken").Logger()}
}

func (p *HibouTokenProvider) Name() string { return "hibou-token" }

func (p *HibouTokenProvider) Capabilities() ProviderCapabilities {
	return ProviderCapabilities{FullScan: true, IncrementalScan: true, Verification: true}
}

func (p *HibouTokenProvider) ScanRepo(ctx context.Context, opts ScanRepoOptions) ([]SecretFinding, error) {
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
			revRange := "--all"
			if !opts.AllBranches && strings.TrimSpace(opts.Branch) != "" {
				target, err := resolveBranchScanTarget(ctx, mirrorDir, home, opts)
				if err != nil {
					return err
				}
				revRange = target.Rev
				if target.Base != "" {
					revRange = target.Base + ".." + target.Rev
				}
			}
			var err error
			out, err = p.scanMirrorRevRange(ctx, mirrorDir, home, revRange, opts.AuthToken)
			return err
		})
	return out, err
}

func (p *HibouTokenProvider) ScanDiff(ctx context.Context, opts ScanDiffOptions) ([]SecretFinding, error) {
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

			target := strings.TrimSpace(opts.ToCommit)
			if target == "" && strings.TrimSpace(opts.Branch) != "" {
				branch := strings.TrimPrefix(strings.TrimSpace(opts.Branch), "refs/heads/")
				if err := ensureMirrorBranchPresent(ctx, mirrorDir, home, branch); err != nil {
					if errors.Is(err, errMirrorBranchAbsent) {
						return fmt.Errorf("%w: %s (no target commit recorded)", ErrBranchNotFound, truncateText(branch, 200))
					}
					return err
				}
				target = "refs/heads/" + branch
			}
			if target == "" {
				target = "HEAD"
			}
			revRange := target
			if from := strings.TrimSpace(opts.FromCommit); from != "" {
				revRange = from + ".." + target
			}
			var err error
			out, err = p.scanMirrorRevRange(ctx, mirrorDir, home, revRange, opts.AuthToken)
			return err
		})
	return out, err
}

func (p *HibouTokenProvider) scanMirrorRevRange(ctx context.Context, mirrorDir, home, revRange, authToken string) ([]SecretFinding, error) {
	if revRange == "--all" {
		refs, err := gitCommand(ctx, home, nil, "-C", mirrorDir, "for-each-ref", "--count=1", "refs/heads", "refs/tags").Output()
		if err != nil || len(bytes.TrimSpace(refs)) == 0 {
			return nil, nil
		}
	}

	args := []string{
		"-C", mirrorDir,
		"log",
		"-S", apitoken.Prefix,
		"-p",
		"--no-color",
		"--unified=0",
		"--format=" + hibouCommitHeaderPrefix + "%H:%ae",
		revRange,
	}
	cmd := gitCommand(ctx, home, nil, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("open git log pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start git log: %w", err)
	}

	findings, scanErr := p.parseGitLogDiff(stdout)
	waitErr := cmd.Wait()
	if scanErr != nil {
		return nil, fmt.Errorf("scan git log for hibou tokens: %w", scanErr)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("git log for hibou tokens: %w: %s", waitErr, scrubSecrets(stderr.String(), authToken))
	}
	return findings, nil
}

func (p *HibouTokenProvider) parseGitLogDiff(r interface{ Read([]byte) (int, error) }) ([]SecretFinding, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)

	var (
		findings    []SecretFinding
		commitSHA   string
		authorEmail string
		filePath    string
		lineNum     int32
		inHunk      bool
	)

	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, hibouCommitHeaderPrefix):
			rest := strings.TrimPrefix(line, hibouCommitHeaderPrefix)
			commitSHA, authorEmail, _ = strings.Cut(rest, ":")
			commitSHA = strings.TrimSpace(commitSHA)
			authorEmail = strings.TrimSpace(authorEmail)
			filePath = ""
			lineNum = 0
			inHunk = false
		case strings.HasPrefix(line, "diff --git "):
			filePath = ""
			lineNum = 0
			inHunk = false
		case strings.HasPrefix(line, "+++ "):
			p := strings.TrimPrefix(line, "+++ ")
			if p == "/dev/null" {
				filePath = ""
			} else {
				filePath = filepath.ToSlash(strings.TrimPrefix(p, "b/"))
			}
			inHunk = false
		case strings.HasPrefix(line, "@@ "):
			if start, ok := parseUnifiedHunkNewStart(line); ok {
				lineNum = start - 1
				inHunk = true
			} else {
				inHunk = false
			}
		case inHunk && filePath != "" && strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			lineNum++
			findings = append(findings, p.matchLine(filePath, lineNum, commitSHA, authorEmail, line[1:])...)
		case inHunk && !strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "\\"):
			lineNum++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return findings, nil
}

func parseUnifiedHunkNewStart(header string) (int32, bool) {
	idx := strings.Index(header, "+")
	if idx < 0 {
		return 0, false
	}
	rest := header[idx+1:]
	end := strings.IndexAny(rest, ", ")
	if end >= 0 {
		rest = rest[:end]
	}
	n, err := strconv.ParseInt(rest, 10, 32)
	if err != nil || n < 0 {
		return 0, false
	}
	return int32(n), true
}

func (p *HibouTokenProvider) ScanFilesystem(ctx context.Context, dir string) ([]SecretFinding, error) {
	findings := make([]SecretFinding, 0)

	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if entry.IsDir() {
			return nil
		}
		if info, err := entry.Info(); err != nil || info.Size() > hibouTokenMaxFileSize {
			return nil //nolint:nilerr // unreadable or oversized files are skipped, not fatal
		}

		fileFindings, scanErr := p.scanFile(path)
		if scanErr != nil {
			p.log.Debug().Err(scanErr).Str("path", path).Msg("skip unreadable file")
			return nil
		}
		findings = append(findings, fileFindings...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return findings, nil
}

func (p *HibouTokenProvider) scanFile(path string) ([]SecretFinding, error) {
	file, err := os.Open(path) // #nosec G304 -- caller owns dir passed to WalkDir
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	var findings []SecretFinding
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	lineNumber := int32(0)
	for scanner.Scan() {
		lineNumber++
		findings = append(findings, p.matchLine(path, lineNumber, "", "", scanner.Text())...)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return findings, nil
}

func (p *HibouTokenProvider) matchLine(filePath string, lineNumber int32, commitSHA, authorEmail, line string) []SecretFinding {
	matches := hibouTokenPattern.FindAllString(line, -1)
	if len(matches) == 0 {
		return nil
	}
	findings := make([]SecretFinding, 0, len(matches))
	for _, match := range matches {
		verified := apitoken.HasValidChecksum(match)
		secretHash := HashSecret(match)
		finding := SecretFinding{
			Tool:        p.Name(),
			RuleID:      "hibou-pat",
			Description: "Hibou API token",
			Severity:    "critical",
			FilePath:    filePath,
			StartLine:   lineNumber,
			EndLine:     lineNumber,
			SecretType:  "hibou_pat",
			SecretHash:  secretHash,
			CommitSHA:   commitSHA,
			AuthorEmail: authorEmail,
			Verified:    verified,
		}
		finding.Fingerprint = ComputeFingerprint(finding.FilePath, finding.StartLine, finding.SecretHash)
		findings = append(findings, finding)
	}
	return findings
}

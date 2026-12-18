package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hibouhq/hibou/internal/changes"
	"github.com/hibouhq/hibou/internal/executil"
)

var (
	diffUncommitted bool
	diffStaged      bool
	diffBranch      string
	diffBranchSet   bool
	diffPaths       []string
	diffAllFiles    bool
	diffOffline     bool
	diffFormat      string
	diffFailOn      string
	diffFouinePath  string
)

var diffCmd = &cobra.Command{
	Use:   "diff [DIR]",
	Short: "Show security findings added or fixed in uncommitted, staged, or branch changes",
	Long: `Computes a fast local delta across uncommitted, staged, or branch changes
using the same single-scanner engine as the IDE Pre-Commit view (ADR-069).

In Connected Mode (when configured and not --offline), merges server triage
state and repository context; otherwise runs 100% offline with Fouine.

Examples:
  hibou diff
  hibou diff --staged --fail-on secret
  hibou diff --branch main --format markdown
  hibou diff --format json`,
	Args:          cobra.MaximumNArgs(1),
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		diffBranchSet = cmd.Flags().Changed("branch")
		return runDiff(args)
	},
}

func init() {
	diffCmd.Flags().BoolVar(&diffUncommitted, "uncommitted", false, "Compare working tree + local edits against HEAD (default)")
	diffCmd.Flags().BoolVar(&diffStaged, "staged", false, "Compare strictly git index blobs against HEAD")
	diffCmd.Flags().StringVar(&diffBranch, "branch", "", "Compare working tree against merge-base with <BASE> (defaults to repo default branch)")
	if f := diffCmd.Flags().Lookup("branch"); f != nil {
		f.NoOptDefVal = ""
	}
	diffCmd.Flags().StringArrayVar(&diffPaths, "path", nil, "Restrict diff to matching paths or globs")
	diffCmd.Flags().BoolVar(&diffAllFiles, "all-files", false, "Lift the 200-file interactive cap for large refactors")
	diffCmd.Flags().BoolVar(&diffOffline, "offline", false, "Run strictly offline without querying the Hibou server")
	diffCmd.Flags().StringVar(&diffFormat, "format", "text", "Output format: text, json, markdown")
	diffCmd.Flags().StringVar(&diffFailOn, "fail-on", "", "Exit 1 when any added finding matches: secret, critical, high, any")
	diffCmd.Flags().StringVar(&diffFouinePath, "fouine-path", "", "Path to the fouine binary (default: HIBOU_FOUINE_PATH, cache, or PATH)")
}

func runDiff(args []string) error {
	dir := "."
	if len(args) == 1 {
		dir = args[0]
	}
	if diffUncommitted && diffStaged || diffUncommitted && diffBranchSet || diffStaged && diffBranchSet {
		return exitError{2, errors.New("specify at most one of --uncommitted, --staged, --branch")}
	}
	if diffBranchSet && strings.HasPrefix(strings.TrimSpace(diffBranch), "-") {
		return exitError{2, fmt.Errorf("invalid --branch reference %q", diffBranch)}
	}

	fouineBin, err := resolveCLIFouineBinary()
	if err != nil {
		return exitError{2, err}
	}

	cliArgs := []string{"diff", "--format", "json"}
	switch {
	case diffStaged:
		cliArgs = append(cliArgs, "--staged")
	case diffBranchSet:
		if strings.TrimSpace(diffBranch) != "" {
			cliArgs = append(cliArgs, "--branch", strings.TrimSpace(diffBranch))
		} else {
			cliArgs = append(cliArgs, "--branch")
		}
	default:
		cliArgs = append(cliArgs, "--uncommitted")
	}
	for _, p := range diffPaths {
		if strings.TrimSpace(p) != "" {
			cliArgs = append(cliArgs, "--path", p)
		}
	}
	if diffAllFiles {
		cliArgs = append(cliArgs, "--all-files")
	}
	cliArgs = append(cliArgs, "--", dir)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	stdout, stderr := executil.NewBuffer(32<<20), executil.NewBuffer(64<<10)
	// #nosec G204 H-GO-002 -- verified absolute regular fouine executable; structured argv without shell
	c := exec.CommandContext(ctx, fouineBin, cliArgs...)
	c.Stdout = stdout
	c.Stderr = stderr
	runErr := c.Run()
	if err := stdout.Err(); err != nil {
		return exitError{2, fmt.Errorf("fouine diff output exceeded limit: %w", err)}
	}

	var res changes.ChangesResult
	outBytes := stdout.Bytes()
	if len(outBytes) > 0 {
		if uErr := json.Unmarshal(outBytes, &res); uErr != nil && runErr != nil {
			return exitError{2, fmt.Errorf("fouine diff failed: %w: %s", runErr, strings.TrimSpace(string(stderr.Bytes())))}
		}
	} else if runErr != nil {
		return exitError{2, fmt.Errorf("fouine diff failed: %w: %s", runErr, strings.TrimSpace(string(stderr.Bytes())))}
	}

	if res.Error != "" {
		return exitError{2, errors.New(res.Error)}
	}

	// Best-effort Connected Mode enrichment when not --offline (never fails offline workflows).
	if !diffOffline {
		enrichCLIDiffFromServer(dir, &res)
	} else {
		changes.SortFindings(res.Added)
		changes.SortFindings(res.Fixed)
		changes.SortFindings(res.Unverified)
		changes.RecomputeDomains(&res)
	}

	switch strings.ToLower(strings.TrimSpace(diffFormat)) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return exitError{2, err}
		}
	case "markdown", "md":
		fmt.Print(changes.FormatMarkdown(res))
	case "text", "":
		fmt.Print(changes.FormatText(res))
	default:
		return exitError{2, fmt.Errorf("unknown --format %q (expected text, json, or markdown)", diffFormat)}
	}

	if changes.MatchesFailOn(res, diffFailOn) {
		return exitError{1, fmt.Errorf("new findings matched --fail-on=%s", diffFailOn)}
	}
	return nil
}

func enrichCLIDiffFromServer(dir string, res *changes.ChangesResult) {
	client, err := depsClient()
	if err != nil {
		return
	}
	org, err := depsOrgSlug()
	if err != nil {
		return
	}
	repo := strings.TrimSpace(depsRepo)
	if repo == "" {
		repo = gitRemoteRepoSlug(dir)
	}
	if repo == "" {
		return
	}
	provider, orgSlug, ok := strings.Cut(org, "/")
	if !ok || provider == "" || orgSlug == "" {
		return
	}
	repoPath := fmt.Sprintf("/orgs/%s/%s/repos/%s", url.PathEscape(provider), url.PathEscape(orgSlug), url.PathEscape(repo))
	type apiServerFinding struct {
		Fingerprint            string `json:"fingerprint"`
		Title                  string `json:"title"`
		Description            string `json:"description"`
		Severity               string `json:"severity"`
		Status                 string `json:"status"`
		Type                   string `json:"type"`
		PrimaryIdentifierKind  string `json:"primary_identifier_kind"`
		PrimaryIdentifierValue string `json:"primary_identifier_value"`
		ScannerName            string `json:"scanner_name"`
		FilePath               string `json:"file_path"`
		StartLine              int    `json:"start_line"`
		EndLine                int    `json:"end_line"`
		Acceptance             any    `json:"acceptance"`
	}
	q := url.Values{}
	q.Set("status", "detected,suppressed")
	q.Set("per_page", "200")
	q.Set("q", "-type:dependency,container,malware")

	var findings []apiServerFinding
	for page := 1; page <= 10; page++ {
		q.Set("page", strconv.Itoa(page))
		var batch []apiServerFinding
		if err := client.Get(repoPath+"/findings?"+q.Encode(), &batch); err != nil {
			if page == 1 {
				return
			}
			break
		}
		findings = append(findings, batch...)
		if len(batch) < 200 {
			break
		}
	}
	changedPaths := map[string]bool{}
	for _, f := range res.Added {
		if f.Path != "" {
			changedPaths[f.Path] = true
		}
	}
	for _, f := range res.Fixed {
		if f.Path != "" {
			changedPaths[f.Path] = true
		}
	}
	srv := make([]changes.ServerFinding, 0, len(findings))
	for _, f := range findings {
		title := f.Title
		if title == "" {
			title = f.Description
		}
		ruleID := ""
		if f.PrimaryIdentifierKind == "rule" {
			ruleID = f.PrimaryIdentifierValue
		}
		srv = append(srv, changes.ServerFinding{
			Fingerprint: f.Fingerprint,
			Title:       title,
			Severity:    f.Severity,
			Status:      f.Status,
			Accepted:    f.Acceptance != nil,
			Type:        f.Type,
			RuleID:      ruleID,
			Scanner:     f.ScannerName,
			Path:        f.FilePath,
			Range:       changes.LspRange{Start: changes.LspPosition{Line: max(f.StartLine-1, 0)}},
		})
	}
	changes.EnrichWithServerFindings(res, changes.ServerEnrichOptions{
		Root:           res.Root,
		ServerFindings: srv,
		ChangedPaths:   changedPaths,
	})
}

func resolveCLIFouineBinary() (string, error) {
	for _, cand := range []string{strings.TrimSpace(diffFouinePath), strings.TrimSpace(os.Getenv("HIBOU_FOUINE_PATH"))} {
		if cand != "" {
			abs, err := filepath.Abs(filepath.Clean(cand))
			if err != nil {
				return "", fmt.Errorf("invalid fouine binary path %q: %w", cand, err)
			}
			if info, err := os.Stat(abs); err == nil && info.Mode().IsRegular() {
				return abs, nil
			}
			return "", fmt.Errorf("configured fouine binary %q does not exist", cand)
		}
	}
	binName := "fouine"
	if runtime.GOOS == "windows" {
		binName = "fouine.exe"
	}
	if cacheBase, err := os.UserCacheDir(); err == nil && cacheBase != "" {
		root := filepath.Join(cacheBase, "hibou", "bin", "fouine")
		if entries, err := os.ReadDir(root); err == nil {
			var paths []string
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				p := filepath.Join(root, e.Name(), binName)
				if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
					paths = append(paths, p)
				}
			}
			if len(paths) > 0 {
				sort.Sort(sort.Reverse(sort.StringSlice(paths)))
				return paths[0], nil
			}
		}
	}
	if p, err := exec.LookPath("fouine"); err == nil && p != "" {
		if !filepath.IsAbs(p) {
			return "", errors.New("refusing relative fouine path from PATH")
		}
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", errors.New("fouine binary not found; install fouine or pass --fouine-path / HIBOU_FOUINE_PATH")
}

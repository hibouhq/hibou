package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/spf13/cobra"

	"github.com/hibouhq/hibou/internal/depinventory"
	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/notices"
	"github.com/hibouhq/hibou/internal/publicsnapshot"
	"github.com/hibouhq/hibou/internal/repoconfig"
	"github.com/hibouhq/hibou/internal/shipped"
)

// ---- hibou deps notices (ADR-051 §6, ADR-067 §3) ----

var (
	noticesSnapshot                 string
	noticesTrustKey                 string
	noticesWrite                    string
	noticesCheck                    string
	noticesFormat                   string
	noticesDraft                    bool
	noticesProduct                  string
	noticesDistribution             string
	noticesForce                    bool
	noticesAllowContaminatedPreview bool
	noticesConfigPath               string
	noticesGoModCache               string
	noticesGoRoot                   string
	noticesMavenRepo                string
	noticesCargoHome                string
	noticesSitePackages             []string
	noticesExclude                  []string
)

var depsNoticesCmd = &cobra.Command{
	Use:   "notices [TARGET...]",
	Short: "Generate or check the third-party notices of what ships; local, nothing is stored or sent",
	Long: `Builds the third-party notices document (ADR-051) for the shipped
components of the targets, from the licence files the packages themselves
ship in the local package caches: the Go module cache, node_modules, the
Maven local repository, Python site-packages and the Cargo registry. Run it
after the build has installed dependencies and before packaging.

Which components: the same local inventory as "hibou deps scan" (a
directory, lockfiles, an archive), or the SBOM files you pass as targets
when your build produces its own. Components that do not ship are left out:
the not-shipped lists of .hibou.yaml, and dev or test scopes unless
notices.dev_scopes is "keep".

Missing evidence blocks output and exits with code 1. Use --draft to
review an incomplete document. --check also fails on file drift.

No network call is made and nothing is uploaded.

Examples:
  hibou deps notices --write THIRD_PARTY_NOTICES.md
  hibou deps notices --check THIRD_PARTY_NOTICES.md
  hibou deps notices build/app.cdx.json web.cdx.json --write THIRD_PARTY_NOTICES.md
  hibou deps notices --format text --write dist/THIRD_PARTY_NOTICES.txt
  hibou deps notices --draft --write NOTICES.preview.md`,
	Args: cobra.ArbitraryArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		for _, flag := range []string{"write", "check"} {
			if cmd.Flags().Changed(flag) {
				value, err := cmd.Flags().GetString(flag)
				if err != nil || strings.TrimSpace(value) == "" {
					return exitError{2, fmt.Errorf("--%s needs a file name", flag)}
				}
			}
		}
		return runDepsNotices(cmd.Context(), args)
	},
}

func init() {
	depsNoticesCmd.Flags().StringVar(&noticesWrite, "write", "", "Write the notices to this file")
	depsNoticesCmd.Flags().StringVar(&noticesCheck, "check", "", "Exit 1, with the diff, if this file differs from the generated notices")
	depsNoticesCmd.Flags().StringVar(&noticesFormat, "format", "", "Output: markdown, text (default: from the file extension, else markdown)")
	depsNoticesCmd.Flags().BoolVar(&noticesDraft, "draft", false, "Allow a labeled draft when shipped components have gaps")
	depsNoticesCmd.Flags().StringVar(&noticesProduct, "product", "", "Product stream ID from products[] in .hibou.yaml")
	depsNoticesCmd.Flags().StringVar(&noticesDistribution, "distribution", "", "Distribution profile override (proprietary-distributed, proprietary-network, internal, oss-permissive, oss-copyleft)")
	depsNoticesCmd.Flags().BoolVar(&noticesForce, "force", false, "Generate notices even when distribution is internal")
	depsNoticesCmd.Flags().BoolVar(&noticesAllowContaminatedPreview, "allow-contaminated-preview", false, "Print a DO NOT DISTRIBUTE preview even when dependencies contaminate the profile")
	depsNoticesCmd.Flags().StringVar(&noticesConfigPath, "config", "", "Path of .hibou.yaml (default: the directory target, or current directory)")
	depsNoticesCmd.Flags().StringVar(&noticesGoModCache, "gomodcache", "", "Go module cache (default GOMODCACHE, else GOPATH/pkg/mod)")
	depsNoticesCmd.Flags().StringVar(&noticesGoRoot, "goroot", "", "Matching Go installation for runtime licence evidence (default local GOROOT)")
	depsNoticesCmd.Flags().StringVar(&noticesMavenRepo, "maven-repo", "", "Maven local repository (default MAVEN_REPO_LOCAL, else ~/.m2/repository)")
	depsNoticesCmd.Flags().StringVar(&noticesCargoHome, "cargo-home", "", "Cargo home (default CARGO_HOME, else ~/.cargo)")
	depsNoticesCmd.Flags().StringArrayVar(&noticesSitePackages, "site-packages", nil, "Python site-packages directory (repeatable; default VIRTUAL_ENV and ./.venv)")
	depsNoticesCmd.Flags().StringArrayVar(&noticesExclude, "exclude", nil, "Path globs not inventoried (repeatable), e.g. examples/**")
	depsNoticesCmd.Flags().StringVar(&noticesSnapshot, "snapshot-file", "", "Signed public evidence for exact artifact matches")
	depsNoticesCmd.Flags().StringVar(&noticesTrustKey, "trust-key", "", "Trusted snapshot signer public key (PEM)")
	depsNoticesCmd.MarkFlagsRequiredTogether("snapshot-file", "trust-key")
	depsCmd.AddCommand(depsNoticesCmd)
}

// noticesSkipped counts what was left out and why, for the report on stderr.
// It is never written to the document: a dev dependency bump must not change
// the notices file.
type noticesSkipped struct {
	notShipped map[string]int // reason -> components
	excluded   int
}

func runDepsNotices(ctx context.Context, targets []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	write, check := strings.TrimSpace(noticesWrite), strings.TrimSpace(noticesCheck)
	writeSet, checkSet := noticesWrite != "", noticesCheck != ""
	if writeSet && checkSet {
		return exitError{2, errors.New("--write and --check exclude each other")}
	}

	root := noticesRoot(targets)
	cfg, cfgDir, err := loadNoticesConfig(noticesConfigPath, root)
	if err != nil {
		return exitError{2, err}
	}
	noticesCfg := cfg.Notices
	if noticesCfg == nil {
		noticesCfg = &repoconfig.NoticesConfig{}
	}
	if (writeSet && write == "") || (checkSet && check == "") {
		return exitError{2, errors.New("--write and --check need a file name")}
	}
	if writeSet && isInsideGitDir(write) {
		return exitError{2, fmt.Errorf("refusing to write notices inside .git: %s", write)}
	}
	product, err := selectNoticesProduct(cfg, strings.TrimSpace(noticesProduct))
	if err != nil {
		return exitError{2, err}
	}
	classifier, err := notices.NewClassifier()
	if err != nil {
		return exitError{2, err}
	}
	profileRes, projectLicense, err := resolveCLINoticesProfile(cfg, product, cfgDir, classifier)
	if err != nil {
		return exitError{2, err}
	}
	if profileRes.Profile == license.ProfileInternal && !noticesForce {
		fmt.Fprintln(os.Stderr, "No external distribution (distribution: internal); third-party notices not required")
		return nil
	}
	format := noticesFormat
	if format == "" {
		format = notices.FormatMarkdown
		if name := strings.ToLower(write + check); strings.HasSuffix(name, ".txt") {
			format = notices.FormatText
		}
	}

	if format != "markdown" && format != "md" && format != "text" && format != "txt" {
		return exitError{2, fmt.Errorf("unknown notices format %q (markdown, text)", format)}
	}
	var warned atomic.Bool
	warn := func(message string) {
		warned.Store(true)
		fmt.Fprintln(os.Stderr, "warning:", message)
	}
	exclude := append([]string{}, noticesExclude...)
	if cfg.Dependencies != nil {
		exclude = append(exclude, cfg.Dependencies.Exclude...)
	}
	var productPaths []string
	if product != nil {
		productPaths = product.Paths
	}
	all, err := scanNoticesTargetsWithPaths(ctx, targets, root, exclude, warn, noticesCfg.DevScopesValue() == "keep", productPaths)
	if err != nil {
		return exitError{2, err}
	}
	if warned.Load() {
		return exitError{2, errors.New("inventory reported warnings; resolve them before generating notices")}
	}
	components, skipped, err := shippedComponents(all, cfg)
	if err != nil {
		return exitError{2, err}
	}
	included, err := readIncluded(cfgDir, noticesCfg.Include)
	if err != nil {
		return exitError{2, err}
	}
	var rawOverrides []repoconfig.LicenseOverride
	if cfg.Licenses != nil {
		rawOverrides = cfg.Licenses.Overrides
	}
	overrides := make([]notices.Override, 0, len(rawOverrides))
	for _, o := range rawOverrides {
		overrides = append(overrides, notices.Override{Purl: o.Purl, License: o.License, Copyright: o.Copyright, Choose: o.Choose, Reason: o.Reason})
	}
	// Collection reads the local package caches; Build is the path the
	// server shares (ADR-064 §1), so the same evidence gives the same bytes.
	evidence := notices.Collect(components, notices.LocalCollectors(notices.CacheOptions{
		Root:         root,
		GoModCache:   noticesGoModCache,
		GoRoot:       noticesGoRoot,
		MavenRepo:    noticesMavenRepo,
		SitePackages: noticesSitePackages,
		CargoHome:    noticesCargoHome,
	}))
	if noticesSnapshot != "" || noticesTrustKey != "" {
		m, err := publicsnapshot.Load(noticesSnapshot, noticesTrustKey)
		if err != nil {
			return exitError{2, err}
		}
		var private []string
		if cfg.Dependencies != nil {
			private = cfg.Dependencies.PrivateNamespaces
		}
		m.Fill(all, components, private, evidence)
	}
	productID := repoconfig.DefaultProductID
	if product != nil && product.ID != "" {
		productID = product.ID
	}
	out, err := notices.BuildContext(ctx, notices.Input{
		Draft:      noticesDraft,
		Components: components,
		Evidence:   evidence,
		Overrides:  overrides,
		Included:   included,
		Policy: &notices.PolicyInput{
			ProductID:                productID,
			Profile:                  profileRes.Profile,
			ProjectLicense:           projectLicense,
			AllowContaminatedPreview: noticesAllowContaminatedPreview,
		},
	}, classifier, format)
	if err != nil {
		return exitError{2, err}
	}
	doc, rendered := out.Document, out.Rendered

	reportNotices(doc, skipped)
	if len(out.Contaminations) > 0 {
		reportContaminations(productID, profileRes.Profile, write, out.Contaminations)
	}
	if err := ctx.Err(); err != nil {
		return exitError{2, err}
	}

	if len(out.Contaminations) > 0 {
		if !noticesAllowContaminatedPreview {
			return exitError{1, fmt.Errorf("%d shipped component(s) contaminate product %s (%s)", len(out.Contaminations), productID, profileRes.Profile)}
		}
		if writeSet {
			return exitError{1, errors.New("refusing --write with contaminated dependencies; omit --write to print the DO NOT DISTRIBUTE preview to stdout")}
		}
		if checkSet {
			fmt.Print(rendered)
			return exitError{1, fmt.Errorf("%s cannot pass --check while %d contamination(s) remain", check, len(out.Contaminations))}
		}
		fmt.Print(rendered)
		return nil
	}

	if !noticesDraft && len(out.Blocking) > 0 {
		return exitError{1, fmt.Errorf("%d shipped component(s) have gaps. Use --draft to preview incomplete notices", doc.GapCount())}
	}
	switch {
	case checkSet:
		committed, err := os.ReadFile(check)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return exitError{2, err}
		}
		if diff := notices.Diff(string(committed), rendered, 200); diff != "" {
			fmt.Fprint(os.Stderr, diff)
			return exitError{1, fmt.Errorf("%s is out of date; run: hibou deps notices --write %s", check, check)}
		}
		fmt.Fprintf(os.Stderr, "%s is up to date\n", check)
	case writeSet:
		if err := os.MkdirAll(filepath.Dir(write), 0o750); err != nil {
			return exitError{2, err}
		}
		if err := os.WriteFile(write, []byte(rendered), 0o644); err != nil { // #nosec G306 -- a notices file is public by nature
			return exitError{2, err}
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", write)
	default:
		fmt.Print(rendered)
	}
	return nil
}

// loadNoticesConfig reads .hibou.yaml; a missing file is the zero
// configuration (ADR-051 goal 4). It returns the directory relative paths
// resolve against.
func loadNoticesConfig(path, root string) (*repoconfig.RepoConfig, string, error) {
	candidates := []string{path}
	if path == "" {
		candidates = []string{filepath.Join(root, ".hibou.yaml"), filepath.Join(root, ".hibou.yml")}
	}
	for _, candidate := range candidates {
		data, err := os.ReadFile(candidate) // #nosec G304 -- the user's own configuration file
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		cfg, err := repoconfig.Parse(data)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", candidate, err)
		}
		return cfg, filepath.Dir(candidate), nil
	}
	if path != "" {
		return nil, "", fmt.Errorf("%s: no such file", path)
	}
	return &repoconfig.RepoConfig{}, root, nil
}

// noticesRoot is the directory component modules are relative to: the first
// directory target, else the current directory.
func noticesRoot(targets []string) string {
	if len(targets) == 1 {
		if info, err := os.Stat(targets[0]); err == nil && info.IsDir() {
			return targets[0]
		}
	}
	return "."
}

// Directory inputs use lockfiles, not installed artifact metadata which would
// lose dev/test scope. Deliverables remain explicit file targets.
func scanNoticesTargets(ctx context.Context, targets []string, root string, exclude []string, warn func(string), keepDev bool) ([]depinventory.Component, error) {
	return scanNoticesTargetsWithPaths(ctx, targets, root, exclude, warn, keepDev, nil)
}

func scanNoticesTargetsWithPaths(ctx context.Context, targets []string, root string, exclude []string, warn func(string), keepDev bool, productPaths []string) ([]depinventory.Component, error) {
	if len(targets) == 0 {
		targets = []string{"."}
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	var components []depinventory.Component
	for _, target := range targets {
		info, err := os.Stat(target)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			inv, err := depinventory.ScanTargets(ctx, []string{target}, depinventory.ScanOptions{Exclude: exclude, Warn: warn})
			if err != nil {
				return nil, err
			}
			if inv.UnidentifiedCount > 0 {
				return nil, fmt.Errorf("%s: %d unidentified deliverable files; supply a resolved build SBOM before generating notices", target, inv.UnidentifiedCount)
			}
			for i := range inv.Components {
				// Explicit file targets are inventoried independently from
				// source modules; their path is not a cache-relative module.
				inv.Components[i].Module = "."
			}
			components = append(components, inv.Components...)
			continue
		}
		if err := validateNoticesNPMLockfiles(target, exclude, keepDev); err != nil {
			return nil, err
		}
		inv, err := depinventory.Extract(ctx, target, depinventory.Options{Exclude: exclude, Warn: warn})
		if err != nil {
			return nil, err
		}
		if len(inv.FileErrors) > 0 {
			return nil, fmt.Errorf("inventory is incomplete: %s", strings.Join(inv.FileErrors, "; "))
		}
		for _, module := range inv.Modules {
			if !module.Complete {
				return nil, fmt.Errorf("%s: incomplete inventory for %s (%s); provide a resolved lockfile or build SBOM", target, module.Path, module.Reason)
			}
		}
		absTarget, err := filepath.Abs(target)
		if err != nil {
			return nil, err
		}
		prefix, err := filepath.Rel(absRoot, absTarget)
		if err != nil {
			return nil, err
		}
		var walked []depinventory.Component
		for _, component := range inv.Components {
			component.Module = filepath.ToSlash(filepath.Join(prefix, component.Module))
			component.Path = filepath.ToSlash(filepath.Join(prefix, component.Path))
			walked = append(walked, component)
		}
		if len(productPaths) > 0 {
			walked = filterComponentsByProductPaths(walked, productPaths)
		}
		components = append(components, walked...)
	}
	return components, nil
}

// The source extractor deliberately ignores package.json-only dependencies.
// Notices cannot interpret that absence as a complete, empty inventory.
func validateNoticesNPMLockfiles(root string, exclude []string, keepDev bool) error {
	visited := 0
	return filepath.WalkDir(root, func(filename string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		visited++
		if visited > 200000 {
			return errors.New("source manifest traversal exceeds 200000 entries")
		}
		rel, err := filepath.Rel(root, filename)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if rel != "." && !depinventory.IsManifestPath(rel+"/package.json") {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Name() != "package.json" {
			return nil
		}
		for _, pattern := range exclude {
			if matched, err := doublestar.Match(pattern, rel); err != nil {
				return err
			} else if matched {
				return nil
			}
		}
		included, err := readIncluded(root, []string{rel})
		if err != nil {
			return err
		}
		var manifest struct {
			Dependencies         map[string]string `json:"dependencies"`
			OptionalDependencies map[string]string `json:"optionalDependencies"`
			DevDependencies      map[string]string `json:"devDependencies"`
		}
		if err := json.Unmarshal([]byte(included[0].Body), &manifest); err != nil {
			return fmt.Errorf("%s: invalid package metadata: %w", rel, err)
		}
		dependencies := len(manifest.Dependencies) + len(manifest.OptionalDependencies)
		if keepDev {
			dependencies += len(manifest.DevDependencies)
		}
		if dependencies == 0 {
			return nil
		}
		for dir := filepath.Dir(filename); ; dir = filepath.Dir(dir) {
			for _, lock := range []string{"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"} {
				if _, err := os.Stat(filepath.Join(dir, lock)); err == nil {
					return nil
				}
			}
			if filepath.Clean(dir) == filepath.Clean(root) || filepath.Dir(dir) == dir {
				break
			}
		}
		return fmt.Errorf("%s: incomplete inventory without a lockfile; provide a resolved lockfile or build SBOM", rel)
	})
}

// shippedComponents keeps the components that ship (ADR-045 §6, ADR-051 §4)
// with what can be known offline: the built-in defaults, the lists of
// .hibou.yaml, declared dev and test scopes unless notices.dev_scopes is
// "keep", and notices.exclude. A purl listed several times ships if any
// occurrence ships. Organization and repository lists kept on the server are
// not applied: `--check` must be reproducible from the repository alone.
func shippedComponents(all []depinventory.Component, cfg *repoconfig.RepoConfig) ([]notices.Component, noticesSkipped, error) {
	skipped := noticesSkipped{notShipped: map[string]int{}}
	deps := cfg.Dependencies
	if deps == nil {
		deps = &repoconfig.DependenciesConfig{}
	}
	defaults, err := shipped.Parse(shipped.DefaultPatterns)
	if err != nil {
		return nil, skipped, err
	}
	repoList, err := shipped.Parse(deps.NotShipped)
	if err != nil {
		return nil, skipped, fmt.Errorf("dependencies.not_shipped: %w", err)
	}
	overrides, err := shipped.Parse(deps.Shipped)
	if err != nil {
		return nil, skipped, fmt.Errorf("dependencies.shipped: %w", err)
	}
	policy := &shipped.Policy{
		Sources:       []shipped.Source{{Name: shipped.SourceDefault, List: defaults}, {Name: shipped.SourceConfig, List: repoList}},
		Overrides:     overrides,
		TrustedScopes: map[string]bool{},
	}
	if cfg.Notices.DevScopesValue() == "skip" {
		for _, c := range all {
			policy.TrustedScopes[strings.ToLower(strings.TrimSpace(c.Ecosystem))] = true
		}
	}
	var excludePatterns []string
	if cfg.Notices != nil {
		for _, e := range cfg.Notices.Exclude {
			excludePatterns = append(excludePatterns, e.Purl)
		}
	}
	// Private does not imply first-party: explicitly exclude only code owned
	// by this project, never every dependency fetched from a private registry.
	excludeList, err := shipped.Parse(excludePatterns)
	if err != nil {
		return nil, skipped, fmt.Errorf("notices.exclude: %w", err)
	}

	kept := map[string]notices.Component{}
	reasons := map[string]string{}
	for _, c := range all {
		if _, ok := excludeList.Match(c.Purl, c.Ecosystem, []string{c.Module, c.Path}); ok {
			reasons[c.Purl] = "excluded"
			continue
		}
		decision := policy.Decide(shipped.Candidate{
			FromSBOM: c.Extractor == "sbom",
			Purl:     c.Purl, Ecosystem: c.Ecosystem, Modules: []string{c.Module}, Paths: []string{c.Path}, Scopes: c.Scopes,
		})
		// Only direct evidence from a delivered artifact overrides the lists.
		if c.Resolution != depinventory.ResolutionArtifact && !decision.Shipped {
			if _, seen := reasons[c.Purl]; !seen {
				reasons[c.Purl] = decision.Reason
			}
			continue
		}
		if c.Purl == "" || c.Version == "" {
			return nil, skipped, fmt.Errorf("unresolved shipped component %s (%s); provide a resolved lockfile or SBOM", c.Name, c.Path)
		}
		if existing, ok := kept[c.Purl]; ok && existing.Module <= c.Module {
			continue
		}
		delete(reasons, c.Purl)
		kept[c.Purl] = notices.Component{Purl: c.Purl, Name: c.Name, Version: c.Version, Ecosystem: c.Ecosystem, Module: c.Module}
	}
	for purl, reason := range reasons {
		if _, ships := kept[purl]; ships {
			continue
		}
		if reason == "excluded" {
			skipped.excluded++
			continue
		}
		// Group "declared scope: dev (trusted for npm)" as "declared scope".
		if i := strings.Index(reason, ":"); i > 0 {
			reason = reason[:i]
		}
		skipped.notShipped[reason]++
	}
	out := make([]notices.Component, 0, len(kept))
	for _, c := range kept {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Purl < out[j].Purl })
	return out, skipped, nil
}

func readIncluded(dir string, paths []string) ([]notices.Included, error) {
	out := make([]notices.Included, 0, len(paths))
	for _, path := range paths {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, err
		}
		file, openErr := root.Open(filepath.FromSlash(path))
		_ = root.Close()
		if openErr != nil {
			return nil, fmt.Errorf("notices.include: %w", openErr)
		}
		data, readErr := io.ReadAll(io.LimitReader(file, (1<<20)+1))
		closeErr := file.Close()
		err = errors.Join(readErr, closeErr)
		if err != nil {
			return nil, fmt.Errorf("notices.include: %w", err)
		}
		if len(data) > 1<<20 {
			return nil, fmt.Errorf("notices.include: %s exceeds 1 MiB", path)
		}
		out = append(out, notices.Included{Path: path, Body: string(data)})
	}
	return out, nil
}

// reportNotices prints the status and the gap list on stderr (ADR-051 §5).
func reportNotices(doc *notices.Document, skipped noticesSkipped) {
	total, gaps := len(doc.Entries), doc.GapCount()
	fmt.Fprintf(os.Stderr, "Notices: %d shipped components, %d complete, %d with gaps\n", total, total-gaps, gaps)
	var parts []string
	reasons := make([]string, 0, len(skipped.notShipped))
	for reason := range skipped.notShipped {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	for _, reason := range reasons {
		parts = append(parts, fmt.Sprintf("%d %s", skipped.notShipped[reason], reason))
	}
	if skipped.excluded > 0 {
		parts = append(parts, fmt.Sprintf("%d excluded as first-party", skipped.excluded))
	}
	if len(parts) > 0 {
		fmt.Fprintf(os.Stderr, "Left out (not shipped): %s\n", strings.Join(parts, ", "))
	}
	if gaps == 0 {
		return
	}
	fmt.Fprintln(os.Stderr)
	for _, entry := range doc.Entries {
		for _, gap := range entry.Gaps {
			fmt.Fprintf(os.Stderr, "  - %s\n       fix: %s\n", notices.SanitizeDiagnostic(entry.BlockingReason(gap)), notices.SanitizeDiagnostic(gap.Fix))
		}
	}
}

func isInsideGitDir(target string) bool {
	if hasGitSegment(target) {
		return true
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		abs = filepath.Clean(target)
	}
	if hasGitSegment(abs) {
		return true
	}
	resolved := resolvePathWithSymlinks(abs)
	return hasGitSegment(resolved)
}

func hasGitSegment(p string) bool {
	cleaned := filepath.ToSlash(filepath.Clean(strings.TrimSpace(p)))
	for _, seg := range strings.Split(cleaned, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

func resolvePathWithSymlinks(abs string) string {
	var tail []string
	cur := filepath.Clean(abs)
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func selectNoticesProduct(cfg *repoconfig.RepoConfig, requested string) (*repoconfig.ProductConfig, error) {
	if cfg == nil || !cfg.ProductsSet {
		if requested == "" || requested == repoconfig.DefaultProductID {
			return &repoconfig.ProductConfig{ID: repoconfig.DefaultProductID}, nil
		}
		return nil, fmt.Errorf("unknown product %q (no products[] configured; implicit product is %q)", requested, repoconfig.DefaultProductID)
	}
	if len(cfg.Products) == 0 {
		if requested == "" || requested == repoconfig.DefaultProductID {
			return &repoconfig.ProductConfig{ID: repoconfig.DefaultProductID}, nil
		}
		return nil, fmt.Errorf("unknown product %q (products: [] defines no product streams)", requested)
	}
	if requested != "" {
		if p, ok := cfg.ProductByID(requested); ok {
			return p, nil
		}
		ids := make([]string, 0, len(cfg.Products))
		for _, p := range cfg.Products {
			ids = append(ids, p.ID)
		}
		return nil, fmt.Errorf("unknown product %q (available: %s)", requested, strings.Join(ids, ", "))
	}
	if len(cfg.Products) == 1 {
		return &cfg.Products[0], nil
	}
	ids := make([]string, 0, len(cfg.Products))
	for _, p := range cfg.Products {
		ids = append(ids, p.ID)
	}
	return nil, fmt.Errorf("multiple products configured (%s); pass --product <id>", strings.Join(ids, ", "))
}

func resolveCLINoticesProfile(cfg *repoconfig.RepoConfig, product *repoconfig.ProductConfig, cfgDir string, classifier notices.Classifier) (license.ProfileResolution, string, error) {
	var in license.ProfileResolutionInput
	if flagVal := strings.TrimSpace(noticesDistribution); flagVal != "" {
		parsed, err := license.ParseDistributionProfile(flagVal)
		if err != nil {
			return license.ProfileResolution{}, "", err
		}
		in.ProductDistribution = parsed
	} else if product != nil && strings.TrimSpace(product.Distribution) != "" {
		in.ProductDistribution = license.DistributionProfile(strings.TrimSpace(product.Distribution))
	}
	if cfg != nil && strings.TrimSpace(cfg.Distribution) != "" {
		in.RepoConfigDistribution = license.DistributionProfile(strings.TrimSpace(cfg.Distribution))
	}
	if product != nil {
		in.ProductLicense = strings.TrimSpace(product.License)
	}
	in.RepoLicense = detectRepoLicense(cfgDir, classifier)
	res, err := license.ResolveProfile(in)
	if err != nil {
		return license.ProfileResolution{}, "", err
	}
	projectLicense := in.ProductLicense
	if projectLicense == "" {
		projectLicense = in.RepoLicense
	}
	return res, projectLicense, nil
}

func detectRepoLicense(dir string, classifier notices.Classifier) string {
	if dir == "" || classifier == nil {
		return ""
	}
	for _, name := range []string{"LICENSE", "LICENSE.txt", "LICENSE.md"} {
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- reading repository root LICENSE file
		if err != nil || len(data) == 0 {
			continue
		}
		if len(data) > 128*1024 {
			data = data[:128*1024]
		}
		if id, conf := classifier.Classify(data); id != "" && conf >= 0.8 {
			return id
		}
	}
	return ""
}

func filterComponentsByProductPaths(all []depinventory.Component, patterns []string) []depinventory.Component {
	out := make([]depinventory.Component, 0, len(all))
	for _, c := range all {
		if repoconfig.MatchProductPath(patterns, c.Module) || repoconfig.MatchProductPath(patterns, c.Path) {
			out = append(out, c)
		}
	}
	return out
}

func reportContaminations(productID string, profile license.DistributionProfile, target string, items []notices.Contamination) {
	dest := target
	if dest == "" {
		dest = "THIRD_PARTY_NOTICES.md"
	}
	fmt.Fprintf(os.Stderr, "\n✖ License contamination blocked %s (product: %s · distribution: %s)\n\n", notices.SanitizeDiagnostic(dest), notices.SanitizeDiagnostic(productID), profile)
	for i, item := range items {
		mod := item.Module
		if mod == "" {
			mod = "."
		}
		fmt.Fprintf(os.Stderr, "  %d. %s — %s (%s)\n", i+1, item.Purl, item.License, item.Category)
		fmt.Fprintf(os.Stderr, "     module: %s (shipped: yes)\n", mod)
		fmt.Fprintf(os.Stderr, "     risk:   %s\n", item.Reason)
	}
	fmt.Fprintln(os.Stderr, "     how to resolve:")
	fmt.Fprintln(os.Stderr, "       a) Replace or remove the contaminating dependency, OR")
	fmt.Fprintln(os.Stderr, "       b) If it is a build/test tool NOT compiled into the shipped artifact, add it to dependencies.not_shipped in .hibou.yaml, OR")
	fmt.Fprintln(os.Stderr, "       c) If you hold a commercial license from the author, record it under licenses.overrides with license: \"LicenseRef-Commercial\" and reason.")
}

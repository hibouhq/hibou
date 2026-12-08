// Package remediation generates verified dependency patches in disposable Git
// workspaces. Execution adapters supply resolution and verification; no server
// or IDE-specific policy lives here.
package remediation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"deps.dev/util/semver"

	"github.com/hibouhq/hibou/internal/gitexec"
	"github.com/hibouhq/hibou/internal/toolchain"
)

const (
	MaxFileBytes  = 16 << 20
	MaxPatchBytes = 32 << 20
	MaxFiles      = 200
	MaxUnits      = 50
	MaxInputBytes = 64 << 20
)

type Request struct {
	Repository string `json:"repository"`
	BaseSHA    string `json:"base_sha"`
	Units      []Unit `json:"units"`
}

// Unit is a complete dependency resolution boundary, not one advisory.
type Unit struct {
	ID             string   `json:"id"`
	Manager        string   `json:"manager"`
	Manifest       string   `json:"manifest"`
	Lockfile       string   `json:"lockfile,omitempty"`
	RegistryOrigin string   `json:"registry_origin,omitempty"`
	RequiredFiles  []string `json:"required_files"`
	WritableFiles  []string `json:"writable_files"`
	Vulns          []string `json:"vulns"`
	UpgradeLevel   string   `json:"upgrade_level"`
	// InputSHA256 binds discovery to the committed file set, including files
	// whose absence influences manager detection.
	InputSHA256    map[string]string    `json:"input_sha256"`
	VersionTargets []VersionTarget      `json:"version_targets,omitempty"`
	DirectPackages []DirectPackage      `json:"direct_packages,omitempty"`
	Advisories     []PackageAdvisory    `json:"advisories,omitempty"`
	Toolchain      *toolchain.Selection `json:"toolchain,omitempty"`
}

type Update struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}

type UnitResult struct {
	ID               string   `json:"id"`
	Updates          []Update `json:"updates"`
	baseline         []npmPackage
	baselineDeps     []depSpec
	RequestedTargets []VersionTarget      `json:"requested_targets,omitempty"`
	Toolchain        *toolchain.Selection `json:"toolchain,omitempty"`
}

type depSpec struct {
	Name    string
	Version string
	Purl    string
}

type Verification struct {
	// All three are mandatory. Build/test execution is deliberately separate.
	DependencyFilesConsistent bool `json:"dependency_files_consistent"`
	SelectedVulnsAddressed    bool `json:"selected_vulns_addressed"`
	NoIntroducedVulns         bool `json:"no_introduced_vulns"`
}

type Change struct {
	Path   string `json:"path"`
	Before string `json:"before_sha256"`
	After  string `json:"after_sha256"`
}

type Artifact struct {
	BaseSHA      string         `json:"base_sha"`
	SHA256       string         `json:"sha256"`
	Patch        []byte         `json:"patch"`
	Changes      []Change       `json:"changes"`
	Units        []UnitResult   `json:"units"`
	Verification []Verification `json:"verification"`
}

// Backend runs only in an explicitly trusted local or isolated environment.
// Validate must reject unsupported manager/lockfile/version combinations.
type Backend interface {
	Validate(Unit) error
	Generate(context.Context, string, Unit) (UnitResult, error)
	Verify(context.Context, string, Unit, UnitResult) (Verification, error)
}

type Engine struct {
	Backend Backend
	TempDir string
}

var ErrNoChanges = errors.New("remediation produced no dependency-file changes")

// Generate never changes the source working tree or returns a partial artifact.
func (e Engine) Generate(ctx context.Context, req Request) (*Artifact, error) {
	artifact, _, err := e.GenerateWithFiles(ctx, req)
	return artifact, err
}

// GenerateWithFiles returns the verified artifact along with the final bytes of
// each changed file so isolated executors do not need to re-apply the patch.
func (e Engine) GenerateWithFiles(ctx context.Context, req Request) (*Artifact, map[string][]byte, error) {
	if e.Backend == nil {
		return nil, nil, errors.New("remediation backend is required")
	}
	files, writable, err := validateRequest(req, e.Backend)
	if err != nil {
		return nil, nil, err
	}
	home, err := os.MkdirTemp(e.TempDir, "hibou-remediation-")
	if err != nil {
		return nil, nil, fmt.Errorf("create remediation workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(home) }()
	root := filepath.Join(home, "repo")
	if err := os.Mkdir(root, 0o700); err != nil {
		return nil, nil, err
	}
	rootFS, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer rootFS.Close()
	source, err := filepath.Abs(req.Repository)
	if err != nil {
		return nil, nil, err
	}
	resolved, err := gitOutput(ctx, source, home, "rev-parse", "--verify", req.BaseSHA+"^{commit}")
	if err != nil {
		return nil, nil, fmt.Errorf("resolve remediation base: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(string(resolved)), req.BaseSHA) {
		return nil, nil, errors.New("resolved commit differs from requested base")
	}
	before, err := readCommittedBlobs(ctx, source, home, req.BaseSHA, files)
	if err != nil {
		return nil, nil, err
	}
	for _, file := range files {
		target := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return nil, nil, err
		}
		if err := rootFS.WriteFile(file, before[file], 0o600); err != nil {
			return nil, nil, err
		}
	}
	gitDirectory := filepath.Join(home, "git-metadata")
	if err := os.Mkdir(gitDirectory, 0o700); err != nil {
		return nil, nil, err
	}
	if _, err := gitOutput(ctx, root, home, "init", "--quiet", "--separate-git-dir="+gitDirectory); err != nil {
		return nil, nil, err
	}
	if err := rootFS.Chmod(".git", 0o600); err != nil {
		return nil, nil, err
	}
	if _, err := gitOutput(ctx, root, home, append([]string{"add", "--"}, files...)...); err != nil {
		return nil, nil, err
	}
	indexTree, err := gitOutput(ctx, root, home, "write-tree")
	if err != nil {
		return nil, nil, err
	}
	for _, unit := range req.Units {
		for _, file := range unit.RequiredFiles {
			if unit.InputSHA256[file] != digest(before[file]) {
				return nil, nil, fmt.Errorf("discovery inputs changed or are unverified: %s", file)
			}
		}
		// Inspect committed control files in the module's own directory so a
		// sparse request cannot hide an adjacent lockfile or manager config.
		manifestDir := path.Dir(unit.Manifest)
		treeTarget := manifestDir
		if treeTarget == "." {
			treeTarget = ""
		}
		args := []string{"ls-tree", "-z", req.BaseSHA}
		if treeTarget != "" {
			args = append(args, "--", treeTarget+"/")
		}
		listing, err := gitOutput(ctx, source, home, args...)
		if err != nil {
			return nil, nil, err
		}
		for _, candidate := range parseTreePaths(listing) {
			if path.Dir(candidate) == manifestDir && managerControlFile(unit.Manager, path.Base(unit.Manifest), path.Base(candidate)) && !slices.Contains(unit.RequiredFiles, candidate) {
				return nil, nil, fmt.Errorf("dependency input %q was omitted from resolution unit %s", candidate, unit.ID)
			}
		}
	}
	artifact := &Artifact{BaseSHA: strings.ToLower(req.BaseSHA)}
	for _, unit := range req.Units {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		result, err := e.Backend.Generate(ctx, root, unit)
		if err != nil {
			return nil, nil, fmt.Errorf("generate unit %s: %w", unit.ID, err)
		}
		if result.ID != unit.ID {
			return nil, nil, errors.New("backend returned an incorrect resolution unit")
		}
		result.Toolchain = unit.Toolchain
		artifact.Units = append(artifact.Units, result)
	}
	generatedHashes := make(map[string]string, len(files))
	for _, file := range files {
		info, err := rootFS.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > MaxFileBytes {
			return nil, nil, fmt.Errorf("required dependency input removed or unsafe: %s", file)
		}
		data, err := rootFS.ReadFile(file)
		if err != nil {
			return nil, nil, err
		}
		generatedHashes[file] = digest(data)
	}
	// Verify after all writes so a later unit cannot invalidate an earlier check.
	for i, unit := range req.Units {
		verification, err := e.Backend.Verify(ctx, root, unit, artifact.Units[i])
		if err != nil {
			return nil, nil, fmt.Errorf("verify unit %s: %w", unit.ID, err)
		}
		if !verification.DependencyFilesConsistent || !verification.SelectedVulnsAddressed || !verification.NoIntroducedVulns {
			return nil, nil, fmt.Errorf("verification failed for unit %s", unit.ID)
		}
		artifact.Verification = append(artifact.Verification, verification)
	}
	outputBytes := int64(0)
	changedFiles := map[string][]byte{}
	err = filepath.WalkDir(root, func(file string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if file == filepath.Join(root, ".git") {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		original, exists := before[relative]
		if !exists {
			return fmt.Errorf("unexpected generated file %q", relative)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || (info.Mode().Perm() != 0o644 && info.Mode().Perm() != 0o600) || info.Size() > MaxFileBytes {
			return fmt.Errorf("unsafe generated file %q", relative)
		}
		outputBytes += info.Size()
		if outputBytes > MaxInputBytes {
			return errors.New("generated dependency files exceed the batch size limit")
		}
		data, err := rootFS.ReadFile(relative)
		if err != nil {
			return err
		}
		if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			return fmt.Errorf("binary dependency output %q", relative)
		}
		if digest(data) != generatedHashes[relative] {
			return fmt.Errorf("verification unexpectedly modified dependency file %q", relative)
		}
		if !bytes.Equal(original, data) {
			if !writable[relative] {
				return fmt.Errorf("backend modified read-only dependency input %q", relative)
			}
			artifact.Changes = append(artifact.Changes, Change{Path: relative, Before: digest(original), After: digest(data)})
			changedFiles[relative] = data
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	for _, file := range files {
		if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(file))); err != nil {
			return nil, nil, fmt.Errorf("required dependency input removed: %s: %w", file, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if len(artifact.Changes) == 0 {
		return nil, nil, ErrNoChanges
	}
	currentTree, err := gitOutput(ctx, root, home, "write-tree")
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(indexTree, currentTree) {
		return nil, nil, errors.New("backend modified the patch baseline index")
	}
	patch, err := gitOutput(ctx, root, home, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--full-index", "--src-prefix=a/", "--dst-prefix=b/", "--")
	if err != nil {
		return nil, nil, err
	}
	if len(patch) == 0 || len(patch) > MaxPatchBytes {
		return nil, nil, errors.New("generated patch is empty or exceeds the size limit")
	}
	// Check against the untouched index, not the already modified working tree.
	if _, err := runGit(ctx, root, home, patch, "apply", "--cached", "--check", "-"); err != nil {
		return nil, nil, fmt.Errorf("check generated patch: %w", err)
	}
	slices.SortFunc(artifact.Changes, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	artifact.Patch, artifact.SHA256 = patch, digest(patch)
	return artifact, changedFiles, nil
}

func validateRequest(req Request, backend Backend) ([]string, map[string]bool, error) {
	if req.Repository == "" || !validSHA(req.BaseSHA) || len(req.Units) == 0 || len(req.Units) > MaxUnits {
		return nil, nil, errors.New("repository, full base SHA and a bounded nonempty set of resolution units are required")
	}
	ids := map[string]bool{}
	seenFiles := map[string]bool{}
	writable := map[string]string{}
	writableSet := map[string]bool{}
	var files []string
	for _, unit := range req.Units {
		if unit.ID == "" || ids[unit.ID] || len(unit.Vulns) == 0 || len(unit.WritableFiles) == 0 {
			return nil, nil, errors.New("units require unique IDs, selected vulnerabilities and writable dependency files")
		}
		ids[unit.ID] = true
		if err := backend.Validate(unit); err != nil {
			return nil, nil, fmt.Errorf("unit %s: %w", unit.ID, err)
		}
		unitRequired := map[string]bool{}
		for _, file := range unit.RequiredFiles {
			if !safePath(file) {
				return nil, nil, fmt.Errorf("invalid dependency path %q", file)
			}
			// Shared read-only inputs (such as a root .nvmrc) are safe across
			// independent units; writable outputs must remain strictly disjoint.
			if owner, isWritable := writable[file]; isWritable && owner != unit.ID {
				return nil, nil, fmt.Errorf("units %s and %s share %s; submit one combined resolution unit", owner, unit.ID, file)
			}
			if !seenFiles[file] {
				seenFiles[file] = true
				files = append(files, file)
			}
			unitRequired[file] = true
			hash, err := hex.DecodeString(unit.InputSHA256[file])
			if err != nil || len(hash) != sha256.Size {
				return nil, nil, fmt.Errorf("input %q requires its discovery SHA-256", file)
			}
		}
		for _, file := range unit.WritableFiles {
			if !unitRequired[file] {
				return nil, nil, fmt.Errorf("writable file %q must be a required input of unit %s", file, unit.ID)
			}
			if owner, exists := writable[file]; exists && owner != unit.ID {
				return nil, nil, fmt.Errorf("units %s and %s share %s; submit one combined resolution unit", owner, unit.ID, file)
			}
			writable[file] = unit.ID
			writableSet[file] = true
		}
		if !unitRequired[unit.Manifest] || (unit.Lockfile != "" && !unitRequired[unit.Lockfile]) {
			return nil, nil, errors.New("manifest and lockfile must belong to their resolution unit")
		}
	}
	if len(files) > MaxFiles {
		return nil, nil, errors.New("too many dependency files")
	}
	slices.Sort(files)
	return files, writableSet, nil
}

func managerControlFile(manager, manifestBase, name string) bool {
	switch manager {
	case "npm":
		switch name {
		case "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "pnpm-workspace.yaml", "bun.lock", "bun.lockb",
			".npmrc", ".yarnrc", ".yarnrc.yml", ".nvmrc", ".node-version", ".tool-versions":
			return true
		}
		return false
	case "maven":
		return name == "pom.xml"
	case "python":
		if name == manifestBase {
			return true
		}
		switch name {
		case "pyproject.toml", "poetry.lock", "Pipfile", "Pipfile.lock", "uv.lock", "pdm.lock", "pylock.toml":
			return true
		}
		return false
	default:
		return dependencyControlFile(name)
	}
}

func dependencyControlFile(name string) bool {
	switch name {
	case "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "pnpm-workspace.yaml", "bun.lock", "bun.lockb",
		".npmrc", ".yarnrc", ".yarnrc.yml", ".nvmrc", ".node-version", ".tool-versions", "pyproject.toml", "poetry.lock", "Pipfile", "Pipfile.lock", "uv.lock", "pdm.lock", "pylock.toml",
		"Cargo.toml", "Cargo.lock", "go.mod", "go.sum", "go.work", "go.work.sum", "pom.xml", "gradle.lockfile", "verification-metadata.xml",
		"composer.json", "composer.lock", "Gemfile", "Gemfile.lock", "packages.lock.json":
		return true
	}
	return strings.HasPrefix(name, "requirements") && (strings.HasSuffix(name, ".txt") || strings.HasSuffix(name, ".in"))
}

func safePath(p string) bool { return toolchain.ValidPath(p) }

// IsInputPath identifies dependency-control files for an authorized sparse
// checkout. It is not a declaration that the file's ecosystem can be fixed.
func IsInputPath(p string) bool { return safePath(p) && dependencyControlFile(path.Base(p)) }

func digest(data []byte) string { return toolchain.Hash(data) }

func gitOutput(ctx context.Context, root, home string, args ...string) ([]byte, error) {
	return runGit(ctx, root, home, nil, args...)
}

func runGit(ctx context.Context, root, home string, input []byte, args ...string) ([]byte, error) {
	return gitexec.Run(ctx, gitexec.Config{Dir: root, Home: home, LocalOnly: true, StdoutLimit: MaxPatchBytes + 1}, input, args...)
}

func parseTreePaths(listing []byte) []string {
	var out []string
	for _, entry := range strings.Split(string(listing), "\x00") {
		if entry == "" {
			continue
		}
		if _, p, ok := strings.Cut(entry, "\t"); ok {
			out = append(out, p)
		} else {
			out = append(out, entry)
		}
	}
	return out
}

type treeBlob struct {
	path string
	oid  string
}

func readCommittedBlobs(ctx context.Context, source, home, sha string, paths []string) (map[string][]byte, error) {
	if len(paths) == 0 {
		return map[string][]byte{}, nil
	}
	args := append([]string{"ls-tree", "-z", sha, "--"}, paths...)
	listing, err := gitOutput(ctx, source, home, args...)
	if err != nil {
		return nil, err
	}
	oids := make(map[string]string, len(paths))
	for _, entry := range strings.Split(string(listing), "\x00") {
		if entry == "" {
			continue
		}
		meta, filePath, ok := strings.Cut(entry, "\t")
		if !ok {
			continue
		}
		if !strings.HasPrefix(meta, "100644 blob ") {
			return nil, fmt.Errorf("dependency input %q must be a tracked regular non-executable file", filePath)
		}
		oids[filePath] = strings.TrimPrefix(meta, "100644 blob ")
	}
	ordered := make([]treeBlob, 0, len(paths))
	var batchInput bytes.Buffer
	for _, p := range paths {
		oid, ok := oids[p]
		if !ok {
			return nil, fmt.Errorf("dependency input %q must be a tracked regular non-executable file", p)
		}
		ordered = append(ordered, treeBlob{path: p, oid: oid})
		batchInput.WriteString(oid)
		batchInput.WriteByte('\n')
	}
	raw, err := gitexec.Run(ctx, gitexec.Config{
		Dir: source, Home: home, LocalOnly: true, StdoutLimit: MaxInputBytes + MaxFiles*128,
	}, batchInput.Bytes(), "cat-file", "--batch")
	if err != nil {
		return nil, fmt.Errorf("read dependency inputs: %w", err)
	}
	return parseCatFileBatch(raw, ordered)
}

func parseCatFileBatch(raw []byte, ordered []treeBlob) (map[string][]byte, error) {
	files := make(map[string][]byte, len(ordered))
	offset := 0
	total := 0
	for _, item := range ordered {
		nl := bytes.IndexByte(raw[offset:], '\n')
		if nl < 0 {
			return nil, fmt.Errorf("read dependency input %s: truncated git batch output", item.path)
		}
		header := string(raw[offset : offset+nl])
		offset += nl + 1
		parts := strings.Split(header, " ")
		if len(parts) != 3 || parts[1] != "blob" {
			return nil, fmt.Errorf("read dependency input %s: missing blob", item.path)
		}
		size, err := strconv.Atoi(parts[2])
		if err != nil || size < 0 || size > MaxFileBytes {
			return nil, fmt.Errorf("dependency input %q is too large or invalid", item.path)
		}
		total += size
		if total > MaxInputBytes {
			return nil, errors.New("dependency inputs exceed the batch size limit")
		}
		if offset+size+1 > len(raw) {
			return nil, fmt.Errorf("read dependency input %s: truncated blob data", item.path)
		}
		data := raw[offset : offset+size]
		offset += size + 1
		if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			return nil, fmt.Errorf("dependency input %q is too large or binary", item.path)
		}
		files[item.path] = data
	}
	return files, nil
}

// MultiBackend dispatches unit validation, generation, and verification to the
// manager-specific adapter while keeping shared engine invariants intact.
type MultiBackend struct {
	NPM    *NPMBackend
	Maven  *MavenBackend
	Python *PythonBackend
}

func (m MultiBackend) backendFor(manager string) (Backend, error) {
	switch manager {
	case "npm":
		if m.NPM == nil {
			return nil, errors.New("npm remediation backend is unavailable")
		}
		return *m.NPM, nil
	case "maven":
		if m.Maven == nil {
			return nil, errors.New("maven remediation backend is unavailable")
		}
		return *m.Maven, nil
	case "python":
		if m.Python == nil {
			return nil, errors.New("python remediation backend is unavailable")
		}
		return *m.Python, nil
	default:
		return nil, fmt.Errorf("unsupported remediation manager %q", manager)
	}
}

func (m MultiBackend) Validate(u Unit) error {
	b, err := m.backendFor(u.Manager)
	if err != nil {
		return err
	}
	return b.Validate(u)
}

func (m MultiBackend) Generate(ctx context.Context, root string, u Unit) (UnitResult, error) {
	b, err := m.backendFor(u.Manager)
	if err != nil {
		return UnitResult{}, err
	}
	return b.Generate(ctx, root, u)
}

func (m MultiBackend) Verify(ctx context.Context, root string, u Unit, result UnitResult) (Verification, error) {
	b, err := m.backendFor(u.Manager)
	if err != nil {
		return Verification{}, err
	}
	return b.Verify(ctx, root, u, result)
}

// DiscoverManifests discovers supported npm, Maven, and Python manifests at sha.
func DiscoverManifests(ctx context.Context, repository, sha string) ([]string, error) {
	return discoverManifestsMatching(ctx, repository, sha, func(file string) bool {
		base := path.Base(file)
		return base == "package.json" || base == "pom.xml" || IsPythonRequirementsName(base)
	}, "too many dependency modules; narrow the selected manifest paths")
}

func discoverManifestsMatching(ctx context.Context, repository, sha string, keep func(string) bool, limitErr string) ([]string, error) {
	if !validSHA(sha) {
		return nil, errors.New("full commit SHA required")
	}
	home, err := os.MkdirTemp("", "hibou-module-discovery-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	out, err := gitOutput(ctx, repository, home, "ls-tree", "-r", "--name-only", "-z", sha)
	if err != nil {
		return nil, err
	}
	var manifests []string
	for _, file := range strings.Split(string(out), "\x00") {
		if !safePath(file) || !keep(file) || hasSkippedDir(file) {
			continue
		}
		manifests = append(manifests, file)
		if len(manifests) > MaxUnits {
			return nil, errors.New(limitErr)
		}
	}
	slices.Sort(manifests)
	return manifests, nil
}

func hasSkippedDir(file string) bool {
	wrapped := "/" + file
	for _, skip := range []string{"/node_modules/", "/vendor/", "/target/", "/build/", "/.venv/", "/venv/", "/testdata/", "/.git/"} {
		if strings.Contains(wrapped, skip) {
			return true
		}
	}
	return false
}

func prepareManifestUnit(
	ctx context.Context, repository, sha, manager, manifest string,
	selected []string, level string,
	parse func([]byte) ([]depSpec, error),
	match MatchPackages,
) (Unit, error) {
	if !validSHA(sha) || !safePath(manifest) {
		return Unit{}, errors.New("invalid remediation source target")
	}
	if match == nil {
		return Unit{}, ErrAdvisoryEvidence
	}
	if _, err := parseUpgradeLevel(level); err != nil {
		return Unit{}, err
	}
	home, err := os.MkdirTemp("", "hibou-remediation-prepare-")
	if err != nil {
		return Unit{}, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	blobs, err := readCommittedBlobs(ctx, repository, home, sha, []string{manifest})
	if err != nil {
		return Unit{}, err
	}
	raw := blobs[manifest]
	deps, err := parse(raw)
	if err != nil {
		return Unit{}, err
	}
	purls := make([]string, 0, len(deps))
	for _, d := range deps {
		purls = append(purls, d.Purl)
	}
	matches, err := checkedMatches(ctx, match, purls)
	if err != nil {
		return Unit{}, fmt.Errorf("%w: %w", ErrAdvisoryEvidence, err)
	}
	sys, hasSys := managerSemverSystem(manager)
	ids := map[string]bool{}
	var direct []DirectPackage
	var unitAdvisories []PackageAdvisory
	seenUnitAdv := map[string]bool{}
	seenDirect := map[string]bool{}
	for _, d := range deps {
		entry := matches[d.Purl]
		hasSelected := false
		for _, a := range entry.Advisories {
			if !a.active() {
				continue
			}
			if len(selected) == 0 || slices.Contains(selected, a.CanonicalID) {
				if _, err := a.OSV(); err != nil {
					return Unit{}, fmt.Errorf("%w: %w", ErrAdvisoryEvidence, err)
				}
				ids[a.CanonicalID] = true
				hasSelected = true
			}
		}
		if hasSelected && !seenDirect[d.Name] {
			seenDirect[d.Name] = true
			pkgAdvs := packageAdvisoriesFromMatch(entry, selected, "", manager, d.Name)
			for _, adv := range pkgAdvs {
				if !seenUnitAdv[adv.ID] {
					seenUnitAdv[adv.ID] = true
					unitAdvisories = append(unitAdvisories, adv)
				}
			}
			minSafe := ""
			if hasSys {
				minSafe = computeMinSafeVersion(manager, d.Name, d.Version, entry.Advisories, selected, sys)
			}
			pkg := DirectPackage{
				Name:             d.Name,
				Version:          d.Version,
				CanSelectVersion: true,
				MinSafeVersion:   minSafe,
				Advisories:       pkgAdvs,
			}
			if freshRecommendation(entry.Signals) {
				pkg.RecommendedVersion = entry.Signals.RecommendedVersion
				pkg.RecommendationFetchedAt = entry.Signals.FetchedAt
			}
			direct = append(direct, pkg)
		}
	}
	var vulns []string
	for id := range ids {
		vulns = append(vulns, id)
	}
	slices.Sort(vulns)
	if len(vulns) == 0 {
		return Unit{}, errors.New("no actionable selected advisories in this committed module")
	}
	slices.SortFunc(direct, func(a, b DirectPackage) int { return strings.Compare(a.Name, b.Name) })
	sortPackageAdvisories(unitAdvisories)
	return Unit{
		ID:             manifest,
		Manager:        manager,
		Manifest:       manifest,
		RequiredFiles:  []string{manifest},
		WritableFiles:  []string{manifest},
		Vulns:          vulns,
		UpgradeLevel:   level,
		InputSHA256:    map[string]string{manifest: digest(raw)},
		DirectPackages: direct,
		Advisories:     unitAdvisories,
	}, nil
}

func partitionVersionTargets(targets []VersionTarget, normalize func(string) string) (upgrades, skips []VersionTarget, skipNames map[string]bool) {
	skipNames = make(map[string]bool)
	for _, t := range targets {
		if t.Mode == "skip" {
			name := t.Name
			if normalize != nil {
				name = normalize(name)
			}
			skips = append(skips, t)
			if name != "" {
				skipNames[name] = true
			}
			continue
		}
		upgrades = append(upgrades, t)
	}
	return upgrades, skips, skipNames
}

func partialTargetNames(upgrades []VersionTarget, normalize func(string) string) map[string]bool {
	partialNames := make(map[string]bool)
	for _, t := range upgrades {
		if !t.AllowPartial {
			continue
		}
		name := t.Name
		if normalize != nil {
			name = normalize(name)
		}
		if name != "" {
			partialNames[name] = true
		}
	}
	return partialNames
}

func plannerFreezeTargets(upgrades, skips []VersionTarget) []VersionTarget {
	out := slices.Clone(skips)
	for _, t := range upgrades {
		if t.AllowPartial && t.Name != "" {
			out = append(out, VersionTarget{Name: t.Name, Mode: "skip"})
		}
	}
	return out
}

func validateDirectTargets(
	ctx context.Context, u Unit, deps []depSpec, sys semver.System,
	buildPURL func(name, version string) (string, error), match MatchPackages,
) error {
	if len(u.VersionTargets) == 0 {
		return nil
	}
	level, err := parseUpgradeLevel(u.UpgradeLevel)
	if err != nil {
		return err
	}
	byName := make(map[string]depSpec, len(deps))
	for _, d := range deps {
		byName[d.Name] = d
	}
	var purls []string
	var baselinePurls []string
	gossipTargets := map[string]string{}
	seen := map[string]bool{}
	for _, target := range u.VersionTargets {
		if target.Name == "" || seen[target.Name] {
			return fmt.Errorf("invalid version target for %s", target.Name)
		}
		seen[target.Name] = true
		cur, exists := byName[target.Name]
		if !exists {
			return fmt.Errorf("requested target %s is not a dependency in %s", target.Name, u.Manifest)
		}
		if target.Mode == "skip" {
			if target.AllowPartial {
				return errors.New("partial remediation requires an explicit exact version target")
			}
			if target.Version != "" && target.Version != cur.Version {
				return fmt.Errorf("skipped target %s version must match baseline %s", target.Name, cur.Version)
			}
			continue
		}
		if target.AllowPartial && target.Mode != "exact" {
			return errors.New("partial remediation requires an explicit exact version target")
		}
		if target.Version == "" || (target.Mode != "exact" && target.Mode != "gossip") {
			return fmt.Errorf("invalid version target for %s", target.Name)
		}
		parsedTarget, err := sys.Parse(target.Version)
		if err != nil {
			return fmt.Errorf("invalid target version %q for %s", target.Version, target.Name)
		}
		if isPrereleaseForManager(u.Manager, target.Version, parsedTarget) && !target.AllowPrerelease {
			return fmt.Errorf("prerelease target %s@%s requires explicit consent", target.Name, target.Version)
		}
		cmp, diff, err := sys.Difference(cur.Version, target.Version)
		if err != nil || cmp >= 0 || !level.Allows(diff) {
			return fmt.Errorf("target %s@%s violates %s upgrade ceiling from %s", target.Name, target.Version, u.UpgradeLevel, cur.Version)
		}
		p, err := buildPURL(target.Name, target.Version)
		if err != nil {
			return err
		}
		purls = append(purls, p)
		if target.Mode == "gossip" {
			baselinePurls = append(baselinePurls, cur.Purl)
			gossipTargets[cur.Purl] = target.Version
		}
	}
	if len(baselinePurls) > 0 {
		baseMatches, err := checkedMatches(ctx, match, baselinePurls)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrAdvisoryEvidence, err)
		}
		for curPurl, targetVer := range gossipTargets {
			signal := baseMatches[curPurl].Signals
			if !freshRecommendation(signal) || signal.RecommendedVersion != targetVer {
				return errors.New("deps.dev suggestion is missing, stale or changed; refresh the draft")
			}
		}
	}
	if len(purls) == 0 {
		return nil
	}
	matches, err := checkedMatches(ctx, match, purls)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAdvisoryEvidence, err)
	}
	for _, p := range purls {
		if matches[p].Decision != "allow" {
			return fmt.Errorf("package policy did not approve target %s: %s", p, matches[p].Reason)
		}
	}
	return nil
}

func verifyDepsGraph(
	ctx context.Context, u Unit, before, after []depSpec,
	sys semver.System, match MatchPackages,
) (Verification, error) {
	if len(before) == 0 {
		return Verification{}, errors.New("verification has no baseline dependency graph")
	}
	level, err := parseUpgradeLevel(u.UpgradeLevel)
	if err != nil {
		return Verification{}, err
	}
	upgradeTargets, _, skipNames := partitionVersionTargets(u.VersionTargets, nil)
	partialNames := partialTargetNames(upgradeTargets, nil)
	beforeByName := make(map[string]depSpec, len(before))
	beforePurls := make(map[string]bool, len(before))
	for _, d := range before {
		beforeByName[d.Name] = d
		beforePurls[d.Purl] = true
	}
	afterByName := make(map[string]depSpec, len(after))
	for _, d := range after {
		afterByName[d.Name] = d
		if old, ok := beforeByName[d.Name]; ok && old.Version != d.Version {
			cmp, diff, err := sys.Difference(old.Version, d.Version)
			if err != nil || cmp > 0 || !level.Allows(diff) {
				return Verification{}, fmt.Errorf("resolved upgrade for %s violates the requested upgrade level", d.Name)
			}
		}
	}
	for name := range beforeByName {
		if _, ok := afterByName[name]; !ok {
			return Verification{}, fmt.Errorf("baseline dependency %s was removed from %s", name, u.Manifest)
		}
	}
	for name := range skipNames {
		oldPkg, hadOld := beforeByName[name]
		afterPkg, hasAfter := afterByName[name]
		if !hadOld || !hasAfter || afterPkg.Version != oldPkg.Version {
			return Verification{}, fmt.Errorf("skipped package %s was modified", name)
		}
	}
	for _, target := range upgradeTargets {
		pkg, ok := afterByName[target.Name]
		if !ok || pkg.Version != target.Version {
			return Verification{}, fmt.Errorf("resolved version for %s does not equal requested target %s", target.Name, target.Version)
		}
	}
	all := append(append([]depSpec(nil), before...), after...)
	purls := make([]string, 0, len(all))
	for _, d := range all {
		purls = append(purls, d.Purl)
	}
	matches, err := checkedMatches(ctx, match, purls)
	if err != nil {
		return Verification{}, fmt.Errorf("%w: %w", ErrAdvisoryEvidence, err)
	}
	beforeVulns := map[string]int{}
	for _, d := range before {
		for _, a := range matches[d.Purl].Advisories {
			if a.active() {
				beforeVulns[d.Name+"\x00"+a.CanonicalID]++
			}
		}
	}
	afterVulns := map[string]int{}
	for _, d := range after {
		entry := matches[d.Purl]
		if !beforePurls[d.Purl] && entry.Decision != "allow" {
			return Verification{}, fmt.Errorf("package policy did not approve %s: %s", d.Name, entry.Reason)
		}
		for _, a := range entry.Advisories {
			if !a.active() {
				continue
			}
			if slices.Contains(u.Vulns, a.CanonicalID) && !skipNames[d.Name] && !partialNames[d.Name] {
				return Verification{}, fmt.Errorf("selected advisory %s remains in updated manifest", a.CanonicalID)
			}
			key := d.Name + "\x00" + a.CanonicalID
			afterVulns[key]++
			if afterVulns[key] > beforeVulns[key] {
				return Verification{}, fmt.Errorf("new advisory %s introduced in updated manifest", a.CanonicalID)
			}
		}
	}
	return Verification{DependencyFilesConsistent: true, SelectedVulnsAddressed: true, NoIntroducedVulns: true}, nil
}

func computeDepUpdates(before, after []depSpec) []Update {
	beforeByName := make(map[string]depSpec, len(before))
	for _, d := range before {
		beforeByName[d.Name] = d
	}
	afterByName := make(map[string]depSpec, len(after))
	var updates []Update
	for _, d := range after {
		afterByName[d.Name] = d
		if old, ok := beforeByName[d.Name]; ok && old.Version != d.Version {
			updates = append(updates, Update{Name: d.Name, From: old.Version, To: d.Version})
		} else if !ok {
			updates = append(updates, Update{Name: d.Name, From: "", To: d.Version})
		}
	}
	for _, d := range before {
		if _, ok := afterByName[d.Name]; !ok {
			updates = append(updates, Update{Name: d.Name, From: d.Version, To: ""})
		}
	}
	slices.SortFunc(updates, func(a, b Update) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.From+a.To, b.From+b.To)
	})
	return updates
}

package remediation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/hibouhq/hibou/internal/toolchain"
)

// ErrManagedExecutionUnavailable is deliberately independent of controller
// heartbeats: a retired executor must not reactivate an unapproved backend.
var ErrManagedExecutionUnavailable = errors.New("managed Kubernetes execution is disabled; configure the approved ADR-056 workload profile and controller")

// ManagedInput is controller-created, never accepted directly from an API caller.
type ManagedInput struct {
	Operation          string              `json:"operation"`
	Profile            string              `json:"profile"`
	BaseSHA            string              `json:"base_sha"`
	Units              []Unit              `json:"units,omitempty"`
	Vulns              []string            `json:"vulns,omitempty"`
	Tool               Tool                `json:"tool"`
	Profiles           []toolchain.Profile `json:"-"`
	AllowedRegistries  map[string][]string `json:"-"`
	FallbackRegistries map[string]string   `json:"fallback_registries,omitempty"`
	Candidate          *ManagedResult      `json:"candidate,omitempty"`
}

type ManagedModule struct {
	Manifest    string `json:"manifest"`
	Unit        *Unit  `json:"unit,omitempty"`
	Unavailable string `json:"unavailable,omitempty"`
}

type ManagedResult struct {
	Modules     []ManagedModule   `json:"modules,omitempty"`
	Artifact    *Artifact         `json:"artifact,omitempty"`
	Error       string            `json:"error,omitempty"`
	Files       map[string][]byte `json:"files,omitempty"`
	Unavailable string            `json:"unavailable,omitempty"`
}

type ManagedSnapshot struct {
	SourceSHA string            `json:"source_sha"`
	Files     map[string][]byte `json:"files"`
}

type ManagedWorkload struct {
	Input    ManagedInput    `json:"input"`
	Snapshot ManagedSnapshot `json:"snapshot"`
}

func ValidateManagedArtifact(request ManagedInput, a *Artifact) error {
	if a == nil || a.BaseSHA != request.BaseSHA || len(a.Patch) == 0 || len(a.Patch) > MaxPatchBytes || !utf8.Valid(a.Patch) ||
		len(a.Changes) == 0 || len(a.Changes) > MaxFiles || len(a.Verification) != len(request.Units) || len(a.Units) != len(request.Units) {
		return errors.New("isolated executor returned an incomplete artifact")
	}
	if digest(a.Patch) != a.SHA256 {
		return errors.New("artifact patch digest mismatch")
	}
	for _, v := range a.Verification {
		if !v.DependencyFilesConsistent || !v.SelectedVulnsAddressed || !v.NoIntroducedVulns {
			return errors.New("isolated executor did not verify every selected unit")
		}
	}
	writable := map[string]bool{}
	for _, u := range request.Units {
		for _, file := range u.WritableFiles {
			writable[file] = true
		}
	}
	seen := map[string]bool{}
	for _, change := range a.Changes {
		if !safePath(change.Path) || !writable[change.Path] || seen[change.Path] || len(change.Before) != 64 || len(change.After) != 64 {
			return errors.New("artifact changes escape selected verified dependency files")
		}
		seen[change.Path] = true
	}
	for i, u := range request.Units {
		if a.Units[i].ID != u.ID {
			return errors.New("artifact units differ from selected draft")
		}
	}
	return nil
}

func ValidateManagedFiles(a *Artifact, files map[string][]byte) error {
	if a == nil || len(files) != len(a.Changes) {
		return errors.New("complete publication files are missing")
	}
	var total int
	for _, change := range a.Changes {
		data, exists := files[change.Path]
		if !exists || len(data) > MaxFileBytes {
			return errors.New("publication file missing or oversized")
		}
		total += len(data)
		if digest(data) != change.After {
			return errors.New("publication file digest mismatch")
		}
	}
	if total > MaxInputBytes {
		return errors.New("publication files exceed size limit")
	}
	return nil
}

// ExecuteManaged is only for a fixed, operator-built isolated executor image.
// The controller API must never call this in its own process.
func ExecuteManaged(ctx context.Context, input ManagedInput, repository, scratch string, match MatchPackages, registry *http.Client, planner ManifestPlanner) (*ManagedResult, error) {
	return ExecuteManagedMulti(ctx, input, repository, scratch, match, registry, planner, nil, nil)
}

// ExecuteManagedMulti dispatches npm, Maven, and Python units inside a
// fixed, isolated executor image without leaking server credentials.
func ExecuteManagedMulti(
	ctx context.Context,
	input ManagedInput,
	repository, scratch string,
	match MatchPackages,
	registry *http.Client,
	npmPlanner ManifestPlanner,
	mavenPlanner MavenPlanner,
	pythonPlanner PythonPlanner,
) (*ManagedResult, error) {
	if os.Geteuid() == 0 {
		return nil, errors.New("managed execution requires a non-root workload")
	}
	hasNPM := false
	for _, u := range input.Units {
		if u.Manager == "npm" {
			hasNPM = true
			break
		}
	}
	if !filepath.IsAbs(scratch) || scratch == "/" || match == nil || registry == nil || (hasNPM && input.Tool.RuntimePath == "") {
		return nil, errors.New("managed executor requires an approved runtime and private scratch")
	}
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		return nil, err
	}
	home, err := os.MkdirTemp(scratch, "hibou-profile-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	if hasNPM {
		if err := input.Tool.Run(ctx, home, home, "--version"); err != nil {
			return nil, fmt.Errorf("approved toolchain unavailable: %w", err)
		}
	}
	npmBackend := NPMBackend{Tool: input.Tool, Match: match, Planner: npmPlanner, RegistryClient: registry}
	backend := MultiBackend{
		NPM:    &npmBackend,
		Maven:  &MavenBackend{Match: match, Planner: mavenPlanner, RegistryURL: "https://repo.maven.apache.org/maven2", HTTPClient: registry},
		Python: &PythonBackend{Match: match, Planner: pythonPlanner, RegistryURL: "https://pypi.org/simple", HTTPClient: registry},
	}
	switch input.Operation {
	case "generate":
		artifact, files, err := (Engine{Backend: backend, TempDir: scratch}).GenerateWithFiles(ctx, Request{
			Repository: repository, BaseSHA: input.BaseSHA, Units: input.Units,
		})
		if err != nil {
			return nil, err
		}
		return &ManagedResult{Artifact: artifact, Files: files}, nil
	case "verify":
		if input.Candidate == nil {
			return nil, errors.New("independent verification requires a candidate")
		}
		if err := VerifyManagedCandidate(ctx, repository, input, input.Candidate, npmBackend, hasNPM); err != nil {
			return nil, err
		}
		return input.Candidate, nil
	default:
		return nil, errors.New("unknown managed operation")
	}
}

func managedArtifactFiles(ctx context.Context, repository, scratch string, a Artifact) (map[string][]byte, error) {
	root, err := os.MkdirTemp(scratch, "hibou-publication-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(root) }()
	return verifyPatchContents(ctx, repository, root, a)
}

// Ancestor controls affect nested projects even when their own lockfile is
// independent. Do not silently drop them when creating a sparse unit workspace.
func managedNPMControlReason(manifest string, paths []string) string {
	module := path.Dir(manifest)
	for _, file := range paths {
		switch path.Base(file) {
		case ".npmrc", ".yarnrc", ".yarnrc.yml":
			parent := path.Dir(file)
			if parent == "." || parent == module || strings.HasPrefix(module, parent+"/") {
				return "Managed npm profile does not support ancestor registry control " + file
			}
		}
	}
	return ""
}

// PrepareManagedModules runs bounded committed-data discovery, not native
// dependency tooling. It may run in the trusted controller, never a Job.
func PrepareManagedModules(ctx context.Context, repository string, input ManagedInput, snapshot ManagedSnapshot, match MatchPackages) (*ManagedResult, error) {
	if snapshot.SourceSHA != input.BaseSHA || match == nil {
		return nil, errors.New("managed discovery source/evidence mismatch")
	}
	if err := toolchain.ValidateCatalog(input.Profiles); err != nil {
		return nil, err
	}
	manifests, err := DiscoverManifests(ctx, repository, input.BaseSHA)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(snapshot.Files))
	for name := range snapshot.Files {
		paths = append(paths, name)
	}
	slices.Sort(paths)
	effectiveAllowed := func(eco string) []string {
		if input.AllowedRegistries != nil {
			return input.AllowedRegistries[eco]
		}
		switch eco {
		case "npm":
			if origin := strings.TrimSpace(input.Tool.RegistryOrigin); origin != "" {
				return []string{origin}
			}
			return []string{publicNPMOrigin}
		case "maven":
			return []string{publicMavenOrigin}
		case "pypi":
			return []string{publicPyPIOrigin}
		default:
			return nil
		}
	}
	result := &ManagedResult{Modules: []ManagedModule{}}
	if len(manifests) == 0 {
		result.Unavailable = "No supported npm, Maven (pom.xml), or Python (requirements*.txt) modules exist at the pinned source."
	}
	for _, manifest := range manifests {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var unit Unit
		var prepErr error
		switch {
		case path.Base(manifest) == "pom.xml":
			allowedMaven := effectiveAllowed("maven")
			origin, regErr := DetectMavenRegistryOrigin(snapshot.Files[manifest], allowedMaven, input.FallbackRegistries["maven"])
			if regErr != nil {
				prepErr = regErr
			} else {
				unit, prepErr = (MavenBackend{Match: match, AllowedOrigins: []string{origin}}).Prepare(ctx, repository, input.BaseSHA, manifest, input.Vulns, "patch")
				if prepErr == nil {
					unit.RegistryOrigin = origin
				}
			}
		case IsPythonRequirementsName(path.Base(manifest)):
			allowedPyPI := effectiveAllowed("pypi")
			origin, regErr := DetectPythonRegistryOrigin(snapshot.Files[manifest], allowedPyPI, input.FallbackRegistries["pypi"])
			if regErr != nil {
				prepErr = regErr
			} else {
				unit, prepErr = (PythonBackend{Match: match, AllowedOrigins: []string{origin}}).Prepare(ctx, repository, input.BaseSHA, manifest, input.Vulns, "patch")
				if prepErr == nil {
					unit.RegistryOrigin = origin
				}
			}
		default:
			var npmrcOrigin string
			if input.AllowedRegistries != nil {
				var reason string
				npmrcOrigin, reason = InspectManagedNPMControls(manifest, snapshot.Files, effectiveAllowed("npm"))
				if reason != "" {
					result.Modules = append(result.Modules, ManagedModule{Manifest: manifest, Unavailable: reason})
					continue
				}
			} else if reason := managedNPMControlReason(manifest, paths); reason != "" {
				result.Modules = append(result.Modules, ManagedModule{Manifest: manifest, Unavailable: reason})
				continue
			}
			profile, selection, selErr := toolchain.Select(input.Profiles, snapshot.Files, manifest)
			if selErr != nil {
				result.Modules = append(result.Modules, ManagedModule{Manifest: manifest, Unavailable: selErr.Error()})
				continue
			}
			allowedNPM := effectiveAllowed("npm")
			lockPath := path.Join(path.Dir(manifest), "package-lock.json")
			lockData, hasLock := snapshot.Files[lockPath]
			origin := input.Tool.RegistryOrigin
			if hasLock {
				detectedOrigin, regErr := DetectNPMRegistryOrigin(lockData, allowedNPM, npmrcOrigin, input.FallbackRegistries["npm"])
				if regErr != nil {
					result.Modules = append(result.Modules, ManagedModule{Manifest: manifest, Unavailable: regErr.Error()})
					continue
				}
				origin = detectedOrigin
			}
			tool := ProfileTool(profile, origin)
			backend := NPMBackend{Tool: tool, Match: match, AllowedOrigins: allowedNPM}
			unit, prepErr = backend.PrepareMetadata(ctx, repository, input.BaseSHA, manifest, input.Vulns, "patch")
			if prepErr == nil {
				unit.RegistryOrigin = origin
				unit.Toolchain = &selection
				for name, hash := range selection.InputSHA256 {
					if !slices.Contains(unit.RequiredFiles, name) {
						unit.RequiredFiles = append(unit.RequiredFiles, name)
					}
					unit.InputSHA256[name] = hash
				}
				slices.Sort(unit.RequiredFiles)
			}
		}
		module := ManagedModule{Manifest: manifest}
		if prepErr != nil {
			module.Unavailable = prepErr.Error()
		} else {
			module.Unit = &unit
		}
		result.Modules = append(result.Modules, module)
	}
	return result, nil
}

func ProfileTool(profile toolchain.Profile, registry string) Tool {
	return Tool{
		Path: profile.NPMPath, VersionOutput: profile.NPMVersion, PATH: profile.ToolPath,
		RuntimePath: profile.NodePath, RuntimeVersionOutput: profile.NodeVersion, RegistryOrigin: registry,
	}
}

// SelectManagedSnapshot excludes unselected modules and their configuration
// (which may contain secrets) from generation/verification workloads.
func SelectManagedSnapshot(snapshot ManagedSnapshot, units []Unit) (ManagedSnapshot, error) {
	selected := ManagedSnapshot{SourceSHA: snapshot.SourceSHA, Files: map[string][]byte{}}
	if len(units) == 0 || len(units) > MaxUnits {
		return selected, errors.New("managed execution requires selected resolution units")
	}
	for _, unit := range units {
		for _, name := range unit.RequiredFiles {
			data, exists := snapshot.Files[name]
			if !exists || !IsInputPath(name) || unit.InputSHA256[name] != digest(data) {
				return selected, errors.New("selected source differs from committed discovery hashes")
			}
			selected.Files[name] = data
		}
	}
	return selected, nil
}

func CaptureManagedSnapshot(ctx context.Context, repository, sha string) (ManagedSnapshot, error) {
	result := ManagedSnapshot{SourceSHA: sha, Files: map[string][]byte{}}
	if !validSHA(sha) {
		return result, errors.New("managed source requires a full immutable SHA")
	}
	home, err := os.MkdirTemp("", "hibou-snapshot-")
	if err != nil {
		return result, err
	}
	defer func() { _ = os.RemoveAll(home) }()
	listing, err := gitOutput(ctx, repository, home, "ls-tree", "-r", "--name-only", "-z", sha)
	if err != nil {
		return result, err
	}
	var want []string
	for _, file := range strings.Split(string(listing), "\x00") {
		if !IsInputPath(file) {
			continue
		}
		if len(want) >= MaxFiles {
			return result, errors.New("managed source contains too many dependency files")
		}
		want = append(want, file)
	}
	blobs, err := readCommittedBlobs(ctx, repository, home, sha, want)
	if err != nil {
		return result, err
	}
	result.Files = blobs
	return result, nil
}

// MaterializeManagedSnapshot gives the existing Git-based engine a disposable
// local commit. Its synthetic SHA is never used as the forge/publication SHA.
func MaterializeManagedSnapshot(ctx context.Context, snapshot ManagedSnapshot, scratch string) (string, string, func(), error) {
	if !validSHA(snapshot.SourceSHA) || len(snapshot.Files) == 0 || len(snapshot.Files) > MaxFiles {
		return "", "", nil, errors.New("invalid or empty managed snapshot")
	}
	root, err := os.MkdirTemp(scratch, "hibou-input-")
	if err != nil {
		return "", "", nil, err
	}
	home, err := os.MkdirTemp(scratch, "hibou-input-home-")
	if err != nil {
		_ = os.RemoveAll(root)
		return "", "", nil, err
	}
	cleanup := func() {
		_ = os.RemoveAll(root)
		_ = os.RemoveAll(home)
	}
	fail := func(err error) (string, string, func(), error) {
		cleanup()
		return "", "", nil, err
	}
	total := 0
	for file, data := range snapshot.Files {
		total += len(data)
		if !IsInputPath(file) || len(data) > MaxFileBytes || total > MaxInputBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
			return fail(errors.New("invalid managed snapshot dependency file"))
		}
		target := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return fail(err)
		}
	}
	if _, err := gitOutput(ctx, root, home, "init", "--quiet"); err != nil {
		return fail(err)
	}
	if _, err := gitOutput(ctx, root, home, "add", "--", "."); err != nil {
		return fail(err)
	}
	tree, err := gitOutput(ctx, root, home, "write-tree")
	if err != nil {
		return fail(err)
	}
	commit, err := gitOutput(ctx, root, home, "-c", "user.name=Hibou", "-c", "user.email=workload@hibou.invalid", "commit-tree", strings.TrimSpace(string(tree)), "-m", "Dependency input snapshot")
	if err != nil {
		return fail(err)
	}
	return root, strings.TrimSpace(string(commit)), cleanup, nil
}

// VerifyManagedCandidate never accepts a worker's verification booleans as
// evidence. The controller repeats patch/hash/graph/policy checks without
// native tools; a fresh verification workload additionally runs npm ci.
func VerifyManagedCandidate(ctx context.Context, repository string, input ManagedInput, result *ManagedResult, backend NPMBackend, native bool) error {
	if result == nil || result.Artifact == nil || result.Error != "" || result.Unavailable != "" {
		return errors.New("managed candidate is incomplete or failed")
	}
	artifact := result.Artifact
	if err := ValidateManagedArtifact(input, artifact); err != nil {
		return err
	}
	if err := ValidateManagedFiles(artifact, result.Files); err != nil {
		return err
	}
	tempRoot, err := os.MkdirTemp("", "hibou-candidate-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tempRoot) }()
	reconstructed, err := managedArtifactFiles(ctx, repository, tempRoot, *artifact)
	if err != nil {
		return err
	}
	for name, data := range result.Files {
		if !bytes.Equal(data, reconstructed[name]) {
			return errors.New("candidate files differ from patch reconstruction")
		}
	}
	for i, unit := range input.Units {
		if unit.Manager == "npm" && managedNPMControlReason(unit.Manifest, unit.RequiredFiles) != "" {
			return errors.New("candidate includes unapproved manager/runtime controls")
		}
		for _, name := range unit.RequiredFiles {
			if !IsInputPath(name) {
				return errors.New("candidate contains unsafe dependency input")
			}
		}
		blobs, err := readCommittedBlobs(ctx, repository, tempRoot, input.BaseSHA, unit.RequiredFiles)
		if err != nil {
			return errors.New("candidate source differs from discovery hashes")
		}
		unitDir := filepath.Join(tempRoot, fmt.Sprintf("unit-%d", i))
		for _, name := range unit.RequiredFiles {
			data := blobs[name]
			if unit.InputSHA256[name] != digest(data) {
				return errors.New("candidate source differs from discovery hashes")
			}
			target := filepath.Join(unitDir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(target, data, 0o600); err != nil {
				return err
			}
		}
		writeCandidateFiles := func() error {
			for _, name := range unit.WritableFiles {
				if data, changed := result.Files[name]; changed {
					if err := os.WriteFile(filepath.Join(unitDir, filepath.FromSlash(name)), data, 0o600); err != nil {
						return err
					}
				}
			}
			return nil
		}

		switch unit.Manager {
		case "maven", "python":
			var allowed []string
			if unit.RegistryOrigin != "" {
				allowed = []string{unit.RegistryOrigin}
			}
			parseDeps := func(raw []byte) ([]depSpec, error) {
				return parsePythonRequirementsDepsWithAllowed(raw, allowed)
			}
			verifyManifest := verifyPythonManifestMutationOnlyDeps
			var verifier Backend = PythonBackend{Match: backend.Match, AllowedOrigins: allowed}
			if unit.Manager == "maven" {
				parseDeps = func(raw []byte) ([]depSpec, error) {
					return parseMavenPOMDepsWithAllowed(raw, allowed)
				}
				verifyManifest = verifyMavenManifestMutationOnlyDeps
				verifier = MavenBackend{Match: backend.Match, AllowedOrigins: allowed}
			}
			beforeDeps, err := parseDeps(blobs[unit.Manifest])
			if err != nil {
				return err
			}
			if err := writeCandidateFiles(); err != nil {
				return err
			}
			afterRaw, err := readFileInRoot(unitDir, unit.Manifest)
			if err != nil {
				return err
			}
			if err := verifyManifest(blobs[unit.Manifest], afterRaw); err != nil {
				return fmt.Errorf("independent verification of %s: %w", unit.ID, err)
			}
			afterDeps, err := parseDeps(afterRaw)
			if err != nil {
				return err
			}
			bound := UnitResult{ID: unit.ID, baselineDeps: beforeDeps, RequestedTargets: slices.Clone(unit.VersionTargets)}
			verified, err := verifier.Verify(ctx, unitDir, unit, bound)
			if err != nil {
				return fmt.Errorf("independent verification of %s: %w", unit.ID, err)
			}
			if !verified.DependencyFilesConsistent || !verified.SelectedVulnsAddressed || !verified.NoIntroducedVulns {
				return fmt.Errorf("independent verification of %s was incomplete", unit.ID)
			}
			artifact.Verification[i] = verified
			bound.Updates = computeDepUpdates(beforeDeps, afterDeps)
			artifact.Units[i] = bound
		case "npm":
			unitBackend := backend
			if unit.RegistryOrigin != "" {
				unitBackend.Tool.RegistryOrigin = unit.RegistryOrigin
			}
			expectedOrigin := unitBackend.Tool.RegistryOrigin
			before, err := readNPMProject(unitDir, unit, unitBackend.Tool)
			if err != nil {
				return err
			}
			if err := writeCandidateFiles(); err != nil {
				return err
			}
			afterManifestRaw, err := readFileInRoot(unitDir, unit.Manifest)
			if err != nil {
				return err
			}
			if err := verifyNPMManifestMutationOnlyDeps(blobs[unit.Manifest], afterManifestRaw); err != nil {
				return fmt.Errorf("independent verification of %s: %w", unit.ID, err)
			}
			afterLockRaw, err := readFileInRoot(unitDir, unit.Lockfile)
			if err != nil {
				return err
			}
			if err := verifyNPMLockfileOriginsPreserved(blobs[unit.Lockfile], afterLockRaw, expectedOrigin); err != nil {
				return fmt.Errorf("independent verification of %s: %w", unit.ID, err)
			}
			after, err := readNPMProject(unitDir, unit, unitBackend.Tool)
			if err != nil {
				return err
			}
			bound := UnitResult{ID: unit.ID, baseline: before, RequestedTargets: slices.Clone(unit.VersionTargets), Toolchain: unit.Toolchain}
			var verified Verification
			if native {
				verified, err = unitBackend.Verify(ctx, unitDir, unit, bound)
			} else {
				verified, err = unitBackend.verifyGraph(ctx, unit, bound, after)
			}
			if err != nil {
				return fmt.Errorf("independent verification of %s: %w", unit.ID, err)
			}
			if !verified.DependencyFilesConsistent || !verified.SelectedVulnsAddressed || !verified.NoIntroducedVulns {
				return fmt.Errorf("independent verification of %s was incomplete", unit.ID)
			}
			artifact.Verification[i] = verified
			bound.Updates = computeNPMUpdates(before, after)
			artifact.Units[i] = bound
		default:
			return fmt.Errorf("unsupported remediation manager %q", unit.Manager)
		}
	}
	return nil
}

func ValidateUnitToolchain(snapshot ManagedSnapshot, unit Unit, profiles []toolchain.Profile) (toolchain.Profile, error) {
	if unit.Toolchain == nil {
		return toolchain.Profile{}, errors.New("managed unit has no pinned toolchain selection; prepare a new draft")
	}
	profile, err := toolchain.Resolve(profiles, *unit.Toolchain)
	if err != nil {
		return profile, err
	}
	requirements, err := toolchain.Discover(snapshot.Files, unit.Manifest)
	if err != nil {
		return profile, err
	}
	if !maps.Equal(requirements.InputSHA256, unit.Toolchain.InputSHA256) {
		return profile, errors.New("committed toolchain declarations differ from the prepared selection")
	}
	for file, hash := range requirements.InputSHA256 {
		if unit.InputSHA256[file] != hash {
			return profile, errors.New("toolchain input was omitted from the resolution boundary")
		}
	}
	if err := toolchain.Check(snapshot.Files, unit.Manifest, profile.NodeVersion, profile.NPMVersion); err != nil {
		return profile, err
	}
	return profile, nil
}

// MergeManagedResults is called only after independent verification of every
// unit. It checks the combined patch again and never returns a partial batch.
func MergeManagedResults(ctx context.Context, repository string, input ManagedInput, parts []*ManagedResult) (*ManagedResult, error) {
	if len(parts) != len(input.Units) || len(parts) == 0 {
		return nil, errors.New("managed batch requires a verified result for every unit")
	}
	result := &ManagedResult{Artifact: &Artifact{BaseSHA: input.BaseSHA}, Files: map[string][]byte{}}
	for i, part := range parts {
		perUnit := input
		perUnit.Units = []Unit{input.Units[i]}
		if part == nil || part.Error != "" || part.Unavailable != "" {
			return nil, errors.New("managed batch contains a failed or incomplete unit")
		}
		if err := ValidateManagedArtifact(perUnit, part.Artifact); err != nil {
			return nil, err
		}
		if err := ValidateManagedFiles(part.Artifact, part.Files); err != nil {
			return nil, err
		}
		for file, data := range part.Files {
			if _, duplicate := result.Files[file]; duplicate {
				return nil, errors.New("managed resolution units overlap writable files")
			}
			result.Files[file] = data
		}
		result.Artifact.Patch = append(result.Artifact.Patch, part.Artifact.Patch...)
		result.Artifact.Changes = append(result.Artifact.Changes, part.Artifact.Changes...)
		result.Artifact.Units = append(result.Artifact.Units, part.Artifact.Units...)
		result.Artifact.Verification = append(result.Artifact.Verification, part.Artifact.Verification...)
	}
	slices.SortFunc(result.Artifact.Changes, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	result.Artifact.SHA256 = digest(result.Artifact.Patch)
	if err := ValidateManagedArtifact(input, result.Artifact); err != nil {
		return nil, err
	}
	if err := ValidateManagedFiles(result.Artifact, result.Files); err != nil {
		return nil, err
	}
	reconstructed, err := managedArtifactFiles(ctx, repository, "", *result.Artifact)
	if err != nil {
		return nil, err
	}
	for file, data := range result.Files {
		if !bytes.Equal(data, reconstructed[file]) {
			return nil, errors.New("combined managed patch differs from verified publication files")
		}
	}
	return result, nil
}

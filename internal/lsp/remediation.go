package lsp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/forge"
	"github.com/hibouhq/hibou/internal/remediation"
	"github.com/hibouhq/hibou/internal/remediation/scalibrplan"
)

const remediationCacheCap = 8

type remediationApplyParams struct {
	Root     string               `json:"root"`
	Artifact remediation.Artifact `json:"artifact"`
}

type remediationPrepareParams struct {
	Root         string   `json:"root"`
	ConsentLocal bool     `json:"consent_local"`
	Manifests    []string `json:"manifests,omitempty"`
	Vulns        []string `json:"vulns,omitempty"`
	UpgradeLevel string   `json:"upgrade_level,omitempty"`
}

type remediationPrepared struct {
	ID             string             `json:"id"`
	Root           string             `json:"root"`
	BaseSHA        string             `json:"base_sha"`
	Branch         string             `json:"branch"`
	ManagerVersion string             `json:"manager_version"`
	ManagerPath    string             `json:"manager_path"`
	RuntimeVersion string             `json:"runtime_version"`
	Units          []remediation.Unit `json:"units"`
	Unavailable    []string           `json:"unavailable"`
	ExpiresAt      time.Time          `json:"expires_at"`
}

type remediationGenerateParams struct {
	Root           string                                 `json:"root"`
	ID             string                                 `json:"id"`
	UnitIDs        []string                               `json:"unit_ids"`
	VersionTargets map[string][]remediation.VersionTarget `json:"version_targets,omitempty"`
	UpgradeLevel   string                                 `json:"upgrade_level,omitempty"`
	AllowMajor     bool                                   `json:"allow_major,omitempty"`
}

type localRemediationDraft struct {
	prepared           remediationPrepared
	backend            remediation.Backend
	artifact           *remediation.Artifact
	generated          bool
	generatedUnits     []string
	generatedLevels    map[string]string
	generationDigest   string
	generatedSelection remediationGenerateParams
	lastUsed           time.Time
}

type managedRemediationJob struct {
	ID           string `json:"id"`
	Revision     int    `json:"revision"`
	State        string `json:"state"`
	BaseSHA      string `json:"base_sha"`
	TargetBranch string `json:"target_branch"`
	Error        string `json:"error"`
	Result       struct {
		Modules []struct {
			Unit        *remediation.Unit `json:"unit"`
			Unavailable string            `json:"unavailable"`
		} `json:"modules"`
		Artifact *remediation.Artifact `json:"artifact"`
	} `json:"result"`
}

type managedRemediationReady struct {
	JobID          string               `json:"job_id"`
	Revision       int                  `json:"revision"`
	TargetBranch   string               `json:"target_branch"`
	ProposalBranch string               `json:"proposal_branch"`
	Repository     string               `json:"repository"`
	Artifact       remediation.Artifact `json:"artifact"`
	ref            repoRef
	root           string
	expiresAt      time.Time
	lastUsed       time.Time
}

type managedRemediationParams struct {
	Root           string `json:"root"`
	LocalID        string `json:"local_id"`
	TargetBranch   string `json:"target_branch"`
	ConsentManaged bool   `json:"consent_managed"`
	JobID          string `json:"job_id"`
	Revision       int    `json:"revision"`
	SHA256         string `json:"sha256"`
}

type localToolInspector func(context.Context) (remediation.Tool, error)
type localBackendFactory func(remediation.Tool, remediation.MatchPackages) remediation.NPMBackend

func rpcErrFor(err error) error {
	if err == nil {
		return nil
	}
	var re *rpcError
	if errors.As(err, &re) {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return &rpcError{Code: codeRequestCancelled, Message: err.Error()}
	}
	return &rpcError{Code: codeInvalidRequest, Message: err.Error()}
}

func (s *Server) remediationWorkspace(root string) (*workspace, error) {
	if root == "" {
		return nil, &rpcError{Code: codeInvalidParams, Message: "choose a repository root explicitly"}
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
	}
	cleaned := filepath.Clean(abs)
	for _, ws := range s.allWorkspaces() {
		if filepath.Clean(ws.root) == cleaned {
			return ws, nil
		}
	}
	return nil, &rpcError{Code: codeInvalidParams, Message: "repository is not registered in this language-server session"}
}

func (s *Server) requireAuthorizedAPIClient(msg string) (*apiClient, error) {
	client, err := s.api()
	if err != nil {
		return nil, &rpcError{Code: codeInvalidRequest, Message: err.Error()}
	}
	if client.token == "" {
		return nil, &rpcError{Code: codeInvalidRequest, Message: msg}
	}
	return client, nil
}

func (s *Server) storeLocalDraft(id string, draft *localRemediationDraft) {
	now := time.Now()
	s.remediationMu.Lock()
	defer s.remediationMu.Unlock()
	if s.remediationDrafts == nil {
		s.remediationDrafts = map[string]*localRemediationDraft{}
	}
	for k, entry := range s.remediationDrafts {
		if now.After(entry.prepared.ExpiresAt) {
			delete(s.remediationDrafts, k)
		}
	}
	for len(s.remediationDrafts) >= remediationCacheCap {
		var oldestKey string
		var oldestTime time.Time
		for k, entry := range s.remediationDrafts {
			if oldestKey == "" || entry.lastUsed.Before(oldestTime) {
				oldestKey, oldestTime = k, entry.lastUsed
			}
		}
		delete(s.remediationDrafts, oldestKey)
	}
	draft.lastUsed = now
	s.remediationDrafts[id] = draft
}

func (s *Server) storeManagedArtifact(id string, item *managedRemediationReady) {
	now := time.Now()
	s.remediationMu.Lock()
	defer s.remediationMu.Unlock()
	if s.managedArtifacts == nil {
		s.managedArtifacts = map[string]*managedRemediationReady{}
	}
	for k, entry := range s.managedArtifacts {
		if !entry.expiresAt.IsZero() && now.After(entry.expiresAt) {
			delete(s.managedArtifacts, k)
		}
	}
	for len(s.managedArtifacts) >= remediationCacheCap {
		var oldestKey string
		var oldestTime time.Time
		for k, entry := range s.managedArtifacts {
			if oldestKey == "" || entry.lastUsed.Before(oldestTime) {
				oldestKey, oldestTime = k, entry.lastUsed
			}
		}
		delete(s.managedArtifacts, oldestKey)
	}
	item.lastUsed = now
	if item.expiresAt.IsZero() {
		item.expiresAt = now.Add(30 * time.Minute)
	}
	s.managedArtifacts[id] = item
}

func hasNonNPMManifest(manifests []string) bool {
	for _, m := range manifests {
		base := filepath.Base(m)
		if base == "pom.xml" || remediation.IsPythonRequirementsName(base) {
			return true
		}
	}
	return false
}

func deduplicateManifests(manifests []string) []string {
	if len(manifests) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(manifests))
	out := make([]string, 0, len(manifests))
	for _, raw := range manifests {
		clean := filepath.ToSlash(filepath.Clean(strings.TrimSpace(raw)))
		if clean == "" || clean == "." || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out
}

func (s *Server) remediationPrepare(ctx context.Context, p remediationPrepareParams) (*remediationPrepared, error) {
	if !p.ConsentLocal {
		return nil, &rpcError{Code: codeInvalidParams, Message: "local execution requires workspace trust and explicit user consent"}
	}
	ws, err := s.remediationWorkspace(p.Root)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	ws.remediationMu.Lock()
	defer ws.remediationMu.Unlock()

	client, err := s.requireAuthorizedAPIClient("sign in before preparing dependency fixes")
	if err != nil {
		return nil, err
	}
	branch := ws.git.branch(ctx)
	repo, err := ws.resolveRepo(ctx, client, branch)
	if err != nil {
		return nil, rpcErrFor(err)
	}
	sha, err := ws.git.head(ctx)
	if err != nil {
		return nil, rpcErrFor(err)
	}
	manifests := deduplicateManifests(p.Manifests)
	if len(manifests) == 0 {
		manifests, err = remediation.DiscoverManifests(ctx, ws.root, sha)
		if err != nil {
			return nil, rpcErrFor(err)
		}
	}
	if len(manifests) > remediation.MaxUnits {
		return nil, &rpcError{Code: codeInvalidParams, Message: "too many selected dependency modules"}
	}
	needsNPM := false
	for _, m := range manifests {
		if filepath.Base(m) == "package.json" {
			needsNPM = true
			break
		}
	}
	var tool remediation.Tool
	var npmInspectErr error
	if needsNPM {
		inspect := s.remediationToolInspector
		if inspect == nil {
			inspect = remediation.InspectLocalNPM
		}
		tool, npmInspectErr = inspect(ctx)
		if npmInspectErr != nil && !hasNonNPMManifest(manifests) {
			return nil, rpcErrFor(npmInspectErr)
		}
	}
	match := func(ctx context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		current, err := s.api()
		if err != nil {
			return nil, err
		}
		var results []remediation.AdvisoryMatch
		for start := 0; start < len(purls); start += 500 {
			end := min(start+500, len(purls))
			var response struct {
				Matches []remediation.AdvisoryMatch `json:"matches"`
			}
			endpoint := "/orgs/" + url.PathEscape(repo.Provider) + "/" + url.PathEscape(repo.Org) + "/advisories/match"
			body := map[string]any{"purls": purls[start:end], "repo": repo.Repo, "include_ranges": true}
			if err := current.do(ctx, http.MethodPost, endpoint, nil, body, &response, nil); err != nil {
				return nil, err
			}
			results = append(results, response.Matches...)
		}
		return results, nil
	}
	var npmBackendPtr *remediation.NPMBackend
	if needsNPM && npmInspectErr == nil {
		npmBackend := remediation.NPMBackend{Tool: tool, Match: match, Planner: scalibrplan.PlanNPMManifest}
		if s.remediationBackendFactory != nil {
			npmBackend = s.remediationBackendFactory(tool, match)
			if npmBackend.Planner == nil {
				npmBackend.Planner = scalibrplan.PlanNPMManifest
			}
		}
		npmBackendPtr = &npmBackend
	}
	mavenBackend := remediation.MavenBackend{Match: match, Planner: scalibrplan.PlanMavenManifest}
	pythonBackend := remediation.PythonBackend{Match: match, Planner: scalibrplan.PlanPythonManifest}
	backend := remediation.MultiBackend{NPM: npmBackendPtr, Maven: &mavenBackend, Python: &pythonBackend}
	prepared := remediationPrepared{
		ID: uuid.NewString(), Root: filepath.Clean(ws.root), BaseSHA: sha, Branch: branch,
		ManagerVersion: tool.VersionOutput, ManagerPath: tool.Path, RuntimeVersion: tool.RuntimeVersionOutput,
		ExpiresAt: time.Now().Add(15 * time.Minute),
		Units:     []remediation.Unit{}, Unavailable: []string{},
	}
	for _, manifest := range manifests {
		base := filepath.Base(manifest)
		var unit remediation.Unit
		var prepErr error
		switch {
		case base == "package.json":
			if npmBackendPtr == nil {
				prepErr = npmInspectErr
			} else {
				unit, prepErr = npmBackendPtr.Prepare(ctx, ws.root, sha, manifest, p.Vulns, p.UpgradeLevel)
			}
		case base == "pom.xml":
			unit, prepErr = mavenBackend.Prepare(ctx, ws.root, sha, manifest, p.Vulns, p.UpgradeLevel)
		case remediation.IsPythonRequirementsName(base):
			unit, prepErr = pythonBackend.Prepare(ctx, ws.root, sha, manifest, p.Vulns, p.UpgradeLevel)
		default:
			prepErr = fmt.Errorf("unsupported remediation manifest %q", manifest)
		}
		if prepErr != nil {
			if ctx.Err() != nil {
				return nil, &rpcError{Code: codeRequestCancelled, Message: ctx.Err().Error()}
			}
			if errors.Is(prepErr, remediation.ErrAdvisoryEvidence) {
				return nil, rpcErrFor(prepErr)
			}
			prepared.Unavailable = append(prepared.Unavailable, fmt.Sprintf("%s: %s", manifest, prepErr))
			continue
		}
		prepared.Units = append(prepared.Units, unit)
	}
	if len(prepared.Units) > 0 {
		s.storeLocalDraft(prepared.ID, &localRemediationDraft{prepared: prepared, backend: backend})
	}
	return &prepared, nil
}

func (s *Server) remediationGenerate(ctx context.Context, p remediationGenerateParams) (*remediation.Artifact, error) {
	ws, err := s.remediationWorkspace(p.Root)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	ws.remediationMu.Lock()
	defer ws.remediationMu.Unlock()

	wsRoot := filepath.Clean(ws.root)
	s.remediationMu.Lock()
	draft := s.remediationDrafts[p.ID]
	if draft != nil {
		draft.lastUsed = time.Now()
	}
	s.remediationMu.Unlock()
	if draft == nil || draft.prepared.Root != wsRoot || time.Now().After(draft.prepared.ExpiresAt) {
		return nil, &rpcError{Code: codeInvalidParams, Message: "local remediation draft is missing or expired; prepare again"}
	}

	normalized := p
	normalized.Root = wsRoot
	normalized.UnitIDs = slices.Clone(p.UnitIDs)
	slices.Sort(normalized.UnitIDs)
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return nil, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(encoded))
	if draft.generated {
		if !slices.Equal(normalized.UnitIDs, draft.generatedUnits) {
			return nil, &rpcError{Code: codeInvalidRequest, Message: "generation selection is immutable; prepare a new draft"}
		}
		if draft.generationDigest != digest {
			return nil, &rpcError{Code: codeInvalidRequest, Message: "version choices are immutable after generation; prepare a new draft"}
		}
		if draft.artifact != nil {
			return draft.artifact, nil
		}
		return nil, &rpcError{Code: codeInvalidRequest, Message: "this generation failed; prepare a new draft rather than retrying changed inputs"}
	}

	sha, err := ws.git.head(ctx)
	if err != nil {
		return nil, rpcErrFor(err)
	}
	if sha != draft.prepared.BaseSHA {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "HEAD changed; prepare a new draft"}
	}
	if len(p.UnitIDs) == 0 {
		return nil, &rpcError{Code: codeInvalidParams, Message: "select at least one prepared dependency module"}
	}
	for id := range p.VersionTargets {
		if !slices.Contains(p.UnitIDs, id) {
			return nil, &rpcError{Code: codeInvalidParams, Message: "version choices reference an unselected module"}
		}
	}
	var units []remediation.Unit
	levels := make(map[string]string, len(p.UnitIDs))
	for _, unit := range draft.prepared.Units {
		if !slices.Contains(p.UnitIDs, unit.ID) {
			continue
		}
		unit.VersionTargets = slices.Clone(p.VersionTargets[unit.ID])
		if p.UpgradeLevel != "" {
			unit.UpgradeLevel = p.UpgradeLevel
		}
		if unit.UpgradeLevel == "major" && !p.AllowMajor {
			return nil, &rpcError{Code: codeInvalidParams, Message: "major upgrades require explicit consent"}
		}
		if len(unit.VersionTargets) > 200 {
			return nil, &rpcError{Code: codeInvalidParams, Message: "too many exact version choices"}
		}
		levels[unit.ID] = unit.UpgradeLevel
		units = append(units, unit)
	}
	if len(units) != len(p.UnitIDs) {
		return nil, &rpcError{Code: codeInvalidParams, Message: "unknown or duplicate resolution unit selection"}
	}

	artifact, genErr := (remediation.Engine{Backend: draft.backend}).Generate(ctx, remediation.Request{
		Repository: ws.root, BaseSHA: sha, Units: units,
	})
	if genErr != nil {
		if errors.Is(genErr, context.Canceled) || ctx.Err() != nil {
			return nil, &rpcError{Code: codeRequestCancelled, Message: genErr.Error()}
		}
		draft.generated = true
		_ = json.Unmarshal(encoded, &draft.generatedSelection)
		draft.generationDigest = digest
		draft.generatedUnits = normalized.UnitIDs
		draft.generatedLevels = levels
		return nil, rpcErrFor(genErr)
	}

	draft.generated = true
	if err := json.Unmarshal(encoded, &draft.generatedSelection); err != nil {
		return nil, err
	}
	draft.generationDigest = digest
	draft.generatedUnits = normalized.UnitIDs
	draft.generatedLevels = levels
	draft.artifact = artifact
	return artifact, nil
}

func (s *Server) remediationRevise(ctx context.Context, p remediationGenerateParams) (*remediationPrepared, error) {
	ws, err := s.remediationWorkspace(p.Root)
	if err != nil {
		return nil, err
	}
	ws.remediationMu.Lock()
	defer ws.remediationMu.Unlock()

	wsRoot := filepath.Clean(ws.root)
	s.remediationMu.Lock()
	old := s.remediationDrafts[p.ID]
	s.remediationMu.Unlock()
	if old == nil || old.prepared.Root != wsRoot || time.Now().After(old.prepared.ExpiresAt) {
		return nil, &rpcError{Code: codeInvalidParams, Message: "draft is missing or expired; prepare again"}
	}
	sha, err := ws.git.head(ctx)
	if err != nil {
		return nil, rpcErrFor(err)
	}
	if sha != old.prepared.BaseSHA {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "HEAD changed; close this draft and prepare again"}
	}
	prepared := old.prepared
	prepared.ID = uuid.NewString()
	prepared.ExpiresAt = time.Now().Add(15 * time.Minute)
	s.storeLocalDraft(prepared.ID, &localRemediationDraft{prepared: prepared, backend: old.backend})
	s.remediationMu.Lock()
	delete(s.remediationDrafts, p.ID)
	s.remediationMu.Unlock()
	return &prepared, nil
}

func (s *Server) remediationApply(ctx context.Context, p remediationApplyParams) (*remediation.ApplyResult, error) {
	ws, err := s.remediationWorkspace(p.Root)
	if err != nil {
		return nil, err
	}
	ws.remediationMu.Lock()
	defer ws.remediationMu.Unlock()

	root := filepath.Clean(ws.root)
	s.mu.Lock()
	var buffered []string
	for _, change := range p.Artifact.Changes {
		if !filepath.IsLocal(change.Path) {
			s.mu.Unlock()
			return nil, &rpcError{Code: codeInvalidParams, Message: "artifact paths must stay inside the repository"}
		}
		file := filepath.Clean(filepath.Join(root, filepath.FromSlash(change.Path)))
		for _, doc := range s.docs {
			if filepath.Clean(doc.path) == file {
				buffered = append(buffered, file+"\x00"+doc.text)
			}
		}
	}
	s.mu.Unlock()
	for _, entry := range buffered {
		parts := strings.SplitN(entry, "\x00", 2)
		data, readErr := os.ReadFile(parts[0])
		if readErr != nil || string(data) != parts[1] {
			return nil, &rpcError{Code: codeInvalidRequest, Message: "an affected file has an unsaved editor buffer; save or resolve it before applying"}
		}
	}
	out, err := remediation.Apply(ctx, root, p.Artifact)
	if err != nil {
		return nil, rpcErrFor(err)
	}
	return out, nil
}

func (s *Server) remediationManagedGenerate(ctx context.Context, p managedRemediationParams) (ready *managedRemediationReady, retErr error) {
	if !p.ConsentManaged {
		return nil, &rpcError{Code: codeInvalidParams, Message: "managed regeneration requires explicit consent; local artifacts are never uploaded automatically"}
	}
	ws, err := s.remediationWorkspace(p.Root)
	if err != nil {
		return nil, err
	}
	if p.TargetBranch == "" {
		return nil, &rpcError{Code: codeInvalidParams, Message: "choose the existing PR target branch explicitly"}
	}
	ws.remediationMu.Lock()
	defer ws.remediationMu.Unlock()

	wsRoot := filepath.Clean(ws.root)
	s.remediationMu.Lock()
	draft := s.remediationDrafts[p.LocalID]
	var selection remediationGenerateParams
	var base string
	var selectedUnits []remediation.Unit
	var unitLevels map[string]string
	okDraft := draft != nil && draft.prepared.Root == wsRoot && draft.artifact != nil && !time.Now().After(draft.prepared.ExpiresAt)
	if okDraft {
		draft.lastUsed = time.Now()
		selection = draft.generatedSelection
		base = draft.prepared.BaseSHA
		selectedUnits = slices.Clone(draft.prepared.Units)
		unitLevels = draft.generatedLevels
	}
	s.remediationMu.Unlock()
	if !okDraft {
		return nil, &rpcError{Code: codeInvalidParams, Message: "generate and review a current local artifact first"}
	}

	head, err := ws.git.head(ctx)
	if err != nil {
		return nil, rpcErrFor(err)
	}
	if head != base {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "local HEAD changed; prepare a new batch"}
	}
	client, err := s.requireAuthorizedAPIClient("sign in before managed remediation")
	if err != nil {
		return nil, err
	}
	ref, err := ws.resolveRepo(ctx, client, ws.git.branch(ctx))
	if err != nil {
		return nil, rpcErrFor(err)
	}
	path := repoPath(*ref) + "/remediation"
	var capabilities struct {
		CanGenerate       bool   `json:"can_generate"`
		GenerationReason  string `json:"generation_reason"`
		CanPublish        bool   `json:"publication_available"`
		PublicationReason string `json:"publication_reason"`
	}
	if err := client.get(ctx, path+"/capabilities", nil, &capabilities); err != nil {
		return nil, rpcErrFor(err)
	}
	if !capabilities.CanGenerate {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "managed generation unavailable: " + capabilities.GenerationReason}
	}
	if !capabilities.CanPublish {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "hibou publication unavailable: " + capabilities.PublicationReason}
	}

	var vulns []string
	for _, u := range selectedUnits {
		if slices.Contains(selection.UnitIDs, u.ID) {
			vulns = append(vulns, u.Vulns...)
		}
	}
	slices.Sort(vulns)
	vulns = slices.Compact(vulns)

	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	var job managedRemediationJob
	if err := client.do(ctx, http.MethodPost, path+"/prepare", nil, map[string]any{
		"target_branch": p.TargetBranch, "expected_head_sha": base, "vulns": vulns,
	}, &job, nil); err != nil {
		return nil, rpcErrFor(err)
	}
	if _, err := uuid.Parse(job.ID); err != nil {
		return nil, &rpcError{Code: codeInternalError, Message: "managed prepare returned an invalid job identity"}
	}
	jobPath := path + "/" + job.ID
	completed := false
	defer func() {
		if completed {
			return
		}
		cleanup, cancelCleanup := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelCleanup()
		err := client.do(cleanup, http.MethodPost, jobPath+"/cancel", nil, map[string]any{}, nil, nil)
		if err != nil {
			var ae *apiError
			if errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusConflict || ae.Status == http.StatusGone) {
				return
			}
			retErr = errors.Join(retErr, fmt.Errorf("managed job %s cancellation could not be confirmed: %w", job.ID, err))
		}
	}()

	if job.BaseSHA != base {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "managed source differs from the reviewed local base"}
	}
	if err := waitManaged(ctx, client, jobPath, &job, "awaiting_selection"); err != nil {
		return nil, rpcErrFor(err)
	}
	var units []map[string]any
	for _, id := range selection.UnitIDs {
		found := false
		for _, module := range job.Result.Modules {
			if module.Unit == nil || module.Unit.ID != id {
				continue
			}
			level := module.Unit.UpgradeLevel
			if chosen := unitLevels[id]; chosen != "" {
				level = chosen
			} else if selection.UpgradeLevel != "" {
				level = selection.UpgradeLevel
			}
			units = append(units, map[string]any{"id": id, "upgrade_level": level, "version_targets": selection.VersionTargets[id]})
			found = true
		}
		if !found {
			return nil, &rpcError{Code: codeInvalidRequest, Message: fmt.Sprintf("managed profile cannot prepare selected module %s; review its job in the website", id)}
		}
	}
	if err := client.do(ctx, http.MethodPost, jobPath+"/generate", nil, map[string]any{"revision": job.Revision, "units": units}, &job, nil); err != nil {
		return nil, rpcErrFor(err)
	}
	if err := waitManaged(ctx, client, jobPath, &job, "ready"); err != nil {
		return nil, rpcErrFor(err)
	}
	if job.Result.Artifact == nil || job.BaseSHA != base {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "managed job is missing its verified artifact"}
	}
	patch, err := client.remediationPatch(ctx, jobPath+"/patch")
	if err != nil {
		return nil, rpcErrFor(err)
	}
	artifact := *job.Result.Artifact
	artifact.Patch = patch
	if fmt.Sprintf("%x", sha256.Sum256(patch)) != artifact.SHA256 {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "managed patch does not match the reviewed artifact digest"}
	}
	branch, err := remediation.BranchName(job.TargetBranch, base, artifact.SHA256)
	if err != nil {
		return nil, rpcErrFor(err)
	}
	result := &managedRemediationReady{
		JobID: job.ID, Revision: job.Revision, TargetBranch: job.TargetBranch, ProposalBranch: branch,
		Repository: ref.Provider + "/" + ref.Org + "/" + ref.Repo, Artifact: artifact, ref: *ref, root: wsRoot,
	}
	s.storeManagedArtifact(job.ID, result)
	completed = true
	return result, nil
}

func (s *Server) remediationManagedPublish(ctx context.Context, p managedRemediationParams) (*forge.PullRequest, error) {
	ws, err := s.remediationWorkspace(p.Root)
	if err != nil {
		return nil, err
	}
	wsRoot := filepath.Clean(ws.root)
	s.remediationMu.Lock()
	ready := s.managedArtifacts[p.JobID]
	if ready != nil {
		ready.lastUsed = time.Now()
	}
	s.remediationMu.Unlock()
	if ready == nil || ready.root != wsRoot || ready.Revision != p.Revision || ready.Artifact.SHA256 != p.SHA256 ||
		(!ready.expiresAt.IsZero() && time.Now().After(ready.expiresAt)) {
		return nil, &rpcError{Code: codeInvalidParams, Message: "review the managed artifact before requesting publication"}
	}
	client, err := s.requireAuthorizedAPIClient("sign in before publishing dependency fixes")
	if err != nil {
		return nil, err
	}
	path := repoPath(ready.ref) + "/remediation/" + ready.JobID
	var current managedRemediationJob
	if err := client.get(ctx, path, nil, &current); err != nil {
		return nil, rpcErrFor(err)
	}
	if current.State != "ready" || current.Revision != ready.Revision || current.Result.Artifact == nil || current.Result.Artifact.SHA256 != p.SHA256 {
		return nil, &rpcError{Code: codeInvalidRequest, Message: "managed artifact is no longer ready at the reviewed revision"}
	}
	var pr forge.PullRequest
	if err := client.do(ctx, http.MethodPost, path+"/publish", nil, map[string]any{"revision": ready.Revision}, &pr, nil); err != nil {
		return nil, rpcErrFor(err)
	}
	return &pr, nil
}

func (s *Server) remediationManagedCancel(ctx context.Context, p managedRemediationParams) (map[string]string, error) {
	ws, err := s.remediationWorkspace(p.Root)
	if err != nil {
		return nil, err
	}
	if _, err := uuid.Parse(p.JobID); err != nil {
		return nil, &rpcError{Code: codeInvalidParams, Message: "valid managed job_id is required"}
	}
	client, err := s.requireAuthorizedAPIClient("sign in before cancelling a managed draft")
	if err != nil {
		return nil, err
	}
	ref, err := ws.resolveRepo(ctx, client, ws.git.branch(ctx))
	if err != nil {
		return nil, rpcErrFor(err)
	}
	if err := client.do(ctx, http.MethodPost, repoPath(*ref)+"/remediation/"+p.JobID+"/cancel", nil, map[string]any{}, nil, nil); err != nil {
		return nil, rpcErrFor(err)
	}
	s.remediationMu.Lock()
	delete(s.managedArtifacts, p.JobID)
	s.remediationMu.Unlock()
	return map[string]string{"state": "cancelled"}, nil
}

func waitManaged(ctx context.Context, client *apiClient, path string, job *managedRemediationJob, wanted string) error {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if job.State == wanted {
			return nil
		}
		switch job.State {
		case "failed", "cancelled", "expired":
			return fmt.Errorf("managed remediation %s: %s", job.State, job.Error)
		case "queued_prepare", "preparing", "awaiting_selection", "queued_generate", "generating", "ready":
		default:
			return errors.New("managed job returned an unknown state")
		}
		if job.State == "ready" || (job.State == "awaiting_selection" && wanted == "ready") {
			return errors.New("managed job is not in the expected generation phase")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		var next managedRemediationJob
		if err := client.get(ctx, path, nil, &next); err != nil {
			return err
		}
		*job = next
	}
}

func (c *apiClient) remediationPatch(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.server+"/api/v1"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "text/x-diff")
	req.Header.Set("User-Agent", c.agent)
	client := *c.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("artifact redirects are not accepted") }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("managed patch download returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, remediation.MaxPatchBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > remediation.MaxPatchBytes {
		return nil, errors.New("managed patch is empty or too large")
	}
	return data, nil
}

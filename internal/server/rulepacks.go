package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/hibouhq/hibou/internal/api"
	"github.com/hibouhq/hibou/internal/fouinerun"
	"github.com/hibouhq/hibou/internal/rulepackstore"
	"github.com/hibouhq/hibou/internal/sarif"
	"github.com/hibouhq/hibou/internal/store"
)

func (s *Server) rulepackStore() *rulepackstore.PGStore {
	if s.db == nil {
		return nil
	}
	return rulepackstore.NewPGStore(s.db, s.objStore)
}

func (s *Server) scanCoordinator() *rulepackstore.PGScanCoordinator {
	if s.db == nil {
		return nil
	}
	return rulepackstore.NewPGScanCoordinator(s.db)
}

func (s *Server) categoryHistoryStore() *sarif.PGCategoryHistoryStore {
	if s.db == nil {
		return nil
	}
	return sarif.NewPGCategoryHistoryStore(s.db)
}

func (s *Server) shouldRunServerFouineScan(ctx context.Context, repoID, commitSHA string, policyRev int64, stackDigest string) (bool, error) {
	coord := s.scanCoordinator()
	if coord == nil || commitSHA == "" {
		return true, nil
	}
	key := rulepackstore.ScanDispatchKey{
		RepoID:         repoID,
		CommitSHA:      commitSHA,
		PolicyRevision: policyRev,
		StackDigest:    stackDigest,
	}
	shouldRun, _, err := coord.RegisterOrCheck(ctx, key, "server")
	return shouldRun, err
}

type tenantFouineExecution struct {
	PolicyRevision   int64
	StackDigest      string
	CachePackDigest  string
	RulePackPath     string
	ForceNoRepoRules bool
	AllowCacheWrite  bool
}

// resolveTenantFouineExecution routes active non-canary tenant PGStore stack bindings
// and enforces ADR-066 target-branch policy precedence before worker dispatch.
// Returned releaseHolds must be deferred by the caller so GC cannot delete active blobs mid-scan.
func (s *Server) resolveTenantFouineExecution(
	ctx context.Context,
	repo *store.Repository,
	refType store.RefType,
	storedRefName, defaultBranch, slot string,
) (tenantFouineExecution, func(), error) {
	execPlan := tenantFouineExecution{
		PolicyRevision:  1,
		StackDigest:     "default",
		AllowCacheWrite: true,
	}
	noop := func() {}
	rpStore := s.rulepackStore()
	if rpStore == nil || repo == nil {
		return execPlan, noop, nil
	}

	orgID := repo.OrgID.String()
	reader := rulepackstore.Actor{
		ID:           "worker:" + orgID,
		OrgID:        orgID,
		Capabilities: map[rulepackstore.Capability]bool{rulepackstore.CapabilityRead: true},
	}
	bindings, err := rpStore.ListStackBindings(ctx, reader, orgID)
	if err != nil {
		return execPlan, noop, fmt.Errorf("load tenant rulepack stacks: %w", err)
	}

	isDefault := defaultBranch != "" && storedRefName == defaultBranch
	var active []rulepackstore.StackBinding
	for _, b := range bindings {
		if b.ActiveDigest == "" {
			continue
		}
		if b.CanaryOnly && !isDefault {
			continue
		}
		active = append(active, b)
	}
	if len(active) == 0 {
		return execPlan, noop, nil
	}

	var maxRev int64 = 1
	requiredPacks := make([]string, 0, len(active))
	var digestParts []string
	for _, b := range active {
		if b.Revision > maxRev {
			maxRev = b.Revision
		}
		requiredPacks = append(requiredPacks, b.StackID+"@"+b.ActiveDigest)
		digestParts = append(digestParts, b.StackID+":"+b.ActiveDigest)
	}
	sort.Strings(digestParts)
	sum := sha256.Sum256([]byte(strings.Join(digestParts, "|")))
	stackDigest := hex.EncodeToString(sum[:])

	targetBranch := defaultBranch
	if targetBranch == "" {
		targetBranch = storedRefName
	}
	if targetBranch == "" {
		targetBranch = "default"
	}
	targetPol := rulepackstore.TargetBranchPolicy{
		RepoID:          repo.ID.String(),
		TargetBranch:    targetBranch,
		PolicyRevision:  maxRev,
		RequiredPacks:   requiredPacks,
		MinFailSeverity: "high",
		AllowPRWeaken:   false,
	}
	// PR/feature branches cannot drop required tenant packs or weaken fail severity.
	prPol := rulepackstore.TargetBranchPolicy{
		RequiredPacks: requiredPacks,
	}
	eff, err := rulepackstore.ResolveEffectivePolicy(targetPol, prPol)
	if err != nil {
		execPlan.ForceNoRepoRules = true
		execPlan.AllowCacheWrite = false
		return execPlan, noop, fmt.Errorf("enforce effective target-branch policy: %w", err)
	}
	execPlan.PolicyRevision = eff.PolicyRevision
	execPlan.StackDigest = stackDigest

	// Choose deterministic primary binding ("default" if present, else lexicographically first).
	primary := active[0]
	for _, b := range active {
		if b.StackID == "default" {
			primary = b
			break
		}
	}
	rel, found, err := rpStore.GetReleaseByManifest(ctx, orgID, primary.ActiveDigest)
	if err != nil {
		return execPlan, noop, fmt.Errorf("load active stack release: %w", err)
	}
	if !found || rel.RuntimeDigest == "" {
		// No stored blob for this synthetic/external binding; keep configured default rulepack path.
		execPlan.CachePackDigest = stackDigest
		return execPlan, noop, nil
	}

	if err := rpStore.HoldBlob(ctx, orgID, rel.RuntimeDigest, true, false); err != nil {
		return execPlan, noop, fmt.Errorf("hold active runtime blob: %w", err)
	}
	release := func() {
		_ = rpStore.ReleaseInFlightHold(context.Background(), orgID, rel.RuntimeDigest)
	}

	rtBytes, ok, err := rpStore.GetBlob(ctx, reader, orgID, rel.RuntimeDigest)
	if err != nil || !ok {
		release()
		if err != nil {
			return execPlan, noop, fmt.Errorf("read active runtime blob: %w", err)
		}
		return execPlan, noop, fmt.Errorf("active runtime blob %s missing from object store", rel.RuntimeDigest)
	}
	rpackPath := filepath.Join(slot, "tenant.rpack")
	if err := os.WriteFile(rpackPath, rtBytes, 0o400); err != nil {
		release()
		return execPlan, noop, fmt.Errorf("stage tenant rulepack: %w", err)
	}
	execPlan.RulePackPath = rpackPath
	execPlan.CachePackDigest = rel.RuntimeDigest
	if refType == store.RefTypePullRequest {
		execPlan.AllowCacheWrite = false
	}
	return execPlan, release, nil
}

func rulepackActor(org *store.Organization, role string) rulepackstore.Actor {
	caps := map[rulepackstore.Capability]bool{
		rulepackstore.CapabilityRead: true,
	}
	switch role {
	case "owner", "admin":
		caps[rulepackstore.CapabilityPublish] = true
		caps[rulepackstore.CapabilityPromote] = true
	case "maintainer":
		caps[rulepackstore.CapabilityPublish] = true
	}
	return rulepackstore.Actor{
		ID:           org.ID.String() + ":" + role,
		OrgID:        org.ID.String(),
		Capabilities: caps,
	}
}

func mapRulepackErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, rulepackstore.ErrCrossTenantDenied):
		api.JSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, rulepackstore.ErrUnauthorized):
		api.JSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, rulepackstore.ErrArtifactTooLarge):
		api.JSONError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, rulepackstore.ErrDigestMismatch),
		errors.Is(err, rulepackstore.ErrTrustPolicyViolation),
		errors.Is(err, rulepackstore.ErrStackCollision),
		errors.Is(err, rulepackstore.ErrVerificationFailed),
		errors.Is(err, rulepackstore.ErrEngineIncompatible):
		api.JSONError(w, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, rulepackstore.ErrCASConflict):
		api.JSONError(w, http.StatusConflict, err.Error())
	default:
		api.JSONError(w, http.StatusInternalServerError, "rulepack store operation failed")
	}
}

type publishRulepackReleaseRequest struct {
	Namespace      string                        `json:"namespace"`
	Name           string                        `json:"name"`
	Version        string                        `json:"version"`
	ManifestDigest string                        `json:"manifest_digest"`
	Publisher      string                        `json:"publisher"`
	Origin         string                        `json:"origin"`
	License        string                        `json:"license"`
	MinEngine      string                        `json:"min_engine"`
	RuntimeBase64  string                        `json:"runtime_base64"`
	TestsBase64    string                        `json:"tests_base64"`
	SignedManifest *rulepackstore.SignedManifest `json:"signed_manifest,omitempty"`
}

func (s *Server) handleListRulepackReleases(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	rpStore := s.rulepackStore()
	if rpStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "rulepack store unavailable")
		return
	}
	rels, err := rpStore.ListReleases(r.Context(), rulepackActor(org, role), org.ID.String())
	if err != nil {
		mapRulepackErr(w, err)
		return
	}
	if rels == nil {
		rels = []rulepackstore.ReleaseRecord{}
	}
	api.JSON(w, http.StatusOK, map[string]any{"releases": rels})
}

func (s *Server) handlePublishRulepackRelease(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) || !requireWriteRole(w, r, role) {
		return
	}
	rpStore := s.rulepackStore()
	if rpStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "rulepack store unavailable")
		return
	}
	const maxReqBytes = 64 * 1024 * 1024
	var req publishRulepackReleaseRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxReqBytes)).Decode(&req); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	rtBytes, err := base64.StdEncoding.DecodeString(req.RuntimeBase64)
	if err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid runtime_base64")
		return
	}
	var testsBytes []byte
	if req.TestsBase64 != "" {
		testsBytes, err = base64.StdEncoding.DecodeString(req.TestsBase64)
		if err != nil {
			api.JSONError(w, http.StatusBadRequest, "invalid tests_base64")
			return
		}
	}
	rec := rulepackstore.ReleaseRecord{
		Key: rulepackstore.ReleaseKey{
			OrgID:     org.ID.String(),
			Namespace: req.Namespace,
			Name:      req.Name,
			Version:   req.Version,
		},
		ManifestDigest: req.ManifestDigest,
		Publisher:      req.Publisher,
		Origin:         req.Origin,
		License:        req.License,
		MinEngine:      req.MinEngine,
	}
	actor := rulepackActor(org, role)
	if req.SignedManifest != nil {
		err = rpStore.PublishSignedRelease(r.Context(), actor, rec, rtBytes, testsBytes, *req.SignedManifest)
	} else {
		err = rpStore.QuarantineAndPublish(r.Context(), actor, rec, rtBytes, testsBytes)
	}
	if err != nil {
		mapRulepackErr(w, err)
		return
	}
	api.JSON(w, http.StatusCreated, map[string]any{
		"org_id":    org.ID.String(),
		"namespace": req.Namespace,
		"name":      req.Name,
		"version":   req.Version,
	})
}

func (s *Server) handleGetRulepackBlob(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	rpStore := s.rulepackStore()
	if rpStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "rulepack store unavailable")
		return
	}
	digest := chi.URLParam(r, "digest")
	data, found, err := rpStore.GetBlob(r.Context(), rulepackActor(org, role), org.ID.String(), digest)
	if err != nil {
		mapRulepackErr(w, err)
		return
	}
	if !found {
		api.JSONError(w, http.StatusNotFound, "blob not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

type trustPolicyPayload struct {
	AllowedRegistries []string          `json:"allowed_registries"`
	NamespaceOwners   map[string]string `json:"namespace_owners"`
	TrustedKeysHex    map[string]string `json:"trusted_keys_hex"`
	RevokedKeyIDs     []string          `json:"revoked_key_ids"`
	MinSnapshotEpoch  uint64            `json:"min_snapshot_epoch"`
}

func (s *Server) handleGetRulepackTrustPolicy(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	rpStore := s.rulepackStore()
	if rpStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "rulepack store unavailable")
		return
	}
	actor := rulepackActor(org, role)
	pol, found, err := rpStore.LoadTrustPolicy(r.Context(), org.ID.String())
	if err != nil {
		mapRulepackErr(w, err)
		return
	}
	if !found {
		api.JSON(w, http.StatusOK, map[string]any{"configured": false})
		return
	}
	regs := make([]string, 0, len(pol.AllowedRegistries))
	for reg, allowed := range pol.AllowedRegistries {
		if allowed {
			regs = append(regs, reg)
		}
	}
	sort.Strings(regs)
	revoked := make([]string, 0, len(pol.RevokedKeyIDs))
	for k, rev := range pol.RevokedKeyIDs {
		if rev {
			revoked = append(revoked, k)
		}
	}
	sort.Strings(revoked)
	keysHex := make(map[string]string, len(pol.TrustedKeys))
	for id, pk := range pol.TrustedKeys {
		keysHex[id] = hex.EncodeToString(pk)
	}
	cliPol, _, err := rpStore.ExportCLITrustPolicyJSON(r.Context(), actor, org.ID.String(), time.Now().UTC())
	if err != nil {
		mapRulepackErr(w, err)
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{
		"configured": true,
		"policy": trustPolicyPayload{
			AllowedRegistries: regs,
			NamespaceOwners:   pol.NamespaceOwners,
			TrustedKeysHex:    keysHex,
			RevokedKeyIDs:     revoked,
			MinSnapshotEpoch:  pol.MinSnapshotEpoch,
		},
		"cli_policy": cliPol,
	})
}

func (s *Server) handlePutRulepackTrustPolicy(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) || !requireWriteRole(w, r, role) {
		return
	}
	rpStore := s.rulepackStore()
	if rpStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "rulepack store unavailable")
		return
	}
	var req trustPolicyPayload
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	pol := rulepackstore.TrustPolicy{
		AllowedRegistries: make(map[string]bool, len(req.AllowedRegistries)),
		NamespaceOwners:   req.NamespaceOwners,
		TrustedKeys:       make(map[string]ed25519.PublicKey, len(req.TrustedKeysHex)),
		RevokedKeyIDs:     make(map[string]bool, len(req.RevokedKeyIDs)),
		MinSnapshotEpoch:  req.MinSnapshotEpoch,
	}
	for _, reg := range req.AllowedRegistries {
		if trimmed := strings.ToLower(strings.TrimSpace(reg)); trimmed != "" {
			pol.AllowedRegistries[trimmed] = true
		}
	}
	for _, id := range req.RevokedKeyIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			pol.RevokedKeyIDs[trimmed] = true
		}
	}
	for id, h := range req.TrustedKeysHex {
		raw, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			api.JSONError(w, http.StatusBadRequest, "invalid ed25519 public key hex for "+id)
			return
		}
		pol.TrustedKeys[strings.TrimSpace(id)] = ed25519.PublicKey(raw)
	}
	if err := rpStore.SaveTrustPolicy(r.Context(), rulepackActor(org, role), org.ID.String(), pol); err != nil {
		mapRulepackErr(w, err)
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{"configured": true})
}

type runRulepackVerificationRequest struct {
	ManifestDigest string `json:"manifest_digest"`
	EngineDigest   string `json:"engine_digest"`
	SuiteDigest    string `json:"suite_digest"`
	PolicyRevision int64  `json:"policy_revision"`
	MinAssertions  int    `json:"min_assertions"`
}

func (s *Server) handleRunRulepackVerification(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) || !requireWriteRole(w, r, role) {
		return
	}
	rpStore := s.rulepackStore()
	if rpStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "rulepack store unavailable")
		return
	}
	var req runRulepackVerificationRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	bin := strings.TrimSpace(s.cfg.FouineScan.BinaryPath)
	if bin == "" {
		bin = "fouine"
	}
	timeout := s.cfg.FouineScan.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	verifyCtx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	verifier := func(ctx context.Context, rtBytes, testsBytes []byte, minAssertions int) (rulepackstore.SandboxedVerifyOutput, error) {
		res, err := fouinerun.VerifyRulepack(ctx, fouinerun.VerifyConfig{
			BinaryPath:    bin,
			RuntimeBytes:  rtBytes,
			TestsBytes:    testsBytes,
			ScratchDir:    strings.TrimSpace(s.cfg.FouineScan.TempDir),
			MinAssertions: minAssertions,
			MaxMemory:     s.cfg.FouineScan.MaxMemory,
		})
		if err != nil {
			return rulepackstore.SandboxedVerifyOutput{
				Status:      rulepackstore.StatusIncomplete,
				Diagnostics: err.Error(),
			}, nil
		}
		st := rulepackstore.StatusFailed
		if res.Incomplete {
			st = rulepackstore.StatusIncomplete
		} else if res.Passed {
			st = rulepackstore.StatusPassed
		}
		return rulepackstore.SandboxedVerifyOutput{
			Status:          st,
			AssertionsTotal: res.AssertionsTotal,
			AssertionsPass:  res.AssertionsPass,
			Diagnostics:     res.Diagnostics,
		}, nil
	}
	rec, dedup, err := rpStore.RunSandboxedVerification(verifyCtx, rulepackActor(org, role), rulepackstore.SandboxedVerifyInput{
		OrgID:          org.ID.String(),
		ManifestDigest: req.ManifestDigest,
		EngineDigest:   req.EngineDigest,
		SuiteDigest:    req.SuiteDigest,
		PolicyRevision: req.PolicyRevision,
		MinAssertions:  req.MinAssertions,
	}, verifier)
	if err != nil {
		mapRulepackErr(w, err)
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{
		"verification": rec,
		"deduplicated": dedup,
	})
}

func (s *Server) handleListRulepackStacks(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	rpStore := s.rulepackStore()
	if rpStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "rulepack store unavailable")
		return
	}
	stacks, err := rpStore.ListStackBindings(r.Context(), rulepackActor(org, role), org.ID.String())
	if err != nil {
		mapRulepackErr(w, err)
		return
	}
	if stacks == nil {
		stacks = []rulepackstore.StackBinding{}
	}
	engines, _ := rpStore.ListEngines(r.Context())
	if engines == nil {
		engines = []rulepackstore.EngineInfo{}
	}
	api.JSON(w, http.StatusOK, map[string]any{
		"stacks":  stacks,
		"engines": engines,
	})
}

type activateRulepackStackRequest struct {
	ExpectedRevision int64    `json:"expected_revision"`
	CandidateDigest  string   `json:"candidate_digest"`
	EngineDigest     string   `json:"engine_digest"`
	SuiteDigest      string   `json:"suite_digest"`
	PolicyRevision   int64    `json:"policy_revision"`
	RuleIDs          []string `json:"rule_ids"`
	CanaryOnly       bool     `json:"canary_only"`
}

func (s *Server) handleActivateRulepackStack(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) || !requireWriteRole(w, r, role) {
		return
	}
	rpStore := s.rulepackStore()
	if rpStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "rulepack store unavailable")
		return
	}
	var req activateRulepackStackRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	stackID := chi.URLParam(r, "stackID")
	vkey := rulepackstore.VerificationKey{
		OrgID:          org.ID.String(),
		ManifestDigest: req.CandidateDigest,
		EngineDigest:   req.EngineDigest,
		SuiteDigest:    req.SuiteDigest,
		PolicyRevision: req.PolicyRevision,
	}
	binding, err := rpStore.ActivateBindingCAS(
		r.Context(),
		rulepackActor(org, role),
		org.ID.String(),
		stackID,
		req.ExpectedRevision,
		req.CandidateDigest,
		vkey,
		req.RuleIDs,
		req.CanaryOnly,
	)
	if err != nil {
		mapRulepackErr(w, err)
		return
	}
	api.JSON(w, http.StatusOK, binding)
}

func (s *Server) handleRollbackRulepackStack(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) || !requireWriteRole(w, r, role) {
		return
	}
	rpStore := s.rulepackStore()
	if rpStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "rulepack store unavailable")
		return
	}
	stackID := chi.URLParam(r, "stackID")
	binding, err := rpStore.RollbackBinding(r.Context(), rulepackActor(org, role), org.ID.String(), stackID)
	if err != nil {
		mapRulepackErr(w, err)
		return
	}
	api.JSON(w, http.StatusOK, binding)
}

type evaluateCutoverRequest struct {
	Manifest      rulepackstore.TaskSupportManifest `json:"manifest"`
	Family        string                            `json:"family"`
	LegacyScanner string                            `json:"legacy_scanner"`
	HealthOK      bool                              `json:"health_ok"`
	GateParityOK  bool                              `json:"gate_parity_ok"`
}

func (s *Server) handleEvaluateRulepackCutover(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	var req evaluateCutoverRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	decision := rulepackstore.EvaluateFamilyCutover(
		req.Manifest,
		req.Family,
		req.LegacyScanner,
		req.HealthOK,
		req.GateParityOK,
	)
	api.JSON(w, http.StatusOK, decision)
}

type backfillCategoriesRequest struct {
	Limit    int `json:"limit"`
	Mappings []struct {
		Producer   string   `json:"producer"`
		PackDigest string   `json:"pack_digest"`
		RuleID     string   `json:"rule_id"`
		Category   string   `json:"category"`
		Tags       []string `json:"tags"`
		Revision   int64    `json:"revision"`
	} `json:"mappings"`
}

func (s *Server) handleBackfillFindingCategories(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) || !requireWriteRole(w, r, role) {
		return
	}
	if role != "owner" && role != "admin" {
		api.JSONError(w, http.StatusForbidden, "org admin role required for category backfill")
		return
	}
	catStore := s.categoryHistoryStore()
	if catStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "category history store unavailable")
		return
	}
	var req backfillCategoriesRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 2000 {
		limit = 2000
	}
	trusted := make(map[sarif.TrustedRuleKey]sarif.CategoryMapping, len(req.Mappings))
	for _, m := range req.Mappings {
		key := sarif.TrustedRuleKey{
			TenantID:   org.ID.String(),
			Producer:   strings.TrimSpace(m.Producer),
			PackDigest: strings.TrimSpace(m.PackDigest),
			RuleID:     strings.TrimSpace(m.RuleID),
		}
		trusted[key] = sarif.CategoryMapping{
			Category: sarif.FindingCategory(strings.TrimSpace(m.Category)),
			Revision: m.Revision,
		}
	}
	resolver := sarif.NewCategoryResolver(trusted)
	processed, remaining, err := catStore.BackfillBatch(r.Context(), resolver, org.ID.String(), limit)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "category backfill failed")
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{
		"processed": processed,
		"remaining": remaining,
	})
}

func (s *Server) handleGetCategoryFacets(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	catStore := s.categoryHistoryStore()
	if catStore == nil {
		api.JSONError(w, http.StatusServiceUnavailable, "category history store unavailable")
		return
	}
	repoID := strings.TrimSpace(r.URL.Query().Get("repo_id"))
	snapshotID := strings.TrimSpace(r.URL.Query().Get("snapshot_id"))
	if repoID == "" || snapshotID == "" {
		api.JSONError(w, http.StatusBadRequest, "repo_id and snapshot_id are required")
		return
	}
	facets, err := catStore.ComputeSnapshotFacets(r.Context(), org.ID.String(), repoID, snapshotID)
	if err != nil {
		api.JSONError(w, http.StatusInternalServerError, "category facets query failed")
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{"facets": facets})
}

// CategoryFacetEnabled reports whether the ADR-072 category facet is exposed in
// list/facet responses (true by default).
func (s *Server) CategoryFacetEnabled() bool {
	return !s.categoryFacetDisabled.Load()
}

// SetCategoryFacetEnabled toggles the ADR-072 category facet for live rollback
// without deleting classifications or altering gate decisions.
func (s *Server) SetCategoryFacetEnabled(enabled bool) {
	s.categoryFacetDisabled.Store(!enabled)
}

func (s *Server) handleGetCategoryRollout(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) {
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{
		"category_facet_enabled": s.CategoryFacetEnabled(),
	})
}

func (s *Server) handlePutCategoryRollout(w http.ResponseWriter, r *http.Request) {
	org, role, ok := s.loadOrgMembership(r, w)
	if !ok || !s.requireOrgWideAccess(w, r, org.ID, role) || !requireWriteRole(w, r, role) {
		return
	}
	if role != "owner" && role != "admin" {
		api.JSONError(w, http.StatusForbidden, "org admin role required for category rollout toggle")
		return
	}
	var req struct {
		CategoryFacetEnabled bool `json:"category_facet_enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		api.JSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	s.SetCategoryFacetEnabled(req.CategoryFacetEnabled)
	api.JSON(w, http.StatusOK, map[string]any{
		"category_facet_enabled": s.CategoryFacetEnabled(),
	})
}

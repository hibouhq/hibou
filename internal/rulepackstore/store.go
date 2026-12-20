package rulepackstore

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// Admission size caps per ADR-071 §2.5 (reject at limit + 1).
	MaxRuntimeArtifactBytes = 16 * 1024 * 1024
	MaxTestsArtifactBytes   = 32 * 1024 * 1024
)

var (
	ErrUnauthorized         = errors.New("rulepackstore: capability denied")
	ErrCrossTenantDenied    = errors.New("rulepackstore: cross-tenant access denied")
	ErrArtifactTooLarge     = errors.New("rulepackstore: artifact exceeded bounded limit")
	ErrDigestMismatch       = errors.New("rulepackstore: artifact digest mismatch")
	ErrVerificationFailed   = errors.New("rulepackstore: verification missing or incomplete")
	ErrCASConflict          = errors.New("rulepackstore: binding compare-and-swap conflict")
	ErrUpstreamForbidden    = errors.New("rulepackstore: upstream access forbidden")
	ErrEngineIncompatible   = errors.New("rulepackstore: engine unavailable, revoked, or incompatible")
	ErrTrustPolicyViolation = errors.New("rulepackstore: trust policy verification failed")
	ErrStackCollision       = errors.New("rulepackstore: duplicate rule ID collision in stack")
)

// TrustPolicy governs signed manifest admission and activation checks (ADR-071 §2.4, Fouine ADR-019).
type TrustPolicy struct {
	AllowedRegistries map[string]bool
	NamespaceOwners   map[string]string
	TrustedKeys       map[string]ed25519.PublicKey
	RevokedKeyIDs     map[string]bool
	MinSnapshotEpoch  uint64
	Now               func() time.Time
}

// SignedManifest binds publisher, namespace, registry, signing key, snapshot epoch,
// expiry, and runtime artifact digest under an Ed25519 signature.
type SignedManifest struct {
	Publisher     string
	Namespace     string
	Registry      string
	KeyID         string
	SnapshotEpoch uint64
	ExpiresAt     time.Time
	RuntimeDigest string
	Signature     []byte
}

// CanonicalBytes produces the deterministic length-prefixed payload verified under Ed25519.
func (m SignedManifest) CanonicalBytes() []byte {
	writeField := func(b *strings.Builder, name, val string) {
		fmt.Fprintf(b, "%s=%d:%s\n", name, len(val), val)
	}
	var b strings.Builder
	b.WriteString("hibou.rpack.manifest.v1\n")
	writeField(&b, "publisher", strings.TrimSpace(m.Publisher))
	writeField(&b, "namespace", strings.TrimSpace(m.Namespace))
	writeField(&b, "registry", strings.ToLower(strings.TrimSpace(m.Registry)))
	writeField(&b, "key_id", strings.TrimSpace(m.KeyID))
	fmt.Fprintf(&b, "epoch=%d\n", m.SnapshotEpoch)
	writeField(&b, "expires", m.ExpiresAt.UTC().Format(time.RFC3339))
	writeField(&b, "runtime_sha256", strings.ToLower(strings.TrimPrefix(strings.TrimSpace(m.RuntimeDigest), "sha256:")))
	return []byte(b.String())
}

func hasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// ValidateSignedManifest enforces fail-closed registry allowlist, namespace ownership,
// key presence, revocation, expiry, snapshot replay protection, and Ed25519 signature verification.
func ValidateSignedManifest(policy TrustPolicy, m SignedManifest) error {
	for _, field := range []struct {
		name, val string
	}{
		{"publisher", m.Publisher},
		{"namespace", m.Namespace},
		{"registry", m.Registry},
		{"key_id", m.KeyID},
		{"runtime_digest", m.RuntimeDigest},
	} {
		if hasControlChars(field.val) {
			return fmt.Errorf("%w: control character in %s", ErrTrustPolicyViolation, field.name)
		}
	}
	reg := strings.ToLower(strings.TrimSpace(m.Registry))
	if len(policy.AllowedRegistries) == 0 || !policy.AllowedRegistries[reg] {
		return fmt.Errorf("%w: registry %q not allowlisted", ErrTrustPolicyViolation, reg)
	}
	ns := strings.TrimSpace(m.Namespace)
	pubName := strings.TrimSpace(m.Publisher)
	owner, ok := policy.NamespaceOwners[ns]
	if !ok || strings.TrimSpace(owner) == "" || strings.TrimSpace(owner) != pubName {
		return fmt.Errorf("%w: publisher %q does not own namespace %q", ErrTrustPolicyViolation, pubName, ns)
	}
	if policy.RevokedKeyIDs[m.KeyID] {
		return fmt.Errorf("%w: key %q is revoked", ErrTrustPolicyViolation, m.KeyID)
	}
	pub, ok := policy.TrustedKeys[m.KeyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: unknown or invalid signing key %q", ErrTrustPolicyViolation, m.KeyID)
	}
	now := time.Now().UTC()
	if policy.Now != nil {
		now = policy.Now().UTC()
	}
	if m.ExpiresAt.IsZero() || now.After(m.ExpiresAt) {
		return fmt.Errorf("%w: manifest missing expiry or expired at %s", ErrTrustPolicyViolation, m.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if m.SnapshotEpoch < policy.MinSnapshotEpoch {
		return fmt.Errorf("%w: snapshot epoch %d below minimum %d", ErrTrustPolicyViolation, m.SnapshotEpoch, policy.MinSnapshotEpoch)
	}
	if len(m.Signature) != ed25519.SignatureSize || !ed25519.Verify(pub, m.CanonicalBytes(), m.Signature) {
		return fmt.Errorf("%w: invalid ed25519 signature", ErrTrustPolicyViolation)
	}
	return nil
}

type Capability string

const (
	CapabilityRead    Capability = "read"
	CapabilityPublish Capability = "publish"
	CapabilityPromote Capability = "promote"
)

type Actor struct {
	ID           string
	OrgID        string
	Capabilities map[Capability]bool
}

func (a Actor) can(orgID string, cap Capability) error {
	if a.OrgID != orgID {
		return ErrCrossTenantDenied
	}
	if !a.Capabilities[cap] {
		return fmt.Errorf("%w: missing %s", ErrUnauthorized, cap)
	}
	return nil
}

// ReleaseKey scopes immutable releases strictly within a tenant (ADR-071 §2.3).
type ReleaseKey struct {
	OrgID     string
	Namespace string
	Name      string
	Version   string
}

type ReleaseRecord struct {
	Key            ReleaseKey
	ManifestDigest string
	Publisher      string
	Origin         string
	RuntimeDigest  string
	RuntimeSize    int64
	TestsDigest    string
	TestsSize      int64
	License        string
	MinEngine      string
}

// VerificationKey deduplicates verification jobs per ADR-071 §2.3 & §2.5.
type VerificationKey struct {
	OrgID          string
	ManifestDigest string
	EngineDigest   string
	SuiteDigest    string
	PolicyRevision int64
}

type VerificationStatus string

const (
	StatusPending    VerificationStatus = "pending"
	StatusPassed     VerificationStatus = "passed"
	StatusFailed     VerificationStatus = "failed"
	StatusIncomplete VerificationStatus = "incomplete"
)

type VerificationRecord struct {
	Key             VerificationKey
	Status          VerificationStatus
	AssertionsTotal int
	AssertionsPass  int
	Diagnostics     string
	CompletedAt     time.Time
}

// StackBinding represents an ordered rulepack stack with atomic CAS revision and rollback digest.
type StackBinding struct {
	OrgID        string
	StackID      string
	Revision     int64
	ActiveDigest string
	PriorDigest  string
	RuleIDs      []string
	PriorRuleIDs []string
	CanaryOnly   bool
}

type EngineInfo struct {
	Digest  string
	Revoked bool
	Version string
}

type StackDiffPreview struct {
	AddedRules   []string
	RemovedRules []string
	Unassessed   bool
}

// RegistryPolicy enforces allowlisted hosts, redirect validation, token-realm pinning,
// and strict offline mirror-only mode (ADR-071 §2.4).
type RegistryPolicy struct {
	AllowedHosts map[string]bool
	AllowedRealm string
	OfflineOnly  bool
}

func (p RegistryPolicy) ValidateUpstreamURL(raw string) error {
	if p.OfflineOnly {
		return fmt.Errorf("%w: offline mirror-only mode forbids upstream fetch", ErrUpstreamForbidden)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%w: require https upstream URL", ErrUpstreamForbidden)
	}
	if !p.AllowedHosts[strings.ToLower(u.Hostname())] {
		return fmt.Errorf("%w: host %q not allowlisted", ErrUpstreamForbidden, u.Hostname())
	}
	return nil
}

func (p RegistryPolicy) ValidateRedirect(nextURL string) error {
	return p.ValidateUpstreamURL(nextURL)
}

func (p RegistryPolicy) ValidateTokenRealm(realm string) error {
	if p.OfflineOnly {
		return fmt.Errorf("%w: offline mode forbids token exchange", ErrUpstreamForbidden)
	}
	if p.AllowedRealm == "" || realm != p.AllowedRealm {
		return fmt.Errorf("%w: unexpected token realm %q", ErrUpstreamForbidden, realm)
	}
	return nil
}

// Store is an in-memory reference implementation of the ADR-071 tenant-scoped rulepack
// store, admission gate, retention/GC, CAS binding activation, and engine promotion guard.
type Store struct {
	mu               sync.Mutex
	releases         map[ReleaseKey]ReleaseRecord
	blobs            map[string][]byte // keyed by "<orgID>:<sha256>"
	verifications    map[VerificationKey]VerificationRecord
	bindings         map[string]StackBinding // keyed by "<orgID>:<stackID>"
	inFlightJobs     map[string]bool         // keyed by "<orgID>:<digest>"
	auditHolds       map[string]bool         // keyed by "<orgID>:<digest>"
	engines          map[string]EngineInfo
	trustPolicies    map[string]TrustPolicy
	manifestByDigest map[string]SignedManifest // keyed by "<orgID>:<manifestDigest>"
}

func NewStore() *Store {
	return &Store{
		releases:         make(map[ReleaseKey]ReleaseRecord),
		blobs:            make(map[string][]byte),
		verifications:    make(map[VerificationKey]VerificationRecord),
		bindings:         make(map[string]StackBinding),
		inFlightJobs:     make(map[string]bool),
		auditHolds:       make(map[string]bool),
		engines:          make(map[string]EngineInfo),
		trustPolicies:    make(map[string]TrustPolicy),
		manifestByDigest: make(map[string]SignedManifest),
	}
}

// SetTrustPolicy configures a defensive copy of the tenant TrustPolicy enforced on
// signed release admission and binding activation/rollback (ADR-071 §2.4).
func (s *Store) SetTrustPolicy(orgID string, policy TrustPolicy) {
	cp := TrustPolicy{
		AllowedRegistries: make(map[string]bool, len(policy.AllowedRegistries)),
		NamespaceOwners:   make(map[string]string, len(policy.NamespaceOwners)),
		TrustedKeys:       make(map[string]ed25519.PublicKey, len(policy.TrustedKeys)),
		RevokedKeyIDs:     make(map[string]bool, len(policy.RevokedKeyIDs)),
		MinSnapshotEpoch:  policy.MinSnapshotEpoch,
		Now:               policy.Now,
	}
	for k, v := range policy.AllowedRegistries {
		cp.AllowedRegistries[strings.ToLower(strings.TrimSpace(k))] = v
	}
	for k, v := range policy.NamespaceOwners {
		cp.NamespaceOwners[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	for k, v := range policy.TrustedKeys {
		cp.TrustedKeys[k] = append(ed25519.PublicKey(nil), v...)
	}
	for k, v := range policy.RevokedKeyIDs {
		cp.RevokedKeyIDs[k] = v
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trustPolicies[orgID] = cp
}

// PublishSignedRelease validates signed against the tenant's TrustPolicy (if configured),
// binds release metadata to the signed manifest, checks runtime digest binding, and
// delegates to QuarantineAndPublish.
func (s *Store) PublishSignedRelease(
	actor Actor,
	rec ReleaseRecord,
	runtimeBytes, testsBytes []byte,
	signed SignedManifest,
) error {
	if err := actor.can(rec.Key.OrgID, CapabilityPublish); err != nil {
		return err
	}
	if strings.TrimSpace(rec.ManifestDigest) == "" {
		return fmt.Errorf("%w: missing release ManifestDigest", ErrTrustPolicyViolation)
	}
	if strings.TrimSpace(rec.Key.Namespace) != strings.TrimSpace(signed.Namespace) {
		return fmt.Errorf("%w: release namespace %q does not match signed namespace %q", ErrTrustPolicyViolation, rec.Key.Namespace, signed.Namespace)
	}
	if strings.TrimSpace(rec.Publisher) != "" && strings.TrimSpace(rec.Publisher) != strings.TrimSpace(signed.Publisher) {
		return fmt.Errorf("%w: release publisher %q does not match signed publisher %q", ErrTrustPolicyViolation, rec.Publisher, signed.Publisher)
	}
	rec.Publisher = strings.TrimSpace(signed.Publisher)
	rtSHA := sha256Hex(runtimeBytes)
	if !strings.EqualFold(strings.TrimPrefix(signed.RuntimeDigest, "sha256:"), rtSHA) {
		return ErrDigestMismatch
	}
	s.mu.Lock()
	policy, hasPolicy := s.trustPolicies[rec.Key.OrgID]
	s.mu.Unlock()
	if hasPolicy {
		if err := ValidateSignedManifest(policy, signed); err != nil {
			return err
		}
	}
	if err := s.QuarantineAndPublish(actor, rec, runtimeBytes, testsBytes); err != nil {
		return err
	}
	s.mu.Lock()
	s.manifestByDigest[rec.Key.OrgID+":"+rec.ManifestDigest] = signed
	s.mu.Unlock()
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func tenantBlobKey(orgID, digest string) string {
	return orgID + ":" + strings.ToLower(strings.TrimPrefix(digest, "sha256:"))
}

// QuarantineAndPublish enforces capability, size cap (limit + 1), digest verification,
// and tenant-isolated blob storage (ADR-071 §2.5).
func (s *Store) QuarantineAndPublish(actor Actor, rec ReleaseRecord, runtimeBytes, testsBytes []byte) error {
	if err := actor.can(rec.Key.OrgID, CapabilityPublish); err != nil {
		return err
	}
	if len(runtimeBytes) > MaxRuntimeArtifactBytes {
		return fmt.Errorf("%w: runtime %d > %d", ErrArtifactTooLarge, len(runtimeBytes), MaxRuntimeArtifactBytes)
	}
	if len(testsBytes) > MaxTestsArtifactBytes {
		return fmt.Errorf("%w: tests %d > %d", ErrArtifactTooLarge, len(testsBytes), MaxTestsArtifactBytes)
	}
	rtSHA := sha256Hex(runtimeBytes)
	if rec.RuntimeDigest != "" && !strings.EqualFold(strings.TrimPrefix(rec.RuntimeDigest, "sha256:"), rtSHA) {
		return ErrDigestMismatch
	}
	rec.RuntimeDigest = rtSHA
	rec.RuntimeSize = int64(len(runtimeBytes))

	if len(testsBytes) > 0 {
		tSHA := sha256Hex(testsBytes)
		if rec.TestsDigest != "" && !strings.EqualFold(strings.TrimPrefix(rec.TestsDigest, "sha256:"), tSHA) {
			return ErrDigestMismatch
		}
		rec.TestsDigest = tSHA
		rec.TestsSize = int64(len(testsBytes))
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.blobs[tenantBlobKey(rec.Key.OrgID, rtSHA)] = append([]byte(nil), runtimeBytes...)
	if len(testsBytes) > 0 {
		s.blobs[tenantBlobKey(rec.Key.OrgID, rec.TestsDigest)] = append([]byte(nil), testsBytes...)
	}
	s.releases[rec.Key] = rec
	return nil
}

// GetBlob enforces strict tenant isolation with no cross-tenant existence probing.
func (s *Store) GetBlob(actor Actor, orgID, digest string) ([]byte, bool, error) {
	if err := actor.can(orgID, CapabilityRead); err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.blobs[tenantBlobKey(orgID, digest)]
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), data...), true, nil
}

// RecordVerification stores a verification result and deduplicates repeated jobs by key.
func (s *Store) RecordVerification(v VerificationRecord) (deduped bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.verifications[v.Key]; ok && existing.Status == StatusPassed {
		return true
	}
	s.verifications[v.Key] = v
	return false
}

// HoldBlob marks an audit hold or in-flight job reference protecting a blob from GC.
func (s *Store) HoldBlob(orgID, digest string, inFlight, auditHold bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := tenantBlobKey(orgID, digest)
	if inFlight {
		s.inFlightJobs[k] = true
	}
	if auditHold {
		s.auditHolds[k] = true
	}
}

// PreviewStackDiff compares current and candidate rule IDs without mutating active bindings.
func PreviewStackDiff(currentRules, candidateRules []string, complete bool) StackDiffPreview {
	cur := make(map[string]bool, len(currentRules))
	cand := make(map[string]bool, len(candidateRules))
	for _, id := range currentRules {
		cur[id] = true
	}
	for _, id := range candidateRules {
		cand[id] = true
	}
	var added, removed []string
	for _, id := range candidateRules {
		if !cur[id] {
			added = append(added, id)
		}
	}
	for _, id := range currentRules {
		if !cand[id] {
			removed = append(removed, id)
		}
	}
	return StackDiffPreview{AddedRules: added, RemovedRules: removed, Unassessed: !complete}
}

// ActivateBindingCAS atomically promotes a verified candidate stack binding while keeping
// the prior digest for instant rollback (ADR-071 §3).
func (s *Store) ActivateBindingCAS(
	actor Actor,
	orgID, stackID string,
	expectedRev int64,
	candidateDigest string,
	vkey VerificationKey,
	ruleIDs []string,
	canary bool,
) (StackBinding, error) {
	if err := actor.can(orgID, CapabilityPromote); err != nil {
		return StackBinding{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.verifications[vkey]
	if !ok || v.Status != StatusPassed || v.Key.OrgID != orgID || v.Key.ManifestDigest != candidateDigest {
		return StackBinding{}, ErrVerificationFailed
	}
	seenRules := make(map[string]struct{}, len(ruleIDs))
	for _, rid := range ruleIDs {
		if _, dup := seenRules[rid]; dup {
			return StackBinding{}, fmt.Errorf("%w: %s", ErrStackCollision, rid)
		}
		seenRules[rid] = struct{}{}
	}
	if policy, hasPolicy := s.trustPolicies[orgID]; hasPolicy {
		signed, found := s.manifestByDigest[orgID+":"+candidateDigest]
		if !found {
			return StackBinding{}, fmt.Errorf("%w: missing signed manifest for %s", ErrTrustPolicyViolation, candidateDigest)
		}
		if err := ValidateSignedManifest(policy, signed); err != nil {
			return StackBinding{}, err
		}
	}
	bk := orgID + ":" + stackID
	cur := s.bindings[bk]
	if cur.Revision != expectedRev {
		return StackBinding{}, fmt.Errorf("%w: have rev %d, expected %d", ErrCASConflict, cur.Revision, expectedRev)
	}
	next := StackBinding{
		OrgID:        orgID,
		StackID:      stackID,
		Revision:     cur.Revision + 1,
		ActiveDigest: candidateDigest,
		PriorDigest:  cur.ActiveDigest,
		RuleIDs:      append([]string(nil), ruleIDs...),
		PriorRuleIDs: append([]string(nil), cur.RuleIDs...),
		CanaryOnly:   canary,
	}
	s.bindings[bk] = next
	return next, nil
}

// RollbackBinding restores PriorDigest and PriorRuleIDs atomically, re-checking
// TrustPolicy when configured so rollback cannot reactivate a revoked/expired release.
func (s *Store) RollbackBinding(actor Actor, orgID, stackID string) (StackBinding, error) {
	if err := actor.can(orgID, CapabilityPromote); err != nil {
		return StackBinding{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bk := orgID + ":" + stackID
	cur, ok := s.bindings[bk]
	if !ok || cur.PriorDigest == "" {
		return StackBinding{}, ErrCASConflict
	}
	if policy, hasPolicy := s.trustPolicies[orgID]; hasPolicy {
		signed, found := s.manifestByDigest[orgID+":"+cur.PriorDigest]
		if !found {
			return StackBinding{}, fmt.Errorf("%w: missing signed manifest for rollback target %s", ErrTrustPolicyViolation, cur.PriorDigest)
		}
		if err := ValidateSignedManifest(policy, signed); err != nil {
			return StackBinding{}, err
		}
	}
	next := StackBinding{
		OrgID:        orgID,
		StackID:      stackID,
		Revision:     cur.Revision + 1,
		ActiveDigest: cur.PriorDigest,
		PriorDigest:  cur.ActiveDigest,
		RuleIDs:      append([]string(nil), cur.PriorRuleIDs...),
		PriorRuleIDs: append([]string(nil), cur.RuleIDs...),
	}
	s.bindings[bk] = next
	return next, nil
}

// GarbageCollect deletes only unreferenced tenant blobs, preserving active bindings,
// rollback sets (both manifest and associated runtime/tests blobs), in-flight jobs,
// and audit holds (ADR-071 §2.3).
func (s *Store) GarbageCollect(orgID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := make(map[string]bool)
	activeManifests := make(map[string]bool)
	for _, b := range s.bindings {
		if b.OrgID == orgID {
			if b.ActiveDigest != "" {
				activeManifests[b.ActiveDigest] = true
				keep[tenantBlobKey(orgID, b.ActiveDigest)] = true
			}
			if b.PriorDigest != "" {
				activeManifests[b.PriorDigest] = true
				keep[tenantBlobKey(orgID, b.PriorDigest)] = true
			}
		}
	}
	for _, rel := range s.releases {
		if rel.Key.OrgID != orgID {
			continue
		}
		if activeManifests[rel.ManifestDigest] || activeManifests[rel.RuntimeDigest] {
			if rel.RuntimeDigest != "" {
				keep[tenantBlobKey(orgID, rel.RuntimeDigest)] = true
			}
			if rel.TestsDigest != "" {
				keep[tenantBlobKey(orgID, rel.TestsDigest)] = true
			}
		}
	}
	for k := range s.inFlightJobs {
		keep[k] = true
	}
	for k := range s.auditHolds {
		keep[k] = true
	}
	removed := 0
	prefix := orgID + ":"
	for k := range s.blobs {
		if strings.HasPrefix(k, prefix) && !keep[k] {
			delete(s.blobs, k)
			removed++
		}
	}
	return removed
}

func (s *Store) RegisterEngine(info EngineInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.engines[info.Digest] = info
}

// VerifyEnginePromotion ensures the target engine is available, unrevoked, and verified
// against every active binding in the org before traffic routes to it (ADR-071 §3).
func (s *Store) VerifyEnginePromotion(orgID, engineDigest, suiteDigest string, policyRev int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	eng, ok := s.engines[engineDigest]
	if !ok || eng.Revoked {
		return ErrEngineIncompatible
	}
	for _, b := range s.bindings {
		if b.OrgID != orgID {
			continue
		}
		vk := VerificationKey{
			OrgID:          orgID,
			ManifestDigest: b.ActiveDigest,
			EngineDigest:   engineDigest,
			SuiteDigest:    suiteDigest,
			PolicyRevision: policyRev,
		}
		v, ok := s.verifications[vk]
		if !ok || v.Status != StatusPassed {
			return fmt.Errorf("%w: stack %s not verified on %s", ErrEngineIncompatible, b.StackID, engineDigest)
		}
	}
	return nil
}

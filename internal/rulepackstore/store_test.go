package rulepackstore

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestStore_IsolationCapabilitiesQuarantineCASRollbackGCAndEnginePromotion(t *testing.T) {
	s := NewStore()
	pub := Actor{ID: "pub", OrgID: "org-a", Capabilities: map[Capability]bool{CapabilityPublish: true, CapabilityRead: true}}
	prom := Actor{ID: "prom", OrgID: "org-a", Capabilities: map[Capability]bool{CapabilityPromote: true, CapabilityRead: true}}
	other := Actor{ID: "ext", OrgID: "org-b", Capabilities: map[Capability]bool{CapabilityRead: true, CapabilityPromote: true}}

	rt1 := []byte("runtime-v1")
	rt2 := []byte("runtime-v2")
	rt3 := []byte("runtime-v3-orphan")
	sha1 := sha256Hex(rt1)
	sha2 := sha256Hex(rt2)
	sha3 := sha256Hex(rt3)

	// Separate publish vs promote rights.
	if err := s.QuarantineAndPublish(prom, ReleaseRecord{Key: ReleaseKey{OrgID: "org-a", Namespace: "acme", Name: "r", Version: "1.0.0"}}, rt1, nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("promoter must not publish, got %v", err)
	}
	// Oversized upload rejected at limit + 1.
	oversized := make([]byte, MaxRuntimeArtifactBytes+1)
	if err := s.QuarantineAndPublish(pub, ReleaseRecord{Key: ReleaseKey{OrgID: "org-a", Namespace: "acme", Name: "r", Version: "9.9.9"}}, oversized, nil); !errors.Is(err, ErrArtifactTooLarge) {
		t.Fatalf("expected ErrArtifactTooLarge, got %v", err)
	}

	// Publish valid releases.
	for _, r := range []struct {
		ver  string
		data []byte
	}{{"1.0.0", rt1}, {"2.0.0", rt2}, {"3.0.0", rt3}} {
		if err := s.QuarantineAndPublish(pub, ReleaseRecord{Key: ReleaseKey{OrgID: "org-a", Namespace: "acme", Name: "r", Version: r.ver}}, r.data, nil); err != nil {
			t.Fatalf("publish %s failed: %v", r.ver, err)
		}
	}

	// Cross-tenant read denied.
	if _, _, err := s.GetBlob(other, "org-a", sha1); !errors.Is(err, ErrCrossTenantDenied) {
		t.Fatalf("expected ErrCrossTenantDenied, got %v", err)
	}

	// Verification required before promotion; duplicate passed job deduplicated.
	vk1 := VerificationKey{OrgID: "org-a", ManifestDigest: sha1, EngineDigest: "eng-1", SuiteDigest: "suite-1", PolicyRevision: 1}
	if _, err := s.ActivateBindingCAS(prom, "org-a", "default", 0, sha1, vk1, []string{"R1"}, false); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("unverified promotion must fail, got %v", err)
	}
	if dedup := s.RecordVerification(VerificationRecord{Key: vk1, Status: StatusPassed, CompletedAt: time.Now()}); dedup {
		t.Fatalf("first verification must not be deduped")
	}
	if dedup := s.RecordVerification(VerificationRecord{Key: vk1, Status: StatusFailed, CompletedAt: time.Now()}); !dedup {
		t.Fatalf("second verification must dedup against passed record")
	}
	if _, err := s.ActivateBindingCAS(pub, "org-a", "default", 0, sha1, vk1, []string{"R1"}, false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("publisher must not promote, got %v", err)
	}
	b1, err := s.ActivateBindingCAS(prom, "org-a", "default", 0, sha1, vk1, []string{"R1"}, false)
	if err != nil || b1.Revision != 1 {
		t.Fatalf("activate v1 failed: %+v %v", b1, err)
	}

	// Promote v2 via CAS, test diff preview, then rollback.
	diff := PreviewStackDiff([]string{"R1"}, []string{"R1", "R2"}, true)
	if len(diff.AddedRules) != 1 || diff.AddedRules[0] != "R2" || diff.Unassessed {
		t.Fatalf("unexpected diff: %+v", diff)
	}
	vk2 := VerificationKey{OrgID: "org-a", ManifestDigest: sha2, EngineDigest: "eng-1", SuiteDigest: "suite-1", PolicyRevision: 1}
	s.RecordVerification(VerificationRecord{Key: vk2, Status: StatusPassed})
	if _, err := s.ActivateBindingCAS(prom, "org-a", "default", 0, sha2, vk2, []string{"R1", "R2"}, true); !errors.Is(err, ErrCASConflict) {
		t.Fatalf("stale CAS revision must fail, got %v", err)
	}
	b2, err := s.ActivateBindingCAS(prom, "org-a", "default", 1, sha2, vk2, []string{"R1", "R2"}, true)
	if err != nil || b2.PriorDigest != sha1 || !b2.CanaryOnly {
		t.Fatalf("activate v2 failed: %+v %v", b2, err)
	}

	// GC keeps active (sha2) AND rollback (sha1) blobs while removing orphan (sha3).
	if removed := s.GarbageCollect("org-a"); removed != 1 {
		t.Fatalf("expected 1 orphan removed, got %d", removed)
	}
	if _, ok, _ := s.GetBlob(prom, "org-a", sha1); !ok {
		t.Fatalf("rollback blob must survive GC")
	}
	if _, ok, _ := s.GetBlob(prom, "org-a", sha3); ok {
		t.Fatalf("orphan blob should have been collected")
	}

	rb, err := s.RollbackBinding(prom, "org-a", "default")
	if err != nil || rb.ActiveDigest != sha1 {
		t.Fatalf("rollback failed: %+v %v", rb, err)
	}

	// Engine promotion requires unrevoked verified engine for every active stack.
	s.RegisterEngine(EngineInfo{Digest: "eng-1", Revoked: false, Version: "0.3.0"})
	s.RegisterEngine(EngineInfo{Digest: "eng-revoked", Revoked: true, Version: "0.3.1"})
	s.RegisterEngine(EngineInfo{Digest: "eng-2", Revoked: false, Version: "0.4.0"})
	if err := s.VerifyEnginePromotion("org-a", "eng-1", "suite-1", 1); err != nil {
		t.Fatalf("verified engine should pass: %v", err)
	}
	if err := s.VerifyEnginePromotion("org-a", "eng-revoked", "suite-1", 1); !errors.Is(err, ErrEngineIncompatible) {
		t.Fatalf("revoked engine must fail: %v", err)
	}
	if err := s.VerifyEnginePromotion("org-a", "eng-2", "suite-1", 1); !errors.Is(err, ErrEngineIncompatible) {
		t.Fatalf("unverified engine must fail: %v", err)
	}
}

func TestRegistryPolicy_AllowlistRedirectsRealmAndOfflineMode(t *testing.T) {
	online := RegistryPolicy{
		AllowedHosts: map[string]bool{"ghcr.io": true},
		AllowedRealm: "https://ghcr.io/token",
	}
	if err := online.ValidateUpstreamURL("https://ghcr.io/v2/acme/rules/manifests/1.0.0"); err != nil {
		t.Fatalf("allowlisted host rejected: %v", err)
	}
	if err := online.ValidateRedirect("https://evil.example/blob"); !errors.Is(err, ErrUpstreamForbidden) {
		t.Fatalf("evil redirect must be blocked: %v", err)
	}
	if err := online.ValidateTokenRealm("https://evil.example/token"); !errors.Is(err, ErrUpstreamForbidden) {
		t.Fatalf("unexpected realm must be blocked: %v", err)
	}
	offline := RegistryPolicy{OfflineOnly: true, AllowedHosts: map[string]bool{"ghcr.io": true}}
	if err := offline.ValidateUpstreamURL("https://ghcr.io/v2/acme/rules/manifests/1.0.0"); !errors.Is(err, ErrUpstreamForbidden) {
		t.Fatalf("offline mode must block upstream: %v", err)
	}
}

func TestStore_TrustPolicyAndStackCollision(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fixedNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	rt := []byte("FRPK\x02runtime-bytes")
	rtSHA := sha256Hex(rt)

	sign := func(m SignedManifest) SignedManifest {
		m.Signature = ed25519.Sign(priv, m.CanonicalBytes())
		return m
	}

	s := NewStore()
	policy := TrustPolicy{
		AllowedRegistries: map[string]bool{"ghcr.io": true},
		NamespaceOwners:   map[string]string{"acme": "acme-publisher"},
		TrustedKeys:       map[string]ed25519.PublicKey{"k1": pub},
		RevokedKeyIDs:     map[string]bool{},
		MinSnapshotEpoch:  10,
		Now:               func() time.Time { return fixedNow },
	}
	s.SetTrustPolicy("org-1", policy)

	publisher := Actor{ID: "pub", OrgID: "org-1", Capabilities: map[Capability]bool{CapabilityPublish: true}}
	promoter := Actor{ID: "prom", OrgID: "org-1", Capabilities: map[Capability]bool{CapabilityPromote: true}}
	rec := ReleaseRecord{
		Key:            ReleaseKey{OrgID: "org-1", Namespace: "acme", Name: "sec", Version: "1.0.0"},
		ManifestDigest: "m-signed-1",
	}
	valid := sign(SignedManifest{
		Publisher:     "acme-publisher",
		Namespace:     "acme",
		Registry:      "ghcr.io",
		KeyID:         "k1",
		SnapshotEpoch: 12,
		ExpiresAt:     fixedNow.Add(time.Hour),
		RuntimeDigest: rtSHA,
	})

	// Bad registry, wrong namespace owner, replay epoch, expired, tampered signature.
	badReg := sign(SignedManifest{Publisher: "acme-publisher", Namespace: "acme", Registry: "evil.example", KeyID: "k1", SnapshotEpoch: 12, ExpiresAt: fixedNow.Add(time.Hour), RuntimeDigest: rtSHA})
	if err := s.PublishSignedRelease(publisher, rec, rt, nil, badReg); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected ErrTrustPolicyViolation for registry, got %v", err)
	}
	badOwner := sign(SignedManifest{Publisher: "impostor", Namespace: "acme", Registry: "ghcr.io", KeyID: "k1", SnapshotEpoch: 12, ExpiresAt: fixedNow.Add(time.Hour), RuntimeDigest: rtSHA})
	if err := s.PublishSignedRelease(publisher, rec, rt, nil, badOwner); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected ErrTrustPolicyViolation for owner, got %v", err)
	}
	replay := sign(SignedManifest{Publisher: "acme-publisher", Namespace: "acme", Registry: "ghcr.io", KeyID: "k1", SnapshotEpoch: 9, ExpiresAt: fixedNow.Add(time.Hour), RuntimeDigest: rtSHA})
	if err := s.PublishSignedRelease(publisher, rec, rt, nil, replay); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected ErrTrustPolicyViolation for replay, got %v", err)
	}
	expired := sign(SignedManifest{Publisher: "acme-publisher", Namespace: "acme", Registry: "ghcr.io", KeyID: "k1", SnapshotEpoch: 12, ExpiresAt: fixedNow.Add(-time.Minute), RuntimeDigest: rtSHA})
	if err := s.PublishSignedRelease(publisher, rec, rt, nil, expired); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected ErrTrustPolicyViolation for expiry, got %v", err)
	}
	tampered := valid
	tampered.Signature = append([]byte(nil), valid.Signature...)
	tampered.Signature[0] ^= 0xff
	if err := s.PublishSignedRelease(publisher, rec, rt, nil, tampered); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected ErrTrustPolicyViolation for tampered sig, got %v", err)
	}

	// Valid publish succeeds.
	if err := s.PublishSignedRelease(publisher, rec, rt, nil, valid); err != nil {
		t.Fatalf("valid PublishSignedRelease failed: %v", err)
	}
	vk := VerificationKey{OrgID: "org-1", ManifestDigest: "m-signed-1", EngineDigest: "e1", SuiteDigest: "s1", PolicyRevision: 1}
	s.RecordVerification(VerificationRecord{Key: vk, Status: StatusPassed})

	// Stack rule-ID collision rejected.
	if _, err := s.ActivateBindingCAS(promoter, "org-1", "stack-1", 0, "m-signed-1", vk, []string{"acme/R1", "acme/R1"}, false); !errors.Is(err, ErrStackCollision) {
		t.Fatalf("expected ErrStackCollision, got %v", err)
	}

	// Valid activation succeeds.
	if _, err := s.ActivateBindingCAS(promoter, "org-1", "stack-1", 0, "m-signed-1", vk, []string{"acme/R1", "acme/R2"}, false); err != nil {
		t.Fatalf("valid ActivateBindingCAS failed: %v", err)
	}

	// Revoking key after publish blocks subsequent activation.
	policy.RevokedKeyIDs = map[string]bool{"k1": true}
	s.SetTrustPolicy("org-1", policy)
	if _, err := s.ActivateBindingCAS(promoter, "org-1", "stack-1", 1, "m-signed-1", vk, []string{"acme/R1"}, false); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected ErrTrustPolicyViolation after key revocation, got %v", err)
	}
}

func TestStore_FailClosedManifestGCAndRollbackTrust(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey 1: %v", err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey 2: %v", err)
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	policy := TrustPolicy{
		AllowedRegistries: map[string]bool{"ghcr.io": true},
		NamespaceOwners:   map[string]string{"acme": "acme-pub"},
		TrustedKeys:       map[string]ed25519.PublicKey{"k1": pub1, "k2": pub2},
		RevokedKeyIDs:     map[string]bool{},
		MinSnapshotEpoch:  1,
		Now:               func() time.Time { return now },
	}
	s := NewStore()
	s.SetTrustPolicy("org-1", policy)
	// Caller mutating policy map after SetTrustPolicy must not affect store.
	policy.NamespaceOwners["acme"] = "attacker"
	policy.RevokedKeyIDs["k1"] = true

	publisher := Actor{ID: "pub", OrgID: "org-1", Capabilities: map[Capability]bool{CapabilityPublish: true, CapabilityRead: true}}
	promoter := Actor{ID: "prom", OrgID: "org-1", Capabilities: map[Capability]bool{CapabilityPromote: true, CapabilityRead: true}}

	rt1 := []byte("FRPK-v1-runtime")
	ts1 := []byte("tests-v1")
	rt2 := []byte("FRPK-v2-runtime")
	m1 := SignedManifest{
		Publisher: "acme-pub", Namespace: "acme", Registry: "ghcr.io", KeyID: "k1",
		SnapshotEpoch: 2, ExpiresAt: now.Add(time.Hour), RuntimeDigest: sha256Hex(rt1),
	}
	m1.Signature = ed25519.Sign(priv1, m1.CanonicalBytes())

	// Fail-closed: unlisted namespace and zero expiry and control chars must fail.
	unlisted := SignedManifest{
		Publisher: "acme-pub", Namespace: "unlisted", Registry: "ghcr.io", KeyID: "k1",
		SnapshotEpoch: 2, ExpiresAt: now.Add(time.Hour), RuntimeDigest: sha256Hex(rt1),
	}
	unlisted.Signature = ed25519.Sign(priv1, unlisted.CanonicalBytes())
	if err := ValidateSignedManifest(policy, unlisted); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected unlisted namespace rejection, got %v", err)
	}
	noExp := SignedManifest{
		Publisher: "acme-pub", Namespace: "acme", Registry: "ghcr.io", KeyID: "k1",
		SnapshotEpoch: 2, RuntimeDigest: sha256Hex(rt1),
	}
	noExp.Signature = ed25519.Sign(priv1, noExp.CanonicalBytes())
	if err := ValidateSignedManifest(policy, noExp); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected zero expiry rejection, got %v", err)
	}
	ctrl := SignedManifest{
		Publisher: "acme\npub", Namespace: "acme", Registry: "ghcr.io", KeyID: "k1",
		SnapshotEpoch: 2, ExpiresAt: now.Add(time.Hour), RuntimeDigest: sha256Hex(rt1),
	}
	ctrl.Signature = ed25519.Sign(priv1, ctrl.CanonicalBytes())
	if err := ValidateSignedManifest(policy, ctrl); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected control char rejection, got %v", err)
	}

	// Mismatched release namespace rejected.
	badRel := ReleaseRecord{
		Key:            ReleaseKey{OrgID: "org-1", Namespace: "other", Name: "sec", Version: "1.0.0"},
		ManifestDigest: "manifest-v1",
	}
	if err := s.PublishSignedRelease(publisher, badRel, rt1, ts1, m1); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected namespace mismatch rejection, got %v", err)
	}

	// Publish v1 and v2 keyed by ManifestDigest (!= RuntimeDigest).
	rel1 := ReleaseRecord{
		Key:            ReleaseKey{OrgID: "org-1", Namespace: "acme", Name: "sec", Version: "1.0.0"},
		ManifestDigest: "manifest-v1",
	}
	if err := s.PublishSignedRelease(publisher, rel1, rt1, ts1, m1); err != nil {
		t.Fatalf("publish v1 failed: %v", err)
	}
	m2 := SignedManifest{
		Publisher: "acme-pub", Namespace: "acme", Registry: "ghcr.io", KeyID: "k2",
		SnapshotEpoch: 3, ExpiresAt: now.Add(time.Hour), RuntimeDigest: sha256Hex(rt2),
	}
	m2.Signature = ed25519.Sign(priv2, m2.CanonicalBytes())
	rel2 := ReleaseRecord{
		Key:            ReleaseKey{OrgID: "org-1", Namespace: "acme", Name: "sec", Version: "2.0.0"},
		ManifestDigest: "manifest-v2",
	}
	if err := s.PublishSignedRelease(publisher, rel2, rt2, nil, m2); err != nil {
		t.Fatalf("publish v2 failed: %v", err)
	}

	vk1 := VerificationKey{OrgID: "org-1", ManifestDigest: "manifest-v1", EngineDigest: "e1", SuiteDigest: "s1", PolicyRevision: 1}
	vk2 := VerificationKey{OrgID: "org-1", ManifestDigest: "manifest-v2", EngineDigest: "e1", SuiteDigest: "s1", PolicyRevision: 1}
	s.RecordVerification(VerificationRecord{Key: vk1, Status: StatusPassed})
	s.RecordVerification(VerificationRecord{Key: vk2, Status: StatusPassed})

	if _, err := s.ActivateBindingCAS(promoter, "org-1", "stack-1", 0, "manifest-v1", vk1, []string{"acme/R1"}, false); err != nil {
		t.Fatalf("activate v1 failed: %v", err)
	}
	if _, err := s.ActivateBindingCAS(promoter, "org-1", "stack-1", 1, "manifest-v2", vk2, []string{"acme/R1", "acme/R2"}, false); err != nil {
		t.Fatalf("activate v2 failed: %v", err)
	}

	// GC must preserve runtime AND test blobs referenced by ManifestDigest bindings.
	if removed := s.GarbageCollect("org-1"); removed != 0 {
		t.Fatalf("GC removed %d active/rollback blobs, want 0", removed)
	}
	if _, ok, _ := s.GetBlob(promoter, "org-1", sha256Hex(rt1)); !ok {
		t.Fatalf("rollback runtime blob lost in GC")
	}
	if _, ok, _ := s.GetBlob(promoter, "org-1", sha256Hex(ts1)); !ok {
		t.Fatalf("rollback tests blob lost in GC")
	}

	// Rollback restores PriorRuleIDs cleanly.
	rb, err := s.RollbackBinding(promoter, "org-1", "stack-1")
	if err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	if len(rb.RuleIDs) != 1 || rb.RuleIDs[0] != "acme/R1" {
		t.Fatalf("expected PriorRuleIDs [acme/R1], got %v", rb.RuleIDs)
	}

	// Revoking k2 blocks rolling back to v2.
	s.SetTrustPolicy("org-1", TrustPolicy{
		AllowedRegistries: map[string]bool{"ghcr.io": true},
		NamespaceOwners:   map[string]string{"acme": "acme-pub"},
		TrustedKeys:       map[string]ed25519.PublicKey{"k1": pub1, "k2": pub2},
		RevokedKeyIDs:     map[string]bool{"k2": true},
		MinSnapshotEpoch:  1,
		Now:               func() time.Time { return now },
	})
	if _, err := s.RollbackBinding(promoter, "org-1", "stack-1"); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("expected rollback to revoked k2 release to fail, got %v", err)
	}
}

package rulepackstore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hibouhq/hibou/internal/objstore"
)

// PGStore persists tenant-scoped ADR-071 rulepack metadata in PostgreSQL and
// immutable runtime/test blobs in objstore.Store while enforcing TrustPolicy,
// bounded quarantine, CAS activation/rollback, GC, and engine promotion guards.
type PGStore struct {
	db            *sql.DB
	blobs         objstore.Store
	mu            sync.Mutex
	trustPolicies map[string]TrustPolicy
}

// NewPGStore creates a PostgreSQL + objstore backed rulepack store.
func NewPGStore(db *sql.DB, blobs objstore.Store) *PGStore {
	return &PGStore{
		db:            db,
		blobs:         blobs,
		trustPolicies: make(map[string]TrustPolicy),
	}
}

// NormalizeHexDigest strips an optional sha256: prefix and validates an exact
// 64-character lowercase ASCII hex digest to block path traversal in blob keys.
func NormalizeHexDigest(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "sha256:"))
	if len(clean) != 64 {
		return "", fmt.Errorf("%w: invalid sha256 digest length %d", ErrDigestMismatch, len(clean))
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("%w: invalid character in sha256 digest", ErrDigestMismatch)
		}
	}
	return clean, nil
}

func objectKey(orgID, digest string) (string, error) {
	org := strings.TrimSpace(orgID)
	if org == "" || strings.ContainsAny(org, "/\\\x00") || strings.Contains(org, "..") {
		return "", fmt.Errorf("%w: invalid org id %q", ErrCrossTenantDenied, orgID)
	}
	clean, err := NormalizeHexDigest(digest)
	if err != nil {
		return "", err
	}
	return "rulepacks/" + org + "/" + clean, nil
}

func cloneTrustPolicy(policy TrustPolicy) TrustPolicy {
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
	return cp
}

// SetTrustPolicy configures a defensive copy of the tenant TrustPolicy and writes
// through to PostgreSQL when a database connection is attached.
func (s *PGStore) SetTrustPolicy(orgID string, policy TrustPolicy) {
	cp := cloneTrustPolicy(policy)
	s.mu.Lock()
	s.trustPolicies[orgID] = cp
	s.mu.Unlock()
	if s.db != nil {
		_ = s.persistTrustPolicy(context.Background(), orgID, cp)
	}
}

func (s *PGStore) persistTrustPolicy(ctx context.Context, orgID string, policy TrustPolicy) error {
	regs := make([]string, 0, len(policy.AllowedRegistries))
	for r, ok := range policy.AllowedRegistries {
		if ok {
			regs = append(regs, strings.ToLower(strings.TrimSpace(r)))
		}
	}
	sort.Strings(regs)
	revoked := make([]string, 0, len(policy.RevokedKeyIDs))
	for k, ok := range policy.RevokedKeyIDs {
		if ok {
			revoked = append(revoked, strings.TrimSpace(k))
		}
	}
	sort.Strings(revoked)
	keysHex := make(map[string]string, len(policy.TrustedKeys))
	for id, pk := range policy.TrustedKeys {
		if len(pk) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: invalid ed25519 public key length for %q", ErrTrustPolicyViolation, id)
		}
		keysHex[id] = hex.EncodeToString(pk)
	}
	nsOwners := make(map[string]string, len(policy.NamespaceOwners))
	for ns, owner := range policy.NamespaceOwners {
		nsOwners[strings.TrimSpace(ns)] = strings.TrimSpace(owner)
	}
	regsJSON, _ := json.Marshal(regs)
	nsJSON, _ := json.Marshal(nsOwners)
	keysJSON, _ := json.Marshal(keysHex)
	revJSON, _ := json.Marshal(revoked)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO rulepack_trust_policies (
			org_id, allowed_registries, namespace_owners, trusted_keys_hex,
			revoked_key_ids, min_snapshot_epoch, updated_at
		) VALUES ($1,$2::jsonb,$3::jsonb,$4::jsonb,$5::jsonb,$6,now())
		ON CONFLICT (org_id) DO UPDATE SET
			allowed_registries = EXCLUDED.allowed_registries,
			namespace_owners = EXCLUDED.namespace_owners,
			trusted_keys_hex = EXCLUDED.trusted_keys_hex,
			revoked_key_ids = EXCLUDED.revoked_key_ids,
			min_snapshot_epoch = EXCLUDED.min_snapshot_epoch,
			updated_at = now()
	`, orgID, string(regsJSON), string(nsJSON), string(keysJSON), string(revJSON), int64(policy.MinSnapshotEpoch)) // #nosec G115 -- epoch fits in bigint
	return err
}

// SaveTrustPolicy requires CapabilityPromote and persists the tenant TrustPolicy in PostgreSQL.
func (s *PGStore) SaveTrustPolicy(ctx context.Context, actor Actor, orgID string, policy TrustPolicy) error {
	if err := actor.can(orgID, CapabilityPromote); err != nil {
		return err
	}
	cp := cloneTrustPolicy(policy)
	if err := s.persistTrustPolicy(ctx, orgID, cp); err != nil {
		return err
	}
	s.mu.Lock()
	s.trustPolicies[orgID] = cp
	s.mu.Unlock()
	return nil
}

// LoadTrustPolicy returns the persisted PostgreSQL TrustPolicy for orgID (falling back to in-memory cache).
func (s *PGStore) LoadTrustPolicy(ctx context.Context, orgID string) (TrustPolicy, bool, error) {
	if s.db != nil {
		var regsRaw, nsRaw, keysRaw, revRaw []byte
		var minEpoch int64
		err := s.db.QueryRowContext(ctx, `
			SELECT allowed_registries, namespace_owners, trusted_keys_hex, revoked_key_ids, min_snapshot_epoch
			FROM rulepack_trust_policies WHERE org_id = $1
		`, orgID).Scan(&regsRaw, &nsRaw, &keysRaw, &revRaw, &minEpoch)
		if err == nil {
			var regs, revoked []string
			var nsOwners, keysHex map[string]string
			if err := json.Unmarshal(regsRaw, &regs); err != nil {
				return TrustPolicy{}, false, err
			}
			if err := json.Unmarshal(nsRaw, &nsOwners); err != nil {
				return TrustPolicy{}, false, err
			}
			if err := json.Unmarshal(keysRaw, &keysHex); err != nil {
				return TrustPolicy{}, false, err
			}
			if err := json.Unmarshal(revRaw, &revoked); err != nil {
				return TrustPolicy{}, false, err
			}
			policy := TrustPolicy{
				AllowedRegistries: make(map[string]bool, len(regs)),
				NamespaceOwners:   nsOwners,
				TrustedKeys:       make(map[string]ed25519.PublicKey, len(keysHex)),
				RevokedKeyIDs:     make(map[string]bool, len(revoked)),
			}
			if minEpoch > 0 {
				policy.MinSnapshotEpoch = uint64(minEpoch)
			}
			for _, r := range regs {
				policy.AllowedRegistries[strings.ToLower(strings.TrimSpace(r))] = true
			}
			for _, k := range revoked {
				policy.RevokedKeyIDs[strings.TrimSpace(k)] = true
			}
			for id, h := range keysHex {
				pk, err := hex.DecodeString(strings.TrimSpace(h))
				if err != nil || len(pk) != ed25519.PublicKeySize {
					return TrustPolicy{}, false, fmt.Errorf("%w: corrupt stored public key %q", ErrTrustPolicyViolation, id)
				}
				policy.TrustedKeys[id] = ed25519.PublicKey(pk)
			}
			if policy.NamespaceOwners == nil {
				policy.NamespaceOwners = map[string]string{}
			}
			s.mu.Lock()
			if mem, ok := s.trustPolicies[orgID]; ok && mem.Now != nil {
				policy.Now = mem.Now
			}
			s.mu.Unlock()
			return policy, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return TrustPolicy{}, false, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.trustPolicies[orgID]
	if !ok {
		return TrustPolicy{}, false, nil
	}
	return cloneTrustPolicy(p), true, nil
}

// CLITrustSigningKey matches Fouine's `TrustedSigningKey` JSON schema for `fouine rules pull --trust-policy`.
type CLITrustSigningKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Revoked   bool   `json:"revoked"`
}

// CLIPublisherTrustPolicy matches Fouine's `PublisherTrustPolicy` JSON schema.
type CLIPublisherTrustPolicy struct {
	AllowedRegistries []string                        `json:"allowedRegistries"`
	PublisherKeys     map[string][]CLITrustSigningKey `json:"publisherKeys"`
	NamespaceOwners   map[string]string               `json:"namespaceOwners"`
	RevokedKeyIDs     []string                        `json:"revokedKeyIds"`
	ReferenceDate     string                          `json:"referenceDate"`
}

// ExportCLITrustPolicyJSON exports the tenant TrustPolicy for `fouine rules pull --trust-policy`.
func (s *PGStore) ExportCLITrustPolicyJSON(ctx context.Context, actor Actor, orgID string, now time.Time) (CLIPublisherTrustPolicy, bool, error) {
	if err := actor.can(orgID, CapabilityRead); err != nil {
		return CLIPublisherTrustPolicy{}, false, err
	}
	policy, ok, err := s.LoadTrustPolicy(ctx, orgID)
	if err != nil || !ok {
		return CLIPublisherTrustPolicy{}, ok, err
	}
	regs := make([]string, 0, len(policy.AllowedRegistries))
	for r, allowed := range policy.AllowedRegistries {
		if allowed {
			regs = append(regs, r)
		}
	}
	sort.Strings(regs)
	revoked := make([]string, 0, len(policy.RevokedKeyIDs))
	for id, isRev := range policy.RevokedKeyIDs {
		if isRev {
			revoked = append(revoked, id)
		}
	}
	sort.Strings(revoked)
	pubKeys := make(map[string][]CLITrustSigningKey)
	keyIDs := make([]string, 0, len(policy.TrustedKeys))
	for id := range policy.TrustedKeys {
		keyIDs = append(keyIDs, id)
	}
	sort.Strings(keyIDs)
	owners := make(map[string]struct{})
	for _, owner := range policy.NamespaceOwners {
		if o := strings.TrimSpace(owner); o != "" {
			owners[o] = struct{}{}
		}
	}
	for owner := range owners {
		for _, id := range keyIDs {
			pubKeys[owner] = append(pubKeys[owner], CLITrustSigningKey{
				KeyID:     id,
				PublicKey: hex.EncodeToString(policy.TrustedKeys[id]),
				Revoked:   policy.RevokedKeyIDs[id],
			})
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return CLIPublisherTrustPolicy{
		AllowedRegistries: regs,
		PublisherKeys:     pubKeys,
		NamespaceOwners:   policy.NamespaceOwners,
		RevokedKeyIDs:     revoked,
		ReferenceDate:     now.UTC().Format("2006-01-02"),
	}, true, nil
}

// QuarantineAndPublish enforces capability, size caps, SHA-256 verification,
// tenant-isolated object storage writes, and PostgreSQL release persistence.
func (s *PGStore) QuarantineAndPublish(ctx context.Context, actor Actor, rec ReleaseRecord, runtimeBytes, testsBytes []byte) error {
	return s.publishInternal(ctx, actor, rec, runtimeBytes, testsBytes, nil)
}

// PublishSignedRelease binds release metadata to signed, validates the tenant's
// TrustPolicy when configured, and persists both blobs and signed_manifest_json.
func (s *PGStore) PublishSignedRelease(
	ctx context.Context,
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
	policy, hasPolicy, err := s.LoadTrustPolicy(ctx, rec.Key.OrgID)
	if err != nil {
		return err
	}
	if hasPolicy {
		if err := ValidateSignedManifest(policy, signed); err != nil {
			return err
		}
	}
	rawSigned, err := json.Marshal(signed)
	if err != nil {
		return fmt.Errorf("marshal signed manifest: %w", err)
	}
	return s.publishInternal(ctx, actor, rec, runtimeBytes, testsBytes, rawSigned)
}

func (s *PGStore) publishInternal(ctx context.Context, actor Actor, rec ReleaseRecord, runtimeBytes, testsBytes []byte, signedJSON []byte) error {
	if err := actor.can(rec.Key.OrgID, CapabilityPublish); err != nil {
		return err
	}
	if len(signedJSON) == 0 {
		if _, hasPolicy, err := s.LoadTrustPolicy(ctx, rec.Key.OrgID); err != nil {
			return err
		} else if hasPolicy {
			return fmt.Errorf("%w: unsigned publish rejected while tenant trust policy is active", ErrTrustPolicyViolation)
		}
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
	if rec.ManifestDigest == "" {
		rec.ManifestDigest = rtSHA
	} else if hasControlChars(rec.ManifestDigest) || strings.ContainsAny(rec.ManifestDigest, "/\\") || strings.Contains(rec.ManifestDigest, "..") {
		return fmt.Errorf("%w: invalid manifest digest", ErrDigestMismatch)
	}

	if len(testsBytes) > 0 {
		tSHA := sha256Hex(testsBytes)
		if rec.TestsDigest != "" && !strings.EqualFold(strings.TrimPrefix(rec.TestsDigest, "sha256:"), tSHA) {
			return ErrDigestMismatch
		}
		rec.TestsDigest = tSHA
		rec.TestsSize = int64(len(testsBytes))
	}

	if s.blobs != nil {
		rtKey, err := objectKey(rec.Key.OrgID, rec.RuntimeDigest)
		if err != nil {
			return err
		}
		if err := s.blobs.Put(ctx, rtKey, bytes.NewReader(runtimeBytes), "application/octet-stream"); err != nil {
			return fmt.Errorf("store runtime blob: %w", err)
		}
		if len(testsBytes) > 0 {
			tKey, err := objectKey(rec.Key.OrgID, rec.TestsDigest)
			if err != nil {
				return err
			}
			if err := s.blobs.Put(ctx, tKey, bytes.NewReader(testsBytes), "application/octet-stream"); err != nil {
				return fmt.Errorf("store tests blob: %w", err)
			}
		}
	}

	manifestParam := "null"
	if len(signedJSON) > 0 {
		manifestParam = string(signedJSON)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO rulepack_releases (
			org_id, namespace, name, version, manifest_digest, publisher, origin,
			runtime_digest, runtime_size, tests_digest, tests_size, license, min_engine, signed_manifest_json
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb)
		ON CONFLICT (org_id, namespace, name, version) DO UPDATE SET
			manifest_digest = EXCLUDED.manifest_digest,
			publisher = EXCLUDED.publisher,
			origin = EXCLUDED.origin,
			runtime_digest = EXCLUDED.runtime_digest,
			runtime_size = EXCLUDED.runtime_size,
			tests_digest = EXCLUDED.tests_digest,
			tests_size = EXCLUDED.tests_size,
			license = EXCLUDED.license,
			min_engine = EXCLUDED.min_engine,
			signed_manifest_json = EXCLUDED.signed_manifest_json
	`, rec.Key.OrgID, rec.Key.Namespace, rec.Key.Name, rec.Key.Version,
		rec.ManifestDigest, rec.Publisher, rec.Origin,
		rec.RuntimeDigest, rec.RuntimeSize, rec.TestsDigest, rec.TestsSize,
		rec.License, rec.MinEngine, manifestParam)
	return err
}

// GetBlob reads a tenant-scoped blob from objstore.Store with bounded size enforcement.
func (s *PGStore) GetBlob(ctx context.Context, actor Actor, orgID, digest string) ([]byte, bool, error) {
	if err := actor.can(orgID, CapabilityRead); err != nil {
		return nil, false, err
	}
	if s.blobs == nil {
		return nil, false, nil
	}
	key, err := objectKey(orgID, digest)
	if err != nil {
		return nil, false, err
	}
	exists, err := s.blobs.Exists(ctx, key)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, nil
	}
	rc, err := s.blobs.Get(ctx, key)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, MaxTestsArtifactBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > MaxTestsArtifactBytes {
		return nil, false, ErrArtifactTooLarge
	}
	return data, true, nil
}

// RecordVerification stores a verification record, deduplicating when a passed row already exists.
func (s *PGStore) RecordVerification(ctx context.Context, v VerificationRecord) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var existingStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT status FROM rulepack_verifications
		WHERE org_id = $1 AND manifest_digest = $2 AND engine_digest = $3 AND suite_digest = $4 AND policy_revision = $5
		FOR UPDATE
	`, v.Key.OrgID, v.Key.ManifestDigest, v.Key.EngineDigest, v.Key.SuiteDigest, v.Key.PolicyRevision).Scan(&existingStatus)
	if err == nil && VerificationStatus(existingStatus) == StatusPassed {
		return true, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	completedAt := v.CompletedAt
	if completedAt.IsZero() {
		completedAt = time.Now().UTC()
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO rulepack_verifications (
			org_id, manifest_digest, engine_digest, suite_digest, policy_revision,
			status, assertions_total, assertions_pass, diagnostics, completed_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (org_id, manifest_digest, engine_digest, suite_digest, policy_revision) DO UPDATE SET
			status = EXCLUDED.status,
			assertions_total = EXCLUDED.assertions_total,
			assertions_pass = EXCLUDED.assertions_pass,
			diagnostics = EXCLUDED.diagnostics,
			completed_at = EXCLUDED.completed_at
	`, v.Key.OrgID, v.Key.ManifestDigest, v.Key.EngineDigest, v.Key.SuiteDigest, v.Key.PolicyRevision,
		string(v.Status), v.AssertionsTotal, v.AssertionsPass, v.Diagnostics, completedAt)
	if err != nil {
		return false, err
	}
	return false, tx.Commit()
}

// HoldBlob marks an in-flight job or audit hold protecting a tenant blob from GC.
func (s *PGStore) HoldBlob(ctx context.Context, orgID, digest string, inFlight, auditHold bool) error {
	clean, err := NormalizeHexDigest(digest)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO rulepack_blob_holds (org_id, blob_digest, in_flight, audit_hold, updated_at)
		VALUES ($1, $2, $3, $4, now())
		ON CONFLICT (org_id, blob_digest) DO UPDATE SET
			in_flight = rulepack_blob_holds.in_flight OR EXCLUDED.in_flight,
			audit_hold = rulepack_blob_holds.audit_hold OR EXCLUDED.audit_hold,
			updated_at = now()
	`, orgID, clean, inFlight, auditHold)
	return err
}

// ReleaseInFlightHold clears the in_flight flag on a tenant blob hold while preserving audit_hold.
func (s *PGStore) ReleaseInFlightHold(ctx context.Context, orgID, digest string) error {
	clean, err := NormalizeHexDigest(digest)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE rulepack_blob_holds
		SET in_flight = false, updated_at = now()
		WHERE org_id = $1 AND blob_digest = $2
	`, orgID, clean)
	return err
}

func loadSignedManifestTx(ctx context.Context, tx *sql.Tx, orgID, manifestDigest string) (SignedManifest, bool, error) {
	var raw []byte
	err := tx.QueryRowContext(ctx, `
		SELECT signed_manifest_json FROM rulepack_releases
		WHERE org_id = $1 AND manifest_digest = $2
		LIMIT 1
	`, orgID, manifestDigest).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return SignedManifest{}, false, nil
	}
	if err != nil {
		return SignedManifest{}, false, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return SignedManifest{}, false, nil
	}
	var m SignedManifest
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return SignedManifest{}, false, err
	}
	return m, true, nil
}

// ActivateBindingCAS atomically promotes a verified candidate stack binding in PostgreSQL.
func (s *PGStore) ActivateBindingCAS(
	ctx context.Context,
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
	seenRules := make(map[string]struct{}, len(ruleIDs))
	for _, rid := range ruleIDs {
		if _, dup := seenRules[rid]; dup {
			return StackBinding{}, fmt.Errorf("%w: %s", ErrStackCollision, rid)
		}
		seenRules[rid] = struct{}{}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return StackBinding{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var status string
	err = tx.QueryRowContext(ctx, `
		SELECT status FROM rulepack_verifications
		WHERE org_id = $1 AND manifest_digest = $2 AND engine_digest = $3 AND suite_digest = $4 AND policy_revision = $5
	`, vkey.OrgID, vkey.ManifestDigest, vkey.EngineDigest, vkey.SuiteDigest, vkey.PolicyRevision).Scan(&status)
	if err != nil || VerificationStatus(status) != StatusPassed || vkey.OrgID != orgID || vkey.ManifestDigest != candidateDigest {
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return StackBinding{}, err
		}
		return StackBinding{}, ErrVerificationFailed
	}

	if policy, hasPolicy, err := s.LoadTrustPolicy(ctx, orgID); err != nil {
		return StackBinding{}, err
	} else if hasPolicy {
		signed, found, err := loadSignedManifestTx(ctx, tx, orgID, candidateDigest)
		if err != nil {
			return StackBinding{}, err
		}
		if !found {
			return StackBinding{}, fmt.Errorf("%w: missing signed manifest for %s", ErrTrustPolicyViolation, candidateDigest)
		}
		if err := ValidateSignedManifest(policy, signed); err != nil {
			return StackBinding{}, err
		}
	}

	var curRev int64
	var curActive string
	var curRuleIDsRaw []byte
	err = tx.QueryRowContext(ctx, `
		SELECT revision, active_digest, rule_ids FROM rulepack_stack_bindings
		WHERE org_id = $1 AND stack_id = $2
		FOR UPDATE
	`, orgID, stackID).Scan(&curRev, &curActive, &curRuleIDsRaw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return StackBinding{}, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		curRev = 0
		curActive = ""
		curRuleIDsRaw = []byte("[]")
	}
	if curRev != expectedRev {
		return StackBinding{}, fmt.Errorf("%w: have rev %d, expected %d", ErrCASConflict, curRev, expectedRev)
	}

	var priorRules []string
	_ = json.Unmarshal(curRuleIDsRaw, &priorRules)
	newRulesJSON, _ := json.Marshal(ruleIDs)
	priorRulesJSON, _ := json.Marshal(priorRules)
	nextRev := curRev + 1

	_, err = tx.ExecContext(ctx, `
		INSERT INTO rulepack_stack_bindings (
			org_id, stack_id, revision, active_digest, prior_digest, rule_ids, prior_rule_ids, canary_only, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,now())
		ON CONFLICT (org_id, stack_id) DO UPDATE SET
			revision = EXCLUDED.revision,
			active_digest = EXCLUDED.active_digest,
			prior_digest = EXCLUDED.prior_digest,
			rule_ids = EXCLUDED.rule_ids,
			prior_rule_ids = EXCLUDED.prior_rule_ids,
			canary_only = EXCLUDED.canary_only,
			updated_at = now()
	`, orgID, stackID, nextRev, candidateDigest, curActive, string(newRulesJSON), string(priorRulesJSON), canary)
	if err != nil {
		return StackBinding{}, err
	}
	if err := tx.Commit(); err != nil {
		return StackBinding{}, err
	}
	return StackBinding{
		OrgID:        orgID,
		StackID:      stackID,
		Revision:     nextRev,
		ActiveDigest: candidateDigest,
		PriorDigest:  curActive,
		RuleIDs:      append([]string(nil), ruleIDs...),
		PriorRuleIDs: priorRules,
		CanaryOnly:   canary,
	}, nil
}

// RollbackBinding restores PriorDigest and PriorRuleIDs atomically in PostgreSQL.
func (s *PGStore) RollbackBinding(ctx context.Context, actor Actor, orgID, stackID string) (StackBinding, error) {
	if err := actor.can(orgID, CapabilityPromote); err != nil {
		return StackBinding{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return StackBinding{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var curRev int64
	var curActive, curPrior string
	var curRuleRaw, priorRuleRaw []byte
	err = tx.QueryRowContext(ctx, `
		SELECT revision, active_digest, prior_digest, rule_ids, prior_rule_ids
		FROM rulepack_stack_bindings
		WHERE org_id = $1 AND stack_id = $2
		FOR UPDATE
	`, orgID, stackID).Scan(&curRev, &curActive, &curPrior, &curRuleRaw, &priorRuleRaw)
	if errors.Is(err, sql.ErrNoRows) || curPrior == "" {
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return StackBinding{}, err
		}
		return StackBinding{}, ErrCASConflict
	}
	if err != nil {
		return StackBinding{}, err
	}

	if policy, hasPolicy, err := s.LoadTrustPolicy(ctx, orgID); err != nil {
		return StackBinding{}, err
	} else if hasPolicy {
		signed, found, err := loadSignedManifestTx(ctx, tx, orgID, curPrior)
		if err != nil {
			return StackBinding{}, err
		}
		if !found {
			return StackBinding{}, fmt.Errorf("%w: missing signed manifest for rollback target %s", ErrTrustPolicyViolation, curPrior)
		}
		if err := ValidateSignedManifest(policy, signed); err != nil {
			return StackBinding{}, err
		}
	}

	var curRules, priorRules []string
	_ = json.Unmarshal(curRuleRaw, &curRules)
	_ = json.Unmarshal(priorRuleRaw, &priorRules)
	nextRev := curRev + 1
	_, err = tx.ExecContext(ctx, `
		UPDATE rulepack_stack_bindings
		SET revision = $3, active_digest = $4, prior_digest = $5,
		    rule_ids = $6::jsonb, prior_rule_ids = $7::jsonb, canary_only = false, updated_at = now()
		WHERE org_id = $1 AND stack_id = $2
	`, orgID, stackID, nextRev, curPrior, curActive, string(priorRuleRaw), string(curRuleRaw))
	if err != nil {
		return StackBinding{}, err
	}
	if err := tx.Commit(); err != nil {
		return StackBinding{}, err
	}
	return StackBinding{
		OrgID:        orgID,
		StackID:      stackID,
		Revision:     nextRev,
		ActiveDigest: curPrior,
		PriorDigest:  curActive,
		RuleIDs:      priorRules,
		PriorRuleIDs: curRules,
	}, nil
}

// GarbageCollect removes unreferenced tenant releases/blobs while preserving active bindings,
// rollback targets (manifest + runtime/tests digests), in-flight jobs, and audit holds.
func (s *PGStore) GarbageCollect(ctx context.Context, orgID string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	keepManifests := make(map[string]bool)
	rows, err := tx.QueryContext(ctx, `
		SELECT active_digest, prior_digest FROM rulepack_stack_bindings WHERE org_id = $1
	`, orgID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var a, p string
		if err := rows.Scan(&a, &p); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if a != "" {
			keepManifests[a] = true
		}
		if p != "" {
			keepManifests[p] = true
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}

	keepBlobs := make(map[string]bool)
	holdRows, err := tx.QueryContext(ctx, `
		SELECT blob_digest FROM rulepack_blob_holds WHERE org_id = $1 AND (in_flight OR audit_hold)
	`, orgID)
	if err != nil {
		return 0, err
	}
	for holdRows.Next() {
		var d string
		if err := holdRows.Scan(&d); err != nil {
			_ = holdRows.Close()
			return 0, err
		}
		keepBlobs[d] = true
	}
	if err := holdRows.Close(); err != nil {
		return 0, err
	}

	type relRow struct {
		ns, name, ver, manifest, rt, tests string
	}
	var allRels []relRow
	relRows, err := tx.QueryContext(ctx, `
		SELECT namespace, name, version, manifest_digest, runtime_digest, tests_digest
		FROM rulepack_releases WHERE org_id = $1
	`, orgID)
	if err != nil {
		return 0, err
	}
	for relRows.Next() {
		var r relRow
		if err := relRows.Scan(&r.ns, &r.name, &r.ver, &r.manifest, &r.rt, &r.tests); err != nil {
			_ = relRows.Close()
			return 0, err
		}
		allRels = append(allRels, r)
		if keepManifests[r.manifest] || keepManifests[r.rt] {
			if r.rt != "" {
				keepBlobs[r.rt] = true
			}
			if r.tests != "" {
				keepBlobs[r.tests] = true
			}
		}
	}
	if err := relRows.Close(); err != nil {
		return 0, err
	}

	var deleteBlobs []string
	var removed int
	for _, r := range allRels {
		if keepManifests[r.manifest] || keepManifests[r.rt] || keepBlobs[r.rt] || (r.tests != "" && keepBlobs[r.tests]) {
			// Retain blobs referenced by any surviving release.
			if r.rt != "" {
				keepBlobs[r.rt] = true
			}
			if r.tests != "" {
				keepBlobs[r.tests] = true
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM rulepack_releases WHERE org_id = $1 AND namespace = $2 AND name = $3 AND version = $4
		`, orgID, r.ns, r.name, r.ver); err != nil {
			return 0, err
		}
		removed++
		if r.rt != "" {
			deleteBlobs = append(deleteBlobs, r.rt)
		}
		if r.tests != "" {
			deleteBlobs = append(deleteBlobs, r.tests)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if s.blobs != nil {
		seen := make(map[string]struct{}, len(deleteBlobs))
		for _, d := range deleteBlobs {
			if keepBlobs[d] {
				continue
			}
			if _, dup := seen[d]; dup {
				continue
			}
			seen[d] = struct{}{}
			if key, err := objectKey(orgID, d); err == nil {
				_ = s.blobs.Delete(ctx, key)
			}
		}
	}
	return removed, nil
}

// GetReleaseByManifest fetches the release record matching orgID and manifestDigest.
func (s *PGStore) GetReleaseByManifest(ctx context.Context, orgID, manifestDigest string) (ReleaseRecord, bool, error) {
	var rec ReleaseRecord
	err := s.db.QueryRowContext(ctx, `
		SELECT org_id, namespace, name, version, manifest_digest, publisher, origin,
		       runtime_digest, runtime_size, tests_digest, tests_size, license, min_engine
		FROM rulepack_releases
		WHERE org_id = $1 AND manifest_digest = $2
		LIMIT 1
	`, orgID, manifestDigest).Scan(
		&rec.Key.OrgID, &rec.Key.Namespace, &rec.Key.Name, &rec.Key.Version,
		&rec.ManifestDigest, &rec.Publisher, &rec.Origin,
		&rec.RuntimeDigest, &rec.RuntimeSize, &rec.TestsDigest, &rec.TestsSize,
		&rec.License, &rec.MinEngine,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseRecord{}, false, nil
	}
	if err != nil {
		return ReleaseRecord{}, false, err
	}
	return rec, true, nil
}

// ListReleases returns all tenant rulepack releases ordered deterministically.
func (s *PGStore) ListReleases(ctx context.Context, actor Actor, orgID string) ([]ReleaseRecord, error) {
	if err := actor.can(orgID, CapabilityRead); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT org_id, namespace, name, version, manifest_digest, publisher, origin,
		       runtime_digest, runtime_size, tests_digest, tests_size, license, min_engine
		FROM rulepack_releases
		WHERE org_id = $1
		ORDER BY namespace ASC, name ASC, version ASC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReleaseRecord
	for rows.Next() {
		var rec ReleaseRecord
		if err := rows.Scan(
			&rec.Key.OrgID, &rec.Key.Namespace, &rec.Key.Name, &rec.Key.Version,
			&rec.ManifestDigest, &rec.Publisher, &rec.Origin,
			&rec.RuntimeDigest, &rec.RuntimeSize, &rec.TestsDigest, &rec.TestsSize,
			&rec.License, &rec.MinEngine,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ListStackBindings returns all tenant stack bindings ordered by stack_id.
func (s *PGStore) ListStackBindings(ctx context.Context, actor Actor, orgID string) ([]StackBinding, error) {
	if err := actor.can(orgID, CapabilityRead); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT org_id, stack_id, revision, active_digest, prior_digest, rule_ids, prior_rule_ids, canary_only
		FROM rulepack_stack_bindings
		WHERE org_id = $1
		ORDER BY stack_id ASC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []StackBinding
	for rows.Next() {
		var b StackBinding
		var ruleRaw, priorRaw []byte
		if err := rows.Scan(
			&b.OrgID, &b.StackID, &b.Revision, &b.ActiveDigest, &b.PriorDigest,
			&ruleRaw, &priorRaw, &b.CanaryOnly,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(ruleRaw, &b.RuleIDs)
		_ = json.Unmarshal(priorRaw, &b.PriorRuleIDs)
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetEngine fetches a registered engine record by digest.
func (s *PGStore) GetEngine(ctx context.Context, engineDigest string) (EngineInfo, bool, error) {
	var info EngineInfo
	err := s.db.QueryRowContext(ctx, `
		SELECT digest, version, revoked FROM rulepack_engines WHERE digest = $1
	`, engineDigest).Scan(&info.Digest, &info.Version, &info.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return EngineInfo{}, false, nil
	}
	if err != nil {
		return EngineInfo{}, false, err
	}
	return info, true, nil
}

// ListEngines lists registered engines ordered by digest.
func (s *PGStore) ListEngines(ctx context.Context) ([]EngineInfo, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT digest, version, revoked FROM rulepack_engines ORDER BY digest ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []EngineInfo
	for rows.Next() {
		var info EngineInfo
		if err := rows.Scan(&info.Digest, &info.Version, &info.Revoked); err != nil {
			return nil, err
		}
		out = append(out, info)
	}
	return out, rows.Err()
}

// RegisterEngine upserts an engine record in PostgreSQL.
func (s *PGStore) RegisterEngine(ctx context.Context, info EngineInfo) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO rulepack_engines (digest, version, revoked, updated_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (digest) DO UPDATE SET
			version = EXCLUDED.version,
			revoked = EXCLUDED.revoked,
			updated_at = now()
	`, info.Digest, info.Version, info.Revoked)
	return err
}

// VerifyEnginePromotion ensures the target engine is unrevoked and verified against
// every active stack binding for orgID.
func (s *PGStore) VerifyEnginePromotion(ctx context.Context, orgID, engineDigest, suiteDigest string, policyRev int64) error {
	var revoked bool
	err := s.db.QueryRowContext(ctx, `SELECT revoked FROM rulepack_engines WHERE digest = $1`, engineDigest).Scan(&revoked)
	if err != nil || revoked {
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return ErrEngineIncompatible
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT b.stack_id, COALESCE(v.status, '')
		FROM rulepack_stack_bindings b
		LEFT JOIN rulepack_verifications v
		  ON v.org_id = b.org_id
		 AND v.manifest_digest = b.active_digest
		 AND v.engine_digest = $2
		 AND v.suite_digest = $3
		 AND v.policy_revision = $4
		WHERE b.org_id = $1
	`, orgID, engineDigest, suiteDigest, policyRev)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var stackID, status string
		if err := rows.Scan(&stackID, &status); err != nil {
			return err
		}
		if VerificationStatus(status) != StatusPassed {
			return fmt.Errorf("%w: stack %s not verified on %s", ErrEngineIncompatible, stackID, engineDigest)
		}
	}
	return rows.Err()
}

// PGScanCoordinator persists ADR-066 scan deduplication and CI precedence in PostgreSQL.
type PGScanCoordinator struct {
	db *sql.DB
}

func NewPGScanCoordinator(db *sql.DB) *PGScanCoordinator {
	return &PGScanCoordinator{db: db}
}

func (c *PGScanCoordinator) RegisterOrCheck(ctx context.Context, key ScanDispatchKey, source string) (shouldRun bool, supersededServer bool, err error) {
	src := strings.ToLower(strings.TrimSpace(source))
	if src != "ci" && src != "server" {
		return false, false, fmt.Errorf("invalid scan source %q: must be ci or server", source)
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var existingSource, existingStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT source, status FROM scan_dispatch_coordination
		WHERE repo_id = $1 AND commit_sha = $2 AND policy_revision = $3 AND stack_digest = $4
		FOR UPDATE
	`, key.RepoID, key.CommitSHA, key.PolicyRevision, key.StackDigest).Scan(&existingSource, &existingStatus)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO scan_dispatch_coordination (repo_id, commit_sha, policy_revision, stack_digest, source, status, updated_at)
			VALUES ($1,$2,$3,$4,$5,'dispatched',now())
		`, key.RepoID, key.CommitSHA, key.PolicyRevision, key.StackDigest, src)
		if err != nil {
			return false, false, err
		}
		return true, false, tx.Commit()
	}
	if err != nil {
		return false, false, err
	}
	if existingSource == "server" && src == "server" && existingStatus == "failed" {
		_, err = tx.ExecContext(ctx, `
			UPDATE scan_dispatch_coordination SET status = 'dispatched', updated_at = now()
			WHERE repo_id = $1 AND commit_sha = $2 AND policy_revision = $3 AND stack_digest = $4
		`, key.RepoID, key.CommitSHA, key.PolicyRevision, key.StackDigest)
		if err != nil {
			return false, false, err
		}
		return true, false, tx.Commit()
	}
	if existingSource == src || (existingSource == "ci" && src == "server") {
		return false, false, nil
	}
	if existingSource == "server" && src == "ci" {
		_, err = tx.ExecContext(ctx, `
			UPDATE scan_dispatch_coordination SET source = 'ci', status = 'dispatched', updated_at = now()
			WHERE repo_id = $1 AND commit_sha = $2 AND policy_revision = $3 AND stack_digest = $4
		`, key.RepoID, key.CommitSHA, key.PolicyRevision, key.StackDigest)
		if err != nil {
			return false, false, err
		}
		return true, true, tx.Commit()
	}
	return false, false, nil
}

func (c *PGScanCoordinator) MarkCompleted(ctx context.Context, key ScanDispatchKey, source string) (bool, error) {
	src := strings.ToLower(strings.TrimSpace(source))
	res, err := c.db.ExecContext(ctx, `
		UPDATE scan_dispatch_coordination SET status = 'completed', updated_at = now()
		WHERE repo_id = $1 AND commit_sha = $2 AND policy_revision = $3 AND stack_digest = $4 AND source = $5
	`, key.RepoID, key.CommitSHA, key.PolicyRevision, key.StackDigest, src)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// MarkFailed marks a dispatched scan as failed so subsequent worker retries can run.
func (c *PGScanCoordinator) MarkFailed(ctx context.Context, key ScanDispatchKey, source string) (bool, error) {
	src := strings.ToLower(strings.TrimSpace(source))
	res, err := c.db.ExecContext(ctx, `
		UPDATE scan_dispatch_coordination SET status = 'failed', updated_at = now()
		WHERE repo_id = $1 AND commit_sha = $2 AND policy_revision = $3 AND stack_digest = $4 AND source = $5
	`, key.RepoID, key.CommitSHA, key.PolicyRevision, key.StackDigest, src)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (c *PGScanCoordinator) AuthoritativeSource(ctx context.Context, key ScanDispatchKey) (string, bool, error) {
	var src string
	err := c.db.QueryRowContext(ctx, `
		SELECT source FROM scan_dispatch_coordination
		WHERE repo_id = $1 AND commit_sha = $2 AND policy_revision = $3 AND stack_digest = $4
	`, key.RepoID, key.CommitSHA, key.PolicyRevision, key.StackDigest).Scan(&src)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return src, true, nil
}

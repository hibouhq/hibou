package rulepackstore

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/hibouhq/hibou/internal/objstore"
	"github.com/hibouhq/hibou/internal/store"
)

func testDatabaseURL() string {
	if v := os.Getenv("HIBOU_TEST_DATABASE_URL"); v != "" {
		return v
	}
	return os.Getenv("HIBOU_DATABASE_URL")
}

func TestPGStore_AndPGScanCoordinator(t *testing.T) {
	dsn := testDatabaseURL()
	if dsn == "" {
		t.Skip("HIBOU_TEST_DATABASE_URL / HIBOU_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := store.New(dsn)
	if err != nil {
		t.Skipf("database not available: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := store.Migrate(db); err != nil {
		t.Fatalf("store.Migrate: %v", err)
	}

	blobDir := t.TempDir()
	blobs, err := objstore.NewFilesystemStore(blobDir)
	if err != nil {
		t.Fatalf("NewFilesystemStore: %v", err)
	}

	pg := NewPGStore(db, blobs)
	orgID := "pg-org-" + time.Now().Format("20060102150405.000000000")
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	pg.SetTrustPolicy(orgID, TrustPolicy{
		AllowedRegistries: map[string]bool{"ghcr.io": true},
		NamespaceOwners:   map[string]string{"acme": "acme-pub"},
		TrustedKeys:       map[string]ed25519.PublicKey{"k1": pubKey},
		RevokedKeyIDs:     map[string]bool{},
		MinSnapshotEpoch:  1,
		Now:               func() time.Time { return now },
	})

	publisher := Actor{ID: "pub", OrgID: orgID, Capabilities: map[Capability]bool{CapabilityPublish: true, CapabilityRead: true}}
	promoter := Actor{ID: "prom", OrgID: orgID, Capabilities: map[Capability]bool{CapabilityPromote: true, CapabilityRead: true}}

	rt1 := []byte("pg-runtime-v1")
	ts1 := []byte("pg-tests-v1")
	rt2 := []byte("pg-runtime-v2")
	rtOrphan := []byte("pg-runtime-orphan")

	sign := func(rt []byte, epoch uint64) SignedManifest {
		m := SignedManifest{
			Publisher: "acme-pub", Namespace: "acme", Registry: "ghcr.io", KeyID: "k1",
			SnapshotEpoch: epoch, ExpiresAt: now.Add(time.Hour), RuntimeDigest: sha256Hex(rt),
		}
		m.Signature = ed25519.Sign(privKey, m.CanonicalBytes())
		return m
	}

	if err := pg.PublishSignedRelease(ctx, publisher, ReleaseRecord{
		Key:            ReleaseKey{OrgID: orgID, Namespace: "acme", Name: "sec", Version: "1.0.0"},
		ManifestDigest: "m-pg-1",
	}, rt1, ts1, sign(rt1, 2)); err != nil {
		t.Fatalf("PublishSignedRelease v1: %v", err)
	}
	if err := pg.PublishSignedRelease(ctx, publisher, ReleaseRecord{
		Key:            ReleaseKey{OrgID: orgID, Namespace: "acme", Name: "sec", Version: "2.0.0"},
		ManifestDigest: "m-pg-2",
	}, rt2, nil, sign(rt2, 3)); err != nil {
		t.Fatalf("PublishSignedRelease v2: %v", err)
	}
	if err := pg.PublishSignedRelease(ctx, publisher, ReleaseRecord{
		Key:            ReleaseKey{OrgID: orgID, Namespace: "acme", Name: "sec", Version: "3.0.0"},
		ManifestDigest: "m-pg-orphan",
	}, rtOrphan, nil, sign(rtOrphan, 4)); err != nil {
		t.Fatalf("PublishSignedRelease orphan: %v", err)
	}

	vk1 := VerificationKey{OrgID: orgID, ManifestDigest: "m-pg-1", EngineDigest: "eng-pg-1", SuiteDigest: "suite-1", PolicyRevision: 1}
	vk2 := VerificationKey{OrgID: orgID, ManifestDigest: "m-pg-2", EngineDigest: "eng-pg-1", SuiteDigest: "suite-1", PolicyRevision: 1}
	if dedup, err := pg.RecordVerification(ctx, VerificationRecord{Key: vk1, Status: StatusPassed}); err != nil || dedup {
		t.Fatalf("RecordVerification v1 = (%v, %v)", dedup, err)
	}
	if dedup, err := pg.RecordVerification(ctx, VerificationRecord{Key: vk1, Status: StatusFailed}); err != nil || !dedup {
		t.Fatalf("RecordVerification dedup = (%v, %v)", dedup, err)
	}
	if _, err := pg.RecordVerification(ctx, VerificationRecord{Key: vk2, Status: StatusPassed}); err != nil {
		t.Fatalf("RecordVerification v2: %v", err)
	}

	if _, err := pg.ActivateBindingCAS(ctx, promoter, orgID, "default", 0, "m-pg-1", vk1, []string{"R1"}, false); err != nil {
		t.Fatalf("ActivateBindingCAS v1: %v", err)
	}
	if _, err := pg.ActivateBindingCAS(ctx, promoter, orgID, "default", 1, "m-pg-2", vk2, []string{"R1", "R2"}, true); err != nil {
		t.Fatalf("ActivateBindingCAS v2: %v", err)
	}

	// GC keeps active (m-pg-2) and rollback (m-pg-1 + tests blob), removes only orphan.
	removed, err := pg.GarbageCollect(ctx, orgID)
	if err != nil || removed != 1 {
		t.Fatalf("GarbageCollect = (%d, %v), want (1, nil)", removed, err)
	}
	if _, ok, err := pg.GetBlob(ctx, promoter, orgID, sha256Hex(rt1)); err != nil || !ok {
		t.Fatalf("rollback runtime blob missing: (%v, %v)", ok, err)
	}
	if _, ok, err := pg.GetBlob(ctx, promoter, orgID, sha256Hex(ts1)); err != nil || !ok {
		t.Fatalf("rollback tests blob missing: (%v, %v)", ok, err)
	}
	if _, ok, err := pg.GetBlob(ctx, promoter, orgID, sha256Hex(rtOrphan)); err != nil || ok {
		t.Fatalf("orphan blob should be removed: (%v, %v)", ok, err)
	}

	// Rollback restores PriorRuleIDs.
	rb, err := pg.RollbackBinding(ctx, promoter, orgID, "default")
	if err != nil || rb.ActiveDigest != "m-pg-1" || len(rb.RuleIDs) != 1 || rb.RuleIDs[0] != "R1" {
		t.Fatalf("unexpected rollback: %+v err=%v", rb, err)
	}

	// Engine promotion guard.
	if err := pg.RegisterEngine(ctx, EngineInfo{Digest: "eng-pg-1", Version: "0.3.0", Revoked: false}); err != nil {
		t.Fatalf("RegisterEngine: %v", err)
	}
	if err := pg.VerifyEnginePromotion(ctx, orgID, "eng-pg-1", "suite-1", 1); err != nil {
		t.Fatalf("VerifyEnginePromotion should pass: %v", err)
	}
	if err := pg.RegisterEngine(ctx, EngineInfo{Digest: "eng-pg-rev", Version: "0.3.1", Revoked: true}); err != nil {
		t.Fatalf("RegisterEngine revoked: %v", err)
	}
	if err := pg.VerifyEnginePromotion(ctx, orgID, "eng-pg-rev", "suite-1", 1); !errors.Is(err, ErrEngineIncompatible) {
		t.Fatalf("revoked engine should fail, got %v", err)
	}

	// PGScanCoordinator CI precedence & dedup.
	coord := NewPGScanCoordinator(db)
	key := ScanDispatchKey{RepoID: orgID, CommitSHA: "deadbeef", PolicyRevision: 1, StackDigest: "m-pg-1"}
	if run, sup, err := coord.RegisterOrCheck(ctx, key, "server"); err != nil || !run || sup {
		t.Fatalf("first server = (%v,%v,%v)", run, sup, err)
	}
	if run, sup, err := coord.RegisterOrCheck(ctx, key, "server"); err != nil || run || sup {
		t.Fatalf("dup server = (%v,%v,%v)", run, sup, err)
	}
	if run, sup, err := coord.RegisterOrCheck(ctx, key, "ci"); err != nil || !run || !sup {
		t.Fatalf("ci supersede = (%v,%v,%v)", run, sup, err)
	}
	if ok, err := coord.MarkCompleted(ctx, key, "ci"); err != nil || !ok {
		t.Fatalf("MarkCompleted = (%v,%v)", ok, err)
	}
	if src, ok, err := coord.AuthoritativeSource(ctx, key); err != nil || !ok || src != "ci" {
		t.Fatalf("AuthoritativeSource = (%q,%v,%v)", src, ok, err)
	}

	// Server retry after MarkFailed must be allowed; completed stays deduplicated.
	retryKey := ScanDispatchKey{RepoID: orgID, CommitSHA: "cafebabe", PolicyRevision: 2, StackDigest: "m-pg-1"}
	if run, _, err := coord.RegisterOrCheck(ctx, retryKey, "server"); err != nil || !run {
		t.Fatalf("initial retryKey server = (%v,%v)", run, err)
	}
	if ok, err := coord.MarkFailed(ctx, retryKey, "server"); err != nil || !ok {
		t.Fatalf("MarkFailed = (%v,%v)", ok, err)
	}
	if run, _, err := coord.RegisterOrCheck(ctx, retryKey, "server"); err != nil || !run {
		t.Fatalf("retry after MarkFailed must run, got (%v,%v)", run, err)
	}

	// Path traversal in GetBlob digest must fail closed with ErrDigestMismatch.
	if _, _, err := pg.GetBlob(ctx, promoter, orgID, "../../other-org/secret"); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch on traversal digest, got %v", err)
	}

	// Fresh PGStore instance must load persisted TrustPolicy from PostgreSQL and reject unsigned publish.
	pg2 := NewPGStore(db, blobs)
	if err := pg2.QuarantineAndPublish(ctx, publisher, ReleaseRecord{
		Key:            ReleaseKey{OrgID: orgID, Namespace: "acme", Name: "unsigned", Version: "1.0.0"},
		ManifestDigest: "m-unsigned",
	}, []byte("unsigned-bytes"), nil); !errors.Is(err, ErrTrustPolicyViolation) {
		t.Fatalf("fresh PGStore should enforce persisted TrustPolicy and reject unsigned publish, got %v", err)
	}
	cliPol, ok, err := pg2.ExportCLITrustPolicyJSON(ctx, promoter, orgID, now)
	if err != nil || !ok || len(cliPol.AllowedRegistries) != 1 || cliPol.AllowedRegistries[0] != "ghcr.io" {
		t.Fatalf("ExportCLITrustPolicyJSON = (%+v, %v, %v)", cliPol, ok, err)
	}
}

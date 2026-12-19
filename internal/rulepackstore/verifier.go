package rulepackstore

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// SandboxedVerifyInput describes one isolated verification run against a
// quarantined tenant rulepack release and registered unrevoked engine.
type SandboxedVerifyInput struct {
	OrgID          string
	ManifestDigest string
	EngineDigest   string
	SuiteDigest    string
	PolicyRevision int64
	MinAssertions  int
}

// SandboxedVerifyOutput holds the result returned by a sandboxed verifier worker.
type SandboxedVerifyOutput struct {
	Status          VerificationStatus
	AssertionsTotal int
	AssertionsPass  int
	Diagnostics     string
}

// VerifierFunc executes an isolated verification worker against runtime and test bytes.
type VerifierFunc func(ctx context.Context, runtimeBytes, testsBytes []byte, minAssertions int) (SandboxedVerifyOutput, error)

// RunSandboxedVerification checks actor capabilities and engine revocation status,
// holds runtime/test blobs in_flight while the isolated verifier runs (so GC cannot
// reclaim them mid-run), and records the resulting VerificationRecord in PostgreSQL.
func (s *PGStore) RunSandboxedVerification(
	ctx context.Context,
	actor Actor,
	in SandboxedVerifyInput,
	verify VerifierFunc,
) (VerificationRecord, bool, error) {
	if err := actor.can(in.OrgID, CapabilityPublish); err != nil {
		if err2 := actor.can(in.OrgID, CapabilityPromote); err2 != nil {
			return VerificationRecord{}, false, err
		}
	}
	if verify == nil {
		return VerificationRecord{}, false, errors.New("rulepackstore: verifier function is required")
	}

	eng, ok, err := s.GetEngine(ctx, in.EngineDigest)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	if !ok || eng.Revoked {
		return VerificationRecord{}, false, fmt.Errorf("%w: engine %q unavailable or revoked", ErrEngineIncompatible, in.EngineDigest)
	}

	rel, found, err := s.GetReleaseByManifest(ctx, in.OrgID, in.ManifestDigest)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	if !found {
		return VerificationRecord{}, false, fmt.Errorf("%w: release %q not found", ErrVerificationFailed, in.ManifestDigest)
	}
	if rel.TestsDigest == "" {
		return VerificationRecord{}, false, fmt.Errorf("%w: release %q has no isolated tests artifact", ErrVerificationFailed, in.ManifestDigest)
	}

	if err := s.HoldBlob(ctx, in.OrgID, rel.RuntimeDigest, true, false); err != nil {
		return VerificationRecord{}, false, err
	}
	defer func() { _ = s.ReleaseInFlightHold(context.Background(), in.OrgID, rel.RuntimeDigest) }()
	if err := s.HoldBlob(ctx, in.OrgID, rel.TestsDigest, true, false); err != nil {
		return VerificationRecord{}, false, err
	}
	defer func() { _ = s.ReleaseInFlightHold(context.Background(), in.OrgID, rel.TestsDigest) }()

	rtBytes, ok, err := s.GetBlob(ctx, actor, in.OrgID, rel.RuntimeDigest)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	if !ok {
		return VerificationRecord{}, false, fmt.Errorf("%w: runtime blob missing", ErrVerificationFailed)
	}
	testsBytes, ok, err := s.GetBlob(ctx, actor, in.OrgID, rel.TestsDigest)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	if !ok {
		return VerificationRecord{}, false, fmt.Errorf("%w: tests blob missing", ErrVerificationFailed)
	}

	suiteDigest := in.SuiteDigest
	if suiteDigest == "" {
		suiteDigest = rel.TestsDigest
	}

	out, err := verify(ctx, rtBytes, testsBytes, in.MinAssertions)
	if err != nil {
		rec := VerificationRecord{
			Key: VerificationKey{
				OrgID:          in.OrgID,
				ManifestDigest: in.ManifestDigest,
				EngineDigest:   in.EngineDigest,
				SuiteDigest:    suiteDigest,
				PolicyRevision: in.PolicyRevision,
			},
			Status:      StatusIncomplete,
			Diagnostics: err.Error(),
			CompletedAt: time.Now().UTC(),
		}
		dedup, recErr := s.RecordVerification(ctx, rec)
		if recErr != nil {
			return rec, false, recErr
		}
		return rec, dedup, nil
	}

	status := out.Status
	if status != StatusPassed && status != StatusFailed && status != StatusIncomplete {
		status = StatusIncomplete
	}
	rec := VerificationRecord{
		Key: VerificationKey{
			OrgID:          in.OrgID,
			ManifestDigest: in.ManifestDigest,
			EngineDigest:   in.EngineDigest,
			SuiteDigest:    suiteDigest,
			PolicyRevision: in.PolicyRevision,
		},
		Status:          status,
		AssertionsTotal: out.AssertionsTotal,
		AssertionsPass:  out.AssertionsPass,
		Diagnostics:     out.Diagnostics,
		CompletedAt:     time.Now().UTC(),
	}
	dedup, err := s.RecordVerification(ctx, rec)
	if err != nil {
		return VerificationRecord{}, false, err
	}
	return rec, dedup, nil
}

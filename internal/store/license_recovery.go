package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/license"
)

type LicenseRecoveryCandidate struct {
	OrgID           uuid.UUID
	RepoID          uuid.UUID
	ComponentID     uuid.UUID
	BindingDigest   []byte
	PURL            string
	Name            string
	Version         string
	Ecosystem       string
	Binding         license.Binding
	VerifyVersion   bool
	GoProxyApproved bool
}

// PendingLicenseRecoveries selects unresolved occurrences from the latest
// snapshots for the requested origins, skipping private-labeled memberships,
// components with existing decisions, and unexpired resolutions, while bounding
// candidates per organization.
func (q *Queries) PendingLicenseRecoveries(ctx context.Context, snapshotIDs []uuid.UUID, origins []string, limit int) ([]LicenseRecoveryCandidate, error) {
	return q.licenseCandidates(ctx, snapshotIDs, origins, limit, false, nil)
}

// WaitingLicenseRecoveries also includes scheduled retries that are not due yet.
func (q *Queries) WaitingLicenseRecoveries(ctx context.Context, snapshotID uuid.UUID, origins []string, limit int) ([]LicenseRecoveryCandidate, error) {
	return q.licenseCandidates(ctx, []uuid.UUID{snapshotID}, origins, limit, true, nil)
}

func (q *Queries) licenseCandidates(ctx context.Context, snapshotIDs []uuid.UUID, origins []string, limit int, waiting bool, shipped []uuid.UUID) ([]LicenseRecoveryCandidate, error) {
	if len(snapshotIDs) == 0 || len(origins) == 0 || limit <= 0 {
		return nil, nil
	}
	rows, err := q.rawDB().QueryContext(ctx, `
		WITH permitted AS (
			SELECT snapshot_id,source_id,component_id,binding_digest,origin,verify_version,licenses,expires_at,false AS go_proxy
			FROM permitted_license_occurrences
			WHERE origin=ANY($2::text[]) AND origin<>'go' AND snapshot_id=ANY($1::uuid[])
			UNION ALL
			SELECT a.snapshot_id,a.source_id,a.component_id,a.binding_digest,'go',false,ARRAY[]::text[],'infinity'::timestamptz,
			       g.repo_id IS NOT NULL AND 'go'=ANY($2::text[])
			FROM license_lookup_occurrences a
			LEFT JOIN license_lookup_approvals g ON g.org_id=a.org_id AND g.repo_id=a.repo_id AND g.package_key=`+goApprovalKey+`
			WHERE a.snapshot_id=ANY($1::uuid[]) AND a.binding->>'origin'='go'
			  AND ('go_archive'=ANY($2::text[]) OR ('go'=ANY($2::text[]) AND g.repo_id IS NOT NULL))
		), candidates AS (
			SELECT DISTINCT ON (a.repo_id, a.component_id, a.binding_digest)
				a.org_id, a.repo_id, a.component_id, a.binding_digest,
				c.purl, c.name, c.version, c.ecosystem, a.binding || jsonb_build_object('origin',i.origin) AS binding,i.verify_version,i.go_proxy
			FROM active_license_assertions a
			JOIN permitted i ON i.snapshot_id=a.snapshot_id AND i.source_id=a.source_id AND i.component_id=a.component_id AND i.binding_digest=a.binding_digest
			JOIN components c ON c.id = a.component_id
			WHERE a.snapshot_id = ANY($1::uuid[])
			  AND i.expires_at>now()+interval '30 seconds'
			  -- Only hash matches have a finite expiry in permitted_license_occurrences.
			  AND (i.origin IN ('crates.io','registry.npmjs.org','github.com','go') OR isfinite(i.expires_at))
			  AND ($5::uuid[] IS NULL OR a.component_id=ANY($5))
			  AND ($5 IS NOT NULL OR i.verify_version OR (cardinality(a.licenses)=0 AND cardinality(i.licenses)=0))
			  AND ($5 IS NOT NULL OR i.verify_version OR NOT EXISTS (
				  SELECT FROM license_provider_metadata m WHERE m.purl=c.purl AND m.provider='depsdev'
				  AND m.fetched_at>now()-interval '30 days' AND cardinality(m.licenses)>0 AND i.origin NOT IN ('github.com','go')
			  ))
			  AND NOT EXISTS (
				  SELECT 1 FROM license_resolutions r
				  WHERE r.repo_id = a.repo_id
					AND r.component_id = a.component_id
					AND r.binding_digest = a.binding_digest
					AND (($5 IS NOT NULL AND r.text_retry_at>now()) OR (
					 r.expires_at>now() AND ($5 IS NULL OR r.evidence ? 'files'
					  OR r.evidence->>'reason' IN ('integrity_mismatch','provider_unavailable'))))
					AND NOT (i.go_proxy AND r.provider='go_archive')
					AND NOT ($4::boolean AND COALESCE(r.evidence->>'reason','')='provider_unavailable'
						AND r.attempts<4 AND r.expires_at<=r.first_attempt_at+interval '15 minutes')
			  )
			ORDER BY a.repo_id, a.component_id, a.binding_digest, a.snapshot_id
		),
		fair AS (
			SELECT *, row_number() OVER (PARTITION BY org_id ORDER BY repo_id, component_id, binding_digest) AS rn
			FROM candidates
		)
		SELECT org_id, repo_id, component_id, binding_digest, purl, name, version, ecosystem, binding,verify_version,go_proxy
		FROM fair
		WHERE rn <= CASE WHEN cardinality($1::uuid[])=1 THEN $3 ELSE 4 END
		ORDER BY rn, org_id, repo_id, component_id, binding_digest
		LIMIT $3`, pq.Array(snapshotIDs), pq.Array(origins), limit, waiting, pq.Array(shipped))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LicenseRecoveryCandidate
	for rows.Next() {
		var c LicenseRecoveryCandidate
		var rawBinding []byte
		if err := rows.Scan(&c.OrgID, &c.RepoID, &c.ComponentID, &c.BindingDigest, &c.PURL, &c.Name, &c.Version, &c.Ecosystem, &rawBinding, &c.VerifyVersion, &c.GoProxyApproved); err != nil {
			return nil, err
		}
		if len(rawBinding) > 0 && string(rawBinding) != "{}" {
			if err := json.Unmarshal(rawBinding, &c.Binding); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpsertLicenseResolution records recovery evidence for one occurrence. An
// unexpired integrity_mismatch is never overwritten by a weaker or newer result.
func (q *Queries) UpsertLicenseResolution(ctx context.Context, repoID, componentID uuid.UUID, digest []byte, provider string, licenses []string, evidence map[string]any, expiresAt time.Time) error {
	if licenses == nil {
		licenses = []string{}
	}
	if evidence == nil {
		evidence = map[string]any{}
	}
	rawEvidence, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	_, err = q.execer().ExecContext(ctx, `
		INSERT INTO license_resolutions AS prior (repo_id, component_id, binding_digest, provider, licenses, evidence, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, CASE
		    WHEN $6::jsonb->>'reason'='provider_unavailable' THEN GREATEST(now()+interval '1 minute',$7::timestamptz)
		    ELSE $7 END)
		ON CONFLICT (repo_id, component_id, binding_digest) DO UPDATE SET
			provider = EXCLUDED.provider,
			licenses = CASE WHEN prior.expires_at>now() AND EXCLUDED.evidence ? 'files'
			  AND cardinality(EXCLUDED.licenses)=0 THEN prior.licenses ELSE EXCLUDED.licenses END,
			evidence = EXCLUDED.evidence,
			attempts=prior.attempts+1,
			first_attempt_at=CASE WHEN prior.attempts=0 THEN now() ELSE prior.first_attempt_at END,
			expires_at=CASE
			 -- Unclassified files cannot extend a mutable metadata declaration.
			 WHEN prior.expires_at>now() AND EXCLUDED.evidence ? 'files'
			  AND cardinality(EXCLUDED.licenses)=0 AND cardinality(prior.licenses)>0
			  THEN LEAST(prior.expires_at,EXCLUDED.expires_at)
			 WHEN prior.attempts=0 THEN EXCLUDED.expires_at
			 WHEN EXCLUDED.evidence->>'reason'='provider_unavailable' THEN
			  GREATEST($7::timestamptz,CASE
			   WHEN prior.attempts=1 AND now()<prior.first_attempt_at+interval '5 minutes' THEN prior.first_attempt_at+interval '5 minutes'
			   WHEN prior.attempts<=2 AND now()<prior.first_attempt_at+interval '15 minutes' THEN prior.first_attempt_at+interval '15 minutes'
			   ELSE now()+interval '1 hour' END)
			 ELSE EXCLUDED.expires_at END
		WHERE NOT (
			COALESCE(prior.evidence->>'reason', '') = 'integrity_mismatch'
			AND prior.expires_at > now()
		)`, repoID, componentID, digest, provider, pq.Array(licenses), rawEvidence, expiresAt)
	return err
}

// LicenseRecoveryHeads avoids walking every ref and issuing a query per tag.
// Restrict work to repositories that have a matching checksum or manual approval.
func (q *Queries) LicenseRecoveryHeads(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := q.rawDB().QueryContext(ctx, `SELECT h.id FROM (
 SELECT repo_id FROM license_hash_checks WHERE outcome='matched' AND expires_at>now() AND cardinality(licenses)=0
 UNION SELECT g.repo_id FROM license_lookup_approvals g JOIN repositories repo ON repo.id=g.repo_id AND repo.org_id=g.org_id
 ) approved JOIN refs r ON r.repo_id=approved.repo_id
 CROSS JOIN LATERAL (SELECT id FROM snapshots WHERE ref_id=r.id AND status!='purged'
 AND inventory_set_id IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT 1) h
 WHERE r.pr_state IS NULL OR r.pr_state='open'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// LicenseGateWait never renews a deadline on a repeated evaluation.
func (q *Queries) LicenseGateWait(ctx context.Context, id uuid.UUID) (bool, error) {
	var wait bool
	err := q.rawDB().QueryRowContext(ctx, `INSERT INTO license_gate_waits(snapshot_id) VALUES($1)
 ON CONFLICT(snapshot_id) DO UPDATE SET snapshot_id=EXCLUDED.snapshot_id
 RETURNING deadline>now()`, id).Scan(&wait)
	return wait, err
}

func (q *Queries) ExpireLicenseWaits(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := q.rawDB().QueryContext(ctx, `WITH due AS (
 SELECT snapshot_id FROM license_gate_waits WHERE NOT notified AND deadline<=now()
 ORDER BY deadline LIMIT 250 FOR UPDATE SKIP LOCKED
 ), settled AS (
 UPDATE license_gate_waits w SET notified=true FROM due WHERE w.snapshot_id=due.snapshot_id RETURNING w.snapshot_id
 ) SELECT DISTINCT s.repo_id FROM snapshots s JOIN settled ON settled.snapshot_id=s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

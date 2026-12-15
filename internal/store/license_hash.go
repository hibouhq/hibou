package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

type LicenseHashCheck struct {
	OrgID       uuid.UUID `json:"org_id"`
	RepoID      uuid.UUID `json:"repo_id"`
	ComponentID uuid.UUID `json:"component_id"`
	Origin      string    `json:"origin"`
	Integrity   string    `json:"integrity"`
	PURL        string    `json:"-"`
	Outcome     string    `json:"outcome"`
	Licenses    []string  `json:"licenses"`
	Expires     time.Time `json:"expires_at"`
}

// Hash candidates require a registry binding.
func (q *Queries) LicenseHashCandidates(ctx context.Context, snapshots, missing []uuid.UUID, limit int) ([]LicenseHashCheck, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
 WITH candidates AS (
 SELECT a.org_id,a.repo_id,a.component_id,a.purl,
 a.binding->>'origin' AS origin,a.binding->>'integrity' AS integrity,min(w.deadline) AS deadline
 FROM license_lookup_occurrences a
 LEFT JOIN license_gate_waits w ON w.snapshot_id=a.snapshot_id AND w.deadline>now()
 LEFT JOIN permitted_license_occurrences p ON p.snapshot_id=a.snapshot_id
 AND p.component_id=a.component_id AND p.binding_digest=a.binding_digest AND p.source_id=a.source_id
 WHERE a.snapshot_id=ANY($1::uuid[])
 AND ($2::uuid[] IS NULL OR a.component_id=ANY($2))
 AND ($2 IS NOT NULL OR NOT EXISTS (SELECT FROM license_hash_checks WHERE outcome='throttled' AND expires_at>now()))
 AND (p.repo_id IS NULL OR p.verify_version)
 AND ((a.binding->>'origin'='crates.io' AND a.purl LIKE 'pkg:cargo/%' AND length(a.binding->>'integrity')=64)
 OR (a.binding->>'origin'='registry.npmjs.org' AND a.purl LIKE 'pkg:npm/%' AND length(a.binding->>'integrity')=95)
 OR (a.binding->>'origin'='pypi' AND a.purl LIKE 'pkg:pypi/%' AND length(a.binding->>'integrity')=64)
 OR (a.binding->>'origin'='rubygems' AND a.purl LIKE 'pkg:gem/%' AND length(a.binding->>'integrity')=64)
 OR (a.binding->>'origin'='maven' AND a.purl LIKE 'pkg:maven/%' AND length(a.binding->>'integrity') IN (64,95))
 OR (a.binding->>'origin'='nuget' AND a.purl LIKE 'pkg:nuget/%' AND length(a.binding->>'integrity') IN (64,95)))
 AND COALESCE(a.binding->>'repository','')='' AND COALESCE(a.binding->>'commit','')=''
 AND NOT EXISTS (SELECT FROM license_hash_checks h WHERE h.org_id=a.org_id AND h.repo_id=a.repo_id
 AND h.component_id=a.component_id AND h.origin=a.binding->>'origin' AND h.integrity=a.binding->>'integrity'
 AND h.expires_at>now() AND NOT ($2 IS NOT NULL AND h.outcome IN ('unavailable','throttled')))
 AND NOT EXISTS (SELECT FROM license_resolutions r WHERE r.repo_id=a.repo_id AND r.component_id=a.component_id
 AND r.binding_digest=a.binding_digest AND r.expires_at>now() AND
 (r.evidence->>'reason'='integrity_mismatch' OR r.evidence->>'registry_verified'='true'))
 GROUP BY 1,2,3,4,5,6
 )
 SELECT org_id,repo_id,component_id,purl,origin,integrity FROM candidates
 ORDER BY deadline NULLS LAST,row_number() OVER (PARTITION BY org_id ORDER BY deadline NULLS LAST,repo_id,component_id,integrity),org_id LIMIT $3`, pq.Array(snapshots), pq.Array(missing), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LicenseHashCheck
	for rows.Next() {
		var h LicenseHashCheck
		if err := rows.Scan(&h.OrgID, &h.RepoID, &h.ComponentID, &h.PURL, &h.Origin, &h.Integrity); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (q *Queries) SaveLicenseHashChecks(ctx context.Context, checks []LicenseHashCheck) error {
	data, err := json.Marshal(checks)
	if err != nil {
		return err
	}
	_, err = q.execer().ExecContext(ctx, `INSERT INTO license_hash_checks
 SELECT org_id,repo_id,component_id,origin,integrity,outcome,coalesce(licenses,'{}'),expires_at
 FROM jsonb_to_recordset($1::jsonb) AS x(org_id uuid,repo_id uuid,component_id uuid,origin text,
 integrity text,outcome text,licenses text[],expires_at timestamptz)
 ON CONFLICT(org_id,repo_id,component_id,origin,integrity) DO UPDATE SET
 outcome=EXCLUDED.outcome,licenses=EXCLUDED.licenses,expires_at=EXCLUDED.expires_at`, string(data))
	return err
}

// LicenseHashHeads selects active PR and default branch inventories in one
// query. Include outstanding gate waits even for older snapshots.
func (q *Queries) LicenseHashHeads(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
 WITH expired AS (
 DELETE FROM license_hash_checks WHERE ctid IN (
 SELECT ctid FROM license_hash_checks WHERE expires_at<now()-interval '1 day' LIMIT 500
 ))
 SELECT h.id FROM repositories r JOIN refs f ON f.repo_id=r.id
 CROSS JOIN LATERAL (SELECT id FROM snapshots WHERE ref_id=f.id AND status!='purged'
 AND inventory_set_id IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT 1) h
 WHERE ((f.ref_type='branch' AND f.name=r.default_branch) OR f.pr_state='open')
 UNION SELECT snapshot_id FROM license_gate_waits WHERE deadline>now()`)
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

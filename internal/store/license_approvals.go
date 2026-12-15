package store

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/hibouhq/hibou/internal/license"
	"github.com/hibouhq/hibou/internal/licenseresolve"
)

type LicenseApproval struct {
	PROnly      bool            `json:"pr_only"`
	RepoID      uuid.UUID       `json:"repo_id"`
	ComponentID uuid.UUID       `json:"component_id"`
	Digest      []byte          `json:"digest"`
	Repo        string          `json:"repo"`
	PURL        string          `json:"purl"`
	Binding     license.Binding `json:"binding"`
}

// A Go grant covers one exact module archive across paths. Keep this key
// distinct from the version-independent grants used by deps.dev.
const goApprovalKey = `jsonb_build_array('go',a.purl,a.binding->>'integrity')::text`

// Only the current default branch and open PRs supply suggestions. Keep
// approvals visible for revocation even after the dependency disappears.
const pendingApprovals = `
 SELECT DISTINCT ON (a.repo_id,k.package_key) a.repo_id,a.component_id,a.binding_digest,a.binding,a.purl,r.slug,k.package_key,(f.ref_type<>'branch') AS pr_only
 FROM repositories r JOIN refs f ON f.repo_id=r.id
 CROSS JOIN LATERAL (SELECT id FROM snapshots WHERE ref_id=f.id AND status!='purged'
 AND inventory_set_id IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT 1) h
 JOIN license_lookup_occurrences a ON a.snapshot_id=h.id AND a.org_id=r.org_id AND a.repo_id=r.id
 CROSS JOIN LATERAL (SELECT CASE WHEN a.binding->>'origin'='go' THEN ` + goApprovalKey + ` ELSE a.package_key END AS package_key) k
 WHERE r.org_id=$1 AND ((f.ref_type='branch' AND f.name=r.default_branch) OR f.pr_state='open')
 AND a.binding->>'origin' IN ('registry.npmjs.org','crates.io','github.com','go')
 AND length(k.package_key)<1800
 AND NOT EXISTS (SELECT FROM license_lookup_approvals g WHERE g.org_id=a.org_id AND g.repo_id=a.repo_id AND g.package_key=k.package_key)
 AND (a.binding->>'origin'<>'go' OR NOT EXISTS (SELECT FROM license_resolutions r
 WHERE r.repo_id=a.repo_id AND r.component_id=a.component_id AND r.binding_digest=a.binding_digest
 AND r.expires_at>now() AND cardinality(r.licenses)>0))
 AND NOT EXISTS (SELECT FROM permitted_license_occurrences i WHERE i.snapshot_id=a.snapshot_id
 AND i.component_id=a.component_id AND i.binding_digest=a.binding_digest)
 ORDER BY a.repo_id,k.package_key,pr_only,a.purl,a.binding_digest`

const currentApprovals = `
 SELECT g.repo_id,g.component_id,g.binding_digest,g.binding,c.purl,r.slug,false AS pr_only
 FROM license_lookup_approvals g JOIN repositories r ON r.id=g.repo_id AND r.org_id=g.org_id
 JOIN components c ON c.id=g.component_id WHERE g.org_id=$1`

func (q *Queries) LicenseApprovals(ctx context.Context, org uuid.UUID, approved bool, search string, offset int) ([]LicenseApproval, bool, error) {
	source := pendingApprovals
	if approved {
		source = currentApprovals
	}
	rows, err := q.rawDB().QueryContext(ctx, `SELECT repo_id,component_id,binding_digest,binding,purl,slug,pr_only FROM (`+source+`) choices
 WHERE strpos(lower(purl),lower($2))>0 OR strpos(lower(slug),lower($2))>0
 ORDER BY slug,purl,repo_id,component_id,binding_digest LIMIT 51 OFFSET $3`, org, search, offset)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	list := []LicenseApproval{}
	for rows.Next() {
		var item LicenseApproval
		var raw []byte
		if err := rows.Scan(&item.RepoID, &item.ComponentID, &item.Digest, &raw, &item.PURL, &item.Repo, &item.PROnly); err != nil {
			return nil, false, err
		}
		if err := json.Unmarshal(raw, &item.Binding); err != nil {
			return nil, false, err
		}
		list = append(list, item)
	}
	return list[:min(len(list), 50)], len(list) > 50, rows.Err()
}

// Apply the displayed selection in one transaction. A concurrent change
// invalidates the batch instead of silently approving a different package.
func (q *Queries) SetLicenseApprovals(ctx context.Context, org uuid.UUID, items []LicenseApproval, allow bool) (bool, error) {
	if len(items) == 0 {
		return false, nil
	}
	if allow {
		for _, item := range items {
			if !licenseresolve.ValidPublicBinding(item.PURL, item.Binding) {
				return false, nil
			}
		}
	}
	data, err := json.Marshal(items)
	if err != nil {
		return false, err
	}
	tx, err := q.BeginTx(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	const selection = `WITH selected AS (
 SELECT repo_id,component_id,decode(digest,'base64') AS binding_digest,purl,binding
 FROM jsonb_to_recordset($2::jsonb) AS x(repo_id uuid,component_id uuid,digest text,purl text,binding jsonb)
 ) `
	query := selection + `DELETE FROM license_lookup_approvals g USING selected s
 WHERE g.org_id=$1 AND g.repo_id=s.repo_id AND g.component_id=s.component_id
 AND g.binding_digest=s.binding_digest`
	if allow {
		query = selection + `INSERT INTO license_lookup_approvals
 (org_id,repo_id,component_id,binding_digest,binding,package_key)
 SELECT $1,c.repo_id,c.component_id,c.binding_digest,c.binding,c.package_key
 FROM (` + pendingApprovals + `) c JOIN selected s USING(repo_id,component_id,binding_digest,purl,binding)
 ORDER BY c.repo_id,c.package_key ON CONFLICT DO NOTHING`
	}
	result, err := tx.ExecContext(ctx, query, org, string(data))
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil || n != int64(len(items)) {
		return false, err
	}
	return true, tx.Commit()
}

type ApprovedPackage struct {
	OrgID, RepoID uuid.UUID
	PURL          string
}

func (q *Queries) ApprovedPackages(ctx context.Context, snapshots []uuid.UUID) ([]ApprovedPackage, error) {
	rows, err := q.rawDB().QueryContext(ctx, `SELECT DISTINCT org_id,repo_id,purl FROM approved_license_occurrences
 WHERE snapshot_id=ANY($1::uuid[]) AND origin<>'github.com' AND expires_at>now()+interval '30 seconds'`, pq.Array(snapshots))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ApprovedPackage
	for rows.Next() {
		var p ApprovedPackage
		if err := rows.Scan(&p.OrgID, &p.RepoID, &p.PURL); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

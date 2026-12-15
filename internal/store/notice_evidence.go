package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// NoticeEvidenceFile is one licence or notice file recovered from a verified
// package archive (license_resolutions.evidence.files).
type NoticeEvidenceFile struct {
	Path         string
	Text         string
	License      string
	Confidence   float64
	ClassifiedBy string `json:"-"`
}

// NoticeEvidence is what the server holds about one component of a snapshot
// for a third-party notices document (ADR-051, ADR-064 §3).
type NoticeEvidence struct {
	ComponentID uuid.UUID
	Purl        string
	// Declared are the snapshot-local or fallback archive expressions (Tier 3), sorted.
	Declared []string
	// Files are the recovered texts (Tier 2), sorted by path then text.
	Files []NoticeEvidenceFile
}

// NoticeComponent omits the gate's computed licenses. Notices use the
// source declarations and actual files, so evaluating the gate here would
// duplicate the assertion and recovery joins.
type NoticeComponent struct {
	ID                             uuid.UUID
	Purl, Name, Version, Ecosystem string
}

func (q *Queries) ListNoticeComponents(ctx context.Context, orgID, repoID, snapshotID uuid.UUID) ([]NoticeComponent, map[uuid.UUID]json.RawMessage, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
		SELECT c.id,c.purl,c.name,c.version,c.ecosystem,sc.labels
		FROM snapshots s JOIN snapshot_components sc ON sc.snapshot_id=s.id
		JOIN components c ON c.id=sc.component_id
		WHERE s.org_id=$1 AND s.repo_id=$2 AND s.id=$3 AND s.status<>'purged' AND s.inventory_set_id IS NOT NULL`, orgID, repoID, snapshotID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []NoticeComponent
	labels := make(map[uuid.UUID]json.RawMessage)
	for rows.Next() {
		var c NoticeComponent
		var raw json.RawMessage
		if err := rows.Scan(&c.ID, &c.Purl, &c.Name, &c.Version, &c.Ecosystem, &raw); err != nil {
			return nil, nil, err
		}
		out = append(out, c)
		labels[c.ID] = raw
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	// A recorded empty inventory is valid. An absent or purged inventory
	// cannot establish completeness, even if strict mode sees no gaps.
	if len(out) == 0 {
		var exists bool
		err := q.rawDB().QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM snapshots
			WHERE org_id=$1 AND repo_id=$2 AND id=$3 AND status<>'purged'
			AND inventory_set_id IS NOT NULL)`, orgID, repoID, snapshotID).Scan(&exists)
		if err != nil {
			return nil, nil, err
		}
		if !exists {
			return nil, nil, sql.ErrNoRows
		}
	}
	return out, labels, nil
}

// ListNoticeEvidence returns the licence evidence of a snapshot's components
// for one organization: active snapshot-local declarations and the texts of
// unexpired recovery results. A result that failed its integrity check never
// supplies text. Rows are ordered by purl; a component with neither a
// declaration nor a text is absent.
func (q *Queries) ListNoticeEvidence(ctx context.Context, orgID, snapshotID uuid.UUID, shipped []uuid.UUID) ([]NoticeEvidence, error) {
	if len(shipped) == 0 {
		return nil, nil
	}
	// Deduplicate bindings before joining potentially large archive texts.
	// Expanding declarations here would multiply the text by the number
	// of expressions and require a DISTINCT sort over full JSON documents.
	rows, err := q.rawDB().QueryContext(ctx, `
		WITH bindings AS (
			SELECT DISTINCT repo_id,component_id,binding_digest,licenses
			FROM active_license_assertions
			WHERE org_id=$1 AND snapshot_id=$2 AND component_id=ANY($3::uuid[])
		)
		SELECT a.component_id,c.purl,a.licenses,r.evidence->'files',
		  CASE WHEN cardinality(a.licenses)=0 THEN r.evidence->'archive_declarations' END, COALESCE(r.evidence->>'classifier','')
		FROM bindings a
		JOIN components c ON c.id=a.component_id
		LEFT JOIN license_resolutions live ON live.repo_id=a.repo_id AND live.component_id=a.component_id
		  AND live.binding_digest=a.binding_digest AND live.expires_at>now()
		LEFT JOIN active_offline_license_files offline ON offline.snapshot_id=$2
		  AND offline.component_id=a.component_id AND offline.binding_digest=a.binding_digest
		CROSS JOIN LATERAL (SELECT CASE
		  WHEN live.evidence->>'reason'='integrity_mismatch' THEN NULL
		  WHEN live.evidence ? 'files' THEN live.evidence
		  ELSE offline.evidence END AS evidence) r
		ORDER BY c.purl,a.component_id`, orgID, snapshotID, pq.Array(shipped))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NoticeEvidence
	for rows.Next() {
		var e NoticeEvidence
		var rawFiles, archive []byte
		var version string
		if err := rows.Scan(&e.ComponentID, &e.Purl, pq.Array(&e.Declared), &rawFiles, &archive, &version); err != nil {
			return nil, err
		}
		if len(archive) > 0 {
			if err := json.Unmarshal(archive, &e.Declared); err != nil {
				return nil, err
			}
		}
		if len(rawFiles) > 0 {
			if err := json.Unmarshal(rawFiles, &e.Files); err != nil {
				return nil, err
			}
			for i := range e.Files {
				e.Files[i].ClassifiedBy = version
			}
			e.Files = slices.DeleteFunc(e.Files, func(f NoticeEvidenceFile) bool { return f.Path == "" })
		}
		if len(e.Declared) == 0 && len(e.Files) == 0 {
			continue
		}
		if n := len(out); n > 0 && out[n-1].ComponentID == e.ComponentID {
			prev := &out[n-1]
			prev.Declared = append(prev.Declared, e.Declared...)
			prev.Files = append(prev.Files, e.Files...)
		} else {
			out = append(out, e)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		e := &out[i]
		slices.Sort(e.Declared)
		e.Declared = slices.Compact(e.Declared)
		slices.SortFunc(e.Files, func(a, b NoticeEvidenceFile) int {
			if d := cmp.Compare(a.Path, b.Path); d != 0 {
				return d
			}
			return cmp.Compare(a.Text, b.Text)
		})
		e.Files = slices.CompactFunc(e.Files, func(a, b NoticeEvidenceFile) bool { return a.Path == b.Path && a.Text == b.Text })
	}
	return out, nil
}

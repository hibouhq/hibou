package store

import (
	"context"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/store/dbgen"
)

// ReportInventory separates complete coverage (reuse the evaluated delta)
// from a partial comparison of sealed sources. Matched can be positive even
// when both inventories contain zero components.
type ReportInventory struct {
	Complete      bool
	Matched       int
	MissingOnHead int
	Base, Head    []dbgen.Component
}

// ReportInventoryMode determines when component rows are needed.
type ReportInventoryMode uint8

const (
	ReportCoverageOnly ReportInventoryMode = iota
	ReportPartialInventory
	ReportFullInventory
)

// CompareReportInventory matches producers before unioning their component
// IDs. Read membership, revocations and coverage in one statement. The normal
// complete case reads only source metadata unless a projection is requested.
// If all matched sets are identical, both slices stay empty (zero changes).
func (q *Queries) CompareReportInventory(ctx context.Context, base, head uuid.UUID, mode ReportInventoryMode) (ReportInventory, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
 WITH targets AS (
   SELECT b.id AS base, h.id AS head, b.org_id
   FROM snapshots b JOIN snapshots h ON h.org_id=b.org_id
   JOIN refs br ON br.id=b.ref_id JOIN refs hr ON hr.id=h.ref_id AND hr.repo_id=br.repo_id
   WHERE b.id=$1 AND h.id=$2
 ), sources AS (
   SELECT src.snapshot_id, src.label, COALESCE(a.tool_name,'') AS tool,
          src.extraction_run_id IS NOT NULL AS extracted,
          CASE WHEN a.revoked_at IS NULL AND src.label<>'' THEN i.id END AS set_id
   FROM targets t JOIN inventory_sources src ON src.snapshot_id IN (t.base,t.head)
   LEFT JOIN snapshot_artifacts a ON a.id=src.artifact_id
   LEFT JOIN inventory_sets i ON i.id=src.set_id AND i.org_id=t.org_id AND i.sealed_at IS NOT NULL
 ), pairs AS (
   SELECT b.set_id AS base_set, h.set_id AS head_set
   FROM (SELECT * FROM sources WHERE snapshot_id=$1) b
   FULL JOIN (SELECT * FROM sources WHERE snapshot_id=$2) h USING(label,tool,extracted)
 ), coverage AS (
   SELECT count(*) FILTER (WHERE base_set IS NOT NULL AND head_set IS NOT NULL) AS matched,
          count(*) FILTER (WHERE base_set IS NOT NULL AND head_set IS NULL) AS missing_on_head,
          bool_or(base_set<>head_set) AS changed,
          COALESCE(bool_and(base_set IS NOT NULL AND head_set IS NOT NULL),false) AS complete
   FROM pairs
 ), selected AS MATERIALIZED (
   SELECT DISTINCT s.is_head,s.set_id
   FROM pairs p CROSS JOIN coverage v
   CROSS JOIN LATERAL (VALUES (false,p.base_set),(true,p.head_set)) s(is_head,set_id)
   WHERE p.base_set IS NOT NULL AND p.head_set IS NOT NULL AND v.changed AND ($3 OR ($4 AND NOT v.complete))
 ), members AS (
   SELECT DISTINCT s.is_head,m.component_id
   FROM selected s JOIN inventory_set_components m ON m.set_id=s.set_id
 )
 SELECT v.matched,v.missing_on_head,v.complete,COALESCE(m.is_head,false),COALESCE(c.purl,''),
        COALESCE(c.name,''),COALESCE(c.version,''),COALESCE(c.ecosystem,'')
 FROM coverage v LEFT JOIN members m ON true LEFT JOIN components c ON c.id=m.component_id
 ORDER BY m.is_head,c.purl COLLATE "C"`, base, head, mode == ReportFullInventory, mode == ReportPartialInventory)
	if err != nil {
		return ReportInventory{}, err
	}
	defer rows.Close()
	var result ReportInventory
	for rows.Next() {
		var c dbgen.Component
		var isHead bool
		if err := rows.Scan(&result.Matched, &result.MissingOnHead, &result.Complete, &isHead, &c.Purl, &c.Name, &c.Version, &c.Ecosystem); err != nil {
			return ReportInventory{}, err
		}
		if c.Purl == "" {
			continue
		}
		if isHead {
			result.Head = append(result.Head, c)
		} else {
			result.Base = append(result.Base, c)
		}
	}
	return result, rows.Err()
}

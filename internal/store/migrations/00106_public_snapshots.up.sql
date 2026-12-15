-- One active signed snapshot per target inventory. Neither table grants
-- lookup permission. Removing the activation revokes all its records.
CREATE TABLE public_snapshot_imports (
 snapshot_id uuid PRIMARY KEY REFERENCES snapshots(id) ON DELETE CASCADE,
 manifest_id uuid NOT NULL,
 generated_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>generated_at)
);
CREATE TABLE offline_license_files (
 snapshot_id uuid NOT NULL REFERENCES public_snapshot_imports(snapshot_id) ON DELETE CASCADE,
 component_id uuid NOT NULL REFERENCES components(id),
 binding_digest bytea NOT NULL,
 licenses text[] NOT NULL,
 evidence jsonb NOT NULL,
 PRIMARY KEY(snapshot_id,component_id,binding_digest)
);

CREATE VIEW active_offline_license_files AS
SELECT f.snapshot_id,f.component_id,f.binding_digest,f.licenses,f.evidence FROM offline_license_files f
JOIN public_snapshot_imports i ON i.snapshot_id=f.snapshot_id
WHERE i.generated_at<=now() AND i.expires_at>now();

CREATE OR REPLACE VIEW snapshot_license_decisions AS
SELECT a.snapshot_id,a.component_id,
 COALESCE(array_agg(DISTINCT value ORDER BY value) FILTER (WHERE value IS NOT NULL),ARRAY[]::text[]) AS licenses
FROM active_license_assertions a
LEFT JOIN approved_license_occurrences i ON i.snapshot_id=a.snapshot_id AND i.source_id=a.source_id AND i.component_id=a.component_id AND i.binding_digest=a.binding_digest
LEFT JOIN license_resolutions live ON live.repo_id=a.repo_id AND live.component_id=a.component_id
 AND live.binding_digest=a.binding_digest AND live.expires_at>now()
LEFT JOIN active_offline_license_files offline ON offline.snapshot_id=a.snapshot_id
 AND offline.component_id=a.component_id AND offline.binding_digest=a.binding_digest
 AND live.evidence->>'reason' IS DISTINCT FROM 'integrity_mismatch'
 AND NOT COALESCE(live.evidence ? 'files',false)
LEFT JOIN license_provider_metadata m ON m.purl=i.purl AND m.provider='depsdev'
 AND i.origin <> 'github.com' AND m.fetched_at>now()-interval '30 days'
-- A classifier can return multiple IDs for one file. Compare each ID
-- with the declaration, including compound results stored before migration.
LEFT JOIN LATERAL unnest(CASE
 WHEN live.evidence->>'reason'='integrity_mismatch' THEN a.licenses
 WHEN cardinality(a.licenses)>0 AND jsonb_typeof(COALESCE(offline.evidence,live.evidence)->'file_licenses')='array'
 THEN CASE WHEN EXISTS (
    SELECT FROM jsonb_array_elements_text(COALESCE(offline.evidence,live.evidence)->'file_licenses') f(expression)
    CROSS JOIN LATERAL string_to_table(f.expression,' AND ') AS parts(id)
    WHERE NOT EXISTS (
      SELECT FROM unnest(a.licenses) d(expression),
           regexp_split_to_table(lower(d.expression),'[\s()]+') token
      WHERE token=lower(parts.id)))
    THEN ARRAY(SELECT jsonb_array_elements_text(COALESCE(offline.evidence,live.evidence)->'file_licenses')) || a.licenses
    ELSE a.licenses END
 WHEN cardinality(a.licenses)>0 THEN a.licenses
 WHEN cardinality(offline.licenses)>0 THEN offline.licenses
 WHEN cardinality(live.licenses)>0 THEN live.licenses
 WHEN cardinality(m.licenses)>0 THEN m.licenses
 ELSE i.licenses END) x(value) ON true
GROUP BY a.snapshot_id,a.component_id;

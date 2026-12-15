CREATE OR REPLACE VIEW snapshot_license_decisions AS
SELECT a.snapshot_id,a.component_id,
 COALESCE(array_agg(DISTINCT value ORDER BY value) FILTER (WHERE value IS NOT NULL),ARRAY[]::text[]) AS licenses
FROM active_license_assertions a
LEFT JOIN approved_license_occurrences i ON i.snapshot_id=a.snapshot_id AND i.source_id=a.source_id AND i.component_id=a.component_id AND i.binding_digest=a.binding_digest
LEFT JOIN license_resolutions r ON r.repo_id=a.repo_id AND r.component_id=a.component_id
 AND r.binding_digest=a.binding_digest AND r.expires_at>now()
LEFT JOIN license_provider_metadata m ON m.purl=i.purl AND m.provider='depsdev'
 AND i.origin <> 'github.com' AND m.fetched_at>now()-interval '30 days'
-- A classifier can return multiple IDs for one file. Compare each ID
-- with the declaration, including compound results stored before migration.
LEFT JOIN LATERAL unnest(CASE
 WHEN r.evidence->>'reason'='integrity_mismatch' THEN a.licenses
 WHEN cardinality(a.licenses)>0 AND jsonb_typeof(r.evidence->'file_licenses')='array'
 THEN CASE WHEN EXISTS (
    SELECT FROM jsonb_array_elements_text(r.evidence->'file_licenses') f(expression)
    CROSS JOIN LATERAL string_to_table(f.expression,' AND ') AS parts(id)
    WHERE NOT EXISTS (
      SELECT FROM unnest(a.licenses) d(expression),
           regexp_split_to_table(lower(d.expression),'[\s()]+') token
      WHERE token=lower(parts.id)))
    THEN ARRAY(SELECT jsonb_array_elements_text(r.evidence->'file_licenses')) || a.licenses
    ELSE a.licenses END
 WHEN cardinality(a.licenses)>0 THEN a.licenses
 WHEN cardinality(r.licenses)>0 THEN r.licenses
 WHEN cardinality(m.licenses)>0 THEN m.licenses
 ELSE i.licenses END) x(value) ON true
GROUP BY a.snapshot_id,a.component_id;

DROP VIEW active_offline_license_files;
DROP TABLE offline_license_files;
DROP TABLE public_snapshot_imports;

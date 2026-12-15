CREATE OR REPLACE VIEW snapshot_license_decisions AS
SELECT a.snapshot_id,a.component_id,
 COALESCE(array_agg(DISTINCT value ORDER BY value) FILTER (WHERE value IS NOT NULL),ARRAY[]::text[]) AS licenses
FROM active_license_assertions a
LEFT JOIN approved_license_occurrences i ON i.snapshot_id=a.snapshot_id AND i.source_id=a.source_id AND i.component_id=a.component_id AND i.binding_digest=a.binding_digest
LEFT JOIN license_resolutions r ON r.repo_id=a.repo_id AND r.component_id=a.component_id
 AND r.binding_digest=a.binding_digest AND r.expires_at>now()
LEFT JOIN license_provider_metadata m ON m.purl=i.purl AND m.provider='depsdev'
 AND i.origin <> 'github.com' AND m.fetched_at>now()-interval '30 days'
LEFT JOIN LATERAL unnest(CASE
 WHEN cardinality(a.licenses)>0 THEN a.licenses
 WHEN r.evidence->>'reason'='integrity_mismatch' THEN ARRAY[]::text[]
 WHEN cardinality(r.licenses)>0 THEN r.licenses
 WHEN cardinality(m.licenses)>0 THEN m.licenses
 ELSE i.licenses END) x(value) ON true
GROUP BY a.snapshot_id,a.component_id;

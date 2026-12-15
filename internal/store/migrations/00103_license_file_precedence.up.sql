-- Older workers already stored each classifier result alongside its text.
-- Reuse those results without refreshing expiry or contacting a registry.
WITH classified AS (
 SELECT repo_id, component_id, binding_digest,
        jsonb_agg(DISTINCT f->>'License' ORDER BY f->>'License') AS ids
 FROM license_resolutions r
 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(evidence->'files')='array'
    THEN evidence->'files' ELSE '[]'::jsonb END) f
 WHERE NOT (evidence ? 'file_licenses') AND expires_at>now()
   AND evidence->>'reason' IS DISTINCT FROM 'integrity_mismatch'
   AND f->>'License' <> '' AND f->>'Text' <> ''
 GROUP BY repo_id, component_id, binding_digest
)
UPDATE license_resolutions r SET evidence=jsonb_set(r.evidence,'{file_licenses}',c.ids)
FROM classified c WHERE (r.repo_id,r.component_id,r.binding_digest)=(c.repo_id,c.component_id,c.binding_digest);

-- ADR-064 §3: licence files (Tier 2) rank above snapshot-local declarations
-- (Tier 3). Recovery records the identifiers of the texts it found in
-- evidence.file_licenses. When every one of them is named by a declared
-- expression the files corroborate the declaration and it is kept, so two
-- texts matching "MIT OR Apache-2.0" stay an OR. When a text is not named,
-- both the file licences and the declaration apply: a declaration can no
-- longer hide a licence the package ships, and a permissive file cannot hide
-- a restricted declaration.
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

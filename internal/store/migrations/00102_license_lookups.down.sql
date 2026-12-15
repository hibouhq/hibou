ALTER TABLE license_resolutions DROP COLUMN first_attempt_at, DROP COLUMN attempts;
DROP TABLE license_gate_waits;
CREATE OR REPLACE VIEW snapshot_license_decisions AS
SELECT a.snapshot_id, a.component_id,
    COALESCE(
        array_agg(DISTINCT l.value ORDER BY l.value) FILTER (WHERE l.value IS NOT NULL),
        array_agg(DISTINCT r.value ORDER BY r.value) FILTER (WHERE r.value IS NOT NULL),
        array_agg(DISTINCT p.value ORDER BY p.value) FILTER (WHERE p.value IS NOT NULL),
        ARRAY[]::text[])::text[] AS licenses
FROM active_license_assertions a
LEFT JOIN LATERAL unnest(a.licenses) l(value) ON true
LEFT JOIN license_resolutions res ON res.repo_id=a.repo_id AND res.component_id=a.component_id
    AND res.binding_digest=a.binding_digest AND res.expires_at>now()
LEFT JOIN LATERAL unnest(res.licenses) r(value) ON true
LEFT JOIN components c ON c.id=a.component_id AND a.binding->>'origin' IN ('crates.io','registry.npmjs.org')
LEFT JOIN license_provider_metadata m ON m.purl=c.purl
LEFT JOIN LATERAL unnest(m.licenses) p(value) ON true
GROUP BY a.snapshot_id, a.component_id;
DROP VIEW approved_license_occurrences;
DROP VIEW permitted_license_occurrences;
DROP VIEW license_lookup_occurrences;
DROP TABLE license_lookup_approvals,license_hash_checks;

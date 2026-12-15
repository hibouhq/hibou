-- A binding without a declaration is useful for exact-artifact recovery.
-- Share the existing tenant-owned, immutable set and its revocation lifecycle.
ALTER TABLE license_assertion_set_entries
    ADD COLUMN binding jsonb NOT NULL DEFAULT '{}',
    DROP CONSTRAINT license_assertion_set_entries_licenses_check,
    ADD CHECK (cardinality(licenses)>0 OR binding <> '{}');
ALTER TABLE inventory_sources ADD COLUMN license_replay_state text;
CREATE INDEX inventory_license_replay ON inventory_sources(id)
    WHERE license_replay_state IS NULL AND (artifact_id IS NOT NULL OR extraction_run_id IS NOT NULL);

CREATE TABLE license_resolutions (
    repo_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    component_id uuid NOT NULL REFERENCES components(id),
    binding_digest bytea NOT NULL,
    provider text NOT NULL,
    licenses text[] NOT NULL,
    evidence jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (repo_id,component_id,binding_digest)
);
CREATE TABLE license_provider_metadata (
    purl text NOT NULL, provider text NOT NULL, licenses text[] NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(purl,provider)
);
CREATE VIEW active_license_assertions AS
SELECT s.id AS snapshot_id,s.org_id,s.repo_id,src.id AS source_id,src.label,
       e.component_id,e.binding_digest,e.source_kind,e.occurrence,e.relationship,e.licenses,e.licenses_raw,e.binding
FROM snapshots s
JOIN inventory_sources src ON src.snapshot_id=s.id
JOIN license_assertion_sets ls ON ls.id=src.license_set_id AND ls.org_id=s.org_id
JOIN license_assertion_set_entries e ON e.license_set_id=ls.id
JOIN inventory_set_components c ON c.set_id=src.set_id AND c.component_id=e.component_id
LEFT JOIN snapshot_artifacts a ON a.id=src.artifact_id
WHERE a.revoked_at IS NULL AND (src.license_origin_artifact_id IS NULL OR EXISTS (
    SELECT FROM snapshot_artifacts original JOIN snapshots os ON os.id=original.snapshot_id
    WHERE original.id=src.license_origin_artifact_id AND os.org_id=s.org_id AND original.revoked_at IS NULL));

-- Never turn unrelated declarations into alternatives. Keep every distinct
-- expression so one permissive source cannot hide a restricted declaration.
-- Precedence: local snapshot assertions (Tier 3) > verified recovery > public provider metadata.
CREATE VIEW snapshot_license_decisions AS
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

CREATE TABLE license_lookup_approvals (
 org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 repo_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
 component_id uuid NOT NULL REFERENCES components(id),
 binding_digest bytea NOT NULL,
 binding jsonb NOT NULL,
 package_key text NOT NULL,
 PRIMARY KEY(org_id,repo_id,package_key)
);

CREATE TABLE license_hash_checks (
 org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 repo_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
 component_id uuid NOT NULL REFERENCES components(id),
 origin text NOT NULL,
 integrity text NOT NULL,
 outcome text NOT NULL CHECK(outcome IN ('matched','missing','unavailable','excluded','throttled')),
 licenses text[] NOT NULL,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(org_id,repo_id,component_id,origin,integrity)
);
CREATE INDEX license_hash_backoff ON license_hash_checks(expires_at) WHERE outcome='throttled';
CREATE INDEX license_hash_checks_expiry ON license_hash_checks(expires_at);

CREATE VIEW license_lookup_occurrences AS
SELECT a.snapshot_id,a.org_id,a.repo_id,a.source_id,a.component_id,a.binding_digest,c.purl,a.binding,
 CASE WHEN a.binding->>'origin'='github.com' THEN
   jsonb_build_array('github.com',a.binding->>'repository',a.binding->>'commit',c.purl)::text
 ELSE jsonb_build_array(a.binding->>'origin',regexp_replace(c.purl,'@[^@]+$',''))::text END AS package_key
FROM active_license_assertions a
JOIN components c ON c.id=a.component_id
JOIN snapshots s ON s.id=a.snapshot_id
JOIN inventory_set_components sc ON sc.set_id=s.inventory_set_id AND sc.component_id=a.component_id
WHERE NOT (sc.labels ? 'registry:private')
 AND NOT EXISTS (SELECT FROM snapshot_dependency_roots root WHERE root.snapshot_id=s.id AND root.component_id=a.component_id)
 AND NOT EXISTS (SELECT FROM active_license_assertions other
    WHERE other.snapshot_id=a.snapshot_id AND other.component_id=a.component_id
      AND other.binding->>'origin'='private');

CREATE VIEW permitted_license_occurrences AS
SELECT a.snapshot_id,a.org_id,a.repo_id,a.source_id,a.component_id,a.binding_digest,a.purl,
       h.repo_id IS NULL AND (g.component_id<>a.component_id OR
          COALESCE(g.binding->>'integrity','')<>COALESCE(a.binding->>'integrity','')) AS verify_version,
       a.binding->>'origin' AS origin,
       COALESCE(h.licenses,ARRAY[]::text[]) AS licenses,
       COALESCE(h.expires_at,'infinity'::timestamptz) AS expires_at
FROM license_lookup_occurrences a
LEFT JOIN license_lookup_approvals g ON g.org_id=a.org_id AND g.repo_id=a.repo_id
 AND g.package_key=a.package_key
LEFT JOIN license_hash_checks h ON h.org_id=a.org_id AND h.repo_id=a.repo_id
 AND h.component_id=a.component_id AND h.origin=a.binding->>'origin'
 AND h.integrity=a.binding->>'integrity' AND h.outcome='matched' AND h.expires_at>now()
WHERE g.repo_id IS NOT NULL OR h.repo_id IS NOT NULL;

-- A name grant only authorizes the registry index. Keep new versions
-- out of version-specific requests until their digest matches.
CREATE VIEW approved_license_occurrences AS
SELECT p.* FROM permitted_license_occurrences p
WHERE NOT p.verify_version OR EXISTS (
 SELECT FROM license_resolutions r WHERE r.repo_id=p.repo_id AND r.component_id=p.component_id
 AND r.binding_digest=p.binding_digest AND r.expires_at>now()
 AND r.evidence->>'registry_verified'='true');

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

CREATE TABLE license_gate_waits (
 snapshot_id uuid PRIMARY KEY REFERENCES snapshots(id) ON DELETE CASCADE,
 deadline timestamptz NOT NULL DEFAULT now()+interval '15 minutes 5 seconds',
 notified boolean NOT NULL DEFAULT false
);
CREATE INDEX license_gate_waits_deadline ON license_gate_waits(deadline) WHERE NOT notified;

ALTER TABLE license_resolutions
    ADD COLUMN first_attempt_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN attempts integer NOT NULL DEFAULT 1;

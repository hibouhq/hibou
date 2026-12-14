CREATE TABLE forge_gate_publications (
    repo_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    surface text NOT NULL CHECK (surface IN ('check','status','comment')),
    destination text NOT NULL,
    ref_id uuid REFERENCES refs(id) ON DELETE SET NULL,
    head_sha text NOT NULL,
    generation bigint NOT NULL,
    binding text NOT NULL,
    verify_at timestamptz,
    digest text NOT NULL,
    external_id text NOT NULL DEFAULT '',
    acknowledged_at timestamptz,
    lease_id uuid,
    lease_until timestamptz,
    PRIMARY KEY (repo_id, surface, destination),
    CHECK ((lease_id IS NULL) = (lease_until IS NULL))
);
CREATE INDEX forge_gate_publications_due ON forge_gate_publications(verify_at) WHERE verify_at IS NOT NULL;
CREATE INDEX forge_gate_publications_ref ON forge_gate_publications(ref_id);

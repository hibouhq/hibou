-- ADR-064 §2. Never seed assertions from the shared components table.
CREATE TABLE license_assertion_sets (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, digest)
);

CREATE INDEX license_assertion_sets_gc_idx ON license_assertion_sets(created_at, id);

CREATE TABLE license_assertion_set_entries (
    license_set_id bigint NOT NULL REFERENCES license_assertion_sets(id) ON DELETE CASCADE,
    component_id uuid NOT NULL REFERENCES components(id),
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32),
    source_kind text NOT NULL,
    occurrence text NOT NULL,
    relationship text NOT NULL CHECK (relationship IN ('expression','unspecified')),
    licenses text[] NOT NULL CHECK (cardinality(licenses) > 0),
    licenses_raw text[] NOT NULL,
    PRIMARY KEY (license_set_id, component_id, binding_digest)
);

ALTER TABLE inventory_sources
    ADD COLUMN license_set_id bigint REFERENCES license_assertion_sets(id),
    -- Reuse must respect deletion and revocation without cascading deletion
    -- to an independent extraction. A missing original fails the active read.
    ADD COLUMN license_origin_artifact_id uuid,
    ADD CHECK (license_set_id IS NULL OR set_id IS NOT NULL),
    ADD CHECK (license_origin_artifact_id IS NULL OR license_set_id IS NOT NULL);

CREATE INDEX inventory_sources_license_set_idx ON inventory_sources(license_set_id)
    WHERE license_set_id IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION check_inventory_source_owner() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    owner_id uuid;
BEGIN
    SELECT org_id INTO STRICT owner_id FROM snapshots WHERE id = NEW.snapshot_id;
    -- Retention can remove the original independently of a reused source.
    -- A later metadata update must still work without reviving its claims.
    IF NEW.license_origin_artifact_id IS NOT NULL AND NOT EXISTS (
        SELECT FROM snapshot_artifacts WHERE id = NEW.license_origin_artifact_id)
    THEN
        NEW.license_origin_artifact_id := NULL;
        NEW.license_set_id := NULL;
    END IF;
    IF (NEW.set_id IS NOT NULL AND NOT EXISTS (
            SELECT FROM inventory_sets WHERE id = NEW.set_id AND org_id = owner_id))
        OR (NEW.license_set_id IS NOT NULL AND NOT EXISTS (
            SELECT FROM license_assertion_sets WHERE id = NEW.license_set_id AND org_id = owner_id))
        OR (NEW.artifact_id IS NOT NULL AND NOT EXISTS (
            SELECT FROM snapshot_artifacts WHERE id = NEW.artifact_id AND snapshot_id = NEW.snapshot_id))
        OR (NEW.extraction_run_id IS NOT NULL AND NOT EXISTS (
            SELECT FROM dep_extraction_runs WHERE id = NEW.extraction_run_id AND snapshot_id = NEW.snapshot_id))
        OR (NEW.license_origin_artifact_id IS NOT NULL AND NOT EXISTS (
            SELECT FROM snapshot_artifacts a JOIN snapshots s ON s.id = a.snapshot_id
            WHERE a.id = NEW.license_origin_artifact_id AND s.org_id = owner_id))
    THEN
        RAISE EXCEPTION 'inventory source ownership mismatch' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TRIGGER inventory_source_owner BEFORE INSERT OR UPDATE ON inventory_sources
    FOR EACH ROW EXECUTE FUNCTION check_inventory_source_owner();

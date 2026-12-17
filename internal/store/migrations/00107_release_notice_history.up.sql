-- Snapshot and actor IDs are historical values. Retain them until release removal.
CREATE TABLE release_notice_history (
    release_id uuid NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
    revision bigint NOT NULL CHECK (revision > 0),
    snapshot_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    reason text NOT NULL CHECK (length(trim(reason)) BETWEEN 1 AND 500),
    evaluated_at timestamptz NOT NULL,
    input_sha256 text NOT NULL,
    blocked boolean NOT NULL,
    payload bytea NOT NULL,
    PRIMARY KEY (release_id, revision)
);

CREATE FUNCTION protect_release_notice_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT FROM releases WHERE id = OLD.release_id) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'release notice history is append-only';
END;
$$;
CREATE TRIGGER immutable_release_notice_history BEFORE UPDATE OR DELETE ON release_notice_history
FOR EACH ROW EXECUTE FUNCTION protect_release_notice_history();

ALTER TYPE vulnerability_type ADD VALUE IF NOT EXISTS 'license';

CREATE TABLE repo_product_posture (
    repo_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    product_id text NOT NULL,
    snapshot_id uuid REFERENCES snapshots(id) ON DELETE SET NULL,
    distribution text NOT NULL,
    profile_source text NOT NULL,
    profile_evidence text NOT NULL DEFAULT '',
    contaminated_count integer NOT NULL DEFAULT 0 CHECK (contaminated_count >= 0),
    review_count integer NOT NULL DEFAULT 0 CHECK (review_count >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repo_id, product_id)
);

CREATE INDEX repo_product_posture_contaminated_idx
    ON repo_product_posture (repo_id)
    WHERE contaminated_count > 0;

CREATE INDEX repo_product_posture_snapshot_idx
    ON repo_product_posture (snapshot_id)
    WHERE snapshot_id IS NOT NULL;

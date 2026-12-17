ALTER TABLE releases
    ADD COLUMN product_id text NOT NULL DEFAULT 'default';

CREATE INDEX releases_repo_product_idx ON releases (repo_id, product_id);

DROP INDEX IF EXISTS releases_repo_product_idx;
ALTER TABLE releases DROP COLUMN IF EXISTS product_id;

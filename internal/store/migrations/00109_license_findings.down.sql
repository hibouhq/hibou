DROP INDEX IF EXISTS repo_product_posture_snapshot_idx;
DROP INDEX IF EXISTS repo_product_posture_contaminated_idx;
DROP TABLE IF EXISTS repo_product_posture;
-- vulnerability_type value 'license' stays: PostgreSQL cannot drop an enum value.

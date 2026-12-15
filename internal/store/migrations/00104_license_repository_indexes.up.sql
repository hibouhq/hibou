-- Both primary keys start with org_id. Repository deletion cascades by repo_id alone.
CREATE INDEX license_hash_checks_repo_idx ON license_hash_checks (repo_id);
CREATE INDEX license_lookup_approvals_repo_idx ON license_lookup_approvals (repo_id);

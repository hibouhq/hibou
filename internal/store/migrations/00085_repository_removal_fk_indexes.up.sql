-- Index every foreign key that repository removal cascades through.
-- Without them, each deleted parent row makes PostgreSQL scan the whole child
-- table to cascade, set NULL or check RESTRICT. On a repository with over a
-- thousand snapshots and 150k+ snapshot_findings rows that took longer than the 60s
-- request and statement timeouts, so the removal was rolled back every time.
-- internal/store/repository_removal_indexes_test.go keeps this list complete.
--
-- IF NOT EXISTS: instances that hit the timeout may already have created
-- snapshot_findings_last_seen_snapshot_idx by hand under this name.
CREATE INDEX IF NOT EXISTS snapshot_findings_last_seen_snapshot_idx ON snapshot_findings (last_seen_snapshot_id);
CREATE INDEX IF NOT EXISTS scans_reused_from_scan_idx ON scans (reused_from_scan_id);
CREATE INDEX IF NOT EXISTS producer_runs_plan_idx ON producer_runs (plan_id);
CREATE INDEX IF NOT EXISTS snapshot_artifacts_plan_idx ON snapshot_artifacts (plan_id);
CREATE INDEX IF NOT EXISTS dep_extraction_runs_artifact_idx ON dep_extraction_runs (artifact_id);
CREATE INDEX IF NOT EXISTS dep_extraction_runs_reused_from_idx ON dep_extraction_runs (reused_from);
CREATE INDEX IF NOT EXISTS inventory_sources_artifact_idx ON inventory_sources (artifact_id);
CREATE INDEX IF NOT EXISTS inventory_sources_extraction_run_idx ON inventory_sources (extraction_run_id);
CREATE INDEX IF NOT EXISTS refs_merge_target_ref_idx ON refs (merge_target_ref_id, repo_id);
CREATE INDEX IF NOT EXISTS releases_ref_repo_idx ON releases (ref_id, repo_id);
CREATE INDEX IF NOT EXISTS releases_pending_snapshot_idx ON releases (pending_snapshot_id);
CREATE INDEX IF NOT EXISTS secret_scan_jobs_snapshot_idx ON secret_scan_jobs (snapshot_id);
CREATE INDEX IF NOT EXISTS finding_resolutions_ref_idx ON finding_resolutions (ref_id);
CREATE INDEX IF NOT EXISTS notification_dedup_repo_idx ON notification_dedup (repo_id);
CREATE INDEX IF NOT EXISTS forge_reconciliation_repo_idx ON forge_reconciliation (repo_id);
CREATE INDEX IF NOT EXISTS user_repo_visits_repo_idx ON user_repo_visits (repo_id);
CREATE INDEX IF NOT EXISTS package_policy_acceptances_repo_idx ON package_policy_acceptances (repo_id);
CREATE INDEX IF NOT EXISTS not_shipped_entries_repo_idx ON not_shipped_entries (repo_id);
CREATE INDEX IF NOT EXISTS incident_scope_vex_statement_idx ON incident_scope (vex_statement_id);
CREATE INDEX IF NOT EXISTS finding_acceptances_vex_statement_idx ON finding_acceptances (vex_statement_id);

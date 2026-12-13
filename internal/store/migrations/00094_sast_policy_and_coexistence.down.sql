DROP TABLE IF EXISTS pr_gate_states;

ALTER TABLE producer_runs
    DROP COLUMN IF EXISTS build_attempt,
    DROP COLUMN IF EXISTS build_run_id,
    DROP COLUMN IF EXISTS source_kind;

ALTER TABLE organizations
    DROP COLUMN IF EXISTS sast_mode_locked,
    DROP COLUMN IF EXISTS sast_mode_default;

ALTER TABLE repositories
    DROP COLUMN IF EXISTS sast_worker_resumed_at,
    DROP COLUMN IF EXISTS sast_ci_last_pr_at,
    DROP COLUMN IF EXISTS sast_ci_last_default_at,
    DROP COLUMN IF EXISTS sast_mode;

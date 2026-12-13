-- Per-repository SAST execution policy, CI coexistence tracking, producer
-- source precedence metadata, and persisted anti-flicker PR gate state (ADR-066 §4).

ALTER TABLE repositories
    ADD COLUMN sast_mode text NOT NULL DEFAULT 'auto'
        CHECK (sast_mode IN ('auto', 'worker', 'ci', 'disabled')),
    ADD COLUMN sast_ci_last_default_at timestamptz,
    ADD COLUMN sast_ci_last_pr_at timestamptz,
    ADD COLUMN sast_worker_resumed_at timestamptz;

ALTER TABLE organizations
    ADD COLUMN sast_mode_default text NOT NULL DEFAULT 'auto'
        CHECK (sast_mode_default IN ('auto', 'worker', 'ci', 'disabled')),
    ADD COLUMN sast_mode_locked boolean NOT NULL DEFAULT false;

ALTER TABLE producer_runs
    ADD COLUMN source_kind text NOT NULL DEFAULT 'ci_build'
        CHECK (source_kind IN ('worker_source', 'ci_build')),
    ADD COLUMN build_run_id text,
    ADD COLUMN build_attempt integer;

CREATE TABLE pr_gate_states (
    repo_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    ref_name text NOT NULL,
    head_sha text NOT NULL,
    state text NOT NULL DEFAULT 'scanning'
        CHECK (state IN ('scanning', 'discovering_ci', 'waiting_for_ci', 'evaluating', 'published')),
    first_observed_at timestamptz NOT NULL DEFAULT now(),
    discovery_deadline_at timestamptz,
    build_deadline_at timestamptz,
    selected_build_run_id text,
    selected_build_attempt integer,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repo_id, ref_name)
);

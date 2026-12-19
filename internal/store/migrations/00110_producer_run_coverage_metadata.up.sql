ALTER TABLE producer_runs
    ADD COLUMN coverage_metadata jsonb NOT NULL DEFAULT '{}'::jsonb;

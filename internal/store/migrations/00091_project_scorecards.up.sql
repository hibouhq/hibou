CREATE TABLE project_scorecards (
    project_key text PRIMARY KEY,
    score double precision,
    checks jsonb NOT NULL DEFAULT '[]'::jsonb,
    scored_commit text NOT NULL DEFAULT '',
    scorecard_version text NOT NULL DEFAULT '',
    scored_at timestamp with time zone,
    status text NOT NULL CHECK (status IN ('ok', 'not_found', 'error')),
    fetched_at timestamp with time zone NOT NULL DEFAULT now(),
    next_fetch_at timestamp with time zone NOT NULL,
    last_seen_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE INDEX project_scorecards_next_fetch_idx
    ON project_scorecards (next_fetch_at);

CREATE TABLE project_scorecard_history (
    project_key text NOT NULL REFERENCES project_scorecards(project_key) ON DELETE CASCADE,
    scored_at timestamp with time zone NOT NULL,
    score double precision NOT NULL,
    check_scores jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (project_key, scored_at)
);

CREATE INDEX package_signals_source_repo_idx
    ON package_signals (source_repo)
    WHERE source_repo <> '';

CREATE TABLE forge_push_wakeups (
    repo_id uuid PRIMARY KEY REFERENCES repositories(id) ON DELETE CASCADE,
    next_wake_at timestamptz NOT NULL,
    pending boolean NOT NULL DEFAULT false
);
CREATE INDEX forge_push_wakeups_due ON forge_push_wakeups(next_wake_at) WHERE pending;

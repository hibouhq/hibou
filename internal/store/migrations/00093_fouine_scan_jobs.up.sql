-- Server-side Zero-CI Fouine SAST/IaC scan queue and run records (ADR-066).

CREATE TABLE fouine_scan_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    repo_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    ref_name text NOT NULL,
    commit_sha text NOT NULL DEFAULT '',
    base_ref text NOT NULL DEFAULT '',
    -- push | pull_request | push_hint | enrollment | manual
    reason text NOT NULL DEFAULT 'push',
    -- interactive (PRs, default-branch pushes, push hints, manual) | bulk (enrollment backfills)
    lane text NOT NULL DEFAULT 'interactive' CHECK (lane IN ('interactive', 'bulk')),
    snapshot_id uuid REFERENCES snapshots(id) ON DELETE SET NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'complete', 'failed')),
    claimed_by text,
    claim_expires_at timestamp with time zone,
    attempts integer NOT NULL DEFAULT 0,
    last_error text NOT NULL DEFAULT '',
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    started_at timestamp with time zone,
    finished_at timestamp with time zone
);

CREATE UNIQUE INDEX fouine_scan_jobs_pending_key
    ON fouine_scan_jobs (repo_id, ref_name)
    WHERE status = 'pending';

CREATE INDEX fouine_scan_jobs_claim_idx
    ON fouine_scan_jobs (status, lane, claim_expires_at, created_at);

CREATE INDEX fouine_scan_jobs_repo_idx
    ON fouine_scan_jobs (repo_id);

CREATE INDEX fouine_scan_jobs_snapshot_idx
    ON fouine_scan_jobs (snapshot_id)
    WHERE snapshot_id IS NOT NULL;

CREATE TABLE fouine_scan_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    repo_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    snapshot_id uuid NOT NULL UNIQUE REFERENCES snapshots(id) ON DELETE CASCADE,
    commit_sha text NOT NULL,
    engine_blake3 text NOT NULL DEFAULT '',
    rulepack_blake3 text NOT NULL DEFAULT '',
    finding_count integer NOT NULL DEFAULT 0,
    outcome text NOT NULL DEFAULT 'completed',
    detail text,
    created_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE INDEX fouine_scan_runs_repo_idx
    ON fouine_scan_runs (repo_id);

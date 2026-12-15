-- name: UpsertPackageSignals :exec
-- One statement per batch (same unnest batching as kev.sql). Timestamps
-- travel as text with '' meaning NULL, because sqlc's timestamptz[] binding
-- cannot carry NULLs; alternatives and raw travel as JSON text per row.
INSERT INTO package_signals (
    purl, system, name, version, published_at, cooldown_end,
    deprecated, deprecated_reason, low_usage, alternatives, not_found,
    malicious, vulnerable_critical, recommended_version, source_repo, raw,
    fetched_at
)
SELECT unnest(sqlc.arg(purls)::text[]),
       unnest(sqlc.arg(systems)::text[]),
       unnest(sqlc.arg(names)::text[]),
       unnest(sqlc.arg(versions)::text[]),
       nullif(unnest(sqlc.arg(published_ats)::text[]), '')::timestamptz,
       nullif(unnest(sqlc.arg(cooldown_ends)::text[]), '')::timestamptz,
       unnest(sqlc.arg(deprecateds)::boolean[]),
       unnest(sqlc.arg(deprecated_reasons)::text[]),
       unnest(sqlc.arg(low_usages)::boolean[]),
       unnest(sqlc.arg(alternatives)::text[])::jsonb,
       unnest(sqlc.arg(not_founds)::boolean[]),
       unnest(sqlc.arg(maliciouses)::boolean[]),
       unnest(sqlc.arg(vulnerable_criticals)::boolean[]),
       unnest(sqlc.arg(recommended_versions)::text[]),
       unnest(sqlc.arg(source_repos)::text[]),
       unnest(sqlc.arg(raws)::text[])::jsonb,
       now()
ON CONFLICT (purl) DO UPDATE SET
    system = EXCLUDED.system,
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    published_at = EXCLUDED.published_at,
    cooldown_end = EXCLUDED.cooldown_end,
    deprecated = EXCLUDED.deprecated,
    deprecated_reason = EXCLUDED.deprecated_reason,
    low_usage = EXCLUDED.low_usage,
    alternatives = EXCLUDED.alternatives,
    not_found = EXCLUDED.not_found,
    malicious = EXCLUDED.malicious,
    vulnerable_critical = EXCLUDED.vulnerable_critical,
    recommended_version = EXCLUDED.recommended_version,
    source_repo = EXCLUDED.source_repo,
    raw = EXCLUDED.raw,
    fetched_at = now();

-- name: GetPackageSignalsByPurls :many
SELECT * FROM package_signals WHERE purl = ANY(sqlc.arg(purls)::text[]);

-- name: ListPackageSourceRepos :many
-- The source repository of each purl that has one. The advisory scan passes
-- it to the providers so advisories filed against a repository, not a
-- package, can be matched (OSV git-range records).
SELECT purl, source_repo FROM package_signals
WHERE purl = ANY(sqlc.arg(purls)::text[]) AND source_repo <> '';

-- name: ListPackageSignalFreshness :many
-- purl and fetched_at only: the sync decides which of a candidate set still
-- need a lookup without pulling every row's payload.
SELECT purl, fetched_at FROM package_signals WHERE purl = ANY(sqlc.arg(purls)::text[]);

-- name: CountPackageSignals :one
SELECT count(*)::bigint FROM package_signals;

-- name: PurgeAllPackageSignals :exec
-- Disabled means disabled (same stance as the KEV purge): stale rows would
-- otherwise show cooldown and deprecation states nobody refreshes.
DELETE FROM package_signals;

-- name: GetProjectScorecards :many
SELECT * FROM project_scorecards
WHERE project_key = ANY(sqlc.arg(project_keys)::text[]);

-- name: UpsertProjectScorecard :exec
INSERT INTO project_scorecards (
    project_key, score, checks, scored_commit, scorecard_version, scored_at,
    status, fetched_at, next_fetch_at
)
VALUES (
    sqlc.arg(project_key),
    sqlc.narg(score),
    sqlc.arg(checks)::jsonb,
    sqlc.arg(scored_commit),
    sqlc.arg(scorecard_version),
    nullif(sqlc.arg(scored_at), '')::timestamptz,
    sqlc.arg(status),
    now(),
    sqlc.arg(next_fetch_at)
)
ON CONFLICT (project_key) DO UPDATE SET
    score = EXCLUDED.score,
    checks = EXCLUDED.checks,
    scored_commit = EXCLUDED.scored_commit,
    scorecard_version = EXCLUDED.scorecard_version,
    scored_at = EXCLUDED.scored_at,
    status = EXCLUDED.status,
    fetched_at = now(),
    next_fetch_at = EXCLUDED.next_fetch_at;

-- name: RecordProjectScorecardHistory :exec
INSERT INTO project_scorecard_history (project_key, scored_at, score, check_scores)
SELECT sqlc.arg(project_key), sqlc.arg(scored_at), sqlc.arg(score), sqlc.arg(check_scores)::jsonb
WHERE NOT EXISTS (
    SELECT 1
    FROM (
        SELECT score, check_scores
        FROM project_scorecard_history
        WHERE project_key = sqlc.arg(project_key)
        ORDER BY scored_at DESC
        LIMIT 1
    ) previous
    WHERE previous.score = sqlc.arg(score)
      AND previous.check_scores = sqlc.arg(check_scores)::jsonb
)
ON CONFLICT (project_key, scored_at) DO NOTHING;

-- name: MarkProjectScorecardError :exec
INSERT INTO project_scorecards (
    project_key, status, fetched_at, next_fetch_at
)
VALUES (sqlc.arg(project_key), 'error', now(), sqlc.arg(next_fetch_at))
ON CONFLICT (project_key) DO UPDATE SET
    status = CASE
        WHEN project_scorecards.score IS NULL THEN 'error'
        ELSE project_scorecards.status
    END,
    fetched_at = now(),
    next_fetch_at = EXCLUDED.next_fetch_at;

-- name: CountProjectScorecards :one
SELECT count(*)::bigint FROM project_scorecards;

-- name: TouchProjectScorecards :exec
UPDATE project_scorecards
SET last_seen_at = now()
WHERE project_key = ANY(sqlc.arg(project_keys)::text[]);

-- name: DeleteUnusedProjectScorecards :exec
DELETE FROM project_scorecards
WHERE last_seen_at < sqlc.arg(older_than);

-- name: ListProjectScorecardHistory :many
SELECT project_key, scored_at, score, check_scores
FROM project_scorecard_history
WHERE project_key = sqlc.arg(project_key)
ORDER BY scored_at ASC;

-- name: ListDistinctComponentPurlsBySnapshots :many
-- The candidate set for one sync chunk: every distinct purl in the given
-- snapshots. The caller chunks snapshot ids and filters by system.
WITH selected_sets AS MATERIALIZED (
    SELECT DISTINCT inventory_set_id AS set_id
    FROM snapshots
    WHERE id = ANY(sqlc.arg(snapshot_ids)::uuid[]) AND inventory_set_id IS NOT NULL
)
SELECT DISTINCT c.purl
FROM selected_sets s
JOIN inventory_set_components isc ON isc.set_id = s.set_id
JOIN components c ON c.id = isc.component_id
-- Keep the main membership read index-only; private memberships have a
-- separate partial index. Privacy is per set, not per component globally.
WHERE NOT EXISTS (
    SELECT 1 FROM inventory_set_components private
    WHERE private.set_id = isc.set_id AND private.component_id = isc.component_id
      AND private.labels ? 'registry:private'
)
AND NOT EXISTS (
    SELECT 1 FROM active_license_assertions a
    WHERE a.snapshot_id = ANY(sqlc.arg(snapshot_ids)::uuid[])
      AND a.component_id = isc.component_id
      AND a.binding->>'origin' IN ('private','unknown','github.com')
);

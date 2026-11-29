-- name: ClearCVEPackageAdvisories :many
WITH affected AS MATERIALIZED (
    SELECT cve_id, purl, ecosystem, package_name,
           (jsonb_array_length(ranges) > 0)::boolean AS had_ranges
    FROM cve_package_advisories
    WHERE cve_id=ANY(sqlc.arg(cve_ids)::text[])
), removed AS (
    DELETE FROM cve_package_advisories
    WHERE cve_id = ANY(sqlc.arg(cve_ids)::text[])
      AND NOT EXISTS (
          SELECT 1 FROM cve_records r
          WHERE r.cve_id=cve_package_advisories.cve_id AND r.state='REJECTED'
      )
    RETURNING 1
), touched_rejected AS (
    UPDATE cve_package_advisories p
    SET updated_at = now()
    FROM cve_records r
    WHERE p.cve_id = ANY(sqlc.arg(cve_ids)::text[])
      AND r.cve_id = p.cve_id
      AND r.state = 'REJECTED'
    RETURNING 1
), invalidated AS (
    DELETE FROM advisory_cache a USING affected r
    WHERE a.provider='cvelistv5' AND a.ecosystem=r.ecosystem
      AND (CASE
               WHEN a.ecosystem = 'pypi' THEN regexp_replace(lower(a.package_name), '[-_.]+', '-', 'g')
               WHEN a.ecosystem = 'nuget' THEN lower(a.package_name)
               ELSE a.package_name
           END) = r.package_name
    RETURNING 1
)
SELECT cve_id, purl, ecosystem, package_name, had_ranges FROM affected;

-- name: InsertCVEPackageAdvisories :exec
INSERT INTO cve_package_advisories (cve_id, purl, ecosystem, package_name, ranges, error, updated_at)
SELECT unnest(sqlc.arg(cve_ids)::text[]), unnest(sqlc.arg(purls)::text[]),
       unnest(sqlc.arg(ecosystems)::text[]), unnest(sqlc.arg(package_names)::text[]),
       unnest(sqlc.arg(ranges)::text[])::jsonb, unnest(sqlc.arg(errors)::text[]),
       now()
ON CONFLICT (cve_id, purl) DO UPDATE SET
    ecosystem = EXCLUDED.ecosystem,
    package_name = EXCLUDED.package_name,
    ranges = EXCLUDED.ranges,
    error = EXCLUDED.error,
    updated_at = now();

-- name: InvalidateCVEPackageCaches :exec
DELETE FROM advisory_cache a
USING cve_package_advisories p
WHERE a.provider='cvelistv5'
  AND p.cve_id=ANY(sqlc.arg(cve_ids)::text[])
  AND a.ecosystem=p.ecosystem
  AND (CASE
           WHEN a.ecosystem = 'pypi' THEN regexp_replace(lower(a.package_name), '[-_.]+', '-', 'g')
           WHEN a.ecosystem = 'nuget' THEN lower(a.package_name)
           ELSE a.package_name
       END) = p.package_name;

-- name: DeleteStaleCVEListAffectedRanges :exec
DELETE FROM affected_ranges ar
USING advisories a
WHERE ar.advisory_id = a.id
  AND ar.source = 'cvelistv5'
  AND a.canonical_id = ANY(sqlc.arg(cve_ids)::text[])
  AND NOT EXISTS (
      SELECT 1 FROM cve_package_advisories p
      JOIN cve_records r ON r.cve_id = p.cve_id
      WHERE p.cve_id = a.canonical_id
        AND r.state = 'PUBLISHED'
        AND jsonb_array_length(p.ranges) > 0
        AND p.ecosystem = ar.ecosystem
        AND (p.package_name = ar.package_name
             OR (p.ecosystem = 'pypi' AND p.package_name = regexp_replace(lower(ar.package_name), '[-_.]+', '-', 'g'))
             OR (p.ecosystem = 'nuget' AND p.package_name = lower(ar.package_name)))
  );

-- name: CVEPackageIndexReady :one
SELECT ready FROM cve_package_feed_state WHERE singleton;

-- name: MarkCVEPackageIndexReady :exec
UPDATE cve_package_feed_state SET ready=true, updated_at=now(), removed_at=now(), synced_at=NULL WHERE singleton;

-- name: ListExistingCVERecordIDs :many
SELECT cve_id FROM cve_records WHERE cve_id=ANY(sqlc.arg(cve_ids)::text[]);

-- name: RecordCVEPackageFeedSync :exec
UPDATE cve_package_feed_state SET synced_at=now(), last_error='' WHERE singleton;

-- name: RecordCVEPackageFeedFailure :exec
UPDATE cve_package_feed_state SET last_error=$1 WHERE singleton;

-- name: CVEPackageFeedStatus :one
SELECT ready, synced_at, last_error,
       (SELECT count(*)::bigint FROM cve_feed_pending_records WHERE attempts < sqlc.arg(max_attempts)::integer) AS pending
FROM cve_package_feed_state WHERE singleton;

-- name: TouchCVEPackageIndex :exec
UPDATE cve_package_feed_state SET updated_at=now() WHERE singleton;

-- name: TouchCVEPackageRemovals :exec
UPDATE cve_package_feed_state SET updated_at=now(), removed_at=now() WHERE singleton;

-- name: ListCVEPackageAdvisories :many
WITH requested AS (
    SELECT unnest(sqlc.arg(ecosystems)::text[]) AS ecosystem,
           unnest(sqlc.arg(package_names)::text[]) AS package_name
), matched_cves AS (
    SELECT DISTINCT p.cve_id
    FROM requested q
    JOIN cve_package_advisories p
      ON p.ecosystem = q.ecosystem AND p.package_name = q.package_name
), matched_records AS MATERIALIZED (
    SELECT r.*,
           ARRAY(SELECT 'CWE-' || c.cwe_id::text FROM cve_record_cwes c
                 WHERE c.cve_id=r.cve_id ORDER BY c.cwe_id)::text[] AS cwe_ids
    FROM matched_cves m
    JOIN cve_records r ON r.cve_id = m.cve_id
)
SELECT p.purl, p.ecosystem, p.package_name, p.ranges, p.error, r.*
FROM matched_records r
JOIN cve_package_advisories p ON p.cve_id = r.cve_id;

-- name: EnqueueCVEFeedRecords :exec
INSERT INTO cve_feed_pending_records (cve_id)
SELECT DISTINCT unnest(sqlc.arg(cve_ids)::text[])
ON CONFLICT (cve_id) DO UPDATE SET attempts=0, last_error='', updated_at=now();

-- name: ListPendingCVEFeedRecords :many
SELECT cve_id FROM cve_feed_pending_records
WHERE attempts < sqlc.arg(max_attempts)::integer
ORDER BY attempts, updated_at, cve_id
LIMIT sqlc.arg(row_limit);

-- name: DeletePendingCVEFeedRecord :exec
DELETE FROM cve_feed_pending_records WHERE cve_id = $1;

-- name: DeletePendingCVEFeedRecords :exec
DELETE FROM cve_feed_pending_records WHERE cve_id = ANY(sqlc.arg(cve_ids)::text[]);

-- name: FailPendingCVEFeedRecord :exec
WITH failed AS (
    UPDATE cve_feed_pending_records pending
    SET attempts = pending.attempts + 1, last_error = $2, updated_at = now()
    WHERE pending.cve_id = $1 RETURNING pending.cve_id, pending.last_error
)
UPDATE cve_package_advisories p
SET error='feed record could not be refreshed: ' || f.last_error,
    updated_at=now()
FROM failed f WHERE p.cve_id=f.cve_id;

-- name: CountPendingCVEFeedRecords :one
SELECT count(*)::bigint FROM cve_feed_pending_records WHERE attempts < sqlc.arg(max_attempts)::integer;

-- name: CountFreshPendingCVEFeedRecords :one
SELECT count(*)::bigint FROM cve_feed_pending_records WHERE attempts = 0;

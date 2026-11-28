-- name: ClearCVEPackageAdvisories :one
WITH affected AS MATERIALIZED (
    SELECT ecosystem, package_name FROM cve_package_advisories
    WHERE cve_id=ANY(sqlc.arg(cve_ids)::text[])
), removed AS (
    DELETE FROM cve_package_advisories
    WHERE cve_id = ANY(sqlc.arg(cve_ids)::text[])
      AND NOT EXISTS (
          SELECT 1 FROM cve_records r
          WHERE r.cve_id=cve_package_advisories.cve_id AND r.state='REJECTED'
      )
    RETURNING 1
), invalidated AS (
    DELETE FROM advisory_cache a USING affected r
    WHERE a.provider='cvelistv5' AND a.ecosystem=r.ecosystem AND a.package_name=r.package_name
    RETURNING 1
)
SELECT count(*)::bigint FROM affected;

-- name: InsertCVEPackageAdvisories :exec
INSERT INTO cve_package_advisories (cve_id, purl, ecosystem, package_name, ranges, error)
SELECT unnest(sqlc.arg(cve_ids)::text[]), unnest(sqlc.arg(purls)::text[]),
       unnest(sqlc.arg(ecosystems)::text[]), unnest(sqlc.arg(package_names)::text[]),
       unnest(sqlc.arg(ranges)::text[])::jsonb, unnest(sqlc.arg(errors)::text[]);

-- name: InvalidateCVEPackageCaches :exec
DELETE FROM advisory_cache a
WHERE a.provider='cvelistv5' AND EXISTS (
    SELECT 1 FROM cve_package_advisories p
    WHERE p.cve_id=ANY(sqlc.arg(cve_ids)::text[])
      AND p.ecosystem=a.ecosystem AND p.package_name=a.package_name
);

-- name: CVEPackageIndexReady :one
SELECT ready FROM cve_package_feed_state WHERE singleton;

-- name: MarkCVEPackageIndexReady :exec
UPDATE cve_package_feed_state SET ready=true, updated_at=now(), synced_at=NULL WHERE singleton;

-- name: ListExistingCVERecordIDs :many
SELECT cve_id FROM cve_records WHERE cve_id=ANY(sqlc.arg(cve_ids)::text[]);

-- name: RecordCVEPackageFeedSync :exec
UPDATE cve_package_feed_state SET synced_at=now(), last_error='' WHERE singleton;

-- name: RecordCVEPackageFeedFailure :exec
UPDATE cve_package_feed_state SET last_error=$1 WHERE singleton;

-- name: CVEPackageFeedStatus :one
SELECT ready, synced_at, last_error,
       (SELECT count(*)::bigint FROM cve_feed_pending_records WHERE attempts=0) AS pending
FROM cve_package_feed_state WHERE singleton;

-- name: TouchCVEPackageIndex :exec
UPDATE cve_package_feed_state SET updated_at=now() WHERE singleton;

-- name: ListCVEPackageAdvisories :many
WITH requested AS (
    SELECT unnest(sqlc.arg(ecosystems)::text[]) AS ecosystem,
           unnest(sqlc.arg(package_names)::text[]) AS package_name
)
SELECT p.purl, p.ecosystem, p.package_name, p.ranges, p.error, r.*,
       ARRAY(SELECT 'CWE-' || c.cwe_id::text FROM cve_record_cwes c
             WHERE c.cve_id=r.cve_id ORDER BY c.cwe_id)::text[] AS cwe_ids
FROM requested q
JOIN cve_package_advisories p
  ON p.ecosystem = q.ecosystem AND p.package_name = q.package_name
JOIN cve_records r ON r.cve_id = p.cve_id;

-- name: EnqueueCVEFeedRecords :exec
INSERT INTO cve_feed_pending_records (cve_id)
SELECT unnest(sqlc.arg(cve_ids)::text[])
ON CONFLICT (cve_id) DO UPDATE SET attempts=0, last_error='', updated_at=now();

-- name: ListPendingCVEFeedRecords :many
SELECT cve_id FROM cve_feed_pending_records
ORDER BY attempts, updated_at, cve_id
LIMIT $1;

-- name: DeletePendingCVEFeedRecord :exec
DELETE FROM cve_feed_pending_records WHERE cve_id = $1;

-- name: FailPendingCVEFeedRecord :exec
WITH failed AS (
    UPDATE cve_feed_pending_records pending
    SET attempts = pending.attempts + 1, last_error = $2, updated_at = now()
    WHERE pending.cve_id = $1 RETURNING pending.cve_id, pending.last_error
)
UPDATE cve_package_advisories p SET error='feed record could not be refreshed: ' || f.last_error
FROM failed f WHERE p.cve_id=f.cve_id;

-- name: CountPendingCVEFeedRecords :one
SELECT count(*)::bigint FROM cve_feed_pending_records;

-- name: CountFreshPendingCVEFeedRecords :one
SELECT count(*)::bigint FROM cve_feed_pending_records WHERE attempts = 0;

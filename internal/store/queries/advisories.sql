-- name: UpsertAdvisory :one
-- Severity and CVSS are not written here: they are derived from the
-- advisory's ratings by SetAdvisoryRating once its sources are stored
-- (ADR-038 §2). Skips the UPDATE when every stored field is unchanged so
-- repeated refreshes do not rewrite rows or bloat the heap.
WITH ins AS (
    INSERT INTO advisories (canonical_id, title, description, is_malware, malware_type, published_at, withdrawn_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7)
    ON CONFLICT (canonical_id) DO UPDATE SET
        title = EXCLUDED.title,
        description = EXCLUDED.description,
        is_malware = EXCLUDED.is_malware,
        malware_type = EXCLUDED.malware_type,
        published_at = EXCLUDED.published_at,
        withdrawn_at = EXCLUDED.withdrawn_at,
        updated_at = NOW()
    WHERE (advisories.title, advisories.description, advisories.is_malware, advisories.malware_type, advisories.published_at, advisories.withdrawn_at)
          IS DISTINCT FROM (EXCLUDED.title, EXCLUDED.description, EXCLUDED.is_malware, EXCLUDED.malware_type, EXCLUDED.published_at, EXCLUDED.withdrawn_at)
    RETURNING *
)
SELECT * FROM advisories WHERE advisories.canonical_id = $1 AND NOT EXISTS (SELECT 1 FROM ins)
UNION ALL
SELECT * FROM ins
LIMIT 1;

-- name: SetAdvisoryRating :one
-- Skips the UPDATE when the derived rating is unchanged so provider refreshes
-- do not create dead tuples in advisories.
WITH upd AS (
    UPDATE advisories
    SET severity = sqlc.arg(severity),
        cvss_score = sqlc.narg(cvss_score),
        cvss_version = sqlc.narg(cvss_version),
        cvss_vector = sqlc.arg(cvss_vector),
        rated_by = sqlc.arg(rated_by),
        updated_at = NOW()
    WHERE advisories.id = sqlc.arg(advisory_id)
      AND (advisories.severity, advisories.cvss_score, advisories.cvss_version, advisories.cvss_vector, advisories.rated_by)
          IS DISTINCT FROM (sqlc.arg(severity), sqlc.narg(cvss_score)::numeric, sqlc.narg(cvss_version)::cvss_version, sqlc.arg(cvss_vector)::text, sqlc.arg(rated_by)::text)
    RETURNING *
)
SELECT * FROM advisories WHERE advisories.id = sqlc.arg(advisory_id) AND NOT EXISTS (SELECT 1 FROM upd)
UNION ALL
SELECT * FROM upd
LIMIT 1;

-- name: UpdateAdvisoryCanonicalID :exec
UPDATE advisories
SET canonical_id = sqlc.arg(canonical_id), updated_at = NOW()
WHERE id = sqlc.arg(advisory_id);

-- name: GetAdvisoryByCanonicalID :one
SELECT * FROM advisories WHERE canonical_id = $1;

-- name: GetAdvisoryByID :one
SELECT * FROM advisories WHERE id = $1;

-- name: GetAdvisoriesByIDs :many
SELECT * FROM advisories WHERE id = ANY($1::uuid[]);

-- name: GetComponentByID :one
SELECT id, purl, name, version, ecosystem, created_at, ARRAY[]::text[] AS licenses FROM components WHERE id = $1;

-- name: GetComponentsByIDs :many
SELECT id, purl, name, version, ecosystem, created_at, ARRAY[]::text[] AS licenses FROM components WHERE id = ANY($1::uuid[]);

-- name: GetAdvisoryByAlias :one
SELECT a.* FROM advisories a
JOIN advisory_aliases aa ON aa.advisory_id = a.id
WHERE aa.alias = $1;

-- name: GetFirstAdvisoryByAliases :one
-- Preserve provider order when aliases point to multiple records.
SELECT a.* FROM unnest(sqlc.arg(aliases)::text[]) WITH ORDINALITY AS input(alias, pos)
JOIN advisory_aliases aa ON aa.alias = input.alias
JOIN advisories a ON a.id = aa.advisory_id
ORDER BY input.pos LIMIT 1;

-- name: ListAdvisoriesByPackage :many
SELECT DISTINCT a.* FROM advisories a
JOIN affected_ranges ar ON ar.advisory_id = a.id
WHERE ar.ecosystem = $1 AND ar.package_name = $2
ORDER BY a.severity, a.created_at DESC;

-- name: UpsertAdvisoryAlias :exec
INSERT INTO advisory_aliases (advisory_id, alias)
VALUES ($1, $2)
ON CONFLICT (alias) DO NOTHING;

-- name: ListAliasesByAdvisory :many
SELECT * FROM advisory_aliases WHERE advisory_id = $1;

-- name: ListAliasesByAdvisoryIDs :many
SELECT * FROM advisory_aliases WHERE advisory_id = ANY($1::uuid[]);

-- name: GetAdvisoryIDByAlias :one
SELECT advisory_id FROM advisory_aliases WHERE alias = $1;

-- name: UpsertAdvisorySource :one
-- Acquire unique alias keys in a consistent order across writers.
WITH linked AS (
    INSERT INTO advisory_aliases (advisory_id, alias)
    SELECT $1::uuid, alias FROM unnest(sqlc.arg(aliases)::text[]) AS names(alias)
    ORDER BY alias
    ON CONFLICT (alias) DO NOTHING
)
INSERT INTO advisory_sources (advisory_id, provider, provider_id, raw_data, fetched_at, ratings_version)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (advisory_id, provider) DO UPDATE SET
    provider_id = EXCLUDED.provider_id,
    raw_data = EXCLUDED.raw_data,
    fetched_at = EXCLUDED.fetched_at,
    ratings_version = EXCLUDED.ratings_version
RETURNING id;

-- name: ListSourcesByAdvisory :many
SELECT * FROM advisory_sources WHERE advisory_id = $1;

-- name: ListSourcesByAdvisoryIDs :many
SELECT * FROM advisory_sources WHERE advisory_id = ANY($1::uuid[]);

-- name: CreateAffectedRange :one
INSERT INTO affected_ranges (advisory_id, ecosystem, package_name, introduced, fixed, last_affected, source, release, vulnerable_symbols)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING *;

-- name: InsertAffectedRanges :exec
-- Preserve each row's own symbol array, including ragged and empty lists.
INSERT INTO affected_ranges (advisory_id, ecosystem, package_name, introduced, fixed, last_affected, source, release, vulnerable_symbols)
SELECT r.advisory_id, r.ecosystem, r.package_name, r.introduced, r.fixed, r.last_affected, r.source, r.release,
       COALESCE(r.vulnerable_symbols, '{}'::text[])
FROM jsonb_populate_recordset(NULL::affected_ranges, sqlc.arg(batch)::jsonb) AS r;

-- name: ListAffectedRangesByAdvisory :many
SELECT * FROM affected_ranges WHERE advisory_id = $1;

-- name: ListAffectedRangesByAdvisoryIDs :many
SELECT * FROM affected_ranges WHERE advisory_id = ANY($1::uuid[]);

-- name: ListAffectedRangesByPackage :many
SELECT * FROM affected_ranges WHERE ecosystem = $1 AND package_name = $2;

-- name: ListAffectedRangesByAdvisoryAndSource :many
-- The ranges one provider holds on an advisory, oldest first, for the
-- ingester to reconcile against what the provider returns now.
-- For partial updates, avoid transferring the history of unrelated versions.
-- A NULL version list requests the complete source.
SELECT * FROM affected_ranges
WHERE advisory_id = $1 AND source = $2
  AND (sqlc.narg(introduced_versions)::text[] IS NULL
       OR (introduced = ANY(sqlc.narg(introduced_versions)::text[])
           AND left(introduced, 128) = ANY(ARRAY(
               SELECT left(v, 128) FROM unnest(sqlc.narg(introduced_versions)::text[]) AS versions(v)
           ))))
ORDER BY created_at, id;

-- name: DeleteAffectedRangesByIDs :exec
DELETE FROM affected_ranges WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: ListAdvisoryIDsForExport :many
-- Keyset page of advisories with a range in the ecosystems, for the
-- offline advisory database (ADR-046 step 6). An empty list means every
-- ecosystem.
SELECT DISTINCT advisory_id FROM affected_ranges
WHERE (COALESCE(array_length(@ecosystems::text[], 1), 0) = 0 OR ecosystem = ANY(@ecosystems::text[]))
  AND advisory_id > @after_id
ORDER BY advisory_id
LIMIT @page_size;

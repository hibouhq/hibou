-- The source repository of a package version, as deps.dev reports it
-- ("https://github.com/nodejs/undici"). The OSV provider uses it to find
-- advisories that a CVE numbering authority filed against the repository
-- (git ranges and tags) before any database reviewed them into a package
-- range. Empty means deps.dev names no repository.
ALTER TABLE package_signals ADD COLUMN source_repo text NOT NULL DEFAULT '';

-- Rows fetched before this column existed would keep it empty until their
-- regular refresh (depsdev.interval). Mark them stale so the next sync pass
-- fills it; that pass already requests the field.
UPDATE package_signals SET fetched_at = to_timestamp(0);

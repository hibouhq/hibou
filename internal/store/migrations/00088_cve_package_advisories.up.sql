CREATE TABLE cve_package_advisories (
    cve_id text NOT NULL REFERENCES cve_records(cve_id) ON DELETE CASCADE,
    purl text NOT NULL,
    ecosystem text NOT NULL,
    package_name text NOT NULL,
    ranges jsonb NOT NULL DEFAULT '[]'::jsonb,
    error text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (cve_id, purl)
);
CREATE INDEX cve_package_advisories_package_idx
    ON cve_package_advisories (ecosystem, package_name, cve_id)
    INCLUDE (updated_at);

CREATE INDEX advisory_cache_cvelistv5_canonical_idx
    ON advisory_cache (
        ecosystem,
        (CASE
            WHEN ecosystem = 'pypi' THEN regexp_replace(lower(package_name), '[-_.]+', '-', 'g')
            WHEN ecosystem = 'nuget' THEN lower(package_name)
            ELSE package_name
        END)
    )
    WHERE provider = 'cvelistv5';

CREATE TABLE cve_package_feed_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    ready boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    removed_at timestamptz NOT NULL DEFAULT now(),
    synced_at timestamptz,
    last_error text NOT NULL DEFAULT ''
);
INSERT INTO cve_package_feed_state DEFAULT VALUES;

CREATE TABLE cve_feed_pending_records (
    cve_id text PRIMARY KEY,
    attempts integer NOT NULL DEFAULT 0,
    last_error text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cve_feed_pending_records_order_idx
    ON cve_feed_pending_records (attempts, updated_at, cve_id);

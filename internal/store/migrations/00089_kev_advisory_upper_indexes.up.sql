-- Expression indexes for case-insensitive KEV and CVE-feed lookups against
-- advisories and advisory_aliases. Keeps the uncorrelated KEV IN subplans
-- O(log N) per KEV entry even when an air-gapped instance imports a large
-- advisory catalog.
CREATE INDEX advisories_canonical_id_upper_idx
    ON advisories (upper(canonical_id));

CREATE INDEX advisory_aliases_alias_upper_idx
    ON advisory_aliases (upper(alias));

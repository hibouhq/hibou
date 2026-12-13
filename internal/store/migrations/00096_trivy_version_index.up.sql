-- Versions are unbounded text. Keep the index key bounded and recheck
-- the full value in ListAffectedRangesByAdvisoryAndSource.
CREATE INDEX CONCURRENTLY affected_ranges_trivy_version_idx
    ON affected_ranges (advisory_id, left(introduced, 128))
    WHERE source = 'trivy';

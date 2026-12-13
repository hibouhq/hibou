-- Deleting a range checks the referencing rows even if none exist.
-- Keep each concurrent index build in its own migration.
CREATE INDEX CONCURRENTLY findings_affected_range_idx
    ON findings (affected_range_id) WHERE affected_range_id IS NOT NULL;

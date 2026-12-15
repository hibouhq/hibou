DROP VIEW snapshot_license_decisions, active_license_assertions;
DROP TABLE license_provider_metadata, license_resolutions;
DROP INDEX IF EXISTS inventory_license_replay;
ALTER TABLE inventory_sources DROP COLUMN license_replay_state;
DELETE FROM license_assertion_set_entries WHERE cardinality(licenses)=0;
ALTER TABLE license_assertion_set_entries
    DROP CONSTRAINT IF EXISTS license_assertion_set_entries_check,
    DROP COLUMN binding,
    ADD CONSTRAINT license_assertion_set_entries_licenses_check CHECK (cardinality(licenses)>0);

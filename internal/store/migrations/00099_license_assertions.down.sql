DROP TRIGGER inventory_source_owner ON inventory_sources;
DROP FUNCTION check_inventory_source_owner();
ALTER TABLE inventory_sources DROP COLUMN license_origin_artifact_id, DROP COLUMN license_set_id;
DROP TABLE license_assertion_set_entries, license_assertion_sets;

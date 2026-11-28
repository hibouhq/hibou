CREATE INDEX inventory_set_components_private_idx
    ON inventory_set_components (set_id, component_id)
    WHERE labels ? 'registry:private';

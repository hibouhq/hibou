DROP TRIGGER pr_check_lock_changed ON organizations;
DROP FUNCTION invalidate_disabled_pr_checks();
DROP TABLE pr_check_heads;
ALTER TABLE repositories DROP COLUMN pr_checks_generation, DROP COLUMN pr_checks_enabled_at, DROP COLUMN pr_checks_mode;

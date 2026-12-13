ALTER TABLE repositories
    ADD COLUMN pr_checks_mode text NOT NULL DEFAULT 'auto'
        CHECK (pr_checks_mode IN ('auto','enabled','disabled')),
    ADD COLUMN pr_checks_enabled_at timestamptz,
    ADD COLUMN pr_checks_generation bigint NOT NULL DEFAULT 0;

-- A baseline includes PRs that have no local ref yet. Ref names are unique
-- per repository and distinguish two PRs pointing at the same commit.
CREATE TABLE pr_check_heads (
    repo_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    ref_name text NOT NULL,
    head_sha text NOT NULL,
    generation bigint NOT NULL,
    admitted boolean NOT NULL,
    pending_sha text,
    synced_at timestamptz,
    PRIMARY KEY (repo_id, ref_name)
);

-- Preserve previously tracked heads only if the first consent check confirms
-- explicit integration. The first disabled observation invalidates generation 0.
INSERT INTO pr_check_heads (repo_id, ref_name, head_sha, generation, admitted, pending_sha)
SELECT repo_id, name, latest_commit_sha, 0, true, latest_commit_sha FROM refs
WHERE ref_type='pull_request' AND COALESCE(pr_state,'open')='open'
  AND latest_commit_sha IS NOT NULL;

CREATE INDEX pr_check_pending ON pr_check_heads(repo_id,pending_sha) WHERE pending_sha IS NOT NULL;

-- A rapid lock/unlock between polls must still invalidate queued work.
CREATE FUNCTION invalidate_disabled_pr_checks() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE repositories SET pr_checks_enabled_at=NULL, pr_checks_generation=pr_checks_generation+1
    WHERE org_id=NEW.id AND COALESCE(NULLIF(NEW.settings->>'pr_checks_lock',''),pr_checks_mode)='disabled';
    RETURN NEW;
END $$;
CREATE TRIGGER pr_check_lock_changed AFTER UPDATE OF settings ON organizations
FOR EACH ROW WHEN ((OLD.settings->>'pr_checks_lock') IS DISTINCT FROM (NEW.settings->>'pr_checks_lock'))
EXECUTE FUNCTION invalidate_disabled_pr_checks();

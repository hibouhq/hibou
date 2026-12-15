-- Default branch heads are discovered lazily. Explicit requests can target
-- other inventories. A crashed pass becomes eligible again after its lease.
CREATE TABLE notice_prefetch (
    snapshot_id uuid PRIMARY KEY REFERENCES snapshots(id) ON DELETE CASCADE,
    due_at timestamptz NOT NULL DEFAULT now(),
    requested boolean NOT NULL DEFAULT true
);
CREATE INDEX notice_prefetch_requested ON notice_prefetch(due_at) WHERE requested;
ALTER TABLE license_resolutions ADD COLUMN text_retry_at timestamptz;

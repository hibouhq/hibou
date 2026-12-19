CREATE TABLE IF NOT EXISTS rulepack_releases (
    org_id               text        NOT NULL,
    namespace            text        NOT NULL,
    name                 text        NOT NULL,
    version              text        NOT NULL,
    manifest_digest      text        NOT NULL,
    publisher            text        NOT NULL DEFAULT '',
    origin               text        NOT NULL DEFAULT '',
    runtime_digest       text        NOT NULL,
    runtime_size         bigint      NOT NULL,
    tests_digest         text        NOT NULL DEFAULT '',
    tests_size           bigint      NOT NULL DEFAULT 0,
    license              text        NOT NULL DEFAULT '',
    min_engine           text        NOT NULL DEFAULT '',
    signed_manifest_json jsonb       NOT NULL DEFAULT 'null'::jsonb,
    created_at           timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, namespace, name, version)
);

CREATE INDEX IF NOT EXISTS idx_rulepack_releases_org_manifest
    ON rulepack_releases (org_id, manifest_digest);

CREATE TABLE IF NOT EXISTS rulepack_verifications (
    org_id           text        NOT NULL,
    manifest_digest  text        NOT NULL,
    engine_digest    text        NOT NULL,
    suite_digest     text        NOT NULL,
    policy_revision  bigint      NOT NULL,
    status           text        NOT NULL,
    assertions_total integer     NOT NULL DEFAULT 0,
    assertions_pass  integer     NOT NULL DEFAULT 0,
    diagnostics      text        NOT NULL DEFAULT '',
    completed_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, manifest_digest, engine_digest, suite_digest, policy_revision)
);

CREATE TABLE IF NOT EXISTS rulepack_stack_bindings (
    org_id         text        NOT NULL,
    stack_id       text        NOT NULL,
    revision       bigint      NOT NULL,
    active_digest  text        NOT NULL,
    prior_digest   text        NOT NULL DEFAULT '',
    rule_ids       jsonb       NOT NULL DEFAULT '[]'::jsonb,
    prior_rule_ids jsonb       NOT NULL DEFAULT '[]'::jsonb,
    canary_only    boolean     NOT NULL DEFAULT false,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, stack_id)
);

CREATE TABLE IF NOT EXISTS rulepack_blob_holds (
    org_id      text        NOT NULL,
    blob_digest text        NOT NULL,
    in_flight   boolean     NOT NULL DEFAULT false,
    audit_hold  boolean     NOT NULL DEFAULT false,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, blob_digest)
);

CREATE TABLE IF NOT EXISTS rulepack_engines (
    digest     text        PRIMARY KEY,
    version    text        NOT NULL DEFAULT '',
    revoked    boolean     NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS finding_category_occurrences (
    id                       bigserial   PRIMARY KEY,
    org_id                   text        NOT NULL,
    repo_id                  text        NOT NULL,
    finding_type             text        NOT NULL,
    fingerprint              text        NOT NULL,
    snapshot_id              text        NOT NULL,
    category                 text        NOT NULL,
    tags                     jsonb       NOT NULL DEFAULT '[]'::jsonb,
    mapping_revision         bigint      NOT NULL DEFAULT 0,
    evaluated_at_revision    bigint      NOT NULL DEFAULT 0,
    rule_id                  text        NOT NULL DEFAULT '',
    producer                 text        NOT NULL DEFAULT '',
    pack_digest              text        NOT NULL DEFAULT '',
    producer_verified        boolean     NOT NULL DEFAULT false,
    claimed_sarif_properties jsonb       NOT NULL DEFAULT 'null'::jsonb,
    created_at               timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_finding_category_occ_backfill
    ON finding_category_occurrences (org_id, category, evaluated_at_revision);

CREATE INDEX IF NOT EXISTS idx_finding_category_occ_snapshot
    ON finding_category_occurrences (org_id, repo_id, snapshot_id);

CREATE TABLE IF NOT EXISTS rulepack_trust_policies (
    org_id              text        PRIMARY KEY,
    allowed_registries  jsonb       NOT NULL DEFAULT '[]'::jsonb,
    namespace_owners    jsonb       NOT NULL DEFAULT '{}'::jsonb,
    trusted_keys_hex    jsonb       NOT NULL DEFAULT '{}'::jsonb,
    revoked_key_ids     jsonb       NOT NULL DEFAULT '[]'::jsonb,
    min_snapshot_epoch  bigint      NOT NULL DEFAULT 0,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scan_dispatch_coordination (
    repo_id         text        NOT NULL,
    commit_sha      text        NOT NULL,
    policy_revision bigint      NOT NULL,
    stack_digest    text        NOT NULL,
    source          text        NOT NULL,
    status          text        NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repo_id, commit_sha, policy_revision, stack_digest)
);

-- +migrations Up
-- Expansion only: two new empty, append-only relations. No rewrite, scan or
-- blocking ALTER of existing audit history.
SET LOCAL lock_timeout = '5s';

-- One confirmation per immutable deletion plan digest. The confirmer is a
-- different principal from the planner; the plan's policy version and hold
-- checkpoint are bound here and rechecked by every deletion batch.
CREATE TABLE audit.retention_deletion_confirmations (
    plan_digest bytea PRIMARY KEY CHECK (octet_length(plan_digest) = 32),
    planner text COLLATE "C" NOT NULL CHECK (planner ~ '^[!-~]{1,128}$'),
    confirmer text COLLATE "C" NOT NULL CHECK (confirmer ~ '^[!-~]{1,128}$'),
    reason text COLLATE "C" NOT NULL
        CHECK (octet_length(reason) BETWEEN 1 AND 512 AND reason ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$'),
    candidate_count integer NOT NULL CHECK (candidate_count BETWEEN 1 AND 1000),
    policy_version numeric(20,0) NOT NULL CHECK (policy_version >= 1 AND scale(policy_version) = 0),
    hold_checkpoint bigint NOT NULL CHECK (hold_checkpoint >= 0),
    confirmed_at timestamptz NOT NULL CHECK (isfinite(confirmed_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND expires_at > confirmed_at),
    CHECK (confirmer <> planner)
);

-- One protected receipt per executed batch. Batches are contiguous: each
-- starts where the previous ended, so progress is the greatest batch_end.
CREATE TABLE audit.retention_deletion_receipts (
    plan_digest bytea NOT NULL REFERENCES audit.retention_deletion_confirmations (plan_digest),
    batch_start integer NOT NULL CHECK (batch_start >= 0),
    batch_end integer NOT NULL,
    executor text COLLATE "C" NOT NULL CHECK (executor ~ '^[!-~]{1,128}$'),
    deleted integer NOT NULL CHECK (deleted >= 0),
    held integer NOT NULL CHECK (held >= 0),
    changed integer NOT NULL CHECK (changed >= 0),
    policy_version numeric(20,0) NOT NULL CHECK (policy_version >= 1 AND scale(policy_version) = 0),
    hold_checkpoint bigint NOT NULL CHECK (hold_checkpoint >= 0),
    evaluated_at timestamptz NOT NULL CHECK (isfinite(evaluated_at)),
    audit_record_id text COLLATE "C" NOT NULL UNIQUE,
    PRIMARY KEY (plan_digest, batch_start),
    UNIQUE (plan_digest, batch_end),
    CHECK (batch_end > batch_start AND batch_end - batch_start <= 100
        AND deleted + held + changed = batch_end - batch_start)
);

REVOKE ALL ON audit.retention_deletion_confirmations, audit.retention_deletion_receipts FROM PUBLIC;

CREATE TRIGGER retention_deletion_confirmations_reject_change
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit.retention_deletion_confirmations
    FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_identity_change();
CREATE TRIGGER retention_deletion_receipts_reject_change
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit.retention_deletion_receipts
    FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_identity_change();

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'retention deletion evidence requires roll-forward recovery'
        USING ERRCODE='55000';
END $$;

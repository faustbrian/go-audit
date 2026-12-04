-- +migrations Up
SET LOCAL lock_timeout = '5s';

-- Bootstrap version 1 stays in its original row. Revisions are policy domain
-- data, not another command journal; the Identity coordinator retains outcomes.
CREATE TABLE audit.retention_policy_revisions (
    version numeric(20,0) PRIMARY KEY
        CHECK (version BETWEEN 2 AND 18446744073709551615 AND scale(version)=0),
    standard_nanoseconds bigint NOT NULL
        CHECK (standard_nanoseconds BETWEEN 7776000000000000 AND 220752000000000000),
    protected_nanoseconds bigint NOT NULL
        CHECK (protected_nanoseconds BETWEEN 31536000000000000 AND 220752000000000000),
    effective_at timestamptz NOT NULL
        CHECK (isfinite(effective_at) AND effective_at>='0001-01-01 00:00:00+00'::timestamptz
            AND effective_at<'10000-01-01 00:00:00+00'::timestamptz),
    accepted_at timestamptz NOT NULL
        CHECK (isfinite(accepted_at) AND accepted_at>='0001-01-01 00:00:00+00'::timestamptz
            AND accepted_at<'10000-01-01 00:00:00+00'::timestamptz),
    tenant_id text COLLATE "C" NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 64),
    command_id bytea NOT NULL CHECK (octet_length(command_id)=16),
    audit_event_index integer NOT NULL CHECK (audit_event_index=0),
    reason text COLLATE "C" NOT NULL
        CHECK (octet_length(reason) BETWEEN 1 AND 512 AND reason ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$'),
    UNIQUE (tenant_id,command_id),
    CONSTRAINT retention_policy_revision_audit
        FOREIGN KEY (tenant_id,command_id,audit_event_index)
        REFERENCES audit.identity_command_bindings(tenant_id,command_id,event_index)
        DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX retention_policy_revisions_effective
    ON audit.retention_policy_revisions(effective_at DESC,version DESC);

REVOKE ALL ON audit.retention_policy_revisions FROM PUBLIC;

-- Reuse the native append-only evidence guard. Neither the bootstrap nor an
-- accepted policy history entry may be reset, edited, removed or truncated.
CREATE TRIGGER retention_policy_reject_change
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit.retention_policy
    FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_identity_change();
CREATE TRIGGER retention_policy_revisions_reject_change
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit.retention_policy_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_identity_change();

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'retention policy revisions require roll-forward recovery'
        USING ERRCODE='55000';
END $$;

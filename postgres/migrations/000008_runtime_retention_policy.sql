-- +migrations Up
SET LOCAL lock_timeout = '5s';

-- One authority per deployment database. Duration values use the reference
-- contract's integer nanoseconds, not lossy interval or timestamp arithmetic.
-- A day is 24 hours and the seven-year ceiling is seven 365-day years.
CREATE TABLE audit.retention_policy (
    singleton boolean PRIMARY KEY CHECK (singleton),
    version numeric(20,0) NOT NULL
        CHECK (version BETWEEN 1 AND 18446744073709551615 AND scale(version) = 0),
    standard_nanoseconds bigint NOT NULL
        CHECK (standard_nanoseconds BETWEEN 7776000000000000 AND 220752000000000000),
    protected_nanoseconds bigint NOT NULL
        CHECK (protected_nanoseconds BETWEEN 31536000000000000 AND 220752000000000000),
    initialized_at timestamptz NOT NULL
        CHECK (isfinite(initialized_at) AND initialized_at >= '0001-01-01 00:00:00+00'::timestamptz
            AND initialized_at < '10000-01-01 00:00:00+00'::timestamptz),
    initialization_audit_id text COLLATE "C" NOT NULL
        CHECK (octet_length(initialization_audit_id) BETWEEN 1 AND 64),
    -- Bootstrap inserts the policy before its native TxWriter stages the event.
    -- Deferred identity custody prevents a policy-only commit while allowing
    -- later lawful payload pruning to retain the original audit identity.
    CONSTRAINT retention_policy_initialization_audit
        FOREIGN KEY (initialization_audit_id) REFERENCES audit.record_identities(record_id)
        DEFERRABLE INITIALLY DEFERRED
);

REVOKE ALL ON audit.retention_policy FROM PUBLIC;

COMMENT ON TABLE audit.retention_policy IS
    'Sole durable audit runtime-retention authority; bootstrap insert once, never reset from configuration';

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'runtime retention policy requires roll-forward recovery'
        USING ERRCODE = '55000';
END $$;

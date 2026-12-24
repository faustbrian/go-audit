-- +migrations Up
-- Expansion only: one new empty relation, one new function and a replacement
-- body for audit.prune_record with the same signature. No rewrite, scan,
-- backfill or blocking ALTER of existing audit history.
SET LOCAL lock_timeout = '5s';

-- Each accepted legal-hold transition is one immutable revision. The latest
-- version of a hold is its current state. Revisions are domain evidence; the
-- Identity coordinator retains command outcomes.
CREATE TABLE audit.legal_hold_revisions (
    tenant_id text COLLATE "C" NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 64),
    hold_id text COLLATE "C" NOT NULL CHECK (hold_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    version numeric(20,0) NOT NULL
        CHECK (version BETWEEN 1 AND 18446744073709551615 AND scale(version)=0),
    state text COLLATE "C" NOT NULL CHECK (state IN ('active','released')),
    record_ids text[] COLLATE "C"
        CHECK (record_ids IS NULL OR cardinality(record_ids) BETWEEN 1 AND 100),
    recorded_from timestamptz CHECK (recorded_from IS NULL OR isfinite(recorded_from)),
    recorded_before timestamptz CHECK (recorded_before IS NULL OR isfinite(recorded_before)),
    actions text[] COLLATE "C"
        CHECK (actions IS NULL OR cardinality(actions) BETWEEN 1 AND 32),
    authority text COLLATE "C" NOT NULL
        CHECK (octet_length(authority) BETWEEN 1 AND 512 AND authority ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$'),
    reason text COLLATE "C" NOT NULL
        CHECK (octet_length(reason) BETWEEN 1 AND 512 AND reason ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$'),
    expires_at timestamptz CHECK (expires_at IS NULL OR isfinite(expires_at)),
    accepted_at timestamptz NOT NULL CHECK (isfinite(accepted_at)),
    accepted_order bigint GENERATED ALWAYS AS IDENTITY,
    command_id bytea NOT NULL CHECK (octet_length(command_id)=16),
    audit_event_index integer NOT NULL CHECK (audit_event_index=0),
    PRIMARY KEY (tenant_id, hold_id, version),
    UNIQUE (accepted_order),
    UNIQUE (tenant_id, command_id),
    -- Exactly one scope: listed records, or a recording-time window with an
    -- optional action filter.
    CHECK ((record_ids IS NOT NULL AND recorded_from IS NULL AND recorded_before IS NULL AND actions IS NULL)
        OR (record_ids IS NULL AND recorded_from IS NOT NULL AND recorded_before IS NOT NULL AND recorded_from < recorded_before)),
    CONSTRAINT legal_hold_revision_audit
        FOREIGN KEY (tenant_id, command_id, audit_event_index)
        REFERENCES audit.identity_command_bindings(tenant_id, command_id, event_index)
        DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX legal_hold_revisions_active
    ON audit.legal_hold_revisions (tenant_id, hold_id, version DESC);

REVOKE ALL ON audit.legal_hold_revisions FROM PUBLIC;

CREATE TRIGGER legal_hold_revisions_reject_change
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit.legal_hold_revisions
    FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_identity_change();

-- record_legally_held reports whether the latest revision of any hold in the
-- record's tenant is active, unexpired at the given instant and covers the
-- record. A record without a tenant is never covered by a tenant hold.
CREATE FUNCTION audit.record_legally_held(
    target_tenant_id text,
    target_record_id text,
    target_recorded_at timestamptz,
    target_action text,
    evaluated_at timestamptz
) RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM audit.legal_hold_revisions AS hold
        WHERE hold.tenant_id = target_tenant_id
          AND hold.state = 'active'
          AND (hold.expires_at IS NULL OR hold.expires_at > evaluated_at)
          AND NOT EXISTS (
              SELECT 1 FROM audit.legal_hold_revisions AS later
              WHERE later.tenant_id = hold.tenant_id AND later.hold_id = hold.hold_id
                AND later.version > hold.version)
          AND (target_record_id = ANY (hold.record_ids)
            OR (hold.recorded_from <= target_recorded_at AND target_recorded_at < hold.recorded_before
                AND (hold.actions IS NULL OR target_action = ANY (hold.actions))))
    );
$$;

REVOKE ALL ON FUNCTION audit.record_legally_held(text, text, timestamptz, text, timestamptz) FROM PUBLIC;

-- Each tenant has one legal-hold transaction lock. Hold writers take its
-- exclusive form and pruning takes the shared form before deleting. Under
-- READ COMMITTED the DELETE statement's snapshot starts after the lock is
-- granted, so it sees every hold committed before it and no hold commits
-- while the prune is open. A REPEATABLE READ or SERIALIZABLE snapshot could
-- predate a committed hold, so pruning refuses any other isolation level.
-- A record's tenant is immutable, so it is read before the lock is taken.
-- The key is hashtextextended('audit.legal_hold_revisions:' || tenant, 0).
CREATE OR REPLACE FUNCTION audit.prune_record(
    target_record_id text,
    expected_digest bytea
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
DECLARE
    removed_count integer;
    record_tenant_id text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'audit pruning requires READ COMMITTED isolation'
            USING ERRCODE = '25001';
    END IF;
    SELECT tenant_id INTO record_tenant_id FROM audit.records WHERE record_id = target_record_id;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    IF record_tenant_id IS NOT NULL THEN
        PERFORM pg_advisory_xact_lock_shared(hashtextextended('audit.legal_hold_revisions:' || record_tenant_id, 0));
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(target_record_id, 0));
    DELETE FROM audit.records AS candidate
    WHERE candidate.record_id = target_record_id
      AND candidate.canonical_sha256 = expected_digest
      AND COALESCE((
          SELECT event_kind
          FROM audit.retention_events
          WHERE record_id = target_record_id
          ORDER BY accepted_order DESC
          LIMIT 1
      ), 'release') <> 'hold'
      AND NOT audit.record_legally_held(candidate.tenant_id, candidate.record_id, candidate.recorded_at, candidate.action, now());
    GET DIAGNOSTICS removed_count = ROW_COUNT;
    RETURN removed_count = 1;
END;
$$;

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'legal hold revisions require roll-forward recovery'
        USING ERRCODE='55000';
END $$;

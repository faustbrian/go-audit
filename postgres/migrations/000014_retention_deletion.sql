-- +migrations Up
-- Expansion only: four new empty, append-only relations and one new
-- function. No rewrite, scan or blocking ALTER of existing audit history.
SET LOCAL lock_timeout = '5s';

-- One immutable offline deletion plan per digest, always for one exact
-- tenant. The plan's policy version and hold checkpoint are rechecked by
-- every deletion batch.
CREATE TABLE audit.retention_deletion_plans (
    plan_digest bytea PRIMARY KEY CHECK (octet_length(plan_digest) = 32),
    planner text COLLATE "C" NOT NULL CHECK (planner ~ '^[!-~]{1,128}$'),
    tenant_id text COLLATE "C" NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 1024),
    recorded_before timestamptz NOT NULL CHECK (isfinite(recorded_before)),
    candidate_limit integer NOT NULL CHECK (candidate_limit BETWEEN 1 AND 1000),
    candidate_count integer NOT NULL CHECK (candidate_count BETWEEN 1 AND candidate_limit),
    policy_version numeric(20,0) NOT NULL CHECK (policy_version >= 1 AND scale(policy_version) = 0),
    hold_checkpoint bigint NOT NULL CHECK (hold_checkpoint >= 0),
    planned_at timestamptz NOT NULL DEFAULT now() CHECK (isfinite(planned_at))
);

-- The planned candidates, in record-ID order. Deletion reads them only here.
CREATE TABLE audit.retention_deletion_candidates (
    plan_digest bytea NOT NULL REFERENCES audit.retention_deletion_plans (plan_digest),
    candidate_index integer NOT NULL CHECK (candidate_index BETWEEN 0 AND 999),
    record_id text COLLATE "C" NOT NULL,
    record_digest bytea NOT NULL CHECK (octet_length(record_digest) = 32),
    PRIMARY KEY (plan_digest, candidate_index),
    UNIQUE (plan_digest, record_id)
);

-- One confirmation per plan, by a principal other than its planner, set at
-- the database time and valid for at most seven days.
CREATE TABLE audit.retention_deletion_confirmations (
    plan_digest bytea PRIMARY KEY REFERENCES audit.retention_deletion_plans (plan_digest),
    confirmer text COLLATE "C" NOT NULL CHECK (confirmer ~ '^[!-~]{1,128}$'),
    reason text COLLATE "C" NOT NULL
        CHECK (octet_length(reason) BETWEEN 1 AND 512 AND reason ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$'),
    confirmed_at timestamptz NOT NULL DEFAULT now() CHECK (isfinite(confirmed_at)),
    expires_at timestamptz NOT NULL
        CHECK (expires_at > confirmed_at AND expires_at <= confirmed_at + interval '7 days')
);

-- The database sets every evidence timestamp; a supplied value is ignored.
CREATE FUNCTION audit.set_retention_deletion_plan_time() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, audit, pg_temp
AS $$
BEGIN
    NEW.planned_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER retention_deletion_plans_server_time
    BEFORE INSERT ON audit.retention_deletion_plans
    FOR EACH ROW EXECUTE FUNCTION audit.set_retention_deletion_plan_time();

CREATE FUNCTION audit.set_retention_deletion_receipt_time() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, audit, pg_temp
AS $$
BEGIN
    NEW.evaluated_at := now();
    RETURN NEW;
END;
$$;

CREATE FUNCTION audit.reject_self_confirmed_retention_deletion() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, audit, pg_temp
AS $$
BEGIN
    NEW.confirmed_at := now();
    IF EXISTS (SELECT 1 FROM audit.retention_deletion_plans
               WHERE plan_digest = NEW.plan_digest AND planner = NEW.confirmer) THEN
        RAISE EXCEPTION 'a retention deletion plan cannot be confirmed by its planner'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER retention_deletion_confirmations_distinct_confirmer
    BEFORE INSERT ON audit.retention_deletion_confirmations
    FOR EACH ROW EXECUTE FUNCTION audit.reject_self_confirmed_retention_deletion();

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

REVOKE ALL ON audit.retention_deletion_plans, audit.retention_deletion_candidates,
    audit.retention_deletion_confirmations, audit.retention_deletion_receipts FROM PUBLIC;

CREATE TRIGGER retention_deletion_plans_reject_change
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit.retention_deletion_plans
    FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_identity_change();
CREATE TRIGGER retention_deletion_candidates_reject_change
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit.retention_deletion_candidates
    FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_identity_change();
CREATE TRIGGER retention_deletion_confirmations_reject_change
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit.retention_deletion_confirmations
    FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_identity_change();
CREATE TRIGGER retention_deletion_receipts_server_time
    BEFORE INSERT ON audit.retention_deletion_receipts
    FOR EACH ROW EXECUTE FUNCTION audit.set_retention_deletion_receipt_time();
CREATE TRIGGER retention_deletion_receipts_reject_change
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit.retention_deletion_receipts
    FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_record_identity_change();

-- The retention role appends only its own two audit actions, about an
-- existing plan, through this function; it holds no append_record grant.
CREATE FUNCTION audit.append_retention_deletion_record(
    supplied_record_id text,
    supplied_occurred_at timestamptz,
    supplied_recorded_at timestamptz,
    supplied_tenant_id text,
    supplied_actor_kind smallint,
    supplied_actor_id text,
    supplied_subject_type text,
    supplied_subject_id text,
    supplied_action text,
    supplied_outcome smallint,
    supplied_correlation_id text,
    supplied_canonical_record bytea,
    supplied_canonical_sha256 bytea
) RETURNS smallint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
BEGIN
    -- Each event must describe evidence this transaction just wrote: the
    -- confirmation by this human actor, or the batch receipt naming this
    -- record and its executor.
    IF supplied_subject_type IS DISTINCT FROM 'audit_retention_deletion'
       OR supplied_actor_kind IS DISTINCT FROM 1
       OR NOT EXISTS (SELECT 1 FROM audit.retention_deletion_plans
                      WHERE encode(plan_digest, 'hex') = supplied_subject_id
                        AND tenant_id = supplied_tenant_id)
       OR supplied_action = 'identity.audit_retention.confirm_deletion' AND NOT EXISTS (
              SELECT 1 FROM audit.retention_deletion_confirmations
              WHERE encode(plan_digest, 'hex') = supplied_subject_id
                AND confirmer = supplied_actor_id AND confirmed_at = now())
       OR supplied_action = 'identity.audit_retention.delete_records' AND NOT EXISTS (
              SELECT 1 FROM audit.retention_deletion_receipts
              WHERE encode(plan_digest, 'hex') = supplied_subject_id
                AND audit_record_id = supplied_record_id AND executor = supplied_actor_id
                AND evaluated_at = now())
       OR supplied_action NOT IN ('identity.audit_retention.confirm_deletion', 'identity.audit_retention.delete_records') THEN
        RAISE EXCEPTION 'not a retention deletion audit record' USING ERRCODE = '42501';
    END IF;
    RETURN audit.append_record(supplied_record_id, supplied_occurred_at, supplied_recorded_at,
        supplied_tenant_id, supplied_actor_kind, supplied_actor_id, supplied_subject_type,
        supplied_subject_id, supplied_action, supplied_outcome, supplied_correlation_id,
        supplied_canonical_record, supplied_canonical_sha256);
END;
$$;

REVOKE ALL ON FUNCTION audit.append_retention_deletion_record(
    text, timestamptz, timestamptz, text, smallint, text, text, text, text,
    smallint, text, bytea, bytea
) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.reject_self_confirmed_retention_deletion() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.set_retention_deletion_plan_time() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.set_retention_deletion_receipt_time() FROM PUBLIC;

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'retention deletion evidence requires roll-forward recovery'
        USING ERRCODE='55000';
END $$;

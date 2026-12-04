-- +migrations Up
-- New-table-only expansion: no altering, writes or backfill on existing history.
CREATE TABLE audit.investigation_intents (
    tenant_id text NOT NULL CHECK (tenant_id COLLATE "C" ~ '^[!-~]{1,128}$'),
    investigation_id text NOT NULL CHECK (investigation_id COLLATE "C" ~ '^[!-~]{1,128}$'),
    actor_id text NOT NULL CHECK (actor_id COLLATE "C" ~ '^[!-~]{1,128}$'),
    audit_record_id text NOT NULL UNIQUE CHECK (audit_record_id COLLATE "C" ~ '^[!-~]{1,128}$')
        CHECK (audit_record_id = investigation_id),
    query_digest bytea NOT NULL CHECK (octet_length(query_digest) = 32 AND query_digest <> decode(repeat('00',32),'hex')),
    audit_record_sha256 bytea NOT NULL CHECK (octet_length(audit_record_sha256) = 32),
    sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 1 AND 1048576),
    opened_at timestamptz NOT NULL CHECK (isfinite(opened_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    PRIMARY KEY (tenant_id, investigation_id)
);

CREATE INDEX investigation_intents_expiration
    ON audit.investigation_intents (expires_at, tenant_id, investigation_id);
REVOKE ALL ON audit.investigation_intents FROM PUBLIC;

-- A linked audit is checked independently of its indexed projections. Raw
-- append callers cannot substitute a standard event or a different actor.
CREATE FUNCTION audit.investigation_intent_record_valid(
    canonical bytea, tenant text, investigation text, actor text, audit_id text
) RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog, audit, pg_temp
AS $$
    SELECT audit.canonical_record(event) = canonical
       AND event ->> 'id' = audit_id
       AND event #>> '{context,tenant_id}' = tenant
       AND event #>> '{actor,kind}' = '1'
       AND event #>> '{actor,id}' = actor
       AND event #>> '{subject,type}' = 'audit_investigation'
       AND event #>> '{subject,id}' = investigation
       AND event ->> 'action' IN ('identity.audit.search','identity.audit.list')
       AND event ->> 'outcome' = '1'
       AND event #>> '{attributes,retention.class}' = 'protected'
    FROM (SELECT convert_from(canonical,'UTF8')::jsonb AS event) AS source
$$;

CREATE FUNCTION audit.commit_investigation_intent(
    supplied_tenant text, supplied_investigation text, supplied_actor text,
    supplied_audit_id text, supplied_query_digest bytea,
    supplied_audit_sha256 bytea, supplied_sealed bytea
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
DECLARE
    linked audit.records%ROWTYPE;
    existing audit.investigation_intents%ROWTYPE;
    cutoff timestamptz;
BEGIN
    IF supplied_tenant IS NULL OR supplied_tenant COLLATE "C" !~ '^[!-~]{1,128}$'
       OR supplied_investigation IS NULL OR supplied_investigation COLLATE "C" !~ '^[!-~]{1,128}$'
       OR supplied_actor IS NULL OR supplied_actor COLLATE "C" !~ '^[!-~]{1,128}$'
       OR supplied_audit_id IS NULL OR supplied_audit_id COLLATE "C" !~ '^[!-~]{1,128}$'
       OR supplied_audit_id IS DISTINCT FROM supplied_investigation
       OR supplied_query_digest IS NULL OR octet_length(supplied_query_digest) <> 32
       OR supplied_query_digest = decode(repeat('00',32),'hex')
       OR supplied_audit_sha256 IS NULL OR octet_length(supplied_audit_sha256) <> 32
       OR supplied_sealed IS NULL OR octet_length(supplied_sealed) NOT BETWEEN 1 AND 1048576 THEN
        RETURN false;
    END IF;

    -- Same lock as append/prune. This also keeps an exact replay's linked
    -- record alive until the enclosing transaction commits.
    PERFORM pg_advisory_xact_lock(hashtextextended(supplied_audit_id,0));
    SELECT * INTO linked FROM audit.records WHERE record_id = supplied_audit_id;
    IF NOT FOUND OR linked.tenant_id IS DISTINCT FROM supplied_tenant
       OR linked.actor_kind <> 1 OR linked.actor_id IS DISTINCT FROM supplied_actor
       OR linked.subject_type <> 'audit_investigation' OR linked.subject_id <> supplied_investigation
       OR linked.action NOT IN ('identity.audit.search','identity.audit.list') OR linked.outcome <> 1
       OR linked.canonical_sha256 <> supplied_audit_sha256
       OR sha256(linked.canonical_record) <> supplied_audit_sha256
       OR audit.investigation_intent_record_valid(linked.canonical_record, supplied_tenant,
            supplied_investigation, supplied_actor, supplied_audit_id) IS DISTINCT FROM true THEN
        RETURN false;
    END IF;

    cutoff := clock_timestamp();
    SELECT * INTO existing FROM audit.investigation_intents
    WHERE tenant_id = supplied_tenant AND investigation_id = supplied_investigation;
    IF FOUND THEN
        RETURN existing.actor_id = supplied_actor AND existing.audit_record_id = supplied_audit_id
           AND existing.query_digest = supplied_query_digest AND existing.audit_record_sha256 = supplied_audit_sha256
           AND existing.sealed = supplied_sealed AND existing.expires_at > cutoff;
    END IF;

    -- Migration 10 stamps the top-level transaction. A raw, legacy or merely
    -- duplicate audit appended in an earlier transaction cannot be retrofitted.
    IF linked.accepted_xid IS DISTINCT FROM pg_current_xact_id() THEN
        RETURN false;
    END IF;
    INSERT INTO audit.investigation_intents (
        tenant_id, investigation_id, actor_id, audit_record_id, query_digest,
        audit_record_sha256, sealed, opened_at, expires_at
    ) VALUES (supplied_tenant, supplied_investigation, supplied_actor, supplied_audit_id,
        supplied_query_digest, supplied_audit_sha256, supplied_sealed, cutoff, cutoff + interval '24 hours')
    ON CONFLICT DO NOTHING;
    SELECT * INTO existing FROM audit.investigation_intents
    WHERE tenant_id = supplied_tenant AND investigation_id = supplied_investigation;
    RETURN FOUND AND existing.actor_id = supplied_actor AND existing.audit_record_id = supplied_audit_id
       AND existing.query_digest = supplied_query_digest AND existing.audit_record_sha256 = supplied_audit_sha256
       AND existing.sealed = supplied_sealed AND existing.expires_at > cutoff;
END;
$$;

CREATE FUNCTION audit.read_investigation_intent(
    supplied_tenant text, supplied_investigation text, supplied_actor text, supplied_query_digest bytea
) RETURNS TABLE(audit_record_id text, sealed bytea)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
    SELECT intent.audit_record_id, intent.sealed
    FROM audit.investigation_intents AS intent
    JOIN audit.records AS linked ON linked.record_id = intent.audit_record_id
    WHERE intent.tenant_id = supplied_tenant AND intent.investigation_id = supplied_investigation
      AND intent.actor_id = supplied_actor AND intent.query_digest = supplied_query_digest
      AND intent.expires_at > statement_timestamp()
      AND linked.tenant_id = intent.tenant_id AND linked.actor_kind = 1 AND linked.actor_id = intent.actor_id
      AND linked.subject_type = 'audit_investigation' AND linked.subject_id = intent.investigation_id
      AND linked.action IN ('identity.audit.search','identity.audit.list') AND linked.outcome = 1
      AND linked.canonical_sha256 = intent.audit_record_sha256
      AND sha256(linked.canonical_record) = intent.audit_record_sha256
      AND audit.investigation_intent_record_valid(linked.canonical_record, intent.tenant_id,
            intent.investigation_id, intent.actor_id, intent.audit_record_id)
$$;

CREATE FUNCTION audit.prune_expired_investigation_intents(supplied_limit integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
DECLARE
    candidate record;
    locked_tid tid;
    removed integer := 0;
    removed_row integer;
BEGIN
    IF supplied_limit IS NULL OR supplied_limit NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'invalid investigation prune limit' USING ERRCODE = '22023';
    END IF;
    -- Bound candidate examination before skipping locks. A locked prefix must
    -- not make LIMIT walk an arbitrarily large expired range to fill a batch.
    FOR candidate IN
        SELECT ctid AS row_tid FROM audit.investigation_intents
        WHERE expires_at <= statement_timestamp()
        ORDER BY expires_at, tenant_id, investigation_id
        LIMIT supplied_limit
    LOOP
        -- Exact tuple probes prevent the planner from hash-joining even a
        -- bounded candidate set against the complete custody table.
        SELECT ctid INTO locked_tid FROM audit.investigation_intents
        WHERE ctid = candidate.row_tid FOR UPDATE SKIP LOCKED;
        IF FOUND THEN
            DELETE FROM audit.investigation_intents WHERE ctid = locked_tid;
            GET DIAGNOSTICS removed_row = ROW_COUNT;
            removed := removed + removed_row;
        END IF;
    END LOOP;
    RETURN removed;
END;
$$;

REVOKE ALL ON FUNCTION audit.investigation_intent_record_valid(bytea,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.commit_investigation_intent(text,text,text,text,bytea,bytea,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.read_investigation_intent(text,text,text,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.prune_expired_investigation_intents(integer) FROM PUBLIC;

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'investigation intent custody requires roll-forward recovery because retained original access bindings must remain available'
        USING ERRCODE = '55000';
END $$;

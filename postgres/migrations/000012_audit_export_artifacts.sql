-- +migrations Up
-- Expansion only. All indexes/constraints belong to new empty relations; no
-- rewrite, scan, backfill, FK or blocking ALTER of existing audit history.
CREATE TABLE audit.audit_export_artifacts (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id ~ '^[!-~]{1,128}$'),
    command_id bytea NOT NULL CHECK (octet_length(command_id) = 16 AND command_id <> decode(repeat('00',16),'hex')),
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id ~ '^[!-~]{1,128}$'),
    investigation_id text COLLATE "C" NOT NULL CHECK (investigation_id ~ '^[!-~]{1,128}$'),
    query_digest bytea NOT NULL CHECK (octet_length(query_digest) = 32 AND query_digest <> decode(repeat('00',32),'hex')),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32 AND request_digest <> decode(repeat('00',32),'hex')),
    audit_record_id text COLLATE "C" NOT NULL UNIQUE CHECK (audit_record_id ~ '^[!-~]{1,128}$')
        CHECK (audit_record_id <> investigation_id),
    chunk_count integer NOT NULL CHECK (chunk_count BETWEEN 0 AND 128),
    sealed_manifest bytea NOT NULL CHECK (octet_length(sealed_manifest) BETWEEN 1 AND 131072),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    PRIMARY KEY (tenant_id, command_id)
);
CREATE INDEX audit_export_artifacts_expiration
    ON audit.audit_export_artifacts (expires_at, tenant_id, command_id);

CREATE TABLE audit.audit_export_artifact_chunks (
    tenant_id text COLLATE "C" NOT NULL,
    command_id bytea NOT NULL,
    chunk_index integer NOT NULL CHECK (chunk_index BETWEEN 0 AND 127),
    sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 1 AND 525312),
    PRIMARY KEY (tenant_id, command_id, chunk_index)
);
-- No FK/cascade: insertion is routine-owned and expiry pruning explicitly
-- bounds both the parent batch and its at-most-128 child probes.
REVOKE ALL ON audit.audit_export_artifacts, audit.audit_export_artifact_chunks FROM PUBLIC;

CREATE FUNCTION audit.stage_audit_export_artifact(
    supplied_tenant text, supplied_command bytea, supplied_actor text,
    supplied_investigation text, supplied_query bytea, supplied_request bytea,
    supplied_audit_id text, supplied_count integer, supplied_manifest bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
DECLARE
    intent audit.investigation_intents%ROWTYPE;
    existing audit.audit_export_artifacts%ROWTYPE;
BEGIN
    IF supplied_tenant IS NULL OR supplied_tenant COLLATE "C" !~ '^[!-~]{1,128}$'
       OR supplied_actor IS NULL OR supplied_actor COLLATE "C" !~ '^[!-~]{1,128}$'
       OR supplied_investigation IS NULL OR supplied_investigation COLLATE "C" !~ '^[!-~]{1,128}$'
       OR supplied_audit_id IS NULL OR supplied_audit_id COLLATE "C" !~ '^[!-~]{1,128}$'
       OR supplied_audit_id = supplied_investigation
       OR supplied_command IS NULL OR octet_length(supplied_command) <> 16 OR supplied_command = decode(repeat('00',16),'hex')
       OR supplied_query IS NULL OR octet_length(supplied_query) <> 32 OR supplied_query = decode(repeat('00',32),'hex')
       OR supplied_request IS NULL OR octet_length(supplied_request) <> 32 OR supplied_request = decode(repeat('00',32),'hex')
       OR supplied_count IS NULL OR supplied_count NOT BETWEEN 0 AND 128
       OR supplied_manifest IS NULL OR octet_length(supplied_manifest) NOT BETWEEN 1 AND 131072 THEN
        RETURN false;
    END IF;

    -- Same per-record lock used by append/prune; a new artifact cannot be
    -- retrofitted to an already committed export event. The feature phase
    -- stages before audit persistence, and final validation runs after it.
    PERFORM pg_advisory_xact_lock(hashtextextended(supplied_audit_id,0));
    SELECT * INTO intent FROM audit.investigation_intents
    WHERE tenant_id = supplied_tenant AND investigation_id = supplied_investigation
      AND actor_id = supplied_actor AND query_digest = supplied_query
      AND expires_at > clock_timestamp() FOR SHARE;
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM audit.read_investigation_intent(supplied_tenant,
            supplied_investigation, supplied_actor, supplied_query)
    ) THEN
        RETURN false;
    END IF;

    SELECT * INTO existing FROM audit.audit_export_artifacts
    WHERE tenant_id = supplied_tenant AND command_id = supplied_command;
    IF NOT FOUND THEN
        IF EXISTS (SELECT 1 FROM audit.record_identities WHERE record_id = supplied_audit_id) THEN
            RETURN false;
        END IF;
        INSERT INTO audit.audit_export_artifacts (
            tenant_id,command_id,actor_id,investigation_id,query_digest,request_digest,
            audit_record_id,chunk_count,sealed_manifest,expires_at
        ) VALUES (supplied_tenant,supplied_command,supplied_actor,supplied_investigation,
            supplied_query,supplied_request,supplied_audit_id,supplied_count,supplied_manifest,intent.expires_at)
        ON CONFLICT DO NOTHING;
        SELECT * INTO existing FROM audit.audit_export_artifacts
        WHERE tenant_id = supplied_tenant AND command_id = supplied_command;
    END IF;
    RETURN FOUND AND existing.actor_id = supplied_actor
       AND existing.investigation_id = supplied_investigation AND existing.query_digest = supplied_query
       AND existing.request_digest = supplied_request AND existing.audit_record_id = supplied_audit_id
       AND existing.chunk_count = supplied_count AND existing.sealed_manifest = supplied_manifest
       AND existing.expires_at = intent.expires_at AND existing.expires_at > clock_timestamp();
END;
$$;

CREATE FUNCTION audit.stage_audit_export_artifact_chunk(
    supplied_tenant text, supplied_command bytea, supplied_actor text,
    supplied_investigation text, supplied_query bytea, supplied_request bytea,
    supplied_audit_id text, supplied_index integer, supplied_sealed bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
DECLARE
    artifact audit.audit_export_artifacts%ROWTYPE;
    existing bytea;
BEGIN
    IF supplied_index IS NULL OR supplied_index NOT BETWEEN 0 AND 127
       OR supplied_sealed IS NULL OR octet_length(supplied_sealed) NOT BETWEEN 1 AND 525312 THEN
        RETURN false;
    END IF;
    SELECT * INTO artifact FROM audit.audit_export_artifacts
    WHERE tenant_id = supplied_tenant AND command_id = supplied_command
      AND actor_id = supplied_actor AND investigation_id = supplied_investigation
      AND query_digest = supplied_query AND request_digest = supplied_request
      AND audit_record_id = supplied_audit_id AND supplied_index < chunk_count
      AND expires_at > clock_timestamp() FOR SHARE;
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM audit.investigation_intents AS intent
        WHERE intent.tenant_id = supplied_tenant AND intent.investigation_id = supplied_investigation
          AND intent.actor_id = supplied_actor AND intent.query_digest = supplied_query
          AND intent.expires_at = artifact.expires_at AND intent.expires_at > clock_timestamp()
    ) OR NOT EXISTS (
        SELECT 1 FROM audit.read_investigation_intent(supplied_tenant,
            supplied_investigation,supplied_actor,supplied_query)
    ) THEN
        RETURN false;
    END IF;
    INSERT INTO audit.audit_export_artifact_chunks (tenant_id,command_id,chunk_index,sealed)
    VALUES (supplied_tenant,supplied_command,supplied_index,supplied_sealed)
    ON CONFLICT DO NOTHING;
    SELECT sealed INTO existing FROM audit.audit_export_artifact_chunks
    WHERE tenant_id = supplied_tenant AND command_id = supplied_command AND chunk_index = supplied_index;
    RETURN FOUND AND existing = supplied_sealed;
END;
$$;

CREATE FUNCTION audit.audit_export_artifact_ready(
    supplied_tenant text, supplied_command bytea, supplied_actor text,
    supplied_investigation text, supplied_query bytea, supplied_request bytea,
    supplied_audit_id text
) RETURNS boolean
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM audit.audit_export_artifacts AS artifact
        JOIN audit.investigation_intents AS intent
          ON intent.tenant_id = artifact.tenant_id AND intent.investigation_id = artifact.investigation_id
        JOIN audit.identity_command_bindings AS binding
          ON binding.tenant_id = artifact.tenant_id AND binding.command_id = artifact.command_id
        JOIN audit.records AS event ON event.record_id = binding.event_id
        JOIN audit.record_identities AS immutable ON immutable.record_id = event.record_id
        WHERE artifact.tenant_id = supplied_tenant AND artifact.command_id = supplied_command
          AND artifact.actor_id = supplied_actor AND artifact.investigation_id = supplied_investigation
          AND artifact.query_digest = supplied_query AND artifact.request_digest = supplied_request
          AND artifact.audit_record_id = supplied_audit_id
          -- Old tables retain their default-collation primary indexes. The
          -- new C-collated binding relation must not turn an exact ID probe
          -- into a complete immutable-history hash join on every chunk read.
          AND event.record_id COLLATE "default" = supplied_audit_id COLLATE "default"
          AND immutable.record_id COLLATE "default" = supplied_audit_id COLLATE "default"
          AND immutable.record_id COLLATE "C" = supplied_audit_id COLLATE "C"
          AND intent.tenant_id COLLATE "default" = supplied_tenant COLLATE "default"
          AND intent.investigation_id COLLATE "default" = supplied_investigation COLLATE "default"
          AND intent.actor_id = artifact.actor_id AND intent.query_digest = artifact.query_digest
          AND artifact.expires_at = intent.expires_at AND artifact.expires_at > clock_timestamp()
          AND EXISTS (SELECT 1 FROM audit.read_investigation_intent(supplied_tenant,
              supplied_investigation,supplied_actor,supplied_query))
          AND binding.event_index = 0
          AND binding.event_id = artifact.audit_record_id
          AND immutable.canonical_sha256 = binding.canonical_sha256
          AND event.canonical_sha256 = immutable.canonical_sha256
          AND sha256(event.canonical_record) = event.canonical_sha256
          AND event.tenant_id = artifact.tenant_id AND event.actor_kind = 1 AND event.actor_id = artifact.actor_id
          AND event.subject_type = 'audit_investigation' AND event.subject_id = artifact.investigation_id
          AND event.action = 'identity.audit.export' AND event.outcome = 1
          AND event.canonical_record = audit.canonical_record(convert_from(event.canonical_record,'UTF8')::jsonb)
          AND convert_from(event.canonical_record,'UTF8')::jsonb ->> 'id' = artifact.audit_record_id
          AND convert_from(event.canonical_record,'UTF8')::jsonb #>> '{context,tenant_id}' = artifact.tenant_id
          AND convert_from(event.canonical_record,'UTF8')::jsonb #>> '{actor,kind}' = '1'
          AND convert_from(event.canonical_record,'UTF8')::jsonb #>> '{actor,id}' = artifact.actor_id
          AND convert_from(event.canonical_record,'UTF8')::jsonb #>> '{subject,type}' = 'audit_investigation'
          AND convert_from(event.canonical_record,'UTF8')::jsonb #>> '{subject,id}' = artifact.investigation_id
          AND convert_from(event.canonical_record,'UTF8')::jsonb ->> 'action' = 'identity.audit.export'
          AND convert_from(event.canonical_record,'UTF8')::jsonb ->> 'outcome' = '1'
          AND convert_from(event.canonical_record,'UTF8')::jsonb #>> '{attributes,retention.class}' = 'protected'
          AND convert_from(event.canonical_record,'UTF8')::jsonb #>> '{attributes,command.id}' =
              rtrim(translate(encode(artifact.command_id,'base64'),'+/','-_'),'=')
          AND convert_from(event.canonical_record,'UTF8')::jsonb #>> '{attributes,query_projection_digest}' =
              encode(sha256(convert_to('identity.audit.export/evidence/v1','UTF8') || decode('00','hex')
                  || artifact.query_digest || artifact.request_digest),'hex')
          AND (SELECT count(*) = artifact.chunk_count
              AND COALESCE(bool_and(chunk_index < artifact.chunk_count),true)
              FROM audit.audit_export_artifact_chunks AS chunk
              WHERE chunk.tenant_id = artifact.tenant_id AND chunk.command_id = artifact.command_id)
    )
$$;

CREATE FUNCTION audit.read_audit_export_artifact(
    supplied_tenant text, supplied_command bytea, supplied_actor text,
    supplied_investigation text, supplied_query bytea, supplied_request bytea,
    supplied_audit_id text
) RETURNS TABLE(sealed_manifest bytea,chunk_count integer)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
    SELECT artifact.sealed_manifest,artifact.chunk_count
    FROM audit.audit_export_artifacts AS artifact
    WHERE artifact.tenant_id = supplied_tenant AND artifact.command_id = supplied_command
      AND audit.audit_export_artifact_ready(supplied_tenant,supplied_command,supplied_actor,
          supplied_investigation,supplied_query,supplied_request,supplied_audit_id)
$$;

CREATE FUNCTION audit.read_audit_export_artifact_chunk(
    supplied_tenant text, supplied_command bytea, supplied_actor text,
    supplied_investigation text, supplied_query bytea, supplied_request bytea,
    supplied_audit_id text, supplied_index integer
) RETURNS TABLE(sealed bytea)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
    SELECT chunk.sealed FROM audit.audit_export_artifact_chunks AS chunk
    WHERE chunk.tenant_id = supplied_tenant AND chunk.command_id = supplied_command
      AND chunk.chunk_index = supplied_index
      AND audit.audit_export_artifact_ready(supplied_tenant,supplied_command,supplied_actor,
          supplied_investigation,supplied_query,supplied_request,supplied_audit_id)
$$;

CREATE FUNCTION audit.prune_expired_audit_export_artifacts(supplied_limit integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
DECLARE
    candidate record;
    locked_tid tid;
    removed integer := 0;
    removed_row integer;
BEGIN
    IF supplied_limit IS NULL OR supplied_limit NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'invalid export artifact prune limit' USING ERRCODE = '22023';
    END IF;
    -- Bound candidate examination before skipping locks, as migration 11 does.
    FOR candidate IN
        SELECT ctid AS row_tid,tenant_id,command_id FROM audit.audit_export_artifacts
        WHERE expires_at <= statement_timestamp()
        ORDER BY expires_at,tenant_id,command_id LIMIT supplied_limit
    LOOP
        SELECT ctid INTO locked_tid FROM audit.audit_export_artifacts
        WHERE ctid = candidate.row_tid FOR UPDATE SKIP LOCKED;
        IF FOUND THEN
            DELETE FROM audit.audit_export_artifact_chunks
            WHERE tenant_id = candidate.tenant_id AND command_id = candidate.command_id;
            DELETE FROM audit.audit_export_artifacts WHERE ctid = locked_tid;
            GET DIAGNOSTICS removed_row = ROW_COUNT;
            removed := removed + removed_row;
        END IF;
    END LOOP;
    RETURN removed;
END;
$$;

REVOKE ALL ON FUNCTION audit.stage_audit_export_artifact(text,bytea,text,text,bytea,bytea,text,integer,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.stage_audit_export_artifact_chunk(text,bytea,text,text,bytea,bytea,text,integer,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.audit_export_artifact_ready(text,bytea,text,text,bytea,bytea,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.read_audit_export_artifact(text,bytea,text,text,bytea,bytea,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.read_audit_export_artifact_chunk(text,bytea,text,text,bytea,bytea,text,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.prune_expired_audit_export_artifacts(integer) FROM PUBLIC;

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'encrypted audit export custody requires roll-forward recovery because retained original export bindings must remain available'
        USING ERRCODE = '55000';
END $$;

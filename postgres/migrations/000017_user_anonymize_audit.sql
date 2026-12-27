-- +migrations Up
-- Expansion only: one new empty relation and its guard. It needs the identity
-- user anonymization schema installed on the same primary.
SET LOCAL lock_timeout = '5s';

-- The audit consumer's progress and sole acknowledgement per anonymization
-- cascade. retained_records counts pre-000016 records whose admin.reason is
-- still inside the digest-bound record; they leave only through retention.
CREATE TABLE audit.user_anonymize_audit (
    tenant_id text COLLATE "C" NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 64),
    subject_id text COLLATE "C" NOT NULL CHECK (subject_id ~ '^[!-~]{1,128}$'),
    cascade_id text COLLATE "C" NOT NULL,
    generation numeric(20,0) NOT NULL CHECK (generation >= 1 AND scale(generation) = 0),
    manifest_version text COLLATE "C" NOT NULL CHECK (manifest_version = 'identity-lifecycle-consumers-v1'),
    command_id text COLLATE "C" NOT NULL,
    privacy_epoch numeric(20,0) NOT NULL CHECK (privacy_epoch >= 1 AND scale(privacy_epoch) = 0),
    erased integer NOT NULL DEFAULT 0 CHECK (erased >= 0),
    retained_records integer CHECK (retained_records >= 0),
    state text COLLATE "C" NOT NULL CHECK (state IN ('pending', 'applied', 'not-applicable')),
    occurred_at timestamptz CHECK (isfinite(occurred_at)),
    key_version bigint CHECK (key_version BETWEEN 1 AND 4294967295),
    acknowledgement bytea CHECK (octet_length(acknowledgement) BETWEEN 1 AND 1024),
    PRIMARY KEY (tenant_id, cascade_id, generation),
    UNIQUE (tenant_id, subject_id, privacy_epoch),
    CHECK ((state = 'pending' AND occurred_at IS NULL AND key_version IS NULL AND acknowledgement IS NULL AND retained_records IS NULL) OR
           (state IN ('applied', 'not-applicable') AND occurred_at IS NOT NULL AND key_version IS NOT NULL AND acknowledgement IS NOT NULL AND retained_records IS NOT NULL)),
    CHECK (state <> 'not-applicable' OR (erased = 0 AND retained_records = 0))
);
CREATE FUNCTION audit.keep_user_anonymize_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $guard$
BEGIN
    IF TG_OP = 'DELETE' OR OLD.acknowledgement IS NOT NULL THEN
        RAISE EXCEPTION 'audit anonymization checkpoint is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.erased < OLD.erased OR
       (to_jsonb(NEW) - ARRAY['erased', 'retained_records', 'state', 'occurred_at', 'key_version', 'acknowledgement']) IS DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['erased', 'retained_records', 'state', 'occurred_at', 'key_version', 'acknowledgement']) THEN
        RAISE EXCEPTION 'audit anonymization binding is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$guard$;
CREATE TRIGGER user_anonymize_audit_guard BEFORE UPDATE OR DELETE ON audit.user_anonymize_audit
    FOR EACH ROW EXECUTE FUNCTION audit.keep_user_anonymize_audit();
-- Counts admin password set records about the given credentials whose
-- admin.reason is still a value inside the digest-bound record, so the
-- consumer never needs to read audit.records itself.
CREATE FUNCTION audit.count_retained_admin_reasons(supplied_tenant_id text, credential_ids text[])
RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, audit, pg_temp AS $count$
    SELECT count(*)::integer FROM audit.records r
     WHERE r.tenant_id = supplied_tenant_id AND r.action = 'identity.admin.user-password-set'
       AND r.subject_type = 'credential' AND r.subject_id = ANY(credential_ids)
       AND convert_from(r.canonical_record, 'UTF8')::jsonb -> 'attributes' ? 'admin.reason'
       AND convert_from(r.canonical_record, 'UTF8')::jsonb -> 'attributes' ->> 'admin.reason' <> 'free-text:v1';
$count$;

REVOKE ALL ON audit.user_anonymize_audit FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.keep_user_anonymize_audit() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.count_retained_admin_reasons(text, text[]) FROM PUBLIC;

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'audit anonymization progress requires roll-forward recovery'
        USING ERRCODE='55000';
END $$;

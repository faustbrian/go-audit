-- +migrations Up
-- Expansion only: one new empty relation, its functions and one deferred
-- constraint trigger on audit.records, added under a bounded lock. No rewrite
-- or scan of existing audit history.
SET LOCAL lock_timeout = '5s';

-- Free text an identity writer removed from a record. The record holds the
-- reference 'free-text:v1' for the attribute instead, so its canonical bytes
-- and digest never contain the text, and erasure leaves integrity intact.
-- Erasure clears the text but keeps the row; pruning the record removes it.
CREATE TABLE audit.record_free_text (
    record_id text COLLATE "C" NOT NULL REFERENCES audit.records (record_id) ON DELETE CASCADE,
    attribute_key text COLLATE "C" NOT NULL CHECK (attribute_key IN ('admin.reason')),
    tenant_id text COLLATE "C",
    subject_id text COLLATE "C" NOT NULL CHECK (subject_id ~ '^[!-~]{1,128}$'),
    free_text text CHECK (free_text IS NULL OR octet_length(free_text) BETWEEN 1 AND 4096),
    erased_at timestamptz CHECK (erased_at IS NULL OR isfinite(erased_at)),
    PRIMARY KEY (record_id, attribute_key),
    CHECK ((free_text IS NULL) = (erased_at IS NOT NULL))
);
CREATE INDEX record_free_text_subject ON audit.record_free_text (tenant_id, subject_id, record_id)
    WHERE free_text IS NOT NULL;

-- Rows are written only by append_record_free_text and changed only by
-- erase_record_free_text, which clears the text once. A delete is allowed only
-- as the cascade of pruning its record.
CREATE FUNCTION audit.guard_record_free_text() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $guard$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF pg_trigger_depth() > 1 THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'audit free text is removed only with its record' USING ERRCODE = '23514';
    END IF;
    IF OLD.free_text IS NULL OR NEW.free_text IS NOT NULL OR NEW.erased_at IS NULL
        OR (to_jsonb(NEW) - ARRAY['free_text', 'erased_at']) IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['free_text', 'erased_at']) THEN
        RAISE EXCEPTION 'audit free text is only erased' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$guard$;
CREATE TRIGGER guard_record_free_text BEFORE UPDATE OR DELETE ON audit.record_free_text
    FOR EACH ROW EXECUTE FUNCTION audit.guard_record_free_text();

-- Appends the text of one record whose canonical attribute holds the
-- reference. Each record and key takes one text, ever: a second append, or
-- one after erasure, violates the primary key. Only the Writer may call it,
-- and it is trusted for the subject binding: the identity kernel stages the
-- record and its text in one Work, and nothing here can check the subject.
CREATE FUNCTION audit.append_record_free_text(
    supplied_record_id text,
    supplied_key text,
    supplied_subject_id text,
    supplied_text text
) RETURNS smallint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $append$
DECLARE
    record_tenant text;
BEGIN
    SELECT tenant_id INTO record_tenant FROM audit.records
     WHERE record_id = supplied_record_id
       AND convert_from(canonical_record, 'UTF8')::jsonb -> 'attributes' ->> supplied_key = 'free-text:v1';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit free text needs its reference record' USING ERRCODE = '42501';
    END IF;
    INSERT INTO audit.record_free_text (record_id, attribute_key, tenant_id, subject_id, free_text)
    VALUES (supplied_record_id, supplied_key, record_tenant, supplied_subject_id, supplied_text);
    RETURN 1;
END;
$append$;

-- A text stays while its record is held, by its latest retention event or by
-- an active legal hold, exactly as prune_record decides.
CREATE FUNCTION audit.record_free_text_held(target_record_id text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, audit, pg_temp AS $held$
    SELECT COALESCE((SELECT event_kind FROM audit.retention_events
                      WHERE record_id = target_record_id ORDER BY accepted_order DESC LIMIT 1), 'release') = 'hold'
        OR EXISTS (SELECT 1 FROM audit.records r WHERE r.record_id = target_record_id
                     AND audit.record_legally_held(r.tenant_id, r.record_id, r.recorded_at, r.action, now()));
$held$;

-- Erases at most batch_limit (1..1000) texts about one subject in one tenant.
-- A candidate that looks unheld is locked with prune_record's per-record lock
-- in its own statement, and only a later statement decides whether it is
-- held, so a concurrent hold or retention event either commits first and
-- keeps the text or waits. Held candidates are skipped unlocked. It reports what it erased, how many held texts remain and whether
-- more unheld texts remain, by the same held predicate.
CREATE FUNCTION audit.erase_record_free_text(
    supplied_tenant_id text,
    supplied_subject_id text,
    batch_limit integer,
    OUT erased integer,
    OUT held integer,
    OUT remaining boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $erase$
DECLARE
    candidate record;
BEGIN
    IF batch_limit IS NULL OR batch_limit < 1 OR batch_limit > 1000 THEN
        RAISE EXCEPTION 'audit free text erasure batch out of range' USING ERRCODE = '22023';
    END IF;
    -- Share the tenant's hold lock with pruning, so no erasure commits around
    -- a hold created concurrently; hold writers take it exclusively.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'audit free text erasure requires READ COMMITTED' USING ERRCODE = '25001';
    END IF;
    PERFORM pg_advisory_xact_lock_shared(hashtextextended('audit.legal_hold_revisions:' || coalesce(supplied_tenant_id, ''), 0));
    erased := 0;
    FOR candidate IN
        SELECT f.record_id, f.attribute_key FROM audit.record_free_text f
         WHERE f.tenant_id IS NOT DISTINCT FROM supplied_tenant_id AND f.subject_id = supplied_subject_id
           AND f.free_text IS NOT NULL
         ORDER BY f.record_id, f.attribute_key
    LOOP
        EXIT WHEN erased >= batch_limit;
        -- Skip a held record without locking it, so a tenant-wide hold cannot
        -- make one call take a lock per held text; only records that look
        -- unheld are locked and checked again.
        CONTINUE WHEN audit.record_free_text_held(candidate.record_id);
        PERFORM pg_advisory_xact_lock(hashtextextended(candidate.record_id, 0));
        IF NOT audit.record_free_text_held(candidate.record_id) THEN
            UPDATE audit.record_free_text SET free_text = NULL, erased_at = now()
             WHERE record_id = candidate.record_id AND attribute_key = candidate.attribute_key AND free_text IS NOT NULL;
            IF FOUND THEN
                erased := erased + 1;
            END IF;
        END IF;
    END LOOP;
    SELECT count(*) FILTER (WHERE audit.record_free_text_held(f.record_id))::integer,
           coalesce(bool_or(NOT audit.record_free_text_held(f.record_id)), false)
      INTO held, remaining
      FROM audit.record_free_text f
     WHERE f.tenant_id IS NOT DISTINCT FROM supplied_tenant_id AND f.subject_id = supplied_subject_id
       AND f.free_text IS NOT NULL;
END;
$erase$;

-- A record that carries the reference must commit with its text row. The
-- check runs at commit, after the Writer's savepoint has written both, so a
-- record whose text was never appended cannot commit. The foreign key above
-- already refuses a text row without its record.
CREATE FUNCTION audit.require_record_free_text() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, audit, pg_temp AS $require$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM audit.records WHERE record_id = NEW.record_id) THEN
        RETURN NULL;
    END IF;
    IF convert_from(NEW.canonical_record, 'UTF8')::jsonb -> 'attributes' ->> 'admin.reason' = 'free-text:v1'
        AND NOT EXISTS (SELECT 1 FROM audit.record_free_text
                         WHERE record_id = NEW.record_id AND attribute_key = 'admin.reason') THEN
        RAISE EXCEPTION 'audit record references free text it does not have' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$require$;
CREATE CONSTRAINT TRIGGER require_record_free_text AFTER INSERT ON audit.records
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (position('free-text:v1' IN convert_from(NEW.canonical_record, 'UTF8')) > 0)
    EXECUTE FUNCTION audit.require_record_free_text();

REVOKE ALL ON audit.record_free_text FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.guard_record_free_text() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.require_record_free_text() FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.append_record_free_text(text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.erase_record_free_text(text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.record_free_text_held(text) FROM PUBLIC;

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'audit free text requires roll-forward recovery'
        USING ERRCODE='55000';
END $$;

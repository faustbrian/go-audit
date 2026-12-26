-- +migrations Up
SET LOCAL lock_timeout = '5s';
-- Independent audit-owned retained evidence for organization deletion; no
-- dependency on identity or organization schemas, so standalone installations
-- stay valid. One new empty table and its guard; nothing existing changes.
CREATE TABLE audit.organization_deletion_acknowledgements (
    tenant_id text COLLATE "C" NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 64),
    organization_id text COLLATE "C" NOT NULL CHECK (octet_length(organization_id) BETWEEN 1 AND 64),
    cascade_id bytea NOT NULL CHECK (octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
    generation numeric(20,0) NOT NULL CHECK (generation BETWEEN 1 AND 18446744073709551615),
    command_id bytea NOT NULL CHECK (octet_length(command_id)=16 AND command_id<>decode(repeat('00',16),'hex')),
    original_command_id bytea NOT NULL CHECK (octet_length(original_command_id)=16 AND original_command_id<>decode(repeat('00',16),'hex')),
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest)=32 AND binding_digest<>decode(repeat('00',32),'hex')),
    occurred_at timestamptz NOT NULL CHECK (isfinite(occurred_at)),
    key_version bigint NOT NULL CHECK (key_version BETWEEN 1 AND 4294967295),
    acknowledgement bytea NOT NULL CHECK (octet_length(acknowledgement) BETWEEN 1 AND 1024),
    CHECK (command_id <> original_command_id),
    PRIMARY KEY (tenant_id,cascade_id,generation)
);
REVOKE ALL ON audit.organization_deletion_acknowledgements FROM PUBLIC;
CREATE FUNCTION audit.keep_organization_deletion_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'organization deletion audit acknowledgement is immutable'
        USING ERRCODE='23514', CONSTRAINT='organization_deletion_acknowledgement_guard';
END;
$$;
REVOKE ALL ON FUNCTION audit.keep_organization_deletion_acknowledgement() FROM PUBLIC;
CREATE TRIGGER organization_deletion_acknowledgement_guard
    BEFORE UPDATE OR DELETE ON audit.organization_deletion_acknowledgements
    FOR EACH ROW EXECUTE FUNCTION audit.keep_organization_deletion_acknowledgement();
CREATE TRIGGER organization_deletion_acknowledgement_truncate_guard
    BEFORE TRUNCATE ON audit.organization_deletion_acknowledgements
    FOR EACH STATEMENT EXECUTE FUNCTION audit.keep_organization_deletion_acknowledgement();

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'organization deletion audit receipts require roll-forward recovery'
        USING ERRCODE='55000';
END $$;

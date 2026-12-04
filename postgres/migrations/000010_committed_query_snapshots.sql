-- +migrations Up
SET LOCAL lock_timeout = '5s';

-- Separate metadata-only changes avoid rewriting immutable history with a
-- volatile default. The DDL lock waits for older writers; their committed
-- legacy rows therefore need no transaction-visibility filter or backfill.
ALTER TABLE audit.records ADD COLUMN accepted_xid xid8;
ALTER TABLE audit.records ALTER COLUMN accepted_xid SET DEFAULT pg_current_xact_id();

-- These short-lived leases retain visibility, not record contents or an open
-- transaction. Slots enforce the global bound even with a stale MVCC snapshot.
CREATE TABLE audit.committed_query_snapshots (
    snapshot_id uuid PRIMARY KEY
        CHECK (snapshot_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    slot integer NOT NULL UNIQUE CHECK (slot BETWEEN 1 AND 1024),
    binding bytea NOT NULL CHECK (octet_length(binding) = 32),
    visibility pg_snapshot NOT NULL
        CHECK (octet_length(visibility::text) <= 65536),
    watermark bigint NOT NULL CHECK (watermark > 0),
    primary_epoch timestamptz NOT NULL CHECK (isfinite(primary_epoch)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at))
);

CREATE INDEX committed_query_snapshots_expiration
    ON audit.committed_query_snapshots (expires_at, snapshot_id);

REVOKE ALL ON audit.committed_query_snapshots FROM PUBLIC;

CREATE FUNCTION audit.save_committed_query_snapshot(
    supplied_id uuid,
    supplied_binding bytea,
    supplied_visibility pg_snapshot,
    supplied_watermark bigint,
    supplied_epoch timestamptz
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
DECLARE
    saved_id uuid;
    opened_at timestamptz;
BEGIN
    IF supplied_id IS NULL
       OR supplied_id = '00000000-0000-0000-0000-000000000000'::uuid
       OR supplied_binding IS NULL
       OR octet_length(supplied_binding) <> 32
       OR supplied_visibility IS NULL
       OR octet_length(supplied_visibility::text) > 65536
       OR supplied_watermark IS NULL
       OR supplied_watermark <= 0
       OR supplied_epoch IS NULL
       OR supplied_epoch <> pg_postmaster_start_time() THEN
        RETURN false;
    END IF;

    IF pg_snapshot_xmin(supplied_visibility) > pg_snapshot_xmax(supplied_visibility)
       OR pg_snapshot_xmax(supplied_visibility) > pg_snapshot_xmax(pg_current_snapshot()) THEN
        RETURN false;
    END IF;

    -- The two-integer advisory namespace is separate from append_record's
    -- bigint record locks. Contention rejects a lease without delaying writes.
    IF NOT pg_try_advisory_xact_lock(1635083369, 1903522425) THEN
        RETURN false;
    END IF;

    opened_at := clock_timestamp();
    DELETE FROM audit.committed_query_snapshots AS expired
    WHERE expired.snapshot_id IN (
        SELECT candidate.snapshot_id
        FROM audit.committed_query_snapshots AS candidate
        WHERE candidate.expires_at <= opened_at
        ORDER BY candidate.expires_at, candidate.snapshot_id
        LIMIT 128
    );

    INSERT INTO audit.committed_query_snapshots (
        snapshot_id, slot, binding, visibility, watermark, primary_epoch, expires_at
    )
    SELECT supplied_id, candidate.slot, supplied_binding, supplied_visibility,
           supplied_watermark, supplied_epoch, opened_at + interval '5 minutes'
    FROM generate_series(1, 1024) AS candidate(slot)
    WHERE NOT EXISTS (
        SELECT 1
        FROM audit.committed_query_snapshots AS retained
        WHERE retained.slot = candidate.slot
    )
    ORDER BY candidate.slot
    LIMIT 1
    ON CONFLICT DO NOTHING
    RETURNING snapshot_id INTO saved_id;

    RETURN saved_id IS NOT NULL;
END;
$$;

CREATE FUNCTION audit.read_committed_query_snapshot(
    supplied_id uuid,
    supplied_binding bytea
) RETURNS TABLE (visibility text, watermark bigint)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, audit, pg_temp
AS $$
    SELECT retained.visibility::text, retained.watermark
    FROM audit.committed_query_snapshots AS retained
    WHERE retained.snapshot_id = supplied_id
      AND retained.binding = supplied_binding
      AND octet_length(supplied_binding) = 32
      AND retained.primary_epoch = pg_postmaster_start_time()
      AND retained.expires_at > clock_timestamp();
$$;

REVOKE ALL ON FUNCTION audit.save_committed_query_snapshot(
    uuid, bytea, pg_snapshot, bigint, timestamptz
) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.read_committed_query_snapshot(uuid, bytea) FROM PUBLIC;

-- +migrations Down
DO $$ BEGIN
    RAISE EXCEPTION 'committed audit query snapshots require roll-forward recovery because transaction visibility must remain available for accepted records'
        USING ERRCODE = '55000';
END $$;

package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/jackc/pgx/v5"
)

// RetentionPolicyRevision is an immutable accepted policy revision. A future
// EffectiveBoundary does not mean that this revision is active. Latest returns
// accepted management state; Load alone selects current eligibility authority
// using the primary clock. Version 1 projects the original bootstrap metadata.
type RetentionPolicyRevision struct {
	// Version is the immutable accepted revision number.
	Version uint64
	// Standard is the accepted duration for standard records.
	Standard time.Duration
	// Protected is the accepted duration for protected records.
	Protected time.Duration
	// EffectiveBoundary is the first instant the revision may be active.
	EffectiveBoundary time.Time
	// AcceptedAt is the primary time captured when the revision was accepted.
	AcceptedAt time.Time
}

const latestPolicyRevisionSQL = `SELECT COALESCE(revision.version, bootstrap.version)::text,
 COALESCE(revision.standard_nanoseconds, bootstrap.standard_nanoseconds),
 COALESCE(revision.protected_nanoseconds, bootstrap.protected_nanoseconds),
 COALESCE(revision.effective_at, bootstrap.initialized_at),
 COALESCE(revision.accepted_at, bootstrap.initialized_at)
 FROM audit.retention_policy AS bootstrap
 LEFT JOIN LATERAL (SELECT version,standard_nanoseconds,protected_nanoseconds,effective_at,accepted_at
 FROM audit.retention_policy_revisions ORDER BY version DESC LIMIT 1) AS revision ON true
 WHERE bootstrap.singleton`

const insertPolicyRevisionSQL = `WITH latest AS (
 SELECT version,effective_at FROM audit.retention_policy_revisions ORDER BY version DESC LIMIT 1
)
 INSERT INTO audit.retention_policy_revisions
 (version,standard_nanoseconds,protected_nanoseconds,effective_at,accepted_at,tenant_id,command_id,audit_event_index,reason)
 SELECT $1::numeric+1,$2::bigint,$3::bigint,$4::timestamptz,$5::timestamptz,$6::text,$7::bytea,$8::integer,$9::text
 FROM audit.retention_policy AS bootstrap LEFT JOIN latest ON true
 WHERE bootstrap.singleton AND COALESCE(latest.version,bootstrap.version)=$1::numeric
 AND (latest.version IS NULL OR latest.effective_at<=$4::timestamptz)
 ON CONFLICT (version) DO NOTHING`

// Latest reads the latest accepted revision for optimistic concurrency. Unlike
// Load it may return a not-yet-active future revision; it must not be used to
// evaluate retention eligibility. Missing bootstrap fails closed. No clock,
// defaults, cache, revision or activation state is supplied by the caller.
func (store *RetentionPolicyStore) Latest(ctx context.Context) (RetentionPolicyRevision, error) {
	if store == nil || store.pool == nil || ctx == nil {
		return RetentionPolicyRevision{}, audit.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return RetentionPolicyRevision{}, err
	}
	var revision RetentionPolicyRevision
	var version string
	var standard, protected int64
	err := store.pool.QueryRow(ctx, latestPolicyRevisionSQL).Scan(&version, &standard, &protected, &revision.EffectiveBoundary, &revision.AcceptedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RetentionPolicyRevision{}, ErrRetentionPolicyNotInitialized
	}
	if err != nil {
		return RetentionPolicyRevision{}, &databaseError{operation: "load latest retention policy revision", cause: err}
	}
	revision.Version, err = strconv.ParseUint(version, 10, 64)
	revision.Standard, revision.Protected = time.Duration(standard), time.Duration(protected)
	revision.EffectiveBoundary, revision.AcceptedAt = revision.EffectiveBoundary.UTC(), revision.AcceptedAt.UTC()
	validDurations := validRetentionPolicyDefaults(RetentionPolicyDefaults{Standard: revision.Standard, Protected: revision.Protected})
	if err != nil || revision.Version == 0 || !validDurations || !policyUpdateTime(revision.EffectiveBoundary) || !policyUpdateTime(revision.AcceptedAt) {
		return RetentionPolicyRevision{}, audit.ErrIntegrityInvalid
	}
	return revision, nil
}

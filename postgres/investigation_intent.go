package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/faustbrian/go-audit"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrInvestigationIntentNotFound uniformly reports absent, expired, unlinked,
	// or differently scoped custody. It does not disclose which condition failed.
	ErrInvestigationIntentNotFound = errors.New("audit/postgres: investigation intent not found")
	// ErrInvestigationIntentConflict rejects a changed original association or a
	// retrofitted association to an independently committed audit record.
	ErrInvestigationIntentConflict = errors.New("audit/postgres: investigation intent conflict")
)

// InvestigationIntent binds an opaque sealed query descriptor to its original
// protected access audit. Strings are case-sensitive visible ASCII identifiers
// of 1..128 bytes; QueryDigest must be nonzero. The caller owns authorization,
// authenticated encryption, and the supplied byte slice, which must not change
// during a call. No raw query predicates are accepted by this custody API.
type InvestigationIntent struct {
	// TenantID is the exact tenant of the access record and investigation.
	TenantID string
	// InvestigationID identifies the investigation within TenantID.
	InvestigationID string
	// ActorID is the original human investigator, not a later export actor.
	ActorID string
	// AuditRecordID identifies the original successful search or list audit and
	// must equal InvestigationID. Its immutable audit identity prevents reuse
	// of a pruned investigation handle with a newly minted access record.
	AuditRecordID string
	// QueryDigest binds the exact immutable query encrypted in Sealed.
	QueryDigest [32]byte
	// Sealed contains 1..1 MiB opaque ciphertext, never plaintext predicates.
	Sealed []byte
}

const commitInvestigationIntentSQL = `SELECT audit.commit_investigation_intent(
    $1::text, $2::text, $3::text, $4::text, $5::bytea, $6::bytea, $7::bytea)`

const readInvestigationIntentSQL = `SELECT audit_record_id, sealed
FROM audit.read_investigation_intent($1::text, $2::text, $3::text, $4::bytea)`

// CommitInvestigationIntent atomically appends the original redacted,
// successful, protected identity.audit.search/list record and its sealed
// descriptor in one native transaction. The tenant, human actor and
// audit_investigation subject must match intent exactly. Expiry is fixed by the
// database clock at the first commit attempt to 24 hours; identical retries
// preserve it. Only an exact replay of both original audit bytes and original
// descriptor succeeds as AppendDuplicate. An audit-only record cannot acquire
// custody later, including after expiry or pruning. All pre-commit failures are
// AppendRejected; a commit error is AppendUnknown and requires identical retry.
// Calls start no background work and retain no caller-owned data.
func (store *Store) CommitInvestigationIntent(ctx context.Context, record audit.Record, intent InvestigationIntent) (audit.AppendResult, error) {
	reject := func(err error) (audit.AppendResult, error) {
		return audit.AppendResult{}, audit.NewAppendError(audit.AppendRejected, err)
	}
	if store == nil || store.pool == nil || ctx == nil {
		return reject(audit.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return reject(err)
	}
	if !validInvestigationIntent(intent) || !investigationRecordMatches(record, intent) {
		return reject(audit.ErrInvalidArgument)
	}
	prepared, err := store.prepare([]audit.Record{record})
	if err != nil {
		return reject(err)
	}
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return reject(&databaseError{operation: "begin investigation intent", cause: err})
	}
	defer func() { _ = rollback(ctx, tx) }()
	status, err := insert(ctx, tx, prepared[0])
	if err != nil {
		return reject(err)
	}
	var matched bool
	err = tx.QueryRow(ctx, commitInvestigationIntentSQL, intent.TenantID,
		intent.InvestigationID, intent.ActorID, intent.AuditRecordID,
		intent.QueryDigest[:], prepared[0].digest, intent.Sealed).Scan(&matched)
	if err != nil {
		return reject(&databaseError{operation: "stage investigation intent", cause: err})
	}
	if !matched {
		return reject(ErrInvestigationIntentConflict)
	}
	if err := tx.Commit(ctx); err != nil {
		return audit.AppendResult{}, audit.NewAppendError(audit.AppendUnknown, &databaseError{operation: "commit investigation intent", cause: err})
	}
	return audit.AppendResult{RecordID: intent.AuditRecordID, Status: status}, nil
}

// ReadInvestigationIntent returns caller-owned ciphertext only for an exact
// tenant, investigation, original actor and nonzero query digest. The linked
// original protected audit must still exist and pass digest/scope checks.
// Mismatch, expiry and absence uniformly return ErrInvestigationIntentNotFound;
// malformed scope is treated as absence. Database failures retain safe error
// and cancellation classifications. Authorization and decryption remain with
// the caller; possession of these identifiers is not authority.
func (store *Store) ReadInvestigationIntent(ctx context.Context, tenant, investigation, actor string, queryDigest [32]byte) (InvestigationIntent, error) {
	if store == nil || store.pool == nil || ctx == nil {
		return InvestigationIntent{}, audit.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return InvestigationIntent{}, err
	}
	if !validInvestigationScope(tenant) || !validInvestigationScope(investigation) || !validInvestigationScope(actor) || queryDigest == [32]byte{} {
		return InvestigationIntent{}, ErrInvestigationIntentNotFound
	}
	intent := InvestigationIntent{TenantID: tenant, InvestigationID: investigation, ActorID: actor, QueryDigest: queryDigest}
	err := store.pool.QueryRow(ctx, readInvestigationIntentSQL, tenant, investigation, actor, queryDigest[:]).Scan(&intent.AuditRecordID, &intent.Sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return InvestigationIntent{}, ErrInvestigationIntentNotFound
	}
	if err != nil {
		return InvestigationIntent{}, &databaseError{operation: "read investigation intent", cause: err}
	}
	return intent, nil
}

// PruneExpiredInvestigationIntents removes at most limit expired descriptors
// with an indexed, skip-locked batch. Limit must be 1..128. It never removes
// audit records or starts a scheduler; the caller owns scheduling and uses a
// separately provisioned retention credential.
func (store *Store) PruneExpiredInvestigationIntents(ctx context.Context, limit uint32) (uint32, error) {
	if store == nil || store.pool == nil || ctx == nil || limit == 0 || limit > 128 {
		return 0, audit.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var count uint32
	err := store.pool.QueryRow(ctx, "SELECT audit.prune_expired_investigation_intents($1::integer)", int32(limit)).Scan(&count)
	if err != nil {
		return 0, &databaseError{operation: "prune investigation intents", cause: err}
	}
	return count, nil
}

// InvestigationIntentPrivilegeSQL returns optional least-privilege grants,
// after migration 11 and PrivilegeSQL: only Writer may commit custody, Reader
// may perform an exact lookup, and Retention may prune bounded expired batches.
// It grants no raw table access, role membership, or default rights. Apply with
// the migration owner after auditing the deployment-owned roles.
func InvestigationIntentPrivilegeSQL(roles RoleNames) (string, error) {
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention); err != nil {
		return "", err
	}
	return fmt.Sprintf(`GRANT EXECUTE ON FUNCTION audit.commit_investigation_intent(text,text,text,text,bytea,bytea,bytea) TO %s;
GRANT EXECUTE ON FUNCTION audit.read_investigation_intent(text,text,text,bytea) TO %s;
GRANT EXECUTE ON FUNCTION audit.prune_expired_investigation_intents(integer) TO %s;
`, pgx.Identifier{roles.Writer}.Sanitize(), pgx.Identifier{roles.Reader}.Sanitize(), pgx.Identifier{roles.Retention}.Sanitize()), nil
}

func validInvestigationIntent(intent InvestigationIntent) bool {
	return validInvestigationScope(intent.TenantID) && validInvestigationScope(intent.InvestigationID) &&
		validInvestigationScope(intent.ActorID) && validInvestigationScope(intent.AuditRecordID) &&
		intent.AuditRecordID == intent.InvestigationID && intent.QueryDigest != [32]byte{} &&
		len(intent.Sealed) > 0 && len(intent.Sealed) <= 1<<20
}

func validInvestigationScope(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i := range len(value) {
		if value[i] < '!' || value[i] > '~' {
			return false
		}
	}
	return true
}

func investigationRecordMatches(record audit.Record, intent InvestigationIntent) bool {
	return record.ID() == intent.AuditRecordID && record.Context().TenantID() == intent.TenantID &&
		record.Actor().Kind() == audit.ActorHuman && record.Actor().ID() == intent.ActorID &&
		record.Subject().Type() == "audit_investigation" && record.Subject().ID() == intent.InvestigationID &&
		(record.Action() == "identity.audit.search" || record.Action() == "identity.audit.list") &&
		record.Outcome() == audit.OutcomeSucceeded && record.Attributes()["retention.class"] == "protected"
}

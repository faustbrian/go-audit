package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrRetentionDeletionUnconfirmed refuses a deletion batch for a plan with
	// no confirmation, or one whose confirmation has expired.
	ErrRetentionDeletionUnconfirmed = errors.New("audit/postgres: retention deletion plan is not confirmed")
	// ErrRetentionDeletionConflict refuses a confirmation of an already
	// confirmed plan, or a deletion batch after the retention policy or a
	// legal hold in the plan's scope changed since planning.
	ErrRetentionDeletionConflict = errors.New("audit/postgres: retention deletion plan conflicts with current state")
)

const (
	retentionDeletionSubject       = "audit_retention_deletion"
	retentionDeletionConfirmAction = "identity.audit_retention.confirm_deletion"
	retentionDeletionDeleteAction  = "identity.audit_retention.delete_records"
	retentionDeletionMaxBatch      = 100
	retentionDeletionMaxLifetime   = 7 * 24 * time.Hour
)

// RetentionDeletionPlan is an immutable, offline deletion plan: the bounded
// candidates of one retention request, the active policy version and the
// legal-hold checkpoint they were planned under, and a digest that binds all
// of it. Callers keep the plan between confirmation and deletion; every later
// step recomputes the digest, so an altered plan is refused.
type RetentionDeletionPlan struct {
	// Planner is the principal that produced the plan.
	Planner string
	// Request is the bounded tenant, cutoff and limit that was planned.
	Request audit.RetentionRequest
	// PolicyVersion is the active retention policy version at planning time.
	PolicyVersion uint64
	// HoldCheckpoint is the newest legal-hold revision order in the plan's
	// tenant scope at planning time.
	HoldCheckpoint int64
	// PlannedAt is the database time of planning.
	PlannedAt time.Time
	// Candidates are the planned records, sorted by record ID.
	Candidates audit.RetentionPlan
	// Digest binds every field above.
	Digest [32]byte
}

// RetentionDeletionBatch reports one executed batch. From and To are the
// candidate index range it covered; Complete is true once every candidate has
// been processed. A repeat after completion reports Complete with no work.
type RetentionDeletionBatch struct {
	From, To               int
	Deleted, Held, Changed int
	Complete               bool
}

func retentionDeletionPrincipal(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, ch := range []byte(id) {
		if ch < '!' || ch > '~' {
			return false
		}
	}
	return true
}

func (p RetentionDeletionPlan) digest() [32]byte {
	h := sha256.New()
	field := func(b []byte) {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(b))) // #nosec G115 -- every field is bounded far below 4 GiB.
		_, _ = h.Write(size[:])
		_, _ = h.Write(b)
	}
	number := func(n uint64) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], n)
		field(b[:])
	}
	field([]byte("identity.audit_retention.deletion_plan.v1"))
	field([]byte(p.Planner))
	tenant := p.Request.Tenant()
	number(uint64(tenant.Mode()))
	id, _ := tenant.TenantID()
	field([]byte(id))
	number(uint64(p.Request.Before().UnixMicro())) // #nosec G115 -- a digest input: the two's-complement bits still bind the exact value.
	number(uint64(p.Request.Limit()))
	number(p.PolicyVersion)
	number(uint64(p.HoldCheckpoint))        // #nosec G115 -- the checkpoint is a non-negative revision order.
	number(uint64(p.PlannedAt.UnixMicro())) // #nosec G115 -- a digest input: the two's-complement bits still bind the exact value.
	candidates := p.Candidates.Candidates()
	number(uint64(len(candidates)))
	for _, c := range candidates {
		field([]byte(c.Record().ID()))
		field(c.Digest())
	}
	return [32]byte(h.Sum(nil))
}

func (p RetentionDeletionPlan) valid() bool {
	n := len(p.Candidates.Candidates())
	return retentionDeletionPrincipal(p.Planner) && p.Request.Valid() && p.PolicyVersion > 0 && p.HoldCheckpoint >= 0 &&
		!p.PlannedAt.IsZero() && n > 0 && n <= int(audit.MaxQueryRecords) && p.digest() == p.Digest
}

// retentionHoldCheckpointSQL is the newest legal-hold revision order that can
// affect the tenant scope: one tenant's holds, or every hold for a scope that
// spans tenants.
const retentionHoldCheckpointSQL = `SELECT COALESCE(max(accepted_order), 0) FROM audit.legal_hold_revisions
 WHERE $1::text IS NULL OR tenant_id = $1::text`

func retentionHoldCheckpoint(ctx context.Context, tx pgx.Tx, request audit.RetentionRequest) (int64, error) {
	var tenant any
	if id, exact := request.Tenant().TenantID(); exact {
		tenant = id
	}
	var checkpoint int64
	if err := tx.QueryRow(ctx, retentionHoldCheckpointSQL, tenant).Scan(&checkpoint); err != nil {
		return 0, &databaseError{operation: "read legal hold checkpoint", cause: err}
	}
	return checkpoint, nil
}

// PlanDeletion plans one bounded offline deletion under a single repeatable
// snapshot: the candidates PlanRetention would return, the active policy
// version and the legal-hold checkpoint of the request's tenant scope. It
// deletes nothing and writes nothing.
func (admin *RetentionAdmin) PlanDeletion(ctx context.Context, planner string, request audit.RetentionRequest) (RetentionDeletionPlan, error) {
	if admin == nil || admin.pool == nil || ctx == nil || !retentionDeletionPrincipal(planner) || !request.Valid() {
		return RetentionDeletionPlan{}, audit.ErrInvalidArgument
	}
	tx, err := admin.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return RetentionDeletionPlan{}, &databaseError{operation: "begin retention deletion plan", cause: err}
	}
	defer func() { _ = rollback(ctx, tx) }()
	policy, err := readRetentionPolicy(ctx, tx)
	if err != nil {
		return RetentionDeletionPlan{}, err
	}
	checkpoint, err := retentionHoldCheckpoint(ctx, tx, request)
	if err != nil {
		return RetentionDeletionPlan{}, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return RetentionDeletionPlan{}, &databaseError{operation: "read planning time", cause: err}
	}
	candidates, err := planRetention(ctx, tx, admin.limits, request)
	if err != nil {
		return RetentionDeletionPlan{}, err
	}
	plan := RetentionDeletionPlan{Planner: planner, Request: request, PolicyVersion: policy.Version, HoldCheckpoint: checkpoint,
		PlannedAt: now.UTC().Truncate(time.Microsecond), Candidates: candidates}
	plan.Digest = plan.digest()
	return plan, nil
}

// ConfirmDeletion records the single confirmation of one plan by a principal
// other than its planner, valid until expiresAt (at most seven days ahead),
// together with a protected confirm_deletion audit record in the same
// transaction. A second confirmation of the same plan returns
// ErrRetentionDeletionConflict. Confirming deletes nothing.
func (admin *RetentionAdmin) ConfirmDeletion(ctx context.Context, plan RetentionDeletionPlan, confirmer, reason string, expiresAt time.Time) error {
	if admin == nil || admin.store == nil || ctx == nil || !plan.valid() || !retentionDeletionPrincipal(confirmer) || confirmer == plan.Planner || !policyUpdateReason(reason) {
		return audit.ErrInvalidArgument
	}
	tx, err := admin.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return &databaseError{operation: "begin retention deletion confirmation", cause: err}
	}
	defer func() { _ = rollback(ctx, tx) }()
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return &databaseError{operation: "read confirmation time", cause: err}
	}
	if !expiresAt.After(now) || expiresAt.Sub(now) > retentionDeletionMaxLifetime || !policyUpdateTime(expiresAt.UTC()) {
		return audit.ErrInvalidArgument
	}
	tag, err := tx.Exec(ctx, `INSERT INTO audit.retention_deletion_confirmations
 (plan_digest, planner, confirmer, reason, candidate_count, policy_version, hold_checkpoint, confirmed_at, expires_at)
 VALUES ($1, $2, $3, $4, $5, $6::numeric, $7, $8, $9) ON CONFLICT (plan_digest) DO NOTHING`,
		plan.Digest[:], plan.Planner, confirmer, reason, len(plan.Candidates.Candidates()), strconv.FormatUint(plan.PolicyVersion, 10), plan.HoldCheckpoint, now, expiresAt.UTC())
	if err != nil {
		return &databaseError{operation: "insert retention deletion confirmation", cause: err}
	}
	if tag.RowsAffected() != 1 {
		return ErrRetentionDeletionConflict
	}
	if _, err := admin.appendDeletionAudit(ctx, tx, plan, retentionDeletionConfirmAction, confirmer, reason); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return audit.NewAppendError(audit.AppendUnknown, &databaseError{operation: "commit retention deletion confirmation", cause: err})
	}
	return nil
}

// DeleteRecords executes the next batch of at most limit (1..100) candidates
// of a confirmed, unexpired plan in one READ COMMITTED transaction. It locks
// the plan, refuses with ErrRetentionDeletionConflict if the active
// policy version or the legal-hold checkpoint of the plan's scope moved since
// planning, prunes the batch through audit.prune_record (which still skips
// held or changed records), and writes a protected receipt recording the
// policy version and hold checkpoint it saw, with a delete_records audit
// record. Batches are contiguous; a repeat after completion does nothing.
func (admin *RetentionAdmin) DeleteRecords(ctx context.Context, plan RetentionDeletionPlan, executor string, limit int) (RetentionDeletionBatch, error) {
	var zero RetentionDeletionBatch
	if admin == nil || admin.store == nil || ctx == nil || !plan.valid() || !retentionDeletionPrincipal(executor) || limit < 1 || limit > retentionDeletionMaxBatch {
		return zero, audit.ErrInvalidArgument
	}
	tx, err := admin.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, &databaseError{operation: "begin retention deletion", cause: err}
	}
	defer func() { _ = rollback(ctx, tx) }()
	// One batch of a plan runs at a time. A transaction lock keyed by the
	// digest serializes them without an UPDATE grant on the append-only
	// confirmation; the receipts' unique batch bounds back it up.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('audit.retention_deletion:' || encode($1::bytea, 'hex'), 0))`, plan.Digest[:]); err != nil {
		return zero, &databaseError{operation: "lock retention deletion plan", cause: err}
	}
	var expires, now time.Time
	err = tx.QueryRow(ctx, `SELECT expires_at, now() FROM audit.retention_deletion_confirmations WHERE plan_digest = $1`, plan.Digest[:]).Scan(&expires, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrRetentionDeletionUnconfirmed
	}
	if err != nil {
		return zero, &databaseError{operation: "lock retention deletion confirmation", cause: err}
	}
	var from int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(batch_end), 0) FROM audit.retention_deletion_receipts WHERE plan_digest = $1`, plan.Digest[:]).Scan(&from); err != nil {
		return zero, &databaseError{operation: "read retention deletion progress", cause: err}
	}
	candidates := plan.Candidates.Candidates()
	if from >= len(candidates) {
		return RetentionDeletionBatch{From: from, To: from, Complete: true}, nil
	}
	if !now.Before(expires) {
		return zero, ErrRetentionDeletionUnconfirmed
	}
	if id, exact := plan.Request.Tenant().TenantID(); exact {
		// Hold the tenant's legal-hold lock across the checkpoint read and
		// the prunes, so no hold in this tenant commits between them.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('audit.legal_hold_revisions:' || $1::text, 0))`, id); err != nil {
			return zero, &databaseError{operation: "lock tenant legal holds", cause: err}
		}
	}
	policy, err := readRetentionPolicy(ctx, tx)
	if err != nil {
		return zero, err
	}
	checkpoint, err := retentionHoldCheckpoint(ctx, tx, plan.Request)
	if err != nil {
		return zero, err
	}
	if policy.Version != plan.PolicyVersion || checkpoint != plan.HoldCheckpoint {
		return zero, ErrRetentionDeletionConflict
	}
	to := min(from+limit, len(candidates))
	batch := RetentionDeletionBatch{From: from, To: to, Complete: to == len(candidates)}
	for _, candidate := range candidates[from:to] {
		var deleted bool
		if err := tx.QueryRow(ctx, `SELECT audit.prune_record($1, $2)`, candidate.Record().ID(), candidate.Digest()).Scan(&deleted); err != nil {
			return zero, &databaseError{operation: "prune record", cause: err}
		}
		if deleted {
			batch.Deleted++
			continue
		}
		var held bool
		err := tx.QueryRow(ctx, `SELECT audit.record_legally_held(tenant_id, record_id, recorded_at, action, now()) OR COALESCE((
 SELECT event_kind FROM audit.retention_events WHERE record_id = candidate.record_id ORDER BY accepted_order DESC LIMIT 1), 'release') = 'hold'
 FROM audit.records AS candidate WHERE candidate.record_id = $1`, candidate.Record().ID()).Scan(&held)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			batch.Changed++
		case err != nil:
			return zero, &databaseError{operation: "reconcile retention deletion", cause: err}
		case held:
			batch.Held++
		default:
			batch.Changed++
		}
	}
	auditID, err := admin.appendDeletionAudit(ctx, tx, plan, retentionDeletionDeleteAction, executor, "completed")
	if err != nil {
		return zero, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit.retention_deletion_receipts
 (plan_digest, batch_start, batch_end, executor, deleted, held, changed, policy_version, hold_checkpoint, evaluated_at, audit_record_id)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8::numeric, $9, $10, $11)`,
		plan.Digest[:], from, to, executor, batch.Deleted, batch.Held, batch.Changed, strconv.FormatUint(policy.Version, 10), checkpoint, now, auditID); err != nil {
		return zero, &databaseError{operation: "insert retention deletion receipt", cause: err}
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, audit.NewAppendError(audit.AppendUnknown, &databaseError{operation: "commit retention deletion", cause: err})
	}
	return batch, nil
}

// appendDeletionAudit stages one protected audit record for a confirmation or
// deletion batch inside the caller's transaction.
func (admin *RetentionAdmin) appendDeletionAudit(ctx context.Context, tx pgx.Tx, plan RetentionDeletionPlan, action, actor, reason string) (string, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{Limits: admin.limits})
	if err != nil {
		return "", err
	}
	tenant, _ := plan.Request.Tenant().TenantID()
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: time.Now().UTC(), Action: action, Outcome: audit.OutcomeSucceeded, ReasonCode: reason,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: actor}, Subject: audit.SubjectInput{Type: retentionDeletionSubject, ID: hex.EncodeToString(plan.Digest[:])},
		Context: audit.ContextInput{TenantID: tenant}, Changes: audit.ChangeSetInput{Redacted: true},
	})
	if err != nil {
		return "", err
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{})
	if err != nil {
		return "", err
	}
	if record, err = redactor.Redact(ctx, record); err != nil {
		return "", err
	}
	prepared, err := admin.store.prepare([]audit.Record{record})
	if err != nil {
		return "", err
	}
	if _, err := insert(ctx, tx, prepared[0]); err != nil {
		return "", err
	}
	return record.ID(), nil
}

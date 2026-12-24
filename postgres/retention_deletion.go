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
	// legal hold in the plan's tenant changed since planning.
	ErrRetentionDeletionConflict = errors.New("audit/postgres: retention deletion plan conflicts with current state")
)

const (
	retentionDeletionSubject       = "audit_retention_deletion"
	retentionDeletionConfirmAction = "identity.audit_retention.confirm_deletion"
	retentionDeletionDeleteAction  = "identity.audit_retention.delete_records"
	retentionDeletionMaxBatch      = 100
	retentionDeletionMaxLifetime   = 7 * 24 * time.Hour
)

// RetentionDeletionPlan describes one stored offline deletion plan for an
// exact tenant: the bounded request, the active policy version and the
// legal-hold checkpoint it was planned under, and the digest that names it.
// The planned candidates are stored with it; confirmation and deletion read
// them only from storage and take the digest, never a caller's candidate
// list.
type RetentionDeletionPlan struct {
	// Planner is the principal that produced the plan.
	Planner string
	// Request is the bounded tenant, cutoff and limit that was planned.
	Request audit.RetentionRequest
	// PolicyVersion is the active retention policy version at planning time.
	PolicyVersion uint64
	// HoldCheckpoint is the newest legal-hold revision order in the tenant.
	HoldCheckpoint int64
	// PlannedAt is the database time of planning.
	PlannedAt time.Time
	// Candidates are the planned records, sorted by record ID.
	Candidates audit.RetentionPlan
	// Digest binds every field above and names the stored plan.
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
	id, _ := p.Request.Tenant().TenantID()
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

const retentionHoldCheckpointSQL = `SELECT COALESCE(max(accepted_order), 0) FROM audit.legal_hold_revisions WHERE tenant_id = $1`

func retentionHoldCheckpoint(ctx context.Context, tx pgx.Tx, tenant string) (int64, error) {
	var checkpoint int64
	if err := tx.QueryRow(ctx, retentionHoldCheckpointSQL, tenant).Scan(&checkpoint); err != nil {
		return 0, &databaseError{operation: "read legal hold checkpoint", cause: err}
	}
	return checkpoint, nil
}

// PlanDeletion plans one bounded offline deletion for an exact tenant under a
// single repeatable snapshot and stores the plan and its candidates. A
// record is a candidate only if it is unheld and was recorded before the
// earlier of the request's cutoff and the active policy's retention boundary
// for its class (now minus the standard or protected duration, on database
// time), so records still inside their retention period are never planned.
// It deletes nothing. A cutoff later than database time, or a scope other
// than one exact tenant, is refused. planner must identify the authenticated caller;
// this package does not authenticate it.
func (admin *RetentionAdmin) PlanDeletion(ctx context.Context, planner string, request audit.RetentionRequest) (RetentionDeletionPlan, error) {
	tenant, exact := request.Tenant().TenantID()
	if admin == nil || admin.pool == nil || ctx == nil || !retentionDeletionPrincipal(planner) || !request.Valid() || !exact {
		return RetentionDeletionPlan{}, audit.ErrInvalidArgument
	}
	tx, err := admin.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return RetentionDeletionPlan{}, &databaseError{operation: "begin retention deletion plan", cause: err}
	}
	defer func() { _ = rollback(ctx, tx) }()
	policy, err := readRetentionPolicy(ctx, tx)
	if err != nil {
		return RetentionDeletionPlan{}, err
	}
	checkpoint, err := retentionHoldCheckpoint(ctx, tx, tenant)
	if err != nil {
		return RetentionDeletionPlan{}, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return RetentionDeletionPlan{}, &databaseError{operation: "read planning time", cause: err}
	}
	if request.Before().After(now) {
		return RetentionDeletionPlan{}, audit.ErrInvalidArgument
	}
	candidates, err := planRetention(ctx, tx, admin.limits, request, retentionCutoffs(request.Before(), now, policy))
	if err != nil {
		return RetentionDeletionPlan{}, err
	}

	list := candidates.Candidates()
	if len(list) == 0 {
		return RetentionDeletionPlan{}, audit.ErrInvalidArgument
	}
	plan := RetentionDeletionPlan{Planner: planner, Request: request, PolicyVersion: policy.Version, HoldCheckpoint: checkpoint,
		PlannedAt: now.UTC().Truncate(time.Microsecond), Candidates: candidates}
	plan.Digest = plan.digest()
	// The database sets planned_at to the same transaction time read above.
	if _, err := tx.Exec(ctx, `INSERT INTO audit.retention_deletion_plans
 (plan_digest, planner, tenant_id, recorded_before, candidate_limit, candidate_count, policy_version, hold_checkpoint)
 VALUES ($1, $2, $3, $4, $5, $6, $7::numeric, $8)`,
		plan.Digest[:], planner, tenant, request.Before(), int64(request.Limit()), len(list), strconv.FormatUint(policy.Version, 10), checkpoint); err != nil {
		return RetentionDeletionPlan{}, &databaseError{operation: "insert retention deletion plan", cause: err}
	}
	for i, c := range list {
		if _, err := tx.Exec(ctx, `INSERT INTO audit.retention_deletion_candidates (plan_digest, candidate_index, record_id, record_digest) VALUES ($1, $2, $3, $4)`,
			plan.Digest[:], i, c.Record().ID(), c.Digest()); err != nil {
			return RetentionDeletionPlan{}, &databaseError{operation: "insert retention deletion candidate", cause: err}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return RetentionDeletionPlan{}, &databaseError{operation: "commit retention deletion plan", cause: err}
	}
	return plan, nil
}

// storedRetentionPlan is the stored header of a plan.
type storedRetentionPlan struct {
	planner, tenant string
	before, planned time.Time
	count           int
	policyVersion   uint64
	holdCheckpoint  int64
}

func readStoredRetentionPlan(ctx context.Context, tx pgx.Tx, digest [32]byte) (storedRetentionPlan, error) {
	var p storedRetentionPlan
	var version string
	err := tx.QueryRow(ctx, `SELECT planner, tenant_id, recorded_before, planned_at, candidate_count, policy_version::text, hold_checkpoint
 FROM audit.retention_deletion_plans WHERE plan_digest = $1`, digest[:]).Scan(&p.planner, &p.tenant, &p.before, &p.planned, &p.count, &version, &p.holdCheckpoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, audit.ErrInvalidArgument
	}
	if err != nil {
		return p, &databaseError{operation: "read retention deletion plan", cause: err}
	}
	if p.policyVersion, err = strconv.ParseUint(version, 10, 64); err != nil {
		return p, audit.ErrIntegrityInvalid
	}
	return p, nil
}

// ConfirmDeletion records the single confirmation of a stored plan by a
// principal other than its planner, valid until expiresAt (at most seven days
// after the database time), with a protected confirm_deletion audit record in
// the same transaction. A second confirmation returns
// ErrRetentionDeletionConflict. confirmer must identify the authenticated
// caller; this package does not authenticate it. Confirming deletes nothing.
func (admin *RetentionAdmin) ConfirmDeletion(ctx context.Context, digest [32]byte, confirmer, reason string, expiresAt time.Time) error {
	if admin == nil || admin.store == nil || ctx == nil || !retentionDeletionPrincipal(confirmer) || !policyUpdateReason(reason) || !policyUpdateTime(expiresAt.UTC()) {
		return audit.ErrInvalidArgument
	}
	tx, err := admin.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return &databaseError{operation: "begin retention deletion confirmation", cause: err}
	}
	defer func() { _ = rollback(ctx, tx) }()
	plan, err := readStoredRetentionPlan(ctx, tx, digest)
	if err != nil {
		return err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return &databaseError{operation: "read confirmation time", cause: err}
	}
	if confirmer == plan.planner || !expiresAt.After(now) || expiresAt.Sub(now) > retentionDeletionMaxLifetime {
		return audit.ErrInvalidArgument
	}
	tag, err := tx.Exec(ctx, `INSERT INTO audit.retention_deletion_confirmations (plan_digest, confirmer, reason, expires_at)
 VALUES ($1, $2, $3, $4) ON CONFLICT (plan_digest) DO NOTHING`, digest[:], confirmer, reason, expiresAt.UTC())
	if err != nil {
		return &databaseError{operation: "insert retention deletion confirmation", cause: err}
	}
	if tag.RowsAffected() != 1 {
		return ErrRetentionDeletionConflict
	}
	record, err := admin.buildDeletionAudit(ctx, digest, plan.tenant, retentionDeletionConfirmAction, confirmer, reason)
	if err != nil {
		return err
	}
	if err := appendDeletionAudit(ctx, tx, record); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return audit.NewAppendError(audit.AppendUnknown, &databaseError{operation: "commit retention deletion confirmation", cause: err})
	}
	return nil
}

// DeleteRecords executes the next batch of at most limit (1..100) stored
// candidates of a confirmed, unexpired plan in one READ COMMITTED transaction.
// It serializes batches of the plan, refuses with ErrRetentionDeletionConflict
// if the active policy version or the tenant's legal-hold checkpoint moved
// since planning, refuses with audit.ErrIntegrityInvalid if a stored
// candidate is outside the plan's tenant or cutoff, prunes through
// audit.prune_record (which still skips held or changed records), and writes
// a protected receipt recording the policy version and checkpoint it saw,
// with a delete_records audit record. Batches are contiguous; a repeat after
// completion does nothing. executor must identify the authenticated caller.
func (admin *RetentionAdmin) DeleteRecords(ctx context.Context, digest [32]byte, executor string, limit int) (RetentionDeletionBatch, error) {
	var zero RetentionDeletionBatch
	if admin == nil || admin.store == nil || ctx == nil || !retentionDeletionPrincipal(executor) || limit < 1 || limit > retentionDeletionMaxBatch {
		return zero, audit.ErrInvalidArgument
	}
	tx, err := admin.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, &databaseError{operation: "begin retention deletion", cause: err}
	}
	defer func() { _ = rollback(ctx, tx) }()
	// One batch of a plan runs at a time. A transaction lock keyed by the
	// digest serializes them; the receipts' unique batch bounds back it up.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('audit.retention_deletion:' || encode($1::bytea, 'hex'), 0))`, digest[:]); err != nil {
		return zero, &databaseError{operation: "lock retention deletion plan", cause: err}
	}
	plan, err := readStoredRetentionPlan(ctx, tx, digest)
	if err != nil {
		return zero, err
	}
	var expires, now time.Time
	err = tx.QueryRow(ctx, `SELECT expires_at, now() FROM audit.retention_deletion_confirmations WHERE plan_digest = $1`, digest[:]).Scan(&expires, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrRetentionDeletionUnconfirmed
	}
	if err != nil {
		return zero, &databaseError{operation: "read retention deletion confirmation", cause: err}
	}
	var from int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(batch_end), 0) FROM audit.retention_deletion_receipts WHERE plan_digest = $1`, digest[:]).Scan(&from); err != nil {
		return zero, &databaseError{operation: "read retention deletion progress", cause: err}
	}
	if from >= plan.count {
		return RetentionDeletionBatch{From: from, To: from, Complete: true}, nil
	}
	if !now.Before(expires) {
		return zero, ErrRetentionDeletionUnconfirmed
	}
	// Hold the tenant's legal-hold lock across the checkpoint read and the
	// prunes, so no hold in this tenant commits between them.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('audit.legal_hold_revisions:' || $1::text, 0))`, plan.tenant); err != nil {
		return zero, &databaseError{operation: "lock tenant legal holds", cause: err}
	}
	policy, err := readRetentionPolicy(ctx, tx)
	if err != nil {
		return zero, err
	}
	checkpoint, err := retentionHoldCheckpoint(ctx, tx, plan.tenant)
	if err != nil {
		return zero, err
	}
	if policy.Version != plan.policyVersion || checkpoint != plan.holdCheckpoint {
		return zero, ErrRetentionDeletionConflict
	}
	to := min(from+limit, plan.count)
	batch := RetentionDeletionBatch{From: from, To: to, Complete: to == plan.count}
	// The unchanged policy version means the plan's class cutoffs still hold.
	if err := admin.pruneStoredCandidates(ctx, tx, digest, plan, retentionCutoffs(plan.before, plan.planned, policy), &batch); err != nil {
		return zero, err
	}
	// The receipt goes first: the restricted append only accepts a
	// delete_records event for a receipt this transaction wrote.
	record, err := admin.buildDeletionAudit(ctx, digest, plan.tenant, retentionDeletionDeleteAction, executor, "completed")
	if err != nil {
		return zero, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit.retention_deletion_receipts
 (plan_digest, batch_start, batch_end, executor, deleted, held, changed, policy_version, hold_checkpoint, evaluated_at, audit_record_id)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8::numeric, $9, now(), $10)`,
		digest[:], from, to, executor, batch.Deleted, batch.Held, batch.Changed, strconv.FormatUint(policy.Version, 10), checkpoint, record.record.ID()); err != nil {
		return zero, &databaseError{operation: "insert retention deletion receipt", cause: err}
	}
	if err := appendDeletionAudit(ctx, tx, record); err != nil {
		return zero, err
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, audit.NewAppendError(audit.AppendUnknown, &databaseError{operation: "commit retention deletion", cause: err})
	}
	return batch, nil
}

// pruneStoredCandidates prunes the stored candidates in [batch.From,
// batch.To). A candidate whose record lies outside the plan's tenant, or
// was recorded at or after its retention class's cutoff, aborts the batch as
// an integrity failure.
func (admin *RetentionAdmin) pruneStoredCandidates(ctx context.Context, tx pgx.Tx, digest [32]byte, plan storedRetentionPlan, cutoffs *retentionClassCutoffs, batch *RetentionDeletionBatch) error {
	rows, err := tx.Query(ctx, `SELECT record_id, record_digest FROM audit.retention_deletion_candidates
 WHERE plan_digest = $1 AND candidate_index >= $2 AND candidate_index < $3 ORDER BY candidate_index`, digest[:], batch.From, batch.To)
	if err != nil {
		return &databaseError{operation: "read retention deletion candidates", cause: err}
	}
	type candidate struct {
		id     string
		digest []byte
	}
	var list []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.digest); err != nil {
			rows.Close()
			return &databaseError{operation: "scan retention deletion candidate", cause: err}
		}
		list = append(list, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return &databaseError{operation: "iterate retention deletion candidates", cause: err}
	}
	if len(list) != batch.To-batch.From {
		return audit.ErrIntegrityInvalid
	}
	for _, c := range list {
		var inScope, held bool
		err := tx.QueryRow(ctx, `SELECT tenant_id = $2 AND recorded_at < CASE WHEN `+retentionClassSQL+` = 'protected' THEN $4::timestamptz ELSE $3::timestamptz END,
 audit.record_legally_held(tenant_id, record_id, recorded_at, action, now()) OR COALESCE((
 SELECT event_kind FROM audit.retention_events WHERE record_id = candidate.record_id ORDER BY accepted_order DESC LIMIT 1), 'release') = 'hold'
 FROM audit.records AS candidate WHERE candidate.record_id = $1`, c.id, plan.tenant, cutoffs.standard, cutoffs.protected).Scan(&inScope, &held)
		if errors.Is(err, pgx.ErrNoRows) {
			batch.Changed++
			continue
		}
		if err != nil {
			return &databaseError{operation: "check retention deletion candidate", cause: err}
		}
		if !inScope {
			return audit.ErrIntegrityInvalid
		}
		var deleted bool
		if err := tx.QueryRow(ctx, `SELECT audit.prune_record($1, $2)`, c.id, c.digest).Scan(&deleted); err != nil {
			return &databaseError{operation: "prune record", cause: err}
		}
		switch {
		case deleted:
			batch.Deleted++
		case held:
			batch.Held++
		default:
			batch.Changed++
		}
	}
	return nil
}

const appendRetentionDeletionRecordSQL = `
		SELECT audit.append_retention_deletion_record(
			$1::text, $2::timestamptz, $3::timestamptz, $4::text,
			$5::smallint, NULLIF($6::text, ''), $7::text, $8::text,
			$9::text, $10::smallint, NULLIF($11::text, ''), $12::bytea, $13::bytea
		)`

// buildDeletionAudit builds and validates one protected audit record for a
// confirmation or deletion batch without writing it.
func (admin *RetentionAdmin) buildDeletionAudit(ctx context.Context, digest [32]byte, tenant, action, actor, reason string) (preparedRecord, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{Limits: admin.limits})
	if err != nil {
		return preparedRecord{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: time.Now().UTC(), Action: action, Outcome: audit.OutcomeSucceeded, ReasonCode: reason,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: actor}, Subject: audit.SubjectInput{Type: retentionDeletionSubject, ID: hex.EncodeToString(digest[:])},
		Context: audit.ContextInput{TenantID: tenant}, Changes: audit.ChangeSetInput{Redacted: true},
	})
	if err != nil {
		return preparedRecord{}, err
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{})
	if err != nil {
		return preparedRecord{}, err
	}
	if record, err = redactor.Redact(ctx, record); err != nil {
		return preparedRecord{}, err
	}
	prepared, err := admin.store.prepare([]audit.Record{record})
	if err != nil {
		return preparedRecord{}, err
	}
	return prepared[0], nil
}

// appendDeletionAudit stages a built deletion audit record inside the
// caller's transaction through the restricted append function, which accepts
// it only for evidence this transaction wrote.
func appendDeletionAudit(ctx context.Context, tx pgx.Tx, p preparedRecord) error {
	record := p.record
	var status int16
	if err := tx.QueryRow(ctx, appendRetentionDeletionRecordSQL,
		record.ID(), record.OccurredAt(), record.RecordedAt(), record.Context().TenantID(),
		record.Actor().Kind(), record.Actor().ID(), record.Subject().Type(), record.Subject().ID(),
		record.Action(), record.Outcome(), record.Context().CorrelationID(), p.canonical, p.digest,
	).Scan(&status); err != nil {
		return &databaseError{operation: "append retention deletion audit", cause: err}
	}
	if status != 1 {
		return &databaseError{operation: "append retention deletion audit status", cause: audit.ErrInvalidArgument}
	}
	return nil
}

// retentionCutoffs returns the latest eligible recording time per retention
// class: the earlier of the requested cutoff and now minus the class's
// retention duration.
func retentionCutoffs(before, now time.Time, policy RetentionPolicy) *retentionClassCutoffs {
	return &retentionClassCutoffs{
		standard:  earlier(before, now.Add(-policy.Standard)),
		protected: earlier(before, now.Add(-policy.Protected)),
	}
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

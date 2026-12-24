//go:build integration

package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func deletionTestRequest(t *testing.T, scope audit.TenantScope) audit.RetentionRequest {
	t.Helper()
	request, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: scope, Before: time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond), Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// The test policy keeps standard records 365 days and protected ones 400.
const (
	expiredStandard  = 370 * 24 * time.Hour
	expiredProtected = 410 * 24 * time.Hour
	inWindow         = 30 * 24 * time.Hour
	protectedOnly    = 380 * 24 * time.Hour // expired if standard, kept if protected
)

// appendAgedRecord appends a tenant-a record recorded age ago with the given
// retention.class attribute, or none when class is empty.
func (g legalHoldTestGraph) appendAgedRecord(t *testing.T, ctx context.Context, age time.Duration, class string) (audit.Record, []byte) {
	t.Helper()
	at := time.Now().UTC().Add(-age).Truncate(time.Microsecond)
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	input := audit.RecordInput{Action: "identity.user.update", OccurredAt: at, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "user-1"}, Subject: audit.SubjectInput{Type: "user", ID: "user-1"},
		Context: audit.ContextInput{TenantID: "tenant-a"}, Changes: audit.ChangeSetInput{NoChange: true}}
	rules := audit.RedactionRules{}
	if class != "" {
		input.Attributes = map[string]string{"retention.class": class}
		rules.AllowedAttributes = []string{"retention.class"}
	}
	record, err := builder.Build(input)
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(rules)
	if err != nil {
		t.Fatal(err)
	}
	if record, err = redactor.Redact(ctx, record); err != nil {
		t.Fatal(err)
	}
	if _, err := g.store.Append(ctx, record); err != nil {
		t.Fatal(err)
	}
	var digest []byte
	if err := g.pool.QueryRow(ctx, `SELECT canonical_sha256 FROM audit.records WHERE record_id=$1`, record.ID()).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	return record, digest
}

func tenantA(t *testing.T) audit.TenantScope {
	t.Helper()
	scope, err := audit.Tenant("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func (g legalHoldTestGraph) recordCount(t *testing.T, ctx context.Context) int {
	t.Helper()
	var n int
	if err := g.pool.QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id = 'tenant-a' AND action LIKE 'identity.user.%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func hour() time.Time { return time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond) }

func (g legalHoldTestGraph) confirmedDeletionPlan(t *testing.T, ctx context.Context) RetentionDeletionPlan {
	t.Helper()
	plan, err := g.admin.PlanDeletion(ctx, "operator-a", deletionTestRequest(t, tenantA(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.admin.ConfirmDeletion(ctx, plan.Digest, "operator-b", "retention_alignment", hour()); err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestRetentionDeletionPlanConfirmAndDelete(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	for range 3 {
		g.appendAgedRecord(t, ctx, expiredStandard, "")
	}
	if _, err := g.admin.PlanDeletion(ctx, "operator-a", deletionTestRequest(t, audit.AllTenants())); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("plan across tenants = %v", err)
	}
	plan, err := g.admin.PlanDeletion(ctx, "operator-a", deletionTestRequest(t, tenantA(t)))
	if err != nil || len(plan.Candidates.Candidates()) != 3 || plan.PolicyVersion != 1 || plan.Digest != plan.digest() {
		t.Fatalf("plan = %#v, %v", plan, err)
	}
	if _, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 2); !errors.Is(err, ErrRetentionDeletionUnconfirmed) {
		t.Fatalf("unconfirmed delete = %v", err)
	}
	if err := g.admin.ConfirmDeletion(ctx, plan.Digest, "operator-a", "retention_alignment", hour()); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("self-confirmation = %v", err)
	}
	for _, bad := range []time.Time{time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond), time.Now().UTC().Add(8 * 24 * time.Hour).Truncate(time.Microsecond)} {
		if err := g.admin.ConfirmDeletion(ctx, plan.Digest, "operator-b", "retention_alignment", bad); !errors.Is(err, audit.ErrInvalidArgument) {
			t.Fatalf("confirmation expiring at %v = %v", bad, err)
		}
	}
	if err := g.admin.ConfirmDeletion(ctx, [32]byte{1}, "operator-b", "retention_alignment", hour()); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("confirmation of an unknown plan = %v", err)
	}
	if err := g.admin.ConfirmDeletion(ctx, plan.Digest, "operator-b", "retention_alignment", hour()); err != nil {
		t.Fatal(err)
	}
	if err := g.admin.ConfirmDeletion(ctx, plan.Digest, "operator-c", "retention_alignment", hour()); !errors.Is(err, ErrRetentionDeletionConflict) {
		t.Fatalf("second confirmation = %v", err)
	}
	first, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 2)
	if err != nil || first.From != 0 || first.To != 2 || first.Deleted != 2 || first.Complete {
		t.Fatalf("first batch = %#v, %v", first, err)
	}
	second, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 2)
	if err != nil || second.From != 2 || second.To != 3 || second.Deleted != 1 || !second.Complete {
		t.Fatalf("second batch = %#v, %v", second, err)
	}
	if again, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 2); err != nil || !again.Complete || again.From != 3 {
		t.Fatalf("repeat after completion = %#v, %v", again, err)
	}
	if n := g.recordCount(t, ctx); n != 0 {
		t.Fatalf("%d planned records remain", n)
	}
	var receipts, audits int
	var checkpoint int64
	if err := pool.QueryRow(ctx, `SELECT count(*), max(hold_checkpoint) FROM audit.retention_deletion_receipts WHERE plan_digest = $1`, plan.Digest[:]).Scan(&receipts, &checkpoint); err != nil || receipts != 2 || checkpoint != plan.HoldCheckpoint {
		t.Fatalf("receipts = %d checkpoint %d, %v", receipts, checkpoint, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE subject_type = 'audit_retention_deletion'`).Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("deletion audit records = %d, %v", audits, err)
	}
	for _, table := range []string{"retention_deletion_plans", "retention_deletion_candidates", "retention_deletion_confirmations", "retention_deletion_receipts"} {
		if _, err := pool.Exec(ctx, `DELETE FROM audit.`+table); err == nil {
			t.Fatalf("%s evidence was deletable", table)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit.retention_deletion_confirmations (plan_digest, confirmer, reason, confirmed_at, expires_at)
 SELECT plan_digest, 'operator-z', 'x', now(), now() + interval '8 days' FROM audit.retention_deletion_plans LIMIT 1`); err == nil {
		t.Fatal("a confirmation beyond seven days was stored")
	}
}

func TestRetentionDeletionRefusesStaleOrUnsafeBatches(t *testing.T) {
	t.Run("hold in the plan's tenant", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		g := newLegalHoldTestGraph(t, ctx, pool)
		record, _ := g.appendAgedRecord(t, ctx, expiredStandard, "")
		g.appendAgedRecord(t, ctx, expiredStandard, "")
		plan := g.confirmedDeletionPlan(t, ctx)
		if _, err := g.create(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-late"), LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{record.ID()}}, Authority: "court_order", Reason: "litigation"}); err != nil {
			t.Fatal(err)
		}
		if _, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 10); !errors.Is(err, ErrRetentionDeletionConflict) {
			t.Fatalf("delete after a new hold = %v", err)
		}
		if n := g.recordCount(t, ctx); n != 2 {
			t.Fatalf("a refused batch deleted records: %d remain", n)
		}
	})
	t.Run("hold in another tenant", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		g := newLegalHoldTestGraph(t, ctx, pool)
		g.appendAgedRecord(t, ctx, expiredStandard, "")
		plan := g.confirmedDeletionPlan(t, ctx)
		binding := legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-elsewhere")
		binding.TenantID = "tenant-b"
		if _, err := g.create(ctx, binding, LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{"record-b"}}, Authority: "court_order", Reason: "litigation"}); err != nil {
			t.Fatal(err)
		}
		if batch, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 10); err != nil || batch.Deleted != 1 || !batch.Complete {
			t.Fatalf("delete beside another tenant's hold = %#v, %v", batch, err)
		}
	})
	t.Run("policy revision", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		g := newLegalHoldTestGraph(t, ctx, pool)
		g.appendAgedRecord(t, ctx, expiredStandard, "")
		plan := g.confirmedDeletionPlan(t, ctx)
		if result, err := g.execute(ctx, policyUpdateBinding(t), policyUpdateInput(), false); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("policy update = %#v, %v", result, err)
		}
		if _, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 10); !errors.Is(err, ErrRetentionDeletionConflict) {
			t.Fatalf("delete after a policy revision = %v", err)
		}
	})
	t.Run("record hold event in the batch", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		g := newLegalHoldTestGraph(t, ctx, pool)
		record, _ := g.appendAgedRecord(t, ctx, expiredStandard, "")
		g.appendAgedRecord(t, ctx, expiredStandard, "")
		plan := g.confirmedDeletionPlan(t, ctx)
		event, err := audit.NewRetentionEvent(audit.RetentionEventInput{ID: "hold-event-1", RecordID: record.ID(), Kind: audit.RetentionHold, ReasonCode: "litigation", OccurredAt: time.Now().UTC().Truncate(time.Microsecond)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := g.admin.AppendRetentionEvent(ctx, event); err != nil {
			t.Fatal(err)
		}
		batch, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 10)
		if err != nil || batch.Deleted != 1 || batch.Held != 1 || !batch.Complete {
			t.Fatalf("batch with a held record = %#v, %v", batch, err)
		}
	})
	t.Run("expired confirmation", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		g := newLegalHoldTestGraph(t, ctx, pool)
		g.appendAgedRecord(t, ctx, expiredStandard, "")
		plan, err := g.admin.PlanDeletion(ctx, "operator-a", deletionTestRequest(t, tenantA(t)))
		if err != nil {
			t.Fatal(err)
		}
		if err := g.admin.ConfirmDeletion(ctx, plan.Digest, "operator-b", "retention_alignment", time.Now().UTC().Add(time.Second).Truncate(time.Microsecond)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond)
		if _, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 10); !errors.Is(err, ErrRetentionDeletionUnconfirmed) {
			t.Fatalf("delete after expiry = %v", err)
		}
	})
	t.Run("tampered out-of-scope candidate", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		g := newLegalHoldTestGraph(t, ctx, pool)
		g.appendAgedRecord(t, ctx, expiredStandard, "")
		plan := g.confirmedDeletionPlan(t, ctx)
		other, otherDigest := g.appendAgedRecord(t, ctx, expiredStandard, "")
		// Plant a forged plan for tenant-b whose stored candidate is a
		// tenant-a record.
		forged := [32]byte{9}
		if _, err := pool.Exec(ctx, `INSERT INTO audit.retention_deletion_plans (plan_digest, planner, tenant_id, recorded_before, candidate_limit, candidate_count, policy_version, hold_checkpoint)
 VALUES ($1, 'operator-a', 'tenant-b', now() + interval '1 hour', 10, 1, 1, 0)`, forged[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO audit.retention_deletion_candidates VALUES ($1, 0, $2, $3)`, forged[:], other.ID(), otherDigest); err != nil {
			t.Fatal(err)
		}
		if err := g.admin.ConfirmDeletion(ctx, forged, "operator-b", "retention_alignment", hour()); err != nil {
			t.Fatal(err)
		}
		if _, err := g.admin.DeleteRecords(ctx, forged, "operator-a", 10); !errors.Is(err, audit.ErrIntegrityInvalid) {
			t.Fatalf("delete of a forged out-of-scope candidate = %v", err)
		}
		if n := g.recordCount(t, ctx); n != 2 {
			t.Fatalf("the forged candidate was deleted: %d remain", n)
		}
		var still bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit.records WHERE record_id = $1)`, other.ID()).Scan(&still); err != nil || !still {
			t.Fatalf("the forged candidate's record is gone: %v", err)
		}
		if batch, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 10); err != nil || batch.Deleted != 1 {
			t.Fatalf("the genuine plan = %#v, %v", batch, err)
		}
	})
}

func TestRetentionDeletionSerializesConcurrentBatches(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	for range 6 {
		g.appendAgedRecord(t, ctx, expiredStandard, "")
	}
	plan := g.confirmedDeletionPlan(t, ctx)
	var wg sync.WaitGroup
	results := make([]RetentionDeletionBatch, 4)
	errs := make([]error, 4)
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 2)
		}()
	}
	wg.Wait()
	deleted, completes := 0, 0
	for i := range 4 {
		if errs[i] != nil {
			t.Fatalf("concurrent batch %d = %v", i, errs[i])
		}
		deleted += results[i].Deleted
		if results[i].Complete {
			completes++
		}
	}
	var receipts int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit.retention_deletion_receipts WHERE plan_digest = $1`, plan.Digest[:]).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	if deleted != 6 || receipts != 3 || completes != 2 || g.recordCount(t, ctx) != 0 {
		t.Fatalf("deleted=%d receipts=%d completes=%d", deleted, receipts, completes)
	}
}

func TestRetentionDeletionRunsAsTheRetentionRole(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	g.appendAgedRecord(t, ctx, expiredStandard, "")
	prefix := pool.Config().ConnConfig.Database
	roles := RoleNames{Writer: prefix + "_writer", Reader: prefix + "_reader", Retention: prefix + "_retention"}
	for _, name := range []string{roles.Writer, roles.Reader, roles.Retention, prefix + "_updater"} {
		if _, err := pool.Exec(ctx, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" NOLOGIN"); err != nil {
			t.Fatal(err)
		}
	}
	var grants string
	for _, build := range []func() (string, error){
		func() (string, error) { return PrivilegeSQL(roles) },
		func() (string, error) { return LegalHoldPrivilegeSQL(roles, prefix+"_updater") },
		func() (string, error) { return RetentionDeletionPrivilegeSQL(roles) },
	} {
		sql, err := build()
		if err != nil {
			t.Fatal(err)
		}
		grants += sql
	}
	if _, err := pool.Exec(ctx, grants); err != nil {
		t.Fatal(err)
	}
	var appendRecord, update bool
	if err := pool.QueryRow(ctx, `SELECT has_function_privilege($1, 'audit.append_record(text, timestamptz, timestamptz, text, smallint, text, text, text, text, smallint, text, bytea, bytea)', 'EXECUTE'),
 has_any_column_privilege($1, 'audit.retention_deletion_receipts', 'UPDATE')`, roles.Retention).Scan(&appendRecord, &update); err != nil || appendRecord || update {
		t.Fatalf("retention role append_record=%v update=%v, %v", appendRecord, update, err)
	}
	retention := retentionPolicyTestRolePool(t, pool, roles.Retention)
	var forged int16
	if err := retention.QueryRow(ctx, `SELECT audit.append_retention_deletion_record('x', now(), now(), 'tenant-a', 1::smallint, 'a', 'user', 'u', 'identity.user.update', 1::smallint, '', '\x00'::bytea, '\x00'::bytea)`).Scan(&forged); err == nil {
		t.Fatal("the retention role appended an ordinary audit record")
	}
	admin, err := NewRetentionAdmin(retention, Config{})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := admin.PlanDeletion(ctx, "operator-a", deletionTestRequest(t, tenantA(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.ConfirmDeletion(ctx, plan.Digest, "operator-b", "retention_alignment", hour()); err != nil {
		t.Fatal(err)
	}
	if batch, err := admin.DeleteRecords(ctx, plan.Digest, "operator-a", 10); err != nil || batch.Deleted != 1 || !batch.Complete {
		t.Fatalf("retention-role delete = %#v, %v", batch, err)
	}
}

func TestRetentionDeletionEvidenceIsServerBound(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	record, digest := g.appendAgedRecord(t, ctx, expiredStandard, "")
	plan, err := g.admin.PlanDeletion(ctx, "operator-a", deletionTestRequest(t, tenantA(t)))
	if err != nil {
		t.Fatal(err)
	}
	var planned time.Time
	if err := pool.QueryRow(ctx, `SELECT planned_at FROM audit.retention_deletion_plans WHERE plan_digest = $1`, plan.Digest[:]).Scan(&planned); err != nil || !planned.Equal(plan.PlannedAt) {
		t.Fatalf("stored planned_at %v differs from the plan's %v: %v", planned, plan.PlannedAt, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit.retention_deletion_confirmations (plan_digest, confirmer, reason, expires_at) VALUES ($1, 'operator-a', 'litigation', now() + interval '1 hour')`, plan.Digest[:]); err == nil {
		t.Fatal("a direct self-confirmation was stored")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var stored, txNow time.Time
	err = tx.QueryRow(ctx, `INSERT INTO audit.retention_deletion_confirmations (plan_digest, confirmer, reason, confirmed_at, expires_at)
 VALUES ($1, 'operator-b', 'litigation', now() + interval '1 day', now() + interval '2 days') RETURNING confirmed_at, now()`, plan.Digest[:]).Scan(&stored, &txNow)
	_ = tx.Rollback(ctx)
	if err != nil || !stored.Equal(txNow) {
		t.Fatalf("a supplied confirmed_at was kept: stored %v, now %v, %v", stored, txNow, err)
	}
	// A supplied receipt evaluated_at is replaced by the transaction time.
	if err := g.admin.ConfirmDeletion(ctx, plan.Digest, "operator-b", "retention_alignment", hour()); err != nil {
		t.Fatal(err)
	}
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var evaluated time.Time
	err = tx.QueryRow(ctx, `INSERT INTO audit.retention_deletion_receipts
 (plan_digest, batch_start, batch_end, executor, deleted, held, changed, policy_version, hold_checkpoint, evaluated_at, audit_record_id)
 VALUES ($1, 0, 1, 'operator-a', 1, 0, 0, 1, 0, now() + interval '1 day', 'forged-receipt') RETURNING evaluated_at, now()`, plan.Digest[:]).Scan(&evaluated, &txNow)
	_ = tx.Rollback(ctx)
	if err != nil || !evaluated.Equal(txNow) {
		t.Fatalf("a supplied evaluated_at was kept: stored %v, now %v, %v", evaluated, txNow, err)
	}
	// The restricted append refuses events without matching evidence from
	// this transaction, and any non-human actor.
	hexDigest := hex.EncodeToString(plan.Digest[:])
	for name, call := range map[string]string{
		"confirm without a confirmation": `SELECT audit.append_retention_deletion_record('r1', now(), now(), 'tenant-a', 1::smallint, 'operator-b', 'audit_retention_deletion', $1, 'identity.audit_retention.confirm_deletion', 1::smallint, '', '\x00'::bytea, '\x00'::bytea)`,
		"delete without a receipt":       `SELECT audit.append_retention_deletion_record('r2', now(), now(), 'tenant-a', 1::smallint, 'operator-a', 'audit_retention_deletion', $1, 'identity.audit_retention.delete_records', 1::smallint, '', '\x00'::bytea, '\x00'::bytea)`,
		"service actor":                  `SELECT audit.append_retention_deletion_record('r3', now(), now(), 'tenant-a', 2::smallint, 'operator-b', 'audit_retention_deletion', $1, 'identity.audit_retention.confirm_deletion', 1::smallint, '', '\x00'::bytea, '\x00'::bytea)`,
	} {
		var status int16
		err := pool.QueryRow(ctx, call, hexDigest).Scan(&status)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("%s = %v, want SQLSTATE 42501", name, err)
		}
	}
	// A stored candidate recorded at or after the plan's cutoff is refused.
	forged := [32]byte{7}
	if _, err := pool.Exec(ctx, `INSERT INTO audit.retention_deletion_plans (plan_digest, planner, tenant_id, recorded_before, candidate_limit, candidate_count, policy_version, hold_checkpoint)
 SELECT $1, 'operator-a', 'tenant-a', recorded_at, 10, 1, 1, 0 FROM audit.records WHERE record_id = $2`, forged[:], record.ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit.retention_deletion_candidates VALUES ($1, 0, $2, $3)`, forged[:], record.ID(), digest); err != nil {
		t.Fatal(err)
	}
	if err := g.admin.ConfirmDeletion(ctx, forged, "operator-b", "retention_alignment", hour()); err != nil {
		t.Fatal(err)
	}
	if _, err := g.admin.DeleteRecords(ctx, forged, "operator-a", 10); !errors.Is(err, audit.ErrIntegrityInvalid) {
		t.Fatalf("delete of a candidate past the cutoff = %v", err)
	}
	if n := g.recordCount(t, ctx); n != 1 {
		t.Fatalf("the candidate past the cutoff was deleted: %d remain", n)
	}
}

func TestRetentionDeletionFollowsTheRetentionPolicy(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	standardKept, _ := g.appendAgedRecord(t, ctx, inWindow, "")
	protectedKept, _ := g.appendAgedRecord(t, ctx, protectedOnly, "protected")
	standardGone, _ := g.appendAgedRecord(t, ctx, expiredStandard, "")
	protectedGone, _ := g.appendAgedRecord(t, ctx, expiredProtected, "protected")
	heldKept, _ := g.appendAgedRecord(t, ctx, expiredStandard, "")
	// An unknown class never falls back to the shorter standard period.
	legalKept, _ := g.appendAgedRecord(t, ctx, expiredProtected, "legal")
	upperKept, _ := g.appendAgedRecord(t, ctx, expiredProtected, "PROTECTED")
	explicitGone, _ := g.appendAgedRecord(t, ctx, expiredStandard, "standard")
	if _, err := g.create(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-policy"), LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{heldKept.ID()}}, Authority: "court_order", Reason: "litigation"}); err != nil {
		t.Fatal(err)
	}
	future, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: tenantA(t), Before: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.admin.PlanDeletion(ctx, "operator-a", future); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("plan with a future cutoff = %v", err)
	}
	plan := g.confirmedDeletionPlan(t, ctx)
	planned := map[string]bool{}
	for _, c := range plan.Candidates.Candidates() {
		planned[c.Record().ID()] = true
	}
	if !planned[standardGone.ID()] || !planned[protectedGone.ID()] || !planned[explicitGone.ID()] || planned[standardKept.ID()] || planned[protectedKept.ID()] || planned[heldKept.ID()] || planned[legalKept.ID()] || planned[upperKept.ID()] {
		t.Fatalf("planned %v", planned)
	}
	batch, err := g.admin.DeleteRecords(ctx, plan.Digest, "operator-a", 100)
	if err != nil || batch.Deleted != 3 || !batch.Complete {
		t.Fatalf("batch = %#v, %v", batch, err)
	}
	for id, want := range map[string]bool{standardKept.ID(): true, protectedKept.ID(): true, heldKept.ID(): true, legalKept.ID(): true, upperKept.ID(): true, standardGone.ID(): false, protectedGone.ID(): false, explicitGone.ID(): false} {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit.records WHERE record_id = $1)`, id).Scan(&exists); err != nil || exists != want {
			t.Fatalf("record %s exists = %v, want %v (%v)", id, exists, want, err)
		}
	}
}

func TestRetentionDeletionRefusesAForgedInWindowCandidate(t *testing.T) {
	for name, aged := range map[string]struct {
		age   time.Duration
		class string
	}{"protected at 380 days": {protectedOnly, "protected"}, "standard at 30 days": {inWindow, ""}, "unknown class at 410 days": {expiredProtected, "legal"}} {
		t.Run(name, func(t *testing.T) {
			ctx, pool := retentionPolicyTestDatabase(t)
			g := newLegalHoldTestGraph(t, ctx, pool)
			record, digest := g.appendAgedRecord(t, ctx, aged.age, aged.class)
			policy, err := readRetentionPolicy(ctx, pool)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			checkpoint, err := retentionHoldCheckpoint(ctx, tx, "tenant-a")
			_ = tx.Rollback(ctx)
			if err != nil {
				t.Fatal(err)
			}
			// The plan row is current, so only the candidate's policy
			// eligibility can refuse it.
			forged := [32]byte{5}
			if _, err := pool.Exec(ctx, `INSERT INTO audit.retention_deletion_plans (plan_digest, planner, tenant_id, recorded_before, candidate_limit, candidate_count, policy_version, hold_checkpoint)
 VALUES ($1, 'operator-a', 'tenant-a', now(), 10, 1, $2::numeric, $3)`, forged[:], strconv.FormatUint(policy.Version, 10), checkpoint); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `INSERT INTO audit.retention_deletion_candidates VALUES ($1, 0, $2, $3)`, forged[:], record.ID(), digest); err != nil {
				t.Fatal(err)
			}
			if err := g.admin.ConfirmDeletion(ctx, forged, "operator-b", "retention_alignment", hour()); err != nil {
				t.Fatal(err)
			}
			if _, err := g.admin.DeleteRecords(ctx, forged, "operator-a", 10); !errors.Is(err, audit.ErrIntegrityInvalid) {
				t.Fatalf("delete of a forged in-window candidate = %v", err)
			}
			var exists bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit.records WHERE record_id = $1)`, record.ID()).Scan(&exists); err != nil || !exists {
				t.Fatal("the in-window record was deleted", err)
			}
		})
	}
}

func TestOnlineRetentionFollowsTheRetentionPolicy(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	standardKept, standardKeptDigest := g.appendAgedRecord(t, ctx, inWindow, "")
	protectedKept, protectedKeptDigest := g.appendAgedRecord(t, ctx, protectedOnly, "protected")
	legalKept, legalKeptDigest := g.appendAgedRecord(t, ctx, expiredProtected, "legal")
	standardGone, _ := g.appendAgedRecord(t, ctx, expiredStandard, "")
	protectedGone, _ := g.appendAgedRecord(t, ctx, expiredProtected, "protected")
	future, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: tenantA(t), Before: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.admin.PlanRetention(ctx, future); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("online plan with a future cutoff = %v", err)
	}
	planned := g.planned(t, ctx)
	if len(planned) != 2 || !planned[standardGone.ID()] || !planned[protectedGone.ID()] {
		t.Fatalf("online plan = %v", planned)
	}
	// A caller-held plan naming records still inside their retention period,
	// or of an unknown class, prunes none of them.
	var forged []audit.RetentionCandidate
	for _, kept := range []struct {
		record audit.Record
		digest []byte
	}{{standardKept, standardKeptDigest}, {protectedKept, protectedKeptDigest}, {legalKept, legalKeptDigest}} {
		candidate, err := audit.NewRetentionCandidate(kept.record, kept.digest)
		if err != nil {
			t.Fatal(err)
		}
		forged = append(forged, candidate)
	}
	plan, err := audit.NewRetentionPlan(forged)
	if err != nil {
		t.Fatal(err)
	}
	report, err := g.admin.ApplyRetentionReport(ctx, plan)
	if err != nil || report != (RetentionApplyReport{NotEligible: 3}) {
		t.Fatalf("apply report of in-window candidates = %#v, %v", report, err)
	}
	// The RetentionStore form folds them into Changed.
	result, err := g.admin.ApplyRetention(ctx, plan)
	if err != nil || result != (audit.RetentionApplyResult{Changed: 3}) {
		t.Fatalf("apply of in-window candidates = %#v, %v", result, err)
	}
	for _, id := range []string{standardKept.ID(), protectedKept.ID(), legalKept.ID()} {
		var content bool
		if err := pool.QueryRow(ctx, `SELECT canonical_record IS NOT NULL FROM audit.records WHERE record_id = $1`, id).Scan(&content); err != nil || !content {
			t.Fatalf("in-window record %s was pruned (%v)", id, err)
		}
	}
}

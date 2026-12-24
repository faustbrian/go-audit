//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func deletionTestRequest(t *testing.T, tenantID string) audit.RetentionRequest {
	t.Helper()
	tenant, err := audit.Tenant(tenantID)
	if err != nil {
		t.Fatal(err)
	}
	request, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: tenant, Before: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func (g legalHoldTestGraph) recordCount(t *testing.T, ctx context.Context) int {
	t.Helper()
	var n int
	if err := g.pool.QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id = 'tenant-a' AND action LIKE 'identity.user.%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRetentionDeletionPlanConfirmAndDelete(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	for range 3 {
		g.appendHoldTestRecord(t, ctx, "identity.user.update")
	}
	plan, err := g.admin.PlanDeletion(ctx, "operator-a", deletionTestRequest(t, "tenant-a"))
	if err != nil || len(plan.Candidates.Candidates()) != 3 || plan.PolicyVersion != 1 || plan.Digest != plan.digest() {
		t.Fatalf("plan = %d candidates, policy %d, %v", len(plan.Candidates.Candidates()), plan.PolicyVersion, err)
	}
	if _, err := g.admin.DeleteRecords(ctx, plan, "operator-a", 2); !errors.Is(err, ErrRetentionDeletionUnconfirmed) {
		t.Fatalf("unconfirmed delete = %v", err)
	}
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	if err := g.admin.ConfirmDeletion(ctx, plan, "operator-a", "retention_alignment", expires); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("self-confirmation = %v", err)
	}
	for _, bad := range []time.Time{time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond), time.Now().UTC().Add(8 * 24 * time.Hour).Truncate(time.Microsecond)} {
		if err := g.admin.ConfirmDeletion(ctx, plan, "operator-b", "retention_alignment", bad); !errors.Is(err, audit.ErrInvalidArgument) {
			t.Fatalf("confirmation expiring at %v = %v", bad, err)
		}
	}
	if err := g.admin.ConfirmDeletion(ctx, plan, "operator-b", "retention_alignment", expires); err != nil {
		t.Fatal(err)
	}
	if err := g.admin.ConfirmDeletion(ctx, plan, "operator-c", "retention_alignment", expires); !errors.Is(err, ErrRetentionDeletionConflict) {
		t.Fatalf("second confirmation = %v", err)
	}
	altered := plan
	altered.PolicyVersion++
	if _, err := g.admin.DeleteRecords(ctx, altered, "operator-a", 2); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("altered plan = %v", err)
	}
	first, err := g.admin.DeleteRecords(ctx, plan, "operator-a", 2)
	if err != nil || first.From != 0 || first.To != 2 || first.Deleted != 2 || first.Complete {
		t.Fatalf("first batch = %#v, %v", first, err)
	}
	second, err := g.admin.DeleteRecords(ctx, plan, "operator-a", 2)
	if err != nil || second.From != 2 || second.To != 3 || second.Deleted != 1 || !second.Complete {
		t.Fatalf("second batch = %#v, %v", second, err)
	}
	if again, err := g.admin.DeleteRecords(ctx, plan, "operator-a", 2); err != nil || !again.Complete || again.From != 3 || again.To != 3 {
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
	if _, err := pool.Exec(ctx, `UPDATE audit.retention_deletion_receipts SET deleted = 0`); err == nil {
		t.Fatal("deletion receipts were editable")
	}
}

func TestRetentionDeletionConflictsWhenStateMoves(t *testing.T) {
	t.Run("hold in the plan's tenant", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		g := newLegalHoldTestGraph(t, ctx, pool)
		record, _ := g.appendHoldTestRecord(t, ctx, "identity.user.update")
		g.appendHoldTestRecord(t, ctx, "identity.user.update")
		plan := g.confirmedDeletionPlan(t, ctx)
		if _, err := g.create(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-late"), LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{record.ID()}}, Authority: "court_order", Reason: "litigation"}); err != nil {
			t.Fatal(err)
		}
		if _, err := g.admin.DeleteRecords(ctx, plan, "operator-a", 10); !errors.Is(err, ErrRetentionDeletionConflict) {
			t.Fatalf("delete after a new hold = %v", err)
		}
		if n := g.recordCount(t, ctx); n != 2 {
			t.Fatalf("a refused batch deleted records: %d remain", n)
		}
	})
	t.Run("hold in another tenant", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		g := newLegalHoldTestGraph(t, ctx, pool)
		g.appendHoldTestRecord(t, ctx, "identity.user.update")
		plan := g.confirmedDeletionPlan(t, ctx)
		binding := legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-elsewhere")
		binding.TenantID = "tenant-b"
		if _, err := g.create(ctx, binding, LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{"record-b"}}, Authority: "court_order", Reason: "litigation"}); err != nil {
			t.Fatal(err)
		}
		if batch, err := g.admin.DeleteRecords(ctx, plan, "operator-a", 10); err != nil || batch.Deleted != 1 || !batch.Complete {
			t.Fatalf("delete beside another tenant's hold = %#v, %v", batch, err)
		}
	})
	t.Run("policy revision", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		g := newLegalHoldTestGraph(t, ctx, pool)
		g.appendHoldTestRecord(t, ctx, "identity.user.update")
		plan := g.confirmedDeletionPlan(t, ctx)
		if result, err := g.execute(ctx, policyUpdateBinding(t), policyUpdateInput(), false); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("policy update = %#v, %v", result, err)
		}
		if _, err := g.admin.DeleteRecords(ctx, plan, "operator-a", 10); !errors.Is(err, ErrRetentionDeletionConflict) {
			t.Fatalf("delete after a policy revision = %v", err)
		}
	})
}

func (g legalHoldTestGraph) confirmedDeletionPlan(t *testing.T, ctx context.Context) RetentionDeletionPlan {
	t.Helper()
	plan, err := g.admin.PlanDeletion(ctx, "operator-a", deletionTestRequest(t, "tenant-a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.admin.ConfirmDeletion(ctx, plan, "operator-b", "retention_alignment", time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestRetentionDeletionRunsAsTheRetentionRole(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	g.appendHoldTestRecord(t, ctx, "identity.user.update")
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
	admin, err := NewRetentionAdmin(retentionPolicyTestRolePool(t, pool, roles.Retention), Config{})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := admin.PlanDeletion(ctx, "operator-a", deletionTestRequest(t, "tenant-a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.ConfirmDeletion(ctx, plan, "operator-b", "retention_alignment", time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	if batch, err := admin.DeleteRecords(ctx, plan, "operator-a", 10); err != nil || batch.Deleted != 1 || !batch.Complete {
		t.Fatalf("retention-role delete = %#v, %v", batch, err)
	}
	var update bool
	if err := pool.QueryRow(ctx, `SELECT has_any_column_privilege($1, 'audit.retention_deletion_receipts', 'UPDATE')`, roles.Retention).Scan(&update); err != nil || update {
		t.Fatalf("retention role can update receipts: %v, %v", update, err)
	}
}

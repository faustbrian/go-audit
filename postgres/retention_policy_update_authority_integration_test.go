//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	pgdatabase "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newGuardedPolicyUpdateTestGraph(t *testing.T, ctx context.Context, pool *pgxpool.Pool, guard RetentionPolicyUpdateAuthority) policyUpdateTestGraph {
	t.Helper()
	graph := newPolicyUpdateTestGraph(t, ctx, pool)
	selected := pool.Config().ConnConfig.Database
	native, err := pgdatabase.Connect(ctx, pgdatabase.Config{DSN: pool.Config().ConnString(), MaxConns: 4, Configure: func(config *pgdatabase.PoolConfig) error {
		config.ConnConfig.Database = selected
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := native.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	repository, err := kernel.NewRepository(native, kernel.Config{MaximumDuration: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	phase, err := NewGuardedRetentionPolicyUpdateContributor(RetentionPolicyUpdateConfig{Audit: Config{}, Reasons: []string{"retention_alignment"}}, guard)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, phase, &auditLifecyclePhase{}})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(native, registry, kernel.CoordinatorConfig{MaximumDuration: 5 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: auditCompositionPolicy{}}})
	if err != nil {
		t.Fatal(err)
	}
	return policyUpdateTestGraph{graph.store, phase, coordinator, registry}
}

func TestGuardedRetentionPolicyUpdateNativeCommitAndRecovery(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	binding := policyUpdateBinding(t)
	var phase *RetentionPolicyUpdateContributor
	var original identity.Command
	var borrowed kernel.Work
	calls := 0
	guard := func(ctx context.Context, w kernel.Work, owner *RetentionPolicyUpdateContributor, command identity.Command) error {
		calls++
		if owner != phase || command != original {
			return fmt.Errorf("authority received a substituted participant or command")
		}
		if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
			return err
		}
		observedBinding, registration, lifecycle, err := w.FeatureScope(owner)
		if err != nil || observedBinding != binding || registration != kernel.AuditRetentionPolicyUpdateRegistration() || lifecycle.BeforeVersion != 1 || lifecycle.AfterVersion != 2 {
			return fmt.Errorf("authority lost original native invocation")
		}
		before := [3]int{0, 0, 0}
		if calls == 2 {
			before = [3]int{1, 1, 1}
		}
		if calls > 2 {
			return fmt.Errorf("authority ran during replay or recovery")
		}
		counts, err := policyUpdateAuthorityWorkEffects(ctx, w, binding)
		if err != nil || counts != before {
			return fmt.Errorf("authority stage %d saw effects %v, want %v: %v", calls, counts, before, err)
		}
		borrowed = w
		return nil
	}
	graph := newGuardedPolicyUpdateTestGraph(t, ctx, pool, guard)
	phase = graph.phase
	command, plan, err := phase.PrepareUpdate(ctx, binding, policyUpdateInput(), 1, graph.registry.Descriptors())
	if err != nil {
		t.Fatal(err)
	}
	original = command
	plan, err = graph.coordinator.PrepareCommandPlan(binding, command, plan)
	if err != nil || calls != 0 {
		t.Fatalf("preparation invoked authority: %d calls, %v", calls, err)
	}
	result, err := executePreparedGuardedPolicyUpdate(ctx, graph, binding, command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || calls != 2 {
		t.Fatalf("guarded native commit = %#v, %v (%d authority calls)", result, err, calls)
	}
	if _, err := phase.ApplyFeature(ctx, borrowed, command); err == nil {
		t.Fatal("returned Work reentered policy mutation")
	}
	if err := phase.CheckFeatureCommit(ctx, borrowed, command); err == nil || calls != 2 {
		t.Fatal("returned Work reentered the authority callback")
	}
	query := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
	recovered, err := graph.coordinator.RecoverFeatureCommand(ctx, query, policyUpdateCaller(binding))
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.AuditEventID != result.AuditEventID || calls != 2 {
		t.Fatalf("guarded recovery = %#v, %v (%d authority calls)", recovered, err, calls)
	}
	replayed, err := executePreparedGuardedPolicyUpdate(ctx, graph, binding, command, plan)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.AuditEventID != result.AuditEventID || calls != 2 {
		t.Fatalf("same-key guarded replay = %#v, %v (%d authority calls)", replayed, err, calls)
	}
	assertGuardedPolicyUpdateEffects(t, ctx, pool, binding, [3]int{1, 1, 1})
	assertPolicyUpdateAudit(t, ctx, pool, binding, result.AuditEventID)
}

func TestGuardedRetentionPolicyUpdateDenialRollsBack(t *testing.T) {
	for _, deniedStage := range []int{1, 2} {
		for _, cancelled := range []bool{false, true} {
			t.Run(fmt.Sprintf("stage_%d_cancelled_%t", deniedStage, cancelled), func(t *testing.T) {
				ctx, pool := retentionPolicyTestDatabase(t)
				request, cancel := context.WithCancel(ctx)
				defer cancel()
				calls := 0
				guard := func(context.Context, kernel.Work, *RetentionPolicyUpdateContributor, identity.Command) error {
					calls++
					if calls != deniedStage {
						return nil
					}
					if cancelled {
						cancel()
						return nil
					}
					return identity.ForbiddenError{}
				}
				graph := newGuardedPolicyUpdateTestGraph(t, ctx, pool, guard)
				binding := policyUpdateBinding(t)
				result, err := graph.execute(request, binding, policyUpdateInput(), false)
				if err == nil || result.Outcome == identity.CommitOutcomeCommitted || calls != deniedStage {
					t.Fatalf("denied native policy = %#v, %v (%d authority calls)", result, err, calls)
				}
				assertGuardedPolicyUpdateEffects(t, ctx, pool, binding, [3]int{})
				latest, err := graph.store.Latest(ctx)
				if err != nil || latest.Version != 1 {
					t.Fatalf("denied policy changed active version: %#v, %v", latest, err)
				}
			})
		}
	}
}

func TestGuardedRetentionPolicyUpdateForeignParticipantRollsBack(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	foreignCalls := 0
	foreign, err := NewGuardedRetentionPolicyUpdateContributor(RetentionPolicyUpdateConfig{Audit: Config{}, Reasons: []string{"retention_alignment"}}, func(context.Context, kernel.Work, *RetentionPolicyUpdateContributor, identity.Command) error {
		foreignCalls++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	guard := func(ctx context.Context, w kernel.Work, _ *RetentionPolicyUpdateContributor, command identity.Command) error {
		calls++
		if _, err := foreign.ApplyFeature(ctx, w, command); err == nil {
			return fmt.Errorf("foreign contributor accepted original Work")
		}
		// Ignoring a foreign-Work rejection cannot restore native authority.
		return nil
	}
	graph := newGuardedPolicyUpdateTestGraph(t, ctx, pool, guard)
	binding := policyUpdateBinding(t)
	result, err := graph.execute(ctx, binding, policyUpdateInput(), false)
	if err == nil || result.Outcome == identity.CommitOutcomeCommitted || calls != 1 || foreignCalls != 0 {
		t.Fatalf("foreign participant = %#v, %v (original %d, foreign %d calls)", result, err, calls, foreignCalls)
	}
	assertGuardedPolicyUpdateEffects(t, ctx, pool, binding, [3]int{})
}

func executePreparedGuardedPolicyUpdate(ctx context.Context, graph policyUpdateTestGraph, binding identity.CommandBinding, command identity.Command, plan kernel.CommandPlan) (identity.CommandResult, error) {
	reservation, result, err := graph.coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil || result.Outcome == identity.CommitOutcomeCommitted {
		return result, err
	}
	w, err := graph.coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer graph.coordinator.Abort(w, identity.UnavailableError{})
	result, err = graph.coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		return graph.coordinator.Abort(w, err)
	}
	return graph.coordinator.Commit(w, result)
}

func policyUpdateAuthorityWorkEffects(ctx context.Context, w kernel.Work, binding identity.CommandBinding) ([3]int, error) {
	raw, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil {
		return [3]int{}, err
	}
	const effects = `SELECT
 (SELECT count(*) FROM audit.retention_policy_revisions WHERE tenant_id=$1 AND command_id=$2),
 (SELECT count(*) FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id WHERE b.tenant_id=$1 AND b.command_id=$2 AND r.outcome=1),
 (SELECT count(*) FROM public.audit_test_outbox WHERE command_id=$3)`
	rows, err := w.Query(ctx, effects, string(binding.TenantID), raw, string(binding.CommandID))
	if err != nil {
		return [3]int{}, err
	}
	defer rows.Close()
	var counts [3]int
	if !rows.Next() {
		return counts, identity.UnavailableError{}
	}
	if err := rows.Scan(&counts[0], &counts[1], &counts[2]); err != nil {
		return counts, err
	}
	if rows.Next() {
		return counts, identity.UnavailableError{}
	}
	return counts, rows.Err()
}

func assertGuardedPolicyUpdateEffects(t *testing.T, ctx context.Context, pool *pgxpool.Pool, binding identity.CommandBinding, want [3]int) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var counts [3]int
	err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.retention_policy_revisions WHERE tenant_id=$1 AND command_id=$2), (SELECT count(*) FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id WHERE b.tenant_id=$1 AND b.command_id=$2 AND r.outcome=1), (SELECT count(*) FROM public.audit_test_outbox WHERE command_id=$3)`, string(binding.TenantID), raw, string(binding.CommandID)).Scan(&counts[0], &counts[1], &counts[2])
	if err != nil || counts != want {
		t.Fatalf("guarded policy/audit/outbox = %v, want %v: %v", counts, want, err)
	}
}
